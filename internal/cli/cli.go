// Package cli implements the portal command line.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/enriqueesanchz/portal/internal/connect"
	"github.com/enriqueesanchz/portal/internal/dht"
	"github.com/enriqueesanchz/portal/internal/punch"
	"github.com/enriqueesanchz/portal/internal/ticket"
	"github.com/enriqueesanchz/portal/internal/tunnel"
)

// Exit codes.
const (
	exitOK          = 0
	exitError       = 1
	exitUsage       = 2
	exitTicket      = 3 // invalid, expired, unknown or already used
	exitNoPath      = 4 // NAT traversal impossible or failed
	exitAuth        = 5 // authentication or confirmation failed
	exitInterrupted = 130
)

const usage = `Usage:
  portal [flags]            create a ticket and wait for the peer
  portal [flags] TICKET     connect to the peer that printed TICKET

Data piped into portal goes to the peer; data from the peer goes to stdout.
The ticket is printed on stderr.

Flags:
  -x, --expose [udp:]TARGET        let the peer reach TARGET (PORT or HOST:PORT)
  -L, --local [udp:]LPORT:TARGET   listen on 127.0.0.1:LPORT, forward to the peer's TARGET
      --confirm                    both sides compare a code before data flows
      --fifo[=PATH]                read the data to send from a FIFO
      --keylog FILE                write TLS secrets for Wireshark (keep it secret)
      --stun LIST                  STUN servers, comma-separated (env PORTAL_STUN)
      --dht LIST                   DHT bootstrap nodes, comma-separated (env PORTAL_DHT)
      --port N                     local UDP port (default: random)
      --punch-timeout DURATION     how long hole punching may take (default 20s)
  -v, --verbose                    log what portal is doing
      --version                    print the version

Exit codes: 0 ok, 1 error, 2 usage, 3 ticket invalid/expired/used,
4 no direct path, 5 authentication or confirmation failed, 130 interrupted.
`

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

// fifoFlag is a boolean flag that optionally takes a value: --fifo[=PATH].
type fifoFlag struct {
	set  bool
	path string
}

func (f *fifoFlag) String() string   { return f.path }
func (f *fifoFlag) IsBoolFlag() bool { return true }
func (f *fifoFlag) Set(s string) error {
	f.set = s != "false"
	if s != "true" && s != "false" {
		f.path = s
	}
	return nil
}

type options struct {
	expose, local    listFlag
	confirm, verbose bool
	version          bool
	fifo             fifoFlag
	keylog           string
	stun, dht        string
	port             int
	punchTimeout     time.Duration
	ticket           string
}

func parse(args []string, stderr io.Writer) (*options, error) {
	o := &options{stun: os.Getenv("PORTAL_STUN"), dht: os.Getenv("PORTAL_DHT")}
	fs := flag.NewFlagSet("portal", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	for _, name := range []string{"x", "expose"} {
		fs.Var(&o.expose, name, "")
	}
	for _, name := range []string{"L", "local"} {
		fs.Var(&o.local, name, "")
	}
	fs.BoolVar(&o.verbose, "v", false, "")
	fs.BoolVar(&o.verbose, "verbose", false, "")
	fs.BoolVar(&o.confirm, "confirm", false, "")
	fs.BoolVar(&o.version, "version", false, "")
	fs.Var(&o.fifo, "fifo", "")
	fs.StringVar(&o.keylog, "keylog", "", "")
	fs.StringVar(&o.stun, "stun", o.stun, "")
	fs.StringVar(&o.dht, "dht", o.dht, "")
	fs.IntVar(&o.port, "port", 0, "")
	fs.DurationVar(&o.punchTimeout, "punch-timeout", 0, "")

	// The flag package stops at the first positional argument; the ticket
	// may come before flags (`portal TICKET -L 2222:22`), so resume after it.
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return o, nil
		}
		if o.ticket != "" {
			return nil, errors.New("only one ticket may be given")
		}
		o.ticket, args = fs.Arg(0), fs.Args()[1:]
	}
}

func split(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// Main runs portal and returns its exit code.
func Main(args []string, stdin, stdout *os.File, stderr io.Writer) int {
	o, err := parse(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	if err != nil {
		fmt.Fprintln(stderr, "portal:", err)
		return exitUsage
	}
	if o.version {
		v := "dev"
		if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
			v = bi.Main.Version
		}
		fmt.Fprintln(stdout, "portal", v)
		return exitOK
	}
	topts := tunnel.Options{Output: stdout, Persistent: len(o.expose)+len(o.local) > 0}
	for _, s := range o.expose {
		t, err := tunnel.ParseExpose(s)
		if err != nil {
			fmt.Fprintln(stderr, "portal:", err)
			return exitUsage
		}
		topts.Expose = append(topts.Expose, t)
	}
	for _, s := range o.local {
		f, err := tunnel.ParseForward(s)
		if err != nil {
			fmt.Fprintln(stderr, "portal:", err)
			return exitUsage
		}
		topts.Local = append(topts.Local, f)
	}
	err = run(o, topts, stdin, stdout, stderr)
	if err != nil && !errors.Is(err, tunnel.ErrInterrupted) && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, "portal:", err)
	}
	return exitCode(err)
}

func exitCode(err error) int {
	is := func(targets ...error) bool {
		for _, t := range targets {
			if errors.Is(err, t) {
				return true
			}
		}
		return false
	}
	switch {
	case err == nil:
		return exitOK
	case is(tunnel.ErrInterrupted, context.Canceled):
		return exitInterrupted
	case is(ticket.ErrInvalid, connect.ErrBurned, connect.ErrExpired, connect.ErrNotFound):
		return exitTicket
	case is(punch.ErrNoPath, punch.ErrUDPBlocked):
		return exitNoPath
	case is(connect.ErrAuth, connect.ErrRejected):
		return exitAuth
	}
	return exitError
}

func run(o *options, topts tunnel.Options, stdin, stdout *os.File, stderr io.Writer) error {
	var tk ticket.Ticket
	if o.ticket != "" {
		var err error
		if tk, err = ticket.Parse(o.ticket); err != nil {
			return err
		}
	}
	level := slog.LevelInfo
	if o.verbose {
		level = slog.LevelDebug
	} else {
		os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		}}))
	info := func(format string, a ...any) { fmt.Fprintf(stderr, format+"\n", a...) }
	topts.Log, topts.Warn = log, func(f string, a ...any) { info("portal: "+f, a...) }

	// First signal: stop sending and flush. Second signal: default action.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)

	bootstrap := split(o.dht)
	if len(bootstrap) == 0 {
		bootstrap = dht.DefaultBootstrap
	}
	store, err := dht.NewClient(bootstrap)
	if err != nil {
		return err
	}
	defer store.Close()
	cfg := connect.Config{
		STUN: split(o.stun), Store: store, Log: log, Info: info,
		Confirm: o.confirm, Prompt: terminalPrompt(), Port: o.port, PunchTimeout: o.punchTimeout,
	}
	if o.keylog != "" {
		f, err := os.OpenFile(o.keylog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		cfg.KeyLog = f
	}

	// FIFO mode when asked, or when there is nothing else to read from.
	// Without FIFOs (Windows) a terminal user types the data instead.
	inTTY, outTTY := isTerminal(stdin), isTerminal(stdout)
	if o.fifo.set || (haveFIFO && inTTY && outTTY && len(topts.Expose)+len(topts.Local) == 0) {
		f, path, err := openFIFO(o.fifo.path)
		if err != nil {
			return fmt.Errorf("creating FIFO: %w", err)
		}
		defer os.Remove(path)
		defer f.Close()
		topts.Input = drainOnCancel(ctx, f)
		cfg.OnTicket = func(t ticket.Ticket) { info("%s\nfifo: %s", t, path) }
	} else if !inTTY || !haveFIFO {
		topts.Input = drainOnCancel(ctx, pollable(stdin))
	}
	if cfg.OnTicket == nil {
		cfg.OnTicket = func(t ticket.Ticket) { info("%s", t) }
	}

	var sess *connect.Session
	if o.ticket == "" {
		sess, err = connect.Host(ctx, cfg)
	} else {
		sess, err = connect.Join(ctx, cfg, tk)
	}
	if err != nil {
		return err
	}
	defer sess.Close()
	return tunnel.Run(ctx, sess.Conn, sess.Control, sess.Role == ticket.Host, topts)
}

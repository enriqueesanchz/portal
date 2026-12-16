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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/enriqueesanchz/portal/internal/connect"
	"github.com/enriqueesanchz/portal/internal/dht"
	"github.com/enriqueesanchz/portal/internal/punch"
	"github.com/enriqueesanchz/portal/internal/ticket"
	"github.com/enriqueesanchz/portal/internal/tunnel"
)

// sharesTerminal reports whether what we write to f may end up on the
// terminal: f is one, or a pipe or socket to a program that may print it.
func sharesTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err != nil || isTerminal(f) || fi.Mode()&(os.ModeNamedPipe|os.ModeSocket) != 0
}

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
      --no-portmap                 don't ask the router to forward a port (UPnP,
                                   NAT-PMP, PCP; env PORTAL_NO_PORTMAP=1)
      --lanes N                    parallel connections, 1 to 16; the lower of both
                                   sides' values is used (default 4, env PORTAL_LANES)
  -q, --quiet                      print only the ticket and errors
  -v, --verbose                    log protocol details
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
	quiet, version   bool
	noPortmap        bool
	fifo             fifoFlag
	keylog           string
	stun, dht        string
	port             int
	punchTimeout     time.Duration
	lanes            int
	ticket           string
}

func parse(args []string, stderr io.Writer) (*options, error) {
	o := &options{stun: os.Getenv("PORTAL_STUN"), dht: os.Getenv("PORTAL_DHT")}
	if v := os.Getenv("PORTAL_NO_PORTMAP"); v != "" {
		var err error
		if o.noPortmap, err = strconv.ParseBool(v); err != nil {
			return nil, fmt.Errorf("PORTAL_NO_PORTMAP: %q is not 1, 0, true or false", v)
		}
	}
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
	fs.BoolVar(&o.quiet, "q", false, "")
	fs.BoolVar(&o.quiet, "quiet", false, "")
	fs.BoolVar(&o.confirm, "confirm", false, "")
	fs.BoolVar(&o.noPortmap, "no-portmap", o.noPortmap, "")
	fs.BoolVar(&o.version, "version", false, "")
	fs.Var(&o.fifo, "fifo", "")
	fs.StringVar(&o.keylog, "keylog", "", "")
	fs.StringVar(&o.stun, "stun", o.stun, "")
	fs.StringVar(&o.dht, "dht", o.dht, "")
	fs.IntVar(&o.port, "port", 0, "")
	fs.DurationVar(&o.punchTimeout, "punch-timeout", 0, "")
	fs.IntVar(&o.lanes, "lanes", defaultLanes, "")
	if v := os.Getenv("PORTAL_LANES"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > connect.MaxLanes {
			return nil, fmt.Errorf("PORTAL_LANES: %q is not a number between 1 and %d", v, connect.MaxLanes)
		}
		o.lanes = n
	}

	// The flag package stops at the first positional argument; the ticket
	// may come before flags (`portal TICKET -L 2222:22`), so resume after it.
	// A ticket pasted from a chat or a phone keyboard may have picked up
	// spaces and reach us as several words: they are joined, and
	// ticket.Parse decides whether they make one ticket.
	var words []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			break
		}
		words, args = append(words, fs.Arg(0)), fs.Args()[1:]
	}
	if o.lanes < 1 || o.lanes > connect.MaxLanes {
		return nil, fmt.Errorf("--lanes must be between 1 and %d", connect.MaxLanes)
	}
	if o.fifo.set && !haveFIFO {
		return nil, errors.New("--fifo is not supported on this system")
	}
	o.ticket = strings.Join(words, "")
	if len(words) > 1 {
		if _, err := ticket.Parse(o.ticket); err != nil {
			return nil, fmt.Errorf("expected one ticket, got %d words that don't form one: %s",
				len(words), strings.Join(words, " "))
		}
	}
	return o, nil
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

func run(o *options, topts tunnel.Options, stdin, stdout *os.File, stderr io.Writer) (err error) {
	var tk ticket.Ticket
	if o.ticket != "" {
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
	// Spinners and colours only on a terminal, and not mixed with -v logs.
	errTTY := false
	var width func() int
	var front func() bool
	if f, ok := stderr.(*os.File); ok {
		errTTY = isTerminal(f) && enableANSI(f)
		fd := f.Fd()
		width = func() int { return termWidth(fd) }
		front = func() bool { return inForeground(fd) }
	}
	live := errTTY && !o.verbose
	st := newStatus(stderr, live, live && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb", o.quiet)
	st.width, st.front = width, front
	defer func() {
		if err != nil {
			st.fail()
		}
		st.close()
	}()
	topts.Log, topts.Warn = log, func(f string, a ...any) { st.say("portal: "+f, a...) }

	// First signal: stop sending and flush. Second signal: exit at once,
	// cleaning up only what onKill holds.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	var killMu sync.Mutex
	var killed []func()
	onKill := func(f func()) {
		killMu.Lock()
		killed = append(killed, f)
		killMu.Unlock()
	}
	if live {
		onKill(func() { fmt.Fprint(stderr, "\r\x1b[2K") }) // the live line
	}
	context.AfterFunc(ctx, func() {
		stop()
		again := make(chan os.Signal, 1)
		signal.Notify(again, os.Interrupt, syscall.SIGTERM)
		go func() {
			<-again
			killMu.Lock()
			for _, f := range killed {
				f()
			}
			os.Exit(exitInterrupted)
		}()
	})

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
		STUN: split(o.stun), Store: store, Log: log, Progress: progress(st),
		Confirm: o.confirm, Prompt: confirmPrompt(ctx, st, terminalPrompt()), Port: o.port, PunchTimeout: o.punchTimeout,
		Lanes: o.lanes, NoPortmap: o.noPortmap,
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
		onKill(func() { os.Remove(path) })
		topts.Input = drainOnCancel(ctx, f)
		cfg.OnTicket = func(t ticket.Ticket) { showTicket(st, t, path) }
	} else if !inTTY || !haveFIFO {
		in, restore := pollable(stdin)
		defer restore()
		onKill(restore)
		topts.Input = drainOnCancel(ctx, in)
	}
	if cfg.OnTicket == nil {
		cfg.OnTicket = func(t ticket.Ticket) { showTicket(st, t, "") }
	}
	m := &meter{wire: topts.Persistent}
	if topts.Input != nil {
		topts.Input = countReader{topts.Input, &m.up}
	}
	// Received data may reach this terminal, directly or through a pipe
	// (portal T | cat). The live line is redrawn in place and would garble
	// it, so it goes away just before the first byte is written, as it
	// does at the end, when the summary replaces it.
	out := &countWriter{w: topts.Output, n: &m.down}
	if sharesTerminal(stdout) {
		out.first = func() { st.show(nil) }
	}
	topts.Output = out

	for i := range topts.Local {
		f := &topts.Local[i]
		if err := f.Bind(); err != nil {
			return fmt.Errorf("-L %s: %w", f.Listen, err)
		}
		defer f.Close()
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

	for _, t := range topts.Expose {
		st.note("Exposing %s to the peer", t)
	}
	for _, f := range topts.Local {
		st.note("Forwarding %s to %s on the peer", f.Listen, f.Target)
	}
	m.start, m.conn = time.Now(), sess.Conn
	st.show(m.liveLine(st))
	err = tunnel.Run(ctx, sess.Conn, sess.Control, sess.Role == ticket.Host, m.watch(sess.Lanes()), topts)
	st.show(nil)
	if err == nil && !topts.Persistent {
		// Start below unterminated output. Through a pipe the other
		// program prints after us anyway, so only when we print it ourselves.
		if outTTY && !out.endsLine() {
			st.say("")
		}
		st.done(m.summary())
	}
	return err
}

// defaultLanes is how many connections portal uses per session (see
// connect/lanes.go). On the bench's lossy profiles 4 are as fast as 8 and
// 1 is 30-40% slower; fewer lanes take less of a shared link.
const defaultLanes = 4

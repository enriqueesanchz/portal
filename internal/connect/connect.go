// Package connect establishes an authenticated QUIC connection between the
// two holders of a ticket: STUN, rendezvous through the DHT, hole punching,
// then QUIC over the punched path.
package connect

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/enriqueesanchz/portal/internal/punch"
	"github.com/enriqueesanchz/portal/internal/rendezvous"
	"github.com/enriqueesanchz/portal/internal/ticket"
)

// Errors about the ticket itself.
var (
	ErrBurned   = errors.New("ticket already used: it leaked, make a new one")
	ErrExpired  = errors.New("ticket expired")
	ErrNotFound = errors.New("ticket not found: mistyped, expired, or the other side is not running")
)

// Step is a stage of setting up a session, reported through Config.Progress.
type Step int

// pollEvery is how often each side looks for the other's record. Once the
// first lookup found the nodes that hold it, a poll is 3 small packets
// (see dht.Client.Get).
const pollEvery = 250 * time.Millisecond

const (
	StepNetwork Step = iota // STUN: our public address and NAT
	StepPublish             // host: publishing our record to the DHT
	StepWait                // host: waiting for the joiner's record
	StepLookup              // joiner: fetching the host's record
	StepAnswer              // joiner: publishing our record for the host
	StepPunch               // probing until a path answers
	StepSecure              // QUIC handshake and ticket authentication
	// StepPortmap is reported once (Done only) when the router answered
	// or not, after StepNetwork: Forwarded is valid if it forwards a port.
	StepPortmap
)

// Event reports that a step started or finished. Steps may overlap: the
// joiner runs StepLookup and StepNetwork concurrently.
type Event struct {
	Step    Step
	Done    bool
	NAT     punch.NAT      // StepNetwork: ours
	PeerNAT punch.Kind     // StepWait, StepLookup: the peer's
	Addr    netip.AddrPort // StepPunch, StepSecure: the peer's address
	Expires time.Time      // StepWait: when the ticket expires
	RTT     time.Duration  // StepSecure: estimated from the handshake

	Forwarded netip.AddrPort // StepPortmap: the public address the router forwards to us
	Via       string         // StepPortmap: how it was asked (PCP, NAT-PMP, UPnP)
}

// Config configures either side.
type Config struct {
	STUN         []string
	Store        rendezvous.Store
	Log          *slog.Logger
	Progress     func(Event) // may be called from several goroutines
	Confirm      bool
	Prompt       Prompter
	KeyLog       io.Writer
	Port         int           // local UDP port, 0 for any
	FindTimeout  time.Duration // joiner: how long to look for the host's record
	PunchTimeout time.Duration // how long probing may take once both records are known
	Lanes        int           // most connections to use, the main one included; 0 or 1 for one (see lanes.go)
	NoPortmap    bool          // don't ask the router to forward a port
	OnTicket     func(ticket.Ticket)
}

func (c *Config) defaults() {
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	if c.Progress == nil {
		c.Progress = func(Event) {}
	}
	if c.FindTimeout == 0 {
		c.FindTimeout = 45 * time.Second
	}
	if c.PunchTimeout == 0 {
		c.PunchTimeout = 20 * time.Second
	}
	if len(c.STUN) == 0 {
		c.STUN = punch.DefaultSTUN
	}
}

// Session is an authenticated connection plus its control stream.
type Session struct {
	Conn    *quic.Conn
	Control *quic.Stream
	Role    ticket.Role
	sock    *punch.Socket
	fwd     *forwarder
	pending sync.WaitGroup // background DHT writes

	lanes      chan *quic.Conn
	stopLanes  context.CancelFunc
	lanesAllow atomic.Bool // host: the main connection is authenticated
	laneCount  atomic.Int32
	maxLanes   atomic.Int32 // connections agreed on; on the host set before lanesAllow
}

// Lanes delivers the session's extra connections as they come up, and is
// closed once there will be no more (never on a host that accepts lanes).
func (s *Session) Lanes() <-chan *quic.Conn { return s.lanes }

// Close tears down the connection and the socket. It waits briefly for the
// burned marker to reach the DHT.
func (s *Session) Close() error {
	if s.stopLanes != nil {
		s.stopLanes()
	}
	done := make(chan struct{})
	go func() { s.pending.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
	s.fwd.close()
	return s.sock.Close()
}

// start opens the socket and learns our NAT, while asking the router to
// forward a port in the background.
func start(ctx context.Context, cfg *Config) (*punch.Socket, punch.NAT, *forwarder, error) {
	cfg.defaults()
	sock, err := punch.Listen(cfg.Port)
	if err != nil {
		return nil, punch.NAT{}, nil, err
	}
	fwd := forward(ctx, sock.Port(), cfg)
	cfg.Progress(Event{Step: StepNetwork})
	nat, err := sock.Discover(ctx, cfg.STUN)
	if err != nil {
		fwd.close()
		sock.Close()
		return nil, punch.NAT{}, nil, err
	}
	if nat.Kind == punch.Open {
		fwd.cancel() // nothing to forward
	}
	cfg.Log.Debug("nat discovered", "kind", nat.Kind, "mapped", nat.Mapped, "delta", nat.Delta, "port", sock.Port())
	cfg.Progress(Event{Step: StepNetwork, Done: true, NAT: nat})
	return sock, nat, fwd, nil
}

func addrOf(a net.Addr) netip.AddrPort {
	ua, ok := a.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ap := ua.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

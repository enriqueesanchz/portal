// Package connect establishes an authenticated QUIC connection between the
// two holders of a ticket: STUN, rendezvous through the DHT, hole punching,
// then QUIC over the punched path.
package connect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/enriqueesanchz/portal/internal/portmap"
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

// portmapTimeout bounds asking the router; it runs while STUN and the DHT
// do, and only publishing our record waits for it.
const portmapTimeout = 2 * time.Second

// forwarder asks the router to forward a public port to our socket (see
// internal/portmap), so that peers whose NAT picks a new port for every
// destination can reach us.
type forwarder struct {
	cfg    *Config
	cancel context.CancelFunc
	done   chan struct{}
	m      *portmap.Mapping // set before done is closed
	once   sync.Once
	addr   netip.AddrPort
}

func forward(ctx context.Context, port uint16, cfg *Config) *forwarder {
	ctx, cancel := context.WithTimeout(ctx, portmapTimeout)
	f := &forwarder{cfg: cfg, cancel: cancel, done: make(chan struct{})}
	if cfg.NoPortmap {
		cancel()
		close(f.done)
		return f
	}
	go func() {
		defer close(f.done)
		defer cancel()
		m, err := portmap.Map(ctx, port, cfg.Log)
		if err != nil {
			cfg.Log.Debug("no port forward", "err", err)
			return
		}
		f.m = m
	}()
	return f
}

// result waits for the router's answer and returns the address it forwards
// to us. A router behind another NAT (a carrier's) has a public address
// that isn't ours: its forward is useless and is dropped.
func (f *forwarder) result(nat punch.NAT) netip.AddrPort {
	f.once.Do(func() {
		<-f.done
		if f.m == nil {
			f.cfg.Progress(Event{Step: StepPortmap, Done: true, NAT: nat})
			return
		}
		if f.m.External.Addr() != nat.Mapped.Addr() || nat.Kind == punch.Open {
			f.cfg.Log.Debug("router forwards a port, but its public address isn't ours: another NAT is in front",
				"router", f.m.External, "ours", nat.Mapped)
			f.m.Close()
			f.m = nil
			f.cfg.Progress(Event{Step: StepPortmap, Done: true, NAT: nat})
			return
		}
		f.addr = f.m.External
		f.cfg.Progress(Event{Step: StepPortmap, Done: true, NAT: nat, Forwarded: f.addr, Via: f.m.Via})
	})
	return f.addr
}

// close removes the forward, if any.
func (f *forwarder) close() {
	if f == nil {
		return
	}
	f.cancel()
	<-f.done
	f.once.Do(func() {}) // a result still running finishes first
	if f.m != nil {
		f.m.Close()
	}
}

// Host creates a ticket, publishes our candidates and waits for the one
// peer that may connect.
func Host(ctx context.Context, cfg Config) (_ *Session, err error) {
	sock, nat, fwd, err := start(ctx, &cfg)
	if err != nil {
		return nil, err
	}
	sess := &Session{sock: sock, fwd: fwd, Role: ticket.Host, lanes: make(chan *quic.Conn, MaxLanes)}
	defer func() {
		if err != nil {
			sess.Close()
		}
	}()

	t := ticket.New()
	keys := t.Keys()
	created := time.Now()
	ex := rendezvous.NewExchange(cfg.Store, keys)
	// Our record waits for the router's answer, which comes long before
	// the DHT is ready to store it.
	self := func() punch.Peer { return sock.LocalPeer(nat, fwd.result(nat)) }
	ctx, cancel := context.WithDeadline(ctx, created.Add(ticket.Lifetime))
	defer cancel()

	// The ticket doesn't depend on the DHT, so it is shown before the record
	// is published: passing it on takes the user longer than publishing,
	// and the joiner keeps polling until the record shows up.
	if cfg.OnTicket != nil {
		cfg.OnTicket(t)
	}
	failed := make(chan error, 2)
	cfg.Progress(Event{Step: StepPublish})
	cfg.Progress(Event{Step: StepWait, Expires: created.Add(ticket.Lifetime)})
	go func() {
		prepared := make(chan struct{})
		go func() {
			defer close(prepared)
			ex.Prepare(ctx, ticket.Host)
		}()
		self := self()
		cfg.Log.Debug("our candidates", "addrs", self.Addrs, "forwarded", self.Forwarded)
		<-prepared
		if err := ex.Publish(ctx, ticket.Host, rendezvous.Record{Created: created, Peer: self}); err != nil {
			if ctx.Err() == nil {
				failed <- fmt.Errorf("publishing to the DHT: %w", err)
			}
			return
		}
		cfg.Progress(Event{Step: StepPublish, Done: true})
	}()
	prober := punch.NewProber(sock, keys, ticket.Host, cfg.Log)
	go prober.Run(ctx)

	tlsConf, err := tlsConfig(cfg.KeyLog)
	if err != nil {
		return nil, err
	}
	// Only one connection attempt per ticket, and only from an address
	// that proved it knows the ticket by answering our probes: strangers
	// can't burn the ticket.
	var burned atomic.Bool
	qconf := quicConfig()
	base := *qconf
	var mainAddr atomic.Pointer[netip.AddrPort]
	authed := make(chan struct{})
	qconf.GetConfigForClient = func(info *quic.ClientInfo) (*quic.Config, error) {
		// Once the peer is authenticated it may add lanes, and only it:
		// they come from the same address, and must authenticate too. The
		// joiner may dial them before we have checked its hello.
		if p := mainAddr.Load(); p != nil && addrOf(info.RemoteAddr) == *p {
			select {
			case <-authed:
			case <-time.After(laneTimeout):
			}
			if !sess.lanesAllow.Load() || int(sess.laneCount.Add(1)) >= int(sess.maxLanes.Load()) {
				return nil, errors.New("refused")
			}
			return &base, nil
		}
		wctx, wcancel := context.WithTimeout(ctx, time.Second)
		defer wcancel()
		if !prober.WaitValidated(wctx, addrOf(info.RemoteAddr)) || !burned.CompareAndSwap(false, true) {
			return nil, errors.New("refused")
		}
		prober.Burn()
		sess.pending.Go(func() {
			bctx, bcancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer bcancel()
			ex.Publish(bctx, ticket.Host, rendezvous.Record{Created: created, Burned: true, Peer: self()})
		})
		return &base, nil
	}
	ln, err := sock.Transport.Listen(tlsConf, qconf)
	if err != nil {
		return nil, err
	}
	// The peer's handshake arrives on our socket, or on the birthday socket
	// it reached (see punch/birthday.go), so we listen on both.
	type acceptResult struct {
		conn *quic.Conn
		ln   *quic.Listener
	}
	accepted := make(chan acceptResult, 2)
	acceptErr := make(chan error, 2)
	accept := func(ln *quic.Listener) {
		c, err := ln.Accept(ctx)
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- acceptResult{c, ln}
	}
	var lnMu sync.Mutex
	listeners := []*quic.Listener{ln}
	prober.OnPromote(func(s *punch.Socket) {
		l, err := s.Transport.Listen(tlsConf, qconf)
		if err != nil {
			cfg.Log.Debug("listening on the birthday socket", "err", err)
			return
		}
		lnMu.Lock()
		listeners = append(listeners, l)
		lnMu.Unlock()
		go accept(l)
	})
	keepListening := false
	defer func() {
		lnMu.Lock()
		defer lnMu.Unlock()
		for _, l := range listeners {
			// Established connections survive; later attempts are refused.
			// Lanes arrive where the main connection did.
			if !keepListening || l != ln {
				l.Close()
			}
		}
	}()

	go func() {
		rec, err := ex.Await(ctx, ticket.Join, pollEvery)
		if err != nil {
			return
		}
		cfg.Log.Debug("peer record", "nat", rec.Peer.NAT.Kind, "addrs", rec.Peer.Addrs, "forwarded", rec.Peer.Forwarded)
		cfg.Progress(Event{Step: StepWait, Done: true, PeerNAT: rec.Peer.NAT.Kind})
		self := self()
		if err := punch.Feasible(self, rec.Peer); err != nil {
			failed <- err
			return
		}
		cfg.Progress(Event{Step: StepPunch})
		prober.AddPeer(self, rec.Peer)
		select {
		case <-time.After(cfg.PunchTimeout + 10*time.Second):
			if !burned.Load() {
				failed <- fmt.Errorf("%w: the peer showed up but no candidate answered (our NAT: %s, peer's: %s)",
					punch.ErrNoPath, nat.Kind, rec.Peer.NAT.Kind)
			}
		case <-ctx.Done():
		}
	}()

	go accept(ln)

	var conn *quic.Conn
	select {
	case a := <-accepted:
		conn = a.conn
		lnMu.Lock()
		ln = a.ln
		lnMu.Unlock()
	case err := <-failed:
		return nil, err
	case err := <-acceptErr:
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w: nobody joined within %s", ErrExpired, ticket.Lifetime)
		}
		return nil, err
	}
	sess.Conn = conn
	remote := addrOf(conn.RemoteAddr())
	mainAddr.Store(&remote)
	cfg.Progress(Event{Step: StepPunch, Done: true, Addr: remote})
	cfg.Progress(Event{Step: StepSecure, Addr: remote})
	actx, acancel := context.WithTimeout(ctx, 10*time.Second)
	defer acancel()
	if sess.Control, err = conn.AcceptStream(actx); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuth, err)
	}
	flags := laneFlags(cfg.Lanes)
	peerFlags, err := authenticate(ctx, conn, sess.Control, keys, ticket.Host, flags, cfg.Confirm, cfg.Prompt)
	defer close(authed) // after lanesAllow is set
	if err != nil {
		conn.CloseWithError(1, "authentication failed")
		return nil, err
	}
	if n := agreedLanes(flags, peerFlags); n > 1 {
		key, err := laneKey(conn, keys)
		if err != nil {
			return nil, err
		}
		sess.maxLanes.Store(int32(n))
		// Lanes live as long as the session, not the ticket.
		lctx, lcancel := context.WithCancel(context.WithoutCancel(ctx))
		sess.stopLanes = func() { lcancel(); ln.Close() }
		keepListening = true
		sess.lanesAllow.Store(true)
		go acceptLanes(lctx, ln, key, sess.lanes)
	} else {
		close(sess.lanes)
	}
	cfg.Progress(Event{Step: StepSecure, Done: true, Addr: remote, RTT: conn.ConnectionStats().SmoothedRTT})
	return sess, nil
}

// Join finds the host of t and connects to it.
func Join(ctx context.Context, cfg Config, t ticket.Ticket) (_ *Session, err error) {
	cfg.defaults()
	keys := t.Keys()
	ex := rendezvous.NewExchange(cfg.Store, keys)
	// Our own record is only needed by the host, and only to punch through
	// its NAT; the connection usually comes first. So it is published while
	// we probe, and the slow part, finding where it goes in the DHT, starts
	// right away. Both stop once Join returns.
	jctx, jcancel := context.WithCancel(ctx)
	defer jcancel()
	prepared := make(chan struct{})
	go func() {
		defer close(prepared)
		if err := ex.Prepare(jctx, ticket.Join); err != nil {
			cfg.Log.Debug("preparing our record", "err", err)
		}
	}()
	// Look the host up while STUN runs: both take a while.
	var host rendezvous.Record
	var hostErr error
	found := make(chan struct{})
	cfg.Progress(Event{Step: StepLookup})
	go func() {
		defer close(found)
		fctx, fcancel := context.WithTimeout(ctx, cfg.FindTimeout)
		defer fcancel()
		host, hostErr = ex.Await(fctx, ticket.Host, pollEvery)
	}()
	sock, nat, fwd, err := start(ctx, &cfg)
	if err != nil {
		<-found
		return nil, err
	}
	sess := &Session{sock: sock, fwd: fwd, Role: ticket.Join, lanes: make(chan *quic.Conn, MaxLanes)}
	defer func() {
		if err != nil {
			sess.Close()
		}
	}()
	<-found
	switch err := hostErr; {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case err != nil:
		cfg.Log.Debug("host record lookup failed", "err", err)
		return nil, ErrNotFound
	case host.Burned:
		return nil, ErrBurned
	case time.Since(host.Created) > ticket.Lifetime:
		return nil, ErrExpired
	}
	cfg.Log.Debug("host record", "nat", host.Peer.NAT.Kind, "addrs", host.Peer.Addrs, "forwarded", host.Peer.Forwarded)
	cfg.Progress(Event{Step: StepLookup, Done: true, PeerNAT: host.Peer.NAT.Kind})

	cfg.Progress(Event{Step: StepAnswer})
	answered := make(chan error, 1)
	go func() {
		<-prepared
		self := sock.LocalPeer(nat, fwd.result(nat))
		cfg.Log.Debug("our candidates", "addrs", self.Addrs, "forwarded", self.Forwarded)
		err := ex.Publish(jctx, ticket.Join, rendezvous.Record{Created: host.Created, Peer: self})
		if err == nil {
			cfg.Progress(Event{Step: StepAnswer, Done: true})
		}
		answered <- err
	}()
	// Behind a symmetric NAT, whether our router forwards a port decides
	// whether a path is possible and whether to predict the host's ports.
	self := punch.Peer{NAT: nat}
	if nat.Kind.IsSymmetric() {
		self.Forwarded = fwd.result(nat)
	}
	if err := punch.Feasible(self, host.Peer); err != nil {
		<-answered // publish anyway, so the host learns why
		return nil, err
	}

	cfg.Progress(Event{Step: StepPunch})
	prober := punch.NewProber(sock, keys, ticket.Join, cfg.Log)
	prober.AddPeer(self, host.Peer)
	pctx, pcancel := context.WithCancel(ctx)
	defer pcancel()
	go prober.Run(pctx)
	// The punch timeout counts from when our record is published, not from
	// the first probe: a host whose NAT must send first can't reach us
	// before then, and publishing may take seconds.
	var addr netip.AddrPort
	tr := sock.Transport // or the birthday socket that found the path
	var expired <-chan time.Time
	var pubErr error
	published := answered // nil once received, so it isn't selected again
	for !addr.IsValid() {
		select {
		case ev := <-prober.Events():
			if ev.Burned {
				return nil, ErrBurned
			}
			addr = ev.Addr
			if ev.Sock != nil {
				tr = ev.Sock.Transport
			}
		case pubErr = <-published:
			published, expired = nil, time.After(cfg.PunchTimeout)
		case <-expired:
			if pubErr != nil { // the host may have needed our record
				return nil, fmt.Errorf("publishing to the DHT: %w", pubErr)
			}
			return nil, fmt.Errorf("%w: no candidate answered within %s (our NAT: %s, peer's: %s)",
				punch.ErrNoPath, cfg.PunchTimeout, nat.Kind, host.Peer.NAT.Kind)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	prober.Stop()
	cfg.Log.Debug("path validated", "addr", addr)
	cfg.Progress(Event{Step: StepPunch, Done: true, Addr: addr})
	cfg.Progress(Event{Step: StepSecure, Addr: addr})

	tlsConf, err := tlsConfig(cfg.KeyLog)
	if err != nil {
		return nil, err
	}
	conn, err := tr.Dial(ctx, net.UDPAddrFromAddrPort(addr), tlsConf, quicConfig())
	if err != nil {
		return nil, fmt.Errorf("QUIC handshake with %s: %w", addr, err)
	}
	sess.Conn = conn
	if sess.Control, err = conn.OpenStreamSync(ctx); err != nil {
		return nil, err
	}
	flags := laneFlags(cfg.Lanes)
	peerFlags, err := authenticate(ctx, conn, sess.Control, keys, ticket.Join, flags, cfg.Confirm, cfg.Prompt)
	if err != nil {
		conn.CloseWithError(1, "authentication failed")
		return nil, err
	}
	if n := agreedLanes(flags, peerFlags); n > 1 {
		key, err := laneKey(conn, keys)
		if err != nil {
			return nil, err
		}
		sess.maxLanes.Store(int32(n))
		lctx, lcancel := context.WithCancel(context.WithoutCancel(ctx))
		sess.stopLanes = lcancel
		go func() {
			got := dialLanes(lctx, tr, addr, tlsConf, key, n, sess.lanes)
			cfg.Log.Debug("lanes", "want", n-1, "got", got)
			close(sess.lanes)
		}()
	} else {
		close(sess.lanes)
	}
	cfg.Progress(Event{Step: StepSecure, Done: true, Addr: addr, RTT: conn.ConnectionStats().SmoothedRTT})
	return sess, nil
}

func addrOf(a net.Addr) netip.AddrPort {
	ua, ok := a.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ap := ua.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

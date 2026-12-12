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

// Config configures either side.
type Config struct {
	STUN         []string
	Store        rendezvous.Store
	Log          *slog.Logger
	Info         func(string, ...any) // user-facing messages (stderr)
	Confirm      bool
	Prompt       Prompter
	KeyLog       io.Writer
	Port         int           // local UDP port, 0 for any
	FindTimeout  time.Duration // joiner: how long to look for the host's record
	PunchTimeout time.Duration // how long probing may take once both records are known
	OnTicket     func(ticket.Ticket)
}

func (c *Config) defaults() {
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	if c.Info == nil {
		c.Info = func(string, ...any) {}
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
	pending sync.WaitGroup // background DHT writes
}

// Close tears down the connection and the socket. It waits briefly for the
// burned marker to reach the DHT.
func (s *Session) Close() error {
	done := make(chan struct{})
	go func() { s.pending.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
	return s.sock.Close()
}

func start(ctx context.Context, cfg *Config) (*punch.Socket, punch.NAT, error) {
	cfg.defaults()
	sock, err := punch.Listen(cfg.Port)
	if err != nil {
		return nil, punch.NAT{}, err
	}
	nat, err := sock.Discover(ctx, cfg.STUN)
	if err != nil {
		sock.Close()
		return nil, punch.NAT{}, err
	}
	cfg.Log.Debug("nat discovered", "kind", nat.Kind, "mapped", nat.Mapped, "delta", nat.Delta, "port", sock.Port())
	return sock, nat, nil
}

// Host creates a ticket, publishes our candidates and waits for the one
// peer that may connect.
func Host(ctx context.Context, cfg Config) (_ *Session, err error) {
	sock, nat, err := start(ctx, &cfg)
	if err != nil {
		return nil, err
	}
	sess := &Session{sock: sock, Role: ticket.Host}
	defer func() {
		if err != nil {
			sess.Close()
		}
	}()

	t := ticket.New()
	keys := t.Keys()
	created := time.Now()
	ex := rendezvous.NewExchange(cfg.Store, keys)
	self := sock.LocalPeer(nat)
	if err := ex.Publish(ctx, ticket.Host, rendezvous.Record{Created: created, Peer: self}); err != nil {
		return nil, fmt.Errorf("publishing to the DHT: %w", err)
	}
	if cfg.OnTicket != nil {
		cfg.OnTicket(t)
	}

	ctx, cancel := context.WithDeadline(ctx, created.Add(ticket.Lifetime))
	defer cancel()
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
	qconf.GetConfigForClient = func(info *quic.ClientInfo) (*quic.Config, error) {
		wctx, wcancel := context.WithTimeout(ctx, time.Second)
		defer wcancel()
		if !prober.WaitValidated(wctx, addrOf(info.RemoteAddr)) || !burned.CompareAndSwap(false, true) {
			return nil, errors.New("refused")
		}
		prober.Burn()
		sess.pending.Go(func() {
			bctx, bcancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer bcancel()
			ex.Publish(bctx, ticket.Host, rendezvous.Record{Created: created, Burned: true, Peer: self})
		})
		return &base, nil
	}
	ln, err := sock.Transport.Listen(tlsConf, qconf)
	if err != nil {
		return nil, err
	}
	defer ln.Close() // established connections survive; later attempts are refused

	failed := make(chan error, 1)
	go func() {
		rec, err := ex.Await(ctx, ticket.Join, time.Second)
		if err != nil {
			return
		}
		cfg.Log.Debug("peer record", "nat", rec.Peer.NAT.Kind, "addrs", rec.Peer.Addrs)
		if err := punch.Feasible(nat.Kind, rec.Peer.NAT.Kind); err != nil {
			failed <- err
			return
		}
		prober.AddPeer(rec.Peer)
		select {
		case <-time.After(cfg.PunchTimeout + 10*time.Second):
			if !burned.Load() {
				failed <- fmt.Errorf("%w: the peer showed up but no candidate answered (our NAT: %s, peer's: %s)",
					punch.ErrNoPath, nat.Kind, rec.Peer.NAT.Kind)
			}
		case <-ctx.Done():
		}
	}()

	accepted := make(chan *quic.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept(ctx)
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- c
	}()

	var conn *quic.Conn
	select {
	case conn = <-accepted:
	case err := <-failed:
		return nil, err
	case err := <-acceptErr:
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w: nobody joined within %s", ErrExpired, ticket.Lifetime)
		}
		return nil, err
	}
	sess.Conn = conn
	actx, acancel := context.WithTimeout(ctx, 10*time.Second)
	defer acancel()
	if sess.Control, err = conn.AcceptStream(actx); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuth, err)
	}
	if err := authenticate(ctx, conn, sess.Control, keys, ticket.Host, cfg.Confirm, cfg.Prompt, cfg.Info); err != nil {
		conn.CloseWithError(1, "authentication failed")
		return nil, err
	}
	return sess, nil
}

// Join finds the host of t and connects to it.
func Join(ctx context.Context, cfg Config, t ticket.Ticket) (_ *Session, err error) {
	cfg.defaults()
	keys := t.Keys()
	ex := rendezvous.NewExchange(cfg.Store, keys)
	// Look the host up while STUN runs: both take a while.
	var host rendezvous.Record
	var hostErr error
	found := make(chan struct{})
	go func() {
		defer close(found)
		fctx, fcancel := context.WithTimeout(ctx, cfg.FindTimeout)
		defer fcancel()
		host, hostErr = ex.Await(fctx, ticket.Host, time.Second)
	}()
	sock, nat, err := start(ctx, &cfg)
	if err != nil {
		<-found
		return nil, err
	}
	sess := &Session{sock: sock, Role: ticket.Join}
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
	cfg.Log.Debug("host record", "nat", host.Peer.NAT.Kind, "addrs", host.Peer.Addrs)

	// Publish even when punching is hopeless, so the host learns why.
	if err := ex.Publish(ctx, ticket.Join, rendezvous.Record{Created: host.Created, Peer: sock.LocalPeer(nat)}); err != nil {
		return nil, fmt.Errorf("publishing to the DHT: %w", err)
	}
	if err := punch.Feasible(nat.Kind, host.Peer.NAT.Kind); err != nil {
		return nil, err
	}

	prober := punch.NewProber(sock, keys, ticket.Join, cfg.Log)
	prober.AddPeer(host.Peer)
	pctx, pcancel := context.WithTimeout(ctx, cfg.PunchTimeout)
	defer pcancel()
	go prober.Run(pctx)
	var addr netip.AddrPort
	select {
	case ev := <-prober.Events():
		if ev.Burned {
			return nil, ErrBurned
		}
		addr = ev.Addr
	case <-pctx.Done():
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: no candidate answered within %s (our NAT: %s, peer's: %s)",
			punch.ErrNoPath, cfg.PunchTimeout, nat.Kind, host.Peer.NAT.Kind)
	}
	prober.Stop()
	cfg.Log.Debug("path validated", "addr", addr)

	tlsConf, err := tlsConfig(cfg.KeyLog)
	if err != nil {
		return nil, err
	}
	conn, err := sock.Transport.Dial(ctx, net.UDPAddrFromAddrPort(addr), tlsConf, quicConfig())
	if err != nil {
		return nil, fmt.Errorf("QUIC handshake with %s: %w", addr, err)
	}
	sess.Conn = conn
	if sess.Control, err = conn.OpenStreamSync(ctx); err != nil {
		return nil, err
	}
	if err := authenticate(ctx, conn, sess.Control, keys, ticket.Join, cfg.Confirm, cfg.Prompt, cfg.Info); err != nil {
		conn.CloseWithError(1, "authentication failed")
		return nil, err
	}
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

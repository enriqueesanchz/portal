package connect

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/enriqueesanchz/portal/internal/punch"
	"github.com/enriqueesanchz/portal/internal/rendezvous"
	"github.com/enriqueesanchz/portal/internal/ticket"
)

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
		if err := <-answered; err != nil { // publish anyway, so the host learns why
			cfg.Log.Debug("publishing our record", "err", err)
		}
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
	key, lctx, err := sess.agreeLanes(ctx, keys, flags, peerFlags)
	if err != nil {
		return nil, err
	}
	if key != nil {
		n := int(sess.maxLanes.Load())
		go func() {
			got := dialLanes(lctx, tr, addr, tlsConf, key, n, sess.lanes)
			cfg.Log.Debug("lanes", "want", n-1, "got", got)
			close(sess.lanes)
		}()
	}
	cfg.Progress(Event{Step: StepSecure, Done: true, Addr: addr, RTT: conn.ConnectionStats().SmoothedRTT})
	return sess, nil
}

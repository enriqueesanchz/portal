package connect

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/enriqueesanchz/portal/internal/punch"
	"github.com/enriqueesanchz/portal/internal/rendezvous"
	"github.com/enriqueesanchz/portal/internal/ticket"
)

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
			if err := ex.Prepare(ctx, ticket.Host); err != nil {
				cfg.Log.Debug("preparing our record", "err", err) // Publish retries
			}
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
		// Nobody else may connect now, so if this handshake never
		// completes (the peer gave up, or the path drops large packets),
		// fail instead of waiting for the ticket to expire. A completed
		// one has been accepted long before.
		time.AfterFunc(3*handshakeTimeout, func() {
			select {
			case failed <- errors.New("the peer's connection attempt did not complete; the ticket is used up, make a new one"):
			default:
			}
		})
		sess.pending.Go(func() {
			bctx, bcancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer bcancel()
			if err := ex.Publish(bctx, ticket.Host, rendezvous.Record{Created: created, Burned: true, Peer: self()}); err != nil {
				cfg.Log.Debug("publishing the burned marker", "err", err)
			}
		})
		return &base, nil
	}
	lns := newListeners(ctx, tlsConf, qconf)
	if err := lns.listen(sock); err != nil {
		return nil, err
	}
	prober.OnPromote(func(s *punch.Socket) {
		if err := lns.listen(s); err != nil {
			cfg.Log.Debug("listening on the birthday socket", "err", err)
		}
	})
	// Established connections survive closing their listener; later
	// attempts are refused. Lanes arrive where the main connection did,
	// so that listener stays open if there are lanes.
	var lanesOn *quic.Listener
	defer func() { lns.closeExcept(lanesOn) }()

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

	var conn *quic.Conn
	var ln *quic.Listener
	select {
	case a := <-lns.accepted:
		conn, ln = a.conn, a.ln
	case err := <-failed:
		return nil, err
	case err := <-lns.errs:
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
	actx, acancel := context.WithTimeout(ctx, handshakeTimeout)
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
	key, lctx, err := sess.agreeLanes(ctx, keys, flags, peerFlags)
	if err != nil {
		return nil, err
	}
	if key != nil {
		stop := sess.stopLanes
		sess.stopLanes = func() { stop(); ln.Close() }
		lanesOn = ln
		sess.lanesAllow.Store(true)
		go acceptLanes(lctx, ln, key, sess.lanes)
	}
	cfg.Progress(Event{Step: StepSecure, Done: true, Addr: remote, RTT: conn.ConnectionStats().SmoothedRTT})
	return sess, nil
}

// listeners accepts the peer's handshake on our socket, and on the birthday
// socket the peer reached if there is one (see punch/birthday.go).
type listeners struct {
	ctx      context.Context
	tls      *tls.Config
	conf     *quic.Config
	accepted chan accepted
	errs     chan error

	mu  sync.Mutex
	all []*quic.Listener
}

type accepted struct {
	conn *quic.Conn
	ln   *quic.Listener
}

func newListeners(ctx context.Context, tlsConf *tls.Config, conf *quic.Config) *listeners {
	// Buffered for the two sockets, so neither accept goroutine blocks.
	return &listeners{ctx: ctx, tls: tlsConf, conf: conf, accepted: make(chan accepted, 2), errs: make(chan error, 2)}
}

// listen starts accepting on s.
func (l *listeners) listen(s *punch.Socket) error {
	ln, err := s.Transport.Listen(l.tls, l.conf)
	if err != nil {
		return err
	}
	l.mu.Lock()
	l.all = append(l.all, ln)
	l.mu.Unlock()
	go func() {
		c, err := ln.Accept(l.ctx)
		if err != nil {
			l.errs <- err
			return
		}
		l.accepted <- accepted{c, ln}
	}()
	return nil
}

// closeExcept closes every listener but keep, which may be nil.
func (l *listeners) closeExcept(keep *quic.Listener) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, ln := range l.all {
		if ln != keep {
			ln.Close()
		}
	}
}

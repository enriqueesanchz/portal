package connect

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/enriqueesanchz/portal/internal/ticket"
)

// Lanes are extra QUIC connections to the same peer, over the same socket
// and punched path: QUIC tells connections apart by connection ID, so they
// need no probing of their own. Each has its own congestion controller, so
// a lost packet slows one lane instead of the whole transfer, and each runs
// on its own goroutine, so they spread over cores. See DESIGN.md.

// MaxLanes bounds the connections per session, the main one included.
const MaxLanes = 16

const (
	laneShift   = 4 // the hello's top 4 bits carry our lane count minus one
	laneTimeout = 5 * time.Second
)

// laneFlags advertises n lanes in the hello's flags.
func laneFlags(n int) byte {
	return byte(min(max(n, 1), MaxLanes)-1) << laneShift
}

// agreeLanes settles how many connections the session uses, once the main
// one is authenticated. With more than one, it returns the key lanes
// authenticate with and the context they live in: the session's, not the
// ticket's, so it ends with stopLanes. Otherwise key is nil and Lanes is
// closed.
func (s *Session) agreeLanes(ctx context.Context, keys ticket.Keys, ours, peers byte) (key []byte, lctx context.Context, err error) {
	n := agreedLanes(ours, peers)
	if n <= 1 {
		close(s.lanes)
		return nil, nil, nil
	}
	if key, err = laneKey(s.Conn, keys); err != nil {
		return nil, nil, err
	}
	s.maxLanes.Store(int32(n))
	lctx, s.stopLanes = context.WithCancel(context.WithoutCancel(ctx))
	return key, lctx, nil
}

// agreedLanes is how many connections both sides accept.
func agreedLanes(ours, peers byte) int {
	return int(min(ours>>laneShift, peers>>laneShift)) + 1
}

// laneKey authenticates lanes: it needs the ticket and the main connection's
// TLS exporter, so only the peer we already authenticated can add lanes.
func laneKey(conn *quic.Conn, keys ticket.Keys) ([]byte, error) {
	state := conn.ConnectionState().TLS
	ekm, err := state.ExportKeyingMaterial(exporter, nil, 32)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, keys.Auth[:])
	m.Write([]byte("portal/v1/lanes"))
	m.Write(ekm)
	return m.Sum(nil), nil
}

// authenticateLane is authenticate for a lane: both sides prove they hold
// the lane key, bound to this lane's own TLS session.
func authenticateLane(ctx context.Context, conn *quic.Conn, s *quic.Stream, key []byte, role ticket.Role) error {
	state := conn.ConnectionState().TLS
	ekm, err := state.ExportKeyingMaterial(exporter, nil, 32)
	if err != nil {
		return err
	}
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(laneTimeout)
	}
	s.SetDeadline(dl)
	defer s.SetDeadline(time.Time{})
	if _, err := s.Write(laneHello(key, role, ekm)); err != nil {
		return err
	}
	var peer [helloLen]byte
	if _, err := io.ReadFull(s, peer[:]); err != nil {
		return err
	}
	if !hmac.Equal(peer[:], laneHello(key, role.Peer(), ekm)) {
		return ErrAuth
	}
	return nil
}

func laneHello(key []byte, role ticket.Role, ekm []byte) []byte {
	b := []byte{'L', 'A', 'N', 'E', byte(role), 0}
	m := hmac.New(sha256.New, key)
	m.Write(b)
	m.Write(ekm)
	return m.Sum(b)
}

// dialLanes opens up to n-1 lanes to addr and sends each to out as soon as
// it is authenticated; out must have room for them. Lanes that fail are
// left out: fewer lanes only cost speed. It returns how many it opened.
func dialLanes(ctx context.Context, tr *quic.Transport, addr netip.AddrPort, tlsConf *tls.Config, key []byte, n int, out chan<- *quic.Conn) int {
	ctx, cancel := context.WithTimeout(ctx, laneTimeout)
	defer cancel()
	var (
		mu  sync.Mutex
		got int
		wg  sync.WaitGroup
	)
	for range min(n, MaxLanes) - 1 {
		wg.Go(func() {
			conn, err := tr.Dial(ctx, net.UDPAddrFromAddrPort(addr), tlsConf, quicConfig())
			if err != nil {
				return
			}
			s, err := conn.OpenStreamSync(ctx)
			if err == nil {
				err = authenticateLane(ctx, conn, s, key, ticket.Join)
			}
			if err != nil {
				conn.CloseWithError(1, "lane failed")
				return
			}
			s.Close()
			mu.Lock()
			defer mu.Unlock()
			if ctx.Err() != nil { // too late: the session is closing, or laneTimeout passed
				conn.CloseWithError(0, "")
				return
			}
			got++
			out <- conn
		})
	}
	wg.Wait()
	return got
}

// acceptLanes authenticates the lanes the joiner dials and passes them on.
// The listener only lets them through from the main connection's address.
func acceptLanes(ctx context.Context, ln *quic.Listener, key []byte, out chan<- *quic.Conn) {
	for {
		conn, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		go func() {
			actx, cancel := context.WithTimeout(ctx, laneTimeout)
			defer cancel()
			s, err := conn.AcceptStream(actx)
			if err == nil {
				err = authenticateLane(actx, conn, s, key, ticket.Host)
			}
			if err != nil {
				conn.CloseWithError(1, "lane failed")
				return
			}
			s.Close()
			select {
			case out <- conn:
			case <-ctx.Done():
				conn.CloseWithError(0, "")
			}
		}()
	}
}

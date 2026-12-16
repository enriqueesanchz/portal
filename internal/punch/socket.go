// Package punch finds a direct UDP path between two peers: it learns the
// local NAT's behaviour with STUN, then probes every candidate address of
// the peer at once until one works in both directions.
//
// STUN, probes and QUIC all share one UDP socket, because a NAT mapping
// belongs to a socket: the address STUN learns and the hole the probes open
// are only useful if QUIC later sends from that same socket. (The birthday
// attack ends on another socket, which then takes over that role.)
//
// Files, in the order a session uses them:
//
//	socket.go    the shared socket: STUN, probes and QUIC on one port
//	nat.go       STUN discovery and NAT classification
//	nat64.go     reaching IPv4 peers from IPv6-only networks
//	peer.go      the candidates a side publishes
//	strategy.go  what a pair of NATs needs beyond candidates (Choose)
//	probe.go     authenticated probing and path validation (Prober)
//	spray.go     strategies that probe guessed ports
//	birthday.go  the hard side of the birthday attack: many sockets
package punch

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/enriqueesanchz/portal/internal/stun"
)

// socketBuffer is the kernel buffer size requested for the socket; QUIC
// throughput suffers with the small Linux defaults.
const socketBuffer = 8 << 20

// Socket is a UDP socket shared by STUN, probes and QUIC. quic-go owns the
// reads; packets that are not QUIC are handed back to us and demultiplexed
// here.
type Socket struct {
	Transport *quic.Transport
	conn      *net.UDPConn
	nat64     netip.Prefix // set by Discover on IPv6-only networks with NAT64

	mu       sync.Mutex
	stunWait map[stun.TxID]chan netip.AddrPort
	children []*Socket // adopted birthday sockets
	probe    atomic.Pointer[func([]byte, netip.AddrPort)]

	cancel context.CancelFunc
	done   chan struct{}
}

// Listen opens the shared socket on port (0 picks one).
func Listen(port int) (*Socket, error) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: port})
	if err != nil {
		return nil, err
	}
	return newSocket(conn), nil
}

func newSocket(conn *net.UDPConn) *Socket {
	conn.SetReadBuffer(socketBuffer)
	conn.SetWriteBuffer(socketBuffer)
	ctx, cancel := context.WithCancel(context.Background())
	s := &Socket{
		Transport: &quic.Transport{Conn: conn},
		conn:      conn,
		stunWait:  map[stun.TxID]chan netip.AddrPort{},
		cancel:    cancel,
		done:      make(chan struct{}),
	}
	go s.demux(ctx)
	return s
}

// adopt turns one of the birthday sockets into a full Socket, closed along
// with s. Its own reader must have stopped: QUIC reads from it from now on.
func (s *Socket) adopt(conn *net.UDPConn) *Socket {
	c := newSocket(conn)
	c.nat64 = s.nat64
	s.mu.Lock()
	s.children = append(s.children, c)
	s.mu.Unlock()
	return c
}

// Port returns the local UDP port.
func (s *Socket) Port() uint16 { return uint16(s.conn.LocalAddr().(*net.UDPAddr).Port) }

// Close closes the transport and every QUIC connection on it, adopted
// sockets included.
func (s *Socket) Close() error {
	s.mu.Lock()
	children := s.children
	s.mu.Unlock()
	for _, c := range children {
		c.Close()
	}
	s.cancel()
	err := s.Transport.Close()
	<-s.done
	// quic-go only closes sockets it created itself.
	if cerr := s.conn.Close(); err == nil {
		err = cerr
	}
	return err
}

// WriteTo sends a raw (non-QUIC) datagram.
func (s *Socket) WriteTo(b []byte, to netip.AddrPort) error {
	_, err := s.Transport.WriteTo(b, net.UDPAddrFromAddrPort(to))
	return err
}

func (s *Socket) setProbeHandler(h func([]byte, netip.AddrPort)) { s.probe.Store(&h) }

func (s *Socket) demux(ctx context.Context) {
	defer close(s.done)
	buf := make([]byte, 1500)
	for {
		n, from, err := s.Transport.ReadNonQUICPacket(ctx, buf)
		if err != nil {
			return
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		ap := ua.AddrPort()
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		b := buf[:n]
		if stun.IsMessage(b) {
			if id, mapped, err := stun.ParseResponse(b); err == nil {
				s.mu.Lock()
				if ch := s.stunWait[id]; ch != nil {
					select {
					case ch <- mapped:
					default:
					}
				}
				s.mu.Unlock()
			}
		} else if h := s.probe.Load(); h != nil {
			(*h)(b, ap)
		}
	}
}

var errSTUNTimeout = errors.New("stun: no response")

// stunQuery asks one server for our mapped address. The first request
// leaves before it returns, so the order of calls is the order on the
// wire; the returned wait retransmits it as RFC 8489 suggests (doubling
// intervals) until the answer comes or ctx expires.
func (s *Socket) stunQuery(server netip.AddrPort) (wait func(context.Context) (netip.AddrPort, error)) {
	id, req := stun.Request()
	ch := make(chan netip.AddrPort, 1)
	s.mu.Lock()
	s.stunWait[id] = ch
	s.mu.Unlock()
	sendErr := s.WriteTo(req, server)
	return func(ctx context.Context) (netip.AddrPort, error) {
		defer func() {
			s.mu.Lock()
			delete(s.stunWait, id)
			s.mu.Unlock()
		}()
		if sendErr != nil {
			return netip.AddrPort{}, sendErr
		}
		every := 100 * time.Millisecond
		for {
			t := time.NewTimer(every)
			select {
			case m := <-ch:
				t.Stop()
				return m, nil
			case <-ctx.Done():
				t.Stop()
				return netip.AddrPort{}, errSTUNTimeout
			case <-t.C:
				every *= 2
				if err := s.WriteTo(req, server); err != nil {
					return netip.AddrPort{}, err
				}
			}
		}
	}
}

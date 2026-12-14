package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// Target is a service reachable from one side: "tcp/localhost:22".
type Target struct {
	UDP  bool
	Addr string // host:port
}

func (t Target) String() string {
	if t.UDP {
		return "udp/" + t.Addr
	}
	return "tcp/" + t.Addr
}

// Forward is a local listener whose traffic goes to Target on the peer.
type Forward struct {
	Listen string // 127.0.0.1:port
	Target Target
}

func splitProto(s string) (udp bool, rest string) {
	if r, ok := strings.CutPrefix(s, "udp:"); ok {
		return true, r
	}
	r, _ := strings.CutPrefix(s, "tcp:")
	return false, r
}

// normalizeTarget accepts PORT or HOST:PORT; a bare port means localhost.
func normalizeTarget(s string) (string, error) {
	if p, err := strconv.ParseUint(s, 10, 16); err == nil && p > 0 {
		return "localhost:" + s, nil
	}
	host, port, err := net.SplitHostPort(s)
	if p, perr := strconv.ParseUint(port, 10, 16); err != nil || perr != nil || p == 0 || host == "" {
		return "", fmt.Errorf("invalid target %q: want PORT or HOST:PORT", s)
	}
	return s, nil
}

// ParseExpose parses -x [udp:]TARGET.
func ParseExpose(s string) (Target, error) {
	udp, rest := splitProto(s)
	addr, err := normalizeTarget(rest)
	return Target{UDP: udp, Addr: addr}, err
}

// ParseForward parses -L [udp:]LPORT:TARGET.
func ParseForward(s string) (Forward, error) {
	udp, rest := splitProto(s)
	lport, target, ok := strings.Cut(rest, ":")
	if p, err := strconv.ParseUint(lport, 10, 16); !ok || err != nil || p == 0 {
		return Forward{}, fmt.Errorf("invalid forward %q: want [udp:]LPORT:TARGET", s)
	}
	addr, err := normalizeTarget(target)
	return Forward{Listen: "127.0.0.1:" + lport, Target: Target{UDP: udp, Addr: addr}}, err
}

func (t *tunnel) exposed(target Target) bool { return slices.Contains(t.opts.Expose, target) }

func (t *tunnel) listen(ctx context.Context, f Forward) error {
	if f.Target.UDP {
		pc, err := net.ListenPacket("udp", f.Listen)
		if err != nil {
			return err
		}
		context.AfterFunc(ctx, func() { pc.Close() })
		go t.udp.serveLocal(pc.(*net.UDPConn), f.Target)
		return nil
	}
	ln, err := net.Listen("tcp", f.Listen)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go t.forwardTCP(ctx, c.(*net.TCPConn), f.Target)
		}
	}()
	return nil
}

func (t *tunnel) forwardTCP(ctx context.Context, c *net.TCPConn, target Target) {
	s, err := t.pick().OpenStreamSync(ctx)
	if err != nil {
		c.Close()
		return
	}
	hdr := append([]byte{streamTCP, byte(len(target.Addr))}, target.Addr...)
	if _, err := s.Write(hdr); err != nil {
		c.Close()
		return
	}
	err = splice(c, s)
	var se *quic.StreamError
	if errors.As(err, &se) && se.Remote {
		switch se.ErrorCode {
		case codeForbidden:
			t.opts.Warn("peer refused %s: not exposed there (peer needs -x)", target)
		case codeDialFailed:
			t.opts.Warn("peer could not connect to %s", target)
		}
	}
}

func (t *tunnel) serveTCP(s *quic.Stream) {
	var n [1]byte
	if _, err := io.ReadFull(s, n[:]); err != nil {
		return
	}
	addr := make([]byte, n[0])
	if _, err := io.ReadFull(s, addr); err != nil {
		return
	}
	target := Target{Addr: string(addr)}
	if !t.exposed(target) {
		t.opts.Warn("peer asked for %s, which is not exposed (-x)", target)
		s.CancelRead(codeForbidden)
		s.CancelWrite(codeForbidden)
		return
	}
	c, err := net.DialTimeout("tcp", target.Addr, 5*time.Second)
	if err != nil {
		t.opts.Warn("connecting to %s: %v", target, err)
		s.CancelRead(codeDialFailed)
		s.CancelWrite(codeDialFailed)
		return
	}
	_ = splice(c.(*net.TCPConn), s) // failures reset both sides already
}

// splice copies both ways, propagating half-closes (FIN) and resets.
func splice(c *net.TCPConn, s *quic.Stream) error {
	errc := make(chan error, 1)
	go func() {
		_, err := copyBuffered(s, onlyReader{c})
		if err != nil {
			s.CancelWrite(codeDialFailed)
		} else {
			s.Close()
		}
		errc <- err
	}()
	_, err := copyBuffered(onlyWriter{c}, s)
	if err != nil {
		c.SetLinger(0) // reset, so the local client sees the failure
		c.Close()
		s.CancelRead(codeDialFailed)
	} else {
		c.CloseWrite()
	}
	if err2 := <-errc; err == nil {
		err = err2
	}
	c.Close()
	return err
}

// UDP flows: each local client address (or each flow opened by the peer)
// gets a flow ID, announced on the control stream; datagrams then carry
// only uvarint(id) + payload. IDs are odd for the host and even for the
// joiner, so both sides can open flows without coordination.
const (
	flowIdle     = 2 * time.Minute
	maxPending   = 16 // datagrams buffered per flow before its announcement
	oversizeWarn = 5
)

type udpFlow struct {
	local  *net.UDPConn   // our listener, when we opened the flow
	client netip.AddrPort // the local client to answer
	remote *net.UDPConn   // our socket to the exposed service
	last   time.Time
}

type udpTable struct {
	t        *tunnel
	mu       sync.Mutex
	next     uint32
	flows    map[uint32]*udpFlow
	pending  map[uint32][][]byte
	warnings int
}

func (u *udpTable) init(t *tunnel) {
	u.t, u.flows, u.pending = t, map[uint32]*udpFlow{}, map[uint32][][]byte{}
	u.next = 2
	if t.host {
		u.next = 1
	}
}

func (u *udpTable) send(id uint32, payload []byte) {
	b := binary.AppendUvarint(make([]byte, 0, len(payload)+5), uint64(id))
	err := u.t.conn.SendDatagram(append(b, payload...))
	var tooLarge *quic.DatagramTooLargeError
	if errors.As(err, &tooLarge) {
		u.mu.Lock()
		u.warnings++
		warn := u.warnings <= oversizeWarn
		u.mu.Unlock()
		if warn {
			u.t.opts.Warn("dropped a %d-byte UDP datagram: the path allows %d bytes for now",
				len(payload), tooLarge.MaxDatagramPayloadSize-int64(len(b)))
		}
	}
}

// serveLocal reads from a -L udp listener.
func (u *udpTable) serveLocal(pc *net.UDPConn, target Target) {
	ids := map[netip.AddrPort]uint32{}
	buf := make([]byte, 65536)
	for {
		n, from, err := pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		u.mu.Lock()
		id, ok := ids[from]
		if f := u.flows[id]; !ok || f == nil {
			id = u.next
			u.next += 2
			ids[from] = id
			u.flows[id] = &udpFlow{local: pc, client: from}
			ok = false
		}
		u.flows[id].last = time.Now()
		u.mu.Unlock()
		if !ok {
			u.t.sendControl(ctlUDPOpen, append(binary.BigEndian.AppendUint32(nil, id), target.Addr...))
		}
		u.send(id, buf[:n])
	}
}

// open handles the peer's announcement of a flow towards one of our targets.
func (u *udpTable) open(id uint32, addr string) {
	target := Target{UDP: true, Addr: addr}
	if !u.t.exposed(target) {
		u.t.opts.Warn("peer asked for %s, which is not exposed (-x)", target)
		u.t.sendControl(ctlUDPRefused, binary.BigEndian.AppendUint32(nil, id))
		return
	}
	raddr, err := net.ResolveUDPAddr("udp", addr)
	var c *net.UDPConn
	if err == nil {
		c, err = net.DialUDP("udp", nil, raddr)
	}
	if err != nil {
		u.t.opts.Warn("connecting to %s: %v", target, err)
		return
	}
	u.mu.Lock()
	u.flows[id] = &udpFlow{remote: c, last: time.Now()}
	queued := u.pending[id]
	delete(u.pending, id)
	u.mu.Unlock()
	for _, p := range queued {
		_, _ = c.Write(p) // a datagram: dropping it is what UDP does
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			u.touch(id)
			u.send(id, buf[:n])
		}
	}()
}

func (u *udpTable) refused(id uint32) {
	u.mu.Lock()
	f := u.flows[id]
	delete(u.flows, id)
	u.mu.Unlock()
	if f != nil {
		u.t.opts.Warn("peer refused a UDP flow: target not exposed there (peer needs -x)")
	}
}

func (u *udpTable) touch(id uint32) {
	u.mu.Lock()
	if f := u.flows[id]; f != nil {
		f.last = time.Now()
	}
	u.mu.Unlock()
}

// receive dispatches incoming datagrams and expires idle flows.
func (u *udpTable) receive(ctx context.Context) {
	go func() {
		tk := time.NewTicker(flowIdle / 4)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				u.expire(time.Time{})
				return
			case now := <-tk.C:
				u.expire(now.Add(-flowIdle))
			}
		}
	}()
	for {
		d, err := u.t.conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		id, n := binary.Uvarint(d)
		if n <= 0 {
			continue
		}
		payload := d[n:]
		u.mu.Lock()
		f := u.flows[uint32(id)]
		if f == nil && len(u.pending[uint32(id)]) < maxPending {
			// The datagram overtook its flow's announcement.
			u.pending[uint32(id)] = append(u.pending[uint32(id)], payload)
		}
		if f != nil {
			f.last = time.Now()
		}
		u.mu.Unlock()
		switch {
		case f == nil:
		case f.remote != nil:
			_, _ = f.remote.Write(payload) // a datagram, as above
		default:
			f.local.WriteToUDPAddrPort(payload, f.client)
		}
	}
}

// expire closes flows idle since before cutoff (all of them for zero).
func (u *udpTable) expire(cutoff time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for id, f := range u.flows {
		if cutoff.IsZero() || f.last.Before(cutoff) {
			if f.remote != nil {
				f.remote.Close()
			}
			delete(u.flows, id)
		}
	}
	clear(u.pending)
}

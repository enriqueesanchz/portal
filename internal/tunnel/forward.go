package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

	ln net.Listener // TCP, once bound
	pc *net.UDPConn // UDP, once bound
}

// Bind opens the local port now rather than when the tunnel starts, so a
// port that is taken fails before the ticket is used, and the port is
// ready as soon as the peer is connected.
func (f *Forward) Bind() error {
	if f.ln != nil || f.pc != nil {
		return nil
	}
	if f.Target.UDP {
		pc, err := net.ListenPacket("udp", f.Listen)
		if err != nil {
			return err
		}
		f.pc = pc.(*net.UDPConn)
		return nil
	}
	ln, err := net.Listen("tcp", f.Listen)
	if err != nil {
		return err
	}
	f.ln = ln
	return nil
}

// Addr returns the bound local address, or nil before Bind.
func (f *Forward) Addr() net.Addr {
	switch {
	case f.ln != nil:
		return f.ln.Addr()
	case f.pc != nil:
		return f.pc.LocalAddr()
	}
	return nil
}

// Close closes the local port, if bound. Run closes it once the tunnel ends.
func (f *Forward) Close() {
	if f.ln != nil {
		f.ln.Close()
	}
	if f.pc != nil {
		f.pc.Close()
	}
}

func splitProto(s string) (udp bool, rest string) {
	if r, ok := strings.CutPrefix(s, "udp:"); ok {
		return true, r
	}
	r, _ := strings.CutPrefix(s, "tcp:")
	return false, r
}

// maxTargetLen fits the target's one-byte length in a TCP stream header.
const maxTargetLen = 255

// normalizeTarget accepts PORT or HOST:PORT; a bare port means localhost.
func normalizeTarget(s string) (string, error) {
	if p, err := strconv.ParseUint(s, 10, 16); err == nil && p > 0 {
		return "localhost:" + s, nil
	}
	host, port, err := net.SplitHostPort(s)
	if p, perr := strconv.ParseUint(port, 10, 16); err != nil || perr != nil || p == 0 || host == "" {
		return "", fmt.Errorf("invalid target %q: want PORT or HOST:PORT", s)
	}
	if len(s) > maxTargetLen {
		return "", fmt.Errorf("invalid target %q: longer than %d bytes", s, maxTargetLen)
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
	if err := f.Bind(); err != nil {
		return err
	}
	context.AfterFunc(ctx, f.Close)
	if f.Target.UDP {
		go t.udp.serveLocal(f.pc, f.Target)
		return nil
	}
	go func() {
		for {
			c, err := f.ln.Accept()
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
			s.CancelWrite(codeReset)
		} else {
			s.Close()
		}
		errc <- err
	}()
	_, err := copyBuffered(onlyWriter{c}, s)
	if err != nil {
		c.SetLinger(0) // reset, so the local client sees the failure
		c.Close()
		s.CancelRead(codeReset)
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
// only uvarint(id<<1) + payload. IDs are odd for the host and even for the
// joiner, so both sides can open flows without coordination.
//
// A datagram larger than a QUIC datagram can be right now (~1.2 KB until
// path MTU discovery raises it, which takes seconds on long or lossy
// paths, and for good on paths with a small MTU) is split: each fragment
// carries uvarint(id<<1|1), a message number, its index and the count. The
// receiver delivers the datagram once every fragment is in; if one is lost
// the datagram is, as with IP fragmentation.
const (
	flowIdle   = 2 * time.Minute
	maxPending = 16 // datagrams buffered per flow before its announcement
	fragHeader = 4  // message number (2 bytes), index, count
	maxPartial = 64 // datagrams being reassembled at once
	partialAge = 2 * time.Second
)

var now = time.Now // fragment ages; tests fake it

type udpFlow struct {
	local  *net.UDPConn   // our listener, when we opened the flow
	client netip.AddrPort // the local client to answer
	remote *net.UDPConn   // our socket to the exposed service
	last   time.Time
}

type udpTable struct {
	t       *tunnel
	mu      sync.Mutex
	next    uint32
	flows   map[uint32]*udpFlow
	pending map[uint32][][]byte
	msg     atomic.Uint32 // fragmented datagrams sent, numbering them
	partial map[partKey]*partial
	lastMsg int64 // highest extended message number received
}

type partKey struct {
	id  uint32
	msg int64 // the 16-bit message number, extended
}

type partial struct {
	frags [][]byte
	have  int
	since time.Time
}

func (u *udpTable) init(t *tunnel) {
	u.t, u.flows, u.pending = t, map[uint32]*udpFlow{}, map[uint32][][]byte{}
	u.partial = map[partKey]*partial{}
	u.next = 2
	if t.host {
		u.next = 1
	}
}

func (u *udpTable) send(id uint32, payload []byte) {
	b := binary.AppendUvarint(make([]byte, 0, len(payload)+5), uint64(id)<<1)
	err := u.t.conn.SendDatagram(append(b, payload...))
	var tooLarge *quic.DatagramTooLargeError
	if !errors.As(err, &tooLarge) {
		return // sent, or lost as UDP may be
	}
	for _, frag := range fragment(id, uint16(u.msg.Add(1)), payload, int(tooLarge.MaxDatagramPayloadSize)) {
		_ = u.t.conn.SendDatagram(frag)
	}
}

// fragment splits payload into datagrams of at most limit bytes, or none
// if it can't (QUIC allows ≥1.1 KB and a UDP datagram is <64 KB, so it can).
func fragment(id uint32, msg uint16, payload []byte, limit int) [][]byte {
	head := binary.AppendUvarint(nil, uint64(id)<<1|1)
	room := limit - len(head) - fragHeader
	if room <= 0 || len(payload) > 255*room {
		return nil
	}
	count := max(1, (len(payload)+room-1)/room)
	out := make([][]byte, count)
	for i := range count {
		part := payload[i*room : min(len(payload), (i+1)*room)]
		b := append(make([]byte, 0, len(head)+fragHeader+len(part)), head...)
		b = append(b, byte(msg>>8), byte(msg), byte(i), byte(count))
		out[i] = append(b, part...)
	}
	return out
}

// decode returns a received datagram's flow and payload, or a nil payload
// if it is malformed or a fragment of one not yet complete.
func (u *udpTable) decode(d []byte) (uint32, []byte) {
	key, n := binary.Uvarint(d)
	if n <= 0 || key>>1 > math.MaxUint32 {
		return 0, nil
	}
	id, payload := uint32(key>>1), d[n:]
	if key&1 == 1 {
		payload = u.reassemble(id, payload)
	}
	return id, payload
}

// reassemble adds a fragment; it returns the datagram once complete.
func (u *udpTable) reassemble(id uint32, d []byte) []byte {
	if len(d) < fragHeader {
		return nil
	}
	i, count := int(d[2]), int(d[3])
	if count == 0 || i >= count {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	// Message numbers wrap every 65536 fragmented datagrams; taking each
	// as the one closest to the highest seen keeps a fragment left from a
	// previous round from being joined with a new datagram's.
	m := binary.BigEndian.Uint16(d)
	key := partKey{id, u.lastMsg + int64(int16(m-uint16(u.lastMsg)))}
	u.lastMsg = max(u.lastMsg, key.msg)
	p := u.partial[key]
	if p == nil || len(p.frags) != count || now().Sub(p.since) > partialAge {
		if len(u.partial) >= maxPartial {
			u.dropOldest()
		}
		p = &partial{frags: make([][]byte, count), since: now()}
		u.partial[key] = p
	}
	if p.frags[i] == nil {
		p.frags[i] = d[fragHeader:]
		p.have++
	}
	if p.have < count {
		return nil
	}
	delete(u.partial, key)
	return bytes.Join(p.frags, nil)
}

// dropOldest forgets the partial datagram waiting longest, and any older
// than partialAge (their fragments are lost). u.mu is held.
func (u *udpTable) dropOldest() {
	var oldest partKey
	var t time.Time
	for k, p := range u.partial {
		if now().Sub(p.since) > partialAge {
			delete(u.partial, k)
		} else if t.IsZero() || p.since.Before(t) {
			oldest, t = k, p.since
		}
	}
	if len(u.partial) >= maxPartial {
		delete(u.partial, oldest)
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
		u.t.sendControl(ctlUDPClosed, binary.BigEndian.AppendUint32(nil, id))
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

// closed handles the peer forgetting a flow we opened: the next datagram
// from our client announces a new one.
func (u *udpTable) closed(id uint32) {
	u.mu.Lock()
	if f := u.flows[id]; f != nil && f.local != nil {
		delete(u.flows, id)
	}
	u.mu.Unlock()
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
		id, payload := u.decode(d)
		if payload == nil {
			continue
		}
		u.mu.Lock()
		f := u.flows[id]
		if f == nil && len(u.pending[id]) < maxPending {
			// The datagram overtook its flow's announcement.
			u.pending[id] = append(u.pending[id], payload)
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
// Each side expires flows on its own clock, so for the flows the peer
// opened it says so: otherwise the peer could keep sending on a flow that
// no longer exists here.
func (u *udpTable) expire(cutoff time.Time) {
	var gone []uint32
	defer func() {
		for _, id := range gone {
			u.t.sendControl(ctlUDPClosed, binary.BigEndian.AppendUint32(nil, id))
		}
	}()
	u.mu.Lock()
	defer u.mu.Unlock()
	for id, f := range u.flows {
		if cutoff.IsZero() || f.last.Before(cutoff) {
			if f.remote != nil {
				f.remote.Close()
				if !cutoff.IsZero() {
					gone = append(gone, id)
				}
			}
			delete(u.flows, id)
		}
	}
	clear(u.pending)
	for k, p := range u.partial {
		if cutoff.IsZero() || now().Sub(p.since) > partialAge {
			delete(u.partial, k)
		}
	}
}

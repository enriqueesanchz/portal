package punch

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/enriqueesanchz/portal/internal/ticket"
)

// Probe packet layout (36 bytes):
//
//	[0]      magic (< 0x40, so quic-go hands it to us as non-QUIC)
//	[1]      version
//	[2]      type: ping, pong or burned
//	[3]      sender role
//	[4:20]   txid: ping's nonce(8) || mac(8) over nonce and destination
//	[20:36]  HMAC-SHA256(probe key, [0:20]), truncated
//
// Replies echo the ping's txid. Because the txid commits to the address the
// ping was sent to, a pong only validates that exact address: a pong
// replayed from elsewhere is ignored, and strangers without the ticket get
// no answer at all.
const (
	probeMagic   = 0x2A
	probeVersion = 1
	probeLen     = 36
	typePing     = 1
	typePong     = 2
	typeBurned   = 3
)

const (
	fastInterval  = 100 * time.Millisecond // first pings to each candidate
	slowInterval  = 400 * time.Millisecond
	fastPings     = 20
	tick          = 20 * time.Millisecond
	sprayWindow   = 512 // predicted ports tried for a symmetric peer
	sprayPerTick  = 40  // => 2000 pps while spraying
	sprayPeriod   = time.Second
	maxReflexive  = 32
	eventsBacklog = 16
)

// Event reports a validated path, or that the host said the ticket is spent.
type Event struct {
	Addr   netip.AddrPort
	Burned bool
}

type target struct {
	sent int
	next time.Time
}

// Prober sends and answers probes for one session.
type Prober struct {
	sock   *Socket
	key    [32]byte
	role   ticket.Role
	txKey  [32]byte // local secret binding txids to destinations
	log    *slog.Logger
	events chan Event

	mu         sync.Mutex
	targets    map[netip.AddrPort]*target
	reflexive  int
	spray      []netip.AddrPort
	sprayPos   int
	sprayStart time.Time
	validated  map[netip.AddrPort]bool
	changed    chan struct{} // closed and replaced when validated grows
	burned     bool
	stopped    bool
}

// NewProber starts answering probes on sock immediately; Run starts sending.
func NewProber(sock *Socket, keys ticket.Keys, role ticket.Role, log *slog.Logger) *Prober {
	p := &Prober{
		sock: sock, key: keys.Probe, role: role, log: log,
		events:    make(chan Event, eventsBacklog),
		targets:   map[netip.AddrPort]*target{},
		validated: map[netip.AddrPort]bool{},
		changed:   make(chan struct{}),
	}
	rand.Read(p.txKey[:])
	sock.setProbeHandler(p.handle)
	return p
}

// Events delivers validated paths in the order they were found.
func (p *Prober) Events() <-chan Event { return p.events }

// AddPeer adds the peer's candidates, plus predicted ports if its NAT
// allocates them sequentially. No ports are predicted when either side has
// a forwarded port: a spray probe that lands on the port the peer's NAT
// opened towards our forwarded one would take that flow over, through our
// NAT's regular mapping, which the peer's NAT filters.
func (p *Prober) AddPeer(self, peer Peer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, a := range peer.Addrs {
		p.addTarget(a)
	}
	if peer.NAT.Kind == Symmetric && peer.NAT.Mapped.IsValid() &&
		!peer.Forwarded.IsValid() && !self.Forwarded.IsValid() {
		p.spray = predict(peer.NAT, sprayWindow)
		for i, a := range p.spray {
			p.spray[i] = via64(p.sock.nat64, a)
		}
	}
}

// predict lists the ports a sequential symmetric NAT is likely to allocate
// next. Other traffic from the peer's network consumes ports too, so the
// whole window after the last observed mapping is covered, not just
// multiples of the measured delta.
func predict(n NAT, window int) []netip.AddrPort {
	step := 1
	if n.Delta < 0 {
		step = -1
	}
	out := make([]netip.AddrPort, 0, window)
	for i, port := 1, int(n.Mapped.Port()); i <= window; i++ {
		q := port + i*step
		if q < 1024 || q > 65535 {
			break
		}
		out = append(out, netip.AddrPortFrom(n.Mapped.Addr(), uint16(q)))
	}
	return out
}

func (p *Prober) addTarget(a netip.AddrPort) {
	a = via64(p.sock.nat64, a)
	if a.IsValid() && p.targets[a] == nil {
		p.targets[a] = &target{}
	}
}

// Burn makes the prober answer pings with "burned" and stop sending.
func (p *Prober) Burn() {
	p.mu.Lock()
	p.burned, p.stopped = true, true
	p.mu.Unlock()
}

// Stop stops sending probes; incoming ones are still answered so the peer
// can finish validating.
func (p *Prober) Stop() {
	p.mu.Lock()
	p.stopped = true
	p.mu.Unlock()
}

// WaitValidated waits until addr is validated or ctx expires.
func (p *Prober) WaitValidated(ctx context.Context, addr netip.AddrPort) bool {
	for {
		p.mu.Lock()
		ok, ch := p.validated[addr], p.changed
		p.mu.Unlock()
		if ok {
			return true
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return false
		}
	}
}

// Run sends probes until ctx is done or Stop is called.
func (p *Prober) Run(ctx context.Context) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if !p.sendDue(now) {
				return
			}
		}
	}
}

func (p *Prober) sendDue(now time.Time) bool {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return false
	}
	var due []netip.AddrPort
	for a, t := range p.targets {
		if now.Before(t.next) {
			continue
		}
		due = append(due, a)
		t.sent++
		t.next = now.Add(fastInterval)
		if t.sent > fastPings {
			t.next = now.Add(slowInterval)
		}
	}
	// One sweep over the predicted ports per sprayPeriod, paced across ticks.
	if len(p.spray) > 0 {
		if p.sprayPos >= len(p.spray) && now.Sub(p.sprayStart) >= sprayPeriod {
			p.sprayPos, p.sprayStart = 0, now
		}
		end := min(p.sprayPos+sprayPerTick, len(p.spray))
		due = append(due, p.spray[p.sprayPos:end]...)
		p.sprayPos = end
	}
	p.mu.Unlock()

	var pkt [probeLen]byte
	for _, a := range due {
		p.sock.WriteTo(p.packet(pkt[:], typePing, p.txid(a)), a)
	}
	return true
}

func (p *Prober) txid(dst netip.AddrPort) [16]byte {
	var id [16]byte
	rand.Read(id[:8])
	copy(id[8:], p.txMAC(id[:8], dst))
	return id
}

func (p *Prober) txMAC(nonce []byte, dst netip.AddrPort) []byte {
	m := hmac.New(sha256.New, p.txKey[:])
	m.Write(nonce)
	b, _ := dst.MarshalBinary()
	m.Write(b)
	return m.Sum(nil)[:8]
}

func (p *Prober) packet(dst []byte, typ byte, txid [16]byte) []byte {
	dst = append(dst[:0], probeMagic, probeVersion, typ, byte(p.role))
	dst = append(dst, txid[:]...)
	return append(dst, p.mac(dst)...)
}

func (p *Prober) mac(hdr []byte) []byte {
	m := hmac.New(sha256.New, p.key[:])
	m.Write(hdr[:20])
	return m.Sum(nil)[:16]
}

// handle runs on the socket's demux goroutine for every non-STUN packet.
func (p *Prober) handle(b []byte, from netip.AddrPort) {
	if len(b) != probeLen || b[0] != probeMagic || b[1] != probeVersion ||
		ticket.Role(b[3]) != p.role.Peer() || !hmac.Equal(p.mac(b), b[20:]) {
		return
	}
	txid := [16]byte(b[4:20])
	var out [probeLen]byte
	switch b[2] {
	case typePing:
		p.mu.Lock()
		burned := p.burned
		if !burned && p.targets[from] == nil && p.reflexive < maxReflexive {
			// Peer-reflexive candidate: the address the peer's NAT really
			// uses towards us, which STUN could not predict.
			p.reflexive++
			p.addTarget(from)
			p.log.Debug("peer-reflexive candidate", "addr", from)
		}
		p.mu.Unlock()
		typ := byte(typePong)
		if burned {
			typ = typeBurned
		}
		p.sock.WriteTo(p.packet(out[:], typ, txid), from)
	case typePong, typeBurned:
		if !hmac.Equal(p.txMAC(txid[:8], from), txid[8:]) {
			return
		}
		ev := Event{Addr: from, Burned: b[2] == typeBurned}
		p.mu.Lock()
		if !ev.Burned {
			if p.validated[from] {
				p.mu.Unlock()
				return
			}
			p.validated[from] = true
			close(p.changed)
			p.changed = make(chan struct{})
		}
		p.mu.Unlock()
		select {
		case p.events <- ev:
		default:
		}
	}
}

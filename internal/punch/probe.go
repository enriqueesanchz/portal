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
	sprayPerTick  = 40  // => 2000 pps while spraying, for either kind
	sprayPeriod   = time.Second
	maxReflexive  = 32
	eventsBacklog = 16
)

// Event reports a validated path, or that the host said the ticket is spent.
type Event struct {
	Addr   netip.AddrPort
	Burned bool
	// Sock is the socket the path starts from: the prober's own, or one
	// of the birthday sockets (see birthday.go). QUIC must use it.
	Sock *Socket
}

type target struct {
	sent int
	next time.Time
}

// targetKey is a path: our socket and the peer's address.
type targetKey struct {
	via  *Socket
	addr netip.AddrPort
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
	targets    map[targetKey]*target
	reflexive  int
	sprayIP    netip.Addr
	spray      []uint16 // ports of sprayIP to probe
	sprayPos   int
	sprayStart time.Time
	bday       *birthday // hard side of the birthday attack, until a socket wins
	promoted   *Socket   // the birthday socket that won
	onPromote  func(*Socket)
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
		targets:   map[targetKey]*target{},
		validated: map[netip.AddrPort]bool{},
		changed:   make(chan struct{}),
	}
	rand.Read(p.txKey[:])
	sock.setProbeHandler(func(b []byte, from netip.AddrPort) { p.handle(sock, b, from) })
	return p
}

// OnPromote sets a function called when a birthday socket finds the peer,
// before it answers: a host must listen on that socket for the peer's
// QUIC handshake. Call it before AddPeer.
func (p *Prober) OnPromote(f func(*Socket)) {
	p.mu.Lock()
	p.onPromote = f
	p.mu.Unlock()
}

// Events delivers validated paths in the order they were found.
func (p *Prober) Events() <-chan Event { return p.events }

// AddPeer adds the peer's candidates. If the peer's NAT is symmetric, it
// also probes the ports that NAT may pick: predicted ones if it allocates
// them sequentially, or, for random allocation, random ones while the
// peer opens many sockets (the birthday attack, see birthday.go); we
// open those sockets when we are the random side.
//
// None of that happens when either side has a forwarded port, which works
// on its own: a spray probe that lands on the port the peer's NAT opened
// towards our forwarded one would take that flow over, through our NAT's
// regular mapping, which the peer's NAT filters.
func (p *Prober) AddPeer(self, peer Peer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return
	}
	for _, a := range peer.Addrs {
		p.addTarget(p.sock, a)
	}
	if !peer.NAT.Mapped.IsValid() || peer.Forwarded.IsValid() || self.Forwarded.IsValid() {
		return
	}
	switch l, r := self.NAT.Kind, peer.NAT.Kind; {
	case r == Symmetric:
		p.sprayIP, p.spray = peer.NAT.Mapped.Addr(), predict(peer.NAT, sprayWindow)
	case r == SymmetricRandom && l == Cone:
		p.sprayIP, p.spray = peer.NAT.Mapped.Addr(), randomPorts()
		p.log.Debug("birthday: probing random ports", "ip", p.sprayIP)
	case l == SymmetricRandom && r == Cone:
		p.bday = p.openBirthday(via64(p.sock.nat64, peer.NAT.Mapped))
	}
}

// predict lists the ports a sequential symmetric NAT is likely to allocate
// next. Other traffic from the peer's network consumes ports too, so the
// whole window after the last observed mapping is covered, not just
// multiples of the measured delta.
func predict(n NAT, window int) []uint16 {
	step := 1
	if n.Delta < 0 {
		step = -1
	}
	out := make([]uint16, 0, window)
	for i, port := 1, int(n.Mapped.Port()); i <= window; i++ {
		q := port + i*step
		if q < 1024 || q > 65535 {
			break
		}
		out = append(out, uint16(q))
	}
	return out
}

func (p *Prober) addTarget(via *Socket, a netip.AddrPort) {
	a = via64(p.sock.nat64, a)
	k := targetKey{via, a}
	if a.IsValid() && p.targets[k] == nil {
		p.targets[k] = &target{}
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

// Run sends probes until ctx is done or Stop is called. Birthday sockets
// that didn't win are closed when it returns.
func (p *Prober) Run(ctx context.Context) {
	t := time.NewTicker(tick)
	defer t.Stop()
	defer p.closeBirthday()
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
	var due []targetKey
	for k, t := range p.targets {
		if now.Before(t.next) {
			continue
		}
		due = append(due, k)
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
		for _, port := range p.spray[p.sprayPos:end] {
			due = append(due, targetKey{p.sock, via64(p.sock.nat64, netip.AddrPortFrom(p.sprayIP, port))})
		}
		p.sprayPos = end
	}
	bday, bdayPeer := p.birthdayDue(now)
	p.mu.Unlock()

	var pkt [probeLen]byte
	for _, k := range due {
		k.via.WriteTo(p.packet(pkt[:], typePing, p.txid(k.addr)), k.addr)
	}
	for _, c := range bday {
		c.WriteToUDPAddrPort(p.packet(pkt[:], typePing, p.txid(bdayPeer)), bdayPeer)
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

// authentic reports whether b is a probe from the peer.
func (p *Prober) authentic(b []byte) bool {
	return len(b) == probeLen && b[0] == probeMagic && b[1] == probeVersion &&
		ticket.Role(b[3]) == p.role.Peer() && hmac.Equal(p.mac(b), b[20:])
}

// handle runs for every non-STUN packet that reaches via: on the socket's
// demux goroutine, or a birthday socket's reader.
func (p *Prober) handle(via *Socket, b []byte, from netip.AddrPort) {
	if !p.authentic(b) {
		return
	}
	txid := [16]byte(b[4:20])
	var out [probeLen]byte
	switch b[2] {
	case typePing:
		p.mu.Lock()
		burned := p.burned
		if !burned && p.targets[targetKey{via, from}] == nil && p.reflexive < maxReflexive {
			// Peer-reflexive candidate: the address the peer's NAT really
			// uses towards us, which STUN could not predict.
			p.reflexive++
			p.addTarget(via, from)
			p.log.Debug("peer-reflexive candidate", "addr", from)
		}
		p.mu.Unlock()
		typ := byte(typePong)
		if burned {
			typ = typeBurned
		}
		via.WriteTo(p.packet(out[:], typ, txid), from)
	case typePong, typeBurned:
		if !hmac.Equal(p.txMAC(txid[:8], from), txid[8:]) {
			return
		}
		ev := Event{Addr: from, Burned: b[2] == typeBurned, Sock: via}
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

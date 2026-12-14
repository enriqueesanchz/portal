package punch

import (
	"math/rand/v2"
	"net"
	"net/netip"
	"time"
)

// The birthday attack connects a NAT that picks a random port for every
// destination (symmetric random, the "hard" side) with a port-restricted
// cone NAT (the "easy" side). Neither side can guess the port the other
// must send to: the hard side's NAT opens a new random port towards the
// easy side, and the easy side's NAT only lets in packets from addresses
// it has sent to.
//
// So the hard side opens birthdaySockets extra sockets and pings the easy
// side's public address from each. That makes its NAT open as many random
// ports, each of which takes packets from the easy side's address. Those
// pings are dropped by the easy side's NAT, but they don't need to arrive.
// Meanwhile the easy side pings random ports of the hard side's public IP.
// Each ping lands on one of the open ports with probability
// birthdaySockets/64512, so n pings miss them all with probability
// (1-256/64512)^n: 2% after 1000 pings, 0.03% after 2000, about one second
// of probing. When one lands, the hard side answers from that socket, the
// easy side's NAT lets the answer in (it has just sent to that address),
// and the path is validated in both directions as usual.
//
// The path starts from that socket, not the prober's own, so the winner is
// adopted as a full Socket (see Socket.adopt) that QUIC then uses, and the
// other sockets are closed. Event.Sock tells which socket a path is on.

const (
	birthdaySockets = 256
	birthdayPerTick = 32 // => 256 sockets in 160 ms
	birthdayPeriod  = time.Second
)

type birthday struct {
	conns []*net.UDPConn
	peer  netip.AddrPort
	pos   int
	start time.Time
}

// randomPorts returns every port above 1023 in random order: the easy
// side's pings, so none repeats within a sweep.
func randomPorts() []uint16 {
	out := make([]uint16, 0, 65536-1024)
	for p := 1024; p <= 65535; p++ {
		out = append(out, uint16(p))
	}
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// openBirthday opens the hard side's sockets, as many as it can, and
// starts reading from them. Called with p.mu held.
func (p *Prober) openBirthday(peer netip.AddrPort) *birthday {
	b := &birthday{peer: peer}
	for range birthdaySockets {
		c, err := net.ListenUDP("udp", &net.UDPAddr{})
		if err != nil {
			p.log.Debug("birthday: opening sockets", "err", err)
			break
		}
		b.conns = append(b.conns, c)
		go p.birthdayRead(c)
	}
	p.log.Debug("birthday: pinging the peer from many sockets", "sockets", len(b.conns), "peer", peer)
	return b
}

// birthdayDue returns the sockets that should ping now: every socket once
// per birthdayPeriod, paced across ticks. Called with p.mu held.
func (p *Prober) birthdayDue(now time.Time) ([]*net.UDPConn, netip.AddrPort) {
	b := p.bday
	if b == nil {
		return nil, netip.AddrPort{}
	}
	if b.pos >= len(b.conns) && now.Sub(b.start) >= birthdayPeriod {
		b.pos, b.start = 0, now
	}
	end := min(b.pos+birthdayPerTick, len(b.conns))
	due := b.conns[b.pos:end]
	b.pos = end
	return due, b.peer
}

// birthdayRead reads one birthday socket until it closes or the peer's
// first probe arrives on it. That socket wins: it is adopted and handles
// the probe, and from then on QUIC reads from it.
func (p *Prober) birthdayRead(c *net.UDPConn) {
	buf := make([]byte, probeLen+1) // longer packets aren't probes
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if !p.authentic(buf[:n]) {
			continue
		}
		if s := p.promote(c, from); s != nil {
			p.handle(s, buf[:n], from)
		}
		return
	}
}

// promote adopts c, the first birthday socket the peer reached, and closes
// the others.
func (p *Prober) promote(c *net.UDPConn, from netip.AddrPort) *Socket {
	p.mu.Lock()
	b := p.bday
	if b == nil || p.promoted != nil {
		p.mu.Unlock()
		return nil
	}
	p.bday = nil
	s := p.sock.adopt(c)
	p.promoted = s
	s.setProbeHandler(func(b []byte, from netip.AddrPort) { p.handle(s, b, from) })
	p.addTarget(s, from) // validate the path from our side too
	onPromote := p.onPromote
	p.mu.Unlock()
	for _, o := range b.conns {
		if o != c {
			o.Close()
		}
	}
	p.log.Debug("birthday: the peer reached one of our sockets", "port", s.Port(), "peer", from)
	if onPromote != nil {
		onPromote(s)
	}
	return s
}

// closeBirthday closes the sockets that didn't win.
func (p *Prober) closeBirthday() {
	p.mu.Lock()
	b := p.bday
	p.bday = nil
	p.mu.Unlock()
	if b != nil {
		for _, c := range b.conns {
			c.Close()
		}
	}
}

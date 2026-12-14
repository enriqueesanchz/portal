package punch

import (
	"net"
	"net/netip"
	"slices"
)

// The candidates a side publishes are the starting point of every strategy
// (see Choose): addresses the peer probes directly.

// localAddrs returns the usable unicast addresses of this host.
func localAddrs() []netip.Addr {
	var out []netip.Addr
	add := func(ip netip.Addr) {
		ip = ip.Unmap()
		if ip.IsValid() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast() &&
			!ip.IsUnspecified() && !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	// Listing interfaces fails on Android 11+, where apps may not read the
	// interface list over netlink.
	ifas, _ := net.InterfaceAddrs()
	for _, a := range ifas {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			add(p.Addr())
		}
	}
	// Connecting a UDP socket sends nothing but makes the kernel pick the
	// source address it would use, which works everywhere.
	for _, dst := range []string{"192.0.2.1:9", "[2001:db8::1]:9"} {
		if c, err := net.Dial("udp", dst); err == nil {
			add(c.LocalAddr().(*net.UDPAddr).AddrPort().Addr())
			c.Close()
		}
	}
	return out
}

// Peer is what one side publishes about itself.
type Peer struct {
	NAT   NAT
	Addrs []netip.AddrPort // LAN (host) candidates, mapped and forwarded addresses included
	// Forwarded is a public address the router forwards to the socket
	// (see internal/portmap): it takes packets from any address and port,
	// whatever the NAT kind.
	Forwarded netip.AddrPort
}

const maxCandidates = 24

// LocalPeer gathers our candidates: every local address on our port, the
// public mapping when there is a NAT, and the forwarded address if any.
func (s *Socket) LocalPeer(n NAT, forwarded netip.AddrPort) Peer {
	p := Peer{NAT: n, Forwarded: forwarded}
	for _, ip := range localAddrs() {
		if len(p.Addrs) < maxCandidates-2 {
			p.Addrs = append(p.Addrs, netip.AddrPortFrom(ip, s.Port()))
		}
	}
	for _, a := range []netip.AddrPort{n.Mapped, forwarded} {
		if a.IsValid() && !slices.Contains(p.Addrs, a) {
			p.Addrs = append(p.Addrs, a)
		}
	}
	return p
}

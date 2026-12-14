package punch

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// On an IPv6-only network, IPv4 is reached through NAT64: a router that
// translates packets sent to PREFIX+IPv4 (RFC 6052), whose prefix DNS64
// reveals by synthesizing AAAA records for ipv4only.arpa (RFC 7050). STUN
// servers and the peer's IPv4 candidates are then addressed through the
// prefix, and the mapped address STUN reports is the NAT64's IPv4 one,
// which the peer can reach like any NAT's.

// wellKnownV4 are the addresses ipv4only.arpa has (RFC 7050).
var wellKnownV4 = []netip.Addr{netip.MustParseAddr("192.0.0.170"), netip.MustParseAddr("192.0.0.171")}

// hasIPv4Route reports whether the kernel can send to the IPv4 internet.
func hasIPv4Route() bool {
	c, err := net.Dial("udp4", "192.0.2.1:9") // sends nothing
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// discoverNAT64 returns the NAT64 /96 prefix, or an invalid prefix when
// there is IPv4 or no DNS64. Only /96 prefixes are recognized: the
// well-known 64:ff9b::/96 and the operator prefixes seen in practice.
func discoverNAT64(ctx context.Context) netip.Prefix {
	if hasIPv4Route() {
		return netip.Prefix{}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip6", "ipv4only.arpa")
	if err != nil {
		return netip.Prefix{}
	}
	return nat64Prefix(ips)
}

func nat64Prefix(ips []netip.Addr) netip.Prefix {
	for _, ip := range ips {
		if !ip.Is6() || ip.Is4In6() {
			continue
		}
		b := ip.As16()
		v4 := netip.AddrFrom4([4]byte(b[12:]))
		for _, w := range wellKnownV4 {
			if v4 == w {
				p, _ := ip.Prefix(96)
				return p
			}
		}
	}
	return netip.Prefix{}
}

// via64 addresses an IPv4 a through the NAT64 prefix; others pass as is.
func via64(prefix netip.Prefix, a netip.AddrPort) netip.AddrPort {
	if !prefix.IsValid() || !a.Addr().Unmap().Is4() {
		return a
	}
	b := prefix.Addr().As16()
	v4 := a.Addr().Unmap().As4()
	copy(b[12:], v4[:])
	return netip.AddrPortFrom(netip.AddrFrom16(b), a.Port())
}

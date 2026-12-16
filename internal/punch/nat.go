package punch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"
)

// DefaultSTUN are public STUN servers on different operators, so their IPs
// differ and address-dependent mapping shows up.
var DefaultSTUN = []string{
	"stun.l.google.com:19302",
	"stun.cloudflare.com:3478",
	"stun.nextcloud.com:443",
}

// Kind classifies how a NAT maps a socket to public ports. Filtering
// behaviour is not measured (it needs STUN servers with RFC 5780 support,
// which are rare); probing copes with every filtering type.
type Kind uint8

const (
	Unknown         Kind = iota // fewer than two STUN answers
	Open                        // no NAT: the mapped address is local
	Cone                        // endpoint-independent mapping
	Symmetric                   // per-destination mapping, sequential ports
	SymmetricRandom             // per-destination mapping, random ports
)

func (k Kind) String() string {
	names := [...]string{"unknown", "open", "cone", "symmetric (sequential ports)", "symmetric (random ports)"}
	if int(k) >= len(names) {
		return fmt.Sprintf("kind %d", k)
	}
	return names[k]
}

// IsSymmetric reports whether a new port is used for every destination.
func (k Kind) IsSymmetric() bool { return k == Symmetric || k == SymmetricRandom }

// NAT is what STUN taught us about our own NAT.
type NAT struct {
	Kind   Kind
	Mapped netip.AddrPort // the last public address STUN reported
	Delta  int16          // port step between consecutive mappings
}

// maxSequentialDelta separates sequential port allocation from random: a
// random NAT lands this close with probability ~128/64511, so every step
// must be: one in ~500 random NATs would pass a single step.
const maxSequentialDelta = 64

// ErrUDPBlocked means no STUN server answered.
var ErrUDPBlocked = errors.New("no STUN server answered: outbound UDP seems blocked (portal has no TCP fallback)")

// Discover queries the STUN servers one after another (order matters: it is
// how sequential port allocation is detected) and classifies the NAT.
func (s *Socket) Discover(ctx context.Context, servers []string) (NAT, error) {
	var mapped []netip.AddrPort
	var resolveErr error
	resolved := 0
	s.nat64 = discoverNAT64(ctx)
	for _, srv := range servers {
		addr, err := resolve(ctx, srv)
		if err != nil {
			resolveErr = err
			continue
		}
		addr = via64(s.nat64, addr)
		resolved++
		qctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		m, err := s.stunQuery(qctx, addr)
		cancel()
		if err == nil {
			mapped = append(mapped, m)
		}
		if ctx.Err() != nil {
			return NAT{}, ctx.Err()
		}
	}
	switch {
	case resolved == 0 && resolveErr != nil:
		return NAT{}, fmt.Errorf("no STUN server could be resolved, check DNS: %w", resolveErr)
	case len(mapped) == 0:
		return NAT{}, ErrUDPBlocked
	}
	return classify(mapped, s.Port(), localAddrs()), nil
}

func classify(mapped []netip.AddrPort, port uint16, local []netip.Addr) NAT {
	last := mapped[len(mapped)-1]
	n := NAT{Kind: Cone, Mapped: last}
	switch {
	case last.Port() == port && slices.Contains(local, last.Addr()):
		n.Kind = Open
	case len(mapped) < 2:
		n.Kind = Unknown
	case !allEqual(mapped):
		n.Kind = SymmetricRandom
		d := 0
		for i := 1; i < len(mapped); i++ {
			if d = int(mapped[i].Port()) - int(mapped[i-1].Port()); d == 0 || d < -maxSequentialDelta || d > maxSequentialDelta {
				return n
			}
		}
		n.Kind, n.Delta = Symmetric, int16(d)
	}
	return n
}

func allEqual(m []netip.AddrPort) bool {
	for _, a := range m[1:] {
		if a != m[0] {
			return false
		}
	}
	return true
}

func resolve(ctx context.Context, hostport string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(hostport); err == nil {
		return ap, nil
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return netip.AddrPort{}, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, fmt.Errorf("resolve %s: %w", host, err)
	}
	p, err := net.LookupPort("udp", port)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(ips[0].Unmap(), uint16(p)), nil
}

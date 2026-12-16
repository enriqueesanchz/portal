package punch

import (
	"net/netip"
	"testing"
)

func TestClassify(t *testing.T) {
	ap := netip.MustParseAddrPort
	local := []netip.Addr{netip.MustParseAddr("10.0.0.2")}
	cases := []struct {
		mapped []netip.AddrPort
		kind   Kind
		delta  int16
	}{
		{[]netip.AddrPort{ap("10.0.0.2:4000"), ap("10.0.0.2:4000")}, Open, 0},
		{[]netip.AddrPort{ap("1.2.3.4:4000"), ap("1.2.3.4:4000")}, Cone, 0},
		{[]netip.AddrPort{ap("1.2.3.4:4000")}, Unknown, 0},
		{[]netip.AddrPort{ap("1.2.3.4:4000"), ap("1.2.3.4:4001")}, Symmetric, 1},
		{[]netip.AddrPort{ap("1.2.3.4:4000"), ap("1.2.3.4:3998")}, Symmetric, -2},
		{[]netip.AddrPort{ap("1.2.3.4:4000"), ap("1.2.3.4:51234")}, SymmetricRandom, 0},
		{[]netip.AddrPort{ap("1.2.3.4:4000"), ap("1.2.3.4:4002"), ap("1.2.3.4:4005")}, Symmetric, 3},
		// Random ports that happen to land close: every step must be small.
		{[]netip.AddrPort{ap("1.2.3.4:30000"), ap("1.2.3.4:51234"), ap("1.2.3.4:51250")}, SymmetricRandom, 0},
		{[]netip.AddrPort{ap("1.2.3.4:51234"), ap("1.2.3.4:51250"), ap("1.2.3.4:30000")}, SymmetricRandom, 0},
	}
	for _, c := range cases {
		if n := classify(c.mapped, 4000, local); n.Kind != c.kind || n.Delta != c.delta {
			t.Errorf("classify(%v) = %v/%d, want %v/%d", c.mapped, n.Kind, n.Delta, c.kind, c.delta)
		}
	}
}

func TestNAT64(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("2001:db8:64::c000:aa"), netip.MustParseAddr("192.0.0.170")}
	p := nat64Prefix(ips)
	if p != netip.MustParsePrefix("2001:db8:64::/96") {
		t.Fatalf("prefix = %v", p)
	}
	if got := via64(p, netip.MustParseAddrPort("203.0.113.7:4000")); got != netip.MustParseAddrPort("[2001:db8:64::cb00:7107]:4000") {
		t.Errorf("via64 = %v", got)
	}
	v6 := netip.MustParseAddrPort("[2001:db8::1]:4000")
	if via64(p, v6) != v6 || via64(netip.Prefix{}, netip.MustParseAddrPort("1.2.3.4:5")) != netip.MustParseAddrPort("1.2.3.4:5") {
		t.Error("via64 changed an address it should pass through")
	}
	if nat64Prefix([]netip.Addr{netip.MustParseAddr("2001:db8::1")}).IsValid() {
		t.Error("prefix from an unrelated AAAA")
	}
}

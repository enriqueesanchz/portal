package stun

import (
	"net/netip"
	"testing"
)

func TestResponseRoundTrip(t *testing.T) {
	for _, s := range []string{"203.0.113.9:40000", "[2001:db8::1]:443"} {
		ap := netip.MustParseAddrPort(s)
		id, req := Request()
		if !IsMessage(req) {
			t.Fatal("request not recognized")
		}
		gotID, got, err := ParseResponse(Response(id, ap))
		if err != nil || gotID != id || got != ap {
			t.Fatalf("got %v %v, want %v", got, err, ap)
		}
	}
	if IsMessage([]byte{0x2A, 1, 2, 3}) {
		t.Fatal("probe mistaken for STUN")
	}
}

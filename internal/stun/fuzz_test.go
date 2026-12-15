package stun

import (
	"net/netip"
	"testing"
)

// FuzzParseResponse: arbitrary packets never panic, and a valid response
// parses back to the address it carries.
func FuzzParseResponse(f *testing.F) {
	id, _ := Request()
	f.Add(Response(id, netip.MustParseAddrPort("203.0.113.9:40000")))
	f.Add(Response(id, netip.MustParseAddrPort("[2001:db8::1]:443")))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, _ = ParseResponse(b)
		_ = IsMessage(b)
	})
}

func FuzzResponseRoundTrip(f *testing.F) {
	f.Add([]byte{203, 0, 113, 9}, uint16(40000), []byte("123456789012"))
	f.Fuzz(func(t *testing.T, ip []byte, port uint16, txid []byte) {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok || len(txid) != len(TxID{}) {
			return
		}
		ap := netip.AddrPortFrom(addr.Unmap(), port)
		id := TxID(txid)
		gotID, got, err := ParseResponse(Response(id, ap))
		if err != nil || gotID != id || got != ap {
			t.Fatalf("got %v %v %v, want %v", gotID, got, err, ap)
		}
	})
}

package rendezvous

import (
	"reflect"
	"testing"
)

// FuzzDecode: records are authenticated before decoding, but the decoder
// still must not panic on any input, and must round-trip what it accepts.
func FuzzDecode(f *testing.F) {
	f.Add([]byte{recordVersion, 1, 0, 0, 0, 0, 0, 0, 0, 1, 2, 0, 1, 4, 203, 0, 113, 9, 1, 2, 0, 1, 6,
		0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 80})
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := decode(b)
		if err != nil {
			return
		}
		again, err := decode(r.encode())
		if err != nil || !reflect.DeepEqual(again, r) {
			t.Fatalf("round trip: %+v, %v; want %+v", again, err, r)
		}
	})
}

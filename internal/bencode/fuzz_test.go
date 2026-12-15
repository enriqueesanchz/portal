package bencode

import (
	"reflect"
	"testing"
)

// FuzzDecode: arbitrary bytes from the network never panic, and whatever
// decodes encodes back to the same value.
func FuzzDecode(f *testing.F) {
	for _, s := range []string{"d1:ali-3e1:xe1:bd1:k2:\x00\xffe1:ci0ee", "i0e", "0:", "le", "de", "d1:t2:aa1:y1:qe"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := Decode(b)
		if err != nil {
			return
		}
		enc, err := Encode(nil, v)
		if err != nil {
			t.Fatalf("decoded %#v but can't encode it: %v", v, err)
		}
		if again, err := Decode(enc); err != nil || !reflect.DeepEqual(again, v) {
			t.Fatalf("round trip of %q: %#v, %v; want %#v", enc, again, err, v)
		}
	})
}

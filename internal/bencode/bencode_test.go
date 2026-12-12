package bencode

import (
	"reflect"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	v := Dict{"a": List{int64(-3), "x"}, "b": Dict{"k": "\x00\xff"}, "c": int64(0)}
	b, err := Encode(nil, v)
	if err != nil || string(b) != "d1:ali-3e1:xe1:bd1:k2:\x00\xffe1:ci0ee" {
		t.Fatalf("Encode = %q, %v", b, err)
	}
	if got, err := Decode(b); err != nil || !reflect.DeepEqual(got, v) {
		t.Fatalf("Decode = %#v, %v", got, err)
	}
}

func TestRejectsMalformed(t *testing.T) {
	for _, in := range []string{"", "i1", "5:abc", "d1:ae", "l", "di1ei2ee", "ie", "1:ab", "-1:a"} {
		if _, err := Decode([]byte(in)); err == nil {
			t.Errorf("Decode(%q) succeeded", in)
		}
	}
}

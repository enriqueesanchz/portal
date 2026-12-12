package ticket

import (
	"errors"
	"strings"
	"testing"
)

func TestRoundTripAndTypos(t *testing.T) {
	tk := New()
	s := tk.String()
	if len(s) != 56 || s != strings.ToLower(s) {
		t.Fatalf("unexpected format %q", s)
	}
	for _, in := range []string{s, strings.ToUpper(s), s[:20] + "-" + s[20:] + "\n"} {
		if got, err := Parse(in); err != nil || got != tk {
			t.Fatalf("Parse(%q) = %v", in, err)
		}
	}
	typo := []byte(s)
	typo[10] ^= 1
	if _, err := Parse(string(typo)); !errors.Is(err, ErrInvalid) {
		t.Fatal("typo not detected")
	}
	if k := tk.Keys(); k.Probe == k.Auth || k.Slot(Host).Equal(k.Slot(Join)) {
		t.Fatal("derived keys must differ per purpose and role")
	}
}

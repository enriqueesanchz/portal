package dht

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/enriqueesanchz/portal/internal/bencode"
)

// FuzzParseNodes: only usable addresses come out, and they re-encode to
// what parses back the same.
func FuzzParseNodes(f *testing.F) {
	f.Add("aaaaaaaaaaaaaaaaaaaa\xcb\x00\x71\x09\x1a\xe1", false)
	f.Fuzz(func(t *testing.T, s string, loopback bool) {
		cs := parseNodes(s, loopback)
		for _, c := range cs {
			ip := c.addr.Addr()
			usable := ip.IsGlobalUnicast() || loopback && ip.IsLoopback()
			if c.addr.Port() == 0 || !usable {
				t.Fatalf("unusable contact %v", c.addr)
			}
		}
		if again := parseNodes(compactNodes(cs), loopback); !reflect.DeepEqual(again, cs) {
			t.Fatalf("round trip: %v, want %v", again, cs)
		}
	})
}

// FuzzHandle sends a node arbitrary queries, as any host on the internet can.
func FuzzHandle(f *testing.F) {
	f.Add([]byte("d1:ad2:id20:aaaaaaaaaaaaaaaaaaaa6:target20:bbbbbbbbbbbbbbbbbbbbe1:q9:find_node1:t2:aa1:y1:qe"))
	f.Add([]byte("d1:ad2:id20:aaaaaaaaaaaaaaaaaaaa6:target20:bbbbbbbbbbbbbbbbbbbbe1:q3:get1:t2:aa1:y1:qe"))
	f.Add([]byte("d1:ad2:id20:aaaaaaaaaaaaaaaaaaaa1:k32:kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk3:seqi1e3:sig64:" +
		"ssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssss5:token8:tttttttt1:vi1ee1:q3:put1:t2:aa1:y1:qe"))
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := bencode.Decode(b)
		msg, ok := v.(bencode.Dict)
		if err != nil || !ok {
			return
		}
		n := &Node{items: map[nodeID]storedItem{}}
		method, _ := msg["q"].(string)
		args, _ := msg["a"].(bencode.Dict)
		from := netip.MustParseAddrPort("203.0.113.9:6881")
		for range 2 { // the second time with a learned peer and maybe an item
			resp, _ := n.handle(from, method, args, false)
			if _, err := bencode.Encode(nil, resp); err != nil {
				t.Fatalf("reply can't be encoded: %v", err)
			}
		}
	})
}

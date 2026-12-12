package dht

import (
	"crypto/ed25519"
	"net"
	"testing"

	"github.com/enriqueesanchz/portal/internal/bencode"
)

func TestPutGetThroughNodes(t *testing.T) {
	// Three nodes that know each other; the client only knows the first.
	var nodes []*Node
	for range 3 {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		n := NewNode(c)
		t.Cleanup(func() { n.Close() })
		nodes = append(nodes, n)
	}
	addr := func(n *Node) string { return n.rpc.conn.LocalAddr().String() }
	for _, a := range nodes {
		for _, b := range nodes {
			ap := b.rpc.conn.LocalAddr().(*net.UDPAddr).AddrPort()
			a.learn(contact{id: b.id, addr: ap, known: true})
		}
	}
	c, err := NewClient([]string{addr(nodes[0])})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	pub, priv, _ := ed25519.GenerateKey(nil)
	if _, _, found, err := c.Get(t.Context(), pub); found || err != nil {
		t.Fatalf("empty Get: found=%v err=%v", found, err)
	}
	for seq, v := range []string{"first", "second"} {
		if err := c.Put(t.Context(), priv, []byte(v), int64(seq+1)); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Put(t.Context(), priv, []byte("stale"), 1); err == nil {
		t.Fatal("older seq accepted")
	}
	for range 3 { // later Gets use the cached closest nodes
		v, seq, found, err := c.Get(t.Context(), pub)
		if !found || err != nil || string(v) != "second" || seq != 2 {
			t.Fatalf("Get = %q %d %v %v", v, seq, found, err)
		}
	}
	for i, n := range nodes {
		if len(n.items) != 1 {
			t.Errorf("node %d stores %d items", i, len(n.items))
		}
	}
	// Forged responses are ignored.
	forged := bencode.Dict{"k": string(pub), "v": "evil", "seq": int64(9), "sig": string(make([]byte, 64))}
	if verifiedItem(forged, pub) != nil {
		t.Fatal("forged item accepted")
	}
}

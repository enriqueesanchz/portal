package dht

import (
	"crypto/ed25519"
	"net"
	"sync/atomic"
	"testing"
	"time"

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
	for _, a := range nodes { // they already serve: take the lock
		a.mu.Lock()
		for _, b := range nodes {
			ap := b.rpc.conn.LocalAddr().(*net.UDPAddr).AddrPort()
			a.learn(contact{id: b.id, addr: ap, known: true})
		}
		a.mu.Unlock()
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
		n.mu.Lock()
		if len(n.items) != 1 {
			t.Errorf("node %d stores %d items", i, len(n.items))
		}
		n.mu.Unlock()
	}
	// Forged responses are ignored.
	forged := bencode.Dict{"k": string(pub), "v": "evil", "seq": int64(9), "sig": string(make([]byte, 64))}
	if verifiedItem(forged, pub) != nil {
		t.Fatal("forged item accepted")
	}
}

// A DHT that answers after slowAfter still works: there every query is
// slow, so the lookup must wait for them instead of giving up.
func TestSlowNode(t *testing.T) {
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	n := NewNode(listen())
	t.Cleanup(func() { n.Close() })
	// The client talks to front, which relays to the node from back; each
	// way takes 3/4 of slowAfter, so a round trip takes 1.5 times it.
	front, back := listen(), listen()
	var client atomic.Pointer[net.UDPAddr]
	relay := func(from, to *net.UDPConn, dst func() net.Addr) {
		b := make([]byte, 2048)
		for {
			m, addr, err := from.ReadFromUDP(b)
			if err != nil {
				return
			}
			if from == front {
				client.Store(addr)
			}
			p := append([]byte(nil), b[:m]...)
			time.AfterFunc(slowAfter*3/4, func() { to.WriteTo(p, dst()) })
		}
	}
	go relay(front, back, func() net.Addr { return n.rpc.conn.LocalAddr() })
	go relay(back, front, func() net.Addr { return client.Load() })

	c, err := NewClient([]string{front.LocalAddr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	pub, priv, _ := ed25519.GenerateKey(nil)
	if err := c.Put(t.Context(), priv, []byte("v"), 1); err != nil {
		t.Fatal(err)
	}
	if v, _, found, err := c.Get(t.Context(), pub); !found || err != nil || string(v) != "v" {
		t.Fatalf("Get = %q %v %v", v, found, err)
	}
}

package punch

import (
	"context"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/enriqueesanchz/portal/internal/ticket"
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
	}
	for _, c := range cases {
		if n := classify(c.mapped, 4000, local); n.Kind != c.kind || n.Delta != c.delta {
			t.Errorf("classify(%v) = %v/%d, want %v/%d", c.mapped, n.Kind, n.Delta, c.kind, c.delta)
		}
	}
	sym, rnd, cone := Peer{NAT: NAT{Kind: Symmetric}}, Peer{NAT: NAT{Kind: SymmetricRandom}}, Peer{NAT: NAT{Kind: Cone}}
	fwd := rnd
	fwd.Forwarded = netip.MustParseAddrPort("203.0.113.1:4000")
	if Feasible(sym, rnd) == nil || Feasible(sym, cone) != nil || Feasible(sym, fwd) != nil || Feasible(fwd, rnd) != nil {
		t.Error("Feasible")
	}
	p := predict(NAT{Mapped: ap("1.2.3.4:65530"), Delta: 1}, 100)
	if len(p) != 5 || p[0] != 65531 {
		t.Errorf("predict near the top of the range: %v", p)
	}
}

// TestProbeAuthentication checks that peers validate each other while a
// prober with another ticket gets no answer at all.
func TestProbeAuthentication(t *testing.T) {
	keys, other := ticket.New().Keys(), ticket.New().Keys()
	newProber := func(k ticket.Keys, r ticket.Role) (*Prober, netip.AddrPort) {
		s, err := Listen(0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return NewProber(s, k, r, slog.New(slog.DiscardHandler)), netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), s.Port())
	}
	host, hostAddr := newProber(keys, ticket.Host)
	join, joinAddr := newProber(keys, ticket.Join)
	stranger, _ := newProber(other, ticket.Join)

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	stranger.AddPeer(Peer{}, Peer{Addrs: []netip.AddrPort{hostAddr}})
	go stranger.Run(ctx)
	join.AddPeer(Peer{}, Peer{Addrs: []netip.AddrPort{hostAddr}})
	go join.Run(ctx)
	go host.Run(ctx) // knows nothing: learns the joiner from its pings

	if ev := <-join.Events(); ev.Addr != hostAddr || ev.Burned {
		t.Fatalf("joiner event %+v", ev)
	}
	if !host.WaitValidated(ctx, joinAddr) {
		t.Fatal("host did not validate the joiner's address")
	}
	host.Burn()
	select {
	case ev := <-join.Events():
		if !ev.Burned {
			t.Fatalf("expected burned, got %+v", ev)
		}
	case <-ctx.Done():
		t.Fatal("no burned reply")
	}
	select {
	case ev := <-stranger.Events():
		t.Fatalf("stranger got an answer: %+v", ev)
	case <-time.After(300 * time.Millisecond):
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

// TestBirthday runs both sides of the birthday attack over loopback: the
// "hard" side's extra sockets reach the peer, one wins and is adopted, and
// the path is reported on it.
func TestBirthday(t *testing.T) {
	keys := ticket.New().Keys()
	log := slog.New(slog.DiscardHandler)
	hs, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer hs.Close()
	es, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer es.Close()
	lo := netip.MustParseAddr("127.0.0.1")
	hard, easy := NewProber(hs, keys, ticket.Host, log), NewProber(es, keys, ticket.Join, log)
	promoted := make(chan *Socket, 2)
	hard.OnPromote(func(s *Socket) { promoted <- s })
	hardPeer := Peer{NAT: NAT{Kind: SymmetricRandom, Mapped: netip.AddrPortFrom(lo, hs.Port())}}
	easyPeer := Peer{NAT: NAT{Kind: Cone, Mapped: netip.AddrPortFrom(lo, es.Port())}}
	hard.AddPeer(hardPeer, easyPeer)
	easy.AddPeer(easyPeer, hardPeer)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go hard.Run(ctx)
	go easy.Run(ctx)

	var s *Socket
	select {
	case s = <-promoted:
	case <-ctx.Done():
		t.Fatal("no birthday socket won")
	}
	select {
	case ev := <-hard.Events():
		if ev.Sock != s || ev.Addr != easyPeer.NAT.Mapped {
			t.Errorf("hard side: path %v on port %d, want %v on the adopted socket %d", ev.Addr, ev.Sock.Port(), easyPeer.NAT.Mapped, s.Port())
		}
	case <-ctx.Done():
		t.Fatal("hard side validated nothing")
	}
	select {
	case ev := <-easy.Events():
		if ev.Addr.Port() != s.Port() && ev.Addr.Port() != hs.Port() {
			t.Errorf("easy side: path %v, want port %d", ev.Addr, s.Port())
		}
	case <-ctx.Done():
		t.Fatal("easy side validated nothing")
	}
	if len(promoted) != 0 {
		t.Error("more than one socket won")
	}
}

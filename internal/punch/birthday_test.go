package punch

import (
	"context"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/enriqueesanchz/portal/internal/ticket"
)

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

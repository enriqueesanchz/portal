package punch

import (
	"context"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/enriqueesanchz/portal/internal/ticket"
)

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

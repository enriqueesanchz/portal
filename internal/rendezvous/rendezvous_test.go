package rendezvous

import (
	"crypto/ed25519"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/enriqueesanchz/portal/internal/punch"
	"github.com/enriqueesanchz/portal/internal/ticket"
)

func TestPublishFetch(t *testing.T) {
	store, keys := &MemStore{}, ticket.New().Keys()
	want := Record{Created: time.Unix(1700000000, 0), Peer: punch.Peer{
		NAT:       punch.NAT{Kind: punch.Symmetric, Delta: -2, Mapped: netip.MustParseAddrPort("203.0.113.1:5000")},
		Addrs:     []netip.AddrPort{netip.MustParseAddrPort("10.0.0.2:5000"), netip.MustParseAddrPort("[2001:db8::2]:5000")},
		Forwarded: netip.MustParseAddrPort("203.0.113.1:6000"),
	}}
	ex := NewExchange(store, keys)
	if err := ex.Publish(t.Context(), ticket.Host, want); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := ex.Fetch(t.Context(), ticket.Host); !ok || err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("Fetch = %+v, %v, %v", got, ok, err)
	}
	if _, ok, _ := ex.Fetch(t.Context(), ticket.Join); ok {
		t.Fatal("found a record in the empty slot")
	}
	// Another ticket can't read it, and records can't move between slots.
	if _, ok, _ := NewExchange(store, ticket.New().Keys()).Fetch(t.Context(), ticket.Host); ok {
		t.Fatal("other ticket read the record")
	}
	v, _, _, _ := store.Get(t.Context(), keys.Slot(ticket.Host).Public().(ed25519.PublicKey))
	store.Put(t.Context(), keys.Slot(ticket.Join), v, 1)
	if _, ok, err := ex.Fetch(t.Context(), ticket.Join); ok || err == nil {
		t.Fatal("record accepted from the wrong slot")
	}
}

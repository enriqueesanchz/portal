package punch

import (
	"errors"
	"net/netip"
	"testing"
)

// TestChoose checks the strategy for every pair of NAT kinds, and that
// the two sides always pick matching halves.
func TestChoose(t *testing.T) {
	kinds := []Kind{Unknown, Open, Cone, Symmetric, SymmetricRandom}
	peer := func(k Kind, fwd bool) Peer {
		p := Peer{NAT: NAT{Kind: k, Mapped: netip.MustParseAddrPort("203.0.113.1:4000")}}
		if fwd {
			p.Forwarded = netip.MustParseAddrPort("203.0.113.1:5000")
		}
		return p
	}
	// Without forwarded ports; rows are ours, columns the peer's.
	D, P, R, B, X := Direct, SprayPredicted, SprayRandom, Birthday, Strategy(255)
	want := [5][5]Strategy{
		//           unknown open cone sym sym-random
		/* unknown */ {D, D, D, P, D},
		/* open    */ {D, D, D, P, D},
		/* cone    */ {D, D, D, P, R},
		/* sym     */ {D, D, D, X, X},
		/* random  */ {D, D, B, X, X},
	}
	for i, l := range kinds {
		for j, r := range kinds {
			got, err := Choose(peer(l, false), peer(r, false))
			if w := want[i][j]; (w == X) != (err != nil) || (w != X && got != w) {
				t.Errorf("Choose(%s, %s) = %v, %v; want %v", l, r, got, err, w)
			}
			// A forward on either side makes every pair direct.
			for _, f := range [][2]bool{{true, false}, {false, true}} {
				if got, err := Choose(peer(l, f[0]), peer(r, f[1])); got != Direct || err != nil {
					t.Errorf("Choose(%s, %s) with forward %v = %v, %v; want direct", l, r, f, got, err)
				}
			}
			// The halves match: one side's random spray meets the
			// other's birthday sockets.
			back, _ := Choose(peer(r, false), peer(l, false))
			if (got == SprayRandom) != (back == Birthday) {
				t.Errorf("%s/%s: %v facing %v", l, r, got, back)
			}
		}
	}
	if got, err := Choose(peer(Cone, false), Peer{NAT: NAT{Kind: Symmetric}}); got != Direct || err != nil {
		t.Errorf("no mapped address to aim at: %v, %v", got, err)
	}
	if err := Feasible(peer(Symmetric, false), peer(SymmetricRandom, false)); !errors.Is(err, ErrNoPath) {
		t.Errorf("Feasible(symmetric, random) = %v", err)
	}
}

func TestPredict(t *testing.T) {
	p := predict(NAT{Mapped: netip.MustParseAddrPort("1.2.3.4:65530"), Delta: 1}, 100)
	if len(p) != 5 || p[0] != 65531 {
		t.Errorf("predict near the top of the range: %v", p)
	}
}

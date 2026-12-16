package punch

import (
	"errors"
	"fmt"
	"time"
)

// Every pair of peers probes each other's candidates (LAN addresses, the
// public mapping, a forwarded port) and answers pings from anywhere with
// the ticket. That is enough unless a NAT picks a new port for every
// destination; then one side must also guess, and the Strategy says how.
// It depends only on the two NAT kinds and forwarded ports, so both sides
// pick matching halves without talking.

// Strategy is what a side does beyond probing the peer's candidates.
type Strategy uint8

const (
	// Direct: candidates are enough. Either NAT keeps one mapping for
	// every destination, or a router forwards a port, which takes packets
	// from anywhere.
	Direct Strategy = iota
	// SprayPredicted: the peer's NAT allocates ports sequentially, so we
	// probe the ports after its last observed mapping (spray.go).
	SprayPredicted
	// SprayRandom: the peer's NAT allocates random ports and ours is a
	// cone: we are the easy side of the birthday attack (birthday.go) and
	// probe random ports of its address.
	SprayRandom
	// Birthday: we are the hard side of the birthday attack: our NAT
	// allocates random ports and the peer's is a cone, so we open many
	// sockets for the peer's random probes to land on.
	Birthday
)

func (s Strategy) String() string {
	return [...]string{"direct", "spray predicted ports", "spray random ports", "birthday sockets"}[s]
}

// ErrNoPath is wrapped by every hole-punching failure.
var ErrNoPath = errors.New("no direct path")

// Choose returns our half of the strategy for a pair, or an error wrapping
// ErrNoPath if no path is possible without a relay: both NATs symmetric
// and no forwarded port. Then neither side has an address the other could
// aim at.
//
// With a forwarded port, nothing is sprayed: a spray probe that lands on
// the port the peer's NAT opened towards our forwarded one would take that
// flow over, through our NAT's regular mapping, which the peer's NAT
// filters.
func Choose(self, peer Peer) (Strategy, error) {
	if self.Forwarded.IsValid() || peer.Forwarded.IsValid() {
		return Direct, nil
	}
	l, r := self.NAT.Kind, peer.NAT.Kind
	switch {
	case l.IsSymmetric() && r.IsSymmetric():
		return Direct, fmt.Errorf("%w: both sides are behind symmetric NATs and neither router forwards a port (ours: %s, peer: %s)",
			ErrNoPath, l, r)
	case !peer.NAT.Mapped.IsValid():
		return Direct, nil // nothing to aim at; the peer's probes may still reach us
	case r == Symmetric:
		return SprayPredicted, nil
	case r == SymmetricRandom && l == Cone:
		return SprayRandom, nil
	case l == SymmetricRandom && r == Cone:
		return Birthday, nil
	}
	return Direct, nil
}

// Feasible reports whether a path is possible at all; see Choose.
func Feasible(self, peer Peer) error {
	_, err := Choose(self, peer)
	return err
}

// pacer spreads sweeps over a list across ticks: at most perTick items per
// tick, and a new sweep at most once per period.
type pacer struct {
	n, perTick int
	period     time.Duration
	pos        int
	start      time.Time
}

// next returns the range of items due now.
func (p *pacer) next(now time.Time) (lo, hi int) {
	if p.start.IsZero() {
		p.start = now
	}
	if p.pos >= p.n && now.Sub(p.start) >= p.period {
		p.pos, p.start = 0, now
	}
	lo, hi = p.pos, min(p.pos+p.perTick, p.n)
	p.pos = hi
	return lo, hi
}

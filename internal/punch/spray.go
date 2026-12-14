package punch

import (
	"math/rand/v2"
	"net/netip"
	"time"
)

// A spray probes ports of the peer's public IP that its NAT may pick for
// us, on top of its known candidates. Two strategies spray (see Choose):
//
//   - SprayPredicted, for a NAT that allocates ports sequentially: the
//     sprayWindow ports after its last observed mapping, swept once a
//     second;
//   - SprayRandom, the easy side of the birthday attack (birthday.go):
//     every port in random order, continuously, while the peer holds many
//     ports open.
//
// A probe that lands answers like any other and validates the path.

const (
	sprayWindow  = 512 // predicted ports tried for a sequential symmetric peer
	sprayPerTick = 40  // => 2000 pps while spraying
	sprayPeriod  = time.Second
)

type spray struct {
	ip    netip.Addr
	ports []uint16
	pace  pacer
}

func newSpray(ip netip.Addr, ports []uint16) *spray {
	return &spray{ip: ip, ports: ports, pace: pacer{n: len(ports), perTick: sprayPerTick, period: sprayPeriod}}
}

// due appends the probes due now, sent from sock. s may be nil.
func (s *spray) due(now time.Time, sock *Socket, out []targetKey) []targetKey {
	if s == nil {
		return out
	}
	lo, hi := s.pace.next(now)
	for _, port := range s.ports[lo:hi] {
		out = append(out, targetKey{sock, via64(sock.nat64, netip.AddrPortFrom(s.ip, port))})
	}
	return out
}

// predict lists the ports a sequential symmetric NAT is likely to allocate
// next. Other traffic from the peer's network consumes ports too, so the
// whole window after the last observed mapping is covered, not just
// multiples of the measured delta.
func predict(n NAT, window int) []uint16 {
	step := 1
	if n.Delta < 0 {
		step = -1
	}
	out := make([]uint16, 0, window)
	for i, port := 1, int(n.Mapped.Port()); i <= window; i++ {
		q := port + i*step
		if q < 1024 || q > 65535 {
			break
		}
		out = append(out, uint16(q))
	}
	return out
}

// randomPorts returns every port above 1023 in random order, so no probe
// repeats within a sweep.
func randomPorts() []uint16 {
	out := make([]uint16, 0, 65536-1024)
	for p := 1024; p <= 65535; p++ {
		out = append(out, uint16(p))
	}
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

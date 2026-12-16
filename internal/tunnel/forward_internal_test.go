package tunnel

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestReassembleStale(t *testing.T) {
	u := &udpTable{partial: map[partKey]*partial{}}
	frag := func(msg uint16, i, count byte, s string) []byte {
		return append([]byte{byte(msg >> 8), byte(msg), i, count}, s...)
	}
	if got := u.reassemble(1, frag(7, 1, 2, "old")); got != nil {
		t.Fatalf("got %q from one of two fragments", got)
	}
	// A fragment older than partialAge must not be joined with a new
	// datagram's that has the same message number.
	u.partial[partKey{1, 7}].since = time.Now().Add(-2 * partialAge)
	if got := u.reassemble(1, frag(7, 0, 2, "new0")); got != nil {
		t.Fatalf("joined with a stale fragment: %q", got)
	}
	if got := string(u.reassemble(1, frag(7, 1, 2, "new1"))); got != "new0new1" {
		t.Fatalf("got %q, want new0new1", got)
	}
}

// The peer forgetting a flow we opened drops it here too, so the next
// datagram from our client announces it again; flows the peer opened are
// the peer's to close.
func TestUDPClosed(t *testing.T) {
	u := &udpTable{flows: map[uint32]*udpFlow{
		1: {local: &net.UDPConn{}},  // ours: -L
		2: {remote: &net.UDPConn{}}, // the peer's: -x
	}}
	u.closed(1)
	u.closed(2)
	if _, ok := u.flows[1]; ok {
		t.Error("our flow survived the peer closing it")
	}
	if _, ok := u.flows[2]; !ok {
		t.Error("the peer closed a flow it opened itself")
	}
}

// TestFragmentRandom sends random datagrams, some fragmented, over a
// random lossy, reordering network, and checks that each one delivered is
// exactly one that was sent on its flow. Set PORTAL_SEED to replay a run.
func TestFragmentRandom(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	if s := os.Getenv("PORTAL_SEED"); s != "" {
		seed, _ = strconv.ParseUint(s, 10, 64)
	}
	t.Logf("PORTAL_SEED=%d", seed)
	r := rand.New(rand.NewPCG(seed, seed))
	clock := time.Unix(0, 0)
	now = func() time.Time { return clock }
	defer func() { now = time.Now }()
	rounds := 8
	if testing.Short() {
		rounds = 2
	}
	for range rounds {
		fragmentRound(t, r, &clock)
	}
}

func fragmentRound(t *testing.T, r *rand.Rand, clock *time.Time) {
	u := &udpTable{partial: map[partKey]*partial{}}
	msg := uint16(r.Uint32()) // start anywhere, so it wraps sometimes
	// From none to heavy; rare losses leave partial datagrams around the
	// longest, until their message number comes round again.
	loss := []float64{0, 1e-5, 1e-4, 1e-3, 0.01, 0.2}[r.IntN(6)]
	// 10 µs to 10 ms apart: below ~30 µs, message numbers wrap before
	// partial datagrams get old enough to be dropped.
	gap := time.Duration(10*math.Pow(1000, r.Float64())) * time.Microsecond
	window := 1 + r.IntN(64) // how far a datagram may be reordered
	limit := 1100 + r.IntN(400)
	ids := []uint32{1, 2, r.Uint32() >> 1, math.MaxUint32}

	sentOn := map[uint32]map[string]bool{}
	var inflight [][]byte
	delivered, total := 0, 0
	deliver := func(d []byte) {
		id, payload := u.decode(d)
		if payload == nil {
			return
		}
		if !sentOn[id][string(payload)] {
			t.Fatalf("flow %d delivered %d bytes never sent on it", id, len(payload))
		}
		delivered++
	}
	n := 200 + r.IntN(1000)
	if r.IntN(2) == 0 {
		n = 70000 // past a wrap of the message number
	}
	for seq := range n {
		*clock = clock.Add(gap)
		id := ids[r.IntN(len(ids))]
		size := 1000 + r.IntN(8000)
		if r.IntN(50) == 0 {
			size = r.IntN(65508)
		}
		// Unique and random enough to tell datagrams apart.
		payload := binary.BigEndian.AppendUint64(make([]byte, 0, size), uint64(seq))
		for len(payload) < size {
			payload = binary.LittleEndian.AppendUint64(payload, r.Uint64())
		}
		payload = payload[:size]
		if sentOn[id] == nil {
			sentOn[id] = map[string]bool{}
		}
		sentOn[id][string(payload)] = true
		total++
		if r.IntN(500) == 0 { // path MTU discovery moves the limit
			limit = 1100 + r.IntN(400)
		}
		var ds [][]byte
		whole := binary.AppendUvarint(nil, uint64(id)<<1)
		if len(whole)+size <= limit {
			ds = [][]byte{append(whole, payload...)}
		} else {
			msg++
			ds = fragment(id, msg, payload, limit)
			if ds == nil {
				t.Fatalf("can't fragment %d bytes into %d", size, limit)
			}
		}
		for _, d := range ds {
			if len(d) > limit {
				t.Fatalf("fragment of %d bytes, limit %d", len(d), limit)
			}
			if r.Float64() < loss {
				continue
			}
			inflight = append(inflight, d)
		}
		for len(inflight) > window {
			i := r.IntN(len(inflight))
			deliver(inflight[i])
			inflight = slices.Delete(inflight, i, i+1)
		}
		if len(u.partial) > maxPartial {
			t.Fatalf("%d partial datagrams kept, max %d", len(u.partial), maxPartial)
		}
	}
	for _, d := range inflight {
		deliver(d)
	}
	if loss == 0 && window == 1 && delivered != total {
		t.Fatalf("lossless in-order network delivered %d of %d", delivered, total)
	}
}

// FuzzDecode feeds arbitrary datagrams, fragments or not, to the receiver.
func FuzzDecode(f *testing.F) {
	f.Add([]byte{2, 'h', 'i'})
	for _, d := range fragment(3, 9, make([]byte, 3000), 1200) {
		f.Add(d)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		u := &udpTable{partial: map[partKey]*partial{}}
		// Split the input into datagrams so fragments can complete.
		for len(b) > 0 {
			n := min(len(b), 1+int(b[0])%64)
			_, _ = u.decode(b[:n])
			b = b[n:]
		}
		if len(u.partial) > maxPartial {
			t.Fatalf("%d partial datagrams kept", len(u.partial))
		}
	})
}

// TestReassembleWrap: a fragment whose sibling was lost must not be joined
// with the datagram that reuses its message number 65536 datagrams later,
// which at ~350 Mbit/s of 1316-byte datagrams is well within partialAge.
func TestReassembleWrap(t *testing.T) {
	clock := time.Unix(0, 0)
	now = func() time.Time { return clock }
	defer func() { now = time.Now }()
	u := &udpTable{partial: map[partKey]*partial{}}
	deliver := func(d []byte) []byte { _, p := u.decode(d); return p }

	old := fragment(1, 0, bytes.Repeat([]byte("o"), 1500), 1200)
	deliver(old[0])                        // old[1] is lost
	for m := 1; m <= math.MaxUint16; m++ { // 65535 more, 30 µs apart
		clock = clock.Add(30 * time.Microsecond)
		for _, d := range fragment(2, uint16(m), make([]byte, 1500), 1200) {
			deliver(d)
		}
	}
	clock = clock.Add(30 * time.Microsecond)
	fresh := fragment(1, 0, bytes.Repeat([]byte("n"), 1500), 1200) // number 0 again
	if got := deliver(fresh[1]); got != nil {
		t.Fatalf("joined a stale fragment: %q…", got[:10])
	}
	if got := deliver(fresh[0]); !bytes.Equal(got, bytes.Repeat([]byte("n"), 1500)) {
		t.Fatalf("got %d bytes, want the new datagram", len(got))
	}
}

// FuzzReadFrame: a stripe from the peer, however malformed, never panics
// or yields a frame larger than a chunk.
func FuzzReadFrame(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 'a', 'b', 'c'})
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bytes.NewReader(b)
		buf := make([]byte, 0, frameHdr+chunkSize)
		for readFrame(r, &buf) == nil {
			if len(buf) > frameHdr+chunkSize {
				t.Fatalf("frame of %d bytes", len(buf))
			}
		}
	})
}

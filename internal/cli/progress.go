package cli

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/enriqueesanchz/portal/internal/connect"
	"github.com/enriqueesanchz/portal/internal/punch"
	"github.com/enriqueesanchz/portal/internal/ticket"
)

// progress turns connection events into status lines. What it shows is
// what helps the user act: whether the network allows a direct path, what
// we are waiting for, and where the peer is. Protocol details (STUN
// servers, DHT nodes, probe counts) stay behind --verbose.
func progress(s *status) func(connect.Event) {
	return func(ev connect.Event) {
		switch {
		case ev.Step == connect.StepNetwork && !ev.Done:
			s.begin(ev.Step, "Checking your network", nil)
		case ev.Step == connect.StepNetwork:
			s.end(ev.Step, describeNAT(ev.NAT))
		case ev.Step == connect.StepPortmap && ev.Forwarded.IsValid():
			// Not a step of its own: it finishes while others run.
			s.done("Router forwards " + ev.Forwarded.String() + " to us · " + ev.Via)
		case ev.Step == connect.StepPortmap:
			if ev.NAT.Kind.IsSymmetric() {
				s.note("  Peers behind symmetric NATs (mobile data, some offices) won't reach you.")
			}
		case ev.Step == connect.StepPublish && !ev.Done:
			s.begin(ev.Step, "Publishing to the DHT", nil)
		case ev.Step == connect.StepPublish:
			s.end(ev.Step, "Published to the DHT")
		case ev.Step == connect.StepWait && !ev.Done:
			s.begin(ev.Step, "Waiting for the peer", func() string {
				left := time.Until(ev.Expires).Round(time.Second)
				return fmt.Sprintf("expires in %d:%02d", int(left.Minutes()), int(left.Seconds())%60)
			})
		case ev.Step == connect.StepWait:
			s.end(ev.Step, "Peer found · "+peerNAT(ev.PeerNAT))
		case ev.Step == connect.StepLookup && !ev.Done:
			s.begin(ev.Step, "Looking up the ticket", nil)
		case ev.Step == connect.StepLookup:
			s.end(ev.Step, "Ticket found · host "+peerNAT(ev.PeerNAT))
		case ev.Step == connect.StepAnswer && !ev.Done:
			s.begin(ev.Step, "Sending your address to the host", nil)
		case ev.Step == connect.StepAnswer:
			s.end(ev.Step, "Address sent to the host")
		case ev.Step == connect.StepPunch && !ev.Done:
			s.begin(ev.Step, "Opening a direct path", nil)
		case ev.Step == connect.StepPunch:
			s.end(ev.Step, "Direct path to "+ev.Addr.String())
		case ev.Step == connect.StepSecure && !ev.Done:
			s.begin(ev.Step, "Securing the connection", nil)
		case ev.Step == connect.StepSecure:
			// The e2e suite waits for "Peer connected".
			s.end(ev.Step, "Peer connected from "+ev.Addr.Addr().String()+" · rtt "+rttStr(ev.RTT)+" · post-quantum encrypted")
		}
	}
}

func describeNAT(n punch.NAT) string {
	addr := n.Mapped.String()
	switch n.Kind {
	case punch.Open:
		return "Public address " + addr + " · no NAT"
	case punch.Cone:
		return "Public address " + addr + " · cone NAT"
	case punch.Symmetric:
		return "Public address " + addr + " · symmetric NAT"
	case punch.SymmetricRandom:
		return "Public address " + addr + " · symmetric NAT (random ports)"
	}
	return "Public address " + addr + " · NAT type unknown"
}

func peerNAT(k punch.Kind) string {
	switch k {
	case punch.Open:
		return "not behind a NAT"
	case punch.Cone:
		return "behind a cone NAT"
	case punch.Symmetric:
		return "behind a symmetric NAT"
	case punch.SymmetricRandom:
		return "behind a symmetric NAT (random ports)"
	}
	return "behind an unknown NAT"
}

// showTicket prints the ticket on a line of its own, so it can be selected
// with a double click and found by scripts (^[a-z2-7]{56}$).
func showTicket(s *status, t ticket.Ticket, fifo string) {
	s.note("")
	s.say("%s", s.paint(bold, t.String()))
	if fifo != "" {
		s.say("fifo: %s", fifo)
	}
	s.note("On the other side, run: portal TICKET · valid %d min, one use", int(ticket.Lifetime.Minutes()))
	s.note("")
}

// confirmPrompt shows the code next to the question, with the live line
// hidden while the user answers.
func confirmPrompt(ctx context.Context, s *status, ask connect.Prompter) connect.Prompter {
	if ask == nil {
		return nil
	}
	return func(remote netip.Addr, code string) (bool, error) {
		s.pause()
		defer s.resume()
		s.say("Peer at %s. Code: %s", remote, s.paint(bold, code))
		// Reading the terminal can't be interrupted, and Ctrl+C must not
		// count as an answer: give up on the read instead.
		type answer struct {
			ok  bool
			err error
		}
		got := make(chan answer, 1)
		go func() {
			ok, err := ask(remote, code)
			got <- answer{ok, err}
		}()
		select {
		case a := <-got:
			return a.ok, a.err
		case <-ctx.Done():
			s.say("")
			return false, ctx.Err()
		}
	}
}

// meter counts the bytes of the pipe: payload only, so totals match what
// the user piped in. With forwards there is no single pipe, so it reads the
// connection's own counters instead.
type meter struct {
	up, down atomic.Int64
	start    time.Time
	conn     *quic.Conn // the main connection
	wire     bool

	mu    sync.Mutex
	lanes []*quic.Conn // forwarded connections are spread over these too
}

// watch passes the session's lanes on, counting their traffic as well.
func (m *meter) watch(lanes <-chan *quic.Conn) <-chan *quic.Conn {
	out := make(chan *quic.Conn, connect.MaxLanes) // never blocks, like lanes
	go func() {
		defer close(out)
		for l := range lanes {
			m.mu.Lock()
			m.lanes = append(m.lanes, l)
			m.mu.Unlock()
			out <- l
		}
	}()
	return out
}

func (m *meter) totals() (up, down int64) {
	if !m.wire {
		return m.up.Load(), m.down.Load()
	}
	m.mu.Lock()
	conns := append([]*quic.Conn{m.conn}, m.lanes...)
	m.mu.Unlock()
	for _, c := range conns {
		st := c.ConnectionStats()
		up += int64(st.BytesSent)
		down += int64(st.BytesReceived)
	}
	return up, down
}

type countReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// countWriter counts what it writes, calls first once before the first
// write, and remembers whether the output so far ends a line.
type countWriter struct {
	w     io.Writer
	n     *atomic.Int64
	first func()
	once  sync.Once
	last  atomic.Int32 // last byte written plus one; 0 before any
}

func (c *countWriter) Write(p []byte) (int, error) {
	if c.first != nil && len(p) > 0 {
		c.once.Do(c.first)
	}
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	if n > 0 {
		c.last.Store(int32(p[n-1]) + 1)
	}
	return n, err
}

func (c *countWriter) endsLine() bool { l := c.last.Load(); return l == 0 || l == '\n'+1 }

// liveLine returns the transfer line for status.show: totals, the current
// rate of the busier direction, and the RTT. It is only called with the
// status lock held, so its state needs no lock of its own.
func (m *meter) liveLine(s *status) func() string {
	var prevAt time.Time
	var prev int64
	rate := -1.0 // unknown until the first full sample
	return func() string {
		up, down := m.totals()
		now, busy := time.Now(), max(up, down)
		switch {
		case prevAt.IsZero():
			prevAt, prev = now, busy
		case now.Sub(prevAt) >= 250*time.Millisecond:
			r := float64(busy-prev) / now.Sub(prevAt).Seconds()
			if rate < 0 {
				rate = r
			}
			rate = 0.5*rate + 0.5*r // smooth, but follow changes within a second
			prevAt, prev = now, busy
		}
		info := "rtt " + rttStr(m.conn.ConnectionStats().SmoothedRTT)
		if rate >= 0 {
			info = bytesStr(int64(rate)) + "/s · " + info
		}
		return fmt.Sprintf("%s %-9s %s %-9s %s", s.paint(cyan, "↑"), bytesStr(up),
			s.paint(cyan, "↓"), bytesStr(down), s.paint(dim, info))
	}
}

func rttStr(d time.Duration) string {
	if d < time.Millisecond {
		return "<1 ms"
	}
	return fmt.Sprintf("%d ms", d.Milliseconds())
}

// summary describes the finished pipe, leaving out an idle direction.
func (m *meter) summary() string {
	up, down := m.totals()
	took := time.Since(m.start)
	var parts []string
	if up > 0 || down == 0 {
		parts = append(parts, "sent "+bytesStr(up))
	}
	if down > 0 {
		parts = append(parts, "received "+bytesStr(down))
	}
	text := strings.Join(parts, ", ")
	shown := max(took.Round(time.Millisecond), time.Millisecond)
	if took >= time.Second {
		shown = took.Round(100 * time.Millisecond)
	}
	text = strings.ToUpper(text[:1]) + text[1:] + " in " + shown.String()
	if busy := max(up, down); took >= time.Second { // a rate over less is noise
		text += fmt.Sprintf(" · %s/s", bytesStr(int64(float64(busy)/took.Seconds())))
	}
	return text
}

func bytesStr(n int64) string {
	const unit = 1000
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	f, i := float64(n), 0
	for f >= unit && i < 4 {
		f /= unit
		i++
	}
	return fmt.Sprintf("%.1f %s", f, [...]string{"B", "kB", "MB", "GB", "TB"}[i])
}

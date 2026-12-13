package cli

import (
	"regexp"
	"strings"
	"testing"

	"github.com/enriqueesanchz/portal/internal/connect"
)

// screen replays carriage returns and line erases like a terminal would.
func screen(raw string) string {
	var lines []string
	for _, l := range strings.Split(raw, "\n") {
		if i := strings.LastIndex(l, "\r"); i >= 0 {
			l = l[i+1:]
		}
		lines = append(lines, strings.ReplaceAll(l, "\x1b[2K", ""))
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n")
}

func TestStatusLive(t *testing.T) {
	var b strings.Builder
	s := newStatus(&b, true, false, false)
	s.begin(connect.StepWait, "Waiting for the peer", nil)
	s.end(connect.StepPunch, "Direct path") // the handshake beat the DHT record
	s.end(connect.StepWait, "Peer found")   // late: must not be printed
	s.begin(connect.StepSecure, "Securing", nil)
	s.fail()
	s.close()
	want := "✓ Direct path\n✗ Securing"
	if got := screen(b.String()); got != want {
		t.Fatalf("screen:\n%s\nwant:\n%s", got, want)
	}
}

func TestStatusPlainAndQuiet(t *testing.T) {
	for _, quiet := range []bool{false, true} {
		var b strings.Builder
		s := newStatus(&b, false, false, quiet)
		s.begin(connect.StepNetwork, "Checking", nil)
		s.end(connect.StepNetwork, "Public address 192.0.2.1:9 · cone NAT")
		s.note("only on a terminal")
		s.say("ticketline")
		s.fail()
		s.close()
		want := "Public address 192.0.2.1:9 · cone NAT\nticketline\n"
		if quiet {
			want = "ticketline\n"
		}
		if b.String() != want || regexp.MustCompile("\x1b").MatchString(b.String()) {
			t.Errorf("quiet=%v: got %q, want %q", quiet, b.String(), want)
		}
	}
}

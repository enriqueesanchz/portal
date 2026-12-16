package cli

import (
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/enriqueesanchz/portal/internal/connect"
	"github.com/enriqueesanchz/portal/internal/ticket"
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

func TestTicketSplitBySpaces(t *testing.T) {
	tk := ticket.New().String()
	o, err := parse([]string{tk[:20], "-v", tk[20:40], tk[40:]}, io.Discard)
	if err != nil || o.ticket != tk || !o.verbose {
		t.Fatalf("split ticket: %v, %+v", err, o)
	}
	if _, err := parse([]string{tk, "extra"}, io.Discard); err == nil {
		t.Fatal("a ticket plus another word was accepted")
	}
}

func TestLanesFlag(t *testing.T) {
	t.Setenv("PORTAL_LANES", "2")
	for args, want := range map[string]int{"": 2, "--lanes 1": 1, "--lanes 16": 16, "--lanes 0": -1, "--lanes 17": -1} {
		o, err := parse(strings.Fields(args), io.Discard)
		if want < 0 {
			if err == nil {
				t.Errorf("%q accepted", args)
			}
		} else if err != nil || o.lanes != want {
			t.Errorf("%q: got %v, %v; want %d", args, o, err, want)
		}
	}
}

func TestTruncateKeepsEscapes(t *testing.T) {
	line := "\x1b[36m⠋\x1b[0m Sending your address · Opening"
	if got := truncate(line, 9); got != "\x1b[36m⠋\x1b[0m Sending\x1b[0m" {
		t.Errorf("got %q", got)
	}
	if got := truncate("short", 10); got != "short" {
		t.Errorf("got %q", got)
	}
	// Without colours (NO_COLOR) no escape sequence is added.
	if got := truncate("plain text here", 5); got != "plain" {
		t.Errorf("got %q", got)
	}
}

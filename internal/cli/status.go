package cli

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/enriqueesanchz/portal/internal/connect"
)

// status renders progress on stderr. On a terminal, the steps in progress
// share one line with a spinner that is redrawn in place, and each finished
// step becomes a permanent line. Elsewhere (logs, scripts) only finished
// steps are printed, as plain lines.
type status struct {
	mu     sync.Mutex
	w      io.Writer
	live   bool
	color  bool
	quiet  bool
	width  func() int  // terminal columns, 0 if unknown
	front  func() bool // whether we may draw: not while a background job
	active []step
	last   connect.Step // highest finished step, -1 for none
	ticker func() string
	drawn  bool
	paused bool
	frame  int
	stop   chan struct{}
	exited chan struct{}
}

type step struct {
	id     connect.Step
	label  string
	since  time.Time
	detail func() string
}

func newStatus(w io.Writer, live, color, quiet bool) *status {
	s := &status{w: w, live: live, color: color, quiet: quiet, last: -1,
		stop: make(chan struct{}), exited: make(chan struct{})}
	if !live {
		close(s.exited)
		return s
	}
	go func() {
		defer close(s.exited)
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-s.stop:
				return
			case <-t.C:
				s.mu.Lock()
				s.frame++
				s.redraw()
				s.mu.Unlock()
			}
		}
	}()
	return s
}

const (
	bold  = "\x1b[1m"
	dim   = "\x1b[2m"
	red   = "\x1b[31m"
	green = "\x1b[32m"
	cyan  = "\x1b[36m"
	reset = "\x1b[0m"
)

func (s *status) paint(style, text string) string {
	if !s.color || text == "" {
		return text
	}
	return style + text + reset
}

// begin shows a step as in progress; detail, if not nil, is redrawn with it.
func (s *status) begin(id connect.Step, label string, detail func() string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id < s.last {
		return
	}
	s.active = append(s.active, step{id, label, time.Now(), detail})
	s.redraw()
}

// end turns a step into a permanent "✓ text" line. Steps that started
// before it and are still shown finished implicitly: the host learns that
// the peer showed up from its QUIC handshake as often as from the DHT.
func (s *status) end(id connect.Step, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id < s.last {
		return
	}
	s.last = id
	var took time.Duration
	kept := s.active[:0]
	for _, a := range s.active {
		switch {
		case a.id == id:
			took = time.Since(a.since)
		case a.id > id:
			kept = append(kept, a)
		}
	}
	s.active = kept
	if s.quiet {
		s.redraw()
		return
	}
	line := s.paint(green, "✓") + " " + text
	if !s.live {
		line = text
	} else if took >= 100*time.Millisecond {
		line += "  " + s.paint(dim, fmt.Sprintf("%.1fs", took.Seconds()))
	}
	s.print(line)
}

// fail marks the steps in progress as failed; the error follows separately.
func (s *status) fail() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.active {
		if s.live && !s.quiet {
			s.print(s.paint(red, "✗") + " " + a.label)
		}
	}
	s.active = nil
	s.ticker = nil
	s.redraw()
}

// say prints a permanent line, even when quiet (tickets, warnings).
func (s *status) say(format string, a ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.print(fmt.Sprintf(format, a...))
}

// done prints a "✓ text" line that is not tied to a step.
func (s *status) done(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.quiet:
	case s.live:
		s.print(s.paint(green, "✓") + " " + text)
	default:
		s.print(text)
	}
}

// note prints a permanent line that only matters to someone watching.
func (s *status) note(format string, a ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live && !s.quiet {
		s.print(s.paint(dim, fmt.Sprintf(format, a...)))
	}
}

// show sets the live line shown while nothing is in progress (transfer
// stats); nil removes it.
func (s *status) show(f func() string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ticker = f
	s.redraw()
}

// pause hides the live line until resume, so a prompt can use the terminal.
func (s *status) pause() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clear()
	s.paused = true
}

func (s *status) resume() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.paused = false
	s.redraw()
}

func (s *status) close() {
	if s.live {
		close(s.stop)
	}
	<-s.exited
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clear()
}

// print writes a permanent line above the live one. Callers hold mu.
func (s *status) print(line string) {
	s.clear()
	fmt.Fprintln(s.w, line)
	s.redraw()
}

func (s *status) clear() {
	if s.drawn {
		fmt.Fprint(s.w, "\r\x1b[2K")
		s.drawn = false
	}
}

var spinner = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

func (s *status) redraw() {
	if !s.live || s.paused || s.quiet || s.front != nil && !s.front() {
		return
	}
	var line string
	switch {
	case len(s.active) > 0:
		labels := make([]string, len(s.active))
		for i, a := range s.active {
			labels[i] = a.label
		}
		line = s.paint(cyan, spinner[s.frame%len(spinner)]) + " " + strings.Join(labels, " · ")
		// Waits get a countdown or a clock, so a slow step doesn't look hung.
		switch a := s.active[len(s.active)-1]; {
		case a.detail != nil:
			line += "  " + s.paint(dim, a.detail())
		case time.Since(a.since) >= 2*time.Second:
			line += "  " + s.paint(dim, fmt.Sprintf("%ds", int(time.Since(a.since).Seconds())))
		}
	case s.ticker != nil:
		line = s.ticker()
	}
	// A line longer than the terminal wraps, and only its last row could be
	// erased on the next redraw.
	if s.width != nil {
		if w := s.width(); w > 1 {
			line = truncate(line, w-1)
		}
	}
	s.clear()
	if line != "" {
		fmt.Fprint(s.w, line)
		s.drawn = true
	}
}

// truncate cuts line to n visible characters, skipping escape sequences.
func truncate(line string, n int) string {
	visible := 0
	for i := 0; i < len(line); {
		if line[i] == '\x1b' {
			j := strings.IndexByte(line[i:], 'm')
			if j < 0 {
				break
			}
			i += j + 1
			continue
		}
		if visible == n {
			if strings.Contains(line[:i], "\x1b") {
				return line[:i] + reset
			}
			return line[:i]
		}
		_, size := utf8.DecodeRuneInString(line[i:])
		i += size
		visible++
	}
	return line
}

// Package tunnel moves bytes over an authenticated QUIC connection: one
// stream for stdin/stdout (striped over all lanes when there are several, see
// stripe.go), one stream per forwarded TCP connection, and QUIC datagrams for
// forwarded UDP.
package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// Application error codes, for streams and for the connection.
const (
	codeDone        quic.ApplicationErrorCode = 0
	codeInterrupted quic.ApplicationErrorCode = 2
	codeClosedOut   quic.ApplicationErrorCode = 3
	codeOutputGone  quic.StreamErrorCode      = 3
	codeForbidden   quic.StreamErrorCode      = 4
	codeDialFailed  quic.StreamErrorCode      = 5
	codeLaneLost    quic.ApplicationErrorCode = 4
)

// Stream types, sent as the first byte of every data stream.
const (
	streamPipe   = 1
	streamTCP    = 2
	streamStripe = 3 // unidirectional: one of the pipe's stripes (stripe.go)
)

// Control messages: type(1) length(2) payload.
const (
	ctlDone       = 1 // we read the whole pipe stream
	ctlUDPOpen    = 2 // flow id(4) target
	ctlUDPRefused = 3 // flow id(4)
)

// ErrInterrupted is returned when ctx is cancelled (Ctrl+C).
var ErrInterrupted = errors.New("interrupted")

// gracePeriod is how long an interrupted tunnel may take to flush.
const gracePeriod = 3 * time.Second

// Options says what to carry.
type Options struct {
	Input      io.Reader // nil sends nothing; must return io.EOF once ctx is done
	Output     io.Writer
	Expose     []Target  // what the peer may reach through us
	Local      []Forward // our listeners that reach through the peer
	Persistent bool      // keep running once the pipe is done
	Log        *slog.Logger
	Warn       func(string, ...any)
}

type tunnel struct {
	conn *quic.Conn
	ctrl *quic.Stream

	lanesMu sync.Mutex
	lanes   []*quic.Conn
	next    atomic.Uint32 // round robin over conn and lanes
	striper *striper
	striped bool // the pipe is striped, as lanes were agreed on
	host    bool
	opts    Options
	ctrlMu  sync.Mutex

	sent, received, peerDone chan struct{}
	peerDoneOnce             sync.Once
	outputGone               atomic.Bool
	udp                      udpTable
}

// Run serves the tunnel until the pipe is done in both directions (unless
// Persistent), the peer closes the connection, or ctx is cancelled. lanes
// delivers extra connections to the same peer as they come up
// (connect.Session.Lanes); nil if the peers agreed on none.
func Run(ctx context.Context, conn *quic.Conn, ctrl *quic.Stream, host bool, lanes <-chan *quic.Conn, opts Options) error {
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if opts.Warn == nil {
		opts.Warn = func(string, ...any) {}
	}
	t := &tunnel{
		conn: conn, ctrl: ctrl, host: host, opts: opts, striped: lanes != nil,
		sent: make(chan struct{}), received: make(chan struct{}), peerDone: make(chan struct{}),
	}
	t.udp.init(t)
	connCtx := conn.Context()

	go t.readControl()
	go t.acceptStreams(connCtx, conn)
	defer t.closeLanes()
	go t.udp.receive(connCtx)
	for _, f := range opts.Local {
		if err := t.listen(connCtx, f); err != nil {
			conn.CloseWithError(codeDone, "")
			return err
		}
	}
	if t.striped {
		t.striper = newStriper(onlyWriter{t.opts.Output})
		go t.acceptStripes(connCtx, conn)
		if err := t.openStripe(ctx, conn); err != nil {
			return t.closeReason(err)
		}
		go t.pipeStriped(t.striper)
	} else if !host {
		if err := t.openPipe(ctx); err != nil {
			return t.closeReason(err)
		}
	}
	// The data doesn't wait for lanes: each one adds a stripe when it is up.
	go func() {
		for {
			select {
			case l, ok := <-lanes:
				if !ok {
					return
				}
				t.addLane(connCtx, l)
				go t.acceptStripes(connCtx, l)
				t.openStripe(connCtx, l)
			case <-connCtx.Done():
				return
			}
		}
	}()

	finished := t.pipeFinished()
	if opts.Persistent {
		finished = nil
	}
	select {
	case <-finished:
		conn.CloseWithError(codeDone, "")
		return nil
	case <-connCtx.Done():
		if t.outputGone.Load() {
			return nil
		}
		return t.closeReason(context.Cause(connCtx))
	case <-ctx.Done():
	}
	// Interrupted: Input now drains to EOF; give the pipe a moment to flush.
	select {
	case <-finished:
	case <-connCtx.Done():
	case <-time.After(gracePeriod):
	}
	conn.CloseWithError(codeInterrupted, "interrupted")
	return ErrInterrupted
}

// pipeFinished closes when both directions are done and the peer has read
// everything we sent. Closing the connection any earlier could discard data
// still in flight, since CONNECTION_CLOSE doesn't wait for acknowledgements.
func (t *tunnel) pipeFinished() <-chan struct{} {
	ch := make(chan struct{})
	go func() {
		<-t.sent
		<-t.received
		<-t.peerDone
		close(ch)
	}()
	return ch
}

// closeReason turns the connection's close cause into the result of Run.
func (t *tunnel) closeReason(err error) error {
	var app *quic.ApplicationError
	if errors.As(err, &app) && app.Remote {
		switch app.ErrorCode {
		case codeDone:
			return nil
		case codeInterrupted:
			return errors.New("peer was interrupted")
		case codeClosedOut:
			return errors.New("peer's output was closed")
		case codeLaneLost:
			return errors.New("one of the parallel connections failed")
		}
		return fmt.Errorf("peer closed the tunnel: %s", app.ErrorMessage)
	}
	var idle *quic.IdleTimeoutError
	if errors.As(err, &idle) {
		return errors.New("peer unreachable: no packets for 30s")
	}
	return err
}

// openPipe opens the pipe as one bidirectional stream, when the peer
// doesn't stripe.
func (t *tunnel) openPipe(ctx context.Context) error {
	s, err := t.conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if _, err := s.Write([]byte{streamPipe}); err != nil {
		return err
	}
	go t.pipe(s)
	return nil
}

// openStripe opens our stripe on c.
func (t *tunnel) openStripe(ctx context.Context, c *quic.Conn) error {
	s, err := c.OpenUniStreamSync(ctx)
	if err != nil {
		return err
	}
	if _, err := s.Write([]byte{streamStripe}); err != nil {
		return err
	}
	t.striper.addSend(s)
	return nil
}

// acceptStripes takes the peer's stripes on c.
func (t *tunnel) acceptStripes(ctx context.Context, c *quic.Conn) {
	for {
		s, err := c.AcceptUniStream(ctx)
		if err != nil {
			return
		}
		var typ [1]byte
		if _, err := io.ReadFull(s, typ[:]); err != nil || typ[0] != streamStripe || t.striper == nil {
			s.CancelRead(codeForbidden)
			continue
		}
		t.striper.addRecv(s)
	}
}

func (t *tunnel) addLane(ctx context.Context, l *quic.Conn) {
	t.lanesMu.Lock()
	t.lanes = append(t.lanes, l)
	t.lanesMu.Unlock()
	go t.acceptStreams(ctx, l)
}

// conns returns the main connection, then the lanes.
func (t *tunnel) conns() []*quic.Conn {
	t.lanesMu.Lock()
	defer t.lanesMu.Unlock()
	return append([]*quic.Conn{t.conn}, t.lanes...)
}

// pick spreads forwarded connections over the lanes.
func (t *tunnel) pick() *quic.Conn {
	c := t.conns()
	return c[int(t.next.Add(1))%len(c)]
}

func (t *tunnel) closeLanes() {
	for _, l := range t.conns()[1:] {
		l.CloseWithError(codeDone, "")
	}
}

func (t *tunnel) acceptStreams(ctx context.Context, conn *quic.Conn) {
	for {
		s, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go t.serveStream(s)
	}
}

func (t *tunnel) serveStream(s *quic.Stream) {
	var typ [1]byte
	if _, err := io.ReadFull(s, typ[:]); err != nil {
		return
	}
	switch typ[0] {
	case streamPipe:
		t.pipe(s)
	case streamTCP:
		t.serveTCP(s)
	default:
		s.CancelRead(codeForbidden)
		s.CancelWrite(codeForbidden)
	}
}

// pipe copies Input to the stream and the stream to Output.
func (t *tunnel) pipe(s *quic.Stream) {
	go func() {
		defer close(t.sent)
		if t.opts.Input != nil {
			if _, err := copyBuffered(s, onlyReader{t.opts.Input}); err != nil {
				t.opts.Log.Debug("pipe send", "err", err)
				s.CancelWrite(codeOutputGone)
				return
			}
		}
		s.Close()
	}()
	defer close(t.received)
	if _, err := copyBuffered(onlyWriter{t.opts.Output}, s); err != nil {
		var se *quic.StreamError
		if !errors.As(err, &se) {
			// Our stdout is gone (e.g. `| head`): like a pipeline, we stop
			// quietly and the producer side fails.
			t.opts.Log.Debug("output closed", "err", err)
			t.outputGone.Store(true)
			t.conn.CloseWithError(codeClosedOut, "output closed")
		}
		return
	}
	t.sendControl(ctlDone, nil)
}

// pipeStriped is pipe over the stripes of all lanes.
func (t *tunnel) pipeStriped(st *striper) {
	go func() {
		defer close(t.sent)
		var in io.Reader = strings.NewReader("")
		if t.opts.Input != nil {
			in = onlyReader{t.opts.Input}
		}
		if err := st.sendAll(in); err != nil {
			t.opts.Log.Debug("pipe send", "err", err)
		}
	}()
	defer close(t.received)
	err := st.recvAll()
	var out errOutput
	var se *quic.StreamError
	switch {
	case errors.As(err, &out):
		t.opts.Log.Debug("output closed", "err", err)
		t.outputGone.Store(true)
		t.conn.CloseWithError(codeClosedOut, "output closed")
		return
	case errors.As(err, &se):
		return
	case err != nil: // a lane's connection died: the stream can't be completed
		t.opts.Log.Debug("pipe receive", "err", err)
		t.conn.CloseWithError(codeLaneLost, "lane lost")
		return
	}
	t.sendControl(ctlDone, nil)
}

func (t *tunnel) sendControl(typ byte, payload []byte) {
	msg := binary.BigEndian.AppendUint16([]byte{typ}, uint16(len(payload)))
	t.ctrlMu.Lock()
	defer t.ctrlMu.Unlock()
	t.ctrl.Write(append(msg, payload...))
}

func (t *tunnel) readControl() {
	var hdr [3]byte
	for {
		if _, err := io.ReadFull(t.ctrl, hdr[:]); err != nil {
			return
		}
		payload := make([]byte, binary.BigEndian.Uint16(hdr[1:]))
		if _, err := io.ReadFull(t.ctrl, payload); err != nil {
			return
		}
		switch hdr[0] {
		case ctlDone:
			t.peerDoneOnce.Do(func() { close(t.peerDone) })
		case ctlUDPOpen:
			if len(payload) > 4 {
				t.udp.open(binary.BigEndian.Uint32(payload), string(payload[4:]))
			}
		case ctlUDPRefused:
			if len(payload) == 4 {
				t.udp.refused(binary.BigEndian.Uint32(payload))
			}
		}
	}
}

// onlyWriter and onlyReader hide ReadFrom/WriteTo so that copies use our
// larger buffers instead of the 32 KiB fallback.
type (
	onlyWriter struct{ io.Writer }
	onlyReader struct{ io.Reader }
)

var bufPool = sync.Pool{New: func() any { b := make([]byte, 256<<10); return &b }}

func copyBuffered(dst io.Writer, src io.Reader) (int64, error) {
	b := bufPool.Get().(*[]byte)
	defer bufPool.Put(b)
	return io.CopyBuffer(dst, src, *b)
}

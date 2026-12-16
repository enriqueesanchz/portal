// Package tunnel moves bytes over an authenticated QUIC connection: the
// pipe for stdin/stdout, striped over the lanes' streams (stripe.go), one
// stream per forwarded TCP connection, and QUIC datagrams for forwarded
// UDP (forward.go).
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

// Why we close the connection.
const (
	codeDone        quic.ApplicationErrorCode = 0
	codeInterrupted quic.ApplicationErrorCode = 2
	codeClosedOut   quic.ApplicationErrorCode = 3 // our output was closed
	codeLaneLost    quic.ApplicationErrorCode = 4
	codeInputFailed quic.ApplicationErrorCode = 5 // reading our input failed
)

// Why we reset a stream.
const (
	codeAborted    quic.StreamErrorCode = 3 // the pipe failed on our side
	codeForbidden  quic.StreamErrorCode = 4
	codeDialFailed quic.StreamErrorCode = 5 // the forward's target refused
	codeReset      quic.StreamErrorCode = 6 // a forwarded connection broke
)

// Stream types, sent as the first byte of every data stream.
const (
	streamTCP    = 2
	streamStripe = 3 // unidirectional: one of the pipe's stripes (stripe.go)
)

// Control messages: type(1) length(2) payload.
const (
	ctlDone       = 1 // we read the whole pipe stream
	ctlUDPOpen    = 2 // flow id(4) target
	ctlUDPRefused = 3 // flow id(4)
	ctlDoneAck    = 4 // we got your ctlDone
	ctlUDPClosed  = 5 // flow id(4): we forgot this flow (idle, or no target)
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
	host    bool
	opts    Options
	ctrlMu  sync.Mutex

	sent, received, peerDone chan struct{}
	peerDoneOnce             sync.Once
	doneAcked                chan struct{} // the peer got our ctlDone
	doneAckedOnce            sync.Once
	outputGone               atomic.Bool
	inputErr                 atomic.Pointer[error] // reading Input failed
	recvErr                  atomic.Pointer[error] // the pipe broke while receiving
	udp                      udpTable
}

// Run serves the tunnel until the pipe is done in both directions (unless
// Persistent), the peer closes the connection, or ctx is cancelled. lanes
// delivers extra connections to the same peer as they come up
// (connect.Session.Lanes), and is closed when there will be no more.
func Run(ctx context.Context, conn *quic.Conn, ctrl *quic.Stream, host bool, lanes <-chan *quic.Conn, opts Options) error {
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if opts.Warn == nil {
		opts.Warn = func(string, ...any) {}
	}
	t := &tunnel{
		conn: conn, ctrl: ctrl, host: host, opts: opts,
		sent: make(chan struct{}), received: make(chan struct{}), peerDone: make(chan struct{}),
		doneAcked: make(chan struct{}),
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
	t.striper = newStriper(onlyWriter{t.opts.Output})
	go t.acceptStripes(connCtx, conn)
	if err := t.openStripe(ctx, conn); err != nil {
		return t.closeReason(err)
	}
	go t.pipe(t.striper)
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
				// A lane that can't take a stream is dying. The pipe
				// then fails on its stripe; forwards picked for it fail.
				_ = t.openStripe(connCtx, l)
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
		// Our ctlDone may still be in flight, and a CONNECTION_CLOSE sent
		// with it may be lost with it: the peer would wait for its idle
		// timeout and fail. Close once it has our ctlDone, or it closed.
		select {
		case <-t.doneAcked:
		case <-connCtx.Done():
		case <-time.After(gracePeriod):
		}
		conn.CloseWithError(codeDone, "")
		return nil
	case <-connCtx.Done():
		if err := t.inputErr.Load(); err != nil {
			return fmt.Errorf("reading the input: %w", *err)
		}
		if err := t.recvErr.Load(); err != nil {
			return fmt.Errorf("receiving: %w", *err)
		}
		if finished != nil && t.allThrough() {
			return nil // how the connection ends doesn't matter then
		}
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

// allThrough reports whether pipeFinished has closed or is about to.
func (t *tunnel) allThrough() bool {
	for _, ch := range []chan struct{}{t.sent, t.received, t.peerDone} {
		select {
		case <-ch:
		default:
			return false
		}
	}
	return true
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
		case codeInputFailed:
			return errors.New("peer could not read its input")
		}
		return fmt.Errorf("peer closed the tunnel: %s", app.ErrorMessage)
	}
	var idle *quic.IdleTimeoutError
	if errors.As(err, &idle) {
		return errors.New("peer unreachable: no packets for 30s")
	}
	return err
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
		if _, err := io.ReadFull(s, typ[:]); err != nil || typ[0] != streamStripe {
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
	return c[t.next.Add(1)%uint32(len(c))]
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
	case streamTCP:
		t.serveTCP(s)
	default:
		s.CancelRead(codeForbidden)
		s.CancelWrite(codeForbidden)
	}
}

// pipe sends Input and receives Output over the stripes of all lanes.
func (t *tunnel) pipe(st *striper) {
	go func() {
		defer close(t.sent)
		var in io.Reader = strings.NewReader("")
		if t.opts.Input != nil {
			in = onlyReader{t.opts.Input}
		}
		err := st.sendAll(in)
		var ie errInput
		switch {
		case errors.As(err, &ie):
			// The peer must not take what it got for the whole stream.
			t.inputErr.Store(&ie.error)
			t.conn.CloseWithError(codeInputFailed, "input failed")
		case err != nil:
			t.opts.Log.Debug("pipe send", "err", err)
		}
	}()
	// t.received closes only if everything arrived. Otherwise the
	// connection is closing, by us here or by the peer, with the reason.
	err := st.recvAll()
	var out errOutput
	var se *quic.StreamError
	switch {
	case errors.As(err, &out):
		t.opts.Log.Debug("output closed", "err", err)
		t.outputGone.Store(true)
		t.conn.CloseWithError(codeClosedOut, "output closed")
		return
	case errors.As(err, &se): // the peer reset its stripes, and closes next
		return
	case err != nil: // usually a lane's connection died: the stream can't be completed
		t.recvErr.Store(&err)
		t.conn.CloseWithError(codeLaneLost, "lane lost")
		return
	}
	close(t.received)
	t.sendControl(ctlDone, nil)
}

func (t *tunnel) sendControl(typ byte, payload []byte) {
	msg := binary.BigEndian.AppendUint16([]byte{typ}, uint16(len(payload)))
	t.ctrlMu.Lock()
	defer t.ctrlMu.Unlock()
	// A failed write means the connection is gone, which the control
	// reader reports.
	_, _ = t.ctrl.Write(append(msg, payload...))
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
			t.sendControl(ctlDoneAck, nil)
		case ctlDoneAck:
			t.doneAckedOnce.Do(func() { close(t.doneAcked) })
		case ctlUDPOpen:
			if len(payload) > 4 {
				t.udp.open(binary.BigEndian.Uint32(payload), string(payload[4:]))
			}
		case ctlUDPRefused:
			if len(payload) == 4 {
				t.udp.refused(binary.BigEndian.Uint32(payload))
			}
		case ctlUDPClosed:
			if len(payload) == 4 {
				t.udp.closed(binary.BigEndian.Uint32(payload))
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

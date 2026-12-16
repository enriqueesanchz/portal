package tunnel

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"

	"github.com/quic-go/quic-go"
)

// Striping spreads one byte stream over several QUIC streams, one per lane
// (connection), and puts it back together in order. Each chunk is framed as
// seq(8) len(4) data; lanes take the next chunk when they are ready, so
// faster lanes carry more. Each side sends on unidirectional streams it
// opens itself, one per connection, so it can start as soon as it is
// authenticated, without waiting for the peer. Streams join while data
// flows: the pipe starts on the main connection and each lane adds its
// stream once it is up. When the input ends, every stream gets an end frame,
// seq = number of chunks and len 0, then FIN; the receiver is done once it
// has written that many.
const (
	chunkSize = 128 << 10
	// window bounds how far ahead of the next chunk the receiver buffers:
	// window × chunkSize of memory. While a lane retransmits, the others
	// keep going until they are this far ahead.
	window   = 256
	frameHdr = 12
)

var chunkPool = sync.Pool{New: func() any { b := make([]byte, frameHdr+chunkSize); return &b }}

// errOutput wraps a failure to write our output, as opposed to the peer's
// streams failing.
type errOutput struct{ error }

// errInput wraps a failure to read our input, other than its end.
type errInput struct{ error }

var errShortStripe = errors.New("striped stream ended early")

type striper struct {
	out io.Writer

	chunks chan *[]byte // to the send goroutines; closed at the end of input
	sendWG sync.WaitGroup

	mu      sync.Mutex
	cond    sync.Cond
	sends   []*quic.SendStream
	sendErr error
	sendEnd bool   // input ended: total is set, new streams only get the end frame
	total   uint64 // chunks sent

	// receiving
	recvs     []*quic.ReceiveStream
	next      uint64
	pending   map[uint64]*[]byte
	end       bool // the peer's end frame arrived: peerTotal is set
	peerTotal uint64
	err       error // first receive failure; stops everything
}

func newStriper(out io.Writer) *striper {
	s := &striper{out: out, chunks: make(chan *[]byte, 4), pending: map[uint64]*[]byte{}}
	s.cond.L = &s.mu
	return s
}

// addRecv starts reading one of the peer's streams.
func (s *striper) addRecv(st *quic.ReceiveStream) {
	s.mu.Lock()
	if s.err != nil {
		s.mu.Unlock()
		st.CancelRead(codeAborted)
		return
	}
	s.recvs = append(s.recvs, st)
	s.mu.Unlock()
	go s.lane(st)
}

// addSend starts sending on st. Streams added after the input ended only
// carry the end frame.
func (s *striper) addSend(st *quic.SendStream) {
	s.mu.Lock()
	s.sends = append(s.sends, st)
	switch {
	case s.sendEnd && s.sendErr != nil:
		st.CancelWrite(codeAborted)
	case s.sendEnd:
		go s.finish(st, s.total)
	default:
		s.sendWG.Add(1) // before sendAll's Wait: both hold mu
		go func() {
			defer s.sendWG.Done()
			s.send(st)
		}()
	}
	s.mu.Unlock()
}

func (s *striper) send(st *quic.SendStream) {
	for b := range s.chunks {
		_, err := st.Write(*b)
		chunkPool.Put(b)
		if err != nil {
			s.mu.Lock()
			if s.sendErr == nil {
				s.sendErr = err
			}
			s.mu.Unlock()
			for range s.chunks { // drain so the reader can't block
			}
			return
		}
	}
	s.mu.Lock()
	total, failed := s.total, s.sendErr != nil
	s.mu.Unlock()
	if !failed { // else sendAll resets the stream: no end frame
		s.finish(st, total)
	}
}

// finish sends the end frame and FIN.
func (s *striper) finish(st *quic.SendStream, total uint64) {
	var end [frameHdr]byte
	binary.BigEndian.PutUint64(end[:], total)
	// If this fails the stream or connection is gone, and the receiver
	// reports the stripe as cut short.
	_, _ = st.Write(end[:])
	st.Close()
}

// sendAll copies in to the streams until EOF or a stream fails.
func (s *striper) sendAll(in io.Reader) error {
	var seq uint64
	var err error
	for {
		b := chunkPool.Get().(*[]byte)
		*b = (*b)[:cap(*b)]
		n, rerr := in.Read((*b)[frameHdr:])
		if n > 0 {
			binary.BigEndian.PutUint64(*b, seq)
			binary.BigEndian.PutUint32((*b)[8:], uint32(n))
			*b = (*b)[:frameHdr+n]
			seq++
			s.chunks <- b
		} else {
			chunkPool.Put(b)
		}
		s.mu.Lock()
		err = s.sendErr
		s.mu.Unlock()
		if rerr != nil && rerr != io.EOF {
			err = errInput{rerr}
		}
		if err != nil || rerr != nil {
			break
		}
	}
	s.mu.Lock()
	s.total, s.sendEnd = seq, true
	if s.sendErr == nil {
		s.sendErr = err // nil at the end of input
	}
	s.mu.Unlock()
	close(s.chunks)
	s.sendWG.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		err = s.sendErr
	}
	if err != nil {
		for _, st := range s.sends {
			st.CancelWrite(codeAborted)
		}
	}
	return err
}

// recvAll writes the chunks to out in order until the peer's end frame.
// Failures to write out are returned as errOutput.
func (s *striper) recvAll() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		b, ok := s.pending[s.next]
		switch {
		case s.end && s.next == s.peerTotal: // complete, whatever fails later
			return nil
		case s.err != nil:
			return s.err
		case ok:
			delete(s.pending, s.next)
			s.next++
			s.cond.Broadcast()
			s.mu.Unlock()
			_, err := s.out.Write((*b)[frameHdr:])
			chunkPool.Put(b)
			s.mu.Lock()
			if err != nil {
				s.fail(errOutput{err})
				for _, st := range s.recvs {
					st.CancelRead(codeAborted)
				}
				return s.err
			}
		default:
			s.cond.Wait()
		}
	}
}

// lane reads one stream's chunks. A chunk more than window ahead waits: the
// one we need next is then at the head of another lane (each lane's chunks
// are in order), so this can't deadlock. A stream must end with an end
// frame; a lane whose connection dies fails the whole pipe.
func (s *striper) lane(st *quic.ReceiveStream) {
	ended := false
	for {
		b := chunkPool.Get().(*[]byte)
		err := readFrame(st, b)
		s.mu.Lock()
		if err != nil {
			chunkPool.Put(b)
			if !errors.Is(err, io.EOF) {
				s.fail(err)
			} else if !ended {
				s.fail(errShortStripe)
			}
			s.cond.Broadcast()
			s.mu.Unlock()
			return
		}
		seq := binary.BigEndian.Uint64(*b)
		if len(*b) == frameHdr { // end frame
			chunkPool.Put(b)
			if s.end && seq != s.peerTotal {
				s.fail(errors.New("striped stream: end frames disagree"))
			}
			s.end, s.peerTotal, ended = true, seq, true
			s.cond.Broadcast()
			s.mu.Unlock()
			continue
		}
		for seq >= s.next+window && s.err == nil {
			s.cond.Wait()
		}
		if s.err != nil || ended || seq < s.next || (s.end && seq >= s.peerTotal) {
			if s.err == nil {
				s.fail(errors.New("striped stream: chunk out of place"))
			}
			s.mu.Unlock()
			chunkPool.Put(b)
			return
		}
		s.pending[seq] = b
		s.cond.Broadcast()
		s.mu.Unlock()
	}
}

func (s *striper) fail(err error) {
	if s.err == nil {
		s.err = err
	}
	s.cond.Broadcast()
}

// readFrame reads one frame into b; io.EOF only at a frame boundary.
func readFrame(s io.Reader, b *[]byte) error {
	*b = (*b)[:cap(*b)]
	if _, err := io.ReadFull(s, (*b)[:frameHdr]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32((*b)[8:])
	if n > chunkSize {
		return errors.New("bad chunk length")
	}
	*b = (*b)[:frameHdr+int(n)]
	if _, err := io.ReadFull(s, (*b)[frameHdr:]); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	return nil
}

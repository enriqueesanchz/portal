package tunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/quic-go/quic-go"
)

// Striping spreads one byte stream over several QUIC streams, one per lane
// (connection), and puts it back together in order. Each chunk is framed as
// seq(8) len(4) data; lanes take the next chunk when they are ready, so
// faster lanes carry more.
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

// sendStriped copies in to the streams, then closes them.
func sendStriped(streams []*quic.Stream, in io.Reader) error {
	chunks := make(chan *[]byte, len(streams))
	errs := make(chan error, len(streams))
	var wg sync.WaitGroup
	for _, s := range streams {
		wg.Go(func() {
			for b := range chunks {
				_, err := s.Write(*b)
				chunkPool.Put(b)
				if err != nil {
					errs <- err
					for range chunks { // drain so the reader can't block
					}
					return
				}
			}
		})
	}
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
			select {
			case chunks <- b:
			case err = <-errs:
			}
		} else {
			chunkPool.Put(b)
		}
		if err != nil || rerr == io.EOF {
			break
		}
		if rerr != nil {
			err = rerr
			break
		}
	}
	close(chunks)
	wg.Wait()
	if err == nil {
		select {
		case err = <-errs:
		default:
		}
	}
	for _, s := range streams {
		if err != nil {
			s.CancelWrite(codeOutputGone)
		} else {
			s.Close()
		}
	}
	return err
}

// reorder holds chunks that arrived ahead of the next one to write.
type reorder struct {
	mu      sync.Mutex
	cond    sync.Cond
	next    uint64
	pending map[uint64]*[]byte
	open    int   // lanes still sending
	err     error // first failure; stops everything
}

// recvStriped copies the streams to out in order. Failures to write out are
// returned as errOutput.
func recvStriped(streams []*quic.Stream, out io.Writer) error {
	r := &reorder{pending: map[uint64]*[]byte{}, open: len(streams)}
	r.cond.L = &r.mu
	for _, s := range streams {
		go r.lane(s)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		b, ok := r.pending[r.next]
		switch {
		case r.err != nil:
			return r.err
		case ok:
			delete(r.pending, r.next)
			r.next++
			r.cond.Broadcast()
			r.mu.Unlock()
			_, err := out.Write((*b)[frameHdr:])
			chunkPool.Put(b)
			r.mu.Lock()
			if err != nil {
				r.fail(errOutput{err})
				for _, s := range streams {
					s.CancelRead(codeOutputGone)
				}
				return r.err
			}
		case r.open == 0 && len(r.pending) == 0:
			return nil
		case r.open == 0:
			return fmt.Errorf("striped stream ended without chunk %d", r.next)
		default:
			r.cond.Wait()
		}
	}
}

// lane reads one stream's chunks. A chunk more than window ahead waits: the
// one we need next is then at the head of another lane (each lane's chunks
// are in order), so this can't deadlock.
func (r *reorder) lane(s *quic.Stream) {
	for {
		b := chunkPool.Get().(*[]byte)
		err := readFrame(s, b)
		r.mu.Lock()
		if err != nil {
			chunkPool.Put(b)
			if err == io.EOF {
				r.open--
			} else {
				r.fail(err)
			}
			r.cond.Broadcast()
			r.mu.Unlock()
			return
		}
		seq := binary.BigEndian.Uint64(*b)
		for seq >= r.next+window && r.err == nil {
			r.cond.Wait()
		}
		if r.err != nil {
			r.mu.Unlock()
			chunkPool.Put(b)
			return
		}
		r.pending[seq] = b
		r.cond.Broadcast()
		r.mu.Unlock()
	}
}

func (r *reorder) fail(err error) {
	if r.err == nil {
		r.err = err
	}
	r.cond.Broadcast()
}

// readFrame reads one chunk into b; io.EOF only at a frame boundary.
func readFrame(s io.Reader, b *[]byte) error {
	*b = (*b)[:cap(*b)]
	if _, err := io.ReadFull(s, (*b)[:frameHdr]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32((*b)[8:])
	if n == 0 || n > chunkSize {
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

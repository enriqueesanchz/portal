// Package dht implements the parts of the BitTorrent Mainline DHT that portal
// needs: KRPC (BEP 5), iterative lookups, and signed mutable items (BEP 44).
// The client is read-only (BEP 43): it never joins routing tables, which
// suits a process that lives for a few minutes.
package dht

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/enriqueesanchz/portal/internal/bencode"
)

type nodeID [20]byte

type contact struct {
	id    nodeID
	addr  netip.AddrPort
	known bool // false for bootstrap nodes until they answer
}

// closer reports whether a is closer to target than b in XOR metric.
// Contacts with unknown IDs sort last.
func closer(target nodeID, a, b contact) bool {
	if a.known != b.known {
		return a.known
	}
	for i := range target {
		da, db := a.id[i]^target[i], b.id[i]^target[i]
		if da != db {
			return da < db
		}
	}
	return false
}

// cmpDistance orders contacts by closeness to target, for sorting.
func cmpDistance(target nodeID, a, b contact) int {
	switch {
	case closer(target, a, b):
		return -1
	case closer(target, b, a):
		return 1
	}
	return 0
}

const compactLen = 26 // 20-byte ID + IPv4 + port

// parseNodes decodes compact node info. Loopback addresses are dropped
// unless the lookup itself runs on loopback (tests), so remote nodes can't
// make us send packets to our own local services.
func parseNodes(s string, loopback bool) []contact {
	var out []contact
	for ; len(s) >= compactLen; s = s[compactLen:] {
		ip := netip.AddrFrom4([4]byte([]byte(s[20:24])))
		port := binary.BigEndian.Uint16([]byte(s[24:26]))
		usable := ip.IsGlobalUnicast() || loopback && ip.IsLoopback()
		if port == 0 || !usable {
			continue
		}
		out = append(out, contact{id: nodeID([]byte(s[:20])), addr: netip.AddrPortFrom(ip, port), known: true})
	}
	return out
}

func compactNodes(cs []contact) string {
	b := make([]byte, 0, len(cs)*compactLen)
	for _, c := range cs {
		if !c.addr.Addr().Is4() {
			continue
		}
		ip := c.addr.Addr().As4()
		b = append(append(b, c.id[:]...), ip[:]...)
		b = binary.BigEndian.AppendUint16(b, c.addr.Port())
	}
	return string(b)
}

// remoteError is a KRPC error message ("y": "e").
type remoteError struct {
	code int64
	msg  string
}

func (e *remoteError) Error() string { return fmt.Sprintf("dht: remote error %d: %s", e.code, e.msg) }

var errClosed = errors.New("dht: closed")

// handler answers an incoming query. It returns the "r" dictionary, or a
// *remoteError.
type handler func(from netip.AddrPort, method string, args bencode.Dict, readOnly bool) (bencode.Dict, error)

// rpc multiplexes queries and responses over one UDP socket.
type rpc struct {
	conn    *net.UDPConn
	handle  handler
	mu      sync.Mutex
	pending map[string]chan bencode.Dict
	done    chan struct{}
}

func newRPC(conn *net.UDPConn, h handler) *rpc {
	r := &rpc{conn: conn, handle: h, pending: map[string]chan bencode.Dict{}, done: make(chan struct{})}
	go r.readLoop()
	return r
}

func (r *rpc) close() error {
	err := r.conn.Close()
	<-r.done
	return err
}

func (r *rpc) readLoop() {
	defer close(r.done)
	buf := make([]byte, 2048)
	for {
		n, from, err := r.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		v, err := bencode.Decode(buf[:n])
		msg, ok := v.(bencode.Dict)
		if err != nil || !ok {
			continue
		}
		tid, _ := msg["t"].(string)
		switch msg["y"] {
		case "r", "e":
			r.mu.Lock()
			ch := r.pending[tid]
			delete(r.pending, tid)
			r.mu.Unlock()
			if ch != nil {
				ch <- msg
			}
		case "q":
			if r.handle != nil {
				r.serve(netip.AddrPortFrom(from.Addr().Unmap(), from.Port()), tid, msg)
			}
		}
	}
}

func (r *rpc) serve(from netip.AddrPort, tid string, msg bencode.Dict) {
	method, _ := msg["q"].(string)
	args, _ := msg["a"].(bencode.Dict)
	ro, _ := msg["ro"].(int64)
	resp, err := r.handle(from, method, args, ro == 1)
	reply := bencode.Dict{"t": tid, "y": "r", "r": resp}
	if re := (*remoteError)(nil); errors.As(err, &re) {
		reply = bencode.Dict{"t": tid, "y": "e", "e": bencode.List{re.code, re.msg}}
	} else if err != nil {
		return
	}
	if b, err := bencode.Encode(nil, reply); err == nil {
		r.conn.WriteToUDPAddrPort(b, from)
	}
}

// query sends one query and waits for its response.
func (r *rpc) query(ctx context.Context, to netip.AddrPort, method string, args bencode.Dict) (bencode.Dict, error) {
	return r.ask(ctx, to, method, args, 0)
}

// ask is query, sent again every resend (if not 0) until answered: for
// writes, where a lost packet would otherwise lose the write when few
// nodes take it, while lookups have other nodes to ask.
func (r *rpc) ask(ctx context.Context, to netip.AddrPort, method string, args bencode.Dict, resend time.Duration) (bencode.Dict, error) {
	var t [4]byte
	rand.Read(t[:])
	tid := string(t[:])
	ch := make(chan bencode.Dict, 1)
	r.mu.Lock()
	r.pending[tid] = ch
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.pending, tid)
		r.mu.Unlock()
	}()

	b, err := bencode.Encode(nil, bencode.Dict{"t": tid, "y": "q", "q": method, "a": args, "ro": 1})
	if err != nil {
		return nil, err
	}
	if _, err := r.conn.WriteToUDPAddrPort(b, to); err != nil {
		return nil, err
	}
	var again <-chan time.Time
	if resend > 0 {
		t := time.NewTicker(resend)
		defer t.Stop()
		again = t.C
	}
	for {
		select {
		case <-again:
			_, _ = r.conn.WriteToUDPAddrPort(b, to) // a failure is one more loss
			continue
		case msg := <-ch:
			if msg["y"] == "e" {
				e, _ := msg["e"].(bencode.List)
				re := &remoteError{}
				if len(e) == 2 {
					re.code, _ = e[0].(int64)
					re.msg, _ = e[1].(string)
				}
				return nil, re
			}
			resp, ok := msg["r"].(bencode.Dict)
			if !ok {
				return nil, errors.New("dht: malformed response")
			}
			return resp, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-r.done:
			return nil, errClosed
		}
	}
}

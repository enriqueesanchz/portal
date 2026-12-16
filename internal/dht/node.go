package dht

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"net"
	"net/netip"
	"slices"
	"sync"

	"github.com/enriqueesanchz/portal/internal/bencode"
)

// Node is a minimal storing DHT node: it answers ping, find_node, get and
// put. It backs the e2e tests and private deployments; it is not meant to
// join the public Mainline DHT.
type Node struct {
	rpc    *rpc
	id     nodeID
	secret [32]byte

	mu    sync.Mutex
	items map[nodeID]storedItem
	peers []contact // recently seen non-read-only nodes, returned in "nodes"
}

type storedItem struct {
	k, v, sig string
	seq       int64
}

const (
	maxPeers = 64
	// maxItems bounds what a node stores: anyone can make keys, so a
	// node reachable from the internet could otherwise be filled up.
	maxItems = 4096
)

// NewNode serves the DHT protocol on conn until Close.
func NewNode(conn *net.UDPConn) *Node {
	n := &Node{items: map[nodeID]storedItem{}}
	rand.Read(n.id[:])
	rand.Read(n.secret[:])
	n.rpc = newRPC(conn, n.handle)
	return n
}

// Close stops serving.
func (n *Node) Close() error { return n.rpc.close() }

// token binds write permission to the querier's IP, as BEP 5 requires.
func (n *Node) token(addr netip.AddrPort) string {
	m := hmac.New(sha256.New, n.secret[:])
	m.Write(addr.Addr().AsSlice())
	return string(m.Sum(nil)[:8])
}

func (n *Node) handle(from netip.AddrPort, method string, a bencode.Dict, readOnly bool) (bencode.Dict, error) {
	id, _ := a["id"].(string)
	if len(id) != 20 {
		return nil, &remoteError{203, "missing id"}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !readOnly {
		n.learn(contact{id: nodeID([]byte(id)), addr: from, known: true})
	}
	resp := bencode.Dict{"id": string(n.id[:])}
	target, _ := a["target"].(string)

	switch method {
	case "ping":
	case "find_node", "get":
		if len(target) != 20 {
			return nil, &remoteError{203, "bad target"}
		}
		resp["nodes"] = n.closestNodes(nodeID([]byte(target)))
		if method == "find_node" {
			break
		}
		resp["token"] = n.token(from)
		if it, ok := n.items[nodeID([]byte(target))]; ok {
			resp["k"], resp["v"], resp["sig"], resp["seq"] = it.k, it.v, it.sig, it.seq
		}
	case "put":
		return resp, n.put(from, a)
	default:
		return nil, &remoteError{204, "method unknown"}
	}
	return resp, nil
}

func (n *Node) put(from netip.AddrPort, a bencode.Dict) error {
	tok, _ := a["token"].(string)
	k, _ := a["k"].(string)
	v, _ := a["v"].(string)
	sig, _ := a["sig"].(string)
	seq, _ := a["seq"].(int64)
	switch {
	case !hmac.Equal([]byte(tok), []byte(n.token(from))):
		return &remoteError{203, "bad token"}
	case len(v) > MaxValueSize:
		return &remoteError{205, "message too big"}
	case len(k) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize ||
		!ed25519.Verify(ed25519.PublicKey(k), signedPart(seq, v), []byte(sig)):
		return &remoteError{206, "invalid signature"}
	}
	target := targetOf(ed25519.PublicKey(k))
	old, ok := n.items[target]
	switch {
	case ok && seq < old.seq:
		return &remoteError{302, "sequence number less than current"}
	case !ok && len(n.items) >= maxItems:
		return &remoteError{202, "storage full"}
	}
	n.items[target] = storedItem{k: k, v: v, sig: sig, seq: seq}
	return nil
}

func (n *Node) learn(c contact) {
	n.peers = slices.DeleteFunc(n.peers, func(p contact) bool { return p.addr == c.addr })
	n.peers = append(n.peers, c)
	if len(n.peers) > maxPeers {
		n.peers = n.peers[1:]
	}
}

func (n *Node) closestNodes(target nodeID) string {
	cs := slices.Clone(n.peers)
	slices.SortFunc(cs, func(a, b contact) int { return cmpDistance(target, a, b) })
	return compactNodes(cs[:min(k, len(cs))])
}

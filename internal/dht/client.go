package dht

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/enriqueesanchz/portal/internal/bencode"
)

// DefaultBootstrap are well-known Mainline DHT entry points.
var DefaultBootstrap = []string{
	"router.bittorrent.com:6881",
	"dht.transmissionbt.com:6881",
	"router.utorrent.com:6881",
	"dht.libtorrent.org:25401",
}

// MaxValueSize is the BEP 44 limit for a stored value.
const MaxValueSize = 1000

const (
	k            = 8 // replication: items live on the k closest nodes
	alpha        = 8 // parallel queries per lookup
	queryTimeout = time.Second
	lookupBudget = 8 * time.Second // then use the closest nodes found so far
	maxContacts  = 256
	refreshEvery = 5 // full lookup every n-th Get of the same target
)

// ErrNoNodes means no DHT node answered, e.g. because UDP is blocked.
var ErrNoNodes = errors.New("dht: no node answered")

// Client stores and fetches BEP 44 mutable items.
type Client struct {
	rpc       *rpc
	id        nodeID
	bootstrap []string

	mu      sync.Mutex
	closest map[nodeID][]answer // last full lookup's answer, per target
	gets    map[nodeID]int
}

// NewClient opens a UDP socket for DHT traffic. It is separate from the
// hole-punching socket so DHT replies never compete with probes.
func NewClient(bootstrap []string) (*Client, error) {
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	c := &Client{bootstrap: bootstrap, closest: map[nodeID][]answer{}, gets: map[nodeID]int{}}
	rand.Read(c.id[:])
	c.rpc = newRPC(conn, nil)
	return c, nil
}

// Close releases the socket.
func (c *Client) Close() error { return c.rpc.close() }

func targetOf(pub ed25519.PublicKey) nodeID { return sha1.Sum(pub) }

// signedPart is the buffer BEP 44 signs: the bencoded seq and v keys.
func signedPart(seq int64, v string) []byte {
	return fmt.Appendf(nil, "3:seqi%de1:v%d:%s", seq, len(v), v)
}

// Put stores value under priv's public key on the k closest nodes.
// seq must grow with every update of the same key.
func (c *Client) Put(ctx context.Context, priv ed25519.PrivateKey, value []byte, seq int64) error {
	if len(value) > MaxValueSize {
		return fmt.Errorf("dht: value is %d bytes, limit is %d", len(value), MaxValueSize)
	}
	pub := priv.Public().(ed25519.PublicKey)
	target := targetOf(pub)
	sig := ed25519.Sign(priv, signedPart(seq, string(value)))
	// Updates reuse the nodes (and write tokens) of the previous Put.
	c.mu.Lock()
	cached := c.closest[target]
	c.mu.Unlock()
	if len(cached) > 0 && c.store(ctx, cached, pub, sig, value, seq) > 0 {
		return nil
	}
	nodes, _, err := c.lookup(ctx, target, pub, c.seeds(target, true), false)
	if err != nil {
		return err
	}
	if stored := c.store(ctx, nodes, pub, sig, value, seq); stored == 0 {
		return fmt.Errorf("dht: no node stored the item (of %d asked)", len(nodes))
	}
	c.remember(target, nodes)
	return nil
}

func (c *Client) store(ctx context.Context, nodes []answer, pub ed25519.PublicKey, sig, value []byte, seq int64) int {
	var wg sync.WaitGroup
	var mu sync.Mutex
	stored := 0
	for _, n := range nodes {
		wg.Go(func() {
			qctx, cancel := context.WithTimeout(ctx, queryTimeout)
			defer cancel()
			_, err := c.rpc.query(qctx, n.addr, "put", bencode.Dict{
				"id": string(c.id[:]), "token": n.token, "k": string(pub),
				"seq": seq, "sig": string(sig), "v": string(value),
			})
			if err == nil {
				mu.Lock()
				stored++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return stored
}

// Prepare finds the nodes that will store pub's item, so that a later Put
// needs one round trip instead of a multi-second lookup.
func (c *Client) Prepare(ctx context.Context, pub ed25519.PublicKey) error {
	target := targetOf(pub)
	nodes, _, err := c.lookup(ctx, target, pub, c.seeds(target, true), false)
	if err != nil {
		return err
	}
	c.remember(target, nodes)
	return nil
}

// Get returns a value stored under pub: the first valid one found, not
// necessarily the one with the highest seq. Waiting for every close node
// to answer or time out costs seconds, while the first copy usually turns
// up within one; callers must tolerate a stale value. Repeated Gets of a
// missing key (polling) ask the nodes found last time instead of walking
// the DHT again, which turns a ~100-packet lookup into k packets.
func (c *Client) Get(ctx context.Context, pub ed25519.PublicKey) (value []byte, seq int64, found bool, err error) {
	target := targetOf(pub)
	c.mu.Lock()
	c.gets[target]++
	full := c.gets[target]%refreshEvery == 1 || len(c.closest[target]) == 0
	c.mu.Unlock()

	nodes, item, err := c.lookup(ctx, target, pub, c.seeds(target, full), true)
	if err != nil && !full {
		nodes, item, err = c.lookup(ctx, target, pub, c.seeds(target, true), true)
	}
	if err != nil {
		return nil, 0, false, err
	}
	if full && item == nil { // a lookup cut short by an item found fewer nodes
		c.remember(target, nodes)
	}
	if item == nil {
		return nil, 0, false, nil
	}
	return []byte(item.v), item.seq, true, nil
}

func (c *Client) remember(target nodeID, nodes []answer) {
	c.mu.Lock()
	c.closest[target] = nodes
	c.mu.Unlock()
}

// seeds returns where a lookup starts: the bootstrap nodes for a full walk,
// otherwise the cached closest nodes (with expansion disabled).
func (c *Client) seeds(target nodeID, full bool) lookupSeeds {
	if !full {
		c.mu.Lock()
		defer c.mu.Unlock()
		s := lookupSeeds{noExpand: true}
		for _, a := range c.closest[target] {
			s.contacts = append(s.contacts, a.contact)
		}
		return s
	}
	var s lookupSeeds
	for _, hp := range c.bootstrap {
		host, port, err := net.SplitHostPort(hp)
		if err != nil {
			continue
		}
		ips, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip4", host)
		if err != nil {
			continue
		}
		p, _ := net.LookupPort("udp", port)
		for _, ip := range ips {
			s.contacts = append(s.contacts, contact{addr: netip.AddrPortFrom(ip.Unmap(), uint16(p))})
		}
	}
	return s
}

type lookupSeeds struct {
	contacts []contact
	noExpand bool
}

type item struct {
	v   string
	seq int64
}

type answer struct {
	contact
	token string
}

type lookupEntry struct {
	contact
	state int // 0 new, 1 in flight, 2 answered, 3 failed
	token string
}

// lookup walks towards target and returns the k closest nodes that answered
// (with their write tokens) and the newest valid item for pub, if any. With
// firstItem it stops as soon as one valid item is found.
func (c *Client) lookup(ctx context.Context, target nodeID, pub ed25519.PublicKey, seeds lookupSeeds, firstItem bool) ([]answer, *item, error) {
	budget, cancel := context.WithTimeout(ctx, lookupBudget)
	defer cancel()

	type reply struct {
		e    *lookupEntry
		resp bencode.Dict
		err  error
	}
	var entries []*lookupEntry
	seen := map[netip.AddrPort]bool{}
	add := func(cs []contact) {
		for _, ct := range cs {
			if !seen[ct.addr] && len(entries) < maxContacts {
				seen[ct.addr] = true
				entries = append(entries, &lookupEntry{contact: ct})
			}
		}
		slices.SortStableFunc(entries, func(a, b *lookupEntry) int {
			if closer(target, a.contact, b.contact) {
				return -1
			}
			if closer(target, b.contact, a.contact) {
				return 1
			}
			return 0
		})
	}
	add(seeds.contacts)

	replies := make(chan reply)
	var best *item
	inflight := 0
	for {
		// Query the k closest non-failed entries we haven't asked yet.
		live := 0
		for _, e := range entries {
			if live >= k || inflight >= alpha {
				break
			}
			if e.state == 3 {
				continue
			}
			live++
			if e.state != 0 {
				continue
			}
			e.state = 1
			inflight++
			go func() {
				qctx, qcancel := context.WithTimeout(budget, queryTimeout)
				defer qcancel()
				resp, err := c.rpc.query(qctx, e.addr, "get", bencode.Dict{"id": string(c.id[:]), "target": string(target[:])})
				select {
				case replies <- reply{e, resp, err}:
				case <-budget.Done():
				}
			}()
		}
		if inflight == 0 || budget.Err() != nil || firstItem && best != nil {
			break
		}
		select {
		case r := <-replies:
			inflight--
			if r.err != nil {
				r.e.state = 3
				continue
			}
			r.e.state = 2
			r.e.token, _ = r.resp["token"].(string)
			if id, ok := r.resp["id"].(string); ok && len(id) == 20 {
				r.e.id, r.e.known = nodeID([]byte(id)), true
			}
			if it := verifiedItem(r.resp, pub); it != nil && (best == nil || it.seq > best.seq) {
				best = it
			}
			var more []contact
			if !seeds.noExpand {
				nodes, _ := r.resp["nodes"].(string)
				more = parseNodes(nodes, r.e.addr.Addr().IsLoopback())
			}
			add(more)
		case <-budget.Done():
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
		}
	}

	var out []answer
	for _, e := range entries {
		if e.state == 2 && len(out) < k {
			out = append(out, answer{e.contact, e.token})
		}
	}
	if len(out) == 0 {
		return nil, nil, ErrNoNodes
	}
	return out, best, nil
}

// verifiedItem extracts the item from a get response if its signature is
// valid for pub. Nodes are untrusted, so anything else is ignored.
func verifiedItem(resp bencode.Dict, pub ed25519.PublicKey) *item {
	v, ok1 := resp["v"].(string)
	key, ok2 := resp["k"].(string)
	sig, ok3 := resp["sig"].(string)
	seq, ok4 := resp["seq"].(int64)
	if !ok1 || !ok2 || !ok3 || !ok4 || key != string(pub) || len(sig) != ed25519.SignatureSize {
		return nil
	}
	if !ed25519.Verify(pub, signedPart(seq, v), []byte(sig)) {
		return nil
	}
	return &item{v: v, seq: seq}
}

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
	// A query unanswered after slowAfter gives its slot to another one but
	// may still answer until queryTimeout. About two thirds of public nodes
	// never answer, and holding a slot for each for a full second made
	// lookups take 6-8 s.
	slowAfter = 400 * time.Millisecond
	// earlyStore is when Put first stores on the closest nodes found so far.
	// The lookup is near the target by then and spends the rest confirming.
	earlyStore   = 1500 * time.Millisecond
	lookupBudget = 8 * time.Second // then use the closest nodes found so far
	maxContacts  = 256
	// Polling a missing key walks the DHT again every refreshAfter, and in
	// between asks pollNodes of the k nodes found last, in turn. Each node
	// then sees at most a query or two per second even when polled every
	// 250 ms: libtorrent blocks IPs that send it more than 5 per second.
	refreshAfter = 5 * time.Second
	pollNodes    = 3
)

// ErrNoNodes means no DHT node answered, e.g. because UDP is blocked.
var ErrNoNodes = errors.New("dht: no node answered")

// Client stores and fetches BEP 44 mutable items.
type Client struct {
	rpc       *rpc
	id        nodeID
	bootstrap []string

	mu      sync.Mutex
	closest map[nodeID][]answer  // last full lookup's answer, per target
	walked  map[nodeID]time.Time // last full lookup by Get, per target
	gets    map[nodeID]int       // Gets so far, per target: rotates the polled nodes
	items   map[nodeID]*putItem  // last item Put, per target
}

// NewClient opens a UDP socket for DHT traffic. It is separate from the
// hole-punching socket so DHT replies never compete with probes.
func NewClient(bootstrap []string) (*Client, error) {
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	c := &Client{bootstrap: bootstrap, closest: map[nodeID][]answer{}, walked: map[nodeID]time.Time{}, gets: map[nodeID]int{}, items: map[nodeID]*putItem{}}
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
	it := &putItem{pub: pub, sig: ed25519.Sign(priv, signedPart(seq, string(value))),
		value: value, seq: seq, on: map[netip.AddrPort]bool{}}
	// Updates reuse the nodes (and write tokens) of the previous Put or of
	// a Prepare, which also stores it again on better nodes it finds later.
	c.mu.Lock()
	cached := c.closest[target]
	c.items[target] = it
	c.mu.Unlock()
	if len(cached) > 0 {
		if c.storeItem(ctx, it, cached) > 0 {
			return nil
		}
		// Their write tokens may have expired: the lookup below brings
		// fresh ones, so let it ask the same nodes again.
		it.forget()
	}
	// A getter walks towards the same target, so a copy on the closest
	// nodes found after earlyStore is usually found long before the lookup
	// has confirmed the k closest. Those get a copy at the end anyway.
	var early sync.WaitGroup
	nodes, _, err := c.lookup(ctx, target, pub, c.seeds(ctx, target, true), lookupOpts{
		early: func(nodes []answer) { early.Go(func() { c.storeItem(ctx, it, nodes) }) },
	})
	if err == nil {
		c.storeItem(ctx, it, nodes)
		c.remember(target, nodes)
	}
	early.Wait()
	switch stored, asked := it.count(); {
	case stored > 0:
		return nil
	case err != nil:
		return err
	default:
		return fmt.Errorf("dht: no node stored the item (of %d asked)", asked)
	}
}

// putItem is a signed item and the nodes it has been sent to.
type putItem struct {
	pub        ed25519.PublicKey
	sig, value []byte
	seq        int64

	mu     sync.Mutex
	on     map[netip.AddrPort]bool
	stored int
}

// forget clears the nodes it has been sent to, so they are asked again.
func (it *putItem) forget() {
	it.mu.Lock()
	defer it.mu.Unlock()
	it.on = map[netip.AddrPort]bool{}
}

func (it *putItem) count() (stored, asked int) {
	it.mu.Lock()
	defer it.mu.Unlock()
	return it.stored, len(it.on)
}

// storeItem stores it on those nodes that don't have it yet and returns
// how many nodes have stored it so far.
func (c *Client) storeItem(ctx context.Context, it *putItem, nodes []answer) int {
	it.mu.Lock()
	nodes = slices.DeleteFunc(slices.Clone(nodes), func(a answer) bool { return it.on[a.addr] })
	for _, a := range nodes {
		it.on[a.addr] = true
	}
	it.mu.Unlock()
	n := c.store(ctx, nodes, it.pub, it.sig, it.value, it.seq)
	it.mu.Lock()
	defer it.mu.Unlock()
	it.stored += n
	return it.stored
}

func (c *Client) store(ctx context.Context, nodes []answer, pub ed25519.PublicKey, sig, value []byte, seq int64) int {
	var wg sync.WaitGroup
	var mu sync.Mutex
	stored := 0
	for _, n := range nodes {
		wg.Go(func() {
			qctx, cancel := context.WithTimeout(ctx, queryTimeout)
			defer cancel()
			_, err := c.rpc.ask(qctx, n.addr, "put", bencode.Dict{
				"id": string(c.id[:]), "token": n.token, "k": string(pub),
				"seq": seq, "sig": string(sig), "v": string(value),
			}, queryTimeout/4)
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

// Prepare starts finding the nodes that will store pub's item, so that a
// later Put needs one round trip instead of a multi-second lookup. It
// returns once the closest nodes found so far can take a Put (after
// earlyStore at most); the lookup goes on until ctx ends, and an item Put
// in the meantime is stored again on the closest nodes it finally finds.
func (c *Client) Prepare(ctx context.Context, pub ed25519.PublicKey) error {
	target := targetOf(pub)
	ready := make(chan error, 1)
	signal := func(err error) {
		select {
		case ready <- err:
		default:
		}
	}
	go func() {
		nodes, _, err := c.lookup(ctx, target, pub, c.seeds(ctx, target, true), lookupOpts{
			early: func(nodes []answer) {
				if len(nodes) > 0 {
					c.remember(target, nodes)
					signal(nil)
				}
			},
		})
		if err != nil {
			signal(err)
			return
		}
		c.remember(target, nodes)
		signal(nil)
		c.mu.Lock()
		it := c.items[target]
		c.mu.Unlock()
		if it != nil {
			c.storeItem(ctx, it, nodes)
		}
	}()
	select {
	case err := <-ready:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Get returns a value stored under pub: the first valid one found, not
// necessarily the one with the highest seq. Waiting for every close node
// to answer or time out costs seconds, while the first copy usually turns
// up within one; callers must tolerate a stale value. Repeated Gets of a
// missing key (polling) ask a few of the nodes found last time instead of
// walking the DHT again, which turns a ~100-packet lookup into 3 packets.
func (c *Client) Get(ctx context.Context, pub ed25519.PublicKey) (value []byte, seq int64, found bool, err error) {
	target := targetOf(pub)
	c.mu.Lock()
	c.gets[target]++
	full := len(c.closest[target]) == 0 || time.Since(c.walked[target]) > refreshAfter
	if full {
		c.walked[target] = time.Now()
	}
	c.mu.Unlock()

	nodes, item, err := c.lookup(ctx, target, pub, c.seeds(ctx, target, full), lookupOpts{firstItem: true})
	if err != nil && !full {
		nodes, item, err = c.lookup(ctx, target, pub, c.seeds(ctx, target, true), lookupOpts{firstItem: true})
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
func (c *Client) seeds(ctx context.Context, target nodeID, full bool) lookupSeeds {
	if !full {
		c.mu.Lock()
		defer c.mu.Unlock()
		s := lookupSeeds{noExpand: true}
		nodes := c.closest[target]
		for i := range min(pollNodes, len(nodes)) {
			s.contacts = append(s.contacts, nodes[(c.gets[target]*pollNodes+i)%len(nodes)].contact)
		}
		return s
	}
	var s lookupSeeds
	for _, hp := range c.bootstrap {
		host, port, err := net.SplitHostPort(hp)
		if err != nil {
			continue
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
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
	state int  // 0 new, 1 in flight, 2 answered, 3 failed
	slow  bool // in flight past slowAfter, no longer holding a slot
	token string
}

type lookupOpts struct {
	firstItem bool           // stop at the first valid item
	early     func([]answer) // called once, after earlyStore, with the closest so far
}

// lookup walks towards target and returns the k closest nodes that answered
// (with their write tokens) and the newest valid item for pub, if any.
func (c *Client) lookup(ctx context.Context, target nodeID, pub ed25519.PublicKey, seeds lookupSeeds, opts lookupOpts) ([]answer, *item, error) {
	budget, cancel := context.WithTimeout(ctx, lookupBudget)
	defer cancel()
	var earlyTimer <-chan time.Time
	if opts.early != nil {
		earlyTimer = time.After(earlyStore)
	}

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
			return cmpDistance(target, a.contact, b.contact)
		})
	}
	add(seeds.contacts)

	replies := make(chan reply)
	slow := make(chan *lookupEntry)
	var best *item
	inflight := 0  // queries holding a slot: in flight and not slow
	pending := 0   // queries in flight, slow ones included
	heard := false // some node has answered
	for {
		// Query the k closest non-failed entries we haven't asked yet.
		live := 0
		for _, e := range entries {
			if live >= k || inflight >= alpha {
				break
			}
			if e.state == 3 || e.slow { // likely dead: ask the next one instead
				continue
			}
			live++
			if e.state != 0 {
				continue
			}
			e.state = 1
			inflight++
			pending++
			go func() {
				qctx, qcancel := context.WithTimeout(budget, queryTimeout)
				defer qcancel()
				t := time.AfterFunc(slowAfter, func() {
					select {
					case slow <- e:
					case <-qctx.Done():
					}
				})
				defer t.Stop()
				resp, err := c.rpc.query(qctx, e.addr, "get", bencode.Dict{"id": string(c.id[:]), "target": string(target[:])})
				select {
				case replies <- reply{e, resp, err}:
				case <-budget.Done():
				}
			}()
		}
		// Slow queries don't hold the lookup open once others have
		// answered, but still count if they answer meanwhile. Until some
		// node answers, they do: on a path with an RTT above slowAfter
		// every query is slow.
		waiting := inflight > 0 || !heard && pending > 0
		if !waiting || budget.Err() != nil || opts.firstItem && best != nil {
			break
		}
		select {
		case e := <-slow:
			if e.state == 1 && !e.slow {
				e.slow = true
				inflight--
			}
		case <-earlyTimer:
			opts.early(answered(entries))
		case r := <-replies:
			pending--
			if !r.e.slow {
				inflight--
			}
			if r.err != nil {
				r.e.state = 3
				continue
			}
			r.e.state = 2
			heard = true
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

	out := answered(entries)
	if len(out) == 0 {
		return nil, nil, ErrNoNodes
	}
	return out, best, nil
}

// answered returns the k closest entries that answered, closest first.
func answered(entries []*lookupEntry) []answer {
	var out []answer
	for _, e := range entries {
		if e.state == 2 && len(out) < k {
			out = append(out, answer{e.contact, e.token})
		}
	}
	return out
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

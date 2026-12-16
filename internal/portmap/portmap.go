// Package portmap asks the local router to forward a public UDP port to
// our socket, with PCP (RFC 6887), NAT-PMP (RFC 6886) or UPnP IGD. A
// forwarded port takes packets from anyone, like a full-cone NAT, so a peer
// behind a symmetric NAT can reach us from whatever port its NAT picks.
//
// Only the first router can be asked. Behind a second NAT (a carrier's) the
// router's public address isn't ours; callers compare it with what STUN
// sees.
package portmap

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	// lease is the lifetime asked for. The mapping is renewed at half of
	// what the router grants, so one left behind by a crash expires soon.
	lease = 5 * time.Minute
	// pmpWait bounds PCP and NAT-PMP: 3 tries (at 0, 250 and 750 ms).
	pmpWait = time.Second
	// ssdpWait is how long UPnP devices get to answer the search.
	ssdpWait = time.Second
	// description labels the mapping in the router's UPnP table.
	description = "portal"
)

// ErrNoRouter means no router granted a mapping.
var ErrNoRouter = errors.New("portmap: no router forwards ports (PCP, NAT-PMP and UPnP got no answer)")

// mapper is one protocol talking to one router.
type mapper interface {
	// add creates or renews the mapping. granted is 0 for a permanent one.
	add(ctx context.Context, lifetime time.Duration) (ext netip.AddrPort, granted time.Duration, err error)
	remove(ctx context.Context) error
	String() string
}

// Mapping is a port forward that is renewed until Close.
type Mapping struct {
	External netip.AddrPort // the public address the router forwards to us
	Via      string         // "PCP", "NAT-PMP" or "UPnP"

	m     mapper
	log   *slog.Logger
	stop  context.CancelFunc
	done  chan struct{}
	close sync.Once
}

// Map asks the router to forward a UDP port to local port port. PCP and
// NAT-PMP go to the default gateway while UPnP devices are searched for;
// UPnP is used only if neither answers. Map gives up when ctx ends, and
// takes about a second when nothing on the network forwards ports.
func Map(ctx context.Context, port uint16, log *slog.Logger) (*Mapping, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		m       mapper
		ext     netip.AddrPort
		granted time.Duration
		err     error
	}
	gws := gateways()
	log.Debug("portmap: gateways", "addrs", gws)
	results := make(chan result, len(gws))
	pctx, pcancel := context.WithTimeout(ctx, pmpWait)
	defer pcancel()
	for _, gw := range gws {
		go func() {
			m := &pcp{server: netip.AddrPortFrom(gw, pcpPort), port: port}
			ext, granted, err := m.add(pctx, lease)
			results <- result{m, ext, granted, err}
		}()
	}
	igd := make(chan *upnp, 1)
	go func() { igd <- discover(ctx, port, log) }()

	var win *result
	for range gws {
		r := <-results
		if r.err != nil {
			log.Debug("portmap: no mapping", "via", r.m, "router", r.m.(*pcp).server.Addr(), "err", r.err)
			continue
		}
		if win != nil { // two routers answered: keep one mapping
			go removeQuietly(ctx, r.m) // keep one mapping
			continue
		}
		win = &r
		pcancel()
	}
	if win == nil {
		u := <-igd
		if u == nil {
			return nil, ErrNoRouter
		}
		ext, granted, err := u.add(ctx, lease)
		if err != nil {
			log.Debug("portmap: no mapping", "via", u, "err", err)
			return nil, err
		}
		win = &result{u, ext, granted, nil}
	}
	if !win.ext.Addr().Is4() || win.ext.Port() == 0 {
		go removeQuietly(ctx, win.m)
		return nil, errors.New("portmap: router gave an invalid public address " + win.ext.String())
	}
	log.Debug("portmap: mapped", "via", win.m, "external", win.ext, "lease", win.granted)
	rctx, stop := context.WithCancel(context.Background())
	mp := &Mapping{External: win.ext, Via: win.m.String(), m: win.m, log: log, stop: stop, done: make(chan struct{})}
	go mp.renew(rctx, win.granted)
	return mp, nil
}

// removeQuietly asks the router to remove a mapping we won't use, waiting
// at most a second, even if ctx has ended. It is best effort: the lease
// expires anyway.
func removeQuietly(ctx context.Context, m mapper) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	_ = m.remove(ctx)
}

// renew keeps the mapping alive at half its lifetime. If the router moves
// it, the new address is only logged: peers already have the old one.
func (mp *Mapping) renew(ctx context.Context, granted time.Duration) {
	defer close(mp.done)
	wait := granted / 2
	for granted > 0 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		actx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ext, g, err := mp.m.add(actx, lease)
		cancel()
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			mp.log.Debug("portmap: renewal failed", "via", mp.m, "err", err)
			wait = 10 * time.Second
			continue
		case ext != mp.External:
			mp.log.Debug("portmap: router moved the mapping", "was", mp.External, "now", ext)
		}
		granted, wait = g, g/2
	}
}

// Close stops renewing and asks the router to remove the mapping, waiting
// at most a second for it.
func (mp *Mapping) Close() {
	mp.close.Do(func() {
		mp.stop()
		<-mp.done
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := mp.m.remove(ctx); err != nil {
			mp.log.Debug("portmap: removing the mapping", "via", mp.m, "err", err)
		}
	})
}

// gateways returns the IPv4 routers to ask: the default gateways, or if the
// routing table can't be read (Android, Windows), the .1 of each private
// /24 we are on, which is where most home routers sit. A wrong guess costs
// a packet nobody answers.
func gateways() []netip.Addr {
	var out []netip.Addr
	add := func(a netip.Addr) {
		a = a.Unmap()
		if a.Is4() && !a.IsUnspecified() && !a.IsLoopback() {
			for _, b := range out {
				if a == b {
					return
				}
			}
			out = append(out, a)
		}
	}
	for _, gw := range defaultGateways() {
		add(gw)
	}
	if len(out) > 0 {
		return out
	}
	for _, ip := range localIPv4() {
		if ip.IsPrivate() {
			b := ip.As4()
			if b[3] != 1 {
				b[3] = 1
				add(netip.AddrFrom4(b))
			}
		}
	}
	return out
}

// localIPv4 returns this host's IPv4 addresses.
func localIPv4() []netip.Addr {
	var out []netip.Addr
	if ifas, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifas {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
				out = append(out, p.Addr())
			}
		}
	}
	// Listing interfaces fails on Android 11+; the kernel still tells
	// which source address it would use.
	if c, err := net.Dial("udp4", "192.0.2.1:9"); err == nil {
		out = append(out, c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap())
		c.Close()
	}
	return out
}

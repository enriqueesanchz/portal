package connect

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/enriqueesanchz/portal/internal/portmap"
	"github.com/enriqueesanchz/portal/internal/punch"
)

// portmapTimeout bounds asking the router; it runs while STUN and the DHT
// do, and only publishing our record waits for it.
const portmapTimeout = 2 * time.Second

// forwarder asks the router to forward a public port to our socket (see
// internal/portmap), so that peers whose NAT picks a new port for every
// destination can reach us.
type forwarder struct {
	cfg    *Config
	cancel context.CancelFunc
	done   chan struct{}
	m      *portmap.Mapping // set before done is closed
	once   sync.Once
	addr   netip.AddrPort
}

func forward(ctx context.Context, port uint16, cfg *Config) *forwarder {
	ctx, cancel := context.WithTimeout(ctx, portmapTimeout)
	f := &forwarder{cfg: cfg, cancel: cancel, done: make(chan struct{})}
	if cfg.NoPortmap {
		cancel()
		close(f.done)
		return f
	}
	go func() {
		defer close(f.done)
		defer cancel()
		m, err := portmap.Map(ctx, port, cfg.Log)
		if err != nil {
			cfg.Log.Debug("no port forward", "err", err)
			return
		}
		f.m = m
	}()
	return f
}

// result waits for the router's answer and returns the address it forwards
// to us. A router behind another NAT (a carrier's) has a public address
// that isn't ours: its forward is useless and is dropped.
func (f *forwarder) result(nat punch.NAT) netip.AddrPort {
	f.once.Do(func() {
		<-f.done
		if f.m == nil {
			f.cfg.Progress(Event{Step: StepPortmap, Done: true, NAT: nat})
			return
		}
		if f.m.External.Addr() != nat.Mapped.Addr() || nat.Kind == punch.Open {
			f.cfg.Log.Debug("router forwards a port, but its public address isn't ours: another NAT is in front",
				"router", f.m.External, "ours", nat.Mapped)
			f.m.Close()
			f.m = nil
			f.cfg.Progress(Event{Step: StepPortmap, Done: true, NAT: nat})
			return
		}
		f.addr = f.m.External
		f.cfg.Progress(Event{Step: StepPortmap, Done: true, NAT: nat, Forwarded: f.addr, Via: f.m.Via})
	})
	return f.addr
}

// close removes the forward, if any.
func (f *forwarder) close() {
	if f == nil {
		return
	}
	f.cancel()
	<-f.done
	f.once.Do(func() {}) // a result still running finishes first
	if f.m != nil {
		f.m.Close()
	}
}

//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package portmap

import "net/netip"

// defaultGateways can't read the routing table here (Windows): gateways
// falls back to guessing, and UPnP needs no gateway address.
func defaultGateways() []netip.Addr { return nil }

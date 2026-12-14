package portmap

import (
	"encoding/binary"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// defaultGateways reads the IPv4 default routes from /proc/net/route,
// where addresses are hex in host byte order.
func defaultGateways() []netip.Addr {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil
	}
	const rtfGateway = 0x2
	var out []netip.Addr
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line) // Iface Destination Gateway Flags ... Mask ...
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err1 := strconv.ParseUint(f[3], 16, 32)
		gw, err2 := strconv.ParseUint(f[2], 16, 32)
		if err1 != nil || err2 != nil || flags&rtfGateway == 0 {
			continue
		}
		var a [4]byte
		binary.NativeEndian.PutUint32(a[:], uint32(gw))
		out = append(out, netip.AddrFrom4(a))
	}
	return out
}

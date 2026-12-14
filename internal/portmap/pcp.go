package portmap

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// pcpPort is where routers listen for both PCP and NAT-PMP.
const pcpPort = 5351

const (
	pcpVersion = 2
	pcpOpMap   = 1
	pcpReply   = 0x80
	pcpMapLen  = 60 // 24-byte header + 36-byte MAP body, request and response
	udpProto   = 17
)

var errUnsupportedVersion = errors.New("unsupported version")

// pcp speaks PCP to one router, and NAT-PMP if that is all the router
// knows: PCP servers must answer NAT-PMP's version 0, and NAT-PMP servers
// answer PCP's version 2 with "unsupported version".
type pcp struct {
	server netip.AddrPort
	port   uint16 // ours
	nonce  [12]byte
	legacy bool           // the router speaks NAT-PMP only
	ext    netip.AddrPort // the mapping we hold, if any
}

func (c *pcp) String() string {
	if c.legacy {
		return "NAT-PMP"
	}
	return "PCP"
}

func (c *pcp) dial() (*net.UDPConn, error) {
	return net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(c.server))
}

func (c *pcp) add(ctx context.Context, lifetime time.Duration) (netip.AddrPort, time.Duration, error) {
	conn, err := c.dial()
	if err != nil {
		return netip.AddrPort{}, 0, err
	}
	defer conn.Close()
	if !c.legacy {
		if c.nonce == [12]byte{} {
			rand.Read(c.nonce[:])
		}
		ext, granted, err := c.mapPCP(ctx, conn, lifetime)
		if !errors.Is(err, errUnsupportedVersion) {
			if err == nil {
				c.ext = ext
			}
			return ext, granted, err
		}
		c.legacy = true
	}
	ext, granted, err := c.mapPMP(ctx, conn, lifetime)
	if err == nil {
		c.ext = ext
	}
	return ext, granted, err
}

func (c *pcp) remove(ctx context.Context) error {
	if !c.ext.IsValid() {
		return nil
	}
	conn, err := c.dial()
	if err != nil {
		return err
	}
	defer conn.Close()
	if c.legacy {
		_, _, err = c.mapPMP(ctx, conn, 0)
	} else {
		_, _, err = c.mapPCP(ctx, conn, 0)
	}
	return err
}

// mapPCP sends a MAP request; a lifetime of 0 deletes the mapping.
func (c *pcp) mapPCP(ctx context.Context, conn *net.UDPConn, lifetime time.Duration) (netip.AddrPort, time.Duration, error) {
	client := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	req := make([]byte, pcpMapLen)
	req[0], req[1] = pcpVersion, pcpOpMap
	binary.BigEndian.PutUint32(req[4:], uint32(lifetime/time.Second))
	a16 := client.As16() // IPv4-mapped, as PCP wants
	copy(req[8:24], a16[:])
	copy(req[24:36], c.nonce[:])
	req[36] = udpProto
	binary.BigEndian.PutUint16(req[40:], c.port)
	// Suggest the address we hold, or our own port on any address.
	want := c.port
	sugg := netip.AddrFrom4([4]byte{}).As16()
	if c.ext.IsValid() {
		want, sugg = c.ext.Port(), c.ext.Addr().As16()
	}
	binary.BigEndian.PutUint16(req[42:], want)
	copy(req[44:60], sugg[:])

	var ext netip.AddrPort
	var granted time.Duration
	err := exchange(ctx, conn, req, func(b []byte) (bool, error) {
		if len(b) >= 4 && b[0] == 0 && binary.BigEndian.Uint16(b[2:]) == 1 {
			return true, errUnsupportedVersion // a NAT-PMP router
		}
		if len(b) < pcpMapLen || b[0] != pcpVersion || b[1] != pcpReply|pcpOpMap ||
			[12]byte(b[24:36]) != c.nonce || b[36] != udpProto || binary.BigEndian.Uint16(b[40:]) != c.port {
			return false, nil
		}
		if rc := b[3]; rc != 0 {
			return true, fmt.Errorf("PCP result code %d", rc)
		}
		granted = time.Duration(binary.BigEndian.Uint32(b[4:])) * time.Second
		ip := netip.AddrFrom16([16]byte(b[44:60])).Unmap()
		ext = netip.AddrPortFrom(ip, binary.BigEndian.Uint16(b[42:]))
		return true, nil
	})
	return ext, granted, err
}

// mapPMP asks for the public address, then sends a UDP mapping request; a
// lifetime of 0 deletes the mapping.
func (c *pcp) mapPMP(ctx context.Context, conn *net.UDPConn, lifetime time.Duration) (netip.AddrPort, time.Duration, error) {
	var ip netip.Addr
	if lifetime > 0 {
		err := exchange(ctx, conn, []byte{0, 0}, func(b []byte) (bool, error) {
			if len(b) < 12 || b[0] != 0 || b[1] != 128 {
				return false, nil
			}
			if rc := binary.BigEndian.Uint16(b[2:]); rc != 0 {
				return true, fmt.Errorf("NAT-PMP result code %d", rc)
			}
			ip = netip.AddrFrom4([4]byte(b[8:12]))
			return true, nil
		})
		if err != nil {
			return netip.AddrPort{}, 0, err
		}
	}
	req := make([]byte, 12)
	req[1] = 1 // map UDP
	binary.BigEndian.PutUint16(req[4:], c.port)
	switch {
	case lifetime == 0: // deleting: the external port must be 0
	case c.ext.IsValid():
		binary.BigEndian.PutUint16(req[6:], c.ext.Port())
	default:
		binary.BigEndian.PutUint16(req[6:], c.port)
	}
	binary.BigEndian.PutUint32(req[8:], uint32(lifetime/time.Second))
	var ext netip.AddrPort
	var granted time.Duration
	err := exchange(ctx, conn, req, func(b []byte) (bool, error) {
		if len(b) < 16 || b[0] != 0 || b[1] != 128+1 || binary.BigEndian.Uint16(b[8:]) != c.port {
			return false, nil
		}
		if rc := binary.BigEndian.Uint16(b[2:]); rc != 0 {
			return true, fmt.Errorf("NAT-PMP result code %d", rc)
		}
		ext = netip.AddrPortFrom(ip, binary.BigEndian.Uint16(b[10:]))
		granted = time.Duration(binary.BigEndian.Uint32(b[12:])) * time.Second
		return true, nil
	})
	return ext, granted, err
}

// exchange sends req until parse accepts a response, waiting 250 ms after
// the first try and twice as long after each next one (RFC 6886). A router
// that doesn't listen on the port answers with ICMP, which fails at once.
func exchange(ctx context.Context, conn *net.UDPConn, req []byte, parse func([]byte) (bool, error)) error {
	stop := context.AfterFunc(ctx, func() { conn.SetReadDeadline(time.Now()) })
	defer stop()
	buf := make([]byte, 1100)
	wait := 250 * time.Millisecond
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := conn.Write(req); err != nil {
			return err
		}
		conn.SetReadDeadline(time.Now().Add(wait))
		for {
			n, err := conn.Read(buf)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
				break
			}
			if err != nil {
				return err
			}
			if done, err := parse(buf[:n]); done {
				return err
			}
		}
		wait = min(2*wait, 2*time.Second)
	}
}

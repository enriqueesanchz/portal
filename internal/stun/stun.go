// Package stun implements the STUN Binding transaction (RFC 8489): enough to
// learn the public address a NAT maps a socket to, plus a tiny server.
package stun

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
)

const (
	headerLen     = 20
	magicCookie   = 0x2112A442
	bindingReq    = 0x0001
	bindingResp   = 0x0101
	attrMapped    = 0x0001
	attrXorMapped = 0x0020
)

// TxID identifies a STUN transaction.
type TxID [12]byte

var errMalformed = errors.New("stun: malformed message")

// IsMessage reports whether b looks like a STUN message. It is used to
// demultiplex STUN from other traffic on a shared socket.
func IsMessage(b []byte) bool {
	return len(b) >= headerLen && b[0]&0xC0 == 0 &&
		binary.BigEndian.Uint32(b[4:8]) == magicCookie &&
		int(binary.BigEndian.Uint16(b[2:4]))+headerLen == len(b)
}

// Request returns a new Binding request and its transaction ID.
func Request() (TxID, []byte) {
	var id TxID
	rand.Read(id[:])
	return id, header(nil, bindingReq, 0, id)
}

func header(dst []byte, typ, length uint16, id TxID) []byte {
	dst = binary.BigEndian.AppendUint16(dst, typ)
	dst = binary.BigEndian.AppendUint16(dst, length)
	dst = binary.BigEndian.AppendUint32(dst, magicCookie)
	return append(dst, id[:]...)
}

// ParseResponse extracts the transaction ID and mapped address from a
// Binding success response.
func ParseResponse(b []byte) (TxID, netip.AddrPort, error) {
	if !IsMessage(b) || binary.BigEndian.Uint16(b[0:2]) != bindingResp {
		return TxID{}, netip.AddrPort{}, errMalformed
	}
	id := TxID(b[8:20])
	var fallback netip.AddrPort
	for attrs := b[headerLen:]; len(attrs) >= 4; {
		typ := binary.BigEndian.Uint16(attrs[0:2])
		n := int(binary.BigEndian.Uint16(attrs[2:4]))
		if 4+n > len(attrs) {
			break
		}
		val := attrs[4 : 4+n]
		switch typ {
		case attrXorMapped:
			if ap, ok := decodeAddr(val, true, id); ok {
				return id, ap, nil
			}
		case attrMapped:
			fallback, _ = decodeAddr(val, false, id)
		}
		attrs = attrs[min(len(attrs), 4+(n+3)&^3):]
	}
	if fallback.IsValid() {
		return id, fallback, nil
	}
	return id, netip.AddrPort{}, errMalformed
}

// xorKey is what XOR-MAPPED-ADDRESS is XORed with: the cookie, then the
// transaction ID (only reached by IPv6 addresses).
func xorKey(id TxID) [16]byte {
	var k [16]byte
	binary.BigEndian.PutUint32(k[:4], magicCookie)
	copy(k[4:], id[:])
	return k
}

func decodeAddr(v []byte, xor bool, id TxID) (netip.AddrPort, bool) {
	if len(v) < 4 {
		return netip.AddrPort{}, false
	}
	size := map[byte]int{1: 4, 2: 16}[v[1]]
	if size == 0 || len(v) < 4+size {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(v[2:4])
	ip := [16]byte{}
	copy(ip[:], v[4:4+size])
	if xor {
		port ^= magicCookie >> 16
		key := xorKey(id)
		for i := range size {
			ip[i] ^= key[i]
		}
	}
	addr := netip.AddrFrom16(ip)
	if size == 4 {
		addr = netip.AddrFrom4([4]byte(ip[:4]))
	}
	return netip.AddrPortFrom(addr, port), true
}

// Response builds a Binding success response telling the client its address.
func Response(id TxID, client netip.AddrPort) []byte {
	addr := client.Addr().Unmap()
	family, raw := byte(1), addr.AsSlice()
	if addr.Is6() {
		family = 2
	}
	key := xorKey(id)
	val := []byte{0, family}
	val = binary.BigEndian.AppendUint16(val, client.Port()^magicCookie>>16)
	for i, c := range raw {
		val = append(val, c^key[i])
	}
	msg := header(nil, bindingResp, uint16(4+len(val)), id)
	msg = binary.BigEndian.AppendUint16(msg, attrXorMapped)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(val)))
	return append(msg, val...)
}

// Serve answers Binding requests on conn until it is closed.
func Serve(conn *net.UDPConn) error {
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		b := buf[:n]
		if !IsMessage(b) || binary.BigEndian.Uint16(b[0:2]) != bindingReq {
			continue
		}
		conn.WriteToUDPAddrPort(Response(TxID(b[8:20]), from), from)
	}
}

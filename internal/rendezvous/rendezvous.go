// Package rendezvous exchanges the peers' candidate addresses through a
// public key-value store (the Mainline DHT). Each role owns one slot, signed
// with a key derived from the ticket; records are encrypted with another
// derived key, so the DHT only ever sees ciphertext.
package rendezvous

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/enriqueesanchz/portal/internal/punch"
	"github.com/enriqueesanchz/portal/internal/ticket"
)

// Store is a mutable, signed key-value store such as the DHT.
type Store interface {
	Put(ctx context.Context, priv ed25519.PrivateKey, value []byte, seq int64) error
	Get(ctx context.Context, pub ed25519.PublicKey) (value []byte, seq int64, found bool, err error)
}

// Record is what one side publishes.
type Record struct {
	Created time.Time // when the host created the ticket
	Burned  bool      // the host already accepted its one connection attempt
	Peer    punch.Peer
}

const (
	recordVersion = 1
	flagBurned    = 1
)

// encode lays out a record as:
//
//	version(1) flags(1) created(8) kind(1) delta(2) mapped(addr) forwarded(addr) n(1) addrs(n)
//
// where each addr is family(1: 0 for none, 4 or 6) ip(0|4|16) port(2|0).
func (r Record) encode() []byte {
	b := []byte{recordVersion, 0}
	if r.Burned {
		b[1] |= flagBurned
	}
	b = binary.BigEndian.AppendUint64(b, uint64(r.Created.Unix()))
	b = append(b, byte(r.Peer.NAT.Kind))
	b = binary.BigEndian.AppendUint16(b, uint16(r.Peer.NAT.Delta))
	b = appendAddr(b, r.Peer.NAT.Mapped)
	b = appendAddr(b, r.Peer.Forwarded)
	b = append(b, byte(len(r.Peer.Addrs)))
	for _, a := range r.Peer.Addrs {
		b = appendAddr(b, a)
	}
	return b
}

func appendAddr(b []byte, a netip.AddrPort) []byte {
	ip := a.Addr()
	switch {
	case !a.IsValid():
		return append(b, 0)
	case ip.Is4():
		b = append(b, 4)
	default:
		b = append(b, 6)
	}
	b = append(b, ip.AsSlice()...)
	return binary.BigEndian.AppendUint16(b, a.Port())
}

var errBadRecord = errors.New("rendezvous: malformed record")

func decode(b []byte) (Record, error) {
	var r Record
	if len(b) < 13 || b[0] != recordVersion {
		return r, errBadRecord
	}
	r.Burned = b[1]&flagBurned != 0
	r.Created = time.Unix(int64(binary.BigEndian.Uint64(b[2:10])), 0)
	r.Peer.NAT.Kind = punch.Kind(b[10])
	if r.Peer.NAT.Kind > punch.SymmetricRandom {
		return r, errBadRecord
	}
	r.Peer.NAT.Delta = int16(binary.BigEndian.Uint16(b[11:13]))
	b = b[13:]
	var err error
	if r.Peer.NAT.Mapped, b, err = readAddr(b); err != nil {
		return r, errBadRecord
	}
	if r.Peer.Forwarded, b, err = readAddr(b); err != nil || len(b) < 1 {
		return r, errBadRecord
	}
	n := int(b[0])
	b = b[1:]
	for range n {
		var a netip.AddrPort
		if a, b, err = readAddr(b); err != nil {
			return r, err
		}
		r.Peer.Addrs = append(r.Peer.Addrs, a)
	}
	return r, nil
}

func readAddr(b []byte) (netip.AddrPort, []byte, error) {
	if len(b) < 1 {
		return netip.AddrPort{}, nil, errBadRecord
	}
	size := map[byte]int{0: 0, 4: 4, 6: 16}[b[0]]
	if b[0] == 0 {
		return netip.AddrPort{}, b[1:], nil
	}
	if size == 0 || len(b) < 1+size+2 {
		return netip.AddrPort{}, nil, errBadRecord
	}
	ip, _ := netip.AddrFromSlice(b[1 : 1+size])
	port := binary.BigEndian.Uint16(b[1+size:])
	return netip.AddrPortFrom(ip, port), b[3+size:], nil
}

// Exchange publishes and fetches records for one ticket.
type Exchange struct {
	store Store
	keys  ticket.Keys
	aead  cipher.AEAD
}

// Preparer is implemented by stores that can do the slow part of a Put,
// finding where the value goes, before the value is known.
type Preparer interface {
	Prepare(ctx context.Context, pub ed25519.PublicKey) error
}

// Prepare readies role's slot for a fast Publish, if the store supports it.
func (e *Exchange) Prepare(ctx context.Context, role ticket.Role) error {
	p, ok := e.store.(Preparer)
	if !ok {
		return nil
	}
	return p.Prepare(ctx, e.keys.Slot(role).Public().(ed25519.PublicKey))
}

// NewExchange binds a store to a ticket's keys.
func NewExchange(store Store, keys ticket.Keys) *Exchange {
	block, _ := aes.NewCipher(keys.Record[:])
	aead, _ := cipher.NewGCM(block)
	return &Exchange{store: store, keys: keys, aead: aead}
}

// The role is authenticated data, so a record can't be moved between slots.
func aad(role ticket.Role) []byte { return []byte("portal/v1/record/" + role.String()) }

// Publish writes role's record. The sequence number is a timestamp so that
// later records (e.g. the burned marker) always win.
func (e *Exchange) Publish(ctx context.Context, role ticket.Role, r Record) error {
	nonce := make([]byte, e.aead.NonceSize(), e.aead.NonceSize()+256)
	rand.Read(nonce)
	sealed := e.aead.Seal(nonce, nonce, r.encode(), aad(role))
	return e.store.Put(ctx, e.keys.Slot(role), sealed, time.Now().UnixMicro())
}

// Fetch reads role's record once.
func (e *Exchange) Fetch(ctx context.Context, role ticket.Role) (Record, bool, error) {
	pub := e.keys.Slot(role).Public().(ed25519.PublicKey)
	v, _, found, err := e.store.Get(ctx, pub)
	if err != nil || !found {
		return Record{}, false, err
	}
	ns := e.aead.NonceSize()
	if len(v) < ns {
		return Record{}, false, errBadRecord
	}
	plain, err := e.aead.Open(nil, v[:ns], v[ns:], aad(role))
	if err != nil {
		return Record{}, false, fmt.Errorf("rendezvous: record does not decrypt: %w", err)
	}
	r, err := decode(plain)
	return r, err == nil, err
}

// Await polls until role's record appears or ctx expires.
func (e *Exchange) Await(ctx context.Context, role ticket.Role, every time.Duration) (Record, error) {
	for {
		r, found, err := e.Fetch(ctx, role)
		if found {
			return r, nil
		}
		if ctx.Err() != nil {
			if err == nil {
				err = ctx.Err()
			}
			return Record{}, err
		}
		select {
		case <-ctx.Done():
		case <-time.After(every):
		}
	}
}

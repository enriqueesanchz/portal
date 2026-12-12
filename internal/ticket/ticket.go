// Package ticket implements portal tickets: 256-bit secrets shared out of
// band, from which every other key used by a session is derived.
package ticket

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"strings"
	"time"
)

// Lifetime is how long a ticket can be used after the host creates it.
const Lifetime = 15 * time.Minute

const (
	secretLen   = 32
	checksumLen = 3 // 35 bytes encode to exactly 56 base32 characters
)

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// ErrInvalid is returned for tickets that are malformed or mistyped.
var ErrInvalid = errors.New("invalid ticket")

// Role tells the two sides of a ticket apart. Every derived key and message
// is bound to a role, so one side's messages can't be reflected back to it.
type Role uint8

const (
	Host Role = 1 // created the ticket; QUIC server
	Join Role = 2 // received the ticket; QUIC client
)

// Peer returns the opposite role.
func (r Role) Peer() Role { return 3 - r }

func (r Role) String() string {
	if r == Host {
		return "host"
	}
	return "join"
}

// Ticket is the shared secret. The zero value is not valid.
type Ticket struct{ secret [secretLen]byte }

// New returns a fresh random ticket.
func New() Ticket {
	var t Ticket
	rand.Read(t.secret[:])
	return t
}

// Parse decodes a ticket, ignoring case, whitespace and dashes. A checksum
// catches typos immediately instead of after a DHT lookup times out.
func Parse(s string) (Ticket, error) {
	s = strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\n', '\r', '-':
			return -1
		}
		return r
	}, strings.ToUpper(s))
	raw, err := encoding.DecodeString(s)
	if err != nil || len(raw) != secretLen+checksumLen {
		return Ticket{}, ErrInvalid
	}
	var t Ticket
	copy(t.secret[:], raw)
	sum := t.checksum()
	if subtle.ConstantTimeCompare(sum[:], raw[secretLen:]) != 1 {
		return Ticket{}, ErrInvalid
	}
	return t, nil
}

func (t Ticket) checksum() [checksumLen]byte {
	h := sha256.Sum256(append([]byte("portal/v1/checksum"), t.secret[:]...))
	return [checksumLen]byte(h[:checksumLen])
}

// String encodes the ticket as 56 lowercase base32 characters.
func (t Ticket) String() string {
	sum := t.checksum()
	return strings.ToLower(encoding.EncodeToString(append(t.secret[:], sum[:]...)))
}

// Keys holds every secret derived from a ticket.
type Keys struct {
	Record [32]byte // AES-256-GCM key for rendezvous records
	Probe  [32]byte // HMAC key for hole-punching probes
	Auth   [32]byte // HMAC key for the post-handshake proof
	slot   map[Role]ed25519.PrivateKey
}

// Keys derives the session keys with HKDF-SHA256, one label per purpose.
func (t Ticket) Keys() Keys {
	derive := func(label string) [32]byte {
		k, err := hkdf.Key(sha256.New, t.secret[:], nil, "portal/v1/"+label, 32)
		if err != nil {
			panic(err) // only possible for absurd lengths
		}
		return [32]byte(k)
	}
	k := Keys{Record: derive("record"), Probe: derive("probe"), Auth: derive("auth")}
	k.slot = map[Role]ed25519.PrivateKey{}
	for _, r := range []Role{Host, Join} {
		seed := derive("dht-slot/" + r.String())
		k.slot[r] = ed25519.NewKeyFromSeed(seed[:])
	}
	return k
}

// Slot returns the signing key of the DHT slot where role publishes.
func (k Keys) Slot(r Role) ed25519.PrivateKey { return k.slot[r] }

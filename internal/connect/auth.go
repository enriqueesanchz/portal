package connect

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/enriqueesanchz/portal/internal/ticket"
)

const alpn = "portal/1"

// tlsConfig offers only the P-384 + ML-KEM-1024 hybrid key exchange. The
// certificate is throwaway and never verified: identities are proven by
// knowing the ticket, see authenticate.
func tlsConfig(keylog io.Writer) (*tls.Config, error) {
	_, priv, _ := ed25519.GenerateKey(nil)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates:       []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.SecP384r1MLKEM1024},
		NextProtos:         []string{alpn},
		ServerName:         "portal",
		InsecureSkipVerify: true,
		KeyLogWriter:       keylog,
	}, nil
}

// handshakeTimeout bounds the QUIC handshake, and then the exchange of
// hellos that authenticates it.
const handshakeTimeout = 10 * time.Second

func quicConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:       handshakeTimeout,
		MaxIdleTimeout:             30 * time.Second,
		KeepAlivePeriod:            5 * time.Second, // well under common NAT UDP timeouts
		InitialStreamReceiveWindow: 1 << 20,
		MaxStreamReceiveWindow:     32 << 20,
		MaxConnectionReceiveWindow: 64 << 20,
		MaxIncomingStreams:         1 << 12,
		MaxIncomingUniStreams:      4, // the peer's stripe of the pipe (tunnel/stripe.go)
		EnableDatagrams:            true,
		// QUIC's minimum. quic-go's default, 1280 bytes of UDP payload,
		// makes 1308-byte IPv4 packets (1328 on IPv6): no handshake on a
		// path with the 1280-byte MTU IPv6 guarantees, as tunnels and
		// mobile networks often have. Path MTU discovery raises it.
		InitialPacketSize: 1200,
	}
}

// Errors reported to the user; the CLI maps them to exit codes.
var (
	ErrAuth     = errors.New("peer failed ticket authentication")
	ErrRejected = errors.New("code confirmation failed")
)

const (
	flagConfirm = 1 << iota
	helloLen    = 4 + 1 + 1 + 32
	exporter    = "EXPORTER-portal-auth"

	decisionNo     = 0
	decisionYes    = 1
	decisionNoTerm = 2
)

// Prompter asks the local user to compare the confirmation code. It is nil
// when there is no terminal.
type Prompter func(remote netip.Addr, code string) (bool, error)

// authenticate proves to the peer that we know the ticket, and checks that
// it does too. Each side sends HMAC(auth key, role || flags || exporter),
// where the exporter value is unique to this TLS session: a man in the
// middle runs two sessions with different exporters, so it can't forward
// the MACs, and it can't compute them without the ticket.
//
// flags carries our lane count (laneFlags); it returns the peer's.
func authenticate(ctx context.Context, conn *quic.Conn, ctrl *quic.Stream, keys ticket.Keys, role ticket.Role, flags byte, confirm bool, prompt Prompter) (byte, error) {
	state := conn.ConnectionState().TLS
	ekm, err := state.ExportKeyingMaterial(exporter, nil, 32)
	if err != nil {
		return 0, err
	}
	dl := time.Now().Add(handshakeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(dl) {
		dl = d
	}
	ctrl.SetDeadline(dl)
	defer ctrl.SetDeadline(time.Time{})

	if confirm {
		flags |= flagConfirm
	}
	if _, err := ctrl.Write(hello(keys, role, flags, ekm)); err != nil {
		return 0, err
	}
	var peer [helloLen]byte
	if _, err := io.ReadFull(ctrl, peer[:]); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrAuth, err)
	}
	want := hello(keys, role.Peer(), peer[5], ekm)
	if !hmac.Equal(peer[:], want) {
		return 0, ErrAuth
	}
	peerFlags := peer[5]
	return peerFlags, confirmCodes(conn, ctrl, ekm, confirm || peerFlags&flagConfirm != 0, confirm, prompt)
}

// confirmCodes runs the --confirm exchange, if either side asked for it.
func confirmCodes(conn *quic.Conn, ctrl *quic.Stream, ekm []byte, either, confirm bool, prompt Prompter) error {
	if !either {
		return nil
	}
	// Either side asked for --confirm, so both must confirm: a leaked
	// ticket lets an attacker impersonate either side.
	ctrl.SetDeadline(time.Time{})
	code := confirmCode(ekm)
	mine := byte(decisionNoTerm)
	if prompt != nil {
		ok, err := prompt(addrOf(conn.RemoteAddr()).Addr(), code)
		if err != nil {
			return err
		}
		mine = decisionNo
		if ok {
			mine = decisionYes
		}
	}
	if _, err := ctrl.Write([]byte{mine}); err != nil {
		return err
	}
	switch {
	case mine == decisionNoTerm && confirm:
		return fmt.Errorf("%w: --confirm needs a terminal", ErrRejected)
	case mine == decisionNoTerm:
		return fmt.Errorf("%w: peer requires --confirm, but there is no terminal here", ErrRejected)
	case mine == decisionNo:
		return fmt.Errorf("%w: code not confirmed", ErrRejected)
	}
	var theirs [1]byte
	if _, err := io.ReadFull(ctrl, theirs[:]); err != nil {
		return fmt.Errorf("%w: %v", ErrRejected, err)
	}
	switch theirs[0] {
	case decisionYes:
		return nil
	case decisionNoTerm:
		return fmt.Errorf("%w: peer has no terminal to confirm the code", ErrRejected)
	}
	return fmt.Errorf("%w: peer did not confirm the code", ErrRejected)
}

func hello(keys ticket.Keys, role ticket.Role, flags byte, ekm []byte) []byte {
	b := []byte{'P', 'R', 'T', 'L', byte(role), flags}
	m := hmac.New(sha256.New, keys.Auth[:])
	m.Write(b)
	m.Write(ekm)
	return m.Sum(b)
}

// confirmCode turns the exporter into 8 digits (~26.6 bits): a man in the
// middle has two sessions whose codes match with probability 1e-8.
func confirmCode(ekm []byte) string {
	h := sha256.Sum256(append([]byte("portal/v1/confirm"), ekm...))
	n := binary.BigEndian.Uint64(h[:8]) % 100_000_000
	return fmt.Sprintf("%04d %04d", n/10_000, n%10_000)
}

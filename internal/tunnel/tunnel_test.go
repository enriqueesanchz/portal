package tunnel_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/enriqueesanchz/portal/internal/connect"
	"github.com/enriqueesanchz/portal/internal/rendezvous"
	"github.com/enriqueesanchz/portal/internal/stun"
	"github.com/enriqueesanchz/portal/internal/ticket"
	"github.com/enriqueesanchz/portal/internal/tunnel"
)

// pair connects a host and a joiner on loopback, with local STUN servers
// and an in-memory store standing in for the DHT.
func pair(tb testing.TB, hostCfg, joinCfg connect.Config) (host, join *connect.Session, hostErr, joinErr error) {
	tb.Helper()
	var servers []string
	for range 2 {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			tb.Fatal(err)
		}
		tb.Cleanup(func() { c.Close() })
		go stun.Serve(c)
		servers = append(servers, c.LocalAddr().String())
	}
	store := &rendezvous.MemStore{}
	tickets := make(chan ticket.Ticket, 1)
	for _, c := range []*connect.Config{&hostCfg, &joinCfg} {
		c.STUN, c.Store, c.PunchTimeout = servers, store, 5*time.Second
	}
	hostCfg.OnTicket = func(t ticket.Ticket) { tickets <- t }

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	tb.Cleanup(cancel)
	done := make(chan struct{})
	go func() {
		host, hostErr = connect.Host(ctx, hostCfg)
		close(done)
	}()
	select {
	case t := <-tickets:
		join, joinErr = connect.Join(ctx, joinCfg, t)
	case <-done:
	}
	<-done
	for _, s := range []*connect.Session{host, join} {
		if s != nil {
			tb.Cleanup(func() { s.Close() })
		}
	}
	return
}

// TestPipeBothWays also runs the pipe striped over several lanes.
func TestPipeBothWays(t *testing.T) {
	t.Parallel()
	for _, lanes := range []int{1, 4} {
		t.Run(fmt.Sprint(lanes, " lanes"), func(t *testing.T) {
			t.Parallel()
			testPipe(t, lanes)
		})
	}
}

func testPipe(t *testing.T, lanes int) {
	host, join, herr, jerr := pair(t, connect.Config{Lanes: connect.MaxLanes}, connect.Config{Lanes: lanes})
	if herr != nil || jerr != nil {
		t.Fatalf("connect: host %v, join %v", herr, jerr)
	}
	up, down := make([]byte, 3<<20), make([]byte, 5<<20)
	rand.Read(up)
	rand.Read(down)
	var gotUp, gotDown bytes.Buffer
	errs := make(chan error, 2)
	go func() {
		errs <- tunnel.Run(t.Context(), host.Conn, host.Control, true, host.Lanes(),
			tunnel.Options{Input: bytes.NewReader(down), Output: &gotUp})
	}()
	go func() {
		errs <- tunnel.Run(t.Context(), join.Conn, join.Control, false, join.Lanes(),
			tunnel.Options{Input: bytes.NewReader(up), Output: &gotDown})
	}()
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if sha256.Sum256(gotUp.Bytes()) != sha256.Sum256(up) || sha256.Sum256(gotDown.Bytes()) != sha256.Sum256(down) {
		t.Fatalf("data corrupted: got %d/%d bytes, want %d/%d", gotUp.Len(), gotDown.Len(), len(up), len(down))
	}
}

// failingReader returns its data, then an error that isn't EOF.
type failingReader struct{ r io.Reader }

func (f failingReader) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if err == io.EOF {
		return n, errors.New("disk on fire")
	}
	return n, err
}

// A failure to read the input must not pass for its end: the peer would
// take what it got for the whole stream.
func TestInputError(t *testing.T) {
	t.Parallel()
	host, join, herr, jerr := pair(t, connect.Config{}, connect.Config{})
	if herr != nil || jerr != nil {
		t.Fatalf("connect: host %v, join %v", herr, jerr)
	}
	errs := make(chan error, 1)
	go func() {
		errs <- tunnel.Run(t.Context(), host.Conn, host.Control, true, host.Lanes(),
			tunnel.Options{Input: failingReader{bytes.NewReader(make([]byte, 1<<20))}, Output: io.Discard})
	}()
	jerr = tunnel.Run(t.Context(), join.Conn, join.Control, false, join.Lanes(),
		tunnel.Options{Input: bytes.NewReader(nil), Output: io.Discard})
	herr = <-errs
	if herr == nil || !strings.Contains(herr.Error(), "disk on fire") || jerr == nil {
		t.Fatalf("host %v, join %v", herr, jerr)
	}
}

func TestConfirm(t *testing.T) {
	t.Parallel()
	// prompt answers for one side and keeps the code it was shown.
	prompt := func(code *string, answer bool) connect.Prompter {
		return func(_ netip.Addr, c string) (bool, error) { *code = c; return answer, nil }
	}
	t.Run("same code", func(t *testing.T) {
		t.Parallel()
		var hc, jc string
		_, _, herr, jerr := pair(t, connect.Config{Confirm: true, Prompt: prompt(&hc, true)}, connect.Config{Prompt: prompt(&jc, true)})
		if herr != nil || jerr != nil || hc == "" || hc != jc {
			t.Fatalf("host %v, join %v, codes %q %q", herr, jerr, hc, jc)
		}
	})
	t.Run("rejected", func(t *testing.T) {
		t.Parallel()
		var hc, jc string
		_, _, herr, jerr := pair(t, connect.Config{Confirm: true, Prompt: prompt(&hc, true)}, connect.Config{Prompt: prompt(&jc, false)})
		if !errors.Is(herr, connect.ErrRejected) || !errors.Is(jerr, connect.ErrRejected) {
			t.Fatalf("host %v, join %v", herr, jerr)
		}
	})
	t.Run("no terminal", func(t *testing.T) {
		t.Parallel()
		var hc string
		_, _, herr, jerr := pair(t, connect.Config{Prompt: prompt(&hc, true)}, connect.Config{Confirm: true})
		if !errors.Is(herr, connect.ErrRejected) || !errors.Is(jerr, connect.ErrRejected) {
			t.Fatalf("host %v, join %v", herr, jerr)
		}
	})
}

func TestForwardTCPAndUDP(t *testing.T) {
	t.Parallel()
	host, join, herr, jerr := pair(t, connect.Config{Lanes: 3}, connect.Config{Lanes: 8})
	if herr != nil || jerr != nil {
		t.Fatalf("connect: host %v, join %v", herr, jerr)
	}
	echoTCP, _ := net.Listen("tcp", "127.0.0.1:0")
	defer echoTCP.Close()
	go func() {
		for {
			c, err := echoTCP.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	echoUDP, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer echoUDP.Close()
	go func() {
		b := make([]byte, 65536)
		for {
			n, from, err := echoUDP.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			echoUDP.WriteToUDPAddrPort(b[:n], from)
		}
	}()
	tcpTarget := tunnel.Target{Addr: echoTCP.Addr().String()}
	udpTarget := tunnel.Target{UDP: true, Addr: echoUDP.LocalAddr().String()}
	// Local ports the system picks, bound before the tunnel starts.
	local := []tunnel.Forward{
		{Listen: "127.0.0.1:0", Target: tcpTarget},
		{Listen: "127.0.0.1:0", Target: udpTarget},
		{Listen: "127.0.0.1:0", Target: tunnel.Target{Addr: "localhost:9"}}, // not exposed
	}
	for i := range local {
		if err := local[i].Bind(); err != nil {
			t.Fatal(err)
		}
	}
	tcpPort, udpPort, refusedPort := local[0].Addr().String(), local[1].Addr().String(), local[2].Addr().String()
	go tunnel.Run(t.Context(), host.Conn, host.Control, true, host.Lanes(), tunnel.Options{
		Persistent: true, Expose: []tunnel.Target{tcpTarget, udpTarget}})
	go tunnel.Run(t.Context(), join.Conn, join.Control, false, join.Lanes(), tunnel.Options{
		Persistent: true, Local: local})

	for range 3 { // round robin: each over another lane
		c, err := net.Dial("tcp", tcpPort)
		if err != nil {
			t.Fatal(err)
		}
		msg := bytes.Repeat([]byte("portal"), 100_000)
		go func() { c.Write(msg); c.(*net.TCPConn).CloseWrite() }()
		if got, err := io.ReadAll(c); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("tcp echo: %d bytes, err %v", len(got), err)
		}
	}

	u, _ := net.Dial("udp", udpPort)
	u.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	u.Write([]byte("ping"))
	if n, err := u.Read(buf); err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("udp echo: %q, %v", buf[:n], err)
	}
	// Datagrams larger than a QUIC datagram can be are split and put back
	// together (QUIC starts at 1200-byte packets).
	for _, size := range []int{1316, 1452, 9000} {
		big := make([]byte, size)
		rand.Read(big)
		u.Write(big)
		got := make([]byte, 65536)
		if n, err := u.Read(got); err != nil || !bytes.Equal(got[:n], big) {
			t.Fatalf("udp echo of %d bytes: got %d, %v", size, n, err)
		}
	}

	// A target the host did not expose is refused.
	r, err := net.Dial("tcp", refusedPort)
	if err != nil {
		t.Fatal(err)
	}
	r.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _ := r.Read(buf); n != 0 {
		t.Fatal("unexposed target was reachable")
	}
}

// BenchmarkThroughput measures the pipe over loopback: QUIC, encryption and
// copying, without network limits. Run with -benchtime=256x for 256 MiB.
func BenchmarkThroughput(b *testing.B) {
	host, join, herr, jerr := pair(b, connect.Config{}, connect.Config{})
	if herr != nil || jerr != nil {
		b.Fatalf("connect: host %v, join %v", herr, jerr)
	}
	const chunk = 1 << 20
	b.SetBytes(chunk)
	src := &repeatReader{left: int64(b.N) * chunk, buf: make([]byte, 256<<10)}
	b.ResetTimer()
	go tunnel.Run(b.Context(), join.Conn, join.Control, false, nil, tunnel.Options{Input: src, Output: io.Discard})
	counter := &countWriter{}
	if err := tunnel.Run(b.Context(), host.Conn, host.Control, true, nil, tunnel.Options{Output: counter}); err != nil {
		b.Fatal(err)
	}
	if counter.n != int64(b.N)*chunk {
		b.Fatalf("received %d bytes, want %d", counter.n, int64(b.N)*chunk)
	}
}

type repeatReader struct {
	left int64
	buf  []byte
}

func (r *repeatReader) Read(p []byte) (int, error) {
	if r.left == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.buf[:min(int64(len(r.buf)), r.left)])
	r.left -= int64(n)
	return n, nil
}

type countWriter struct{ n int64 }

func (w *countWriter) Write(p []byte) (int, error) { w.n += int64(len(p)); return len(p), nil }

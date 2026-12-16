// Command portal-stream sends and receives a constant-bitrate stream, like
// live video, to measure what a tunnel does to it: the e2e tests and the
// benchmarks run it through portal's forwards.
//
//	portal-stream send [-tcp] [-rate BITS] [-size BYTES] [-dur D] HOST:PORT
//	portal-stream recv [-tcp] [-dur D] [-warmup D] :PORT
//
// Each packet (UDP) or frame (TCP) carries a sequence number, the time it
// was sent, the interval between packets and its size; the rest is filled
// from the sequence number, so the receiver can tell a corrupted or
// mixed-up packet. The receiver prints one line of key=value results:
// packets received intact, those that weren't, the highest sequence
// number, the losses within the warm-up and after it (up to that number:
// compare it with the sender's "sent" for losses at the end), and the
// one-way delay in ms after the warm-up. Sender and receiver must share a
// clock: the same machine, or containers on it.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"os"
	"slices"
	"time"
)

const header = 24 // sequence number, send time (Unix ns), interval (ns), size

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	tcp := fs.Bool("tcp", false, "use a TCP connection instead of UDP datagrams")
	rate := fs.Float64("rate", 8e6, "bitrate, bits per second (send)")
	size := fs.Int("size", 1316, "packet or frame size, bytes (send)")
	dur := fs.Duration("dur", 10*time.Second, "how long to send, or to receive at most")
	warmup := fs.Duration("warmup", 3*time.Second, "losses in the stream's first D are counted apart (recv)")
	_ = fs.Parse(os.Args[2:])
	if fs.NArg() != 1 || *size < header {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "send":
		err = send(fs.Arg(0), *tcp, *rate, *size, *dur)
	case "recv":
		err = recv(fs.Arg(0), *tcp, *dur, *warmup)
	default:
		usage()
	}
	if err != nil {
		log.Fatal(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: portal-stream send|recv [flags] ADDR (see the package doc)")
	os.Exit(2)
}

// send paces packets evenly: every millisecond it sends those now due.
func send(addr string, tcp bool, rate float64, size int, dur time.Duration) error {
	network := "udp"
	if tcp {
		network = "tcp"
	}
	c, err := net.Dial(network, addr)
	if err != nil {
		return err
	}
	defer c.Close()
	interval := time.Duration(float64(size*8) / rate * float64(time.Second))
	if interval <= 0 || interval > math.MaxUint32 { // it travels as 32-bit nanoseconds
		return fmt.Errorf("-rate %g with -size %d: one packet every %v, want 1ns to 4.29s", rate, size, interval)
	}
	total := uint64(dur / interval)
	b := make([]byte, size)
	binary.BigEndian.PutUint32(b[16:], uint32(interval))
	binary.BigEndian.PutUint32(b[20:], uint32(size))
	start := time.Now()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for seq := uint64(0); seq < total; {
		for ; seq < total && time.Since(start) >= time.Duration(seq)*interval; seq++ {
			binary.BigEndian.PutUint64(b, seq)
			binary.BigEndian.PutUint64(b[8:], uint64(time.Now().UnixNano()))
			fill(b[header:], seq)
			if _, err := c.Write(b); err != nil && tcp {
				return err
			} // a UDP send error (e.g. no listener yet) is a lost packet
		}
		<-tick.C
	}
	fmt.Printf("sent=%d interval_us=%d\n", total, interval.Microseconds())
	return nil
}

// fill writes the payload of packet seq: a splitmix64 sequence seeded by it.
func fill(b []byte, seq uint64) {
	x := seq
	var w [8]byte
	for i := 0; i < len(b); i += 8 {
		x += 0x9e3779b97f4a7c15
		z := (x ^ x>>30) * 0xbf58476d1ce4e5b9
		z = (z ^ z>>27) * 0x94d049bb133111eb
		binary.LittleEndian.PutUint64(w[:], z^z>>31)
		copy(b[i:], w[:])
	}
}

type stats struct {
	warmup  time.Duration
	corrupt int
	check   []byte
	seen    map[uint64]bool
	cut     uint64    // the first sequence number after the warm-up
	delays  []float64 // ms, after the warm-up
}

func (s *stats) add(b []byte, now time.Time) {
	seq := binary.BigEndian.Uint64(b)
	sent := time.Unix(0, int64(binary.BigEndian.Uint64(b[8:])))
	interval := time.Duration(binary.BigEndian.Uint32(b[16:]))
	if int(binary.BigEndian.Uint32(b[20:])) != len(b) || interval == 0 {
		s.corrupt++
		return
	}
	s.check = slices.Grow(s.check[:0], len(b)-header)[:len(b)-header]
	if fill(s.check, seq); !bytes.Equal(s.check, b[header:]) {
		s.corrupt++
		return
	}
	if s.seen[seq] {
		return
	}
	s.seen[seq] = true
	s.cut = uint64(s.warmup / interval)
	if seq >= s.cut {
		s.delays = append(s.delays, float64(now.Sub(sent).Microseconds())/1000)
	}
}

// recv runs until the stream has been idle for 2 s, or for at most dur
// after its first packet.
func recv(addr string, tcp bool, dur, warmup time.Duration) error {
	s := &stats{warmup: warmup, seen: map[uint64]bool{}}
	idle := 2 * time.Second
	var start time.Time
	deadline := func() time.Time {
		if start.IsZero() {
			return time.Now().Add(time.Hour)
		}
		if t := time.Now().Add(idle); t.Before(start.Add(dur)) {
			return t
		}
		return start.Add(dur)
	}
	if tcp {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		c, err := ln.Accept()
		ln.Close()
		if err != nil {
			return err
		}
		defer c.Close()
		b := make([]byte, 1<<16)
		for {
			_ = c.SetReadDeadline(deadline())
			if _, err := io.ReadFull(c, b[:header]); err != nil {
				break
			}
			size := int(binary.BigEndian.Uint32(b[20:]))
			if size < header || size > len(b) {
				return fmt.Errorf("bad frame size %d", size)
			}
			if _, err := io.ReadFull(c, b[header:size]); err != nil {
				break
			}
			if start.IsZero() {
				start = time.Now()
			}
			s.add(b[:size], time.Now())
		}
	} else {
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return err
		}
		c, err := net.ListenUDP("udp", ua)
		if err != nil {
			return err
		}
		defer c.Close()
		b := make([]byte, 1<<16)
		for {
			_ = c.SetReadDeadline(deadline())
			n, err := c.Read(b)
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			} else if err != nil {
				return err
			}
			if n < header {
				continue
			}
			if start.IsZero() {
				start = time.Now()
			}
			s.add(b[:n], time.Now())
		}
	}
	s.print()
	return nil
}

func (s *stats) print() {
	var last uint64
	for seq := range s.seen {
		last = max(last, seq)
	}
	var early, late int
	for seq := uint64(0); seq <= last && len(s.seen) > 0; seq++ {
		if !s.seen[seq] {
			if seq < s.cut {
				early++
			} else {
				late++
			}
		}
	}
	slices.Sort(s.delays)
	q := func(p float64) float64 {
		if len(s.delays) == 0 {
			return -1
		}
		return s.delays[min(len(s.delays)-1, int(p*float64(len(s.delays))))]
	}
	fmt.Printf("received=%d corrupt=%d last_seq=%d lost_warmup=%d lost_after=%d delay_p50=%.2f delay_p99=%.2f delay_max=%.2f\n",
		len(s.seen), s.corrupt, last, early, late, q(0.5), q(0.99), q(1))
}

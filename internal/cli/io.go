package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/enriqueesanchz/portal/internal/connect"
)

// ttyPrompt asks on the controlling terminal that open returns, or is nil
// when there is none (then --confirm cannot be answered and aborts).
func ttyPrompt(open func() (io.ReadWriteCloser, error)) connect.Prompter {
	tty, err := open()
	if err != nil {
		return nil
	}
	tty.Close()
	return func(_ netip.Addr, _ string) (bool, error) {
		tty, err := open()
		if err != nil {
			return false, err
		}
		defer tty.Close()
		fmt.Fprint(tty, "Does the other side show the same code? [y/N] ")
		line, err := bufio.NewReader(tty).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return false, err
		}
		answer := strings.ToLower(strings.TrimSpace(line))
		return answer == "y" || answer == "yes", nil
	}
}

// drainIdle is how long an interrupted input may stay silent before it is
// considered drained.
const drainIdle = 50 * time.Millisecond

type drainReader struct {
	ctx context.Context
	f   *os.File
}

// drainOnCancel makes f return io.EOF once ctx is done and the data already
// written to it has been read: Ctrl+C flushes instead of dropping data.
func drainOnCancel(ctx context.Context, f *os.File) io.Reader {
	if f.SetReadDeadline(time.Time{}) != nil {
		return f // not pollable: on Ctrl+C the tunnel's grace period applies
	}
	context.AfterFunc(ctx, func() { f.SetReadDeadline(time.Now().Add(drainIdle)) })
	return &drainReader{ctx, f}
}

func (d *drainReader) Read(p []byte) (int, error) {
	if d.ctx.Err() != nil {
		d.f.SetReadDeadline(time.Now().Add(drainIdle))
	}
	n, err := d.f.Read(p)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return n, io.EOF
	}
	return n, err
}

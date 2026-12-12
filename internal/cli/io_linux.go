package cli

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/enriqueesanchz/portal/internal/connect"
)

func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

// terminalPrompt asks on /dev/tty, since stdin and stdout usually carry data.
func terminalPrompt() connect.Prompter {
	if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err != nil {
		return nil
	} else {
		tty.Close()
	}
	return func(_ netip.Addr, _ string) (bool, error) {
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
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

// openFIFO creates a FIFO only we can write to and opens it read-write, so
// it never reports EOF between writers. Until we read, the kernel buffers
// what writers send (64 KiB on Linux) and then blocks them.
func openFIFO(path string) (*os.File, string, error) {
	if path == "" {
		dir := os.Getenv("XDG_RUNTIME_DIR")
		if dir != "" {
			dir = filepath.Join(dir, "portal")
		} else {
			dir = filepath.Join(os.TempDir(), fmt.Sprintf("portal-%d", os.Getuid()))
		}
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, "", err
		}
		// Refuse a directory someone else prepared for us (e.g. in /tmp).
		var st unix.Stat_t
		if err := unix.Lstat(dir, &st); err != nil {
			return nil, "", err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != os.Getuid() || st.Mode&0o077 != 0 {
			return nil, "", fmt.Errorf("%s must be a directory owned by you with mode 0700", dir)
		}
		var b [2]byte
		rand.Read(b[:])
		path = filepath.Join(dir, hex.EncodeToString(b[:])+".fifo")
	}
	if err := unix.Mkfifo(path, 0o600); err != nil {
		return nil, "", err
	}
	// O_NONBLOCK lets Go's poller manage the fd, which enables deadlines.
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		os.Remove(path)
		return nil, "", err
	}
	return f, path, nil
}

// pollable re-opens a pipe on stdin in non-blocking mode so it supports
// deadlines. Other kinds of files are returned unchanged.
func pollable(f *os.File) *os.File {
	st, err := f.Stat()
	if err != nil || st.Mode()&os.ModeNamedPipe == 0 {
		return f
	}
	fd := f.Fd() // calling Fd again would switch the fd back to blocking
	if err := syscall.SetNonblock(int(fd), true); err != nil {
		return f
	}
	return os.NewFile(fd, f.Name())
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

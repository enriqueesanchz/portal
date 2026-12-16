//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package cli

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/enriqueesanchz/portal/internal/connect"
)

const haveFIFO = true

// enableANSI reports whether escape sequences work on f; terminals on Unix
// all handle them.
func enableANSI(*os.File) bool { return true }

// termWidth returns the number of columns of the terminal on fd, or 0.
func termWidth(fd uintptr) int {
	ws, err := unix.IoctlGetWinsize(int(fd), unix.TIOCGWINSZ)
	if err != nil {
		return 0
	}
	return int(ws.Col)
}

// inForeground reports whether we are the foreground job of the terminal
// on fd. A background job (portal &) must not redraw over the shell's line.
func inForeground(fd uintptr) bool {
	pgrp, err := unix.IoctlGetInt(int(fd), unix.TIOCGPGRP)
	return err != nil || pgrp == unix.Getpgrp()
}

func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), ioctlReadTermios)
	return err == nil
}

// terminalPrompt asks on /dev/tty, since stdin and stdout usually carry data.
func terminalPrompt() connect.Prompter {
	return ttyPrompt(func() (io.ReadWriteCloser, error) { return os.OpenFile("/dev/tty", os.O_RDWR, 0) })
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
// deadlines. Other kinds of files are returned unchanged. restore puts the
// pipe back in blocking mode: it may be shared with the programs that run
// after us (producer | { portal; cat; }).
func pollable(f *os.File) (_ *os.File, restore func()) {
	st, err := f.Stat()
	if err != nil || st.Mode()&os.ModeNamedPipe == 0 {
		return f, func() {}
	}
	fd := f.Fd() // calling Fd again would switch the fd back to blocking
	if err := syscall.SetNonblock(int(fd), true); err != nil {
		return f, func() {}
	}
	return os.NewFile(fd, f.Name()), func() { _ = syscall.SetNonblock(int(fd), false) }
}

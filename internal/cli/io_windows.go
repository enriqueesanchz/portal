package cli

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/windows"

	"github.com/enriqueesanchz/portal/internal/connect"
)

// Windows has named pipes, but not FIFOs that any program can append to with
// >>, which is the point of --fifo.
const haveFIFO = false

// enableANSI turns on escape sequences for a Windows console, which handles
// them only when asked (Windows 10 and later).
func enableANSI(f *os.File) bool {
	var mode uint32
	h := windows.Handle(f.Fd())
	if windows.GetConsoleMode(h, &mode) != nil {
		return false
	}
	return windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) == nil
}

// termWidth returns the number of columns of the console on fd, or 0.
func termWidth(fd uintptr) int {
	var info windows.ConsoleScreenBufferInfo
	if windows.GetConsoleScreenBufferInfo(windows.Handle(fd), &info) != nil {
		return 0
	}
	return int(info.Window.Right-info.Window.Left) + 1
}

func isTerminal(f *os.File) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}

// terminalPrompt asks on the console, since stdin and stdout usually carry
// data.
func terminalPrompt() connect.Prompter {
	return ttyPrompt(func() (io.ReadWriteCloser, error) {
		in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
		if err != nil {
			return nil, err
		}
		out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
		if err != nil {
			in.Close()
			return nil, err
		}
		return console{in, out}, nil
	})
}

type console struct{ in, out *os.File }

func (c console) Read(p []byte) (int, error)  { return c.in.Read(p) }
func (c console) Write(p []byte) (int, error) { return c.out.Write(p) }
func (c console) Close() error                { return errors.Join(c.in.Close(), c.out.Close()) }

func openFIFO(string) (*os.File, string, error) {
	return nil, "", errors.New("--fifo is not supported on Windows")
}

func pollable(f *os.File) (*os.File, func()) { return f, func() {} }

// inForeground: a Windows console has no background jobs.
func inForeground(uintptr) bool { return true }

// Command portal opens direct peer-to-peer tunnels, with no relay.
package main

import (
	"os"
	"path/filepath"

	"github.com/enriqueesanchz/portal/internal/cli"
)

func main() {
	os.Exit(cli.Main(args(os.Args, os.Getenv("TERMUX_EXEC__PROC_SELF_EXE")), os.Stdin, os.Stdout, os.Stderr))
}

// args returns the command-line arguments. Termux on Android 10+ may not
// execute files from its data directory, so it runs them as
// "/system/bin/linker64 /path/to/portal ARGS...", and a static binary then
// sees its own absolute path as the first argument. termux-exec reports
// that path in TERMUX_EXEC__PROC_SELF_EXE; argv[0] is either the linker or
// the program name as typed.
func args(argv []string, selfExe string) []string {
	rest := argv[1:]
	if len(rest) == 0 || !filepath.IsAbs(rest[0]) {
		return rest
	}
	switch filepath.Base(argv[0]) {
	case "linker64", "linker", filepath.Base(rest[0]):
		return rest[1:]
	}
	if rest[0] == selfExe {
		return rest[1:]
	}
	return rest
}

// Command portal opens direct peer-to-peer tunnels, with no relay.
package main

import (
	"os"

	"github.com/enriqueesanchz/portal/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

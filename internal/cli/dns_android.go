package cli

import (
	"bufio"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// Android has no /etc/resolv.conf, and without cgo Go's resolver reads only
// that file, so every lookup fails. Use the DNS servers Termux configures
// for its own programs, or public ones when there are none.
func init() {
	if _, err := os.Stat("/etc/resolv.conf"); err == nil {
		return
	}
	prefix := os.Getenv("PREFIX")
	if prefix == "" {
		prefix = "/data/data/com.termux/files/usr"
	}
	servers := nameservers(filepath.Join(prefix, "etc/resolv.conf"))
	if len(servers) == 0 {
		servers = []string{"1.1.1.1", "8.8.8.8"}
	}
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			var err error
			for _, s := range servers {
				var c net.Conn
				if c, err = d.DialContext(ctx, network, net.JoinHostPort(s, "53")); err == nil {
					return c, nil
				}
			}
			return nil, err
		},
	}
}

func nameservers(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if fields := strings.Fields(sc.Text()); len(fields) >= 2 && fields[0] == "nameserver" {
			out = append(out, fields[1])
		}
	}
	return out
}

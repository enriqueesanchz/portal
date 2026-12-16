// Command portal-infra runs the public services portal depends on (STUN
// servers and a DHT node) for isolated networks: the e2e tests, or a private
// deployment pointed to with --stun and --dht.
package main

import (
	"flag"
	"log"
	"net"
	"strings"

	"github.com/enriqueesanchz/portal/internal/dht"
	"github.com/enriqueesanchz/portal/internal/stun"
)

func main() {
	stunAddrs := flag.String("stun", ":3478,:3479,:3480", "comma-separated STUN listen addresses")
	dhtAddr := flag.String("dht", ":6881", "DHT node listen address (empty to disable)")
	flag.Parse()

	listen := func(addr string) *net.UDPConn {
		ua, err := net.ResolveUDPAddr("udp4", addr)
		if err != nil {
			log.Fatal(err)
		}
		c, err := net.ListenUDP("udp4", ua)
		if err != nil {
			log.Fatal(err)
		}
		return c
	}
	for _, a := range strings.Split(*stunAddrs, ",") {
		if a = strings.TrimSpace(a); a != "" {
			go func(c *net.UDPConn) {
				if err := stun.Serve(c); err != nil {
					log.Fatal(err)
				}
			}(listen(a))
		}
	}
	if *dhtAddr != "" {
		dht.NewNode(listen(*dhtAddr))
	}
	log.Printf("serving STUN on %s, DHT on %s", *stunAddrs, *dhtAddr)
	select {}
}

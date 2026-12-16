#!/bin/sh
# Entrypoint for the servers other tools rely on; portal only needs the STUN
# servers and DHT node in infra. Each runs on its own simulated-internet IP.
set -eu
ip=$(ip -o -4 addr show | awk '$4 ~ /^203\.0\.113\./ {split($4, a, "/"); print a[1]; exit}')

case $1 in
derp)
	# Plain HTTP DERP (clients set TS_DEBUG_USE_DERP_HTTP) and a DERP map
	# pointing at it, so Tailcat never needs Tailscale's servers or TLS.
	mkdir -p /srv && cd /srv
	cat > derpmap.json <<EOF
{"Regions": {"900": {"RegionID": 900, "RegionCode": "bench", "RegionName": "bench",
  "Nodes": [{"Name": "900a", "RegionID": 900, "HostName": "$ip", "IPv4": "$ip",
             "DERPPort": 3340, "STUNPort": 3478, "InsecureForTests": true}]}}}
EOF
	python3 -m http.server 8080 >/dev/null 2>&1 &
	# croc has Tailcat's DERP map URL built in: serve it under that name
	# (compose maps tailcat.dev here) with a CA only the bench trusts.
	python3 /bench/tls.py /certs tailcat.dev
	python3 -c 'import http.server, ssl
s = http.server.HTTPServer(("", 443), http.server.SimpleHTTPRequestHandler)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain("/certs/tailcat.dev.pem", "/certs/tailcat.dev.key")
s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()' >/dev/null 2>&1 &
	exec derper -a :3340 -http-port -1 -stun-port 3478 -hostname "$ip"
	;;
iroh)
	# Plain HTTP: iroh trusts only its built-in CAs, so a self-hosted relay
	# can't have TLS, and without TLS it has no QUIC address discovery. Behind
	# NATs iroh tools may then stay on the relay.
	exec iroh-relay --dev
	;;
croc)
	qft helper 4277 >/dev/null 2>&1 & # qft's rendezvous helper
	exec croc relay --host "$ip"
	;;
wormhole)
	twist transitrelay --port=tcp:4001 &
	exec twist wormhole-mailbox --port=tcp:4000
	;;
headscale)
	exec sleep infinity # see bench run.sh: configured on demand
	;;
*)
	echo "relays.sh: unknown role $1" >&2
	exit 2
	;;
esac

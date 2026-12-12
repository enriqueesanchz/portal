#!/bin/sh
# Entrypoint for e2e containers.
#   nat.sh peer GATEWAY      route through GATEWAY (a NAT router), then idle
#   nat.sh router KIND       become a NAT of the given KIND, then idle
#
# KIND (RFC 4787 terms: mapping / filtering):
#   full-cone         endpoint-independent / endpoint-independent
#   restricted-cone   endpoint-independent / address-dependent
#   port-restricted   endpoint-independent / address-and-port-dependent
#   symmetric         address-and-port-dependent, sequential ports
#   symmetric-random  address-and-port-dependent, random ports
#   blocked           no UDP at all
set -eu

if [ "$1" = peer ]; then
	ip route replace default via "$2"
	exec sleep infinity
fi

kind=$2
wan=$(ip -o -4 addr show | awk '$4 ~ /^203\.0\.113\./ {print $2; exit}')
lan=$(ip -o -4 addr show | awk '$4 ~ /^10\./ {print $2; exit}')
pub=$(ip -o -4 addr show dev "$wan" | awk '{split($4, a, "/"); print a[1]}')
peer=$(ip -o -4 addr show dev "$lan" | awk '{split($4, a, "."); print a[1] "." a[2] "." a[3] ".10"}')

# Linux NAT keeps the source port when it can, which makes plain SNAT
# endpoint-independent; the symmetric kinds override the port per flow.
snat="oifname \"$wan\" snat to $pub"
dnat=""
filter="ct state established,related accept; iifname \"$lan\" accept; drop"
case $kind in
full-cone)
	dnat="iifname \"$wan\" meta l4proto udp dnat to $peer"
	filter="accept" ;;
restricted-cone)
	dnat="iifname \"$wan\" meta l4proto udp dnat to $peer"
	filter="iifname \"$lan\" update @contacted { ip daddr } accept
		ct state established,related accept
		iifname \"$wan\" ip saddr @contacted accept
		drop" ;;
port-restricted) ;;
symmetric)
	# A counter evaluated once per new flow: each destination gets the
	# next port, like many CGNATs.
	ports=$(awk 'BEGIN { for (i = 0; i < 4000; i++) printf "%d : %d, ", i, 20000 + i }')
	snat="oifname \"$wan\" meta l4proto udp snat to $pub : numgen inc mod 4000 map { $ports }
		oifname \"$wan\" snat to $pub" ;;
symmetric-random)
	snat="oifname \"$wan\" meta l4proto udp snat to $pub:1024-65535 random
		oifname \"$wan\" snat to $pub" ;;
blocked)
	filter="meta l4proto udp drop; accept" ;;
*)
	echo "unknown NAT kind $kind" >&2
	exit 2 ;;
esac

nft -f - <<EOF
table ip nat {
	chain pre {
		type nat hook prerouting priority dstnat;
		$dnat
	}
	chain post {
		type nat hook postrouting priority srcnat;
		$snat
	}
}
table ip filter {
	set contacted { type ipv4_addr; flags dynamic,timeout; timeout 2m; }
	chain forward {
		type filter hook forward priority filter; policy accept;
		$filter
	}
	# Real NATs drop unsolicited packets silently instead of answering
	# with ICMP port unreachable.
	chain input {
		type filter hook input priority filter;
		iifname "$wan" meta l4proto udp drop
	}
}
EOF
echo "$kind NAT: $lan -> $wan ($pub)"
exec sleep infinity

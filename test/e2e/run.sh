#!/usr/bin/env bash
# End-to-end scenarios in isolated containers (see compose.yaml).
#   run.sh [SECTION...]  matrix (all NAT pairs), networks (open, LAN,
#                        blocked UDP), features (forwarding, ticket reuse)
#   run.sh perf          throughput through NATs, with and without latency
set -uo pipefail
export LC_ALL=C
cd "$(dirname "$0")"

TYPES=(full-cone restricted-cone port-restricted symmetric symmetric-random)
PORTAL="portal --punch-timeout=10s"
failures=0

dc() { docker compose "$@"; }
sh_in() { dc exec -T "$1" sh -c "$2"; }

# setup NAT_A NAT_B: (re)create the routers, then forget stale neighbours.
setup() {
	NAT_A=$1 NAT_B=$2 dc up -d --quiet-pull >/dev/null 2>&1 || { echo "compose up failed"; exit 1; }
	for p in peer_a peer_a2 peer_b; do sh_in $p 'ip neigh flush all' 2>/dev/null; done
}

# start_host SVC ARGS...: runs portal in the background, prints the ticket.
start_host() {
	local svc=$1
	shift
	sh_in "$svc" 'pkill portal; rm -f /tmp/rc /tmp/err /tmp/out; true'
	dc exec -d "$svc" sh -c "$PORTAL $* < /tmp/in > /tmp/out 2> /tmp/err; echo \$? > /tmp/rc"
	for _ in $(seq 1 100); do
		t=$(sh_in "$svc" 'grep -oE "^[a-z2-7]{56}$" /tmp/err' 2>/dev/null) && { echo "$t"; return; }
		sh_in "$svc" 'test -f /tmp/rc' && break
		sleep 0.1
	done
	return 1
}

wait_rc() { # wait_rc SVC: prints the exit code of the background portal
	for _ in $(seq 1 300); do
		sh_in "$1" 'cat /tmp/rc 2>/dev/null' && return
		sleep 0.1
	done
	echo timeout
}

report() { # report NAME WANT GOT DETAIL
	if [ "$2" = "$3" ]; then
		printf '  ok    %-44s %s\n' "$1" "$4"
	else
		printf '  FAIL  %-44s want %s, got %s %s\n' "$1" "$2" "$3" "$4"
		failures=$((failures + 1))
	fi
}

# transfer NAME HOST JOIN WANT: random data both ways; WANT is ok or an
# exit code that both sides must return.
transfer() {
	local name=$1 h=$2 j=$3 want=$4 start ticket hrc jrc got detail
	sh_in "$h" 'head -c 4000000 /dev/urandom > /tmp/in'
	sh_in "$j" 'head -c 1000000 /dev/urandom > /tmp/in; rm -f /tmp/rc /tmp/out /tmp/err'
	start=$(date +%s%N)
	if ! ticket=$(start_host "$h"); then
		report "$name" "$want" "$(wait_rc "$h")" "(host: $(sh_in "$h" 'tail -1 /tmp/err'))"
		return
	fi
	sh_in "$j" "$PORTAL $ticket < /tmp/in > /tmp/out 2> /tmp/err; echo \$? > /tmp/rc"
	jrc=$(wait_rc "$j") hrc=$(wait_rc "$h")
	detail="$(( ($(date +%s%N) - start) / 1000000 )) ms"
	got="$hrc/$jrc"
	if [ "$got" = 0/0 ]; then
		got=corrupt
		[ "$(sh_in "$h" 'sha256sum < /tmp/in')" = "$(sh_in "$j" 'sha256sum < /tmp/out')" ] &&
			[ "$(sh_in "$j" 'sha256sum < /tmp/in')" = "$(sh_in "$h" 'sha256sum < /tmp/out')" ] && got=ok
	elif [ "$hrc" = "$jrc" ] || [ "$hrc" = timeout ]; then
		got=$jrc
		detail="$detail ($(sh_in "$j" 'grep portal: /tmp/err | tail -1'))"
	fi
	[ "$got" = ok ] || [ "$got" = "$want" ] || detail="$detail
        host: $(sh_in "$h" 'tail -2 /tmp/err' | tr '\n' ' ')
        join: $(sh_in "$j" 'tail -2 /tmp/err' | tr '\n' ' ')"
	report "$name" "$want" "$got" "$detail"
}

expected() { # expected NAT_A NAT_B
	case "$1/$2" in
	symmetric*/symmetric*) echo 4 ;;
	# One mapping on the symmetric side, a port filter on the other:
	# guessing 1 port in 64k is hopeless without a relay.
	symmetric-random/port-restricted | port-restricted/symmetric-random) echo 4 ;;
	*) echo ok ;;
	esac
}

matrix() {
	echo "NAT matrix (host behind nat_a, joiner behind nat_b):"
	for a in "${TYPES[@]}"; do
		for b in "${TYPES[@]}"; do
			setup "$a" "$b"
			transfer "$a <-> $b" peer_a peer_b "$(expected "$a" "$b")"
		done
	done

}

networks() {
	echo "Other networks:"
	setup port-restricted symmetric-random
	transfer "open <-> open" pub_a pub_b ok
	transfer "open <-> symmetric-random" pub_a peer_b ok
	transfer "same LAN behind port-restricted" peer_a peer_a2 ok
	setup blocked port-restricted
	transfer "outbound UDP blocked" peer_a peer_b 4

}

features() {
	echo "Features:"
	setup full-cone port-restricted
	ticket_reuse
	tcp_forward
}

ticket_reuse() {
	local ticket rc
	sh_in peer_a 'echo once > /tmp/in'
	sh_in peer_b 'echo > /tmp/in'
	ticket=$(start_host peer_a)
	sh_in peer_b "$PORTAL $ticket < /tmp/in > /dev/null 2>&1"
	wait_rc peer_a >/dev/null
	sh_in peer_a2 "$PORTAL $ticket < /dev/null > /dev/null 2> /tmp/err; echo \$? > /tmp/rc"
	rc=$(sh_in peer_a2 'cat /tmp/rc')
	report "second use of a ticket is refused" 3 "$rc" "($(sh_in peer_a2 'tail -1 /tmp/err'))"
}

tcp_forward() {
	local ticket got
	sh_in peer_a 'head -c 3000000 /dev/urandom > /tmp/file; : > /tmp/in; pkill nc; true'
	dc exec -d peer_a sh -c 'nc -N -l -p 8080 < /tmp/file > /dev/null'
	ticket=$(start_host peer_a -x 8080)
	sh_in peer_b "pkill portal; ($PORTAL -L 9000:8080 $ticket < /dev/null > /dev/null 2>/tmp/err &)
		for i in \$(seq 100); do grep -q 'Peer connected' /tmp/err && break; sleep 0.1; done; sleep 0.2
		nc -d 127.0.0.1 9000 > /tmp/got; pkill portal"
	got=corrupt
	[ "$(sh_in peer_a 'sha256sum < /tmp/file')" = "$(sh_in peer_b 'sha256sum < /tmp/got')" ] && got=ok
	report "tcp forward -x 8080 / -L 9000:8080" ok "$got" ""
	sh_in peer_a 'pkill portal; pkill nc; true'
}

# perf NAME HOST JOIN BYTES: one-way throughput, timed from the first byte.
perf_run() {
	local name=$1 h=$2 j=$3 bytes=$4 ticket res
	sh_in "$h" ': > /tmp/in'
	sh_in "$h" 'pkill portal; rm -f /tmp/rc /tmp/err; true'
	dc exec -d "$h" sh -c "head -c $bytes /dev/zero | $PORTAL 2> /tmp/err > /dev/null; echo \$? > /tmp/rc"
	for _ in $(seq 1 100); do
		ticket=$(sh_in "$h" 'grep -oE "^[a-z2-7]{56}$" /tmp/err' 2>/dev/null) && break
		sleep 0.1
	done
	res=$(sh_in "$j" "$PORTAL $ticket < /dev/null 2>/dev/null |
		{ head -c 1 > /dev/null; s=\$(date +%s%N); n=\$(wc -c); e=\$(date +%s%N); echo \$n \$(( (e - s) / 1000000 )); }")
	read -r n ms <<<"$res"
	printf '  %-48s %6d MB in %6d ms = %7.1f MB/s\n' "$name" $((n / 1000000)) "$ms" "$(echo "$n $ms" | awk '{print $1 / ($2 / 1000) / 1e6}')"
	wait_rc "$h" >/dev/null
}

perf() {
	echo "Throughput (one way, timed from the first byte):"
	setup full-cone port-restricted
	perf_run "open <-> open (no NAT)" pub_a pub_b 1000000000
	perf_run "full-cone <-> port-restricted" peer_a peer_b 1000000000
	netem delay 25ms limit 100000
	perf_run "full-cone <-> port-restricted, 50 ms RTT" peer_a peer_b 1000000000
	netem delay 25ms loss 0.5% limit 100000
	perf_run "... 50 ms RTT and 0.5% loss each way" peer_a peer_b 50000000
}

netem() { # netem ARGS: shape both routers' internet side
	for r in nat_a nat_b; do
		sh_in $r "tc qdisc replace dev \$(ip -o -4 addr | awk '/203\.0\.113/ {print \$2}') root netem $*"
	done
}

dc build -q || exit 1
for section in "${@:-matrix networks features}"; do
	for s in $section; do $s; done
done
dc down -t 1 >/dev/null 2>&1
[ "$failures" = 0 ] && echo "all passed" || { echo "$failures failed"; exit 1; }

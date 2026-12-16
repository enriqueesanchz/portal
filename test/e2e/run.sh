#!/usr/bin/env bash
# End-to-end scenarios in isolated containers (see compose.yaml).
#   run.sh [SECTION...]  matrix (all NAT pairs), networks (open, LAN,
#                        blocked UDP), features (forwarding, ticket reuse),
#                        portmap (routers that forward ports on request)
# The matrix runs a row per job; JOBS (default 4) jobs run side by side,
# each in its own compose project with its own networks. Each job's output
# also stays in out/N.log.
set -uo pipefail
export LC_ALL=C
cd "$(dirname "$0")" || exit 1

TYPES=(full-cone restricted-cone port-restricted symmetric symmetric-random)
PORTAL="portal --punch-timeout=10s"
JOBS=${JOBS:-4}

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
	fi
}

# transfer NAME HOST JOIN WANT: random data both ways; WANT is ok or an
# exit code that both sides must return.
transfer() {
	local name=$1 h=$2 j=$3 want=$4 start ticket hrc jrc got detail
	sh_in "$h" "head -c ${TR_H:-4000000} /dev/urandom > /tmp/in"
	sh_in "$j" "head -c ${TR_J:-1000000} /dev/urandom > /tmp/in; rm -f /tmp/rc /tmp/out /tmp/err"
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
	*) echo ok ;;
	esac
}

# matrix_row NAT_A: one row of the NAT matrix (host behind nat_a, joiner
# behind nat_b).
matrix_row() {
	local b
	echo "NAT matrix, host behind $1:"
	for b in "${TYPES[@]}"; do
		setup "$1" "$b"
		transfer "$1 <-> $b" peer_a peer_b "$(expected "$1" "$b")"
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

# The pairs the matrix expects to fail, with miniupnpd on one router. It
# needs an internet outside the reserved ranges, so its job has its own.
portmap() {
	echo "Port forwarding by the router (miniupnpd: UPnP, NAT-PMP, PCP):"
	export INET=192.0.3
	upnp_pair symmetric-random upnp symmetric-random "" ok
	upnp_pair symmetric-random "" symmetric-random upnp ok
	upnp_pair symmetric upnp symmetric-random "" ok
	upnp_pair port-restricted upnp symmetric-random "" ok
	upnp_pair symmetric-random upnp-only symmetric-random "" ok
	upnp_pair symmetric-random "" port-restricted upnp ok
	PORTAL="$PORTAL --no-portmap" upnp_pair symmetric-random upnp symmetric-random "" 4
}

# upnp_pair NAT_A UPNP_A NAT_B UPNP_B WANT: a transfer, then checks that
# the mapping is gone once portal exited.
upnp_pair() {
	local name left side
	export UPNP_A=$2 UPNP_B=$4
	setup "$1" "$3"
	name="$1${2:++$2} <-> $3${4:++$4}"
	[ "$PORTAL" = "${PORTAL%--no-portmap}" ] || name="$name, --no-portmap"
	transfer "$name" peer_a peer_b "$5"
	if [ "$5" = ok ]; then
		side=${2:+a}${4:+b}
		left=$(sh_in "nat_$side" 'iptables-legacy -t nat -S MINIUPNPD | grep -c DNAT')
		report "  mapping removed on exit" 0 "$left" "($(sh_in "peer_$side" 'grep -o "Router forwards.*" /tmp/err'))"
	fi
}

features() {
	echo "Features:"
	setup full-cone port-restricted
	ticket_reuse
	tcp_forward
	udp_stream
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
	sh_in peer_a "head -c ${TCP_BYTES:-3000000} /dev/urandom > /tmp/file; : > /tmp/in; pkill nc; true"
	dc exec -d peer_a sh -c 'nc -N -l -p 8080 < /tmp/file > /dev/null'
	ticket=$(start_host peer_a -x 8080)
	sh_in peer_b "pkill portal; ($PORTAL -L 9000:8080 $ticket < /dev/null > /dev/null 2>/tmp/err &)
		for i in \$(seq 100); do grep -q 'Peer connected' /tmp/err && break; sleep 0.1; done; sleep 0.2
		nc -d 127.0.0.1 9000 > /tmp/got; pkill portal"
	got=corrupt
	[ "$(sh_in peer_a 'sha256sum < /tmp/file')" = "$(sh_in peer_b 'sha256sum < /tmp/got')" ] && got=ok
	report "${1:-tcp forward -x 8080 / -L 9000:8080}" ok "$got" ""
	sh_in peer_a 'pkill portal; pkill nc; true'
}

# udp_stream: a live-video-like stream (8 Mbit/s of 1316-byte datagrams,
# SRT's and MPEG-TS's size, for 10 s) through a UDP forward. Until QUIC's
# path MTU discovery raises the packet size, datagrams that big are split
# in two: none may be lost or damaged, from the first.
udp_stream() {
	local res lost
	res=$(udp_run 1316 8e6 10s)
	lost=$(kv lost <<<"$res")
	report "udp stream, 1316 B at 8 Mbit/s" 0/0 "$lost/$(kv corrupt <<<"$res")" "($res)"
}

# udp_run SIZE RATE DUR: a portal-stream through peer_b's -L udp:6000 to
# peer_a's -x udp:5000; prints the receiver's results plus lost=, every
# loss counted, the ones at the very end included.
udp_run() {
	local ticket sent res
	sh_in peer_a ': > /tmp/in; rm -f /tmp/stream'
	ticket=$(start_host peer_a -x udp:5000) # after its pkill, which matches portal-stream too
	dc exec -d peer_a sh -c 'portal-stream recv -dur 30s :5000 > /tmp/stream'
	sent=$(sh_in peer_b "pkill -x portal; ($PORTAL -L udp:6000:5000 $ticket < /dev/null > /dev/null 2>/tmp/err &)
		for i in \$(seq 100); do grep -q 'Peer connected' /tmp/err && break; sleep 0.1; done
		portal-stream send -size $1 -rate $2 -dur $3 127.0.0.1:6000; pkill -x portal" | grep -oE 'sent=[0-9]+' | cut -d= -f2)
	for _ in $(seq 100); do res=$(sh_in peer_a 'cat /tmp/stream') && [ -n "$res" ] && break; sleep 0.2; done
	sh_in peer_a 'pkill portal; true'
	res=${res:-received=0 corrupt=0 last_seq=-1 lost_warmup=0 lost_after=0}
	echo "$res lost=$(awk -v sent="${sent:-0}" '{for (i = 1; i <= NF; i++) {split($i, kv, "="); v[kv[1]] = kv[2]}}
		END {print v["lost_warmup"] + v["lost_after"] + sent - 1 - v["last_seq"]}' <<<"$res")"
}

kv() { grep -oE "(^| )$1=[^ ]+" | cut -d= -f2; } # kv KEY: a value from key=value input

# run_job N CMD...: CMD in compose project portal-e2e-N, on networks of
# its own (198.18.0.0/15 is reserved for benchmarks), output to out/N.log.
run_job() {
	local n=$1
	shift
	export COMPOSE_PROJECT_NAME=portal-e2e-$n INET=198.18.$n LAN_A=10.1.$n LAN_B=10.2.$n
	("$@") > "out/$n.log" 2>&1 || echo "  FAIL  $* stopped" >> "out/$n.log"
	dc down -t 1 >/dev/null 2>&1
}

# kill_tree PID: kills PID and everything it started, children first, so
# no job's subshell lives on to bring containers back up.
kill_tree() {
	local c
	for c in $(pgrep -P "$1"); do kill_tree "$c"; done
	kill "$1" 2>/dev/null
}

# stop: on Ctrl-C or kill, stops the jobs and takes their projects down.
stop() {
	local p
	trap - INT TERM
	echo "stopping..."
	for p in $(jobs -p); do kill_tree "$p"; done
	wait
	for i in $(seq "$n"); do COMPOSE_PROJECT_NAME=portal-e2e-$i dc down -t 1 >/dev/null 2>&1 & done
	wait
	exit 130
}

dc build -q || exit 1
n=0
trap stop INT TERM
todo=()
sections=${*:-matrix networks features}
for s in $sections; do
	case $s in
	matrix) for a in "${TYPES[@]}"; do todo+=("matrix_row $a"); done ;;
	networks | features | portmap) todo+=("$s") ;;
	*) echo "unknown section $s"; exit 2 ;;
	esac
done
mkdir -p out
for job in "${todo[@]}"; do
	while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n; done
	n=$((n + 1))
	# shellcheck disable=SC2086 # job is a function and its arguments
	run_job $n $job &
done
wait
for i in $(seq $n); do cat "out/$i.log"; done
failures=$(for i in $(seq $n); do cat "out/$i.log"; done | grep -c '^  FAIL')
if [ "$failures" != 0 ]; then
	echo "$failures failed"
	exit 1
fi
echo "all passed"

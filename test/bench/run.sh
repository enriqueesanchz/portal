#!/usr/bin/env bash
# Compares portal with similar tools on the topology in compose.yaml.
#   run.sh [SECTION...]   transfer, connect, forward, stream, nat (default: all)
# Environment: REPS (default 3) runs per measurement, median reported;
# SCENARIOS and TOOLS to pick network scenarios (see below) and tools;
# NAT_PAIRS, the NAT pairs of the nat section;
# FILE_MB, the transfer size; STREAM_S and STREAM_SIZE, the stream's length
# in seconds and packet size; TIMEOUT (s) per run; PORTAL_LANES is passed
# on to portal; RESULTS, where they go (out/results.tsv).
#
# Every tool runs its default transport with self-hosted servers, so nothing
# leaves the machine. Results go to out/results.tsv and out/report.md.
set -uo pipefail
export LC_ALL=C
cd "$(dirname "$0")" || exit 1
mkdir -p out

REPS=${REPS:-3}
TOOLS=${TOOLS:-}
SCENARIOS=${SCENARIOS:-"direct nat rtt10 rtt40 rtt100 rtt200 rtt10-loss0.1 rtt40-loss0.1 rtt100-loss0.1 rtt40-loss0.2 rtt100-loss0.2"}
GiB=1073741824
FILE_MB=${FILE_MB:-256}
PIPE_N=${PIPE_N:-16} # pipe size in 64 MiB chunks (nat section)
TIMEOUT=${TIMEOUT:-300}

# Scenarios: direct (public hosts, no shaping: CPU-bound), nat (both behind
# port-restricted NATs), and rttN[-lossL] (public hosts, N ms RTT, L% loss
# per packet, 1 Gbit/s). netem only shapes what leaves an interface, so half
# the delay goes on each side, and the loss on A (the data direction).
# Relays get 10 ms more: they sit somewhere else on the internet. Latency
# and loss use the public pair so every tool (and plain TCP) can run; NAT
# traversal itself is the nat scenario and section.
declare -A PAIR LINK_A LINK_B RELAY ABOUT
PAIR=([direct]="pub_a pub_b" [nat]="peer_a peer_b")
ABOUT=([direct]="public hosts, no added latency: CPU-bound"
	[nat]="both behind port-restricted NATs, no added latency")
for s in $SCENARIOS; do
	[[ $s =~ ^rtt([0-9]+)(-loss([0-9.]+))?$ ]] || continue
	rtt=${BASH_REMATCH[1]} loss=${BASH_REMATCH[3]}
	PAIR[$s]="pub_a pub_b"
	LINK_A[$s]="delay $((rtt / 2))ms${loss:+ loss $loss%} rate 1gbit"
	LINK_B[$s]="delay $((rtt / 2))ms"
	RELAY[$s]="delay 10ms"
	ABOUT[$s]="${rtt} ms RTT${loss:+, $loss% loss}, 1 Gbit/s"
done
# Real-world profiles, public hosts: a bottleneck with its own queue (netem
# rate, which keeps packets in order even with jitter; the limit counts
# the packets in the delay line plus the buffer), jitter, and the loss left
# after the link layer's own retries: none on wires, rare and in bursts on
# radio (gemodel P R 1-H 1-K: into a burst with P, out with R, so bursts of
# 1/R packets and P/R of them lost). B's side (the ACKs) only has its delay.
#   fiber  12 ms RTT, 300 Mbit/s, ~20 ms buffer
#   cable  30 ms RTT, ±2 ms, 50 Mbit/s, ~130 ms buffer (bufferbloat)
#   wifi   25 ms RTT, ±5 ms, 80 Mbit/s, ~80 ms buffer, 0.05% loss in bursts of 5
#   far    160 ms RTT (another continent), 200 Mbit/s, ~40 ms buffer, 0.01% loss
declare -A PROFILE=(
	[fiber]="delay 6ms rate 300mbit limit 700|delay 6ms"
	[cable]="delay 15ms 2ms rate 50mbit limit 600|delay 15ms"
	[wifi]="delay 12ms 5ms rate 80mbit loss gemodel 0.01% 20% 100% 0% limit 600|delay 13ms"
	[far]="delay 80ms rate 200mbit loss 0.01% limit 2000|delay 80ms"
)
ABOUT+=([fiber]="fiber: 12 ms RTT, 300 Mbit/s, ~20 ms buffer"
	[cable]="cable: 30 ms RTT, 50 Mbit/s, ~130 ms buffer"
	[wifi]="Wi-Fi: 25 ms RTT ±5, 80 Mbit/s, 0.05% loss in bursts"
	[far]="another continent: 160 ms RTT, 200 Mbit/s, 0.01% loss")
for s in $SCENARIOS; do
	[ -n "${PROFILE[$s]:-}" ] || continue
	PAIR[$s]="pub_a pub_b"
	LINK_A[$s]=${PROFILE[$s]%|*}
	LINK_B[$s]=${PROFILE[$s]#*|}
	RELAY[$s]="delay 10ms"
done
for s in $SCENARIOS; do [ -n "${PAIR[$s]:-}" ] || { echo "unknown scenario $s"; exit 2; }; done
RELAYS="derp iroh croc wormhole"

dc() { docker compose "$@"; }
# Tools run through dx, which adds the scenario's environment (XENV).
XENV=()
[ -n "${PORTAL_LANES:-}" ] && XENV+=(-e "PORTAL_LANES=$PORTAL_LANES")
BASE_XENV=("${XENV[@]}")
dx() { docker compose exec "${XENV[@]}" "$@"; }
sh_in() { dx -T "$1" sh -c "$2"; }
hb() { docker exec "hb_$1" sh -c "$2"; } # hb SVC CMD: in SVC's hyperbeam sidecar
want() { [ -z "$TOOLS" ] || [[ " $TOOLS " == *" $1 "* ]]; }
now() { date +%s.%N; }
results=${RESULTS:-out/results.tsv}

# Nodes that aren't behind a NAT get an unreachable default route: a lookup of
# a real-internet host (croc asks icanhazip.com) fails at once instead of
# hanging until a timeout that real users never see.
setup() {
	local s
	NAT_A=${1:-port-restricted} NAT_B=${2:-port-restricted} dc up -d --quiet-pull >/dev/null 2>&1 ||
		{ echo "compose up failed"; exit 1; }
	sleep 2
	for s in infra derp iroh croc wormhole headscale nat_a nat_b pub_a pub_b; do
		sh_in $s 'ip route replace unreachable default'
	done
	for s in peer_a peer_b pub_a pub_b; do
		sh_in $s 'ip neigh flush all; test -f /data/r64 || head -c 67108864 /dev/urandom > /data/r64'
	done
	want hyperbeam && hb_up
}

# hyperbeam runs in glibc sidecars (see hyperbeam/Dockerfile) that share the
# nodes' network namespaces, so they see the same NATs and netem; its DHT
# runs next to portal's, in infra.
hb_up() {
	local s
	docker image inspect portal-bench-hb >/dev/null 2>&1 || docker build -q -t portal-bench-hb hyperbeam >/dev/null
	for s in infra pub_a pub_b peer_a peer_b; do
		docker rm -f hb_$s >/dev/null 2>&1
		docker run -d --name hb_$s --network container:portal-bench-$s-1 --tmpfs /data:size=1300m \
			-e HYPERBEAM_BOOTSTRAP=203.0.113.10:49737 portal-bench-hb sleep infinity >/dev/null
	done
	docker exec -d hb_infra node /hyperdht.js 203.0.113.10 4
	sleep 2
}

shape() { # shape SVC NETEM...: netem on every interface of SVC (none: clear)
	local svc=$1
	shift
	sh_in "$svc" "for d in \$(ls /sys/class/net | grep -v lo); do tc qdisc del dev \$d root 2>/dev/null
		[ -n '$*' ] && tc qdisc add dev \$d root netem $* $([[ " $* " == *" limit "* ]] || echo limit 100000); done; true"
}

scenario() {
	local s=$1 b h
	b=${PAIR[$s]#* }
	A=${PAIR[$s]% *} B=$b
	# netem drops what it is given whole: a TSO/GSO batch of up to 64
	# packets. Real links lose single packets, so with loss every sender
	# (kernel TCP, quic-go, Tailcat's data plane) sends packet by packet.
	local off=on
	XENV=("${BASE_XENV[@]}")
	# A rate limit counts a batch as one packet in its queue: off too.
	if [[ "${LINK_A[$s]:-}" == *loss* || -n "${PROFILE[$s]:-}" ]]; then
		off=off
		XENV+=(-e QUIC_GO_DISABLE_GSO=true -e TS_DEBUG_DISABLE_UDP_GSO=true)
	fi
	for h in nat_a nat_b pub_a pub_b peer_a peer_b; do
		sh_in $h "for d in \$(ls /sys/class/net | grep -v lo); do ethtool -K \$d tso $off gso $off 2>/dev/null; done; true"
	done
	for h in nat_a nat_b pub_a pub_b; do shape $h; done
	shape "$A" ${LINK_A[$s]:-}
	shape "$B" ${LINK_B[$s]:-}
	for r in $RELAYS; do shape $r ${RELAY[$s]:-}; done
}

clean() { # kill every tool on both sides, empty the receive dir
	local s
	for s in "$A" "$B"; do
		# Wait until they are gone: a new iperf3 server can't bind otherwise.
		sh_in "$s" 'p="[p]ortal|[t]ailcat|[c]roc|[w]ormhole|[d]umbpipe|[s]endme|[q]ft [sr]|[i]perf3|[s]ocat|[r]x.py"
			pkill -f "$p"; for i in $(seq 50); do pgrep -f "$p" >/dev/null || break; sleep 0.1; done
			pkill -9 -f "$p"; mkdir -p /data/rx; find /data/rx -mindepth 1 -delete; true'
		want hyperbeam && hb "$s" 'pkill -9 -f "[h]yperbeam|[s]leep [0-9]"; mkdir -p /data/rx; find /data/rx -mindepth 1 -delete; true'
	done
}

src() { echo "for i in \$(seq $1); do cat /data/r64; done"; } # src N: N x 64 MiB

wait_code() { # wait_code SVC REGEX: the code/ticket/address from /tmp/lerr
	local code
	for _ in $(seq 1 300); do
		code=$(sh_in "$1" "grep -oE '$2' /tmp/lerr | head -1") && [ -n "$code" ] && { echo "$code"; return; }
		sleep 0.1
	done
	return 1
}

record() { # record SECTION SCENARIO TOOL METRIC VALUE
	printf '%s\t%s\t%s\t%s\t%s\n' "$@" >> "$results"
}

median() { sort -g | awk '{a[NR]=$1} END {if (NR) print a[int((NR+1)/2)]; else print "-"}'; }

# --- pipe: stdin on A to stdout on B (used by the nat section) ---------------
# rx.py prints "bytes first_byte last_byte"; with t0, when the second side
# was started: setup = first - t0, rate = bytes / (last - first), and
# total = last - t0 (what a user waits; croc, for one, buffers all of stdin
# before sending).

pipe_once() {
	local tool=$1 t0 out code
	clean
	case $tool in
	portal)
		dx -d "$A" sh -c "$(src $PIPE_N) | portal 2> /tmp/lerr > /dev/null"
		code=$(wait_code "$A" '^[a-z2-7]{56}$') || return
		t0=$(now)
		out=$(sh_in "$B" "timeout $TIMEOUT portal $code < /dev/null 2>/dev/null | python3 /bench/rx.py") ;;
	dumbpipe)
		dx -d "$A" sh -c "$(src $PIPE_N) | dumbpipe listen 2> /tmp/lerr > /dev/null"
		code=$(wait_code "$A" 'endpoint[a-z0-9]{20,}') || return
		t0=$(now)
		out=$(sh_in "$B" "timeout $TIMEOUT dumbpipe connect $code < /dev/null 2>/dev/null | python3 /bench/rx.py") ;;
	croc)
		dx -d "$A" sh -c "$(src $PIPE_N) | CROC_SECRET=bench-pipe-code croc send 2> /tmp/lerr > /dev/null"
		wait_code "$A" 'On the other computer' >/dev/null || return
		t0=$(now)
		out=$(sh_in "$B" "cd /data/rx && CROC_SECRET=bench-pipe-code timeout $TIMEOUT croc --yes --stdout 2>/dev/null | python3 /bench/rx.py") ;;
	tailcat) # the listener receives
		dx -d "$B" sh -c "tailcat 2> /tmp/lerr | python3 /bench/rx.py > /tmp/rx"
		code=$(wait_code "$B" 'tc[A-Za-z0-9_-]{20,}') || return
		t0=$(now)
		sh_in "$A" "$(src $PIPE_N) | timeout $TIMEOUT tailcat $code" >/dev/null 2>&1
		for _ in $(seq 1 50); do out=$(sh_in "$B" 'cat /tmp/rx 2>/dev/null') && [ -n "$out" ] && break; sleep 0.1; done ;;
	esac
	set -- $out
	[ "${1:-0}" = $((PIPE_N * 67108864)) ] || { echo "  $tool: got ${1:-nothing} bytes" >&2; return 1; }
	awk -v t0="$t0" -v n="$1" -v f="$2" -v l="$3" 'BEGIN {printf "%.3f %.1f %.2f\n", f - t0, n / (l - f) / 1e6, l - t0}'
}

# --- transfer and connect: a file from A to B, end to end --------------------
# Time from starting the second side until the whole file is on B. Each tool
# moves it its usual way: portal and dumbpipe from stdin, the others take a
# file name (croc would buffer all of stdin first). transfer moves FILE_MB;
# connect moves 64 KiB, so it is mostly the time to find the peer and
# connect.

file_once() { # file_once TOOL KiB
	local tool=$1 kib=$2 t0 t1 code ok on=sh_in
	clean
	local f=f${kib}k
	sh_in "$A" "find /data -maxdepth 1 -name 'f*' ! -name $f -delete
		test -s /data/$f || head -c $((kib * 1024)) /dev/urandom > /data/$f"
	case $tool in
	portal)
		dx -d "$A" sh -c "portal < /data/$f 2> /tmp/lerr > /dev/null"
		code=$(wait_code "$A" '^[a-z2-7]{56}$') || return
		t0=$(now)
		sh_in "$B" "timeout $TIMEOUT portal $code < /dev/null > /data/rx/$f 2>/dev/null" ;;
	dumbpipe)
		dx -d "$A" sh -c "dumbpipe listen < /data/$f 2> /tmp/lerr > /dev/null"
		code=$(wait_code "$A" 'endpoint[a-z0-9]{20,}') || return
		t0=$(now)
		sh_in "$B" "timeout $TIMEOUT dumbpipe connect $code < /dev/null > /data/rx/$f 2>/dev/null" ;;
	croc)
		dx -d "$A" sh -c "cd /data && CROC_SECRET=bench-file-code croc send $f 2> /tmp/lerr > /dev/null"
		wait_code "$A" 'On the other computer' >/dev/null || return
		t0=$(now)
		sh_in "$B" "cd /data/rx && CROC_SECRET=bench-file-code timeout $TIMEOUT croc --yes --overwrite >/dev/null 2>&1" ;;
	wormhole)
		local W='wormhole --relay-url ws://203.0.113.14:4000/v1 --transit-helper tcp:203.0.113.14:4001'
		dx -d "$A" sh -c "cd /data && $W send --code 7-bench-file $f 2> /tmp/lerr > /dev/null"
		wait_code "$A" 'Wormhole code is' >/dev/null || return
		t0=$(now)
		sh_in "$B" "cd /data/rx && timeout $TIMEOUT $W receive --accept-file 7-bench-file >/dev/null 2>&1" ;;
	sendme)
		dx -d "$A" sh -c "cd /data && sendme send --relay http://203.0.113.12:3340 --no-progress $f 2> /tmp/lerr > /tmp/lerr2; true"
		for _ in $(seq 1 300); do code=$(sh_in "$A" "grep -ohE 'blob[a-z0-9]{20,}' /tmp/lerr /tmp/lerr2 | head -1") && [ -n "$code" ] && break; sleep 0.1; done
		[ -n "$code" ] || return
		t0=$(now)
		sh_in "$B" "cd /data/rx && timeout $TIMEOUT sendme receive --relay http://203.0.113.12:3340 --no-progress $code >/dev/null 2>&1" ;;
	tailcat) # the listener receives
		dx -d "$B" sh -c "tailcat recv /data/rx 2> /tmp/lerr > /dev/null"
		code=$(wait_code "$B" 'tc[A-Za-z0-9_-]{20,}') || return
		t0=$(now)
		sh_in "$A" "timeout $TIMEOUT tailcat cp /data/$f $code: >/dev/null 2>&1" ;;
	qft) # a helper next to the croc relay introduces the peers; the tag is the
		# code. Its defaults (256-byte packets, 500 µs apart) cap it at 0.5 MB/s,
		# so it gets full-size packets and no delay.
		code=bench$RANDOM
		dx -d "$A" sh -c "qft s /data/$f $code 203.0.113.13:4277 -r 1400 -d 0 > /dev/null 2>&1"
		sleep 0.3
		t0=$(now)
		sh_in "$B" "timeout $TIMEOUT qft r /data/rx/$f $code 203.0.113.13:4277 -r 1400 >/dev/null 2>&1" ;;
	hyperbeam) # in the sidecars; the receiver keeps its stdin open, or hyperbeam would close the pipe
		on=hb
		hb "$A" "find /data -maxdepth 1 -name 'f*' ! -name $f -delete
			test -s /data/$f || head -c $((kib * 1024)) /dev/urandom > /data/$f
			(hyperbeam < /data/$f > /dev/null 2> /tmp/lerr &)"
		for _ in $(seq 1 300); do code=$(hb "$A" "grep -oE 'hyperbeam [a-z0-9]{40,}' /tmp/lerr | cut -d' ' -f2") && [ -n "$code" ] && break; sleep 0.1; done
		[ -n "$code" ] || return
		t0=$(now)
		hb "$B" "(sleep $TIMEOUT | timeout $TIMEOUT hyperbeam $code > /data/rx/$f 2>/dev/null &)" ;;
	esac
	# Wait for the file to be complete on B (senders may exit first).
	for _ in $(seq 1 600); do
		ok=$($on "$B" "find /data/rx -name 'f*' -size ${kib}k | head -1") && [ -n "$ok" ] && break
		[ "$(awk -v a="$t0" -v b="$(now)" 'BEGIN {print (b - a > '"$TIMEOUT"')}')" = 1 ] && break
		sleep 0.05
	done
	t1=$(now)
	if [ -z "$ok" ]; then
		awk -v a="$t0" -v b="$t1" 'BEGIN {if (b - a >= '"$TIMEOUT"' - 1) print ">'"$TIMEOUT"'"}'
		return 1
	fi
	awk -v a="$t0" -v b="$t1" 'BEGIN {printf "%.2f\n", b - a}'
}

# files: run each tool REPS times and record the median, or ">TIMEOUT" if a
# run timed out, or "fail".
files() { # files SECTION SCENARIO KiB
	local sec=$1 s=$2 kib=$3 tool runs v
	for tool in portal tailcat croc wormhole sendme dumbpipe qft hyperbeam; do
		want $tool || continue
		# dumbpipe only knows iroh's public relays, unreachable from here.
		[ $tool = dumbpipe ] && [ "$A" != pub_a ] && { record $sec "$s" $tool seconds n/a; continue; }
		runs=$(for _ in $(seq $REPS); do file_once $tool $kib; done)
		v=$(grep -m1 '^>' <<<"$runs" || grep -E '^[0-9.]+$' <<<"$runs" | median)
		[ "$v" = - ] && v=fail
		record $sec "$s" $tool seconds "$v"
		printf '  %-8s %-15s %-9s %s\n' $sec "$s" $tool "$(tr '\n' ' ' <<<"$runs")"
	done
}
transfer() { files transfer "$1" $((FILE_MB * 1024)); }
connect() { files connect "$1" 64; }

# --- forward: TCP services on A reached from B through a forwarded port -------
# iperf3 for throughput (B downloads from A, 8 s), rr.py for request latency.

forward_up() { # forward_up TOOL: tunnel A's 5201 and 5007 to B's 15201, 15007
	local code
	sh_in "$A" 'iperf3 -s -D >/dev/null 2>&1; socat TCP-LISTEN:5007,fork,reuseaddr EXEC:cat >/dev/null 2>&1 &'
	case $1 in
	tcp) # no tunnel: B connects straight to A (only possible without NAT)
		sh_in "$B" "socat TCP-LISTEN:15201,fork,reuseaddr TCP:${AIP}:5201 >/dev/null 2>&1 &
			socat TCP-LISTEN:15007,fork,reuseaddr TCP:${AIP}:5007 >/dev/null 2>&1 &" ;;
	portal)
		dx -d "$A" sh -c "portal -x 5201 -x 5007 2> /tmp/lerr > /dev/null"
		code=$(wait_code "$A" '^[a-z2-7]{56}$') || return
		dx -d "$B" sh -c "portal $code -L 15201:5201 -L 15007:5007 > /dev/null 2>&1" ;;
	tailcat)
		dx -d "$A" sh -c "tailcat serve 5201,5007 2> /tmp/lerr > /dev/null"
		code=$(wait_code "$A" 'tc[A-Za-z0-9_-]{20,}') || return
		dx -d "$B" sh -c "tailcat forward $code 15201:5201 15007:5007 > /dev/null 2>&1" ;;
	dumbpipe)
		dx -d "$A" sh -c "dumbpipe listen-tcp --host 127.0.0.1:5201 2> /tmp/lerr > /dev/null"
		code=$(wait_code "$A" 'endpoint[a-z0-9]{20,}') || return
		dx -d "$B" sh -c "dumbpipe connect-tcp --addr 127.0.0.1:15201 $code > /dev/null 2>&1"
		dx -d "$A" sh -c "dumbpipe listen-tcp --host 127.0.0.1:5007 2> /tmp/lerr2 > /dev/null"
		for _ in $(seq 1 300); do code=$(sh_in "$A" "grep -oE 'endpoint[a-z0-9]{20,}' /tmp/lerr2") && [ -n "$code" ] && break; sleep 0.1; done
		dx -d "$B" sh -c "dumbpipe connect-tcp --addr 127.0.0.1:15007 $code > /dev/null 2>&1" ;;
	esac
	# Ready once a round trip works (the tunnel may still be connecting).
	for _ in $(seq 1 300); do
		sh_in "$B" 'python3 /bench/rr.py 15007 3 >/dev/null 2>&1' && return
		sleep 0.1
	done
	return 1
}

forward() {
	local s=$1 tool mbps rr
	AIP=$(sh_in "$A" "ip -o -4 addr | awk '/203\\.0\\.113/ {sub(/\\/.*/, \"\", \$4); print \$4}'")
	for tool in tcp portal tailcat dumbpipe; do
		want $tool || continue
		{ [ $tool = tcp ] || [ $tool = dumbpipe ]; } && [ "$A" != pub_a ] && { record forward "$s" $tool MBps n/a; continue; }
		clean
		forward_up $tool || { echo "  forward $tool: tunnel did not come up" >&2; record forward "$s" $tool MBps fail; continue; }
		rr=$(sh_in "$B" 'python3 /bench/rr.py 15007 300')
		mbps=$(sh_in "$B" 'iperf3 -c 127.0.0.1 -p 15201 -R -t 8 -f m 2>/dev/null' | awk '/receiver/ {print $7 / 8}')
		record forward "$s" $tool MBps "${mbps:-fail}"
		record forward "$s" $tool rtt_ms "${rr% *}"
		record forward "$s" $tool rtt_p99_ms "${rr#* }"
		printf '  forward %-8s %-9s %s MB/s, rtt median/p99 %s ms\n' "$s" $tool "${mbps:-fail}" "$rr"
	done
}

# --- stream: a live-video-like stream through each tunnel --------------------
# portal-stream sends 8 Mbit/s of STREAM_SIZE-byte packets (default 1316,
# SRT's and MPEG-TS's size) from A to a receiver on B for STREAM_S
# seconds. B runs the receiver behind the exposed port, A sends into its
# forward. Over UDP (udp: no tunnel; portal-udp: portal -x udp: / -L udp:)
# a lost packet stays lost; over TCP (tcp: no tunnel; portal, tailcat,
# dumbpipe) it is resent, which shows as delay.
# Records the loss after a 3 s warm-up, in % (for TCP: what didn't arrive
# within 10 s of the end), and the one-way delay (the containers share a
# clock).
STREAM_S=${STREAM_S:-20}
STREAM_SIZE=${STREAM_SIZE:-1316}

stream_up() { # stream_up TOOL: A's 127.0.0.1:6000 reaches B's :5000
	local code
	case $1 in
	udp | tcp) return ;; # no tunnel: A sends to B's address
	portal-udp)
		dx -d "$B" sh -c "portal -x udp:5000 2> /tmp/lerr > /dev/null"
		code=$(wait_code "$B" '^[a-z2-7]{56}$') || return
		dx -d "$A" sh -c "portal $code -L udp:6000:5000 < /dev/null > /dev/null 2> /tmp/lerr2"
		for _ in $(seq 1 300); do sh_in "$A" 'grep -q "Peer connected" /tmp/lerr2' && return; sleep 0.1; done
		return 1 ;;
	portal)
		dx -d "$B" sh -c "portal -x 5000 2> /tmp/lerr > /dev/null"
		code=$(wait_code "$B" '^[a-z2-7]{56}$') || return
		dx -d "$A" sh -c "portal $code -L 6000:5000 < /dev/null > /dev/null 2>&1" ;;
	tailcat)
		dx -d "$B" sh -c "tailcat serve 5000 2> /tmp/lerr > /dev/null"
		code=$(wait_code "$B" 'tc[A-Za-z0-9_-]{20,}') || return
		dx -d "$A" sh -c "tailcat forward $code 6000:5000 > /dev/null 2>&1" ;;
	dumbpipe)
		dx -d "$B" sh -c "dumbpipe listen-tcp --host 127.0.0.1:5000 2> /tmp/lerr > /dev/null"
		code=$(wait_code "$B" 'endpoint[a-z0-9]{20,}') || return
		dx -d "$A" sh -c "dumbpipe connect-tcp --addr 127.0.0.1:6000 $code > /dev/null 2>&1" ;;
	esac
	# A TCP tunnel is up once a round trip works; the echo server then
	# makes room for the receiver, which takes a single connection.
	sh_in "$B" 'socat TCP-LISTEN:5000,fork,reuseaddr EXEC:cat >/dev/null 2>&1 &'
	for _ in $(seq 1 300); do
		sh_in "$A" 'python3 /bench/rr.py 6000 3 >/dev/null 2>&1' && { sh_in "$B" 'pkill socat; true'; return; }
		sleep 0.1
	done
	return 1
}

# stream_once TOOL: prints "LOSS P50 P99" (or "fail - -") and the
# receiver's own line on stderr.
stream_once() {
	local tool=$1 to=127.0.0.1:6000 flag=-tcp sent res
	[[ $tool == *udp ]] && flag=
	[ $tool = udp ] || [ $tool = tcp ] && to=$BIP:5000
	clean
	stream_up $tool || { echo "  stream $tool: tunnel did not come up" >&2; echo fail - -; return; }
	dx -d "$B" sh -c "portal-stream recv $flag -dur $((STREAM_S + 10))s :5000 > /tmp/stream"
	sleep 0.3
	# A TCP sender blocks while the tunnel can't keep up, and may be
	# stopped before it prints its count: it is known anyway (at 8 Mbit/s,
	# one packet every STREAM_SIZE µs).
	sh_in "$A" "timeout $((STREAM_S + 30)) portal-stream send $flag -size $STREAM_SIZE -dur ${STREAM_S}s $to" >/dev/null
	sent=$((STREAM_S * 1000000 / STREAM_SIZE))
	res=
	for _ in $(seq 1 100); do res=$(sh_in "$B" 'cat /tmp/stream 2>/dev/null') && [ -n "$res" ] && break; sleep 0.2; done
	echo "    $res" >&2
	# Loss after the warm-up, the end's included: of sent, how many never
	# came (lost_after counts up to the last one seen).
	awk -v sent="$sent" '{for (i = 1; i <= NF; i++) {split($i, kv, "="); v[kv[1]] = kv[2]}}
		END {if (v["received"] == "") {print "fail - -"; exit}
			printf "%.2f %s %s\n", 100 * (v["lost_after"] + sent - 1 - v["last_seq"]) / sent, v["delay_p50"], v["delay_p99"]}' <<<"$res"
}

# stream: each tool REPS times; each metric is the median of its runs.
stream() {
	local s=$1 tool runs col m metric
	BIP=$(sh_in "$B" "ip -o -4 addr | awk '/203\\.0\\.113/ {sub(/\\/.*/, \"\", \$4); print \$4}'")
	for tool in udp portal-udp tcp portal tailcat dumbpipe; do
		want $tool || continue
		if { [ $tool = udp ] || [ $tool = tcp ] || [ $tool = dumbpipe ]; } && [ "$A" != pub_a ]; then
			record stream "$s" $tool loss_pct n/a
			continue
		fi
		runs=$(for _ in $(seq $REPS); do stream_once $tool; done)
		col=1
		for metric in loss_pct delay_p50_ms delay_p99_ms; do
			m=$(awk -v c=$col '$c != "fail" && $c != "-" {print $c}' <<<"$runs" | median)
			[ "$m" = - ] && m=fail
			record stream "$s" $tool $metric "$m"
			col=$((col + 1))
		done
		printf '  stream  %-15s %-10s %s\n' "$s" $tool "$(tr '\n' '|' <<<"$runs")"
	done
}

# --- nat: which NAT pairs each tool connects, and over which path -------------

relay_bytes() { # bytes the relay servers have received so far
	local r total=0 n
	for r in $RELAYS; do
		n=$(sh_in $r 'cat /sys/class/net/*/statistics/rx_bytes' | awk '{t += $1} END {print t}')
		total=$((total + n))
	done
	echo $total
}

# nat_once TOOL: moves 1 GiB and prints the path (direct, relay, N% relayed
# or fail), from the bytes the relay servers saw, so tools that start
# relayed and upgrade later (Tailcat, croc) are caught whatever they log;
# then a tab and the seconds, end to end.
nat_once() {
	local before after out
	before=$(relay_bytes)
	case $1 in
	portal | tailcat | croc) out=$(PIPE_N=16 pipe_once $1 2>/dev/null) && out=${out##* } ;;
	wormhole) out=$(file_once $1 $((GiB / 1024)) 2>/dev/null) ;;
	esac
	after=$(relay_bytes)
	[ -n "$out" ] || { printf 'fail\t-\n'; return; }
	awk -v r=$((after - before)) -v n=$GiB -v t="$out" 'BEGIN {p = 100 * r / n
		if (p > 90) s = "relay"; else if (p < 2) s = "direct"; else s = sprintf("%d%% relayed", p)
		print s "\t" t}'
}

# NAT_PAIRS overrides the pairs (host's NAT:joiner's NAT); the default is
# every ordered pair, since the host and the joiner do different things.
# Each peer's link gets 5 ms and the relays 10 ms, so a relayed path costs
# 20 ms more per round trip than a direct one.
NATS="full-cone restricted-cone port-restricted symmetric symmetric-random"
NAT_PAIRS=${NAT_PAIRS:-$(for a in $NATS; do for b in $NATS; do echo "$a:$b"; done; done)}

nat() {
	local p tool row r rr path secs
	for p in $NAT_PAIRS; do
		setup "${p%:*}" "${p#*:}"
		A=peer_a B=peer_b
		for r in nat_a nat_b pub_a pub_b; do shape $r; done
		for r in $RELAYS; do shape $r delay 10ms; done
		shape $A delay 5ms
		shape $B delay 5ms
		row=""
		for tool in portal tailcat croc wormhole; do
			want $tool || continue
			IFS=$'\t' read -r path secs < <(nat_once $tool)
			record nat "$p" $tool path "$path"
			record nat "$p" $tool seconds "$secs"
			row+="$tool=$path/${secs}s"
			# Request round trip through a forwarded port, for the tools
			# that forward one.
			if [ $tool = portal ] || [ $tool = tailcat ]; then
				clean
				rr=fail
				forward_up $tool && rr=$(sh_in "$B" 'python3 /bench/rr.py 15007 200') && rr=${rr% *}
				record nat "$p" $tool rtt_ms "${rr:-fail}"
				row+="/${rr:-fail}ms"
			fi
			row+=" "
		done
		printf '  nat     %-36s %s\n' "$p" "$row"
	done
	setup
}

report() {
	{
		echo "# portal vs similar tools"
		echo
		echo "$(date -u +%F) · $REPS runs per cell, median · see test/bench/run.sh"
		echo
		for s in $SCENARIOS; do echo "- **$s**: ${ABOUT[$s]}"; done
		echo
		python3 /dev/stdin "$results" "$FILE_MB" <<'EOF'
import collections, sys
rows = [l.rstrip("\n").split("\t") for l in open(sys.argv[1])]
d = collections.defaultdict(dict)
scen = []
for sec, s, tool, metric, v in rows:
    d[(sec, metric)].setdefault(s, {})[tool] = v
    if sec != "nat" and s not in scen:
        scen.append(s)
def table(title, sec, metric, tools):
    if (sec, metric) not in d:
        return
    tools = [t for t in tools if any(t in d[(sec, metric)].get(s, {}) for s in scen)]
    print(f"## {title}\n")
    print("| scenario | " + " | ".join(tools) + " |")
    print("|---" * (len(tools) + 1) + "|")
    for s in scen:
        if s in d[(sec, metric)]:
            print(f"| {s} | " + " | ".join(d[(sec, metric)][s].get(t, "") for t in tools) + " |")
    print()
files = ["portal", "tailcat", "croc", "wormhole", "sendme", "dumbpipe", "qft", "hyperbeam"]
fwd = ["tcp", "portal", "tailcat", "dumbpipe"]
table(f"Transfer: a {sys.argv[2]} MiB file, end to end, seconds (lower is better)", "transfer", "seconds", files)
table("Connect: a 64 KiB file, end to end, seconds (lower is better)", "connect", "seconds", files)
table("Forwarded TCP port: iperf3 MB/s (higher is better)", "forward", "MBps", fwd)
table("Forwarded TCP port: request round trip, median ms (lower is better)", "forward", "rtt_ms", fwd)
st = ["udp", "portal-udp", "tcp", "portal", "tailcat", "dumbpipe"]
table("Live stream, 8 Mbit/s: loss after warm-up, % (lower is better)", "stream", "loss_pct", st)
table("Live stream: one-way delay, median ms (lower is better)", "stream", "delay_p50_ms", st)
table("Live stream: one-way delay, p99 ms (lower is better)", "stream", "delay_p99_ms", st)
if ("nat", "path") in d:
    pairs = []
    for sec, s, *_ in rows:
        if sec == "nat" and s not in pairs:
            pairs.append(s)
    nt = ["portal", "tailcat", "croc", "wormhole"]
    for metric, title in [("path", "path used"), ("seconds", "1 GiB end to end, seconds"),
                          ("rtt_ms", "request round trip through a forwarded port, median ms")]:
        if ("nat", metric) not in d:
            continue
        print(f"## NAT pairs: {title}\n")
        print("| NAT A : NAT B | " + " | ".join(nt) + " |")
        print("|---" * (len(nt) + 1) + "|")
        for p in pairs:
            print(f"| {p} | " + " | ".join(d[("nat", metric)].get(p, {}).get(t, "") for t in nt) + " |")
        print()
EOF
	} > out/report.md
	echo "report: test/bench/out/report.md"
}

sections=${*:-transfer connect forward stream nat}
: > $results
setup
for sec in $sections; do
	case $sec in
	nat) nat ;;
	transfer | connect | forward | stream)
		for s in $SCENARIOS; do
			scenario "$s"
			$sec "$s"
		done ;;
	*) echo "unknown section $sec"; exit 2 ;;
	esac
done
for s in nat_a nat_b pub_a pub_b $RELAYS; do shape $s; done
clean
report

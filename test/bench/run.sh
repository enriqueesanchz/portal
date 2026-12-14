#!/usr/bin/env bash
# Compares portal with similar tools on the topology in compose.yaml.
#   run.sh [SECTION...]   pipe, file, forward, nat (default: all)
# Environment: REPS (default 3) runs per measurement, median reported;
# SCENARIOS and TOOLS to pick network scenarios (see below) and tools;
# PORTAL_LANES is passed on to portal.
#
# Every tool runs its default transport with self-hosted servers, so nothing
# leaves the machine. Results go to out/results.tsv and out/report.md.
set -uo pipefail
export LC_ALL=C
cd "$(dirname "$0")"
mkdir -p out

REPS=${REPS:-3}
TOOLS=${TOOLS:-}
SCENARIOS=${SCENARIOS:-"direct nat wan lossy"}
GiB=1073741824
FILE_MB=${FILE_MB:-512}
PIPE_N=${PIPE_N:-16} # pipe size in 64 MiB chunks

# Scenario: which pair of hosts, and what netem adds to the egress of A (the
# data direction) and of B (acks and requests); netem only shapes what leaves
# an interface. Relays get extra delay: they sit somewhere else on the
# internet. Latency and loss scenarios use the public pair so every tool (and
# plain TCP) can run; NAT traversal itself is the nat scenario and section.
declare -A PAIR=([direct]="pub_a pub_b" [nat]="peer_a peer_b" [wan]="pub_a pub_b" [lossy]="pub_a pub_b")
declare -A LINK_A=([wan]="delay 20ms rate 1gbit" [lossy]="delay 20ms loss 0.1% rate 1gbit")
declare -A LINK_B=([wan]="delay 20ms" [lossy]="delay 20ms")
declare -A RELAY=([wan]="delay 10ms" [lossy]="delay 10ms")
declare -A ABOUT=([direct]="public hosts, no added latency: CPU-bound"
	[nat]="both behind port-restricted NATs, no added latency"
	[wan]="public hosts, 40 ms RTT, 1 Gbit/s" [lossy]="public hosts, 40 ms RTT, 0.1% loss, 1 Gbit/s")
RELAYS="derp iroh croc wormhole"

dc() { docker compose "$@"; }
# Tools run through dx, which adds the scenario's environment (XENV).
XENV=()
[ -n "${PORTAL_LANES:-}" ] && XENV+=(-e "PORTAL_LANES=$PORTAL_LANES")
BASE_XENV=("${XENV[@]}")
dx() { docker compose exec "${XENV[@]}" "$@"; }
sh_in() { dx -T "$1" sh -c "$2"; }
want() { [ -z "$TOOLS" ] || [[ " $TOOLS " == *" $1 "* ]]; }
now() { date +%s.%N; }
results=out/results.tsv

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
}

shape() { # shape SVC NETEM...: netem on every interface of SVC (none: clear)
	local svc=$1
	shift
	sh_in "$svc" "for d in \$(ls /sys/class/net | grep -v lo); do tc qdisc del dev \$d root 2>/dev/null
		[ -n '$*' ] && tc qdisc add dev \$d root netem $* limit 100000; done; true"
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
	if [[ "${LINK_A[$s]:-}" == *loss* ]]; then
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
		sh_in "$s" 'p="[p]ortal|[t]ailcat|[c]roc|[w]ormhole|[d]umbpipe|[s]endme|[i]perf3|[s]ocat|[r]x.py"
			pkill -f "$p"; for i in $(seq 50); do pgrep -f "$p" >/dev/null || break; sleep 0.1; done
			pkill -9 -f "$p"; mkdir -p /data/rx; find /data/rx -mindepth 1 -delete; true'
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
	printf '%s\t%s\t%s\t%s\t%s\n' "$@" >> $results
}

median() { sort -g | awk '{a[NR]=$1} END {if (NR) print a[int((NR+1)/2)]; else print "-"}'; }

# --- pipe: 1 GiB from stdin on A to stdout on B -------------------------------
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
		out=$(sh_in "$B" "timeout 300 portal $code < /dev/null 2>/dev/null | python3 /bench/rx.py") ;;
	dumbpipe)
		dx -d "$A" sh -c "$(src $PIPE_N) | dumbpipe listen 2> /tmp/lerr > /dev/null"
		code=$(wait_code "$A" 'endpoint[a-z0-9]{20,}') || return
		t0=$(now)
		out=$(sh_in "$B" "timeout 300 dumbpipe connect $code < /dev/null 2>/dev/null | python3 /bench/rx.py") ;;
	croc)
		dx -d "$A" sh -c "$(src $PIPE_N) | CROC_SECRET=bench-pipe-code croc send 2> /tmp/lerr > /dev/null"
		wait_code "$A" 'On the other computer' >/dev/null || return
		t0=$(now)
		out=$(sh_in "$B" "cd /data/rx && CROC_SECRET=bench-pipe-code timeout 300 croc --yes --stdout 2>/dev/null | python3 /bench/rx.py") ;;
	tailcat) # the listener receives
		dx -d "$B" sh -c "tailcat 2> /tmp/lerr | python3 /bench/rx.py > /tmp/rx"
		code=$(wait_code "$B" 'tc[A-Za-z0-9_-]{20,}') || return
		t0=$(now)
		sh_in "$A" "$(src $PIPE_N) | timeout 300 tailcat $code" >/dev/null 2>&1
		for _ in $(seq 1 50); do out=$(sh_in "$B" 'cat /tmp/rx 2>/dev/null') && [ -n "$out" ] && break; sleep 0.1; done ;;
	esac
	set -- $out
	[ "${1:-0}" = $((PIPE_N * 67108864)) ] || { echo "  $tool: got ${1:-nothing} bytes" >&2; return 1; }
	awk -v t0="$t0" -v n="$1" -v f="$2" -v l="$3" 'BEGIN {printf "%.3f %.1f %.2f\n", f - t0, n / (l - f) / 1e6, l - t0}'
}

pipe() {
	local s=$1 tool runs
	for tool in portal tailcat croc dumbpipe; do
		want $tool || continue
		[ $tool = dumbpipe ] && [ "$A" != pub_a ] && { record pipe "$s" $tool MBps n/a; continue; }
		runs=$(for _ in $(seq $REPS); do pipe_once $tool; done)
		record pipe "$s" $tool setup_s "$(awk '{print $1}' <<<"$runs" | median)"
		record pipe "$s" $tool MBps "$(awk '{print $2}' <<<"$runs" | median)"
		record pipe "$s" $tool total_s "$(awk '{print $3}' <<<"$runs" | median)"
		printf '  pipe    %-8s %-9s %s\n' "$s" $tool "$(tr '\n' ' ' <<<"$runs")"
	done
}

# --- file: a 512 MiB file from A's disk to B's, end to end ---------------------
# Time from starting the second side until the file is complete on B.

file_once() {
	local tool=$1 t0 t1 code ok
	clean
	local f=f$FILE_MB
	sh_in "$A" "find /data -maxdepth 1 -name 'f*' ! -name $f -delete
		test -s /data/$f || ($(src $((FILE_MB / 64)))) > /data/$f"
	case $tool in
	portal)
		dx -d "$A" sh -c "portal < /data/$f 2> /tmp/lerr > /dev/null"
		code=$(wait_code "$A" '^[a-z2-7]{56}$') || return
		t0=$(now)
		sh_in "$B" "timeout 300 portal $code < /dev/null > /data/rx/f 2>/dev/null" ;;
	croc)
		dx -d "$A" sh -c "cd /data && CROC_SECRET=bench-file-code croc send $f 2> /tmp/lerr > /dev/null"
		wait_code "$A" 'On the other computer' >/dev/null || return
		t0=$(now)
		sh_in "$B" "cd /data/rx && CROC_SECRET=bench-file-code timeout 300 croc --yes --overwrite >/dev/null 2>&1" ;;
	wormhole)
		local W='wormhole --relay-url ws://203.0.113.14:4000/v1 --transit-helper tcp:203.0.113.14:4001'
		dx -d "$A" sh -c "cd /data && $W send --code 7-bench-file $f 2> /tmp/lerr > /dev/null"
		wait_code "$A" 'Wormhole code is' >/dev/null || return
		t0=$(now)
		sh_in "$B" "cd /data/rx && timeout 300 $W receive --accept-file 7-bench-file >/dev/null 2>&1" ;;
	sendme)
		dx -d "$A" sh -c "cd /data && sendme send --relay http://203.0.113.12:3340 --no-progress $f 2> /tmp/lerr > /tmp/lerr2; true"
		for _ in $(seq 1 300); do code=$(sh_in "$A" "grep -ohE 'blob[a-z0-9]{20,}' /tmp/lerr /tmp/lerr2 | head -1") && [ -n "$code" ] && break; sleep 0.1; done
		[ -n "$code" ] || return
		t0=$(now)
		sh_in "$B" "cd /data/rx && timeout 300 sendme receive --relay http://203.0.113.12:3340 --no-progress $code >/dev/null 2>&1" ;;
	tailcat) # the listener receives
		dx -d "$B" sh -c "tailcat recv /data/rx 2> /tmp/lerr > /dev/null"
		code=$(wait_code "$B" 'tc[A-Za-z0-9_-]{20,}') || return
		t0=$(now)
		sh_in "$A" "timeout 300 tailcat cp /data/$f $code: >/dev/null 2>&1" ;;
	esac
	# Wait for the file to be complete on B (senders may exit first).
	for _ in $(seq 1 600); do
		ok=$(sh_in "$B" "find /data/rx -name 'f*' -size $((FILE_MB * 1024))k | head -1") && [ -n "$ok" ] && break
		sleep 0.05
	done
	t1=$(now)
	[ -n "$ok" ] || { echo "  $tool: file incomplete" >&2; return 1; }
	awk -v a="$t0" -v b="$t1" 'BEGIN {printf "%.2f\n", b - a}'
}

file() {
	local s=$1 tool runs
	for tool in portal tailcat croc wormhole sendme; do
		want $tool || continue
		[ $tool = sendme ] && [ "$A" != pub_a ] && { record file "$s" $tool seconds n/a; continue; }
		runs=$(for _ in $(seq $REPS); do file_once $tool; done)
		record file "$s" $tool seconds "$(median <<<"$runs")"
		printf '  file    %-8s %-9s %s\n' "$s" $tool "$(tr '\n' ' ' <<<"$runs")"
	done
}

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

# --- nat: which NAT pairs each tool connects, and over which path -------------

relay_bytes() { # bytes the relay servers have received so far
	local r total=0 n
	for r in $RELAYS; do
		n=$(sh_in $r 'cat /sys/class/net/*/statistics/rx_bytes' | awk '{t += $1} END {print t}')
		total=$((total + n))
	done
	echo $total
}

# nat_path TOOL: moves 1 GiB and prints direct, relay, N% relayed or fail,
# from the bytes the relay servers saw: tools that start relayed and upgrade
# later (Tailcat, croc) are caught whatever they log.
nat_path() {
	local before after ok
	before=$(relay_bytes)
	case $1 in
	portal | tailcat | croc) ok=$(PIPE_N=16 pipe_once $1 2>/dev/null) ;;
	wormhole) ok=$(FILE_MB=1024 file_once $1 2>/dev/null) ;;
	esac
	after=$(relay_bytes)
	[ -n "$ok" ] || { echo fail; return; }
	awk -v r=$((after - before)) -v n=$GiB 'BEGIN {p = 100 * r / n; if (p > 90) print "relay"; else if (p < 2) print "direct"; else printf "%d%% relayed\n", p}'
}

nat() {
	local pairs="full-cone:full-cone port-restricted:port-restricted port-restricted:symmetric symmetric:symmetric symmetric-random:symmetric-random"
	local p tool row
	for p in $pairs; do
		setup "${p%:*}" "${p#*:}"
		A=peer_a B=peer_b
		for r in nat_a nat_b pub_a pub_b $RELAYS; do shape $r; done
		row=""
		for tool in portal tailcat croc wormhole; do
			want $tool || continue
			r=$(nat_path $tool)
			record nat "$p" $tool path "$r"
			row+="$tool=$r "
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
		python3 /dev/stdin "$results" <<'EOF'
import collections, sys
rows = [l.rstrip("\n").split("\t") for l in open(sys.argv[1])]
d = collections.defaultdict(dict)
scen = []
for sec, s, tool, metric, v in rows:
    d[(sec, metric)].setdefault(tool, {})[s] = v
    if sec != "nat" and s not in scen:
        scen.append(s)
def table(title, sec, metric, tools):
    if (sec, metric) not in d:
        return
    print(f"## {title}\n")
    print("| tool | " + " | ".join(scen) + " |")
    print("|---" * (len(scen) + 1) + "|")
    for t in tools:
        if t in d[(sec, metric)]:
            print(f"| {t} | " + " | ".join(d[(sec, metric)][t].get(s, "") for s in scen) + " |")
    print()
table("Pipe: stdin to stdout, MB/s (higher is better)", "pipe", "MBps", ["portal", "tailcat", "croc", "dumbpipe"])
table("Pipe: end to end, seconds from starting the second side (lower is better)", "pipe", "total_s", ["portal", "tailcat", "croc", "dumbpipe"])
table("Pipe: setup, seconds until the first byte (lower is better)", "pipe", "setup_s", ["portal", "tailcat", "croc", "dumbpipe"])
table("File: end to end, seconds (lower is better)", "file", "seconds", ["portal", "tailcat", "croc", "wormhole", "sendme"])
table("Forwarded TCP port: iperf3 MB/s (higher is better)", "forward", "MBps", ["tcp", "portal", "tailcat", "dumbpipe"])
table("Forwarded TCP port: request round trip, median ms (lower is better)", "forward", "rtt_ms", ["tcp", "portal", "tailcat", "dumbpipe"])
if ("nat", "path") in d:
    pairs = []
    for sec, s, *_ in rows:
        if sec == "nat" and s not in pairs:
            pairs.append(s)
    print("## NAT pairs: path used\n")
    print("| NAT A : NAT B | " + " | ".join(["portal", "tailcat", "croc", "wormhole"]) + " |")
    print("|---" * 5 + "|")
    for p in pairs:
        print(f"| {p} | " + " | ".join(d[("nat", "path")].get(t, {}).get(p, "") for t in ["portal", "tailcat", "croc", "wormhole"]) + " |")
EOF
	} > out/report.md
	echo "report: test/bench/out/report.md"
}

sections=${*:-pipe file forward nat}
: > $results
setup
for sec in $sections; do
	case $sec in
	nat) nat ;;
	pipe | file | forward)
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

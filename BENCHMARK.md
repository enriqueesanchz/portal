# Benchmarks

All numbers come from Docker on one machine, with links shaped by `tc`
netem. They compare tools and settings with each other on the same setup.
They don't predict speeds on the real internet.

netem drops a whole GSO/TSO batch at once (up to 64 packets), which looks
like burst loss. So the profiles below turn off offloads, and GSO in the
tools that use it, on both ends.

## Running them

`make compare` fetches the tools, builds the bench image and runs
`test/bench/run.sh`: the real-world profiles (transfer, connect, stream)
and five NAT pairs. Each tool uses its default transport, and relays are
self-hosted, so nothing leaves the machine; they get 10 ms more delay,
since they would sit somewhere else on the internet. Results go to
`test/bench/out/results.tsv` and `test/bench/out/report.md`, and
`make report` draws them in `test/bench/out/report.html`.

`run.sh SECTION...` runs only some sections (transfer, connect, stream,
nat), and `TOOLS=` and `PROFILES=` narrow a run further. Each cell is
measured once (about 30 minutes in all); the numbers below are the median
of `REPS=3`. CI runs the bench on every push to main and keeps the results
as an artifact.
`NAT_PAIRS=all NAT_MB=1024` runs the full NAT table below, which takes
hours; the defaults leave it out.

## Real-world profiles

Real links rarely lose packets at random: Wi-Fi and mobile links retry
lost frames themselves, so at most about 0.1% reaches IP, in bursts. These
profiles put a bottleneck with its own queue between public hosts instead:

| profile | RTT | bottleneck | buffer | loss |
|---|---|---|---|---|
| fiber | 12 ms | 300 Mbit/s | ~20 ms | none |
| cable | 30 ms ±2 | 50 Mbit/s | ~130 ms | none |
| wifi | 25 ms ±5 | 80 Mbit/s | ~80 ms | 0.05%, in bursts |
| 5g | 25 ms ±5 | 150 Mbit/s | ~50 ms | 0.05%, in bursts |
| far | 160 ms | 200 Mbit/s | ~40 ms | 0.01% |

3 runs per cell, median. 5G was measured after the default went from 8
lanes to 4.

**Transfer:** a 32 MiB file, end to end, in seconds (lower is better).

| profile | portal | tailcat | croc  | wormhole | iroh |
|---------|--------|---------|-------|----------|------|
| fiber   | 1.33   | 1.66    | 1.76  | 2.22     | 2.30 |
| cable   | 6.13   | 7.12    | 6.74  | 7.07     | 6.13 |
| wifi    | 4.05   | 6.11    | 4.57  | 4.99     | 4.28 |
| 5g      | 2.45   | 4.90    | 3.00  | 3.64     | 3.34 |
| far     | 3.46   | 10.04   | 6.43  | 5.18     | 6.56 |

On cable the bottleneck sets the time and most tools tie. Over a
long path (far) portal takes a third less time than the next tool.

**Connect:** a 64 KiB file, end to end, in seconds.

| profile | portal | tailcat | croc | wormhole | iroh |
|---------|--------|---------|------|----------|------|
| fiber   | 0.37   | 0.60    | 0.76 | 1.30     | 1.32 |
| cable   | 0.50   | 0.96    | 1.11 | 1.42     | 1.42 |
| wifi    | 0.47   | 0.88    | 1.03 | 1.37     | 1.39 |
| 5g      | 0.49   | 0.85    | 0.93 | 1.36     | 1.38 |
| far     | 1.33   | 3.28    | 3.27 | 2.39     | 2.06 |

**Live stream:** 8 Mbit/s of 1316-byte packets (an MPEG-TS stream's size)
for 10 s through each tool's port forward (portal's over UDP and over
TCP), with plain UDP and TCP as the reference. One-way delay in ms,
median / p99, then the loss after a 3 s warm-up when there is any (over
TCP, what didn't arrive within 10 s).

| profile | plain UDP          | portal, UDP        | plain TCP   | portal, TCP | tailcat     | iroh        |
|---------|--------------------|--------------------|-------------|-------------|-------------|-------------|
| fiber   | 6.2 / 6.3          | 6.3 / 6.7          | 6.2 / 6.3   | 6.4 / 6.8   | 6.3 / 6.9   | 6.7 / 6.8   |
| cable   | 15.7 / 17.4        | 16.1 / 17.8        | 15.8 / 17.4 | 16.2 / 17.9 | 16.7 / 18.0 | 31.4 / 52.2 |
| wifi    | 14.1 / 17.2        | 14.6 / 17.7        | 14.2 / 17.3 | 14.6 / 17.8 | 15.8 / 18.1 | 29.7 / 52.2 |
| 5g      | 13.9 / 17.1        | 14.2 / 17.4, 0.04% | 14.0 / 17.3 | 14.2 / 17.6 | 15.3 / 17.6 | 32.0 / 55.2 |
| far     | 80.2 / 80.3        | 80.5 / 80.8        | 80.3 / 80.4 | 80.6 / 80.8 | 80.6 / 222  | 97.5 / 119  |

portal adds about a millisecond at most to the median.

## NAT pairs

Every pair of NAT kinds, host's NAT first (`NAT_PAIRS=all NAT_MB=1024`;
by default `run.sh` runs five of them, with 256 MiB). Each tool
moves 1 GiB from the host to the joiner; the path comes from the bytes the
relays saw. Each peer's link has 5 ms of delay and each relay's 10 ms, so a
direct round trip is about 10 ms and a relayed one about 30 ms. The RTT is
the median of 200 requests through a forwarded TCP port, for the two tools
that forward ports. 1 run per pair.

Each cell shows the seconds (including connecting), the path, then the
RTT. "no path" is portal stopping on purpose, below.
NAT kinds: full cone; restricted cone; port-restricted cone; symmetric,
with sequential ports; random sym., symmetric with random ports.

| host : joiner | portal | tailcat | croc | wormhole |
|---|---|---|---|---|
| full cone : full cone | 4.9 s direct, 12 ms | 10.6 s direct, 12 ms | 15.1 s direct | 31.8 s relay |
| full cone : restricted | 4.9 s direct, 12 ms | 13.2 s direct, 12 ms | 11.3 s direct | 33.0 s relay |
| full cone : port-restr. | 4.5 s direct, 12 ms | 24.4 s 5% relayed, 12 ms | 12.1 s direct | 29.5 s relay |
| full cone : symmetric | 4.6 s direct, 12 ms | 24.0 s direct, 12 ms | 17.3 s direct | 29.4 s relay |
| full cone : random sym. | 4.4 s direct, 12 ms | 26.4 s direct, 12 ms | 10.9 s direct | 31.0 s relay |
| restricted : full cone | 4.5 s direct, 12 ms | 7.2 s direct, 12 ms | 12.2 s direct | 30.5 s relay |
| restricted : restricted | 4.3 s direct, 12 ms | 27.5 s direct, 12 ms | 14.2 s direct | 25.4 s relay |
| restricted : port-restr. | 4.2 s direct, 12 ms | 36.5 s 5% relayed, 12 ms | 26.2 s direct | 32.1 s relay |
| restricted : symmetric | 4.4 s direct, 12 ms | 25.6 s direct, 12 ms | 11.0 s direct | 28.3 s relay |
| restricted : random sym. | 4.6 s direct, 12 ms | 28.7 s direct, 12 ms | 18.7 s direct | 24.9 s relay |
| port-restr. : full cone | 4.4 s direct, 12 ms | 20.0 s direct, 22 ms | 22.4 s relay | 20.9 s relay |
| port-restr. : restricted | 4.5 s direct, 12 ms | 31.4 s direct, 22 ms | 23.6 s relay | 20.7 s relay |
| port-restr. : port-restr. | 4.6 s direct, 12 ms | 31.8 s 5% relayed, 22 ms | 13.5 s direct | 23.1 s relay |
| port-restr. : symmetric | 4.5 s direct, 12 ms | 111.4 s relay, 32 ms | 19.5 s relay | 20.7 s relay |
| port-restr. : random sym. | 4.6 s direct, 12 ms | 109.8 s relay, 32 ms | 24.4 s relay | 18.5 s relay |
| symmetric : full cone | 4.4 s direct, 12 ms | 18.3 s direct, 12 ms | 14.6 s direct | 27.6 s relay |
| symmetric : restricted | 4.3 s direct, 12 ms | 24.5 s direct, 12 ms | 12.3 s direct | 26.6 s relay |
| symmetric : port-restr. | 4.5 s direct, 12 ms | 111.8 s relay, 32 ms | 23.1 s relay | 22.2 s relay |
| symmetric : symmetric | no path | 117.0 s relay, 32 ms | 22.9 s relay | 22.1 s relay |
| symmetric : random sym. | no path | 110.4 s relay, 32 ms | 22.1 s relay | 28.6 s relay |
| random sym. : full cone | 4.4 s direct, 12 ms | 26.3 s direct, 12 ms | 18.6 s direct | 37.6 s relay |
| random sym. : restricted | 4.8 s direct, 12 ms | 32.2 s direct, 12 ms | 12.4 s direct | 29.8 s relay |
| random sym. : port-restr. | 4.6 s direct, 12 ms | 111.1 s relay, 32 ms | 24.5 s relay | 23.0 s relay |
| random sym. : symmetric | no path | 110.1 s relay, 32 ms | 21.2 s relay | 20.9 s relay |
| random sym. : random sym. | no path | 137.9 s relay, 32 ms | 22.4 s relay | 20.7 s relay |

- portal connects directly in all 21 pairs where at most one side is
  symmetric, in 4.2 to 4.8 s, at about 12 ms. It never relays: where both
  sides are symmetric and no router forwards a port, it stops and says why
  (exit 4), as designed. A forwarded port makes those pairs work too (see
  DESIGN.md).
- Symmetric or random symmetric ↔ port-restricted cone is where the others
  give up on a direct path. portal crosses it by predicting the next port
  of a sequential NAT, or with the birthday attack for a random one
  (DESIGN.md). tailcat relays it, taking 110 to 112 s for 1 GiB at 32 ms;
  croc and wormhole relay it too, in 18 to 25 s.
- With a port-restricted host, tailcat's forwarded port measured 22 ms
  although its transfer went direct. The forwarding is a separate session,
  most likely relayed for part of the requests.
- wormhole relays every pair, since neither side can accept a connection
  from outside.
- croc's first run failed at random in 6 of the 25 pairs. It succeeded on
  retry each time, and the table shows the retry.
## Without network limits

`make bench` runs the Go benchmarks. `BenchmarkThroughput` pushes the pipe
over loopback in-process, so it measures CPU cost.

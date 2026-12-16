<h1 align="center">
  <img src="assets/logo.svg" height="96" align="center"
       alt="A person passing through a blue portal and an orange one"
  >&nbsp;&nbsp;&nbsp;&nbsp;<code>portal</code>
</h1>

Direct peer-to-peer tunnels between two machines, anywhere, with **no relay**.
It either punches a direct path through the NATs/firewalls or it fails and says
why.

```
A$ echo 'Hello, World!' | portal
TICKET

B$ portal TICKET | cat
Hello, World!
```

A ticket is 56 lowercase base32 characters, i.e. 256 random bits plus a
checksum that catches typos immediately.

Whatever is piped into `portal` goes to the peer, and whatever the peer sends
comes out on stdout. The ticket goes to stderr, so stdout stays clean for
data. portal only moves bytes; buffering, rate limiting and compression are
left to other tools that do it well:

```
A$ ffmpeg ... -f mpegts - | mbuffer -m 64M | portal
<ticket>

B$ portal <ticket> | mbuffer -m 512M -P 80 | ffplay -
```

For anything sensitive, add `--confirm`. Both sides show a code derived from
the handshake, and data flows only if both people compare the codes (over
another channel) and answer `y`:

```
A$ echo 'Hello, World!' | portal --confirm
...
Peer at 203.0.113.7. Code: 4821 0937
Does the other side show the same code? [y/N]
```

## Install

Linux (including Android via Termux), macOS, the BSDs and Windows. Requires
Go 1.26+. Only Linux is tested end to end; the rest are compile-checked. On
Windows there is no `--fifo`: pipe the data in, or type it.

```
go install github.com/enriqueesanchz/portal@latest
```

## Usage

```
portal [flags]            create a ticket and wait for the peer
portal [flags] TICKET     connect to the peer that printed TICKET
```

| Flag | Meaning |
|------|---------|
| `-x, --expose [udp:]TARGET` | let the peer reach `TARGET` (`PORT` or `HOST:PORT`) |
| `-L, --local [udp:]LPORT:TARGET` | listen on `127.0.0.1:LPORT`, forward to the peer's `TARGET` |
| `--confirm` | both sides compare a code before data flows |
| `--fifo[=PATH]` | read the data to send from a FIFO |
| `--keylog FILE` | write TLS secrets (SSLKEYLOGFILE format) |
| `--stun LIST` | STUN servers, comma-separated (env `PORTAL_STUN`) |
| `--dht LIST` | DHT bootstrap nodes, comma-separated (env `PORTAL_DHT`) |
| `--port N` | local UDP port (default: random) |
| `--punch-timeout DURATION` | how long hole punching may take (default 20s) |
| `--no-portmap` | don't ask the router to forward a port (env `PORTAL_NO_PORTMAP=1`) |
| `--lanes N` | parallel connections, 1–16 (default 8, env `PORTAL_LANES`) |
| `-q, --quiet` | print only the ticket and errors |
| `-v, --verbose` | log protocol details |
| `--version` | print the version |

`--lanes` helps a lot on lossy links. The lower of the two sides' values is
used, so either side can turn it off with `--lanes 1`. See
[DESIGN.md](DESIGN.md#lanes-parallel-connections).

Progress goes to stderr. On a terminal it looks like this, with a spinner
while a step runs and a live rate during the transfer:

```
$ portal < video.mkv
✓ Public address 198.51.100.4:41234 · cone NAT

TICKET
On the other side, run: portal TICKET · valid 15 min, one use

✓ Published to the DHT  6.1s
✓ Peer found · behind a symmetric NAT  12.4s
✓ Direct path to 203.0.113.7:50123
✓ Peer connected from 203.0.113.7 · rtt 23 ms · post-quantum encrypted
✓ Sent 1.2 GB in 41.3s · 29.1 MB/s
```

When stderr is not a terminal, the same steps come as plain lines, and the
ticket always has a line to itself. Colours follow `NO_COLOR`.

Failures say why and exit with a distinct code:

| Code | Meaning | Example |
|------|---------|---------|
| 0 | success | |
| 1 | other error | `portal: peer unreachable: no packets for 30s` |
| 2 | bad usage | `portal: invalid forward "2222": want [udp:]LPORT:TARGET` |
| 3 | ticket problem | `portal: ticket already used: it leaked, make a new one` |
| 4 | no direct path | `portal: no direct path: both sides are behind symmetric NATs (…)` |
| 5 | authentication or confirmation failed | `portal: code confirmation failed: peer did not confirm the code` |
| 130 | interrupted | |


- A ticket is valid for 15 minutes.
- On stdin EOF, `portal` tells the peer it's done sending, keeps writing what
  the peer sends, and exits once both directions are done.
- `portal` never reads from a terminal: data is sent only from a pipe, a
  FIFO or a forwarded port. (On Windows, which has no `--fifo`, you type
  it instead.)

### FIFO mode
If both stdin and stdout are terminals and no `-x`/`-L` is given (or with
`--fifo` or `--fifo=PATH`), `portal` creates a FIFO and prints its path.
Anything written to it is sent.

```
A$ portal &
<ticket>
fifo: /run/user/1000/portal/7f3a.fifo

A$ echo 'Hello, World!' >> /run/user/1000/portal/7f3a.fifo
```

- Only your user can write to it (`0600`, in a `0700` directory).
- It stays open between writers until `kill %1` (or Ctrl+C in the
  foreground), which flushes, closes the tunnel and deletes the FIFO.
- Before the peer connects, writes fill the pipe buffer (64 KiB on Linux),
  then block.

### Forwarding ports
The peer can only reach what you expose.

```
A$ portal -x 22 -x udp:53
<ticket>

B$ portal <ticket> -L 2222:22 -L udp:5353:53
B$ ssh -p 2222 localhost
```

- `-x [udp:]TARGET` exposes a service. `-L [udp:]LPORT:TARGET` listens on
  `127.0.0.1:LPORT` and forwards to the peer's `TARGET` (`PORT` or
  `HOST:PORT`). TCP is the default.
- UDP stays UDP: unordered, never retransmitted. Datagrams of any size get
  through: those larger than the path takes at the moment are split and
  put back together, so SRT and MPEG-TS (1316 bytes) work from the first
  packet. See [BENCHMARK.md](BENCHMARK.md) for live streams.
- `-L` ports are opened before connecting: one that is taken fails before
  the ticket is used.

### Debugging
QUIC always encrypts. `--keylog FILE` writes the TLS secrets in the standard
SSLKEYLOGFILE format, so tools such as Wireshark can decrypt a capture. Treat
the file as a secret.

## Limits
- **Both sides behind symmetric NAT** (mobile, many CGNAT and corporate
  networks): no direct path is possible, so portal fails and says so.
- **Outbound UDP must work.** There is no TCP fallback.
- **The ticket is a secret.** Whoever has it can read your addresses from
  the DHT and connect in your peer's place. `--confirm` catches that, since
  their code won't match.
- Port forwarding and stdin/stdout only; no VPN mode.

## Composing with other tools

| You want                    | Use                                    |
|-----------------------------|----------------------------------------|
| absorb bursts, smooth video | `mbuffer -m 512M` (`-P 80` to prefill) |
| cap the send rate           | `pv -L 20m`                            |
| compress                    | `zstd` / `zstd -d`                     |
| send a directory            | `tar`                                  |

```
A$ tar c logs | zstd | pv -L 50m | portal
B$ portal <ticket> | zstd -d | tar x
```

- Backpressure is end to end: a slow consumer slows the remote producer.
- For live video and calls, forward UDP (RTP, SRT) instead of piping:
  retransmitting old packets only adds delay.
- Don't compress data that is already encrypted (ssh, TLS).

## Why not croc, iroh or Tailscale?
- **No relay, ever.** They fall back to a relay when a direct path fails.
  portal's data only travels directly between the two machines, and if that's
  impossible it tells you instead of routing through someone else's server.
- **Unix-style.** portal does one thing: it moves bytes over stdin/stdout,
  FIFOs and forwarded ports. Everything else comes from the tools you pipe it
  into.

## How it works
1. **STUN.** One UDP socket learns its public ip:port and NAT type from 2+
   STUN servers.
2. **DHT.** The ticket is 256 random bits. Both sides derive keys and a
   Mainline DHT slot from it, and exchange their encrypted candidate
   addresses (LAN, IPv6, public) through that slot. No data goes through the
   DHT.
3. **Probing.** Both sides probe all candidates at once with packets
   authenticated by the ticket, so strangers get no answer. The first path
   that works both ways wins. Symmetric NATs get a spray of predicted ports,
   or, for random ports, the birthday attack: hundreds of sockets on one
   side meet a random-port spray from the other.
4. **QUIC.** The tunnel runs over that same path: TLS 1.3, then both sides
   prove they know the ticket.

## Security
- **Key exchange:** TLS 1.3 offering only SecP384r1MLKEM1024 (P-384 +
  ML-KEM-1024, RFC 10024), safe unless *both* parts are broken.
- **Ticket authentication:** certificates are throwaway and unverified.
  Instead, each side sends an HMAC keyed from the ticket over a value
  exported from the TLS session. A man in the middle has a different session,
  so the MAC fails.
- **One attempt per ticket.** The first connection attempt burns it, even if
  it fails. Strangers can't burn it, since they get no answer to probes. If
  yours was burned, the real peer sees "ticket already used": it leaked, so
  make a new one.
- **`--confirm`** catches someone who used a leaked ticket: their session
  gives a different code. If either side passes it, both must confirm, since
  a leaked ticket can be used to impersonate either side. A side with no
  terminal aborts with "peer requires --confirm".
- Without `--confirm`, the first peer to complete the handshake gets the
  data.

## Development

Everything runs in Docker; nothing is installed on the host.

```
make build    # ./portal (cross: make build GOOS=android GOARCH=arm64)
make test     # unit and integration tests
make lint     # golangci-lint, shellcheck, go mod tidy
make check    # lint and test: what CI runs besides e2e
make bench    # in-process throughput benchmark
make fuzz     # every fuzz target in turn (FUZZTIME=30s each)
make e2e      # real binaries across emulated NATs (docker compose)
make perf     # portal vs plain TCP, with emulated latency and loss
make compare  # portal vs similar tools (see BENCHMARK.md)
make report   # draw the benchmark results as an HTML page
```

Git hooks run with [prek](https://github.com/j178/prek): `prek install
--hook-type pre-commit --hook-type pre-push` once, and commits get linted
and pushes tested. CI (`.github/workflows/ci.yml`) runs the same make
targets, plus cross-builds and the e2e suite.

Design decisions are documented in [DESIGN.md](DESIGN.md), and benchmark
results in [BENCHMARK.md](BENCHMARK.md).

## License

[Apache-2.0](LICENSE)

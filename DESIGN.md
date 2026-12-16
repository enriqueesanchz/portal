# Design

Why portal is built the way it is. The README covers what it does.

## Layout

```
main.go                 entry point (so `go install …/portal@latest` works)
cmd/portal-infra        STUN servers + DHT node for isolated networks (e2e)
cmd/portal-stream       constant-bitrate stream sender/receiver (e2e, bench)
internal/ticket         256-bit secret, checksum, HKDF key derivation
internal/bencode        the bencode subset the DHT needs
internal/dht            KRPC, iterative lookups, BEP 44 client, storing node
internal/stun           STUN Binding codec and server
internal/punch          shared socket, NAT discovery, probing, traversal strategies
internal/portmap        asking the router to forward a port: PCP, NAT-PMP, UPnP
internal/rendezvous     encrypted candidate records in DHT slots
internal/connect        Host/Join: STUN → DHT → punching → QUIC → auth
internal/tunnel         data plane: pipe, TCP and UDP forwarding
internal/cli            flags, FIFO mode, terminal prompt, exit codes
test/e2e                docker compose topology with NAT routers
test/bench              portal next to similar tools on shaped links
docker                  the dev container every make target runs in
```

Dependencies flow downwards: `cli → connect → rendezvous → punch → stun,
ticket`, plus `connect → portmap`. `cli` hands `connect` the DHT client as
the rendezvous store; `tunnel` only needs the QUIC connection. The only
third-party code is quic-go and its `golang.org/x` modules; all
cryptography comes from the standard library.

## One socket for everything

A NAT mapping belongs to a socket, so STUN, probes and QUIC share one
`net.UDPConn`, owned by a `quic.Transport`. quic-go hands back non-QUIC
packets (`ReadNonQUICPacket`), which `punch.Socket` splits into STUN
responses (magic cookie) and probes (first byte `0x2A`). The DHT has its
own socket, so its replies never compete with probes. The birthday attack
is the one exception: its path ends on another socket, which takes over.

## Tickets and keys

A ticket is 32 random bytes plus a 3-byte checksum, as 56 lowercase base32
characters (double-click selects it whole). The checksum turns a typo into
an instant error instead of a 45 s "not found". Every key is derived with
HKDF-SHA256 under its own label:

| label                     | use                                          |
|---------------------------|----------------------------------------------|
| `dht-slot/host`, `/join`  | Ed25519 seeds: who may write each DHT slot   |
| `record`                  | AES-256-GCM key for the records in the slots |
| `probe`                   | HMAC key for hole-punching probes            |
| `auth`                    | HMAC key for the post-handshake proof        |

Every message is bound to a role (host or join), so none can be reflected
back at its sender.

## Rendezvous through the Mainline DHT

Each role owns one BEP 44 mutable slot. Its record (NAT kind, port delta,
public mapping, forwarded port, LAN addresses, creation time, "burned"
flag) is AES-GCM encrypted with the role as associated data, so the DHT
only stores ciphertext and a record can't be replayed into the other slot.
Sequence numbers are microsecond timestamps, so the burned marker always
wins.

The client is home-grown (a few hundred lines, `get`/`put` only, read-only
per BEP 43) because generic libraries are built for slow, thorough lookups:

* **Cheap polling.** Each side polls the other's slot every 250 ms. After
  one full lookup the client keeps the k closest nodes and their tokens and
  asks 3 of them per poll, rotating, so no node sees more than libtorrent's
  limit of 5 queries a second. A full walk reruns every 5 s.
* **Bounded lookups.** About two thirds of public nodes never answer.
  Lookups run 8 queries in parallel (1 s timeout, 8 s budget), and a query
  silent for 400 ms gives up its slot, though a late answer still counts.
  Until some node has answered, slow queries are waited for, so lookups
  still work over a high-RTT path.
* **Early `Put`, first-copy `Get`.** A `Put` stores on the closest nodes
  found after 1.5 s and again on the confirmed set at the end; a `Get`
  returns the first valid copy (~1 s instead of 3–5 s). A stale copy only
  matters for the burned flag, and the host enforces that itself by
  answering probes with `burned`.
* **`Prepare`.** The joiner starts the lookup for its own slot at launch,
  alongside STUN, so publishing later takes one round trip.
* **Writes are resent, lookups aren't.** A `put` is resent every 250 ms
  within its timeout, so one lost packet can't lose a write to a single
  private node. Lookups ask other nodes instead.

Nothing waits on the DHT that doesn't have to: the host prints the ticket
before publishing, and the joiner probes while its own record is being
published. `--punch-timeout` counts from that publish. On the public DHT
the ticket appears in ~0.1 s and a joiner connects in ~1 s once the host's
record is up.

Left out on purpose: a routing table cached between runs (saves ~0.2 s;
worth it only if the bootstrap servers ever become unreachable), longer
timeouts (no measured benefit), Sybil-resistant IP filtering (records are
signed and encrypted: an attacker can hide one, not forge it), and the
IPv6 DHT. Lookups drop loopback contacts unless the sender is on loopback,
so a malicious node can't aim us at local services.

`dht.Node` is a minimal storing node for the e2e tests and private
deployments (`--dht`), not for the public DHT.

## NAT discovery

`Socket.Discover` asks the STUN servers at once, their first requests
leaving in order (a sequential NAT allocates ports in that order), and
classifies the mapping: mapped address is local → `Open`; same mapping
for every server → `Cone`; different ports with every step within ±64 →
`Symmetric` (sequential, predictable); otherwise `SymmetricRandom`. A random NAT
passes one step with probability ~0.2%, and taking it for sequential costs
the birthday attack, so the default uses three servers: two steps make
that ~4 in a million. Filtering isn't
measured: that needs rare RFC 5780 servers, and probing copes with every
filtering type.

Without an IPv4 route, `Discover` looks up `ipv4only.arpa` (RFC 7050). If
DNS64 answers, the network has NAT64, and STUN servers and the peer's IPv4
candidates are addressed through its prefix (RFC 6052).

## Port forwarding by the router

While STUN runs, `portmap.Map` asks the router to forward a public UDP port
to the shared socket. A forwarded port accepts any sender, which solves the
one pair hole punching can't: symmetric ↔ symmetric.

* PCP and NAT-PMP (port 5351 on the gateway, PCP first) run alongside a
  UPnP search; UPnP is used only if neither mapped, so there is at most one
  mapping. A router without any costs about a second, and only publishing
  and a symmetric joiner's feasibility check wait for it.
* The gateway comes from the routing table; where it can't be read
  (Windows, Android), the `.1` of each private /24 is tried. UPnP replies
  are LAN input: URLs must point at the device that answered, and sizes are
  limited.
* Behind double NAT the router's public address differs from STUN's, so the
  forward is useless and removed.
* Mappings last 5 minutes, are renewed at half their lifetime, and are
  removed on exit.
* With a forward on either side, nothing is sprayed: a spray probe to the
  port the peer's NAT opened towards our forward would create a conflicting
  conntrack entry on our NAT.

`--no-portmap` (or `PORTAL_NO_PORTMAP=1`) turns it off.

## Hole punching

Both sides probe every candidate of the other at once: LAN addresses, the
public mapping, and peer-reflexive addresses (any address an authenticated
ping arrives from is pinged back, which is how a cone side learns the port
a symmetric NAT chose). On top, from the two NAT kinds alone, `punch.Choose`
adds one step, so both sides pick matching halves without talking:

* sequential symmetric peer: spray the 512 ports after its last mapping,
  once a second at ≤2000 packets/s (other flows consume ports too, so the
  whole window is covered);
* random symmetric facing a cone: the birthday attack;
* symmetric on both sides, no forward: fail at once (`Feasible`) with no
  path. The joiner still publishes its record so the host learns why.

### The birthday attack

A random symmetric NAT facing a port-restricted cone means guessing one
port in 64k on each side. Instead, the symmetric side opens 256 extra
sockets and pings the cone's public address from each, once a second, so
its NAT holds 256 random ports open towards it. The cone side pings every
port of the symmetric side's IP in random order at 2000 packets/s; each
ping lands with probability 256/64512, so missing them all is 0.03% after
2000 pings, about a second. The first socket hit answers and the path is
validated as usual.

That socket then replaces the shared one: it gets its own
`quic.Transport` (`Socket.adopt`), the other 255 close, and the host
listens on it before answering the probe so the joiner's handshake finds a
listener. Either half alone is harmless, so a peer that guesses the other's
NAT differently only wastes packets.

### Probe authentication

A probe is 36 bytes: magic, version, type, role, a 16-byte txid and a
truncated HMAC under the probe key; strangers get no reply. The txid is
`nonce ‖ HMAC(local secret, nonce ‖ destination)[:8]` and pongs echo it, so
a pong validates exactly the address the ping went to, with no state. A
path is validated once a ping to an address got a pong back from it.

## One attempt per ticket

The host is the QUIC server. `GetConfigForClient` admits only the first
attempt from a validated address (waiting up to 1 s for its pong). That
attempt burns the ticket whether or not it authenticates: the host then
answers pings with `burned` and republishes its record as burned, so a late
joiner reports "ticket already used" instead of timing out. If the admitted
handshake never completes, the host fails after 30 s.

## QUIC and authentication

* TLS 1.3 with only `SecP384r1MLKEM1024`; throwaway Ed25519 certificates,
  never verified.
* Each side sends `HMAC(auth key, "PRTL" ‖ role ‖ flags ‖ exporter)`, where
  the exporter is unique to the TLS session (RFC 5705): a man in the middle
  holds two sessions and can neither forward nor forge it. `flags` carries
  `--confirm` and the lane count, so neither can be stripped.
* `--confirm` derives 8 digits from the exporter. If either side asked,
  both must confirm; a side with no terminal makes both abort.

Tuning: 32 MiB stream and 64 MiB connection windows (~2.5 Gbit/s at
100 ms), 8 MiB socket buffers, 5 s keep-alives (NATs time out UDP after
~30 s), 30 s idle timeout, datagrams on. The first packets are 1200 bytes,
not quic-go's 1280, so the handshake fits a 1280-byte MTU path; path MTU
discovery raises the size later.

## Data plane

* **Control stream** (opened by the joiner, used for auth first): frames
  `type(1) len(2) payload`.
* **Pipe**: striped over unidirectional streams (see Lanes), copied with
  256 KiB pooled buffers.
* **Clean shutdown.** `CONNECTION_CLOSE` discards unacknowledged data, so a
  side closes only when it sent its FIN, read the peer's, and the peer said
  `done` (it read all our data). Each side acknowledges the peer's `done`
  and closes once its own is acknowledged (3 s at most), so a close never
  loses the last `done`.
* **`| head`**: a broken stdout closes that side with "output closed" and
  exit 0; the sender fails, as in a local pipeline. A failing input resets
  the stripes, so the receiver never takes a partial stream for a whole one.
* **TCP forwards**: one stream per connection; half-closes map to FIN,
  errors to resets. The peer checks each target against its `-x` list.
* **UDP forwards**: QUIC datagrams carrying `uvarint(flow id << 1) ‖
  payload`; the target is announced once on the control stream (up to 16
  early datagrams are queued). Host flows are odd, joiner flows even. Flows
  expire after 2 minutes idle; the side that reaches the target says so,
  and the other re-announces on its next datagram.

  A datagram must fit one QUIC packet (~1.2 KB until path MTU discovery
  raises it, which may take seconds or never happen on VPNs and NAT64).
  Larger ones (1316-byte SRT/MPEG-TS, big DNS or game packets) are split
  into `uvarint(flow id << 1 | 1) ‖ message(2) ‖ index ‖ count ‖ part`. The
  receiver keeps at most 64 incomplete datagrams for 2 s; a lost part loses
  the datagram, as with IP fragmentation. Message numbers are extended to
  64 bits on receipt, so wrap-around never joins parts of different
  datagrams. A bigger initial packet size instead would break the handshake
  on small-MTU paths.

## Lanes: parallel connections

quic-go only has NewReno, which cuts its window to 70% on every loss and
grows it by one packet per round trip, so one connection crawls on a long
path with a little loss. Throughput under loss grows about linearly with the
number of independent controllers, so the joiner opens up to `--lanes`
(default 4, max 16) QUIC connections from the same socket to the same
punched address. They need no new punching: same 5-tuple, different
connection IDs.

* **Negotiation**: the top 4 bits of the auth `flags` byte carry each
  side's `--lanes` − 1; the smaller wins.
* **Authentication**: each lane sends `HMAC(laneKey, "LANE" ‖ role ‖ 0 ‖
  lane exporter)` with `laneKey = HMAC(auth key, "portal/v1/lanes" ‖ main
  exporter)`, tying it to the live session, not just the ticket. The host
  admits lanes only from the main connection's address, after it
  authenticated, and no more than agreed.
* **Striping**: one stream per lane and direction, frames `seq(8) len(4)
  data` of up to 128 KiB. Senders take the next chunk from shared input,
  so faster lanes take more; data starts on the main connection at once and
  lanes join as they come up. Every stream ends with an end frame (`seq` =
  chunk count), so the receiver needn't know how many there are. The
  receiver reorders within 256 chunks; that can't deadlock, because the
  missing chunk is always at the head of some unblocked lane.
* **Forwarded TCP** connections go round robin over lanes; UDP and the
  control stream stay on the main connection.
* **Failure**: a lane dying mid-transfer aborts the transfer instead of
  hanging.

Trade-off: lanes take more of a shared bottleneck than one connection
would; eight Reno lanes take about what two CUBIC TCP flows do. On the
bench's Wi-Fi profile 4 lanes are as fast as 8 and 1 lane is a third
slower, so the default is 4. `--lanes 1` turns them off.

## CLI details

* `flag` stops at the first positional argument, so parsing resumes after
  the ticket (`portal TICKET -L 2222:22`).
* `--fifo[=PATH]` opens the FIFO `O_RDWR` (never EOF between writers) and
  non-blocking (deadlines work); until the peer connects, the pipe buffer
  holds 64 KiB.
* **Ctrl+C flushes**: input switches to drain mode and reports EOF after
  50 ms of silence. A second Ctrl+C exits at once (130). At the `--confirm`
  prompt, Ctrl+C aborts.
* `-L` ports are bound before connecting, so a taken port fails before the
  ticket is used.
* **Platforms**: only terminal detection, the prompt, FIFOs and
  non-blocking stdin are OS-specific (`internal/cli/io_*.go`). Windows has
  no `--fifo`: its named pipes can't be appended to with `>>`. E2E runs on
  Linux; other targets are cross-compiled and vetted.
* **Progress**: `connect` emits typed events and knows nothing about
  terminals. The CLI draws steps in progress on one redrawn line and
  finished ones as `✓` lines, showing only what helps someone act (address
  and NAT type, what we wait for, the peer, totals and rate); details are
  behind `-v`. The live line is removed before the first received byte
  reaches the terminal. Off a terminal, only finished steps are printed,
  and the ticket always has its own line.
* Exit codes: 0 ok, 1 error, 2 usage, 3 ticket (invalid, expired, unknown,
  used), 4 no direct path or UDP blocked, 5 authentication or confirmation,
  130 interrupted.

## Testing

* **Static checks** (`make lint`): golangci-lint (`.golangci.yml`),
  shellcheck and `go mod tidy -diff`. prek runs them on commit and the
  tests on push; CI runs everything in the same dev container.
* **Unit tests** cover what is easy to get subtly wrong: bencode, STUN,
  record encryption, NAT classification, the strategy for every NAT pair,
  the birthday attack over loopback, probe authentication, and DHT put/get
  with stale, forged and slow nodes.
* **Fuzzing** (`make fuzz [FUZZTIME=1m]`) covers every parser of network or
  user input, each with a property beyond not panicking; `go test` replays
  the seeds. UDP fragmentation also has a randomized test (`PORTAL_SEED`
  replays a run).
* **Integration tests** (`internal/tunnel`) run both sides in-process with
  real STUN and QUIC and an in-memory store.
* **E2E** (`make e2e`) runs the real binary in Docker behind nftables NAT
  routers (`test/e2e/nat.sh`):

  | kind              | mapping                           | filtering                    |
  |-------------------|-----------------------------------|------------------------------|
  | full-cone         | SNAT (Linux preserves the port)   | DNAT all UDP to the peer     |
  | restricted-cone   | same                              | dynamic set of contacted IPs |
  | port-restricted   | same                              | conntrack                    |
  | symmetric         | `numgen inc` → next port per flow | conntrack                    |
  | symmetric-random  | `snat … random`                   | conntrack                    |
  | blocked           | —                                 | drop UDP                     |

  It covers the ordered 5×5 matrix, open and same-LAN peers, blocked UDP,
  TCP forwarding, a fragmented UDP stream, ticket reuse and router port
  forwarding.
* **Benchmarks** (`make compare`, `make report`): see
  [BENCHMARK.md](BENCHMARK.md).
* `go test -tags realdht ./internal/dht` exercises the public DHT.

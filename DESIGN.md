# Design

This document explains *why* portal is built the way it is. The README
covers *what* it does.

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
ticket`, with `connect` also using `portmap`. `cli` hands `connect` the DHT
client (`dht`) as the rendezvous store, and `tunnel` needs nothing but the
QUIC connection that `connect` returns. The only third-party code is quic-go
and its `golang.org/x` modules; cryptography, HKDF, Ed25519 and the hybrid
key exchange come from the standard library.

## One socket for everything

A NAT mapping belongs to a *socket*. The public address STUN discovers and
the holes the probes open are only useful if QUIC later sends from that very
socket. So STUN, probes and QUIC share one `net.UDPConn`, owned by a
`quic.Transport`. quic-go hands back every packet whose first two bits are
zero (`ReadNonQUICPacket`); `punch.Socket` demultiplexes those into STUN
responses (magic cookie) and probes (first byte `0x2A`).

The DHT uses a *separate* socket: its traffic has nothing to do with the
path, and keeping it apart means DHT replies never compete with probes.
The birthday attack (see Hole punching) is the one exception on the path:
it ends on another socket, which then takes the shared socket's role.

## Tickets and keys

A ticket is 32 random bytes plus a 3-byte checksum, encoded as 56 lowercase
base32 characters (no padding, double-click selects it whole). The checksum
turns a typo into an instant error instead of a 45-second "not found".

Everything else is derived with HKDF-SHA256 and a distinct label, so no key
is used for two purposes:

| label                     | use                                          |
|---------------------------|----------------------------------------------|
| `dht-slot/host`, `/join`  | Ed25519 seeds: who may write each DHT slot    |
| `record`                  | AES-256-GCM key for the records in the slots |
| `probe`                   | HMAC key for hole-punching probes            |
| `auth`                    | HMAC key for the post-handshake proof        |

Every message is also bound to a *role* (host or join), so one side's
messages can never be reflected back at it.

## Rendezvous through the Mainline DHT

Each role owns one BEP 44 mutable slot. The record (NAT kind, port delta,
public mapping, forwarded port, LAN addresses, ticket creation time,
"burned" flag) is
AES-GCM encrypted with the role name as associated data, so the DHT stores
only ciphertext and a record can't be replayed into the other slot. The
sequence number is a microsecond timestamp, so later records (the burned
marker) always win.

Why a home-grown DHT client instead of a library: portal only needs
`get`/`put` of mutable items, read-only (BEP 43). The client is a few
hundred lines, has no dependencies, and does what generic libraries don't:

* **Cheap polling.** Each side polls the other's slot every 250 ms, since
  the host can't connect before it sees the joiner's record. After one full
  lookup (~100 packets, 3–5 s on the real DHT) the client remembers the k
  closest nodes and their write tokens, and later `Get`s ask 3 of those at a
  time, a different 3 each time (3 packets). So each node sees one or two
  queries a second, below the 5 per second at which libtorrent blocks an IP.
  A full walk runs every 5 s in case the set moved. The burned marker reuses
  the cached tokens too.
* **Bounded lookups.** Many public nodes never answer: about two thirds of
  those a lookup contacts, measured on the public DHT. Lookups run 8
  queries in parallel with a 1 s timeout and a total budget of 8 s. A query
  still unanswered after 400 ms gives up its slot (and its place among the
  closest nodes) to the next one, but its answer still counts if it comes
  while the lookup runs. Holding a slot for every silent node made a full
  lookup take 6–8 s. Now it takes 3–5 s. Until some node has answered,
  the lookup does wait for slow queries: on a path with an RTT above
  400 ms, as to a private node far away, every query is slow.
* **`Put` stores early.** After 1.5 s, the lookup is already near the
  target and spends the rest confirming the k closest. A `Put` stores on
  the closest nodes found by then, and stores again on the confirmed set at
  the end. A getter walks towards the same target and finds the early copy,
  so a joiner started right after the ticket appears connects in 2–5 s
  instead of waiting for the whole publish.
* **`Get` returns the first valid item.** It doesn't wait for every close
  node to answer, which would mean waiting out those timeouts. The first
  copy shows up within ~1 s, while the full lookup takes 3–5 s. The copy may
  be stale, and the only update that matters is the burned marker. The host
  enforces burning itself, by answering probes with `burned`, so a joiner
  holding a stale record still gets "ticket already used".
* **`Prepare` before `Put`.** Finding where an item goes is the slow part of
  a `Put` and doesn't need the value. The joiner starts it for its own slot
  at launch, alongside the host lookup and STUN. `Prepare` returns after
  1.5 s with the closest nodes found by then (sooner if the lookup ends),
  so publishing takes one round trip.
  The lookup goes on in the background and stores the item again on the
  confirmed closest nodes. Measured on the public DHT, a host that needs
  the joiner's record learns it ~2 s after the joiner starts, instead of
  ~5 s.
* **Writes are resent, lookups aren't.** A `put` unanswered after 250 ms
  is sent again (same transaction, idempotent), up to the 1 s query
  timeout: with a single node, as in a private deployment, one lost packet
  would lose the write. Lookups ask other nodes instead, and two thirds of
  public nodes never answer: resending to them would only add traffic.

Nothing waits on the DHT that doesn't have to. The host prints the ticket
before publishing its record: the joiner polls for up to 45 s, and passing a
ticket on takes longer than publishing. The joiner probes while its own
record is being published. The host needs that record only when its NAT
must send first, and the connection usually comes before it lands. The
`--punch-timeout` window still counts from when that record is published,
so a host that needs it gets the full window.
Measured on the public DHT, the ticket appears in ~0.1 s, and a joiner
connects in ~1 s once the host's record is up. Both used to take 5–9 s and
12–17 s.

Compared with libtorrent, which most torrent clients use, these lookups
are already at least as aggressive. Ideas considered and left out:

* **Remembering good nodes between runs.** Torrent clients keep a routing
  table on disk, so each lookup starts near its target. Every portal run
  starts from the bootstrap servers. A cache would save maybe 0.1–0.3 s of
  the ~1 s it takes to find a copy. Its real value is resilience: portal
  can't reach the DHT if all bootstrap servers are down or blocked. Worth
  adding if that ever happens, at the cost of a state file in the user's
  cache directory.
* **A longer full timeout.** libtorrent waits 15 s and we wait 1 s. Slow
  queries no longer hold a slot, so waiting longer would cost nothing, but
  no benefit has been measured.
* **Ignoring nodes from nearby IP ranges** (libtorrent's
  `dht_restrict_search_ips`) hardens against Sybil attacks. Records are
  encrypted and signed, so an attacker can at most hide a record, not
  forge one.
* **IPv6 DHT (BEP 32).** It only matters on networks without IPv4.

`dht.Node` is a minimal storing node. It exists for the e2e tests and for
private deployments (`--dht`), not to join the public DHT.

Lookups drop loopback contacts unless the node that sent them is itself on
loopback (tests): otherwise a malicious node could make us send packets to
our own local services.

## NAT discovery

`Socket.Discover` queries the STUN servers **sequentially** (order matters)
and classifies the *mapping* behaviour:

* mapped address equals a local address → `Open`
* the same mapping for every server → `Cone` (endpoint-independent)
* different ports, and the last step is within ±64 → `Symmetric`
  (sequential allocation, predictable)
* different ports otherwise → `SymmetricRandom`

*Filtering* behaviour is not measured. That needs RFC 5780 servers, which
are rare, and probing handles every filtering type anyway.

### IPv6-only networks (NAT64)

Without an IPv4 route, `Discover` asks DNS for `ipv4only.arpa` (RFC 7050).
If DNS64 synthesizes an AAAA record for it, the network has NAT64 and the
record reveals its /96 prefix. STUN servers and every IPv4 candidate of the
peer (spray included) are then addressed as prefix+IPv4 (RFC 6052). The
mapped address STUN reports is the NAT64's public IPv4 one, which the peer
reaches like any NAT's. Phones usually translate on their own (464XLAT), so
this matters most for laptops on IPv6-only Wi-Fi.

## Port forwarding by the router

While STUN runs, `portmap.Map` asks the router to forward a public UDP port
to the shared socket. A forwarded port takes packets from any address and
port, so it turns either side into the easiest NAT there is, and makes
the one pair hole punching alone can't solve work: symmetric ↔ symmetric.

* **Protocols.** PCP (RFC 6887) and NAT-PMP (RFC 6886) share port 5351 on
  the default gateway; PCP goes first, and a NAT-PMP-only router answers
  "unsupported version", which switches to NAT-PMP. In parallel, SSDP
  searches for a UPnP Internet Gateway Device; UPnP is used only if neither
  of the others made a mapping, so there is never more than one. A router
  without any of them costs about a second (an ICMP "port unreachable"
  ends PCP at once). Only two things wait for the answer: publishing our
  record, which also waits for the DHT, and a symmetric joiner deciding
  whether a path is possible at all.
* **The gateway** comes from the routing table (`/proc/net/route`, or the
  routing socket on the BSDs and macOS). Where it can't be read (Windows,
  Android), the `.1` of each private /24 we are on is tried.
* **UPnP is LAN input**, so the description and control URLs must point at
  the device that answered the search (no redirects, no proxy), and
  responses are size-limited. Routers that only take permanent mappings
  get one; one whose port is taken gets a random one.
* **Double NAT.** The router's public address must equal the one STUN sees.
  Behind a carrier's NAT it doesn't, the forward is useless, and it is
  removed: only the outermost NAT matters.
* **Lifetime.** Mappings ask for 5 minutes and are renewed at half of what
  the router grants, so one left behind by a crash soon expires. Closing
  the session removes it (waiting at most 1 s).
* **The record** carries the forwarded address in a field of its own, so
  the peer knows the pair is feasible, and in the candidate list.
* **No spray with a forward.** If either side knows of a forwarded port,
  the port spray and the birthday attack are skipped. Our spray probe to
  the exact port the peer's NAT opened towards our forwarded port would
  create a regular outbound flow on our NAT first, and the peer's inbound
  packet to the forward would then clash with it in conntrack and be
  dropped. A joiner behind a cone NAT doesn't wait for its router's answer
  before probing, so it decides as if it had no forward; the host sees the
  forward in its record and doesn't spray.

`--no-portmap` (or `PORTAL_NO_PORTMAP=1`) turns this off. The e2e suite
runs miniupnpd on the NAT routers (`run.sh portmap`), over PCP and over
UPnP only.

## Hole punching

Both sides probe every candidate of the other at once:

* the peer's LAN addresses and public mapping;
* **peer-reflexive** candidates: any address an authenticated ping arrives
  from is added and pinged back. That is how a cone side learns the port a
  symmetric NAT really chose;
* for a sequential symmetric peer, a **spray** of the 512 ports after its
  last observed mapping, swept once a second at ≤2000 packets/s. Other flows
  from the peer's network consume ports too, so the whole window is covered,
  not just multiples of the measured delta;
* for a random symmetric peer facing our cone NAT, the **birthday
  attack** (below).

`punch.Choose` picks the extra step from the two NAT kinds and forwarded
ports alone, so both sides pick matching halves without talking. It is the
one place that encodes which pairs need what, `Feasible` included, and a
table test covers every pair.

### The birthday attack

A random symmetric NAT facing a port-restricted cone defeats everything
above. The symmetric ("hard") side's NAT picks a new random port for each
destination, and the cone ("easy") side's NAT only lets in packets from
addresses it has sent to, so each side would have to guess one port in
64k. The way out is to have many guesses meet, as in the birthday
paradox:

* The hard side opens 256 extra sockets and pings the easy side's public
  address from each, once a second. Its NAT opens 256 random ports, each
  taking packets from that address. The easy side's NAT drops the pings;
  they only open the ports.
* The easy side pings the hard side's public IP on every port from 1024
  up, in random order, at 2000 packets/s. Each ping opens its own NAT
  towards that port, and lands on one of the 256 with probability
  256/64512. Missing them all takes (1 − 256/64512)ⁿ: 2% after 1000
  pings, 0.03% after 2000, about a second.
* The socket hit first answers. The easy side's NAT lets the pong in,
  since it has just pinged that address, and the hard side pings back
  from the same socket: the path is validated both ways as usual.

That path starts from the winning socket, not the shared one, so "one
socket for everything" bends here. The winner's reader hands it to a new
`quic.Transport` (`Socket.adopt`), with a probe handler of its own, and the
other 255 sockets close. The prober reports which socket a path is on
(`Event.Sock`). A joiner dials from it, and a host starts listening on it
before answering the probe that reached it, so the joiner's handshake,
which follows the pong, finds a listener.

Both sides decide alone, from the two NAT kinds in the records: the
random symmetric side opens sockets if the other side is a cone, and the
cone side sprays a random symmetric peer. Either half alone is harmless,
so a peer that guesses differently (a cone joiner doesn't wait to learn
whether its router forwards a port) only wastes packets.

### Probe authentication

A probe is 36 bytes: magic, version, type, role, a 16-byte txid, and a
truncated HMAC over the header with the probe key. Strangers without the
ticket get no reply at all.

The txid is `nonce ‖ HMAC(local secret, nonce ‖ destination)[:8]`. A pong
echoes it, so a pong validates only the exact address the ping went to,
with no per-ping state. A pong captured and replayed from another address is
ignored. A path is **validated** once our ping got a pong back from the same
address: it works both ways.

### Feasibility

When both sides are symmetric and neither router forwards a port, no
candidate can work without a relay. `punch.Feasible` rejects that
immediately, on both sides (the joiner still publishes its record before
giving up, so the host learns why).

That includes sequential ↔ random symmetric: the birthday attack needs one
side with a stable address for the other's pings to aim at. Every other
pair is tried.

## One attempt per ticket

The host is the QUIC server. `quic.Config.GetConfigForClient` admits a
connection attempt only if its source address passed probe validation
(waiting up to 1 s for that pong to arrive), and only the first such
attempt. That attempt **burns** the ticket, whether or not it then
authenticates. The host then:

* answers further pings with `burned` (authenticated, echoing the txid),
* republishes its record with the burned flag,

so a legitimate joiner arriving late reports "ticket already used" instead
of timing out. Strangers can't burn a ticket, because they can't get
validated. If the admitted handshake never completes (the peer gave up, or
the path drops large packets), nobody else can connect, so the host fails
after 30 s instead of waiting for the ticket to expire.

## QUIC and authentication

* TLS 1.3 offering only `SecP384r1MLKEM1024` (Go 1.26). Certificates are
  throwaway Ed25519 and never verified.
* Each side sends `HMAC(auth key, "PRTL" ‖ role ‖ flags ‖ exporter)`, where
  `exporter` is TLS keying material unique to this session (RFC 5705). A man
  in the middle holds two sessions with different exporters, so it can
  neither forward the MAC nor compute one without the ticket. `flags`
  carries the `--confirm` request, so it can't be stripped.
* `--confirm` derives 8 digits from the exporter. If *either* side asked,
  *both* must confirm (a leaked ticket lets an attacker impersonate either
  side). A side with no terminal sends "no terminal" and both abort.

Tuning: 32 MiB stream and 64 MiB connection windows (enough for ~2.5 Gbit/s
at 100 ms RTT), 8 MiB socket buffers, 5 s keep-alives (well under typical
30 s NAT UDP timeouts), 30 s idle timeout, datagrams enabled. The first
packets are 1200 bytes, QUIC's minimum, rather than quic-go's 1280: those
make 1308-byte IPv4 packets, which a path with IPv6's guaranteed 1280-byte
MTU (tunnels, mobile networks) drops, so no handshake could complete there.
Path MTU discovery raises the size from there.

## Data plane

* **Control stream** (opened by the joiner, used for auth first): framed
  messages `type(1) len(2) payload`.
* **Pipe**: striped over unidirectional streams (see Lanes). Copies use 256
  KiB pooled buffers; `ReadFrom`/`WriteTo` are hidden so `io.Copy` doesn't
  fall back to its 32 KiB path.
* **Shutting down cleanly** is subtle: `CONNECTION_CLOSE` discards
  unacknowledged data. So a side closes the connection only when (1) it
  finished sending (FIN), (2) it read the peer's FIN, and (3) the peer sent
  `done` on the control stream, meaning it read all of our data. A close
  with code 0 from the peer is therefore always a success. Our own `done`
  may still be in flight, though, in the same packet as our close: if that
  one is lost, the peer never learns it finished and fails after its idle
  timeout. So each side acknowledges the peer's `done`, and closes once
  its own is acknowledged (3 s at most); a side that has everything treats
  any end of the connection as success.
* **`| head`**: if stdout breaks, that side closes with "output closed" and
  exits 0, and the producer side fails, as in a local pipeline.
* **Input errors**: if reading the input fails (other than its end), the
  sender resets its stripes instead of sending end frames, closes the
  connection, and both sides fail: the receiver must not take what it got
  for the whole stream.
* **TCP forwards**: one stream per connection, header `type ‖ len ‖
  target`. Half-closes map to FIN, errors map to stream resets and TCP RST.
  The peer checks the target against its `-x` list.
* **UDP forwards**: QUIC datagrams carrying `uvarint(flow id << 1) ‖
  payload`. The flow's target is announced once on the control stream;
  datagrams that overtake the announcement are queued (up to 16). Flow ids
  are odd for the host and even for the joiner, so neither side needs to
  coordinate. Flows expire after 2 minutes idle. Each side expires them on
  its own clock, so the side that reaches the target tells the other
  (`ctlUDPClosed`), whose next datagram then announces the flow again.

  A QUIC datagram must fit in one packet: ~1.2 KB until DPLPMTUD raises it
  to ~1.4 KB. That takes ~30 ms on a short path but seconds at 200 ms RTT or
  with loss, and never happens on a path with a smaller MTU (VPNs, NAT64). A
  larger datagram (SRT and MPEG-TS use 1316 bytes; DNS and games can go to
  several KB) is split into fragments: `uvarint(flow id << 1 | 1) ‖ message
  (2 bytes) ‖ index ‖ count ‖ part`, sized to what QUIC accepts right then.
  The receiver delivers it once every part is in, and keeps at most 64
  incomplete ones, 2 s each: a lost part loses the datagram, as with IP
  fragmentation. Message numbers wrap every 65536 fragmented datagrams,
  under 2 s above ~350 Mbit/s, so the receiver extends them to 64 bits,
  taking each as the one closest to the highest seen; a part left from the
  previous round is never joined with a new datagram's. Raising QUIC's
  initial packet size instead would break the handshake on such paths, since
  QUIC pads its handshake packets to that size.

## Lanes: parallel connections

quic-go only implements NewReno congestion control. NewReno cuts its
window to 70% on every loss event and grows it by one packet per round
trip, so on a long path with a little loss one connection stays far below
the link rate. Kernel TCP (CUBIC) recovers faster, and transfer tools often
open several TCP streams. Lanes cover that, and spread the work over CPU
cores.

Throughput under loss grows about linearly with the number of
independent controllers. So the joiner opens up to `--lanes` (default 8,
max 16) QUIC connections in total, called *lanes*, from the same socket to
the same punched address. They need no new hole punching: the NAT mapping
is the same 5-tuple, and QUIC tells them apart by connection ID.

* **Negotiation**: the top 4 bits of the auth message's `flags` byte carry
  the side's `--lanes` minus one. The
  smaller count wins, so either side can limit or refuse lanes. The MAC
  covers the byte.
* **Authentication**: each lane proves it belongs to this session with
  `HMAC(laneKey, "LANE" ‖ role ‖ 0 ‖ lane exporter)`, where `laneKey =
  HMAC(auth key, "portal/v1/lanes" ‖ main exporter)`. Knowing the ticket
  isn't enough; a lane must also be tied to the live session.
* **Admission**: the ticket is already burned, so the host admits further
  connections only from the main connection's address, only after that
  connection authenticated (`GetConfigForClient` waits for that), and no
  more than were agreed. A lane that fails authentication is closed and
  only uses up its slot.
* **Pipe striping**: the pipe is a set of unidirectional streams, one per
  connection and direction, carrying frames `seq(8) len(4) data` of up to
  128 KiB. Each side opens its own streams, so the host sends as soon as it
  has authenticated the joiner instead of waiting a round trip for the
  joiner's stream. Data starts on the main connection's stream right away;
  each lane adds its stream once it's up, so lanes don't delay the first
  byte. At the end of input every stream gets an end frame (`seq` = number
  of chunks, `len` 0), so the receiver never needs to know how many streams
  there will be. Each sender takes the next chunk from shared input, so a
  faster lane takes more. The receiver reorders by `seq`, with a window of
  256 chunks. A lane blocks while its chunk is beyond the window. That can't
  deadlock: each lane delivers its own chunks in order, so the chunk that's
  missing sits at the head of some lane, and that lane isn't blocked.
* **Forwarded TCP** connections are spread round robin over the lanes (one
  stream each, so there's no reordering). UDP datagrams and the control
  stream stay on the main connection.
* **Failure**: if a lane dies mid-transfer, data on it is lost, so the
  transfer aborts instead of hanging. The side that noticed reports what
  broke; the other, "one of the parallel connections failed".

Trade-off: on a shared bottleneck, eight Reno lanes take about as much as
two CUBIC TCP flows, comparable to multi-stream transfer tools. The default
is 8: with 0.1% loss, 4 lanes are nearly as fast, but at 1% loss 8 lanes
take half the time, and lanes cost nothing on clean links. `--lanes 1` on
either side turns them off.

Measuring this needs care. netem drops whole GSO/TSO batches, which looks
like burst loss and penalizes every tool unfairly, so the lossy bench
scenario disables offloads and GSO on both ends.

## CLI details

* The `flag` package stops at the first positional argument, so parsing
  resumes after the ticket (`portal TICKET -L 2222:22`).
* `--fifo[=PATH]` is a bool flag that may take a value.
* The FIFO is opened `O_RDWR`, so it never sees EOF between writers, and
  `O_NONBLOCK`, so Go's poller manages it and deadlines work. Before the
  peer connects, the kernel's pipe buffer (64 KiB) holds what writers send,
  then blocks them.
* **Ctrl+C flushes**: the input reader switches to "drain" mode: it keeps
  reading while data is buffered and reports EOF after 50 ms of silence. A
  pipe on stdin is switched to non-blocking for the same reason, and back to
  blocking at exit, since it may be shared with the next program. A second
  Ctrl+C exits at once (130), still removing the FIFO. At the `--confirm`
  prompt, Ctrl+C aborts (exit 130) rather than counting as an answer.
* **`-L` ports are bound before connecting**, so a port that is taken
  fails before the ticket is used, and a forward is ready as soon as
  "Peer connected" is printed.
* **Platforms:** only terminal detection, the `--confirm` prompt, FIFOs and
  non-blocking stdin are OS-specific (`internal/cli/io_*.go`). Unix systems
  share one file, and only the termios ioctl differs (`TCGETS` vs
  `TIOCGETA`). Windows asks on `CONIN$`/`CONOUT$` and has no `--fifo`: its
  named pipes can't be appended to with `>>`, which is the point of the
  flag. There, a user on a terminal types the data instead. E2E runs on
  Linux only, and the other targets are checked by cross-compiling and
  vetting.
* **Progress output.** `connect` reports steps as typed events
  (`Config.Progress`) and knows nothing about terminals. The CLI's renderer
  keeps the steps in progress on one spinner line, redrawn in place, and
  turns finished ones into `✓` lines. It shows what helps someone act: our
  public address and NAT type (with a warning when it limits who can
  connect), what we're waiting for with a countdown or a clock, the peer's
  NAT and address, and the transfer totals and rate. STUN servers, DHT nodes
  and probe counts stay behind `-v`, which turns the spinner off so it
  doesn't fight the log lines, and a background job (`portal &`) doesn't
  draw it over the shell's prompt. Received data may reach the same
  terminal, directly or through a pipe (`portal T | cat`), and portal can't
  tell whether the program behind a pipe prints. So the live line is removed
  just before the first received byte is written there, as it is at the end
  when the summary replaces it. Off a terminal, only finished steps are
  printed, as plain lines, and the ticket always has its own line so scripts
  can grep it.
* Exit codes: 0 ok, 1 error, 2 usage, 3 ticket (invalid, expired, unknown,
  used), 4 no direct path or UDP blocked, 5 authentication or confirmation,
  130 interrupted.

## Testing

* **Static checks** (`make lint`): golangci-lint (`.golangci.yml`:
  gofmt, vet, staticcheck, errcheck, errorlint and a few more), shellcheck
  on the test scripts, and `go mod tidy -diff`. Errors that are ignored on
  purpose are either fire-and-forget by nature (teardown, datagrams on a
  lossy path), listed in the config, or written `_ =` with the reason.
  prek runs the checks on commit and the tests on push
  (`.pre-commit-config.yaml`); CI runs everything, e2e included, in the
  same dev container.
* **Unit tests** cover the parts that are easy to get subtly wrong: bencode
  edge cases, STUN XOR addressing, record encryption and slot binding, NAT
  classification and port prediction, the traversal strategy for every pair
  of NATs, the birthday attack over loopback, probe authentication (a
  stranger gets no answer), and DHT put/get across nodes including stale
  sequence numbers, forged items and a node that answers slowly.
* **Fuzzing** (`make fuzz [FUZZTIME=1m]`) feeds arbitrary bytes to
  everything that parses input from the network or the user: bencode, DHT
  queries and node lists, STUN, tickets, rendezvous records, UPnP replies,
  pipe frames and UDP datagrams. Besides not panicking, each target checks
  a property: what decodes encodes back the same, DHT nodes yield only
  usable addresses, a frame never exceeds a chunk. `go test` replays the
  seeds and any crash saved in `testdata/fuzz`. UDP fragmentation also has
  a randomized test (`PORTAL_SEED` replays a run): random sizes, size
  limits, loss and reordering, past the 16-bit message number's
  wrap-around, where every datagram delivered must be one that was sent.
* **Integration tests** (`internal/tunnel`) run both sides in-process over
  loopback with real STUN, real QUIC and an in-memory store: data integrity
  both ways, a failing input, confirmation (accept, reject, no terminal),
  TCP and UDP forwarding, and refusal of unexposed targets.
* **`BenchmarkThroughput`** measures the pipe without network limits.
* **E2E** (`make e2e`) runs real binaries in Docker. Each NAT router is an
  nftables ruleset (`test/e2e/nat.sh`):

  | kind              | mapping                         | filtering                |
  |-------------------|---------------------------------|--------------------------|
  | full-cone         | SNAT (Linux preserves the port) | DNAT all UDP to the peer |
  | restricted-cone   | same                            | dynamic set of contacted IPs |
  | port-restricted   | same                            | conntrack                |
  | symmetric         | `numgen inc` → next port per flow | conntrack              |
  | symmetric-random  | `snat … random`                 | conntrack                |
  | blocked           | —                               | drop UDP                 |

  The suite runs the full ordered 5×5 matrix (roles matter for prediction
  and for which side of the birthday attack each one plays), open↔open,
  open↔symmetric, two peers on one LAN, blocked UDP, TCP forwarding, a
  live-video-like UDP stream (1316-byte datagrams, fragmented at first: none
  may be lost), reuse of a burned ticket, and routers that forward ports on
  request. `make perf` puts portal next to plain TCP (kernel CUBIC, default
  buffers, no encryption) on the same paths, with netem latency and loss on
  the NAT router, so results are read as a ratio on whatever machine runs
  them.
* **Benchmarks** (`make compare`, `test/bench`) put portal next to similar
  tools on fixed paths, every NAT pair, and real-world profiles: a
  bottleneck with its own queue, in-order jitter and rare bursty loss.
  `make report` draws them. See [BENCHMARK.md](BENCHMARK.md).
* `go test -tags realdht ./internal/dht` exercises the public DHT.

<h1 align="center">
  <img src="assets/logo.svg" height="96" align="center"
       alt="A person passing through a blue portal and an orange one"
  >&nbsp;&nbsp;&nbsp;&nbsp;<code>portal</code>
</h1>

Direct peer-to-peer tunnels between two machines, anywhere, with **no relay**.
It either punches a direct path through the NATs/firewalls or it fails and says
why.

> **Status: experimental.** Throughput and latency have not been measured
> yet, and the ticket authentication (see [Security](#security)) has not been
> audited.

```
A$ echo 'Hello, World!' | portal
<ticket>

B$ portal <ticket> | cat
Hello, World!
```

<!-- TODO: replace <ticket> above with a real sample so users see its length/format. -->

Whatever is piped into `portal` goes to the peer, and whatever the peer sends
comes out on stdout. The ticket goes to stderr, so stdout stays clean for
data. portal only moves bytes; buffering, rate limiting and compression are
left to other tools:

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
<ticket>
Peer connected from 203.0.113.7. Code: <code>
Does the other side show the same code? [y/N]
```

## Install

Linux only for now. Requires Go 1.26+.

```
go install github.com/enriqueesanchz/portal@latest
```

## Usage

<!-- TODO: add `portal --help` output or a flag table (incl. whether STUN servers /
     DHT bootstrap nodes are configurable) and example failure messages + exit codes. -->

- A ticket is valid for 15 minutes.
- On stdin EOF, `portal` tells the peer it's done sending, keeps writing what
  the peer sends, and exits once both directions are done.
- `portal` never reads from a terminal: data is sent only from a pipe, a
  FIFO or a forwarded port.

### FIFO mode
If both stdin and stdout are terminals and no `-x`/`-L` is given (or with
`--fifo [PATH]`), `portal` creates a FIFO and prints its path. Anything
written to it is sent.

```
A$ portal &
<ticket>
fifo: /run/user/1000/portal/7f3a.fifo

A$ echo 'Hello, World!' >> /run/user/1000/portal/7f3a.fifo
```

- Only your user can write to it (`0600`, in a `0700` directory).
- It stays open between writers until Ctrl+C or `kill %1`, which flush,
  close the tunnel and delete the FIFO.
- Before the peer connects, writes are buffered up to ~64 KB, then block.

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
- UDP stays UDP: unordered, never retransmitted. Datagrams over ~1.1 KB are
  dropped with a warning for the first few seconds, until the limit grows
  to ~1.4 KB. SRT and MPEG-TS (1316 bytes) may lose their first seconds.

### Debugging
QUIC always encrypts. `--keylog FILE` writes the TLS secrets so Wireshark can
decrypt a capture. Treat the file as a secret.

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
   that works both ways wins; symmetric NATs get a spray of predicted ports.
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

## License

[Apache-2.0](LICENSE)

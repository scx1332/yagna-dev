# Replacing ya-relay with golem-p2p

This fork (`scx1332/yagna-dev`) exists for one piece of work: moving yagna's
peer-to-peer networking from ya-relay to
[golem-p2p](https://github.com/golemfactory/golem-p2p), a library on top of
iroh (QUIC, TLS 1.3, hole punching, relays).

* `main` mirrors `golemfactory/yagna` `main`. Nothing is committed to it here.
* `golem-p2p` is the work branch and the default branch of the fork.

## Decisions

Taken by the owner on 2026-12-06:

1. **golem-p2p stays a separate library.** yagna depends on it through git; it
   does not move into this workspace.
2. **License.** golem-p2p is MIT OR Apache-2.0 (as iroh). Both are compatible
   with yagna's GPL-3.0.
3. **No backward compatibility.** Nodes on golem-p2p form a new network,
   separate from the current one. There is no dual stack, no fallback to
   ya-relay and no migration of the live network.
4. **The first release is small and solid.** Features that need new protocol
   work are left out or done the simplest correct way.
5. **Release: yagna 0.19.0.** The fork carries that version. The `p2p-net`
   feature is on by default and `p2p` is the default `YA_NET_TYPE`: a 0.19.0
   node joins the new network unless told otherwise. Release builds are
   Linux only for now (no Windows, macOS or Debian packages).

Taken on 2026-12-12:

6. **The VPN keeps its TCP stack and its versions for now.** The requestor's
   VPN stays on `ya-smoltcp` 0.1.0 (smoltcp 0.8.1 under another name) through
   `ya-relay-stack` 0.5.0, and VPN traffic stays Ethernet frames through the
   tunnel. The old ya-relay backend keeps `ya-relay-stack` 0.5.1 on smoltcp
   0.10. What was looked at and not taken:
   * **A TCP proxy with the connection opened inside the VM** (no TCP stack
     on the requestor for a proxied connection; the last hop goes through
     the runtime's guest agent over vsock). Built as an experiment on
     reference branches and measured 2 to 11 times faster than frames
     between two servers. Archived on 2026-12-13: it makes the scope of the
     project too large for now. What was built, measured and left open is
     in `docs/vpn-tcp-proxy-proposal.md`; the branches are kept so the work
     can be resumed.
   * **Moving to smoltcp 0.14.** Upstream rewrote much of the API since 0.8,
     and 0.14 has a fixed minimum retransmit timeout of 1 s. In a simulation
     it was never faster on this path and was slower under loss.
   * **A backport of the upstream retransmit timer fix** (`ya-smoltcp` 0.1.1,
     branch `ya-smoltcp-timer-fix` of `scx1332/smoltcp`) **and a 512 KiB send
     buffer.** Not merged. On two machines the larger buffer raised a single
     upload from about 3.4 to 13 MiB/s, but 8 parallel uploads fell from
     about 5 to under 1 MiB/s, and the measurement was not finished.

Taken on 2026-12-16:

7. **The requestor's VPN runs on smoltcp 0.14.0 as released.** This replaces
   decision 6 for the requestor's side. `core/vpn` has a small stack of its
   own (`core/vpn/src/stack.rs`) on the crates.io release, without changes;
   it no longer uses `ya-relay-stack` or `ya-smoltcp`. The settings are the
   ones measured on emulated lines with a device's queue: a receive buffer
   of 200 KiB per connection, one send budget of 400 KiB per peer, Nagle
   off, delayed ACK 40 ms, smoltcp's own congestion control off, and
   smoltcp's own timers in place of a 250 ms poll. The sizes suit what the
   VPN is for, control traffic and moderate streams of output, not heavy
   downloads. VPN traffic stays Ethernet frames through the tunnel. The
   ExeUnit's outbound proxy keeps `ya-relay-stack` for now, and so does the
   old ya-relay backend. Every setting has an environment variable, listed
   under Status.

## What the first release contains

Scope following decision 4, confirmed by the owner on 2026-12-06.

| Area | First release |
|---|---|
| Backend | A third `NetType` next to `central` and `hybrid`, in `core/net/src/p2p/`, selected with `YA_NET_TYPE`. ya-relay code stays untouched until the new backend works. |
| Reliable GSB calls | Unary, streaming and no-reply calls on `/net` and `/from`: one QUIC stream per call, framed with the existing codec of the hybrid backend. |
| Transfer channel | `/transfer/...` over the same streams. Each call has its own stream, so a separate connection is not needed. |
| Unreliable channel, VPN | `/udp/...` over reliable streams, as the `central` backend does: the pushes of one (caller, callee) pair go in order over one stream, so VPN packets are not reordered. VPN works, with lower performance under packet loss. QUIC datagrams for VPN packets behind `YA_NET_VPN_DATAGRAMS`, off by default (see Status). |
| Broadcast | Market broadcasts go to neighbours returned by the directory, chosen as the relay server chooses them today. The neighbours query is an option of the golem-p2p directory, off by default: a directory does not list its nodes unless its operator turns that on. The directories of this network turn it on. It is needed for now; another way to find neighbours may replace it later. |
| Identities | Default identity and unlocked aliases; lock and unlock events update the node record. |
| Caller identity | `IncomingStream::from()`, verified by golem-p2p against the peer's signed record. |
| Configuration | Lists of relay URLs (https) and directory URLs instead of `YA_NET_RELAY_HOST`. |
| CLI and REST | `status`, `sessions`, `find`, `connect`, `disconnect`, `ping`, `list-neighbors`. `sockets` has no equivalent and is dropped. |

Not in the first release: QUIC datagrams by default, peer exchange without a directory,
closed-network membership, Windows and macOS validation beyond a build.

## Stages

1. **Two nodes exchange GSB calls.** New backend behind a cargo feature:
   signer adapter over GSB `identity::Sign` (through a channel, the GSB client
   is not `Send`), a dedicated multi-thread tokio runtime for the endpoint,
   the six prefix handlers, incoming dispatch to `/public/...`, the shortcut
   for local destinations, shutdown. Diagnostics stubbed.
   Done when a remote ping, a unary call, a streaming call and a gftp transfer
   work between two machines. No change in golem-p2p needed.
2. **Market.** Neighbours query in the golem-p2p directory, broadcast fan-out,
   `ListNeighbours`, `NewNeighbour`; the market treats the new backend like
   `hybrid`. Market test suite and goth run with an iroh relay and a
   directory.
3. **Operations.** CLI and REST, metrics, identity lock and unlock, retry of
   `bind` while the default identity is locked, bootstrap of relay and
   directory lists.
4. **Network.** Relays and directories for the new network, soak tests,
   platform builds.
5. **Cleanup.** Remove the `hybrid` and `central` backends and
   `ya-relay-client`. `ya-relay-stack` is still the user-space TCP/IP stack
   of the ExeUnit's outbound proxy; the requestor's VPN no longer uses it
   (decision 7).

## Status

**Stage 1 is done** (2026-12-06). The backend is in `core/net/src/p2p/`,
compiled with the `p2p-net` feature (on by default) and selected with
`YA_NET_TYPE=p2p` (the default):

```sh
cargo build
yagna service run
```

While the p2p net is in development the defaults point at the dev testnet:
`YA_NET_RELAY_URLS=https://relay.golemdev.arkiv-global.net:8443` and
`YA_NET_DIRECTORY_URLS=http://directory.golemdev.arkiv-global.net:8090/`
(`DEV_TESTNET_*` in `core/net/src/config.rs`). Another network:

```sh
YA_NET_DIRECTORY_URLS=https://directory.example.org/ \
YA_NET_RELAY_URLS=https://relay-1.example.org,https://relay-2.example.org \
yagna service run
```

`YA_NET_RELAY_CA` names a PEM file with extra root certificates for relays
(local relays with a self-signed certificate); `YA_NET_P2P_BIND_ADDR` sets the
UDP bind address.

A relay URL may be followed by `quic=PORT` or `quic=off`, as in golem-p2p's
`--relay`: the UDP port of the relay's QUIC address discovery (QAD), or none,
for example
`YA_NET_RELAY_URLS=https://relay-1.example.org:56002,quic=56003,https://relay-2.example.org`.
Without it, iroh asks for QAD on port 7842. QAD is how a node learns its
public address: a node behind NAT whose relays do not answer it publishes
only its local addresses and gets no direct connections to nodes outside its
network (measured between two machines: every connection stayed relayed).

**Stage 2 is done** (2026-12-06), except the market test suite and goth (see
below). It needs golem-p2p with the neighbours query (golem-p2p `13baa61` or
later; `core/net/Cargo.toml` names `814c0a1`). The
directories have to run with the option on:

```sh
golem-p2p directory --listen 0.0.0.0:8080 --neighbours
```

* **Neighbours.** The directory answers `GET /v1/neighbours/0x<id>` with the
  verified records closest to a node ID: smallest Hamming distance between
  node IDs, ties to the higher ID, the node itself left out. That is how the
  ya-relay server (`SessionManager::neighbours`, default `list_mode`) chooses
  them; its other mode (`split`, public nodes only for nodes without a public
  address) is not implemented. The directory caps the count at 64.
* **Broadcasts** (`core/net/src/p2p/neighbours.rs`) follow the relay client of
  the `hybrid` backend: at most `YA_NET_PUB_BROADCAST_SIZE` (30) nodes if the
  node's record lists a public address, else `YA_NET_BROADCAST_SIZE` (5);
  connected peers first, chosen at random, then the closest neighbours. Each
  node gets the broadcast in a task of its own and is connected to as needed,
  so one that cannot be reached delays nobody else.
* **Refresh.** Neighbours are kept for 5 minutes and asked for again after a
  `NewNeighbour` broadcast arrives. Broadcasts that need them while the
  directory is being asked wait for that one answer. After a failed query the
  earlier neighbours are used and the directory is asked again after 30 s. The
  directory is not asked while there are as many connected peers as the
  broadcast size.
* **`ListNeighbours`** (`yagna net list-neighbors`, the healthcheck's
  relay check) returns the same neighbours, closest first.
* **`NewNeighbour`.** yagna's start sends it through
  `ya_net::send_bcast_new_neighbour()`, which picks the backend; the market
  answers it by broadcasting its offers.
* **Without the option** the directory answers 403. Calls work as before;
  broadcasts, and so offers, reach only connected peers; `ListNeighbours`
  lists those; the node logs one warning.

Placeholders that later stages replace:

* A node has a "public address" for the broadcast size if its record lists
  one. Unlike the relay server's check, that does not prove the address is
  reachable, so most nodes will send to 30.
* A locked default identity fails the start; a new default identity needs a
  restart (stage 3).
* Pushes on the unreliable channel (`/udp/...`, the VPN's packets) of one
  (caller, callee) pair share one ordered stream (preamble `D7 47 55 01`,
  then one `CallRequest` frame per push); up to 1024 wait for it, more are
  dropped. The receiver delivers them locally one by one, in order. Other
  no-reply pushes are still a stream each.
* VPN packets as QUIC datagrams, `YA_NET_VPN_DATAGRAMS=off|recv|on`, default
  `off`, which keeps the wire as above. `recv` answers binds but sends none;
  `on` also sends. The sender binds each `/udp` address once on the push
  stream (`/_dgram/bind`, answered on the stream's return half with a 2-byte
  channel); then pushes that fit go as datagrams (`01`, channel u16 BE,
  data), the rest on the stream. A receiver with `off` or an older version
  answers no bind, so all stays on the stream. A frame too big for a datagram
  from an ExeUnit (IPv4 with DF, IPv6 over 1280 bytes) gets an ICMP
  "fragmentation needed" / "packet too big" once the limit has been stable
  for 2 s (at most 10 per second); frames from the requestor's own VPN
  stack, which ignores ICMP, use the stream instead. TCP SYNs get their MSS
  clamped to the settled limit, before that to 1147 bytes.
  `YA_NET_VPN_DATAGRAM_LIMIT` caps the frame size for tests. Counters (sent,
  dropped, stream fallbacks, ICMP, binds) are logged at info level when a
  push stream ends.
* ExeUnit endpoints, `YA_EXEUNIT_ENDPOINT=off|on`, default `off`, which keeps
  everything as above. Set on the provider's yagna, each ExeUnit binds a
  golem-p2p endpoint of its own with a throwaway key and registers it before
  it reports `Initialized`; the provider identity signs a voucher for it, and
  the `Create` answer carries voucher and record in a new optional field
  (older requestors skip it). Set on the requestor's yagna, the endpoint is
  checked and admitted, and the requestor keeps one more connection per
  activity to it (it dials, and redials after 1, 2, 4 … 60 s). `Exec`,
  `GetExecBatchResults`, `StreamExecBatchResults` and `GetRunningCommand` of
  that activity then go to the ExeUnit as the same GSB frames, one stream per
  call, without passing the provider's yagna; everything else (state, usage,
  gftp, VPN, `proxy-http`, SGX) is unchanged.
  * A call goes through the provider's yagna instead when there is no
    connection to the ExeUnit, when that connection is relayed while the
    provider's is direct, when the request is over 8 MiB, or when the ExeUnit
    refused it before running it. A call that may have reached the ExeUnit is
    never sent again: its error goes to the caller, so `Exec` cannot run
    twice.
  * The ExeUnit serves only the agreement's requestor and only these four
    calls of its own activity: at most 32 at once, 64 MiB of request bodies
    in memory, 10 s without progress while reading a request. It closes the
    endpoint if the requestor has not connected within 60 s. The whole setup
    has 5 s from the ExeUnit's start; past that, or on any failure, the
    activity runs without the endpoint.
  * Destroying the activity revokes the endpoint on the requestor. An
    activity with a registered endpoint gets no file data channel
    (`YA_DATA_CHANNEL`). `EXE_UNIT_ENDPOINT=off` in an ExeUnit's environment
    turns it off for that ExeUnit. Not in SGX builds.
  * The endpoint's record lives 24 h and is not renewed: a connection that
    drops later than that is not re-established, and calls go through the
    provider's yagna from then on. Each dial first asks the directory for
    the ExeUnit's identity (it is never there), which can delay a dial by up
    to 10 s when the directory is slow.
  * Tested: unit tests, and `core/net/tests/p2p_exeunit_endpoint.rs` (two
    nodes on loopback with stand-ins for the activity service and the
    ExeUnit). Not tested: two full yagna daemons with a real ExeUnit, NAT,
    relayed paths, any speed.
* One TCP send budget per VPN peer, `REQUESTOR_SHARED_SEND_TCP_STACK_SIZE`
  in bytes, default 400 KiB, `0` for the behaviour before (128 KiB per
  connection, no limit together). The requestor's TCP stack runs without congestion control,
  and all connections to a peer share the 1024-push queue above, so their send
  buffers are limited together: with `n` active connections each may hold
  `max(4 KiB, budget / n)` bytes not sent or not acknowledged; a writer over
  its share waits for ACKs (`core/vpn/src/budget.rs`). This caps the traffic
  to one peer at about budget / round-trip time. Measured with the stack
  before (smoltcp 0.8.1) and a 512 KiB budget, on two machines
  (direct path, 35 ms): 1 upload 3.4 -> 12.5 MiB/s, 32 uploads 4.4 -> 13.1
  (pushes dropped at the queue: 62-72 thousand per run -> 0), 8 uploads
  15.0 -> 12.6; downloads the same. Not tested on long or relayed paths. Not
  covered: the provider's side (its queue still drops pushes in parallel
  downloads). A push queue logs its counters (queued, dropped, sent, lost)
  at info level when its stream ends, and every 10 s while it drops.
* The requestor's TCP stack is smoltcp 0.14.0 (decision 7). What the VM
  sends waits in the connection's receive buffer while the websocket is
  behind, and the TCP window closes. The stack is polled when a frame
  arrives, when the application writes, reads or closes, and when smoltcp's
  next timer is due. The interface takes at most 8 addresses and remembers
  up to 1024 neighbours. Checked by unit tests of `core/vpn`; not yet
  measured between machines.
* The settings of the requestor's TCP stack are environment variables of the
  yagna service (its environment or its `.env` file), read when a VPN
  network is created (`core/vpn/src/settings.rs`):

  | Variable | Default | Meaning |
  |---|---|---|
  | `REQUESTOR_RECEIVE_TCP_STACK_SIZE` | `204800` | Receive buffer of each connection, in bytes. |
  | `REQUESTOR_SHARED_SEND_TCP_STACK_SIZE` | `409600` | Send budget of all connections to one provider together, in bytes; `0` turns it off. |
  | `REQUESTOR_ALGO_TCP` | `none` | Congestion control: `none`, `reno` or `cubic`. |
  | `REQUESTOR_NAGLE_TCP` | `off` | Nagle's algorithm: `on` or `off`. |
  | `REQUESTOR_ACK_DELAY_TCP_MS` | `40` | How long an ACK waits for data to go out with it, in milliseconds; `0` for none. |
  | `REQUESTOR_TIMEOUT_TCP_SEC` | `120` | A connection that hears nothing from the VM for this long is aborted; `0` for never. |
  | `REQUESTOR_KEEP_ALIVE_TCP_SEC` | `30` | An idle connection checks the VM this often; `0` for never. |

  Sizes are bytes, or a number with `K` or `M` (`400K`, `1M`). A value that
  cannot be used is reported with a warning and the default is taken. Each
  network logs its settings when it starts, as `NAME=value`:
  `VPN <id> started, TCP settings: REQUESTOR_RECEIVE_TCP_STACK_SIZE=204800 ...`.
  Only the defaults are measured. Every connection allocates both buffers
  in full: the receive size plus the send size (with a budget, the budget)
  per connection. The variables before, `YA_VPN_TCP_RX_BUFFER`,
  `YA_VPN_PEER_SEND_BUDGET`, `YA_NET_TCP_*` and `YA_NET_STACK_POLL_*`, are
  not read by the requestor's VPN.
* A requestor's TCP connection is closed in the VM when its websocket ends:
  FIN after the data sent; its socket is dropped once the VM has closed its
  side too (no TIME-WAIT), or after 10 s if it has not. A connect that times
  out drops its socket too.
* `yagna net sockets` is not implemented; `status` reports no rates, sessions
  no age.

Tested: unit tests of `ya-net`, and `core/net/tests/p2p_two_nodes.rs`, ignored
by default because it needs the `iroh-relay` and `golem-p2p` binaries (see the
file's header). Its two-node test runs a directory without neighbours; its
three-node test checks that a node broadcasts to directory neighbours it never
contacted. Two yagna daemons on one machine exchanged `yagna net ping`. Three
yagna daemons on one machine, with a local relay and a directory with
neighbours: an offer published on one became a proposal on the other two
about 5 s later (the market's broadcast delay); with the option off it did
not, and each daemon logged one warning. Not tested: two machines, NAT, the
market test suite (it runs on a mock net in one process), goth, payments,
activity, gftp and VPN over the new backend, the full yagna test suite.

## Two-machine test, 2026-12-07

Release `pre-rel-v0.19.0-p2p1` between a node with a public address and a
node behind a port-restricted NAT, next to the same binary on `hybrid` with a
ya-relay server of its own. Round trip between the hosts: 34 to 37 ms.

| | p2p | hybrid |
|---|---|---|
| Path between the two nodes | relayed; direct with the relay's QUIC port set, when the node behind NAT sends first | relayed |
| GSB call, median | 34 to 38 ms | 38 ms |
| gftp, 1 GB | 12 to 13 MiB/s (gftp's own window limit) | 3 MiB/s |
| 1000 concurrent calls | about 3000 calls/s | 4700 to 7900 calls/s |
| Offer to proposal | 4.5 to 5.2 s | 4.6 to 5.5 s |
| Call to a peer killed with -9 | fails after 29 s | still waiting after 300 s |
| Idle, 4.4 h, a call every minute | no failure, memory flat after the first hour | the same |
| 50 idle connections (one machine) | 6 to 8 MiB, 0.7 % of a core | 29 to 30 MiB, 0.1 % of a core |

Fixed after the test: `YA_NET_RELAY_URLS` takes `quic=PORT` or `quic=off`
after a relay URL. Without it a node behind NAT asked for its address on a
port the relay did not serve, published no public address and stayed relayed.

Found, not changed (each is a choice, not a slip):

* A node counts as public when its record lists any internet address, which
  with address discovery working is true behind NAT too. It then broadcasts
  to 30 nodes and a provider would advertise itself as public. Wanted: a
  reachability check, or not counting observed addresses.
* The directory keeps records in memory and nodes republish every 20 minutes:
  after a directory restart, new connections to a node fail until its next
  republish (16 minutes in the test). Existing connections are not affected.
* Every start uses a new endpoint key. A peer that looks a restarted node up
  before its new record arrives dials the old endpoint and waits 10 s.
* With more than 15 identities, which aliases are left out of the record
  follows the identity list order, so a new alias can hide an older one.
* 256 streams per connection limit bursts of concurrent calls.
* Idle traffic is higher than on `hybrid` (about 600 B/s against 40 B/s for a
  node with 3 peers): a relay path is kept alive next to every direct
  connection, and address discovery repeats every 25 s.
* The default relay and directory are those of the dev testnet (one relay,
  one directory with records in memory); they have to be replaced before a
  public release.

Not tested: payments, a provider running tasks, VPN, goth.

## Changes needed in golem-p2p

In priority order, for the first release:

1. Close idle connections and evict when the table is full. Today live peers
   stay connected forever and incoming connections are refused at 1024.
2. Done (golem-p2p `13baa61`): neighbours query in the directory, an option
   that is off by default (`directory --neighbours`), `Discovery::neighbours`
   in the client, and a larger response limit (64 records) for that query
   only.
3. Directory behind TLS, rate limiting per client.
4. Configurable limits: concurrent streams per connection (256), queue of
   incoming streams (256), connection cap. A public stream type that cancels
   the call when dropped.
5. A network identifier in the record or the protocol name, so nodes of
   different networks refuse each other.

Later: datagram API, bind on IPv4 and IPv6 together, per-connection statistics,
Windows adapter names, return to upstream iroh.

## Facts the plan relies on

From a read-only exploration of yagna `d947d94f`, ya-relay `7cbe72a7` and
golem-p2p on 2026-12-06. Verify before building on them.

* Services reach the network only through GSB addresses (`/net`, `/from`,
  `/udp/...`, `/transfer/...`, `/local/net`) and the broadcast functions of
  `ya-net`. `Net::gsb` selects the backend from `YA_NET_TYPE`
  (`core/net/src/service.rs`, `core/net/src/config.rs`).
* The `central` backend serves all three channels over one reliable
  connection (`core/net/src/central/service.rs`), so services do not depend on
  the unreliable channel being unreliable.
* Outside `core/net`, the market depends on the backend type
  (`is_hybrid_net()` in `core/market/src/protocol/discovery.rs`, true for the
  new backend too). Other dependencies on the hybrid backend's neighbourhood:
  yagna's start called `ya_net::hybrid::send_bcast_new_neighbour()` directly
  (`core/serv/src/main.rs`, now `ya_net::send_bcast_new_neighbour()`); the
  market binds `NewNeighbour` and broadcasts its offers when it arrives
  (`core/market/src/matcher.rs`); the healthcheck sends `ListNeighbours` and
  fails if it fails (`core/healthcheck/src/service/rest.rs`). A payment
  example and the test framework's mock net use `ya_net::hybrid` directly.
* The hybrid backend runs on its own thread with its own actix system
  (`core/net/src/hybrid/service.rs`); the new backend can start its tokio
  runtime the same way.
* golem-p2p builds on a fork of iroh, set in `[patch.crates-io]`. A patch does
  not carry over to dependents: this workspace has to repeat it.
* yagna uses cargo resolver 1 and Rust 1.99; golem-p2p needs Rust 1.91 and
  edition 2024. No conflicting TLS or QUIC crates were found; about 76 crate
  names are new to yagna.

## Open points

* Largest GSB message and largest activity result in practice (golem-p2p
  streams have no size limit of their own; the backend has to choose one).
* Whether any caller relies on the order of separate calls to one peer. None
  was found; this is not proven.
* macOS 10.13 support of iroh's dependencies.
* Who runs the relays and directories of the new network.

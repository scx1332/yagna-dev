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
5. **Target release: yagna 0.19.0**, if upstream accepts the change. The
   version number stays at upstream's until the work is proposed there.

## What the first release contains

Scope following decision 4, confirmed by the owner on 2026-12-06.

| Area | First release |
|---|---|
| Backend | A third `NetType` next to `central` and `hybrid`, in `core/net/src/p2p/`, selected with `YA_NET_TYPE`. ya-relay code stays untouched until the new backend works. |
| Reliable GSB calls | Unary, streaming and no-reply calls on `/net` and `/from`: one QUIC stream per call, framed with the existing codec of the hybrid backend. |
| Transfer channel | `/transfer/...` over the same streams. Each call has its own stream, so a separate connection is not needed. |
| Unreliable channel, VPN | `/udp/...` over the same reliable streams, as the `central` backend does. VPN works, with lower performance under packet loss. No datagram API. |
| Broadcast | Market broadcasts go to neighbours returned by the directory, chosen as the relay server chooses them today. The neighbours query is an option of the golem-p2p directory, off by default: a directory does not list its nodes unless its operator turns that on. The directories of this network turn it on. It is needed for now; another way to find neighbours may replace it later. |
| Identities | Default identity and unlocked aliases; lock and unlock events update the node record. |
| Caller identity | `IncomingStream::from()`, verified by golem-p2p against the peer's signed record. |
| Configuration | Lists of relay URLs (https) and directory URLs instead of `YA_NET_RELAY_HOST`. |
| CLI and REST | `status`, `sessions`, `find`, `connect`, `disconnect`, `ping`, `list-neighbors`. `sockets` has no equivalent and is dropped. |

Not in the first release: QUIC datagrams, peer exchange without a directory,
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
   `ya-relay-client`. `ya-relay-stack` stays: it is the user-space TCP/IP
   stack of the VPN and does not depend on the transport.

## Status

**Stage 1 is done** (2026-12-06). The backend is in `core/net/src/p2p/`,
compiled with the `p2p-net` feature and selected with `YA_NET_TYPE=p2p`:

```sh
cargo build --features p2p-net
YA_NET_TYPE=p2p \
YA_NET_DIRECTORY_URLS=https://directory.example.org/ \
YA_NET_RELAY_URLS=https://relay-1.example.org,https://relay-2.example.org \
yagna service run
```

`YA_NET_RELAY_CA` names a PEM file with extra root certificates for relays
(local relays with a self-signed certificate); `YA_NET_P2P_BIND_ADDR` sets the
UDP bind address.

Placeholders that later stages replace:

* Broadcasts go to peers the node is connected to at that moment (stage 2:
  neighbours from the directory).
* A locked default identity fails the start; a new default identity needs a
  restart (stage 3).
* Each no-reply push, so each VPN packet, is a stream of its own, and pushes
  can overtake each other. VPN traffic has not been measured.
* `yagna net sockets` is not implemented; `status` reports no rates, sessions
  no age.

Tested: unit tests of `ya-net`, and `core/net/tests/p2p_two_nodes.rs` (two
backends over a local relay and directory; ignored by default because it
needs the `iroh-relay` and `golem-p2p` binaries, see the file's header). Two
yagna daemons on one machine exchanged `yagna net ping`. Not tested: two
machines, NAT, market, payments, activity, gftp and VPN over the new backend,
the full yagna test suite.

## Changes needed in golem-p2p

In priority order, for the first release:

1. Close idle connections and evict when the table is full. Today live peers
   stay connected forever and incoming connections are refused at 1024.
2. Neighbours query in the directory, as an option that is off by default
   (the directory then answers lookups by node ID only, as today), a matching
   client method, and a larger limit for directory responses.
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
* Outside `core/net`, only the market depends on the backend type
  (`is_hybrid_net()` in `core/market/src/protocol/discovery.rs`).
* The hybrid backend runs on its own thread with its own actix system
  (`core/net/src/hybrid/service.rs`); the new backend can start its tokio
  runtime the same way.
* golem-p2p builds on a fork of iroh, set in `[patch.crates-io]`. A patch does
  not carry over to dependents: this workspace has to repeat it.
* yagna uses cargo resolver 1 and Rust 1.97; golem-p2p needs Rust 1.91 and
  edition 2024. No conflicting TLS or QUIC crates were found; about 76 crate
  names are new to yagna.

## Open points

* Largest GSB message and largest activity result in practice (golem-p2p
  streams have no size limit of their own; the backend has to choose one).
* Whether any caller relies on the order of separate calls to one peer. None
  was found; this is not proven.
* macOS 10.13 support of iroh's dependencies.
* Who runs the relays and directories of the new network.

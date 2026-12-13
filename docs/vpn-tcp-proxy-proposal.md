# Proposal: requestor→VM TCP without a TCP stack on the requestor

**Status: archived on 2026-12-13.** The project owner and the CTO decided to
stop this work: the idea holds, but it makes the scope of the project too
large for now. None of it is on this branch. The code stays on the reference
branches listed in section 3, which are kept so the work can be resumed; they
are not maintained in the meantime. This document records what was built,
what was measured and what is left, so the work can be picked up without
redoing the analysis.

The full design, with the alternatives that were weighed, is
`docs/vpn-tcp-proxy-design.md` on the yagna reference branch.

## 1. The problem

A requestor reaches a TCP service in a provider's VM through the websocket
`GET /net-api/v1/net/{net}/tcp/{ip}/{port}`. Today the requestor's yagna is
the TCP endpoint: it runs a user-space TCP stack (`ya-smoltcp` 0.1.0) and
sends Ethernet frames through the tunnel to the VM ("frame path"). The tunnel
is a reliable QUIC stream, so TCP's loss recovery runs on top of a transport
that already recovers losses, and frames dropped at a full queue show up as
stalls. Measured between two servers 36 ms apart: 14 MiB/s up, 6.5 to
8.5 MiB/s down, stalls of seconds under parallel load (section 4).

## 2. The idea

The requestor stops being a TCP endpoint for these connections. The bytes of
the websocket go over a reliable stream to the provider, and the TCP
connection is opened inside the VM:

```
client ── websocket ── requestor yagna ══ QUIC stream (GSB call) ══ provider yagna
       ── bus ── exe-unit ── Unix socket ── runtime ── vsock ── guest agent
       ── TCP over lo ── service in the VM
```

* QUIC carries reliability, flow control and congestion control between the
  nodes. The only TCP is the guest kernel's, over a link without loss.
* The last hop uses vsock because it carries byte streams. The VM's
  virtio-net device carries frames, so using it would need a TCP stack on the
  host again (a user-space one, or the host kernel's through a TAP interface,
  which needs privileges and a real interface on the provider's machine).
  The guest agent's control channel already runs over vsock, so no device is
  added.
* Everything else stays on the frame path: UDP, ICMP, VM↔VM traffic, and
  TCP to a provider without the proxy. The proxy is a second path, not a
  replacement.
* Switch: `YA_VPN_TCP_PROXY=off|auto|on` on the requestor, `off|on` on the
  provider; `off` by default on both.

## 3. What was built

Stages 1 to 3 of the design: the exe-unit service, the requestor's websocket
over it, and the last hop through the guest agent. Not built: the data
channel transport (stage 4), removing the requestor's stack (stage 5), and
the alternative last hop with a TCP stack in the exe-unit.

| Repository | Branch | Commit | Content |
|---|---|---|---|
| `scx1332/yagna-dev` | `experimental/vpn-tcp-proxy` | `ae5d7286` | `core/vpn/src/tcp_proxy.rs` (requestor), `exe-unit/src/network/tcp_proxy.rs` and `vm_connect.rs` (provider), messages in `core/model/src/activity.rs`, `VPN_CONNECT` in the runtime API; 4,675 lines added in 17 files, design document included |
| `scx1332/ya-runtime-vm` | `experimental/vpn-connect` | `7194f8a` | `crates/runtime/src/vpn_connect.rs` (relay), `crates/guest-agent/src/linux/proxy.rs` (connect-and-pipe), private socket directory, smoke test; 2,181 lines added in 16 files |
| `scx1332/ya-runtime-vm` | `experimental/vpn-connect-openvmm-fork` | `1b035ed` | Unfinished, one commit on top of the branch above: OpenVMM from the fork and close on abort (section 6, item 1). It builds and its unit tests pass; it was not run with a VM |
| `scx1332/openvmm` | `v0.4.0-golem` | `f585612` | OpenVMM 0.4.0 plus one fix in `virtio_vsock` (section 6, item 1) |
| `scx1332/ya-service-bus` | `flow-control` | `f5c5afb` | `TCP_NODELAY` on bus sockets; already used by this branch |

Two results of the work are on this branch and stay: the bus fix above
(`28f19e74`) and closing the VM's TCP connection when the websocket ends on
the frame path (`3a77a141`).

## 4. Measurements

Two servers, 36 ms apart, direct connection, provider's bus on TCP. Frame
path figures are from this branch with the fixes above. Median of two runs.

| | Proxy | Frame path |
|---|---|---|
| Upload, 1 / 8 / 32 connections, MiB/s | 28 / 68 / 75 | 14.3 / 14.5 / 14.5 |
| Download, 1 / 8 / 32 connections, MiB/s | 26 / 66 / 98 | 6.5 / 8.5 / 8.5 |
| 8 uploads + 8 downloads, MiB/s | 67.5 | 13.7 |
| Echo under 4+4 load, p50 / p99, ms | 38 / 48 | 51 / 357 |
| Connection setup p50, ms | 39.5 | 36.3 |
| Short connection (open, echo, close) p50, ms | 116 | 73 |
| 30-minute soak: errors, longest stall | 0, 0.4 s | 0, 3.6 s |
| Soak: requestor memory, MiB | 111 → 122 | 167 → 263 |
| CPU-seconds per MiB under 4+4 load, all components | 0.037 | 0.22 |
| 15 s blackout during load | one upload and the echo aborted 11 s after recovery, one 504 | stalled about 67 s, 20 connections got 504 |

CPU under the 4+4 load, in cores (proxy at 69.6 MiB/s, frames at
13.3 MiB/s): requestor yagna 0.41 / 0.73, provider yagna 0.77 / 0.95,
exe-unit 0.15 / 0.34, runtime with the VM 1.24 / 0.95.

One partial run with the requestor on a Raspberry Pi 5 on a shared Wi-Fi
(link about 5 to 8 MiB/s): the proxy moved 7.9 MiB/s up and 5.7 MiB/s down
on one connection, the frame path 1.4 and 2.1 MiB/s with upload stalls of up
to 169 s. Single runs, stopped before the second pass and the soaks.

VM↔VM traffic and relayed connections were not measured.

## 5. What changes for a user

* The service in the VM sees the connection coming from the VM's own VPN
  address over `lo`, not from the requestor's address. Firewall rules on
  `eth0` do not apply to it.
* TCP only, and only to the VM's own VPN address.
* A lost QUIC connection resets the proxied TCP connections; on the frame
  path TCP rides such a loss out.
* Close is explicit: a websocket `Close` becomes a FIN after all bytes, a
  client that goes away without it resets the connection in the VM. A short
  connection takes one round trip more than on the frame path.
* At most 32 proxied connections per exe-unit; the 33rd gets 503.

## 6. State when archived

1. **OpenVMM's vsock device panics** when the host closes a relayed socket
   that still has guest data buffered (`virtio_vsock/src/connections.rs`,
   `handle_write_ready`). The runtime branch works around it: an aborted
   relay half-closes and reads until the guest's side ends, and the release
   profile uses `panic = "abort"`. The fix, with a test that reproduces the
   panic, is on the OpenVMM fork branch. It was not reported upstream. The
   runtime branch still uses upstream OpenVMM with the workaround; the
   commit that moves it to the fork and removes the workaround is on
   `experimental/vpn-connect-openvmm-fork` and was not verified with a VM.
2. With the workaround, a service that keeps sending and never reads is not
   reset after an abort and holds one of the guest agent's 64 slots until it
   stops.
3. `auto` cannot tell a provider without the proxy from one that is not
   reached; both fall back to frames for 10 minutes.
4. Limits (connections, open rate, write size, timeouts) are fixed in code.
5. Writes in flight are aborted about 10 s after a blackout.
6. Each connection takes up to 5 of the 256 QUIC streams between two nodes.
7. The runtime change was not proposed to the runtime's owner.

## 7. Work left to make it a feature

* Runtime: agree the `VPN_CONNECT` interface with the runtime's owner and
  send it upstream; settle the OpenVMM fix (upstream, or keep the fork) and
  then close on abort instead of the workaround.
* Decide the default (`auto`) and make "not offered" distinguishable from
  "not reached".
* Make the limits configuration; decide the per-peer budgets.
* Review the new requestor → exe-unit byte path for abuse beyond the bounds
  in place (only the agreement's requestor, only the VM's own address, rate
  and size limits).
* End the activity when the runtime process dies (section 8).
* Tests in CI with a real VM; a run with relayed connections and with
  packet loss; VM↔VM is out of scope of the proxy and needs its own work.
* Later stages of the design: the data channel as transport, then removing
  the requestor's TCP stack.

This list, across yagna, the exe-unit, the runtime, the guest agent and a
dependency on an OpenVMM fix, is why the work was judged too large.

## 8. Findings that do not depend on the proxy

* **Runtime sockets in `/tmp`.** On the runtime's `master` the vsock base
  socket and the guest agent's socket are created in `/tmp` during boot. A
  local user on the provider can take the names first: the VM then fails to
  start, or the user receives the guest agent's connection. The reference
  branch puts them in a private `0700` directory (`a8d610d`,
  `crates/runtime/src/socket_dir.rs`); that change can be taken on its own.
* **The exe-unit does not end the activity when the runtime process dies.**
  It waits for the requestor to destroy the activity.
* **The OpenVMM defect** of section 6 is a defect for any user of its hybrid
  vsock, though the runtime does not reach it without the proxy.
* **Frame path stalls remain**: seconds under parallel load, about a minute
  after a 15 s blackout. With the proxy archived, that is where further VPN
  performance work would go.

## 9. Running the reference branches

Build yagna and the exe-unit from `experimental/vpn-tcp-proxy`, the runtime
from `experimental/vpn-connect`, and set `YA_VPN_TCP_PROXY=on` for the
requestor's yagna and in the provider's environment. With the variable unset
both builds behave as this branch does. The section "Experimental: VPN TCP
proxy" of `docs/golem-p2p-integration.md` on the yagna reference branch
lists the behaviour and limits in detail.

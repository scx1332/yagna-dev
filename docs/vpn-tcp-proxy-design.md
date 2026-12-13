# Requestor→VM TCP without ya-smoltcp: a reliable stream to the provider

**Archived on 2026-12-13.** The work on this branch stopped: it makes the
scope of the project too large for now. The branch is kept so it can be
resumed and is not maintained in the meantime. The summary of what was
built, measured and left open is `docs/vpn-tcp-proxy-proposal.md` on branch
`golem-p2p`; the runtime side is on branch `experimental/vpn-connect` of
`scx1332/ya-runtime-vm`.

Design for yagna `golem-p2p` branch. Written 2026-12-11. Nothing here is
implemented.

Versions read: yagna-dev HEAD `a336e79a` (line numbers are from HEAD; the
working tree has uncommitted VPN datagram changes, and in
`core/vpn/src/network.rs` lines after 216 shift by up to 5), golem-p2p
`814c0a1`, ya-relay-stack `c92a75b`, ya-smoltcp 0.1.0, smoltcp 0.14.0,
ya-service-bus `c5e935e`, ya-runtime-vm `2d08b55` (0.6.x), OpenVMM `8a15069`.

Marks:

* **[V:src]**: verified by reading the code at the cited place.
* **[V:test]**: verified by the simulation in appendix A.
* **[V:meas]**: from the 2026-12-11 two-machine runs
  (`/home/ubuntu/yagna-test/datagrams/natlab/results-*.jsonl`).
* **[A]**: assumed. The text says what would check it.
* **[D]**: a design choice, not a fact.
* **[E]**: an estimate.

Path abbreviations: `vpn/` = `yagna-dev/core/vpn/src/`,
`eu/` = `yagna-dev/exe-unit/src/`, `p2p/` = `yagna-dev/core/net/src/p2p/`,
`stack/` = `~/.cargo/git/checkouts/ya-relay-*/c92a75b/crates/stack/src/`,
`yasmol/` = `~/.cargo/registry/src/*/ya-smoltcp-0.1.0/src/`,
`smol14/` = smoltcp 0.14.0 source (crates.io),
`rt/` = `ya-runtime-vm/crates/`, `ovmm/` = `~/.cargo/git/checkouts/openvmm-*/8a15069/`,
`gsb/` = `~/.cargo/git/checkouts/ya-service-bus-*/c5e935e/`.

---

## Review decisions (override the text below where they differ)

* **R1. Last hop: (a) first, not (b).** The owner wants real TCP stacks.
  (a) uses the guest kernel's TCP; (b) is another user-space stack. We hold
  a fork of the runtime, so we can write (a) ourselves and propose it
  upstream. The golem-p2p network has no backward compatibility, so an old
  runtime simply keeps today's frame path until it is upgraded. (b) is built
  only if the runtime owner declines (a) or the source-address change turns
  out to be unacceptable. Pending the owner's confirmation.
* **R2. Transport: GSB first**, as recommended. Data channel (stage 4) only
  if measurements ask for it.
* **R3. Security bounds of 3.4 are required from the first stage**, not
  added later.

## As built (stages 1 to 3, last hop (a)), where it differs from the text

* **Upload pipelining.** Up to 4 writes of a connection with 2 MiB of data
  in all are on their way at once (`VpnTcpWrite::MAX_IN_FLIGHT`,
  `MAX_IN_FLIGHT_DATA`, protocol version 2), not one; the exe-unit puts them
  in order by `offset`. 6.2's upstream figures double.
* **Limits are fixed in code**, not configurable: 32 connections and
  10 opens/s per exe-unit, connect timeout ≤ 30 s. The open burst is 32, not
  20: a client that opens its 32 connections at once gets them all. There is no
  per (requestor, provider) limit on the requestor: each connection takes up
  to 5 of the 256 QUIC streams of the peer connection (1 event stream and
  4 writes), so one exe-unit's 32 take up to 160.
* **A client that goes away after its `Close`** is not an abort: its bytes
  and the FIN still go to the VM (10 s at most); data from the VM after that
  resets the connection, as a closed TCP socket would. Without a `Close` it
  is an abort, as in 6.1.
* **Runtime relay to the agent.** Host to guest the bytes go in chunks with
  an explicit FIN chunk; the vsock ending before it is the abort. OpenVMM's
  host-close path reports a close as a half-close first, so the SHUTDOWN
  flags of section 8 cannot carry the abort without patching OpenVMM. Guest
  to host stays raw. The agent's listen backlog is its 64 slots, so a burst
  of opens is queued, not refused by the vsock layer.
* **Bus link on the provider.** The bus sets `TCP_NODELAY` on a TCP
  `GSB_URL` (the default); without it each request/response waited about
  40 ms for a delayed ACK.

---

## 1. Recommendation

1. **The requestor stops being a TCP endpoint.** The websocket
   `/net-api/v1/net/{net}/tcp/{ip}/{port}` keeps its URL and behaviour. Its
   bytes go on a reliable stream to the provider. The provider side opens the
   TCP connection into the VM. QUIC carries reliability, flow control and
   congestion control end to end. No TCP runs inside the tunnel. [D]
2. **Transport: plain GSB first, the data channel later.** GSB through both
   yagnas needs no code in the provider's yagna, uses the call direction the
   VPN already uses (requestor → `/net/{P}/vpn/...`), and adds no new inbound
   path anywhere. The data channel takes the provider's yagna out of the data
   path. It is worth its extra code only if the measurements show the
   provider's yagna or the per-connection window as the limit (section 3). [D]
3. **Last hop: (b) first, (a) preferred once the runtime has it.**
   * (b): the exe-unit runs **smoltcp 0.14** (not ya-smoltcp) on the VM's
     existing VPN frame link, using the requestor's VPN IP and MAC. It works
     with every runtime that has VPN today. Inside the VM nothing changes,
     not even the source address.
   * (a): the guest agent connects to `ip:port` inside the guest and pipes
     the bytes over vsock. This needs a small runtime change (section 8),
     which the runtime owner has to agree to. Once a runtime offers (a), the
     exe-unit uses it and keeps (b) as the fallback for older runtimes. [D]
4. **The requestor ends with no TCP stack.** A stateless responder for its
   own VPN address takes the stack's place: ARP, ICMP echo, TCP RST and UDP
   port unreachable. It is written by hand, like the uncommitted
   `p2p/router.rs`. Raw sockets stay as they are. The stack's TCP path stays
   as a fallback only until all providers run stage 1 (section 5). [D]
5. **ya-smoltcp gets no new use.** Remaining smoltcp uses, each justified,
   are in section 5.3.
6. **Semantics.** HTTP status codes for connect errors stay the same. Two
   things change on purpose, both explicit: close handling (this fixes the
   slow close) and bounded memory in both directions (section 6).
7. **Switch.** `YA_VPN_TCP_PROXY=off|auto|on`, read on both sides, default
   `off` (section 9).
8. **Expected [E].** At 0 % loss and about 45 ms: download from 5-6 to
   10-20 MiB/s, upload from 1.8 to 8-20 MiB/s, much less CPU in the
   provider's yagna. Under random loss, QUIC's congestion control stays the
   limit, so gains are small there; the gain is no stalls. Section 9.4.
9. **Main risks.** A QUIC connection loss now resets the proxied TCP
   connections. smoltcp 0.14 waits at least 1 s to retransmit, which costs a
   lot if the local frame link drops frames. (a) changes the source address
   that the VM sees. Section 10.

---

## 2. Today's path, as far as it matters here

| # | Fact | Mark |
|---|------|------|
| 1 | `connect_tcp` asks the `Vpn` actor to connect *before* it upgrades the websocket. A connect error becomes an HTTP status: timeout → 504, `Forbidden` → 403, `NetNotFound` → 404, anything else (an RST gives `SocketClosed`) → 400 (vpn/requestor.rs:207-232, 568-587). | V:src |
| 2 | The connect timeout is 5 s (`TCP_CONN_TIMEOUT`, stack/socket.rs:17; used at vpn/network.rs:436). The stack's defaults: no-progress timeout 120 s, keep-alive 30 s, ACK delay 40 ms, Nagle off (stack/socket.rs:21-30, 370-375). | V:src |
| 3 | TCP send buffer: at most 128 KiB; receive buffer: 128 KiB default, 4 MiB max (stack/socket.rs:464-474). 128 KiB per RTT caps upload at about 2.8 MiB/s at 45 ms. | V:src |
| 4 | Upload backpressure: `VpnWebSocket::forward` waits (`.wait(ctx)`) until the stack has queued the data, so the websocket is not read meanwhile (vpn/requestor.rs:253-279, vpn/network.rs:551-605). | V:src |
| 5 | Download has **no** bound toward the client. The actor's `ctx.binary` pushes into an unbounded `VecDeque` (actix-web-actors 4.3.1 `ws.rs:606-618`, used at vpn/requestor.rs:306-310). | V:src |
| 6 | Closing the websocket does **not** close the TCP connection. `stopped` only logs (vpn/requestor.rs:301-303), and a `Close` frame stops the actor (322-325). The stack connection stays open until the VM sends data (the send then fails → `SinkClosed`, vpn/network.rs:737-748). If the VM sends nothing, the keep-alive holds it open. Also, a `Close` from the client throws away downstream data that is still on the way: no half-close. | V:src |
| 7 | The requestor stack never listens (no `bind`/`listen` in `vpn/` or `utils/networking/src/vpn/`). Inbound connections are only logged (vpn/network.rs:708-716). ya-smoltcp answers a SYN that matches no socket with RST (yasmol/iface/interface.rs:2121-2153), echo requests with echo replies (1967-1978), and UDP with port unreachable (2098-2103). So VM → requestor TCP is not supported today. | V:src |
| 8 | Requestor frames go out with `push_raw_as` to `/udp/net/{P}/vpn/{net}/raw` (vpn/network.rs:776-780, 895-900). Each frame is one GSB push on one ordered push stream per (caller, callee) pair (p2p/mod.rs docs). So all VPN connections to one provider share one stream: a bulk transfer holds up the keystrokes of other sessions. | V:src |
| 9 | Raw sockets `/net/{net}/raw/from/{src}/to/{dst}` exist but are disabled unless `YA_VPN_RAW_SOCKET_ENABLED` is set (vpn/requestor.rs:343-362). Their frames bypass smoltcp (421-463). While one is open, **all** frames from that node go to it, including TCP meant for the stack (vpn/network.rs:631-692). | V:src |
| 10 | The requestor's MAC is `A0:13` + its IPv4 address (vpn/network.rs:934-947). The exe-unit relies on that rule (eu/network/vpn.rs:76-78, 184-198). | V:src |
| 11 | The exe-unit does not check who sends frames. The ACL is passed in but unused ("TODO", eu/network/vpn.rs:82-84). `handle_packet` writes any caller's frame to the VM and learns node→IP from it (119-158). The ACL check for `VpnControl` is commented out (379-381). Whoever knows the network ID (a random UUID) can reach the VM. | V:src |
| 12 | The exe-unit already holds the agreement's requestor ID, with the `Control` role (`control_acl`, eu/lib.rs:215-220), and passes that ACL to `start_vpn` (eu/runtime/process.rs:405). | V:src |
| 13 | The exe-unit already runs a TCP stack toward the VM: the INET (outbound) module, ya-relay-stack on ya-smoltcp (eu/network/inet.rs:25-41, 148-171). | V:src |
| 14 | The frame link from the exe-unit to the runtime is UDP on 127.0.0.1 with 2 MiB buffers requested (eu/network.rs:36, 52-54, 83-110). Linux caps that at `rmem_max`, about 208 KiB by default (ya-runtime-vm/docs/networking.md:23). Both sides also support a TCP stream link (eu/network.rs:249-286; rt/runtime/src/openvmm_adapter.rs:433-458). | V:src |
| 15 | Measured, stream mode, about 45 ms: download 5.0-6.2 MiB/s, upload 1.77-1.92 (NA1-3); at 1 % loss 0.34-0.39 / 0.41-0.49 (NFA1-3); at 0.1 % loss 1.2 / 1.33 (NPA1). Idle 300 s survived in every run. | V:meas |

---

## 3. Question 1: where the reliable stream runs

### 3.1 Two options

* **GSB.** The requestor yagna calls the exe-unit through the provider's
  yagna. Remote calls reach the provider's local bus with the authenticated
  caller (`forward_call`, p2p/service.rs:654-680). Each call has its own QUIC
  stream (p2p/transport.rs:119-127). Streaming replies are flow-controlled
  (gsb/docs/flow-control.md: 1 MiB default window). **The provider's yagna
  needs no code.** [V:src]
* **Data channel.** The requestor yagna opens a stream straight to the
  exe-unit's own endpoint `E`, on the connection that `E` dialed. Today `E`
  refuses every incoming stream (core/data-channel/src/client.rs:201,
  272-277) [V:src]. This option needs `E` to accept requestor-opened streams.

### 3.2 Comparison

| | GSB through both yagnas | Data channel |
|---|---|---|
| Code [E] | ~350 exe-unit + ~450 requestor + ~100 model; 0 in provider yagna | GSB's, plus ~600: an eager session per VPN activity, R→E streams, a stream gate on `E`, (net, ip) → `E` lookup, an in-process stream API in `core/net` |
| Who may open | caller authenticated by golem-p2p (p2p/transport.rs:336-339); the exe-unit checks it against the agreement's requestor | the stream's `from` is verified by golem-p2p; `E` accepts only the agreement's requestor `R` (data-channel design 4.3) |
| New inbound path | none: same direction and addressing as today's `VpnControl` (`/net/{P}/vpn/{net}`) | yes: `E` starts accepting streams (today all are refused) |
| Copies | VM → exe-unit → local GSB → provider yagna → QUIC → requestor yagna → websocket | VM → exe-unit → QUIC → requestor yagna → websocket |
| Provider yagna CPU | every byte, in 64 KiB to 1 MiB messages instead of 1.2 KB frames | none |
| Window per connection | down: 1 MiB GSB credit; up: 1 write of ≤ 1 MiB per RTT → ≤ 22 MiB/s at 45 ms [E] | QUIC stream window 1.25 MB each way → ≤ 26 MiB/s at 45 ms [E] |
| QUIC streams | 2 per connection, on the R↔P connection, sharing its 256-stream limit (golem-p2p endpoint.rs:490-491 [V:src]) with all other GSB calls | 1 per connection, on the R↔E connection |
| Availability | whenever both yagnas have the feature | only with the data channel on (default `off`, its review decision R1) and a session up |
| Fallback | today's frame path | GSB path |

Earlier measurements (from the brief, not checked again here): gftp over GSB
was limited by the provider's yagna at about 5 MiB/s before 1 MiB chunks; the
data channel reached 63 MiB/s.

### 3.3 Decision

**Stage it: GSB first, data channel later, only if measured to be needed.**
[D] Why:

* The per-connection limits are about the same (22 vs 26 MiB/s at 45 ms [E]).
  Both are 4-10 times today's numbers. The data channel wins on the
  provider yagna's CPU and on providers with many VMs, not on one SSH session.
* GSB adds no new inbound path and no new trust. The exe-unit check is new
  code, but the call path is the one `VpnControl` uses today.
* The data channel is `off` by default and sets its session up lazily, at the
  first gftp download (eu/data_channel.rs:1-7). The VPN would make that
  session eager.

### 3.4 Bounding the new requestor → exe-unit byte path (the "security trap")

The owner skipped data channel uploads as "a possible security trap". The
proxy is a new path from the requestor into the provider. It is bounded as
follows (all [D], checks at the exe-unit):

1. **Who.** The caller must equal the agreement's requestor ID:
   `acl.has_access(caller, Control)` (fact 12). This is stricter than today's
   frames (fact 11).
2. **Which network.** The network ID must be one of
   `deployment.networks`, which the requestor set with its own `Deploy`.
3. **Which target.** The IP must be this VM's `node_ip` in that network. Any
   port is allowed. Not allowed: other VMs (VM↔VM traffic stays on frames),
   the INET interface, the guest's loopback, and anything on the provider host.
4. **Never a host socket.** The proxy never calls `connect()` on the
   provider's network. (b) only emits frames on this VM's VPN link; (a) only
   connects inside the guest, and only to an address of the VPN interface.
   The INET module does open host sockets, but only through the manifest's
   URL validator (eu/network/inet.rs); the proxy has nothing like that and
   needs nothing like it.
5. **What.** The payload is opaque bytes into the VM's TCP: what the
   requestor can already send today as TCP segments over the VPN. Nothing is
   written to provider disk, and nothing is parsed by the exe-unit or yagna
   beyond the header.
6. **How much.** Per exe-unit: at most 32 open connections; opens limited to
   10/s (burst 20); a write of at most 1 MiB; connect timeout at most 30 s;
   memory per connection bounded (section 6.2). All are configurable.
7. **How long.** All connections are reset when the activity ends, the VPN
   is stopped, or the requestor removes the network.
8. **Data channel stage.** `E` accepts a stream only if all of these hold:
   `from == R` (verified by golem-p2p), the stream starts with the TCP-proxy
   preamble, and checks 2-7 pass. Every other stream is reset, as today.

A malicious provider sees the requestor's plaintext at the exe-unit. Today
it sees the same in the frames, and it runs the VM anyway. It gains no path
toward the requestor: there is no requestor-side handler in the GSB stages,
and in the data channel stage the R→E direction is the only new one.

---

## 4. Question 2: the last hop into the VM

### 4.1 (a) Guest agent connect-and-pipe over vsock

* **What exists.** The agent talks to the host on one vsock control channel
  (port 1024): postcard frames with a CRC, `MAX_FRAME` 1 MiB, protocol
  version 3, and the `READY` version must match exactly
  (rt/agent-protocol/src/lib.rs:12-14; rt/runtime/src/guest_agent_comm.rs:67-72).
  The agent is single-threaded, one epoll loop (rt/guest-agent/src/linux/service.rs:135-186).
  There is no TCP or connect command today. [V:src]
* **OpenVMM's vsock already allows host-initiated connections.** The host
  connects to the relay's base Unix socket and writes `CONNECT <port>\n`
  (Firecracker-style hybrid vsock; ovmm/support/hybrid_vsock/src/lib.rs:96-121;
  ovmm/vm/devices/virtio/virtio_vsock/src/lib.rs:95-101, 532;
  connections.rs:92, 174, 729). The runtime already binds that listener
  (rt/runtime/src/vmrt.rs:94-107) but uses only guest-initiated port 1024.
  Per connection the relay offers credit-based flow control (connections.rs:665),
  half-close through SHUTDOWN flags (295-320), 64 KiB host-side buffers, and
  at most 1024 active connections (40-43). [V:src]
* **Smallest addition:** one vsock listener in the agent, one vsock
  connection per TCP connection, a small header, then raw bytes. Section 8
  has the proposal.
* **Inside the VM:** the agent connects to the VM's own VPN address, so the
  kernel routes over loopback. The service sees **the VM's own VPN IP** as
  the source, not the requestor's. Guest firewall rules tied to `eth0` do not
  apply. sshd logs show the VM's IP. Services that allow only the requestor's
  exact IP refuse. Subnet-wide rules still match. [A: standard Linux routing]
* **Pros:** the guest kernel's TCP; lossless with flow control from end to
  end (vsock credit); no TCP code in yagna. **Cons:** needs the runtime owner,
  a new runtime release and a new guest image; changes the source address;
  VM runtime only.

### 4.2 (b) A TCP stack in the exe-unit on the VM's frame link

* **How.** The exe-unit `Vpn` actor already owns the VM's frame link
  (eu/network/vpn.rs:154, 298-330). It gets a smoltcp interface with the
  **requestor's VPN IP and MAC** (fact 10). Demux of frames coming from the
  VM:
  * TCP to the requestor IP whose 4-tuple belongs to a proxy connection: to
    the local stack;
  * ARP for the requestor IP: to the local stack *and* forwarded, as today
    (both answer with the same deterministic MAC);
  * everything else: forwarded as today.

  Frames from the stack go only to this VM, never to other nodes. Local
  ports come from 49152-65535, avoiding 4-tuples seen recently in frames
  toward the requestor (the legacy stack picks random ports in 1000-65535,
  stack/port.rs:13-17). [D]
* **Inside the VM:** nothing changes. Same source IP and MAC as today, eth0
  firewall rules apply. Only the source port range differs. [D]
* **Which stack.** See 4.4. ya-smoltcp is out: the owner ruled it out, and
  its timer bug also stalls on a local link (appendix A). smoltcp 0.14 is
  the choice.
* **Cost [E]:** ~450 lines plus tests, smoltcp 0.14 as a new exe-unit
  dependency. It builds with the branch's toolchain (Rust 1.97.0,
  `mise.toml`) [V:test].

### 4.3 (c) Other options checked

* **The runtime's INET interface.** It carries only connections that the VM
  starts; the exe-unit's INET stack terminates them (eu/network/inet.rs). It
  cannot carry a connection from the outside into the VM. Rejected. [V:src]
* **OpenVMM's `consomme`** (a user-mode NAT with its own TCP stack). It has
  host → guest port forwarding (`bind_tcp_port`,
  ovmm/vm/devices/net/net_consomme/consomme/src/tcp.rs:1150) [V:src]. But it
  is another user-space TCP stack, it needs a third NIC in the guest, and it
  would show the NAT gateway's address as the source. No better than (a).
  Not checked further. [A]
* **Processes inside the guest via the runtime API** (e.g. a `socat` run with
  `RunProcess`). Output goes through `QueryOutput` and there is no stdin
  stream (rt/agent-protocol/src/lib.rs:41-58), so it cannot be a duplex pipe.
  Rejected. [V:src]
* **A lossless frame link.** Switch the exe-unit ↔ runtime VPN link from UDP
  to the TCP stream mode that both sides support (fact 14). This is not a
  last hop, but it would remove the one place where (b) can lose frames
  (4.4). It is a measurement item in stage 1. [A: the runtime applies
  backpressure instead of dropping in TCP mode; to check in
  rt/runtime/src/net_socket.rs:425-480]

### 4.4 The state of smoltcp, for (b)

| | ya-smoltcp 0.1.0 (fork of about 0.8, 2021) | smoltcp 0.14.0 (2026-08-17) |
|---|---|---|
| MSRV | old | 1.91 (`rust-version`, Cargo.toml:14); yagna builds with 1.97.0 |
| Retransmit timer | cleared by any ACK with `ack_len != 0` (yasmol/socket/tcp.rs:1643-1648) and armed again only after a send that empties the queue (2354-2358). So a partial ACK at the tail of a burst leaves lost data with no timer. | RFC 6298 5.2/5.3: an ACK of everything stops the timer; an ACK of new data restarts it (smol14/socket/tcp.rs:2174-2189). Fixed in 0.13.0 (#1018, #1023, CHANGELOG). |
| Congestion control | none | `None` / `Reno` / `Cubic`; the default is `None` unless a feature is on (`socket-tcp-reno`, `socket-tcp-cubic`; smol14/socket/tcp/congestion.rs:54-78) |
| Fast retransmit | rewinds to the first unacked byte, resends everything in flight (yasmol/socket/tcp.rs:2073-2086) | resends only the first unacked segment (smol14/socket/tcp.rs:2491-2502, 2634-2641); an RTO still rewinds (2477-2486) |
| SACK as sender | not used | still not used: peer SACK blocks are not read; SACK appears only when building replies (smol14/socket/tcp.rs:1497-1525) |
| Minimum RTO | 10 ms (yasmol/socket/tcp.rs:67) | 1000 ms, a constant (smol14/socket/tcp.rs:155) |

All [V:src]. Other Rust stacks were not evaluated in depth; none is as
widely used as smoltcp [A].

**Simulation** (appendix A; smoltcp ↔ smoltcp in virtual time; [V:test]):

* **Lossless local link** (0.2 ms RTT): every variant moves about 120 MiB/s
  in bulk. The local hop is not the limit. CPU is not modelled.
* **Request/response with loss** (send 32 KiB, wait until it is read):
  * ya-smoltcp **never finished** at 1 % loss (10 of 10 runs, local and
    45 ms) and finished only 5 of 10 runs at 0.1 % loss. The sender sits in
    ESTABLISHED with 2-6 KiB unacked and never retransmits. This is the
    timer bug. In the lab, with a Linux peer, the stalls lasted 60-90 s
    (given in the brief).
  * smoltcp 0.14 finished every run; the longest pause was 1-3 s.
* **Bulk with 1 % loss on the local link:** smoltcp 0.14 drops to 2-5 MiB/s
  with 1 s gaps, because of the 1 s minimum RTO. ya-smoltcp keeps 60-83
  MiB/s. At 0.1 % loss, 0.14 with Cubic stays near 120 MiB/s.

**Conclusion for (b):** use smoltcp 0.14 with `socket-tcp-cubic`. Its
weaknesses (no SACK as sender, 1 s minimum RTO) matter only if the local link
loses frames. So stage 1 measures local drops (`Udp RcvbufErrors`, which the
harness already reads) and tries the TCP-mode frame link if drops show up.
Per-connection send buffer: 128 KiB, under the runtime's real UDP buffer
(fact 14). [D]

### 4.5 Order and fallback

1. Stage 1 ships (b). It works with runtime 0.6.0 (measured config) and any
   runtime that has VPN today. [D]
2. When a runtime offers (a), the exe-unit prefers it.
   `YA_VPN_TCP_PROXY_HOP=auto|agent|stack` overrides that for tests. [D]
3. **How the exe-unit detects (a).** It calls `CreateNetwork` with the new
   interface value (section 8). Runtime 0.6.0 rejects unknown values with an
   error (`from_i32` → "invalid network interface type",
   rt/runtime/src/lib.rs:518-526) [V:src]; the exe-unit then uses (b).
   Older (0.5.x) runtimes: [A], check.
4. (b) stays as the fallback while old runtimes are in use. That is the only
   remaining justification for a TCP stack in the exe-unit.

---

## 5. Question 3: what stays on the frame VPN

### 5.1 Unchanged

* VM ↔ VM traffic: frames through the exe-units, as today
  (eu/network/vpn.rs:161-239). With (b), the demux takes only the proxy's own
  4-tuples; everything else is forwarded as before.
* Raw sockets (fact 9): unchanged. Because TCP no longer travels as frames,
  a raw socket no longer swallows the proxy's TCP traffic.
* UDP and ICMP from the requestor: possible only through raw sockets, today
  and after this change. There is no UDP websocket endpoint
  (vpn/requestor.rs:45-58). [V:src]
* VM → requestor TCP: unsupported today (fact 7) and after.
* The uncommitted datagram work: the requestor's stack no longer sends TCP,
  so the datagram design's main risk (smoltcp as sender) no longer applies to
  requestor → VM TCP. The "local stack" mark (`core/net/src/vpn.rs`,
  uncommitted) is still needed for raw sockets and for the legacy path while
  it exists.

### 5.2 Does the requestor still need a stack?

**No TCP stack.** [D] After the proxy, the requestor's own VPN address
receives only:

* ARP from VMs;
* pings;
* the odd stray SYN or UDP datagram.

A stateless responder handles them: ARP reply, ICMP echo reply, TCP RST,
UDP port unreachable. That keeps today's visible behaviour (fact 7): `ping`
from the VM works and connections are refused rather than timing out. It is
about 200 lines, written by hand with the checksum helpers of the
uncommitted `p2p/router.rs:390-472`. It uses no smoltcp. [E]

### 5.3 smoltcp uses that remain, and why

| Use | Where | Why kept | Until |
|---|---|---|---|
| smoltcp 0.14 TCP stack (new) | exe-unit, last hop (b) | today the only way into the VM is Ethernet frames; starting TCP there needs a TCP implementation | runtimes without (a) are gone |
| ya-smoltcp, requestor stack | core/vpn (ya-relay-stack) | `auto` fallback to providers without stage 1 | stage 5 removes it |
| ya-smoltcp, INET stack | eu/network/inet.rs | outbound internet; out of scope. It has the same timer bug. Suggested follow-up: move it onto the stage 1 smoltcp 0.14 module. | follow-up |
| ya-smoltcp `wire` types inside ya-relay-stack's packet parsers | utils/networking (stack/packet.rs:6) | parsing only, used by the exe-unit's frame forwarding; no stack | follow-up |
| ya-smoltcp, dev-dependency | core/net/Cargo.toml:80 (uncommitted) | test-only packet checks | — |
| smoltcp 0.10 via ya-relay-client | core/net hybrid backend | legacy net backend, not the golem-p2p path | out of scope |

---

## 6. Question 4: semantics of the websocket TCP endpoint

### 6.1 Behaviour

| Topic | Today | With the proxy [D] |
|---|---|---|
| Connect | stack connect, then websocket upgrade (fact 1) | `VpnTcpOpen`, wait for `Connected`, then the upgrade |
| Connect errors | timeout 504; RST 400; unknown net 404; not owner 403 | Refused 400; Timeout 504; Unreachable (provider not reached) 504; Forbidden 403; unknown net or IP 404/400 as today; **Busy 503** (new: limits); `on` with an old provider: 502 |
| Connect timeout | 5 s | the requestor asks for 5 s; the exe-unit caps at 30 s; the requestor waits 5 s + 10 s for the first answer |
| Client sends ws `Close` | actor stops; TCP left open (fact 6) | **upstream FIN at once**, after buffered bytes. Downstream keeps flowing until the VM's FIN, then ws `Close(1000)`. |
| Client vanishes (TCP gone, or no pong for 10 s) | actor stops; TCP left open | **abort**: RST to the VM at once |
| VM sends FIN | `Disconnected` → actor stops, no `Close` frame [A] | remaining data, then ws `Close(1000)`. Client data is still taken until its `Close` reply (RFC 6455), then upstream FIN. No reply within 10 s → abort. |
| VM sends RST | as for FIN | ws `Close(1011, "reset")` |
| Idle | ws ping every 5 s, client timeout 10 s (vpn/requestor.rs:23-24, 286-293); 300 s idle survives (fact 15) | the same ws heartbeat; no idle timeout in the proxy; GSB streams have none (gsb/docs/flow-control.md); iroh keeps the connection alive (iroh quic.rs:157-159) [V:src]. (b): no keep-alive or timeout toward the local VM. |
| Ordering | one stream per provider for all frames (fact 8) | per connection: one ordered downstream stream; sequential upstream writes, checked by offset |
| Parallel connections | share one push stream (head-of-line blocking) | independent streams; limits in 6.2 |
| Source address in the VM | requestor VPN IP and MAC, random port 1000-65535 | (b): the same IP and MAC, port 49152-65535; (a): the VM's own VPN IP, over loopback (4.1) |
| Survives a QUIC connection loss | yes, up to the stack's 120 s timeout (smoltcp and the VM retransmit; the push stream reopens) [A] | **no**: the stream breaks and the connection is reset (risk 1) |

**Slow close.** The 90 s linger is reported in the brief; its exact cause
was not reproduced here [A]. These mechanisms were found by reading
(fact 6): a closed websocket leaves the TCP connection open, kept up by
30 s keep-alives, until the VM writes. The new rules end every connection
explicitly, at once, from both sides. The exe-unit drops its state when
both FINs are done or on a reset. smoltcp 0.14 keeps a closed socket's slot
for 10 s (`CLOSE_DELAY`, smol14/socket/tcp.rs:301); that is not visible to
anyone. Stage 2 adds a close-time measurement.

### 6.2 Backpressure and memory, per connection [D, E]

* **Upstream.**
  * The requestor reads the websocket into a buffer of at most 1 MiB and
    keeps at most one `VpnTcpWrite` in flight. While the buffer is full it
    stops reading the websocket, so actix stops reading the socket.
  * The exe-unit answers a write once its bytes are in the last hop's send
    buffer: smoltcp's 128 KiB, or the vsock socket.
  * Memory: ≤ 1 MiB at the requestor, ≤ 1 MiB passing through the
    provider's yagna, ≤ 1 MiB + 128 KiB at the exe-unit.
* **Downstream.**
  * The exe-unit reads at most 64 KiB at a time from the last hop, only
    while it has GSB credit.
  * Window: 1 MiB (the provider yagna's `call_stream` default,
    gsb/src/connection.rs:181-188) plus up to 16 × 64 KiB in the mpsc
    channel of `serve_call` (p2p/transport.rs:519). Then the QUIC stream
    window (1.25 MB, data-channel design item 12).
  * The requestor end must be bounded too: a **new websocket writer** with a
    bounded channel as the response body (`ws::handshake` +
    `HttpResponse::streaming`), so a slow client stops the stream. Today's
    actor writer is unbounded (fact 5).
* **Worst case [E]:** about 2-3 MiB per connection on each hop when the
  client stalls. With the default limit of 32 connections per exe-unit,
  about 64-100 MiB on a provider yagna. Today's download path to a slow
  client has no bound at all. The data channel stage takes the provider's
  yagna out of this path.
* **Two limits.** At most 64 proxied connections per (requestor, provider)
  pair, because each needs 2 of the 256 QUIC streams (section 3.2). At most
  32 per exe-unit.

---

## 7. Question 5: wire protocol

### 7.1 GSB (stages 1-3) [D]

Messages in `core/model/src/activity.rs` (feature `activity`), next to
`VpnControl`.

Addresses (the requestor sends as `R`, using the `/from/{R}/to/{P}` form):

* `/net/{P}/vpn/{net}/tcp/{ip}/VpnTcpOpen`
* `/net/{P}/vpn/{net}/tcp/{ip}/VpnTcpWrite`

The exe-unit binds `/public/vpn/{net}/tcp/{ip}`. Putting the IP in the
address keeps two VMs of one provider in the same network apart. Today they
would collide on `/public/vpn/{net}/raw` [A].

```rust
/// Streaming. Item = VpnTcpEvent, Error = VpnTcpError.
pub struct VpnTcpOpen {
    pub version: u16,            // 1
    pub conn_id: String,         // 128-bit random, hex; chosen by the requestor
    pub port: u16,
    pub connect_timeout_ms: u32, // requestor: 5000; exe-unit caps at 30000
}
pub enum VpnTcpEvent {
    Connected { local_port: u16 },   // first item, once
    Data(Vec<u8>),                   // 1..=64 KiB
    Eof,                             // the VM sent FIN; no more Data
    Closed,                          // both directions done; last item
}
/// Item = u64 (bytes accepted so far), Error = VpnTcpError.
pub struct VpnTcpWrite {
    pub conn_id: String,
    pub offset: u64,             // must equal the bytes accepted so far
    pub data: Vec<u8>,           // 0..=1 MiB
    pub fin: bool,               // upstream FIN after `data`
    pub reset: bool,             // abort (RST to the VM)
}
pub enum VpnTcpError {
    Refused, Timeout, Unreachable, Forbidden, Busy,
    BadRequest(String), Reset, UnknownConnection, Internal(String),
}
```

Rules:

* **Opening.** One `VpnTcpOpen` per connection; its reply stream lives as
  long as the connection.
* **Aborting.** If the caller drops the stream, GSB sends `CallCancel`
  (gsb/docs/flow-control.md). The provider yagna's `forward_call` drops the
  local call when the remote caller goes away (p2p/service.rs:663-666)
  [V:src]. Either way the exe-unit resets the VM connection.
  `VpnTcpWrite{reset}` aborts explicitly.
* **Writes** are strictly sequential. A wrong `offset` or an unknown
  `conn_id` ends the connection with `Reset` / `UnknownConnection`.
* **Errors.** The stream ends with `Err(..)` on any error after `Connected`.
  Any error that is not a `VpnTcpError` (for example "no service at
  address", from an old exe-unit or yagna) means "not supported": `auto`
  falls back to the frame path and remembers that per (net, IP) for 10
  minutes. A `VpnTcpError` never causes a fallback, so the legacy path and
  the proxy never serve the same VM at the same time (this also avoids
  port collisions in (b)).

### 7.2 Data channel (stage 4) [D]

The requestor opens one bidirectional stream per connection on `E`'s
connection and writes:

* the preamble `D7 47 54 01` (`0xD7 'G' 'T' 1`), which differs from the push
  preamble `D7 47 55 01` (p2p/transport.rs:33) and the data channel's
  `D7 47 44 01`;
* `OPEN` in the data channel's frame format (`len:u32be kind:u8` + JSON,
  ≤ 1 KiB): `{network_id, ip, port, connect_timeout_ms}`.

`E` answers with `ACCEPT {local_port}` or `ERROR {code, message}` + FIN, as in
the data channel design 6.3. After `ACCEPT`, **raw bytes** flow both ways
with no framing. QUIC FIN is the half-close. `RESET_STREAM` /
`STOP_SENDING` with code `0x102` (`VPN_TCP_RESET`) is the abort. QUIC flow
control is the backpressure.

`E` lists its VPN targets `(network_id, ip)` in its `DataChannelOffer`. The
requestor accepts a target only if its own VPN table maps that IP to the
offer's provider `P`.

### 7.3 Limits and timeouts (defaults, configurable) [D]

| Limit | Value |
|---|---|
| Open connections per exe-unit | 32 |
| Proxied connections per requestor → provider pair | 64 |
| Opens per (requestor, exe-unit) | 10/s, burst 20 |
| Write size | ≤ 1 MiB |
| Data item size | ≤ 64 KiB |
| `OPEN` header | ≤ 1 KiB |
| Connect timeout | ≤ 30 s (default 5 s) |
| Answer to `Eof` (ws `Close` reply) | 10 s |
| Idle timeout | none |

---

## 8. Proposal for the runtime owner: connect-and-pipe in the guest agent

**Goal.** yagna wants to open a TCP connection to `vm_vpn_ip:port` *from
inside* the guest and get a plain duplex byte pipe to it on the host. Today it
needs a user-space TCP stack on the VPN frame link for that. With this
feature, yagna needs no stack for runtimes that have it.

**Agent (crates/guest-agent).**

* Listen on vsock port **1025** (`PROXY_PORT`). The control channel (1024)
  and its messages stay as they are. One vsock connection carries one TCP
  connection.
* **Host → agent**, the first frame: length-prefixed postcard with CRC, as
  the control channel uses:
  ```rust
  pub struct ProxyOpen { pub version: u16, pub iface: u16 /* VPN */, pub addr: [u8; 16] /* v4-mapped */, pub port: u16, pub connect_timeout_ms: u32 }
  pub enum ProxyResult { Connected { local_port: u16 }, Failed { errno: u32 } }
  ```
* **Target check.** `addr` must be an address currently assigned to the VPN
  interface (the agent set it with `Network`). Otherwise `EACCES`. No
  loopback, no INET interface, no other hosts.
* **Connect.** Nonblocking, with a timer ≤ `connect_timeout_ms` (capped at
  30 s). `errno` reports the failure: `ECONNREFUSED`, `ETIMEDOUT`,
  `EHOSTUNREACH`, `EACCES`, `EMFILE`/`EAGAIN` (limit).
* **After `Connected`:** raw bytes both ways. `shutdown(SHUT_WR)` on one
  side becomes `shutdown(SHUT_WR)` on the other; OpenVMM already passes the
  SHUTDOWN flags through (virtio_vsock/src/connections.rs:295-320).
* **Abort.**
  * The vsock side goes away before both directions finished: set
    `SO_LINGER {on, 0}` on the TCP socket and close it (RST to the guest
    application).
  * The guest application resets: close vsock with both directions shut
    down. The host sees read EOF, and its next write fails.
* **Limits.** At most 64 proxied connections; buffers of 64 KiB per
  direction, or `splice` through a pipe. The epoll loop must stay fair: a
  bounded amount of work per event, so bulk traffic cannot starve process
  control or exit reporting.
* **Estimate [E]:** about 300 lines in the agent and 60 in agent-protocol,
  plus tests.

**Host (crates/runtime).**

* Advertise a capability string, e.g. `"vpn-connect"`, in
  `golem.runtime.capabilities` (rt/runtime/src/lib.rs:473).
* Runtime API: a new `NetworkInterface` value, `VPN_CONNECT = 2`, in yagna's
  `exe-unit/runtime-api/src/runtime.proto:128-131` (the runtime takes
  `ya-runtime-api` from yagna by git rev). `CreateNetwork { interface:
  VPN_CONNECT, networks: [] }` returns `unix_stream: <path>`.
* Two ways to serve `<path>`; the owner chooses:
  1. **A runtime relay (preferred, runtime-neutral contract).** The runtime
     listens on `<path>`. For each accepted connection it connects to the
     vsock base socket, writes `CONNECT 1025\n`, reads `OK ...`, then copies
     bytes both ways. About 100 lines with the existing `LocalListener` /
     `pal_async`. The exe-unit then speaks only `ProxyOpen`/`ProxyResult`
     and raw bytes.
  2. **Hand out the vsock base path directly.** The exe-unit writes
     `CONNECT 1025\n` itself. No host code and no extra copy, but yagna then
     depends on OpenVMM's hybrid-vsock handshake.
* Windows: the local sockets are already Unix sockets on both systems
  (rt/runtime/src/local_socket.rs). [V:src]

**Versioning.** The agent and the runtime ship together in one package (the
guest image is built with the runtime), and `READY` enforces the version, so
adding the listener needs no version negotiation. Bump the control `VERSION`
to 4 only if the owner wants the capability tied to the protocol version.
Old runtimes reject `VPN_CONNECT` (section 4.5), and yagna falls back to (b).

**Questions for the owner.**

1. Port 1025 and these header shapes, or a different framing?
2. Relay in the runtime, or the vsock path handed out?
3. How to keep bulk proxy traffic from starving the single epoll loop:
   per-event budgets, or a separate thread for the proxy?
4. Is the source-address change (4.1) acceptable as the default, or should
   yagna prefer (b) whenever the exact requestor address matters?
5. Throughput of OpenVMM's vsock relay with 64 KiB host buffers: is there a
   known ceiling? [A: not measured here]

---

## 9. Question 6: stages and measurements

Each stage sits behind `YA_VPN_TCP_PROXY` (requestor: `off|auto|on`;
exe-unit: `off|on`), default `off`, and can ship alone. Line counts are
estimates [E].

### Stage 1: exe-unit proxy service with last hop (b)

* **Size:** about 800 lines of code and 500 of tests.
* **Files:**
  * `core/model/src/activity.rs`: the messages (7.1);
  * new `eu/network/tcp_proxy.rs`: handlers, authorization (3.4), connection
    table, limits;
  * new `eu/network/vm_tcp.rs`: smoltcp 0.14 interface, socket set, poll
    timer, demux;
  * `eu/network/vpn.rs`: the demux hook in the `StreamHandler`
    (298-330) and the binding in `started` (245-278);
  * `exe-unit/Cargo.toml`: smoltcp 0.14 with `default-features = false`,
    `std, medium-ethernet, proto-ipv4, socket-tcp, socket-tcp-cubic`.
* **Tests:** a fake VM, i.e. a second smoltcp 0.14 interface on the frame
  channel, as in appendix A. Cases:
  * connect: OK, refused (RST), timeout;
  * 64 MiB each way, checked with SHA;
  * half-close each way; reset each way;
  * 32 parallel connections; the 33rd gets `Busy`;
  * wrong caller, network or IP → `Forbidden`;
  * frames of other 4-tuples are still forwarded;
  * ARP for the requestor IP is answered with `A0:13:<ip>`;
  * the activity ends → all connections reset.
* **Local real-VM test:** on master, `orch.py local` plus a small probe
  client (an example binary) that calls `VpnTcpOpen` against the VM's sshd
  and reads the banner.
* **Measure:** local frame drops (`Udp RcvbufErrors`) during a 1 GiB
  transfer on the UDP link, then on the TCP-mode link (4.3).

### Stage 2: requestor websocket over the proxy

* **Size:** about 550 lines of code and 350 of tests.
* **Files:**
  * `vpn/requestor.rs`: a new websocket handler: bounded writer, close rules
    (6.1), writer loop;
  * `vpn/network.rs`: resolve IP → node; the `auto` fallback cache;
  * `vpn/lib.rs`: the switch.
* **Tests:** with a mock exe-unit service on a local bus:
  * every row of the table in 6.1;
  * a stalled client keeps requestor memory bounded (RSS check);
  * the fallback on "no service" happens, and never on a `VpnTcpError`.
* **Two-machine run:** see 9.1.

### Stage 3: last hop (a), once the runtime offers it

* **Size:** about 200 lines of code and 150 of tests in yagna; about 400 in
  the runtime (section 8).
* **Files:**
  * new `eu/network/vm_connect.rs`: Unix socket, `ProxyOpen`, then piping;
  * `exe-unit/runtime-api/src/runtime.proto`: the enum value;
  * `tcp_proxy.rs`: hop selection (4.5).
* **Tests:** a fake agent on a Unix socket (connect, errors, half-close,
  reset); a real VM with the new runtime through `orch.py local`.

### Stage 4: data channel transport

* **Size:** about 600 lines of code and 400 of tests.
* **Files:**
  * `core/data-channel/src/proto.rs`: preamble, `Open::Tcp`;
  * `core/data-channel/src/client.rs`: an incoming-stream gate instead of
    `refuse_incoming` (272-277);
  * `eu/data_channel.rs`: an eager session when the deployment has
    networks; VPN targets in the offer;
  * `core/activity/src/data_channel.rs`: check the targets;
  * `p2p/data.rs`: an in-process API to open a stream to an admitted `E`;
  * `vpn/`: transport choice (data channel, then GSB, then frames).
* **Tests:**
  * a stream from a non-`R` peer, or with the wrong preamble, is reset;
  * a target that does not belong to `P` is refused;
  * the GSB fallback works.

### Stage 5: defaults, then removing the requestor's TCP stack

* **Size:** +200 / −450 lines.
* **Defaults.** First `auto` on both sides, after stage 2 measurements.
* **Removal.** When the providers on the network run stage 1 (the golem-p2p
  network has no backward compatibility), replace ya-relay-stack in
  `vpn/network.rs` with the stateless responder (5.2). Then remove
  ya-smoltcp from `core/vpn/Cargo.toml`.
* **Tests:** ARP, echo, RST and port unreachable replies, checked with a
  packet parser in dev-dependencies.

### 9.1 Two-machine measurement plan

Harness: `orch.py` and `req.py` (scratchpad `ssh-vpn/`, still present; a
copy is in `/home/ubuntu/yagna-test/datagrams/natlab/scripts/`), driven like
`natlab.sh`. Runtime 0.6.0, image as on 2026-12-11.

**Harness changes (about 60 lines):**

* pass `YA_VPN_TCP_PROXY` and `YA_VPN_TCP_PROXY_HOP` per side (like
  `datagram_env`, orch.py:48-56), plus a generic `SSHVPN_PROV_ENV`;
* sample the exe-unit's CPU (the work moves there);
* a `close` test: the time from `ssh` exit until the VM shows no socket for
  that 4-tuple, and until the requestor and exe-unit counters show 0 open
  connections;
* `parallel:8:16`.

**Runs, interleaved, 3 of each:**

| Label | Setting |
|---|---|
| PA | proxy `off` (baseline, as NA) |
| PB | proxy `on` both sides, hop (b) |
| PC | `on`, the TCP-mode frame link (if stage 1 found drops) |
| PD | stage 3: hop (a) |
| PE | stage 4: data channel |

The test set is natlab.sh `FULL` + `close` + `parallel:8:16`. Loss runs
(1 % and 0.1 %, netem on `p2p-natlab` as on 2026-12-11) need the owner's
go-ahead again.

**Metrics:**

* MiB/s up and down, single and parallel;
* echo p50 and p99, idle and under load;
* CPU of the provider yagna, exe-unit, requestor yagna and runtime;
* stall gaps (`stall_at_s`);
* idle survival;
* close time;
* host `Udp RcvbufErrors`;
* proxy counters (opens, refusals per reason, resets, bytes).

**"Better" means:**

* MiB/s higher in both directions at 0 % loss, and not lower under loss;
* p99 echo under load not worse;
* no stall > 2 s;
* close within 1 s;
* provider yagna CPU per MiB lower.

### 9.2 Expected gains [E]

| Metric | Today (V:meas) | Stage 2 (GSB + (b)) | Stage 4 (data channel) |
|---|---|---|---|
| Down, 0 % loss | 5.0-6.2 MiB/s | 10-20 | 15-25 |
| Up, 0 % loss | 1.77-1.92 | 8-20 (≤ 1 MiB per RTT) | 15-25 |
| Down/up, 1 % loss | 0.34-0.39 / 0.41-0.49 | 0.4-0.8: QUIC congestion control bound; no inner retransmissions | same |
| Down/up, 0.1 % loss | 1.2 / 1.33 | 1-3 | same |
| p99 echo under load | shared push stream (fact 8) | lower: connections no longer share a stream | same |
| Provider yagna CPU per MiB | baseline | −50 % or more (64 KiB to 1 MiB messages instead of 1.2 KB frames) | about 0 (moves to the exe-unit) |
| Close after a client exit | up to keep-alive / VM write (fact 6) | < 1 s | < 1 s |

---

## 10. Question 7: risks and open questions

| # | Risk or question | Status |
|---|---|---|
| 1 | A QUIC connection loss resets every proxied TCP connection; today TCP rides it out. iroh multipath keeps relay ↔ direct switches inside one connection, so only real connection losses count. Mitigation later: resumable streams. Measure: a run with a relay restart, if the owner allows it. | A |
| 2 | smoltcp 0.14's 1 s minimum RTO makes every local frame loss expensive (appendix A). Mitigation: the TCP-mode frame link, small send buffers, Cubic. | V:test (sim), local drop rate A |
| 3 | (a) changes the source address inside the VM and bypasses eth0 firewall rules (4.1). | A (standard Linux) |
| 4 | The websocket writer must be rebuilt to be bounded; actix-web-actors 4.3.1 is deprecated and has no write backpressure. | V:src (ws.rs:606-618) |
| 5 | GSB flow control on the requestor's in-process hop (core/vpn ↔ net) bounds memory as the doc describes. | A; stage 2 RSS test |
| 6 | The requestor's network identity equals the agreement's requestor ID (one app key). Otherwise the exe-unit refuses with `Forbidden`. | A; check with golem-js / yapapi |
| 7 | The `Deploy` node map includes the requestor's IP. (b) needs it for the local stack's address; fallback: the network gateway. | A; the exe-unit also learns nodes from frames (eu/network/vpn.rs:128-152), which suggests the map can be incomplete |
| 8 | 256 bidirectional streams per QUIC connection, shared with all GSB calls between R and P; the proxy caps itself at 64 connections per pair. | V:src (golem-p2p endpoint.rs:490-491) |
| 9 | Worst-case memory at a provider yagna with 32 stalled connections: about 64-100 MiB. | E; stage 2 test |
| 10 | Old (0.5.x) runtimes and the new `NetworkInterface` value. | 0.6.0: V:src (error); 0.5.x: A |
| 11 | vsock relay throughput (64 KiB host buffers) and fairness of the agent's epoll loop. | A; runtime owner |
| 12 | The exe-unit reads `YA_VPN_TCP_PROXY` from its environment; the provider agent must pass it through. | A |
| 13 | The data channel stage makes the session eager for every VPN activity: one more connection even if no TCP is used. | D |
| 14 | Removing the requestor stack without the responder would break `ping` to the requestor and turn "refused" into timeouts. | V:src (yasmol interface.rs:1967-1978, 2121-2153) |
| 15 | Today's exe-unit takes frames from any caller that knows the network ID (fact 11). Out of scope, but worth a separate fix: check the caller in `handle_packet`. | V:src |
| 16 | The exact cause of the reported 90 s close linger. | A; stage 2 `close` test |
| 17 | Mixed versions: an old requestor never opens; an old provider gives "no service" → `auto` falls back; the (b) demux leaves legacy 4-tuples alone. | V:src for today's paths; D for the new ones |
| 18 | Other Rust TCP stacks than smoltcp were not evaluated. | A |

---

## Appendix A: simulation of ya-smoltcp and smoltcp 0.14

* **Source:**
  `/tmp/claude-1000/s/981622117638/scratchpad/tcp-proxy/sim/src/main.rs`,
  results in `results-5seeds.tsv` next to it. The target directory was
  deleted. The scratchpad may be cleared, so the results are copied below.
* **Build:** `cargo +1.97.0 build --release`; smoltcp `=0.14.0` with
  `std, medium-ethernet, proto-ipv4, socket-tcp, socket-tcp-reno,
  socket-tcp-cubic` and no default features; ya-smoltcp `=0.1.0`. It built
  at the first attempt.
* **Setup:**
  * Two smoltcp interfaces, sender to receiver, in virtual time. The link
    has a fixed one-way delay, 1 Gbit/s, frame MTU 1234 and random loss on
    all frames except ARP.
  * Send buffer 128 KiB, receive buffer 256 KiB, Nagle off.
  * ya-smoltcp gets the ya-relay-stack defaults: timeout 120 s, keep-alive
    30 s, ACK delay 40 ms.
  * Workloads:
    * bulk: 32 MiB local, 8 MiB over 45 ms;
    * chunk32k: send 32 KiB, wait until the receiver has read it, repeat;
      8 MiB local, 4 MiB over 45 ms.
  * 5 seeds each.
* **Limits:**
  * The receiver is smoltcp, not Linux, so the ya-smoltcp stall shows as
    permanent here; the lab's 60-90 s stalls came with a Linux peer.
  * CPU is not modelled.
  * Medians are over 5 seeds.

| Link / workload | Loss | ya-smoltcp | 0.14 none | 0.14 Reno | 0.14 Cubic |
|---|---|---|---|---|---|
| local 0.2 ms, bulk | 0 | 120 MiB/s | 125 | 124 | 124 |
| | 0.1 % | 112 | 122 (one run 25, 1 s gap) | 115 (one run 25) | 120 |
| | 1 % | 72 (61-83) | 2.1, gaps 2-4 s | 2.3, gaps 1-3 s | 4.9 (2.8-9.0), gaps 1 s |
| local 0.2 ms, chunk32k | 0 | 1.5 | 86 | 87 | 87 |
| | 0.1 % | **3/5 finished**, one gap of 899 s | 7.3, max gap 1 s | 7.1, 1 s | 63, 1 s |
| | 1 % | **0/5 finished** in 900 s | 0.42, max gap 3 s | 0.37, 2 s | 0.41, 3 s |
| 45 ms, bulk | 0 | 2.63 | 2.67 | 2.40 | 2.40 |
| | 0.1 % | 2.52 | 2.52 | 0.80 | 1.13 |
| | 1 % | 1.93 | 0.76 | 0.20 | 0.27 |
| 45 ms, chunk32k | 0 | 0.35 | 0.69 | 0.66 | 0.66 |
| | 0.1 % | **2/5 finished** in 1800 s | 0.66 | 0.43 | 0.52 |
| | 1 % | **0/5 finished** | 0.21 | 0.13 | 0.14 |

**What the runs that never finished looked like:** the sender was in
ESTABLISHED with 2-6 KiB unacked (the tail of a chunk), the receiver was in
ESTABLISHED missing those bytes, and nothing was retransmitted until the end
of the run. This matches the timer analysis in 4.4.

ya-smoltcp's slow chunk32k at 0 % loss (1.5 MiB/s locally) comes from its
40 ms ACK delay in this pattern. It is not relevant to the decision.

The 45 ms numbers show why no smoltcp should sit on the WAN path. With
congestion control, smoltcp is Mathis-bound under random loss (0.2-0.3 MiB/s
at 1 %). Without it, smoltcp is unfair to other traffic. Either way, the
right place for loss recovery and congestion control on the WAN is QUIC.

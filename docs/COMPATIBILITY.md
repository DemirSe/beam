# Wire Compatibility and Protocol Contract

This document is the single source of truth for `beam` wire behavior,
resource bounds, and client TUN/DNS semantics. Update it and add a test
whenever wire behavior changes. Only the native `beam` clients are
supported. Clients that are not native `beam` clients are not supported,
and the server may reject their frames. The server requires the strict
v2 frame rules in this document.

The tray clients in `clients/` are optional convenience. Nothing in this
section depends on them.

## Outbound egress policy

`[v2].allow_private_egress` defaults to `false` (fail-closed). Unless it is
explicitly enabled, outbound TCP target dials and v2 UDP destinations reject
loopback, private (RFC 1918), CGNAT (`100.64.0.0/10`), link-local and metadata
(`169.254.0.0/16`, `169.254.169.254`, `fe80::/10`), multicast, broadcast, IPv6
unique-local (ULA, `fc00::/7`), deprecated site-local (`fec0::/10`), discard
(`100::/64`), local-use NAT64 (`64:ff9b:1::/48`), benchmarking
(`198.18.0.0/15`, `2001:2::/48`), ORCHID (`2001:10::/28`, `2001:20::/28`),
deprecated 6to4 relay (`192.88.99.0/24`), documentation (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, `3fff::/20`), and
unspecified addresses. IPv4-mapped and IPv4-compatible IPv6 forms are
normalized to IPv4 and checked under the same policy. A domain name is
resolved and rejected unless at least one resolved address is permitted.
Setting `[v2].allow_private_egress = true` explicitly enables those
destinations for both TCP and UDP. The setting governs outbound egress only,
not the listening socket.

## Beam v2 listener

- The server configuration is v2-only. `[log]`, `[limits]`, and a required
  `[v2]` section are the complete server configuration; v1 sections
  (`[server]`, `[user]`, `[reality]`) are rejected. `[limits]` keeps
  `max_connections`, `max_preauth_per_ip`, `listen_backlog`,
  `shutdown_drain_ms`, `handshake_timeout_ms`, and `idle_timeout_ms`.
- `listen` is required `IP:PORT` (1..=65535).
- Defaults: `sni = "whatsapp.net"` (plausible DNS name),
  `replay_window_secs = 60` (accepted `1..=300`),
  `allow_private_egress = false`, `ktls = true`. `[v2] ktls = false`
  disables the Linux Direct kTLS pre-check and upgrade and keeps the server
  Direct path on userspace TLS.
- `[[v2.users]]` is required: 1..=64 unique names (1..=64 bytes, no controls)
  and unique 32-byte canonical unpadded-base64url keys; empty, malformed,
  padded, weak, and duplicate keys are rejected. Keys are zeroized and redacted
  in Debug output.
- Listener: TLS 1.3 self-signed cert for `sni`, no cover forwarding, shares
  global `limits.max_connections` permits, uses
  `handshake_timeout_ms`/`idle_timeout_ms`. Optional `cert_path` and `key_path`
  (both or neither and distinct; mode `0600` on generated key) persist the DER
  cert/key across restarts; startup logs the public SHA-256 `cert_pin`.
- `beam generate-v2`: required `--host` (canonical IPv4 or plausible DNS name),
  `--port 8443`, `--sni whatsapp.net`, `--name phone`, optional `--pin <43-char-b64url>`,
  `--format all|server-toml|client-link`; emits delimited `[[v2.users]]` +
  `beam2://` link (including `&pin=...` when `--pin` is passed) and refuses loose
  stdout files.
- `beam2://` optional `pin=` parameter carries the 32-byte SHA-256 certificate
  fingerprint as canonical 43-char unpadded base64url (duplicates/padding/wrong
  length rejected).
- `beam --check` validates the `[v2]` runtime config without binding and
  prints `configuration is valid: ... (beam <version>; v2 listener <addr> not
  bound)` and `v2 listener: <addr> (sni=..., users=..., replay_window_secs=...,
  allow_private_egress=..., not bound)`.
- `beam-tun` v2 boundary: TCP relay and UDP NAT flows lazily connect one
  `Control` mux, gate each dial or reconnect once through `DialGate`, retry one
  closed lane on open, and drop the mux on a network reset. New proxied TCP
  flows start on `Control` when the destination is not heavy and the lane
  keeps at least 32 free stream slots for DoH and control/interactive traffic;
  otherwise they use the lazily created `Bulk` lane. A destination `(ip, port)`
  becomes heavy after
  256 KiB of Control-lane RX+TX bytes in a 5 min TTL window, tracked in a
  bounded 256-entry table. Crossing the threshold never closes or resets the
  in-flight Control stream; only subsequent flows to that destination use
  `Bulk`. Early Direct pre-open is invisible and client-side. When a
  Control-routed TCP flow reaches `DIRECT_PREOPEN_THRESHOLD_BYTES = 192 KiB`
  and its observed rate (`bytes / elapsed`) is at least
  `DIRECT_PREOPEN_RATE_BYTES_PER_SEC = 1 MiB/s`, `beam-tun` starts at most one
  background Direct preparation for that flow's target through the existing
  `open_direct_tcp` path. Single-candidate dials use the pipelined
  `AuthHello` + `DirectOpen` handshake and the same `V2ClientConfig.tls`
  in-memory PSK resumption store; 0-RTT stays disabled. The active Control
  flow is untouched. `V2TransportInner` caches at most one pre-opened
  `V2DirectTcpStream` keyed by `TargetAddr` with transport, mux, and candidate
  generations plus `created_at`. A later heavy flow to the same target takes
  that stream when it is valid and younger than `DIRECT_PREOPEN_TTL = 20 s`;
  otherwise the normal Direct open and cooldown path runs. One expiry task
  closes an unused stream at 20 s. Pre-open is disabled while
  `TunnelActivity::is_interactive()` is false or `is_battery_saver()` is true;
  a battery-saver change is observed on the next trigger or access, and no
  trigger or new cache exists in those states. `set_interactive(false)`,
  `reset()`, `update_server_candidates()`, a mux generation change, or
  transport drop cancels the in-flight task and drops a cached stream. Optional pre-open failures log at `debug`; `Unsupported` and
  `Ambiguous` apply the existing cooldowns, `Limit` applies none, and none
  record dial failures or degrade the tunnel. This adds no wire message.
  DoH dials use the crate-internal deadline-budgeted
  `open_control_tcp_target_with_generation_budgeted` path on `Control` with
  the same gate and retry rules, and the test-only `open_control_tcp_target`
  mirrors that path. Normal relay flows use `open_tcp_admitted` Control-first
  routing. The outage probe requires a fresh `Bulk` handshake: when the live
  mux already has a `Bulk` lane it is reset so both handshakes are fresh, and
  a bounded fresh retry replaces a reused lane (`fresh=false`). Probe success
  clears the outage gate only after that fresh `Bulk` handshake succeeds;
  probe cancellation or failure records one dial failure and keeps the gate
  closed. This is a client-side policy with no wire protocol change. TCP uses
  the relay read/write deadlines. v2 UDP NAT sessions are keyed by local
  source `SocketAddr` (endpoint-independent mapping) and use one bounded UDP
  stream per local source. Each datagram carries its own target, and replies
  from any peer return to that local source. The stream closes with
  `StreamClose(Normal)` on idle expiry. The idle timeout and 400 ms reconnect
  backoff stay unchanged. Queued datagrams refresh the idle
  clock only when the session task processes them; datagrams dropped during
  reconnect backoff do not refresh it. Genuine IPv6 targets fail closed as
  `Ipv6Unsupported`. IPv4-mapped and
  IPv4-compatible IPv6 targets normalize to IPv4. The client preserves the
  mapped or compatible reply address form per destination peer with a bounded
  32-entry per-session form map. Unsolicited peers default to the mapped form.
  The built-in
  DNS interceptor also runs over v2. Each DoH dial opens a `Control` lane
  stream through the deadline-budgeted
  `open_control_tcp_target_with_generation_budgeted` path. An IP literal sends an IPv4 target,
  and a hostname sends a domain target for server-side resolution. The cache,
  query timeout, serve-stale grace, custom root certificates, and counters
  keep their behavior. UDP/53 and TCP/53 interception work with the v2
  interceptor.
- Client mux lanes run automatic keepalive: the client sends `Ping` on the
  adaptive interval (at most half `io_timeout`), bounds pending `Pong` entries
  at 32, and closes the lane when an unanswered ping times out so a silent
  peer cannot hold the reader, writer, keepalive tasks, or socket indefinitely.
  The active pong timeout is 3x the ping interval capped at 45 s: the desktop
  10 s `io_timeout` keeps a 5 s interval and 15 s timeout, while the Android
  60 s `io_timeout` uses a 25 s interval and 45 s timeout so a transient
  cellular radio reconfiguration does not tear down both lanes.
  While the host screen is off (Android `ACTION_SCREEN_OFF` reaches the mux
  through `TunnelActivity`), the client uses the 120 s screen-off interval.
  A timed-out screen-off ping clears the pending entry without closing the
  lane, so a Doze freeze cannot drop all v2 lanes and streams. Screen-on
  resumes the active interval. Desktop keeps the active interval at all times.
  The server 180 s idle timeout can still close a lane during an extended
  Doze freeze; new traffic reconnects the mux.
  A transiently full inbound TCP stream queue waits up to 1 s
  (`STREAM_RX_BACKPRESSURE_DEADLINE`) for the consumer to drain. The reader
  rechecks stream liveness every 5 ms (`STREAM_RX_BACKPRESSURE_RECHECK`),
  does not hold the stream-map mutex across waits, and preserves order. The
  queue stays bounded at 32. A queue still full at 1 s resets only that stream
  with `StreamClose(Reset)` so the lane reader stays bounded. Removed or
  closed streams are ignored safely. A full outbound
  queue retries `StreamClose` delivery through a bounded per-lane backlog of
  256 coalesced entries (duplicate stream ids keep the first close code). The
  backlog rejects the newest entry at the cap and never closes the lane, so
  the server's idle timeout reclaims any stream whose close was not delivered.
  One drain task retries with bounded waits until space frees or the lane
  stops. Reader or writer exit stops both sibling tasks and the keepalive task.
- Server channel idle time resets on each inbound frame and successful
  outbound write. The `Sleep` refresh is throttled to at most once per
  `min(idle_timeout / 16, 1 s)` (disabled for zero or sub-16 ns timeouts), so a
  deadline can expire up to one throttle window early. A full control outbound
  lane does not block the demux loop on `Pong`, `StreamClose`, or a rejected
  `StreamOpen`. The demux loop queues those control frames in a bounded FIFO of
  64 entries and sends them in order as space opens. If the writer closes, a
  deferred send times out, or that FIFO is full, the connection closes instead
  of dropping a control frame. The writer has four bounded lanes: a dedicated
  16-slot control queue, a 24-slot priority UDP reply queue, a 32-slot bulk UDP
  reply queue, and a 4-slot low queue for stream data, half-close, and
  stream-task closes. The two UDP queues share one 56-slot budget and drop
  replies when their class queue is full. Priority order is strict: control,
  then priority UDP, then bulk UDP, then low stream data. Writer batches are
  lane-pure so a control frame never follows UDP frames in one write. After 32
  consecutive high-class frames (control or either UDP lane), one lane-pure low
  batch runs first so continuous control or UDP traffic cannot starve stream
  data. At the 16 KiB frame cap, the 56 total UDP slots bound queued UDP
  payload at about 896 KiB per connection. Low-priority stream data uses a
  non-blocking per-stream fast path. When a stream's target-writer queue is
  full, one drain task per stream (bounded by `max_streams_per_conn`) forwards
  from a bounded overflow queue: at most 256 data frames / 4 MiB per stream
  plus one zero-byte `StreamHalfClose` entry when the data frames are full. All
  buffered upload bytes of one connection are charged to one shared 4 MiB byte
  budget (`CONNECTION_OVERFLOW_MAX_BYTES`). The charged bytes include the
  per-stream target-writer channel frames (`STREAM_WRITE_CAPACITY = 32`),
  overflow queue entries, and `relay_upload` coalescing/write buffers. Charges
  release on consume, drop, close, or abort. Over-cap buffering or a 10 s
  `STREAM_SEND_TIMEOUT` closes only that stream with `StreamClose(Timeout)`.
  Removal drops pending overflow without extra closes. The normal fast path,
  per-stream order, and `StreamHalfClose` delivery stay unchanged. The demux
  loop never awaits target backpressure or control queue space. The demux loop
  starts each UDP stream bind in a bounded task. A pending
  UDP bind holds at most 8 datagrams (about 128 KiB at the frame cap) and drops
  further datagrams during the bind. A closed outbound queue ends the stream
  task. Server UDP idle time resets on client datagrams and upstream replies,
  and idle cleanup sends `StreamClose(Timeout)`. While a TCP stream on a push
  port dials or stays active within its 4-hour floor, the lane idle timer cannot
  close the lane. When the last active push stream ends, the lane idle timer
  restarts for one full `idle_timeout`, and the lane then closes if no other
  activity arrives.
- v2 UDP streams use one unconnected ephemeral IPv4 UDP socket per
  `stream_id`. This gives full-cone endpoint-independent mapping and filtering
  (EIM+EIF). Each `UdpDatagram` already carries a per-datagram `TargetAddr`, so
  one stream can send to multiple targets with no wire change
  (`PROTOCOL_VERSION = 3`). Replies carry the actual peer source address. Old
  clients that send one fixed target per stream stay compatible.
- Every v2 outbound UDP target is validated against `allow_private_egress` and
  `is_private_egress_ip` for literal IPv4 and resolved domains. Each stream has
  a bounded 16-entry target cache, and domain entries expire after 30 s. One
  connection runs at most 16 concurrent off-loop UDP tasks for DNS lookups and
  blocked sends. An initial blocked or failed datagram on a new stream sends
  `StreamClose(EgressBlocked)`, `StreamClose(Timeout)`, or
  `StreamClose(Rejected)`. A blocked or failed secondary target on an existing
  stream drops only that datagram and never closes working targets. When
  `allow_private_egress` is false, the server drops inbound replies from private
  or reserved source IPs. The UDP idle timeout is 60 s. UDP datagrams use one
  shared deterministic O(1) classifier on client and server. A datagram is
  priority when the stream's fixed 1 s byte window is at most 256 KiB and the
  target port is 53, 3478, or 5349, or its payload is at most 512 bytes.
  High-rate streams and larger non-priority-port datagrams are bulk. Only port
  and payload length are read, the classifier allocates nothing, and one
  bounded window state is kept per UDP stream; an idle window of at least 1 s
  resets it. Server replies are classified per stream the same way. The
  server keeps its 56 UDP slots as 24 priority slots plus 32 bulk slots, and
  its writer priority is `Control` > priority UDP > bulk UDP > low. The client
  has four bounded outbound queues per lane (control, priority UDP, bulk UDP,
  and `StreamData`), 16 frames each. Its writer order is the same, and M8
  forces a bulk/low batch after 32 consecutive control, priority-UDP, or
  bulk-UDP frames. Stream closes wait for queued `StreamData` and UDP frames of
  the same stream. The per-connection stream cap stays unchanged.
- The server target dial applies its destination socket tuning before
  and after connect. On Linux and Android it sets `TCP_MAXSEG = 1400` before
  connect. After connect it sets `TCP_NODELAY`, `TCP_QUICKACK` on Linux and
  Android, TCP keepalive (30 s idle, 10 s interval, 4 probes), and
  `TCP_USER_TIMEOUT = 60 s`. A failed option logs a warning once per process and
  never fails the dial. The push-port keepalive overrides the default keepalive
  values for push destinations. The `Direct` target dial uses the same path.
- The server acquires the global authenticated connection permit only after
  TLS and `AuthHello` authentication, and releases the pre-auth permit.
- Per-connection stream caps default to 128 tracked streams on the server
  (`max_streams_per_conn`) and 128 per lane on the client
  (`max_streams_per_lane`). Each cap is configurable with a field or builder
  method (`V2ServerConfig::with_max_streams_per_conn`,
  `V2ClientConfig::with_max_streams_per_lane`) up to 512
  (`MAX_STREAMS_PER_CONN`, `MAX_STREAMS_PER_LANE`). Larger values clamp to
  512. A value of 0 rejects new streams. A larger cap does not increase idle
  RSS because the stream map allocates state only for active streams.
- Server UDP caps default to `max_udp_streams_per_user = 128` (max 512) and
  `max_udp_streams_global = 256` (max 2048). The builders
  `V2ServerConfig::with_max_udp_streams_per_user` and
  `V2ServerConfig::with_max_udp_streams_global` set them, and a value of 0
  rejects new UDP streams. A first `UdpDatagram` that opens a UDP stream over a
  cap (or a reply-buffer receive-budget failure) receives
  `StreamClose(Rejected)` synchronously before the server spawns the bind task
  or opens the socket. The slot releases on remove, close, abort, or shutdown.
  The shared UDP receive-buffer byte budget defaults to
  8 MiB (max 64 MiB, `V2ServerConfig::with_udp_receive_buffer_bytes`). Each
  active UDP stream charges a 16 KiB reply buffer. Pending-bind datagrams (up
  to 8 per stream, charged by payload bytes up to the frame cap, about 128 KiB)
  and queued UDP reply payload bytes also charge this budget. Charges release
  on consume, drop, close, or shutdown.
- Server TCP caps default to `max_tcp_streams_per_user = 512` (max 2048),
  `max_tcp_streams_global = 1024` (max 4096),
  `max_tcp_dials_per_user = 128` (max 256), and
  `max_tcp_dials_global = 256` (max 1024). The builders
  `with_max_tcp_streams_per_user`, `with_max_tcp_streams_global`,
  `with_max_tcp_dials_per_user`, and `with_max_tcp_dials_global` set them, and
  a value of 0 rejects new streams. A TCP `StreamOpen` over an active-stream or
  dial cap receives `StreamClose(Rejected)` synchronously without spawning a
  dial task or socket. The per-connection `max_streams_per_conn` cap still
  applies. A dial permit is held only through the target dial, and an
  active-stream permit is held for the stream lifetime. Both release on
  completion, error, removal, shutdown, or abort.
- Client candidate failover races TCP, TLS, and authentication attempts with
  a 250 ms stagger, at most 4 attempts in flight, and one shared connect
  deadline. The candidate list has a maximum of 16 addresses. When a session
  wins or the deadline expires, the client aborts losing attempts and drops
  their sockets. Protect and configuration errors stop the race at once. A
  candidate-only update replaces the shared dial list. A lazy `Bulk` lane
  connect reads the latest list instead of the snapshot taken at `Control`
  connect.
- A v2 client respects an explicit `[limits] idle_timeout_ms` as its I/O
  deadline, within the validated `1000..=86_400_000` ms range and capped at
  86400 s (24 h). When `idle_timeout_ms` is omitted, the v2 I/O timeout stays at
  the 10 s default. The v2 connect and handshake defaults stay unchanged.
- v2 client candidate sockets apply best-effort outer TCP tuning. Pre-connect
  `TCP_MAXSEG=1400` applies only on Android production and Linux test builds.
  On Linux/Android the primary Control or Bulk candidate uses
  `TCP_FASTOPEN_CONNECT` under the shared process-wide TFO breaker; Direct
  keeps a connected socket for its kTLS ULP. Two
  consecutive TFO connect/handshake timeouts, or two non-TFO fallback wins
  while the TFO primary attempt is still pending, disable TFO for 10 minutes;
  a winning TFO dial clears the consecutive count. After connect, sockets set
  `TCP_NODELAY`; Linux/Android also set `TCP_QUICKACK` and a lane-based
  `TCP_NOTSENT_LOWAT` inside `16..=32 KiB` for `Control` and `32..=64 KiB` for
  `Bulk`/`Direct`, starting at the lane maximum. The server keeps 32 KiB on
  `Control` and 64 KiB on `Bulk`/`Direct`. Linux/Android/Windows set
  `TCP_USER_TIMEOUT` equal to `V2ClientConfig::upstream_tcp_user_timeout`
  (30 s desktop default). On Linux/Android, `Control` has independent effective
  upper caps of 1.5 MiB receive and 128 KiB send; `Bulk` and `Direct` share one
  effective 12 MiB receive and 1.5 MiB send pool split across the active heavy
  sockets and rebalanced when a socket opens or closes, with a 1 MiB receive
  floor for low-RTT heavy sockets (measured RTT at most 5 ms). Each registered
  socket keeps separate receive and send targets of 1.25 times its live BDP.
  The receive target uses observed RX bytes over a progress window anchored at
  the first byte; the send target and `TCP_NOTSENT_LOWAT` use observed TX
  bytes, `TCP_INFO` `bytes_acked` delta, and kernel `delivery_rate`, with
  `min_rtt` (falling back to `rtt`). A direction with no progress keeps its
  previous target, so download and upload rates do not size each other.
  Missing or zero-throughput samples keep the lane cap. Each option applies
  only when its clamped value changes by more than 17% from the last applied
  value; the first application always applies. Sampling runs synchronously
  only on existing data-path progress every 256 KiB in the mux reader/writer
  tasks and `Direct` read/write polls; an idle gap before the window does not
  dilute the rate. There are no timers, loops, or background tasks, and no
  data progress causes no sample or wakeup, including in ScreenOff mode.
  Socket-budget state is O(1) per socket, the active heavy-socket count is
  cached in O(1), and entries are removed when the guard drops. Each client
  lane has four bounded outbound queues (control, priority UDP, bulk UDP, and
  `StreamData`) of 16 frames each (256 KiB at the frame cap), so one lane
  bounds 64 frames / 1 MiB. Priority UDP stays ahead of bulk UDP and bulk
  `StreamData`, while M8 forces a bulk/low batch after 32 consecutive
  control/priority/bulk-UDP frames. The Android engine config applies its 60 s
  mobile policy to the v2 client: `io_timeout = 60 s` and
  `upstream_tcp_user_timeout = 60 s`, including the socket protector. Option
  failures log at `debug` and never abort the dial. The socket protector still
  runs before `connect`.
- The Beam v2 wire protocol version is 3 (`PROTOCOL_VERSION = 3`). This bump
  from version 2 adds the `StreamHalfClose` frame. A peer with a different
  version receives `AuthAck(VersionMismatch)`.
- Beam v2 prefers TLS 1.3 AES-128-GCM first, then AES-256-GCM, then
  ChaCha20-Poly1305; all three suites stay enabled.
- Beam v2 client and server configs order X25519 first in their key-exchange
  group list. A Beam v2 client sends an X25519 key share and avoids
  HelloRetryRequest with a matching Beam v2 server; `X25519MLKEM768` remains in
  the provider group list but is not selected as the default key share.
- Beam v2 issues one TLS 1.3 session ticket for in-memory PSK resumption
  while 0-RTT early data stays disabled (`max_early_data_size = 0`, client
  `enable_early_data = false`). The `AuthHello` nonce, HMAC, and shared replay
  checks remain mandatory on every connection, including resumed sessions.
- The v2 `ReplayCache` exposes a `ReplayCacheStats` snapshot and getters for
  `capacity`, `entries`, `accepted`, `full`, and `rejected`. The counters are
  atomic and cheap to read. They never log a nonce or key. `accepted` counts
  fresh recorded nonces. `rejected` counts duplicate nonces. `full` counts
  fresh nonces rejected because the cache was at capacity, including a
  zero-capacity cache. Full-cache rejections fail closed and emit a
  rate-limited `warn` at most once every 10 s. The warning carries only the
  `full_rejections`, `suppressed_full_rejections`, and `interval_secs`
  counters. It never logs a nonce, key, identity, MAC, or payload. Full
  rejections stay counted separately from duplicate rejections.
- `StreamHalfClose(stream_id)` has wire tag 9. It means that the sender
  finished writing this TCP stream. The reverse direction stays open.
  `StreamClose(stream_id, code)` remains the terminal full close or abort.
  Its close codes keep their existing meanings.
- Client mux `poll_shutdown` sends `StreamHalfClose` with bounded
  backpressure and closes only the write half. Later writes fail with
  `BrokenPipe`. Reads stay open until a peer `StreamHalfClose` yields EOF or a
  terminal `StreamClose` yields EOF or its error code. The stream map entry
  stays while either direction is open. `Drop` sends terminal
  `StreamClose(Normal)` if no terminal close was sent or received. Unknown and
  UDP ids ignore `StreamHalfClose` safely.
- Server `run_channel_loop` queues client `StreamHalfClose` behind stream data
  on the same bounded per-stream queue. `run_tcp_stream` runs upload and
  download directions concurrently, so target write backpressure does not block
  target-to-client reads. `run_tcp_stream` calls `shutdown()` on the target
  write half and keeps target-to-client reads running. On target EOF the server
  sends `StreamHalfClose` and keeps client-to-target writes until the client
  half-closes. When both directions finish cleanly, the server sends one
  `StreamClose(Normal)` and cleans up the stream. When an idle TCP stream
  expires, the server sends `StreamClose(Normal)` so the client closes the
  local TCP flow with a clean FIN. Target write stalls, overflow, and drain
  timeouts still send `StreamClose(Timeout)`. Target I/O errors send
  `StreamClose(Reset)`. Server UDP idle cleanup still sends
  `StreamClose(Timeout)`. Both directions share one stream idle clock. Reads,
  writes, and half-close shutdown in either direction refresh that clock. The
  bounded queues, shared 4 MiB per-connection upload budget, and 10 s
  `STREAM_SEND_TIMEOUT` rules stay unchanged.
- Bulk-Direct keeps `PROTOCOL_VERSION = 3` and adds channel value 3
  (`ChannelKind::Direct`). The channel byte remains covered by the
  `AuthHello` HMAC; `Direct` uses the same timestamp window, nonce, and shared
  server `ReplayCache` as `Control` and `Bulk`. Authentication failures,
  replays, and invalid frames on `Direct` close silently with no response
  bytes.
- `DirectOpen { target }` has wire tag 10 and reuses the exact `TargetAddr`
  encoding. `DirectAck { ok, code }` has wire tag 11 with codes `Ok = 0`,
  `Rejected = 1`, `Unsupported = 2`, and `Limit = 3`; `ok` must agree with the
  code. `Limit` covers the per-user direct cap and a target temporarily marked
  huge after a kTLS write-unit cap. These two frames are valid only on `Direct`:
  any other tag or frame on `Direct`, and tags 10 or 11 on `Control` or
  `Bulk`, close the connection.
  After `DirectAck(Ok)` the connection carries one raw TCP byte stream inside
  TLS 1.3 records with zero Beam frame headers. The server validates targets
  with the existing v2 DNS and outbound egress policy (no SSRF bypass), dials
  with the existing dial deadline, and applies the existing push-port
  keepalive and idle floor. One `Direct` connection carries one stream.
- The server enforces a bounded per-identity direct connection cap:
  `V2ServerConfig::max_direct_per_user` defaults to 64 and clamps to 512 with
  `V2ServerConfig::with_max_direct_per_user` (`0` rejects every open). An open
  over the cap or for a temporarily huge-marked target receives
  `DirectAck(Limit)`, a rejected or failed target dial receives
  `DirectAck(Rejected)`, and the slot releases when the direct connection
  ends.
- Server transport selection is a fallback ladder. On Linux it upgrades to
  kTLS plus `splice(2)` only when `V2ServerConfig::ktls` is true (default
  true), `probe_ktls_support()` is true, the v2 server TLS config has
  `enable_secret_extraction = true`, the negotiated suite is
  `TLS13_AES_128_GCM_SHA256`, both directions are drained (no queued TLS
  writes, no buffered plaintext, and no peer close), and two direction pipe
  permits are available. When `ktls` is false the server skips the pre-check
  and upgrade and stays on userspace TLS. `probe_ktls_support()` validates
  TLS 1.3 TX and RX by installing dummy AES-128-GCM keys on a connected
  loopback TCP socket;
  it returns true only if every step succeeds, and it caches the result for
  the process. The first Direct connection that checks kTLS support runs the
  probe synchronously; later connections reuse the cached result. The
  pre-check accepts only `TLS13_AES_128_GCM_SHA256`, the suite that the probe
  validates. Other suites stay on userspace TLS before the server touches the
  socket.
  Direct kTLS needs two direction pipe permits from the same process-wide
  `Arc<Semaphore>` permit pool and pipe-size budget. The server configures it
  with `V2ServerConfig::with_direct_splice_budget`. The pool sizes from
  `max_connections` and `pipe-user-pages-soft` with a 1024-page reserve. Direct
  uses `min(shared pipe size, 128 KiB)` rounded down to a valid power-of-two
  size of at least 4 KiB. If fewer than 2 permits are available or no valid
  size exists, Direct falls back to userspace TLS before `DirectAck` without
  touching the socket. The permits stay held for the relay lifetime and
  release on all failure, end, and cancel paths. A standalone
  `V2ServerConfig` without a shared budget derives a bounded local page pool.
  The local pool keeps the 1024-page reserve, uses a 16384-page fallback when
  the sysctl is unreadable, treats only `soft = 0` as unlimited, and targets
  128 KiB down to 4 KiB. It falls back to userspace TLS when no budget fits.
  The pre-check also processes any complete buffered records and verifies that
  rustls has no pending plaintext or queued TLS output before `setsockopt`.
  rustls does not expose its deframer's remaining ciphertext count, so a
  partial record already read from the socket is not observable; the pre-check
  falls back to userspace TLS whenever any observable buffered state remains.
  For AES-GCM the 12-byte TLS 1.3 IV splits into the first 4 bytes as kTLS
  `salt` and the last 8 bytes as kTLS `iv`; record sequence numbers use
  big-endian encoding. When the pre-check fails before the socket is touched,
  the same connection seamlessly uses a userspace TLS 1.3 relay. If secret
  extraction or kernel installation fails after the pre-check, including a
  partial `TLS_TX` success followed by `TLS_RX` failure, the server aborts and
  closes the socket immediately and never falls back to userspace TLS on a
  half-installed kTLS socket.
- The client also uses Linux kTLS on `Direct` connections. Both pinned v2
  client TLS configs set `enable_secret_extraction = true` for this handoff;
  certificate pinning, `AuthHello` HMAC authentication, and replay protection
  are unchanged, and `enable_early_data = false` with server
  `max_early_data_size = 0` keeps 0-RTT disabled. The client config accepts
  top-level `ktls = false` (default true); when false the client skips the
  `TCP_ULP` attach and key installation and keeps Direct on userspace TLS. On
  Linux, when `ktls` is true, `probe_ktls_support()` is true, and
  `enable_secret_extraction` is true, the client attaches the `TCP_ULP` `tls`
  module to the Direct TCP socket right after TCP connect while the socket is
  in `ESTABLISHED` state. Until keys are
  installed, the socket keeps ordinary TCP send and receive behavior for the
  rustls handshake and Direct frames. The client reads Direct frames one
  complete TLS record at a time and does not consume ciphertext past a record
  boundary, so later peer records stay in the socket. The server sends one
  TLS 1.3 ticket immediately after the handshake, before `AuthAck` and
  `DirectAck`. After the client reads and validates `DirectAck(Ok)`, it
  installs `TLS_TX` and `TLS_RX` keys only when the negotiated suite is
  `TLS13_AES_128_GCM_SHA256` (the only suite the probe validates), rustls
  processed at least one server ticket (`tls13_tickets_received() >= 1`), the
  connection is not handshaking, rustls has no queued TLS output, no buffered
  plaintext, and no peer close, and `connection.reader().into_first_chunk()`
  returns `WouldBlock`. The check uses no fixed wait and adds no round trip. If
  a condition fails, the connection stays on the userspace TLS 1.3 stream. An
  AES-256-GCM or ChaCha20-Poly1305 connection stays on userspace TLS by design,
  so the client never attempts an unprobed kTLS install. A server that sends no
  TLS 1.3 ticket therefore uses userspace TLS on the client. Because `TCP_ULP`
  is already attached while the socket is established, key installation
  still succeeds if target data or a FIN arrives after the check. The kernel
  decrypts queued records and reports a bare FIN as clean EOF. If secret
  extraction or cipher conversion fails after the connection is consumed, or
  kernel key installation fails, including a partial `TLS_TX` success followed
  by `TLS_RX` failure, the client closes the socket immediately and returns an
  error. It never falls back to userspace TLS on a half-installed kTLS socket.
  On Windows, Android, hosts without TLS 1.3 kTLS support, non-AES-128-GCM
  connections, or with `enable_secret_extraction = false`, the client uses
  userspace TLS and the wire behavior does not change.
- Direct half-close flushes pending TLS records and sends a bare TCP FIN
  (`shutdown_write`), not `close_notify`; the client maps that FIN
  (`UnexpectedEof`) to clean EOF and keeps the opposite direction usable. Idle
  timeout, shutdown timeout, or a relay error shuts down both TCP directions
  with `shutdown_write`. Userspace Direct has no artificial byte, record/write,
  or lifetime cap on client or server. It relies on rustls automatic TLS 1.3
  `KeyUpdate` before the AES-128-GCM confidentiality limit of `1 << 24`
  records (`rustls::crypto::aws_lc_rs` exposes the limit as `1 << 24`); normal
  idle/shutdown timeouts, half-close/FIN semantics, flow control, and socket
  budget progress remain. Linux kTLS Direct has no 32 GiB byte cap and no 24 h
  lifetime timeout. Client kTLS TX writes enforce an exact
  `DIRECT_KTLS_MAX_RECORDS = 12,000,000` write-unit cap (~183.1 GiB / ~196.6
  GB of 16 KiB write-unit accounting); `ceil(bytes / 16 KiB)` charges each
  write. Server kTLS splice directions use the same limit as a soft cap,
  summing `ceil(splice_bytes / 16 KiB)` per successful splice: post-limit
  partial drains can overshoot by at most `pipe_size` write units (131,072
  for a 128 KiB pipe), leaving 4,646,144 units of headroom below the rustls
  `1 << 24` confidentiality limit; a post-limit drain/shutdown error still
  reports the limit. On cap hit the target `(IP:port)` (including TUN
  `TargetAddr::Ipv4` targets) is marked temporarily huge in a bounded
  256-entry, 5 min TTL, timer-free table shared through `V2ServerConfig` on
  the server and `V2ClientConfig`/`V2Transport` on the client. Both relay
  directions close promptly with an error/RST instead of a clean FIN so the
  active stream fails and can retry/resume; `RelayStats` exposes write units
  and the write-limit flag. A later server `DirectOpen` for a huge-marked
  target receives `DirectAck(Limit)` without dialing, and server
  `DirectOpen` checks that table before allocating a direct slot. The client
  checks its huge table before Direct and routes huge targets to the `Bulk`
  mux lane; `DirectError::Limit` marks the target huge temporarily. Marks
  expire lazily, so Direct can return after the TTL. Any post-Ack TLS control
  record on kTLS surfaces as a kTLS read or `splice` error and closes both
  sides instead of risking key state desync.
- The client API is `beam_core::v2::direct::open_direct_tcp`,
  `open_direct_tcp_candidates`, and `V2MuxClient::open_direct_tcp`. It reuses
  existing candidate dialing, certificate pinning, `SocketProtector`, SNI, and
  `AuthHello` authentication, and returns `V2DirectTcpStream`
  (`AsyncRead + AsyncWrite + Unpin + Send`). `DirectError::Unsupported`
  signals only an explicit `DirectAck(Unsupported)`; `beam-tun` falls back to
  the mux and caches a 60 s server-wide cooldown. `DirectError::Ambiguous`
  signals a pre-`AuthAck` close, reset, truncation, or auth rejection, or a
  pre-`DirectAck` close or reset after `AuthAck` (a protocol-version-3 peer or
  a transient failure). It includes a peer connection reset, unexpected EOF,
  broken pipe, or connection abort during the TLS handshake. After `AuthAck`,
  a pre-`DirectAck` EOF, reset, broken pipe, or connection abort also returns
  `DirectError::Ambiguous`, including a clean EOF before `DirectAck`. `beam-tun`
  falls back to the mux and uses a 5 s cooldown before retrying Direct, with no
  upstream dial failure. Authentication checks still run on the fallback mux,
  so bad keys and replays fail closed. `DirectError::Limit` signals
  `DirectAck(Limit)` or a local huge-target pre-check before dialing; the
  client marks that target temporarily huge and `beam-tun` routes that flow
  to the `Bulk` mux, with no global cooldown.
  These three fallback errors never record an upstream dial failure. `DirectError::Rejected` marks a target rejection and does not record
  a dial failure. The wire meanings of `DirectAck(Unsupported)`,
  `DirectAck(Limit)`, `DirectAck(Rejected)`, and `DirectAck(Ok)` stay
  unchanged; `Limit` also covers a temporarily huge-marked target, which the
  client marks before falling back to `Bulk`, and a client that already holds
  a huge mark returns `Limit` locally before dialing.
  Truncated frames after `AuthAck` return `DirectError::Client(...)`, as do
  unknown tags, wrong-channel frames, and other invalid frames. Real dial
  failures, timeouts, certificate/TLS protocol errors, and other network I/O
  errors also return `DirectError::Client(...)` and stay distinct from the
  explicit and ambiguous fallback cases.
- Single-candidate Direct dials pipeline `AuthHello` and `DirectOpen` in one
  write after the TLS handshake. Multi-candidate Happy Eyeballs dials send
  `AuthHello`, wait for `AuthAck` on the winning session, and only then send
  `DirectOpen`, so losing attempts never open a target. The server still sends
  `AuthAck` before reading `DirectOpen`, so protocol-version-3 peers that wait for `AuthAck`
  first remain compatible.

## DNS

There is no local-resolver split: every name uses the tunneled DoH resolver,
including dotless and `.lan`/`.local` names. UDP/53 clients keep the
`TC=1` fallback, while a UDP/53 query above 1232 bytes receives an immediate
minimal SERVFAIL instead of a silent drop: a 12-byte header copies the
transaction ID and RD bit, sets QR=1, RA=1, and RCODE=2 (SERVFAIL), and zeroes
every section count. The oversized query is still counted in
`dropped_malformed`, and a packet with QR=1 is never answered. A synthetic
answer to a TCP/53 query keeps the client's
EDNS0 OPT for queries up to 16 384 bytes; a UDP/53 answer stays bounded at 1232
bytes. A cache hit serves every answer, authority, and additional record with
its remaining TTL, `original - elapsed`; the OPT TTL word is never changed, and
a TTL of 0 tells the stub not to cache.

TCP to the TUN DNS peer on port 853 (DNS-over-TLS), by default
`198.19.0.2:853`, gets an immediate TCP RST instead of the private-destination
silent drop, so Android's opportunistic Private DNS probe fails over promptly.
Port 853 to any other private destination still drops silently, and other
ports to the peer keep normal destination policy.

The server resolves target hostnames through the OS `getaddrinfo`
resolver inside the bounded 32-job DNS admission semaphore (blocking permits
stay held past the caller deadline so a resolver outage cannot grow the
blocking pool), with in-flight coalescing, a 300 s fixed positive cache TTL
plus a 90 s stale-while-revalidate window (errors and empty answers are never
cached). The custom async DNS stub resolver has been removed.

The TUN DNS cache rejects a response with more than 128 records in any
section. It does not clamp the response to 128 records. A `TC=1` response is
never cached. The
cache key includes the `CD` bit. A `CD=1` answer does not serve a `CD=0`
stub, and the reverse also holds. The cache is bounded by entry count and by
bytes (entry cap times 4096). Eviction by bytes can remove an entry before
the entry cap is reached.

The TUN cache serves a stale answer for up to `dns.stale_grace_secs` past its
TTL. The default grace is 300 s. The value 0 disables serve-stale. The cache
patches the stale TTL to 0. Negative answers never serve stale. One
background refresh runs per stale key, and positive tunneled entries also
schedule a singleflight proactive refresh-ahead once remaining TTL drops to
`<= 25%` of original TTL. A failed refresh sleeps for 5 s before the next
attempt. Only a positive tunneled answer with records and without `TC` can
serve stale. The default cache entry cap is 4096 and the desktop DoH DNS idle
pool holds up to 8 keep-alive connections. Tunneled DoH DNS dials use the
shared v2 `Control` lane with cold-dial fallback.

The built-in DNS interceptor sends DoH over the v2 `Control` lane. An
IP-literal DoH host uses a v2 IPv4 target. A DoH hostname uses a v2 domain
target, and the v2 server resolves it. The v2 transport applies the `Control`
connect gate. The DoH caller's absolute query deadline bounds the
budgeted v2 `Control` open. If the deadline expires before any connect result
(fresh connect or reused live mux) is reached, the open returns a timeout and
records one `TcpConnect`/`Timeout` dial failure. If a connect already
resolved, the timeout records no dial failure. Cancellation before the
deadline records nothing. UDP/53, TCP/53 on the TUN DNS peer, the cache, query
timeout, serve-stale grace, custom root certificates, and counters keep the
same behavior. Synthesized UDP/53 replies build into buffers
from the engine's shared bounded TUN reply buffer pool, recycle after TUN TX,
and are cleared by idle reclaim. Both the Rust Android engine config and the
Android Kotlin VPN config builder support DoH over v2 for `beam2://` profiles
when a non-blank DoH URL is configured (advertising `198.19.0.2`); blank DoH
keeps the `1.1.1.1` UDP/53 fallback.

## TLS stack and MTU

- TLS is rustls 0.23 + aws-lc-rs with the `prefer-post-quantum` feature.
  Initialize `aws_lc_rs::default_provider()` at startup. Do not replace it
  with BoringSSL or a custom TLS implementation.
- The v2 listener uses TLS 1.3 with a self-signed certificate for `sni`, one
  in-memory session ticket, and no 0-RTT early data. Clients verify the
  certificate pin carried by the `beam2://` link. Unauthenticated connections
  receive a normal TLS handshake and are closed when `AuthHello` is missing or
  invalid.
- Once no TCP flow has had activity for 60 s (so silent idle flows do not
  block it), the engine arms a one-shot 60 s reclaim epoch (~60 s after the
  last flow closes, or ~120 s after a silent live flow's last activity) and
  runs `clear_spare_pools`. The reclaim drops the TX and relay spare buffers,
  the UDP reply pool buffers, and idle pooled DNS sockets (in-flight DNS
  queries keep theirs). It also shrinks empty flow containers; non-empty
  containers keep capacity. On Linux with glibc, the client epoch trim then
  calls `malloc_trim(0)` once. The server instead checks pre-auth and
  authenticated connection counts on its 60 s tick and trims only when both
  are zero. Each trim returns freed top-of-heap memory to the OS. It sends no
  RST side effects. No periodic idle timer runs on the client. This is a local
  memory change only; it makes no wire-behavior change.
- Client upstream dials are capped at 16 concurrent handshakes at `<= 128`
  flows and 32 above 128 flows, also clamped to `max_tcp_connections` itself
  (minimum 1, so `max_tcp_connections = 0` still allows one dial; a smaller
  configured limit caps dials lower still). Excess dials queue within the dial
  wait budget instead of failing immediately.
- Set `TCP_MAXSEG=1400` before connecting every target socket. This creates
  an effective advertised MSS around 1388 and avoids 1460-byte PMTU black
  holes on some paths. Host TCP traffic is not clamped.
- Server accepted sockets and outbound target sockets inherit the host
  TCP congestion control. Operators enable BBR and the `fq` qdisc
  globally via sysctl (see `docs/DEPLOY.md`); the server does not force
  per-socket BBR. On Linux/Android the server sets best-effort
  `TCP_NOTSENT_LOWAT` on an accepted v2 socket after authentication: 32 KiB
  on `Control` and 64 KiB on `Bulk`/`Direct`. This bounds unsent bytes ahead
  of a probe response that shares the connection. A failure logs once at
  `debug`.
- Best-effort `TCP_FASTOPEN` (listener queue 256) on the Linux server and
  pre-connect `TCP_FASTOPEN_CONNECT` on the Linux/Android client allow cold
  dials to start in the SYN when the host kernel
  enables TFO (`net.ipv4.tcp_fastopen = 3`); unsupported kernels fall back
  transparently and log once at `debug`. To preserve dual-stack Happy
  Eyeballs fallback, `TCP_FASTOPEN_CONNECT` is only applied on single-candidate
  dials, and a sticky process-wide circuit breaker disables TFO for 10 minutes
  after 2 consecutive TFO dial timeouts. Both server accepted sockets and
  client upstream sockets also apply best-effort `TCP_QUICKACK` around the
  handshake to avoid delayed-ACK stalls.
- On Linux desktop, `beam-client` probes `IFF_VNET_HDR` + `TUNSETVNETHDRSZ(10)`
  + `TUNSETOFFLOAD(TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6)` (falling back to
  `TUN_F_CSUM` only, then plain `IFF_TUN | IFF_NO_PI`) when opening the TUN
  device (Android detached-fd mode stays plain). When enabled, ingress GRO
  superpackets (including ECN-marked `0x80` forms) are split into bounded MTU
  segments and contiguous same-flow TCP egress segments coalesce into a single
  GSO superpacket write (with batch-local plain-write fallback on
  `EINVAL`/`EMSGSIZE`/`EOPNOTSUPP`). After 3 consecutive kernel rejects,
  GSO is latched off for the device.
- The inner `beam-tun` proxy TCP stack negotiates `SACK-Permitted` in SYN-ACK
  when offered by the local peer, maintains a bounded 16-range SACK scoreboard
  with an RFC 6675 recovery epoch (`recovery_until_seq`) for selective hole
  retransmission. Inside an epoch, a cumulative ACK that advances past a
  retransmitted segment retransmits the next hole at once (one segment
  per advancing ACK) instead of waiting for the RTO.
  The stack computes RFC 6298 adaptive SRTT/RTTVAR with Karn's algorithm
  (`MIN_RTO = 200 ms`, `INITIAL_RTO = 200 ms`, `MAX_ESTIMATED_RTO = 3 s`,
  `MAX_BACKOFF_RTO = 10 s`, discarding RTT samples `> 3 s`), and auto-scales
  saturated per-flow buffers up to 4 MiB within the global memory budget.
- Server splice pipes target `128 KiB` (`TARGET_SPLICE_PIPE_SIZE`), doubling
  default concurrent zero-copy capacity under `pipe-user-pages-soft` to ~240
  fully-spliced connections.
- Beam v2 upstream client TCP options are applied after `connect` succeeds and
  a failed option only logs at `debug` without aborting the dial. Pre-connect
  `TCP_MAXSEG=1400` applies on Android production and Linux test builds. After
  connect the client sets `TCP_NODELAY`; Linux/Android also set `TCP_QUICKACK`
  and `TCP_USER_TIMEOUT` from `V2ClientConfig` (30 s desktop default, 60 s on
  Android). On Linux/Android the client sets `TCP_NOTSENT_LOWAT` inside
  `16..=32 KiB` for `Control` and `32..=64 KiB` for `Bulk`/`Direct`; the
  Windows client leaves it unset. Linux/Android `Control` has independent
  effective 1.5 MiB receive and 128 KiB send upper caps; `Bulk` and `Direct`
  share the 12 MiB receive / 1.5 MiB send `SocketBudget`, with a 1 MiB receive
  floor for low-RTT heavy sockets. Receive and send caps are adaptive
  separately: receive uses observed RX bytes over a progress window anchored at
  the first byte, and send/lowat use observed TX bytes plus `TCP_INFO`
  `bytes_acked` delta and `delivery_rate`, with `min_rtt` (falling back to
  `rtt`). Each target is 1.25 times the live BDP, clamped to its hard minimum
  and lane cap; a direction without progress keeps its previous target and
  missing/zero-throughput samples keep the lane cap. Receive, send, and lowat
  options change only when the clamped value moves by more than 17% from the
  last applied value; the first application always applies. Samples run
  synchronously only after 256 KiB of data-path progress in the mux
  reader/writer tasks and `Direct` read/write polls, so idle gaps do not dilute
  the rate and there are no timers or background tasks; no data progress does
  no work or wakeups (including ScreenOff). Per-socket state and the heavy
  socket count are O(1); entries are removed on guard drop. The client does not force
  `TCP_CONGESTION`, keepalive, or `SO_MAX_PACING_RATE`. `TCP_INFO` uses the
  verified 232-byte Linux 6.1 / Android common 6.1 layout; compile-time
  size/offset assertions guard the struct and the kernel's `returned_len` is
  honored so older or shorter returns zero-fill missing fields
  (`complete = returned_len >= 232`). The Windows helpers return `Unsupported`
  without issuing WinSock calls. Only the client process's outer TCP socket is
  tuned; the SNI and TLS behavior are unchanged.
- Destination dials share a process-wide 32-job DNS admission
  limit. Address literals are dialed without a lookup, so an exhausted
  resolver budget never delays an IP target. A blocking `getaddrinfo` job
  keeps its permit after the caller's dial deadline, so a resolver outage
  cannot grow the blocking pool past that bound.
- Relay idleness is a property of the whole connection: a direction with
  nothing to read, or a sink that stops accepting bytes, is retried while the
  opposite direction keeps the shared activity clock recent, and the relay ends
  once the whole connection has been idle for `idle_timeout`. A blocked write retries the same
  offset, so a slow sink cannot lose bytes, and it cannot spin: every write is
  bounded and a zero-length write ends the direction. The one-way splice relay
  shares that clock, so a stalled splice sink is kept alive and cut by the same
  rule. Once the source has finished, a sink that no longer accepts the bytes
  still buffered in the pipe ends at the 30 s shutdown deadline and reports a
  timeout, so a half-open sink is not recorded as a completed copy. That error
  also drops the opposite relay direction: an upload that stalls at the
  shutdown deadline truncates a download that was still working. The async
  (non-splice) copy caps its final writer shutdown the same way, at
  `min(idle_timeout, 30 s)`, so a half-open sink cannot hold an async relay
  task for the full idle timeout after its source has finished; expiry there
  is reported as a `relay shutdown` timeout. Destinations on push ports
  (`5222`, `5223`, `5228` to `5230`, `8883`, and MQTT `1883`) get a relay
  idle floor of 4 hours. The floor applies even if the configured idle timeout
  is shorter. The shipped `config.example.toml` default is
  `idle_timeout_ms = 1800000` (30 minutes, matching the mobile client's
  30-minute TCP idle timeout); generated guidance recommends keeping it at
  1800000 so idle app sockets (WhatsApp `443`, Telegram, WebSockets) are not
  reaped at 5 minutes. For a push-port TCP destination, the server also sets
  TCP keepalive on the accepted client socket. The default is 180 s idle,
  a 15 s probe interval, and 3 probes. The server probes keep the carrier
  CGNAT mapping alive during phone sleep. Because the accepted socket starts
  with `TCP_USER_TIMEOUT = 45 s`, which takes precedence over `TCP_KEEPCNT`
  once a probe is outstanding, the push-port path also sets
  `TCP_USER_TIMEOUT = idle + (count - 1) * interval` (210 s at the default)
  so all 3 probes run instead of aborting after the first.
  `BEAM_PUSH_KEEPALIVE_IDLE_SECS` sets the idle time in seconds. The value `0`
  disables the keepalive. The server clamps other values to the range 60 to
  3600 seconds. A failed socket option logs once and the relay continues.
  Non-push sockets get no client keepalive. When an authenticated v2 relay's
  whole-connection idle timeout fires, the server attempts one best-effort
  clean shutdown of the client writer and target writer, bounded by a shared
  2 s deadline. A TLS writer sends `close_notify` before FIN; a Direct raw
  writer skips `close_notify` and ends with a raw FIN. A shutdown error or
  timeout is logged at `debug` and does not replace the idle-timeout error.
- Direct kTLS relays reserve two permits from the shared splice budget and
  prefer a 128 KiB pipe per direction. If fewer than two permits remain or no
  valid pipe size fits, the connection stays on the userspace TLS relay.
  Async relay copies remain bounded by the same idle and shutdown deadlines.
- Server counters: the 60 s metrics tick emits `runtime counters` at info
  level when values change: `preauth_rejected`, `preauth_rejected_global`,
  `preauth_rejected_per_ip`, `connection_limited`, `accept_errors`,
  `accept_errors_resource`, `preauth_active`, and `authenticated_active`. A
  changed pre-auth or connection-limit delta emits one `runtime pressure
  counters increased` warning with those deltas plus the two active gauges;
  `accept_errors*` stay in the info line only. Idle heap trim runs only when
  both active gauges are zero.
- Keep `net.ipv4.tcp_mtu_probing=0` unless a measured PMTU failure justifies a
  change. Desktop client TUN profiles use MTU 1500; lowering that MTU loses
  some HTTP/3 paths and stalls large H3 bodies in gVisor. The Android
  `VpnService` profile defaults its local TUN MTU to 8192 (`DEFAULT_MTU`,
  accepted range 576..=9000), which cuts TUN syscalls per byte without
  changing outer socket MSS or `TCP_MAXSEG=1400`.

## Proxy TCP stack

- Upload receive-window credit is held until upstream write acceptance: the
  stack charges `in_flight_relay` when it hands a chunk to the relay channel,
  and reading a guarded chunk from the channel does not release that charge.
  The relay releases each upload batch's remaining credit in one coalesced
  counter update and stack wake only after the upstream writer accepts that
  batch (a write error or timeout releases all remaining credit so the flow can
  abort); the batch's own buffers and credit queue are reused across batches.
  The advertised receive window therefore cannot reopen merely because the
  relay task read the chunk. Pipelining is released at write acceptance rather
  than waiting for remote TCP ACKs directly; once the upstream send buffer
  or the client's `TCP_NOTSENT_LOWAT` cap fills, write acceptance becomes
  ACK-coupled, so the window then reflects upstream ACK progress indirectly.
  Intercepted DNS-over-TCP still reads through the pre-split
  `TunTcpStream::poll_read` compatibility path, which releases a chunk's credit
  as it is read rather than at upstream acceptance.
- Ordinary receive-window updates use prompt thresholds: a reopening from below
  `reopen_threshold = min(max(mss, 1 << wscale), effective_max_wnd)` to an
  advertised window of at least that threshold emits an ACK, where the
  advertised window is the available window rounded down to the `1 << wscale`
  granularity (`our_wscale = 7` means a 1460-byte MSS reopens when the wire
  window first reaches 1536 bytes; the 1408-byte band below it stays silent).
  Growth of at least
  `growth_step = clamp(max(effective_max_wnd / 8, 2 * mss), 1, effective_max_wnd)`
  in the advertised window emits an ACK. At a 128 KiB window that is a
  one-scaled-MSS reopen and 16 KiB growth; at 64 KiB it is 8 KiB growth. The
  zero-window peer's persist probe
  (`seq = rcv_nxt - 1` in the peer's send / our receive sequence space) remains
  a backup and gets one ACK as soon as the window is above zero; crossing the
  reopen threshold is the primary reopen path.
- The local TCP handshake can finish before the upstream dial. An app then sees
  a successful `connect()` even when the upstream dial has not succeeded. This
  result stops Happy Eyeballs and connect-timeout code from trying another
  address. A doomed dial can also buffer early bytes up to the receive window.
  The local ACK is not an upstream delivery acknowledgment. A failed or
  timed-out dial resets the flow with RST and discards those bytes. Keeping the
  receive window closed until the dial succeeds is therefore not part of this
  proxy semantic.
- IPv4-compatible IPv6 destinations (`::a.b.c.d`, RFC 4291) follow IPv4 policy:
  they are mapped to the embedded IPv4 for the exclude and
  private-destination checks, as `::ffff:a.b.c.d` already is. `::1`, `::`, and
  genuine IPv6 destinations keep their own policy. The v2 dial normalizes
  IPv4-mapped and IPv4-compatible IPv6 targets to IPv4. Genuine non-mapped
  IPv6 targets fail closed as `Ipv6Unsupported`.
- Inbound RST handling follows RFC 5961. Only an RST with `seq = rcv_nxt` is
  accepted and closes the flow. An in-window RST at any other sequence gets
  one challenge ACK (`seq = snd_nxt`, `ack = rcv_nxt`) and the flow stays
  open. An RST outside the receive window is dropped silently, with no ACK.
  A rejected RST does not refresh the flow activity clock. A burst of blind
  RSTs therefore cannot keep an idle flow alive. Challenge ACKs are emitted
  through the ACK-coalescing flag, so a burst in one poll gets at most one
  ACK per flow.
- A retransmitted peer FIN in `Closing` (or `LastAck`) state is ACKed again,
  including when the same segment also ACKs the local FIN and closes the
  flow locally. On RTO, unacknowledged data is retransmitted first; the
  local FIN is retransmitted once the data before it is acknowledged, while
  the FIN remains outstanding. Retransmission is bounded by `MAX_RETRIES`
  (20) and by the 5 s `Closing` state deadline, whichever comes first.
- A segment that straddles the receive-window edge keeps its beyond-window
  tail in the out-of-order queue only while in-order plus out-of-order bytes
  stay within `max_rcv_buf`. Otherwise the tail is dropped and the peer
  retransmits it.
- A clean server-to-client EOF ends the local write side with FIN. A bare TCP
  FIN without TLS `close_notify` (`UnexpectedEof`) is also a clean EOF and
  ends with FIN, so an idle push socket does not enter reconnect backoff.
  A locally closed TUN socket is not a failure and also ends with FIN.
  Every other failure exit ends it with RST instead: upstream read error or
  timeout, send error or timeout, and an aborted client-to-server direction.
  RST discards unsent buffered bytes. Truncation is therefore not presented
  as a clean FIN. The client-to-server direction keeps its existing ending.

## Client (`beam-client`)

`beam-client` is a lightweight, single-purpose Rust TUN client for `beam`
(`crates/beam-client` + `crates/beam-tun`), designed as a low-CPU, always-on
TUN client for `beam`. It natively supports both **Linux** (`/dev/net/tun`
+ `iproute2` + `systemd`) and **Windows** (`WinTun` + IP Helper + dynamic WFP +
`BeamClient` Windows Service + unelevated `beam-tray.exe`), alongside the
platform-independent core shared with the Android `VpnService` backend.

- **Protocol:** Beam v2 over pure-Rust TLS 1.3 (`rustls` + `aws-lc-rs`,
  default SNI `whatsapp.net`) with a pinned certificate, `beam2://` links,
  the `Control`/`Bulk`/`Direct` lanes, and full-cone v2 UDP. A client-link
  (`beam2://`) host rejects legacy numeric IPv4 forms (for example
  `2130706433`, `0x7f000001`, `0177.0.0.1`) unless the form is a canonical
  IPv4 address. Hostnames with numeric labels (`node.123`,
  `123.example.com`) stay valid.
- **Happy Eyeballs to the server:** the client resolves a hostname server
  once before the TUN exists. It races at most 16 candidates under RFC 8305
  rules with a 250 ms stagger and at most 4 attempts in flight. One shared
  deadline bounds the race. The TLS handshake and `AuthHello` run on the
  winning stream. If that handshake fails, the client tries candidates that the
  race never launched, under the same deadline. It does not retry a
  candidate whose TCP connect was already attempted and aborted. If the
  first 4 attempts stall, later candidates stay unattempted in that dial;
  a fresh dial repeats the race. Every candidate IP goes into
  `exclude_ips`, and the desktop route guards install one OS host excluded
  route per candidate IP, so no candidate SYN enters the TUN. On Windows,
  the service installs one socket protector per address family and the
  dial selects by candidate family. On Android, a network change
  re-resolves the host and swaps the whole candidate set, and the initial
  connect already passes every resolved candidate. On desktop the
  candidate set is pinned at startup: a network change migrates gateways
  but does not re-resolve the host, so a restart is required to refresh
  the candidates. An IP literal keeps the single-candidate direct path.
- **Custom proxy TCP/IP stack (`ProxyTcpStack`):** zero external TCP stack
  dependencies, IPv4 + IPv6, RFC 7323 Window Scaling (socket buffers derived
  from a 256 MiB aggregate budget — 512 KiB/direction at the default 256
  connections, clamped to `64 KiB..=4 MiB` to stay under `MemoryMax=512M`), a
  relay reply queue capped at 64 KiB/flow. On Linux, a slow reader at CAP 1
  (one queued chunk) can also hold one 64 KiB chunk in `relay_pending` and one
  in the in-flight `send_chunk`. The three chunks per flow reach 48 MiB at 256
  flows. With 256 MiB of socket buffers, the worst case is 304 MiB. `tx_buf`
  keeps capacity slack, so this is not a hard RSS cap. The stack uses zero-copy
  `VecDeque::as_slices()` TX segmentation, immediate dup-ACKs on
  out-of-order segments, and prompt window updates. The packet parser walks
  IPv6 extension headers (Hop-by-Hop, Routing, Destination Options), reassembles
  IPv4 fragments before routing, and rejects fragmented IPv6 packets. No
  throughput result is claimed for the
  64 KiB Linux chunk; a paired benchmark comparison is a follow-up.
- **TUN TX write bound:** a write that parks waiting for the TUN device to
  become writable is bounded by one deadline for the whole packet (50 ms in
  both the Linux and Android writers, `TUN_TX_WRITABLE_TIMEOUT`). On expiry
  the write returns `TimedOut` and the engine drops the packet as a
  transient TUN TX drop instead of parking indefinitely; a fatal device
  error still stops the engine. The Windows WinTun writer has no 50 ms
  writability wait: ring allocation fails fast on `ERROR_BUFFER_OVERFLOW` and
  the engine counts and drops the packet as transient.
- **Desktop TCP segment refresh:** the desktop (Linux client) config sets
  `tcp_relay_idle_timeout = Some(limits.idle_timeout_ms)`, and any TCP
  segment the stack queues for a flow (data, a pure ACK, or a keepalive
  probe) touches that flow's shared `RelayIdle` clock when the stack queues
  it, so a live but application-idle flow is not reaped while its local
  peer keeps signalling liveness; a segment dropped on receive-queue
  overflow never reaches the stack and does not count. The segment-driven
  refresh is throttled to at most one store per `idle / 16` window, so the
  stored time can lag real activity by less than that window. A peer that
  stays silent still expires at the idle timeout. Android sets
  `tcp_relay_idle_timeout = None`, so its relay reads stay uncapped and
  are unaffected.
- **Oversized UDP:** the TUN reassembles IPv4 fragments and forwards the
  completed datagram as one inner UDP datagram. A 1473-byte UDP payload, which
  the local kernel splits at MTU 1500, therefore arrives intact. The table
  holds at most 64 datagrams, 256 KiB of buffered payload, 8192 UDP payload
  bytes per datagram, and 16 fragments per datagram. The engine drops an
  incomplete datagram after 1 second. It discards the whole datagram when a
  fragment overlaps, repeats an offset, or contradicts the total length. The
  drop snapshot counts every outcome as `reasm`, `reasm_drop`, `reasm_timeout`,
  and `reasm_full`. A datagram that the table cannot reassemble still gets one
  ICMP Type 3 Code 4 (Fragmentation Needed) reply. This applies when the
  datagram is too large or the table is full. The reply carries the TUN MTU
  and quotes the original IP header plus 8 payload bytes. The sender gets an
  error instead of a silent timeout. The engine caps these replies at one per
  source per second and 32 per second in total. A destination that policy
  drops stays silent, and an ICMP error never triggers another ICMP. IPv6
  fragments are still not reassembled, but the first one gets one ICMPv6
  Type 2 (Packet Too Big) reply. That reply carries the same TUN MTU and
  shares the same budget. It is sourced from the TUN address `fd00:be:a::1`
  and quotes up to 1232 bytes of the fragment, so the whole reply stays within
  the IPv6 minimum MTU of 1280. A later fragment, or a fragmented ICMPv6
  message, stays silent. TCP needs no reply because its MSS is clamped.
- **Client UDP streams:** the native TUN client opens one bounded v2 UDP
  stream per local source `SocketAddr` on the mux and keeps it for the session
  lifetime. An idle stream closes with `StreamClose(Normal)`. Zero UDP streams
  exist at idle, and each stream queues at most 64 datagrams before it opens.
- **Android validation-flap grace:** a same-handle network validation loss
  shorter than 5 s that regains validation before any handle change keeps
  flows (no native flow reset; the service still re-seats the underlying
  network and advances its baseline). A validation interruption whose loss
  measured at regain is at least 5 s, an unknown-duration interruption measured
  at regain (coalesced debounce preserves an unknown duration over later brief
  losses), a real handle change, a lost IPv4 address or lost IPv6 `/64` prefix,
  an interface change, a degraded tunnel, a pending reset, or the `onLost`
  recovery path still resets flows. Same-handle DNS, route, or MTU-only churn keeps flows: it does not
  invalidate existing TCP or UDP sockets. A validation loss that never
  regains triggers no validation-driven reset; the native idle and
  `TCP_USER_TIMEOUT` bounds apply.
- **Android handover epochs:** a physical path change and a server candidate
  update are separate signals. The path signal resets TCP flows, UDP streams,
  and the local DNS cache. A candidate-only update swaps the dial candidates and
  `exclude_ips` for future dials and resets nothing, so the DNS cache and
  active flows stay intact. Post-handover server re-resolution uses the
  candidate-only update, never a second reset. One handover therefore emits
  at most one reset wave: a wave delivered on network loss coalesces the
  following switch or wake-from-sleep wave, unless the tunnel is degraded or
  a reset is still pending; both cases redeliver conservatively.
- **Limit visibility:** a rejected SYN over `max_tcp_connections` logs a
  rate-limited `warn` (2 lines per 10 s), and a full UDP session table logs a
  rate-limited `info` (1 line per 30 s). Both lines carry the number of
  suppressed lines, so a flood cannot fill the journal. A v2 Android config
  clamps `max_tcp_connections` to `DEFAULT_MAX_STREAMS_PER_LANE` (128) and
  sizes the UDP session table to `clamp(max_tcp_connections, 64, 96)`. On
  desktop v2, `max_tcp_connections` clamps to
  `DEFAULT_MAX_STREAMS_PER_LANE` (128). The UDP
  session cap is an upper bound of
  `max_streams_per_lane - min(32, max_streams_per_lane)`; an explicit lower
  `limits.max_udp_sessions` value stays unchanged. The default cap is 96 at 128
  streams per lane. At lower lane caps, the cap
  shrinks and keeps Control-lane slots free for DoH and control. At lane caps
  of 32 or less, the UDP cap is 0, so DoH is never starved. The 32 reserved
  Control-lane stream slots serve DoH and control/interactive traffic, not UDP.
  A 64-flow low-RAM profile does not carry the full UDP budget, and the table
  never grows past its limit. The `udp_dropped` counter is approximate on
  abort, reset, and bridge-teardown paths. Its snapshot is taken before
  `abort()` on each of those paths. The error
  is bounded by the 32-datagram per-session queue. Task-end counting drains
  the queue, so the same datagrams are not counted twice there.
- **Destination policy:** unless `drop_private_destinations = false`, the stack
  drops destinations outside global unicast: `0.0.0.0/8`, RFC 1918, CGNAT
  (`100.64.0.0/10`), IETF protocol assignments (`192.0.0.0/24`, excluding
  globally reachable `192.0.0.9/32` and `192.0.0.10/32`), deprecated 6to4 relay
  anycast (`192.88.99.0/24`), benchmarking (`198.18.0.0/15`), documentation
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), reserved
  (`240.0.0.0/4`), ULA, link-local, multicast, and loopback. IPv6
  documentation (`2001:db8::/32`, `3fff::/20`), discard-only (`100::/64`), and
  benchmarking (`2001:2::/48`) are also non-global. Genuine IPv6 destinations
  always get a TCP RST (TCP) or an ICMP/ICMPv6 Port
  Unreachable (UDP) instead of a silent drop. Other protocols stay silent.
  There is no user bypass list: private destinations drop silently unless
  `drop_private_destinations = false`, except UDP/53 DNS interception,
  which runs first by design.
- **Built-in DNS:** optional `[dns]` interceptor supporting DoH
  (`https://1.1.1.1/dns-query`) only through the tunnel (plain `tcp://`,
  `udp://`, and bare `ip:port` upstreams are rejected) with a bounded LRU TTL
  cache. Every name uses the tunneled resolver; there is no local-resolver
  split and no `[bypass]` section (removed keys fail closed at load).
  AAAA queries always get an immediate empty NOERROR answer: IPv4-only is
  unconditional. `reject_quic = true` by default
  (immediate ICMP/ICMPv6 Port Unreachable on UDP/443 so browsers fall back
  cleanly to TCP/HTTPS). The derived TUN DNS peer
  also serves RFC 1035 DNS-over-TCP on port 53 from the same resolver. It
  bounds each framed query to 16 KiB and serves queries in order, returning the
  full DoH upstream response and keeping EDNS0 DO for queries up to 16 KiB.
  Local-name truncation and TCP/53 handling are described in Compatibility § DNS.
  The `DnsConfig::mobile()` default keeps 2 idle DoH connections with a 60 s
  idle TTL and allows 8 concurrent pooled queries; the Android client builder
  overrides this to 4 idle connections and 16 concurrent pooled queries
  (passive pool, no idle timers or keepalives) to avoid serialized cold-start
  DNS waves while keeping the same 60 s idle TTL. The desktop profile keeps 8
  idle connections with a 60 s idle TTL and allows 16 concurrent pooled queries.
  `dns.stale_grace_secs` sets the serve-stale grace (default 300 s, 0
  disables it). Android takes the same setting as `dns_stale_grace_secs`. Android sets the derived TUN DNS peer from its TUN DNS
  address (default `198.19.0.2`) whenever the interceptor is enabled, so
  TCP/53 to that peer is served by the local interceptor on Android too
  rather than proxied; TCP/853 to that peer is fast-rejected with RST so the
  Android Private DNS probe does not stall on the private-destination drop.
  Dotless names use the tunneled resolver on every client.
- **Always-on resilience & crash contract:** fail-closed kill-switch split
  routes (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`), automatic physical
  gateway & wake-from-sleep detection that migrates excluded routes, sends
  immediate `TCP RST` to dead flows, resets UDP streams and DNS, and publishes live
  state + RTT to `/run/beam-client/status` for the Linux `beam-tray`.
  Because the TUN interface is process-scoped (non-persistent), an abrupt
  crash (`SIGKILL`/OOM) causes the kernel to tear down `beamtun0` and its split
  routes automatically (ending the TUN kill-switch until systemd restarts the
  service), while `ExecStopPost=/usr/local/bin/beam-client --cleanup-routes`
  removes any orphaned excluded routes recorded in `/run/beam-client/routes.state`
  without touching pre-existing host routes.
- **Generation-bump triggers:** the client bumps the network generation
  on a same-gateway stall only after 3 consecutive qualifying ticks. At
  least one tick in that window must have a bare-probe failure. The
  firing tick must also show a dial-failure streak of at least 3. The
  bump needs `has_gateway` true and `gw_changed` false. A 60 s cooldown
  since the last reset rate-limits the bump. The client resets the stall
  count at once on a healthy tick. It also resets the stall count on
  `no_gateway` or on a gateway change.
- **Windows gateway detection:** a failed IP Helper detection keeps the
  last-known gateways and excluded routes. It fires no generation bump.
  The route-retry backoff re-detects on its own schedule. A legitimate
  no-gateway result still reconciles normally.
- **Fleet Linux client update:** `scripts/fleet.sh` captures the restart
  count before install. After restart it requires growth-free health
  for five one-second checks. Failure restores the backup binary and
  restarts it. Prune runs only after the gate passes.
- **Log level grammar:** `[log] level` accepts a bare level name
  (`off`/`error`/`warn`/`info`/`debug`/`trace`, case-insensitive, or `1`–`5`)
  or a comma-separated list of `target=level` directives whose targets are
  module-path-like (`::`-joined alphanumeric, `_`, or `-` segments, as in
  `warn,beam_core::dns=debug`). A bare target alone (`beam_client`) and
  span or regex `EnvFilter` forms are rejected at config load, including
  under `--check`.
- **Route cleanup:** `--cleanup-routes` cannot be combined with `--check`,
  `--version`, a non-default `-c`, `--service`, or `--import-link`; such a
  combination is a usage error (exit 2) and deletes nothing. A cleanup that
  fails to delete every recorded route exits 1; a complete cleanup exits 0.
  A repeated `-c` keeps the last value. A non-UTF-8 argument (including a
  `-c` value) is rejected as a usage error (exit 2) instead of panicking.
- **Service & config:** start from [`config.client.example.toml`](../config.client.example.toml)
  and [`deploy/beam-client.service`](../deploy/beam-client.service); validate with
  `beam-client --check -c /etc/beam/client.toml`. Client config and
  `routes.state` files are capped at 256 KiB; larger files are rejected at
  load/cleanup. With `auto_route = true`,
  `iproute2` (`ip`) must be installed in a fixed system path (`/usr/sbin`,
  `/sbin`, `/usr/bin`, or `/bin`; `PATH` is never searched). Install the native
  service and optional lightweight D-Bus tray together using [`clients/linux-tray/install.sh`](../clients/linux-tray/README.md).

## Appendix: historical audits

Two dated audit documents were consolidated here and deleted; their full
text remains in git history.

**State-machine audit (2026-11-11).** It inventoried 21 lifecycle machines
plus 11 supporting stateful mechanisms of the then-current server and client.
Explicit types at that time (`VisionReaderMode`, `SessionStatus`,
`SessionTable`, `CloseReason`, `MuxError`, `ConnectionOutcome`, and similar)
are outcomes and containers, not phases. The v1-only types were removed with
the v1 removal commit. Most logical state is still implicit, spread over booleans,
counters, table membership, and permit ownership (two to five variables per
state); the standing risk is an edit updating one source of truth and
missing another. The agreed direction, not yet a completed refactor, is one
explicit lifecycle phase per long-lived object, owned by one task and
changed by one transition function. All eight register findings (D1–D8) are
fixed in-tree with named regression tests, including the mux read-deadline,
idle-clock, session-identity, retained-expiry, ServerHello-filter, and
replay-counter fixes, and the teardown guard that releases sessions,
sockets, and permits on handler cancellation or panic.

**Stress findings (2026-11).** Thirteen lab findings were recorded; all are
resolved except #12 (rootless Android BBR). Resolved items include the v1
XUDP idle-pin, mux head-of-line blocking, reply-budget coupling, handshake
deadline, and cover-slot pinning fixes. The v1 stack was removed afterwards;
the old TODO note was deleted with it. Remaining evidence gaps: a non-zero
UDP send-drop increment is covered by unit tests only (no live observation),
a client-initiated FIN is not exercised end to end, Direct promotion still
lacks privileged splice/cgroup measurements, and exhaustive fuzzing is not
claimed (short campaigns are clean).

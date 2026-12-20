# Wire Compatibility and Protocol Contract

This document is the single source of truth for `beam` wire behavior,
resource bounds, and client TUN/DNS semantics. Update it and add a test
whenever wire behavior changes. The server must stay compatible with stock
clients that use the same UUID, public key, short ID, SNI, and flow.
That compatibility is the supported path, and the TUN interop workflow proves
it end to end against pinned sing-box 1.14.4 and Xray 26.3.27.

The tray clients in `clients/` are optional convenience. Nothing in this
section depends on them, and any standard Xray or sing-box client that speaks
VLESS with `xtls-rprx-vision` is expected to work.

## REALITY

- REALITY uses the TLS 1.3 ClientHello `legacy_session_id` as a 32-byte
  envelope: client ciphertext then server tag. The server config file is
  capped at 256 KiB at load; larger files are rejected before parsing.
- The plaintext carries client version, timestamp, and 8-byte short ID. The
  key is X25519 + HKDF-SHA256 with info `REALITY`; the payload is AES-256-GCM
  with the ClientHello as associated data. No HMAC is in the envelope; the
  temporary certificate is authenticated separately with HMAC-SHA512.
- Prefer a standalone X25519 key share; otherwise use the final 32 bytes of
  an exact 1216-byte `X25519MLKEM768` share. Reject low-order/non-contributory
  X25519 shares.
- Check SNI exactly (case-sensitive byte-for-byte match against configured
  `reality.server_names`, preserving the spelling from `beam generate --sni`),
  then the share, AEAD, client version range, optional
  timestamp skew (whole-second granularity), and constant-time short-ID
  membership. Never expose an
  authentication oracle: unauthenticated or failed probes go to the cover.
  `reality.server_names` and `beam generate --sni` require DNS hostnames and
  reject IP literals (RFC 6066); an existing configuration that lists an IPv4
  literal in `reality.server_names` will fail validation and startup.
  `reality.dest` accepts canonical IPv4 literals, bracketed IPv6 literals
  (brackets are reserved for IPv6), and DNS hostnames (including FQDNs with a
  trailing dot); it rejects empty labels and legacy decimal, octal, or
  hexadecimal numeric IPv4 forms (such as `999.0.0.1`, `127.1`, `2130706433`,
  `0177.0.0.1`, and `0x7f000001`), while allowing non-IP hostnames such as
  `node.123`; an existing configuration that uses those rejected forms will
  fail validation and startup. `beam generate --host` continues to accept IPv4
  and IPv6 literals and DNS hostnames while rejecting malformed dotted-numeric
  IPv4-like values and allowing non-IP hostnames such as `node.123`.
- Short IDs are validated and decoded at startup into fixed 8-byte values;
  comparisons are constant-time.
- Stock has no replay cache. beam reserves in-flight handshakes before TLS and
  inserts the first Finished handshake into a bounded exact-replay cache.
  Capacity scales with `max_connections` (128x, clamped to 4096..131072) and is
  wired to `limits.max_connections`. Each entry is retained until its
  authenticated envelope timestamp plus the REALITY timestamp window plus one
  second: a timestamp at the current time is retained for 301 s, and the worst
  case for a timestamp five minutes in the future is 601 s. A settled entry
  with admitted concurrent copies is held until those copies drain even past
  that deadline, so first-wins is preserved. The deadline is monotonic; keep
  the server clock disciplined, because a backward wall-clock step can keep an
  envelope timestamp acceptable past the cache deadline. A full cache rejects
  the new handshake instead of evicting a live id; `replay_cache_full` counts
  that case separately from a duplicate ClientHello. On the cold full-cache
  path, a failed insert expires settled entries in all 16 shards before
  `Full` is returned (one shard lock at a time, never holding two), so a
  `Full` verdict means no expired entry in any shard could free a slot; if
  expiry frees one, the insert is retried in its own shard. Concurrent
  duplicates are first-wins: a second Finished handshake is closed rather
  than served. This bounds the in-flight permit race, the post-cache
  window, and cache pressure.
- Unauthenticated traffic is relayed to the configured cover. Never send a
  TLS alert or a synthetic response on authentication failure. An exhausted
  cover pool is a capacity rejection, not an authentication failure, and is
  answered as the cover bullets below describe.
- A cover relay ends on the first half-close: once the probe's write side
  finishes (FIN or reset), beam releases the relay and its cover permit as
  soon as that direction's shutdown completes, instead of holding them until
  the 30 s cover idle timeout. This is a deliberate parity tradeoff: a
  response the cover would send after the probe's FIN is not forwarded, and a
  cover-first close cancels the remaining upload. The authenticated relay keeps
  its TCP half-close semantics, so an idle direction cannot cut a
  download-only Vision stream. Bounding unauthenticated retention keeps the
  cover cap from being pinned by disconnected probes.
- A cover relay is also cut at a fixed 120 s maximum lifetime
  (`COVER_MAX_LIFETIME`), because the idle timeout never fires while a probe
  keeps both directions busy. Cutting an active relay bounds unauthenticated
  admission retention; no config key controls it.
- The cover concurrency cap is global, not per source. `COVER_MAX_CONCURRENCY`
  (32) bounds unauthenticated cover relays, their sockets, their relay buffers,
  and their tasks. `COVER_MAX_PER_IP` equals that global cap, so one source can
  hold every cover slot and no source is closed below the global cap. A smaller
  per-source cap is a fingerprint: a real cover under the same load answers
  every probe from one address, so closing one source earlier is observable.
  Two sources do not block each other while their total stays below the global
  cap; they share one global pool.
- The observable cover ceiling for a simultaneous probe burst is
  `min(effective max_preauth_per_ip, COVER_MAX_CONCURRENCY)`, not the cover
  constant alone. The pre-auth limiter is checked before the ClientHello is
  read, so a burst above the effective per-source pre-auth cap is dropped at
  accept and never reaches the cover cap. The effective `max_preauth_per_ip` is
  the configured value clamped to the pre-auth slot count, which is
  `clamp(max_connections, 16, 256)`. The shipped defaults
  (`max_connections = 1024`, `max_preauth_per_ip = 128`) give a ceiling of 32.
  A config with `max_preauth_per_ip` below 32, or `max_connections` below 32,
  lowers the ceiling and makes a smaller burst observable. Startup warns when
  this happens, and `--check` prints the effective ceiling together with the
  value that binds it. A slow drip is not bounded by this number: a pre-auth
  slot is released once the ClientHello is classified, so a drip can hold up to
  32 concurrent cover relays from one source.
- When the global cap is reached, beam does not dial the cover. If the probe
  sent a complete ClientHello, beam sends one fatal TLS `internal_error` alert
  and closes. A real overloaded TLS listener also answers at the TLS layer; a
  close with no bytes would be a limiter signature. A probe that did not send a
  complete TLS record, such as plaintext, a truncated record, or a non-TLS
  prefix, is closed without bytes: a TLS listener does not answer
  non-record bytes inside TLS, and a synthetic answer there would be a new
  signature. The alert is constant and carries no
  information about the authentication result, so it is not an oracle: this is
  a capacity rejection, not an authentication failure, and a wrong key still
  reaches the cover while a slot is free. A dial without a permit would remove
  the bound on unauthenticated sockets, buffers, and tasks that the cap exists
  to enforce. Under that flood the alert is the only observable difference from
  the cover; `cover_limited_global` and the `cover limit reached` message record
  it.

## VLESS and Vision

- VLESS request: version, 16-byte UUID, addons, command, optional port and
  target address. Commands: TCP, UDP, Mux, Rvs. The response is always
  `00 00`; unknown or malformed commands are rejected. Rvs is recognised but
  not served: the server writes `00 00` and closes, because reverse streams
  are server-side in stock Xray and stay out of scope here.
- Vision first block per direction carries the raw 16-byte UUID. Blocks carry
  command, content length, padding length, content, and zero padding. Padding
  follows the stock long/short rules, is clamped to the frame bound, and is
  symmetric in both directions.
- Direct is enabled only for a complete inner TLS application-data record
  after the expected TLS 1.3 ServerHello: TLS detected and the stock enable
  condition satisfied. A ServerHello record that fails structural validation is
  treated as non-TLS so filtering continues and the `End` fallback still
  applies. The last padded block is Direct; subsequent raw reads and writes
  bypass Vision framing for that direction only.
- Direct handoff preserves bytes already read ahead and same-record leftovers;
  write pending outer TLS ciphertext before raw data. Each direction can be
  raw independently. There is no outer `close_notify` after Direct; FIN ends
  one direction.
- Outside a Direct write direction, a relay exit attempts one `close_notify`
  before FIN, bounded by the 2 s `SHUTDOWN_TIMEOUT`; a timeout increments
  `upstream_shutdown_timeouts`. A network reset adds none, an already-broken
  upstream write can fail the attempt, and a shutdown already claimed by
  another exit is not retried. A Direct write direction still ends with FIN
  only.
- Unknown Vision commands, overlong lengths, and malformed state transitions
  are rejected rather than passed through and desynchronized.
- A TCP destination with port 0 is rejected before any lookup or dial. Port 0
  stays valid only for the legacy UDP packetaddr sentinel
  (`sp.packet-addr.v2fly.arpa`), which selects packetaddr framing; a fixed UDP
  destination with port 0 is rejected before a socket is bound.

### `beam-resume-v1` selective resumable lane

- Scope: opt-in and selective. A client dials `beam-resume-v1` only for
  configured flows (Android enables it for push ports `5222`, `5223`,
  `5228..=5230`, `8883`, `1883`, SSH `22`, and port `443`); every other flow, and every
  flow when the client opt-in is off, stays on stock `xtls-rprx-vision`
  byte-for-byte. The outer REALITY ClientHello and cover behaviour are
  unchanged: the VLESS addons flow string is `beam-resume-v1` instead of
  `xtls-rprx-vision`, and frames run inside the outer REALITY TLS stream
  after standard VLESS authentication. Unauthenticated traffic never enters
  this lane.
- Framing: every frame is a 4-byte header `type u8 | flags u8 | len u16 BE`
  plus `len` payload bytes. `flags` must be zero in v1 and `len` must not
  exceed 16 KiB; the bound is checked from the header before any payload
  buffer is allocated. Types: `OPEN (0x01)` = `version u8 (=1) |
  requested_window u32 | initial_data`; `OPEN_OK (0x02)` = `session_id[16] |
  token[32] | epoch u32 (=0) | granted_window u32`; `OPEN_DENIED (0x03)` =
  `reason u8` (`1` disabled, `2` session budget exhausted); `DATA (0x04)` =
  1..=16 KiB payload with an implicit monotonic `u64` offset per direction;
  `ACK (0x05)` = `cumulative_accepted_offset u64`; `FIN (0x06)` =
  `final_offset u64`; `RESUME_REQ (0x07)` = `session_id[16] | token[32] |
  epoch u32 | client_recv_offset u64`; `RESUME_OK (0x08)` = `new_epoch u32 |
  new_token[32] | server_recv_offset u64`. `PROMOTE_PREP (0x09)` /
  `PROMOTE_COMMIT (0x0a)` / `PROMOTE_ACK (0x0b)` are empty frames for the
  Phase D two-phase promotion below.
- Authentication and replay: the session token is 256-bit CSPRNG material,
  compared in constant time and never logged. Every successful resume
  rotates the token and increments the monotonic epoch; only
  `epoch = current + 1` with the current token is accepted, and one
  transport owns a session at a time. Offsets presented at resume must fall
  inside the peer's retained replay range or the session closes.
- Bounds: the replay window is 32 KiB per direction, with 64
  concurrent sessions by default and a configured value of at most
  `max_connections / 4` (minimum 1) (4 MiB replay RAM per side at the
  default). On transport loss or a
  path-epoch bump the client enters `Suspended`, keeps the local flow alive,
  and retries the resume with 150 ms to 2 s exponential backoff inside a
  60 s orphan-grace window (one one-shot deadline, armed only while
  suspended; no periodic timers while active). It replays only bytes the
  server has not acknowledged, from its 32 KiB client-to-server ring.
  Every outer client write (`DATA`, `ACK`, `FIN`, replay, and
  `RESUME_REQ`) is bounded by the client handshake timeout; a timeout
  drops the wedged transport and suspends or retries instead of blocking
  forever. Received application data is buffered in a driver-owned queue
  bounded by the granted window and flushed to the application only when
  its channel has room, so a saturated application reader never blocks
  incoming or outgoing `ACK`s, a peer `FIN`, or a path-epoch bump.
  Dropping the local stream aborts the driver and its transport reader
  task at once and closes the outer socket; no task or file descriptor
  leaks.
- Resume retry and grace: a transient dial, write, read, timeout, or EOF
  failure during `RESUME_REQ`/`RESUME_OK` is not an immediate reject.
  The client retries with the same 150 ms to 2 s backoff until the 60 s
  grace deadline expires. A malformed or unexpected frame, or a
  `RESUME_OK` with a wrong epoch or out-of-range offset, is a definitive
  reject and fails fast. Each successful resume rotates the session
  token and increments the epoch. If the server rotates the token but
  `RESUME_OK` is lost, later retries with the old token cannot succeed;
  the flow then ends with an I/O error when the grace window expires.
- Fallback: if the server answers `OPEN_DENIED` or closes/rejects the
  connection before `OPEN_OK` (stock Xray/sing-box, or a beam server without
  resume enabled), the client performs exactly one fallback dial on stock
  Vision with the buffered initial payload. Only an explicit
  `OPEN_DENIED(Disabled)` (reason `1`) or a protocol reject before
  `OPEN_OK` negatively caches the endpoint for 5 minutes, so later flows
  to that server skip the resume attempt. `OPEN_DENIED(SessionsFull)`
  (reason `2`) and transient timeouts or resets fall back for that flow
  only and are not cached; the next flow tries resume again. A failed
  REALITY dial itself is not cached and does not fall back.
- Promotion to raw (Phase D): when a resumable flow shows sustained bulk
  demand, the server pauses at a complete inner TLS record boundary and
  sends `PROMOTE_PREP`. Promotion demand counts delivered bytes in both
  directions, ACKed server-to-client plus accepted client-to-server.
  Upload-only bulk flows now promote where they stayed framed before.
  The post-ack resumability loss applies equally to those flows. The
  client pauses new application writes, flushes
  every accepted byte, sends a final `ACK` for all received bytes, and
  waits at most 5 s for `PROMOTE_COMMIT` (the client deadline covers the
  server's 2 s drain plus 2 s commit phases plus margin). After every
  `ACK` that frees window space the client drains more accepted bytes
  held beyond the 32 KiB window, and it sends `PROMOTE_ACK` only once no
  accepted bytes remain outside the replay ring and the ring is fully
  ACKed. If `PROMOTE_COMMIT` arrives while bytes are still
  unacknowledged, the client keeps waiting for the ACKs within the
  deadline instead of dropping the held bytes or acknowledging promotion
  early; if more than 1.7 s elapses after `PROMOTE_COMMIT` arrives
  (leaving margin inside the server's 2 s commit window) or any unparsed
  plaintext remains in the outer TLS buffer before `PROMOTE_ACK`, the
  client aborts promotion resumably (`Suspend`) so a late ack cannot race
  a server abort. A drop, timeout, or error before `PROMOTE_ACK` is written is
  resumable: the client collects the framed reader's read half, reunites
  the transport halves, and extracts and validates any already-decrypted
  plaintext prefix before sending `PROMOTE_ACK` (the server waits idle
  in its commit phase, so this order is race-free), and a failure at any
  of those steps suspends the promotion back to the resumable lane with
  zero lost bytes, because the ring, offsets, and held bytes survive.
  Any failure after `PROMOTE_ACK` is written is terminal instead: the
  server frees the session as soon as it reads the ack, so the client
  surfaces an I/O error (RST at the TUN layer) and never tries to resume
  the freed session. On the success path the client flushes the outer
  TLS stream, switches the inner stream to raw handoff (any plaintext
  prefix is delivered first; a partial-record state before the ack
  aborts promotion resumably instead of panicking), frees the 32 KiB
  replay ring and the session token, and forwards raw bytes in both
  directions with half-close preserved. The server mirrors the switch
  into its existing `splice(2)` path, so bulk flows run with zero framing
  overhead. Promotion is allowed only for inner TLS 1.3 flows: the
  server's Vision TLS detector must have observed a complete TLS 1.3
  ServerHello. Non-TLS or plaintext flows never promote; they stay framed
  inside the outer REALITY TLS stream. After promotion the TUN layer
  clears the flow's resumable marking at once, so a later handover resets
  the promoted bulk flow with the normal single reset wave instead of
  sparing it. Android enables port `443` in the resumable scope: short or
  interactive 443 flows (chat, WebSockets, short HTTPS APIs) are zero-drop
  across handovers, while sustained TLS 1.3 bulk on 443 promotes to raw
  `splice(2)`. That wider scope makes `limits.max_resumable_sessions` a
  sizing knob: each session holds a 32 KiB replay window per direction
  and keeps its slot while suspended until it resumes, closes, or its
  grace expires, so size the budget for the peak number of concurrent
  resumable flows (including suspended ones), not the steady state. At
  the cap the server replies `OPEN_DENIED(SessionsFull)` and that flow
  falls back to stock Vision with no zero-drop handover; it is not
  negatively cached, so the next flow tries resume again.
- Termination: `FIN` is sent only for a real application half-close, never
  synthesized on error. A peer `FIN` delivers read-EOF to the application
  at once (queued once, behind any buffered data) while the client write
  half stays open until the application shuts down writing and sends its
  own `FIN`; mutual `FIN` then ends the stream with a clean EOF. A
  definitively rejected resume or an expired grace window ends the
  stream with an I/O error (never a clean EOF), so the TUN layer aborts
  the local flow with RST instead of presenting truncation as FIN.

## XUDP, legacy UDP, and packetaddr

- XUDP is carried in VLESS Mux frames: metadata length, stream ID, status,
  option, optional destination, optional GlobalID, payload length, payload.
  Statuses are New, Keep, End, KeepAlive; options are Data and Error.
- Clients generally send New/Keep and close the flow with TCP FIN; do not
  require an End. Keep frames may carry a per-datagram destination; empty or
  non-Data Keeps do not update the session destination, and address-less Keeps
  reuse the last destination accepted from `New` or a non-empty Data Keep.
  The native beam client omits the destination on a Keep when it matches the
  last destination sent for that session (the New destination or a previous
  retargeting Keep), reducing steady-state per-datagram overhead to the
  8-byte header (2 metadata length, 2 session id, 1 status, 1 option, 2
  payload length) instead of 16 bytes for IPv4 or 28 bytes for IPv6. A Keep
  with a different destination still carries the address and retargets the
  session, so per-datagram routing and full-cone replies are preserved; the
  server resolves address-less Keeps from the session's remembered
  destination as described above.
  Replies are Keep with Data, plus End on closure (Error only when relay
  failed). The empty-mux timer pauses while an accepted DNS lookup is pending.
  Only requests accepted by the UDP socket or send queue refresh session idle
  time. A transient send error (`WouldBlock`, `TimedOut`, `Interrupted`) or the
  5 ms XUDP send deadline drops only that datagram and never closes the session; a
  datagram that fails the immediate send is retried once through the bounded
  send queue (capped at 5 ms per queued datagram so one congested socket cannot
  head-of-line block VoIP/QUIC sessions behind it), and other send errors close
  the session with an error End.
  Removing a live session owns its terminal report, including a reply
  failure already observed when it closes. An unknown stream ID gets a clean
  End and is discarded.
- Accept zero GlobalID and per-frame destinations from sing-box. A nonzero
  GlobalID may reattach a retained socket only within the same mux and user;
  never use GlobalID as identity or policy.
- XUDP datagram payloads are capped at 8192 bytes. A frame that declares a
  larger payload closes the mux stream; a payload above the configured
  `max_datagram_size` closes that session with an error End. An empty Data
  payload is not forwarded; payload-less control frames are still sent. Legacy
  UDP is capped at 8190 bytes. packetaddr uses
  the magic `sp.packet-addr.v2fly.arpa` destination and carries an inner
  address per datagram. A new packetaddr destination occupies a table slot
  after its first successful send. A 100 ms send timeout or a transient send error
  (`WouldBlock`, `TimedOut`, `Interrupted`) on the fixed-destination legacy
  path drops only that datagram; other send errors close the association.
  A transient receive error (`WouldBlock`, `TimedOut`, `Interrupted`) retries
  after a 1 ms backoff while the idle deadline still bounds the session; other
  receive errors close the association. An idle expiry is a normal close, not
  a failure: like a peer EOF it runs one bounded shutdown that flushes the
  buffered reply and sends `close_notify` before FIN, and a shutdown that fails
  keeps the close normal. An association that ends at a failed stage is
  dropped without writing, because its stream state is unknown. The failing
  stage (`stream read`, `stream write`, `UDP send`, `UDP receive`, `socket
  bind`, `destination resolution`, `stream shutdown`) is named in the error. A packetaddr reply is admitted only when
  `2 + source header (7 bytes for IPv4, 19 for IPv6) + payload` fits the
  datagram cap; a v4-mapped source uses the 7-byte header, and a larger reply is
  dropped without refreshing idle time.
- Session sockets remain unconnected and accept replies from arbitrary UDP
  sources. This preserves stock XUDP/full-cone behavior (STUN, WebRTC, P2P).
  Only a valid, non-empty reply that passes size/frame/queue/byte-budget checks
  and is handed to the writer refreshes the idle clock. Zero-length, oversize,
  encoding-drop, queue-drop, and budget-drop datagrams do **not** refresh it.
  "Valid" here means size/frame/admission-valid, not application-validated: a
  sender that can reach the ephemeral port with an admissible datagram can
  still keep the session active while the mux remains open. The queue and byte
  budgets bound outstanding memory, not session lifetime; this is inherent to
  keeping arbitrary-source/full-cone replies.
- Domain `New`/`Keep` frames are queued per session id while a bounded
  per-mux resolver performs DNS; the lookup owner and suffix are tracked
  separately, results carry a generation, and a newer GlobalID cancels older
  pending New frames. In-flight lookups are coalesced by domain, port, and
  family, so concurrent sessions for one uncached destination share a single
  lookup, its waiters are served in arrival order, and its result is cached
  even when every waiter was superseded. IP frames, queued suffixes, and rejected replies retain
  their ordering. Resolved domains are cached for 300 seconds. A mux runs at
  most four concurrent lookups; the resolver permit is held until the result
  is queued, so a full result channel backpressures the request queue instead
  of spawning unbounded tasks. Pending payload has a process-wide 4 MiB budget
  plus bounded metadata, XUDP queued sends are capped at 5 ms, and legacy UDP
  send/close waits are capped at 100 ms. The
  cache key is the domain, port, and requested address family, so a
  family-constrained lookup never answers an unconstrained one. Only a later
  `New` that would itself be accepted (UDP target, usable destination, payload
  within the datagram cap) supersedes the pending `New` of the previous
  attachment: a rejected `New` cannot cancel an accepted lookup. The
  superseded result is dropped without creating or ending a session, and so
  are the frames the old attachment queued before that `New` while no session
  owns the id: they would otherwise answer with an `End` that the peer applies
  to the replacement created next. A live session keeps those frames and its
  own terminal `End`. If several acceptable replacements are already queued,
  only the last is opened; intermediate attachments and their queued frames
  are dropped without an `End`. Frames after the final replacement run in
  arrival order, and a frame rejected by a full resolver queue gets an `End`
  only when no session owns its stream id. A non-UDP or destination-less `New` likewise
  cannot end an existing session: it is dropped while that session is live.
  A `New` for an id whose live session carries a different GlobalID is also
  dropped without an `End`, so that session keeps the id until its own close
  path ends it. This is not universally nonblocking: a sequence of slow
  domains, a congested send, or many close operations can still delay a mux
  briefly.
- Reply bytes are bounded by a 2 MiB per-mux budget inside the 32 MiB
  process-wide budget; one slow reader cannot hold the whole global allowance.
- An empty mux closes after `session_idle_timeout` even while KeepAlive frames
  arrive or a retained GlobalID socket is waiting for `close_expiry`. Retained
  sockets do not extend the empty-mux timer.
- On the client, a mux's shared idle clock refreshes on every positive inbound
  read and every positive outbound write step of the underlying stream, not
  when a frame is queued. Queued-but-unwritten frames therefore do not keep a
  dead mux alive. A truly idle mux (no inbound bytes and no outbound write
  progress for `max(idle_timeout, 30 s)`) still closes and ends its sessions
  as before; wire framing, KeepAlive behavior, and server behavior are
  unchanged. One coalesced client write batch has a 10 s no-progress step
  budget and an 80 s total budget (eight steps): a slow batch that keeps making
  progress completes past 10 s, a stalled sink aborts at 10 s, and a 1-byte
  trickle stops at 80 s with its lost-frame count reported. Flush stays bounded
  by the 10 s step timeout. A close/shutdown signal observed during a batch
  aborts that batch promptly instead of waiting out the 80 s total budget.
- XUDP limits come from `limits.max_xudp_sessions` and
  `limits.xudp_recv_buffer_bytes` (example defaults: 256 sessions and 128 KiB
  per socket). A mux holds at most half the global active slots. XUDP idle
  expiry is at most 60 seconds even with the 30-minute default
  `idle_timeout_ms` (1800000).
- A GlobalID socket keeps one global session slot through retention and
  reattachment. The slot is shared with any queued work that still owns the
  session, so evicting or expiring the retained entry cannot release a permit
  while an old datagram still owns the socket, and a reattach cannot count the
  same socket twice.
- Legacy/packetaddr UDP holds one stream permit per VLESS `Command::Udp`
  connection, and the pool equals `max_xudp_sessions` (256 with the example
  config); a stream owns one relay socket, or up to two in packetaddr mode when
  both address families bind. The legacy idle clock is capped at 60 seconds
  like the XUDP one, so with the 30-minute default `idle_timeout_ms` an idle
  flow releases its permit 30 times sooner than the TCP relay would; a send
  or an admitted reply resets the clock. The effective clock is
  `min(idle_timeout_ms, 60 s)`, so a smaller configured value shortens UDP
  flows too. Legacy relay sockets request 128 KiB for both `SO_RCVBUF`
  and `SO_SNDBUF`; XUDP requests `xudp_recv_buffer_bytes` for both. If
  a `setsockopt` call fails or the kernel clamps a request below the
  requested size, one warning is logged once per subsystem per direction
  and the socket is still used. A stub
  resolver opens one UDP
  socket per query, so a DNS burst is a burst of streams: it is admitted from
  this pool and, at the cap, refused as `TlsServerError::LegacyUdpLimited` and
  counted in `legacy_udp_limited`. `max_xudp_sessions` also sizes the XUDP
  kernel buffer budget, so lowering it to save memory lowers this pool as well.
- UDP bind, resolve, stream-write, and shutdown waits use their own deadline,
  `min(idle_timeout_ms, 30 s)` with a 1 s floor, instead of the TLS
  `handshake_timeout_ms`. Retuning the handshake deadline therefore does not
  change how long UDP work can retain capacity.

## DNS

A TCP/53 query for a local name is retried over TCP to the local resolver when
the UDP answer is truncated, and a local query above 1232 bytes uses that TCP
path. A failed retry returns SERVFAIL, never `TC=1`. UDP/53 clients keep the
`TC=1` fallback, while a UDP/53 query above 1232 bytes receives an immediate
minimal SERVFAIL instead of a silent drop: a 12-byte header copies the
transaction ID and RD bit, sets QR=1, RA=1, and RCODE=2 (SERVFAIL), and zeroes
every section count. The oversized query is still counted in
`dropped_malformed`, and a packet with QR=1 is never answered. The tunneled
resolver is unchanged. A query sent to the
local resolver carries an EDNS0 UDP payload of at most 4096 bytes, the size of
the receive buffer, so the resolver cannot answer with a datagram that this
socket would truncate. A synthetic answer to a TCP/53 query keeps the client's
EDNS0 OPT for queries up to 16 384 bytes; a UDP/53 answer stays bounded at 1232
bytes. A cache hit serves every answer, authority, and additional record with
its remaining TTL, `original - elapsed`; the OPT TTL word is never changed, and
a TTL of 0 tells the stub not to cache.

TCP to the TUN DNS peer on port 853 (DNS-over-TLS), by default
`198.19.0.2:853`, gets an immediate TCP RST instead of the private-destination
silent drop, so Android's opportunistic Private DNS probe fails over promptly.
Port 853 to any other private destination still drops silently, and other
ports to the peer keep normal destination policy.

The stub resolver binds a response to its query before it trusts flags or
records. `QDCOUNT` must be 1. The question name (case-insensitive), qtype, and
qclass (`IN`) must equal the query. A mismatch is rejected before `TC` or rcode
handling; it does not become a truncated or error answer. `ANCOUNT` above 64
is clamped to the first 64 answer records (records past the bound are ignored;
a malformed record within the bound still fails the response).

Stub queries carry one EDNS0 OPT record. The OPT record advertises a
1232-byte UDP payload. A response OPT record in the additional section does
not affect answer parsing.

The stub resolver races the A and AAAA queries for one name. The first family
with a non-empty answer starts a 25 ms grace window. If the other family
answers inside the window, the stub merges both families in A-then-AAAA
order. Otherwise the stub drops the pending family query. An empty,
NXDOMAIN, or error result from the first family does not start the window.
Each attempt also races all configured nameservers, at most 4, against one
shared deadline. The first validated answer wins. A forged or mismatched
packet fails only its own lane and never wins the race.

The TUN DNS cache rejects a response with more than 128 records in any
section. It does not clamp the response to 128 records. A `TC=1` response is
never cached. Its addresses are not trusted for bypass routes. Only `IN`
`A`/`AAAA` records owned by the qname, or by an `IN` CNAME chain from the
qname, give bypass addresses. A non-`IN` CNAME does not extend the chain. The
cache key includes the `CD` bit. A `CD=1` answer does not serve a `CD=0`
stub, and the reverse also holds. The cache is bounded by entry count and by
bytes (entry cap times 4096). Eviction by bytes can remove an entry before
the entry cap is reached.

The TUN cache serves a stale answer for up to `dns.stale_grace_secs` past its
TTL. The default grace is 300 s. The value 0 disables serve-stale. The cache
patches the stale TTL to 0. Negative and local answers never serve stale. A
bypass-domain name never serves stale either. One background refresh runs
per stale key, and positive tunneled entries also schedule a singleflight
proactive refresh-ahead once remaining TTL drops to `<= 25%` of original TTL.
A failed refresh sleeps for 5 s before the next attempt. Only a positive
tunneled answer with records and without `TC` can serve stale. The default
cache entry cap is 4096 and the desktop DoH/TCP DNS idle pool holds up to 8
keep-alive connections. Tunneled DNS dials (DoH, DNS-over-TCP, and the UDP DNS
XUDP mux) and `UdpNatBridge` XUDP shards draw from the shared `RealityPool`
with cold-dial fallback.

## TLS stack, cover, and MTU

- TLS is rustls 0.23 + aws-lc-rs with the `prefer-post-quantum` feature.
  Initialize `aws_lc_rs::default_provider()` at startup. Do not replace it
  with BoringSSL or a custom TLS implementation for v1.
- Cover parity is **SNI-level**: matching SNI, certificate, TLS 1.3/PQ group,
  cipher behavior, and normal unauthenticated forwarding are enough. Plaintext
  extension order and encrypted-flight size may differ; do not gate a deploy
  on them.
- The default cover is `whatsapp.net:443`, PQ-capable (`X25519MLKEM768`), TLS
  1.3, AES-128-GCM, ALPN `h2`. Authenticated connections do not dial the cover.
- Native `beam-tun` clients maintain an activity-gated pre-warmed REALITY
  TLS pool (disabled at 0 flows; up to 4 slots at `<= 128` flows, 6 above
  128 flows; 30 s TTL, no idle timers) shared across TCP Vision flows,
  `beam-resume-v1` resumable flows, tunneled DNS, and
  XUDP shards. Each trigger spawns up to `DEFAULT_MAX_IN_FLIGHT_WARMS` (4)
  warm tasks back to back until the pool fills or in-flight capacity is
  reached. A warm starts only when all of these conditions hold:
  - The host is interactive. Screen off (Android `ACTION_SCREEN_OFF`) stops
    warming and invalidates parked entries at once. The client then closes
    the parked sockets. The sockets do not hold FDs until the TTL. Desktop
    has no screen signal. The interactive value stays true on desktop.
    The screen-off gate is Android-only. Callers who pass no activity
    tracker (`activity: None`) disable the interactive gate and the
    user failure-streak gate. The warm-only failure-streak gate still
    applies. Production callers pass a tracker.
  - Battery saver is active. On Android this is
    `PowerManager.isPowerSaveMode` (initial push plus
    `ACTION_POWER_SAVE_MODE_CHANGED`). Battery saver stops all
    speculative warming. It does not stop user dials. The setter only
    stores the flag. It does not invalidate the pool. It does not
    change the interactive state.
  - A successful TCP dial fell within the recent-activity window: 15 s on
    desktop profiles (above 128 flows) and 8 s on mobile profiles (at or
    below 128 flows). The `RecentActivity` cooldown is 100 ms on all
    profiles. Mobile profiles keep the tighter 8 s window and the
    4-slot pool cap. All profiles burst to `headroom.min(4)` once
    >= 2 recent dials are seen. The short cooldown starts no warm by
    itself. A warm needs a successful user dial first. The interactive,
    spare-permit, outage, and pool-cap gates still apply.
    `NetworkChange` refills keep target 2 and the 3 s cooldown
    (`WARM_COOLDOWN_MS`). Pool cap (6), the in-flight cap (4), the 30 s
    TTL, and the spare-permit and outage gates are unchanged.
    Isolated background syncs and push reconnects do
    not warm. Regular polling starts at most one burst (up to 4 in-flight
    warms, bounded by pool capacity) per cooldown.
    After a network change invalidates the pool, a refill burst may start
    through the same gates. An interactive false-to-true screen edge
    (`ACTION_SCREEN_ON`) triggers the same guarded refill path as a
    network change. The refill starts at most 2 handshakes. It keeps the
    3 s cooldown. The interactive, failure-streak, spare-permit, and
    failure-suppression gates apply. The refill warm does not need the
    activity test. The host must be interactive for a refill warm. The user
    dial-failure streak must be healthy for a refill warm. A failed warm
    dial feeds only the warm-only failure streak. It never feeds the
    user dial-failure streak behind `DialGate` backoff. Five warm
    failures inside 30 s suppress refills. The suppression ends when
    the streak ages out. A later flap then retries from a fresh streak.
    The retry count stays bounded during an outage.
  - The dial that triggers the warm succeeded. A failed dial does not start
    a warm. Backoff fast-fails excess dials before the warm path.
    A warm task re-checks the failure streak before it dials.
    A warm already spawned when an outage begins may still complete
    its bounded dial.
  - The pool has an empty slot and in-flight warms below the cap of 4. At
    least two dial permits are free at the decision. The warm acquires one
    permit first. The warm spawns only if one permit remains after that
    acquisition. A gate of 1 never warms. Warming never takes the last
    dial slot from a user flow.
  - The server can close a parked connection before the TTL expires.
    The server waits for the VLESS request only until its handshake
    deadline. A short `limits.handshake_timeout_ms` closes the parked
    stream early. The generated guidance recommends 40000 ms or more. The
    example config sets 60000 ms. Both values exceed the 30 s TTL plus one
    handshake RTT. An authenticated parked socket holds one connection
    permit until the server deadline. Operators who set a shorter server
    timeout keep correct fallback behaviour. The client probes parked
    streams at `take()` and falls back to a fresh dial. The fallback
    wastes the warm handshake. The pool counters record the waste.
- Once no TCP flow has had activity for 60 s (so silent idle flows do not
  block it), the engine arms a one-shot 60 s reclaim epoch (~60 s after the
  last flow closes, or ~120 s after a silent live flow's last activity) and
  runs `clear_spare_pools`. The reclaim drops the TX and relay spare buffers,
  the UDP reply pool buffers, and idle pooled DNS sockets (in-flight DNS
  queries keep theirs). It also shrinks empty flow containers; non-empty
  containers keep capacity. On Linux with glibc, the client epoch trim then
  calls `malloc_trim(0)` once. The server instead checks pre-auth,
  authenticated, and XUDP counts on its 60 s tick and trims only when all
  three counts are zero. Each trim returns freed top-of-heap memory to the
  OS. It sends no RST side effects. No periodic idle timer runs on the
  client. This is a local memory change only; it makes no wire-behavior change.
- Client upstream dials are capped at 16 concurrent handshakes at `<= 128`
  flows and 32 above 128 flows, also clamped to `max_tcp_connections` itself
  (minimum 1, so `max_tcp_connections = 0` still allows one dial even though
  the warm pool is disabled at 0; a smaller configured limit caps dials lower
  still). Excess dials queue within the dial wait budget instead of failing
  immediately.
- `TlsStream::is_peer_gone_at_rest` treats any read that does not return
  `WouldBlock` as a closed peer. Interrupted probes retry a bounded number
  of times. Exhausted probes report not-gone. The pooled dial then fails
  its VLESS open and falls back to a fresh dial. That path counts as
  `warm_open_failed`. The probe is exact for the `beam` server. The server
  sets `send_tls13_tickets = 0`. The server sends no bytes before the
  VLESS request. A server that emits `NewSessionTicket` at rest retires
  the parked stream. The client then dials fresh. The client writes no
  payload to that stale socket.
  One narrow race remains. The probe can miss a FIN that is still in
  flight. The VLESS header write then succeeds locally. The first payload
  write or read meets the reset. The local flow sees a reset. The app
  retries the flow. No payload reaches the wrong peer. TLS protects the
  payload. The engine counts the first-bytes failure as a late pooled
  failure (`pool_late_failures`). Operators can measure the race window
  from that counter.
- Pool counters classify every spawned stream. A stream ends consumed,
  expired, peer-gone, invalidated, or failed-open. Consumed means that the
  VLESS open succeeded. Handout at `take()` alone is not consumption.
  The wasted-warm ratio is wasted divided by spawned. Wasted counts
  expired, peer-gone, invalidated, and failed-open streams. Android
  `telemetry_json` reports `warm_attempted`, `warm_spawned`,
  `warm_consumed`, `warm_wasted`, and `pool_late_failures`.
  `EngineTelemetry::snapshot` reports the same pool counters. The desktop
  status file does not carry warm counters.
- Set `TCP_MAXSEG=1400` before connecting every target and cover socket. This
  creates an effective advertised MSS around 1388 and avoids 1460-byte PMTU
  black holes on some paths. Host TCP traffic is not clamped.
- Server accepted sockets and outbound target sockets inherit the host
  TCP congestion control. Operators enable BBR and the `fq` qdisc
  globally via sysctl (see `docs/DEPLOY.md`); the server does not force
  per-socket BBR. The server also leaves `TCP_NOTSENT_LOWAT` unset, so
  high-BDP splice downloads are not gated on `fq`-less paths.
- Best-effort `TCP_FASTOPEN` (listener queue 256) on the Linux server and
  pre-connect `TCP_FASTOPEN_CONNECT` on the Linux/Android client allow cold
  dials to carry the REALITY ClientHello in the SYN when the host kernel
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
  fully-spliced connections, and `RealityPool` arms a single one-shot TTL
  reaper when non-empty (zero periodic idle timers).
- Upstream client TCP options are applied after `connect` succeeds and before
  TLS/VLESS data, and a failed option only logs at `debug` without aborting the
  dial. `TCP_NODELAY`, keepalive defaults, and the pre-connect
  `TCP_MAXSEG=1400` behavior are unchanged; `TCP_USER_TIMEOUT` comes from
  `BeamClientConfig` (desktop/Windows configured default 30 s, Android
  60 s); when keepalive is enabled the effective value is
  `max(configured, idle + (count - 1) * interval)` (60 s at desktop
  defaults, 30 s configured floor). Android disables keepalive. It sets
  `TCP_NOTSENT_LOWAT` to 256 KiB at first. An adaptive tracker then moves
  the value between 32 KiB and 256 KiB. Linux desktop sets 256 KiB at
  first. It uses an adaptive `TCP_INFO` tracker. Windows leaves
  `TCP_NOTSENT_LOWAT` unset. `SO_SNDBUF` is never set.
  `SO_MAX_PACING_RATE` is off by default
  (`upstream_tcp_max_pacing_rate_bps = None`); when configured, the
  bits-per-second value is rounded down to whole bytes per second and applied
  only on Linux/Android. On Linux/Android the first established candidate runs
  a once-per-process `TCP_CONGESTION=bbr` probe: an already-`bbr` socket records
  no change, otherwise it attempts to select `bbr` and confirms the readback.
  The outcome is logged once at `info`; later sockets best-effort select `bbr`
  only when the probe confirmed it. A failed probe (`ENOENT`/`EPERM` on a kernel
  without BBR) leaves the existing algorithm in place and never fails the dial.
  A `TCP_NOTSENT_LOWAT` set failure or readback mismatch logs at `debug` at most
  once per process, so a kernel that denies or clamps the option does not log on
  every dial.
  When debug logging is enabled, `TCP_INFO` is sampled at most once per
  process using the verified 232-byte Linux 6.1 / Android common 6.1 layout;
  compile-time size/offset assertions guard the struct and the kernel's
  `returned_len` is honored so older or shorter returns zero-fill missing
  fields (`complete = returned_len >= 232`). The Windows helpers return
  `Unsupported` without issuing WinSock calls. Only the client process's outer
  TCP socket is tuned; REALITY ClientHello/SNI and cover behavior are unchanged.
- Destination and cover dials share a process-wide 32-job DNS admission
  limit. Address literals are dialed without a lookup, so an exhausted
  resolver budget never delays an IP target. A blocking `getaddrinfo` job
  keeps its permit after the caller's dial deadline, so a resolver outage
  cannot grow the blocking pool past that bound.
- Relay idleness is a property of the whole connection, in both the
  authenticated and the cover relay: a direction with nothing to read, or a
  sink that stops accepting bytes, is retried while the opposite direction
  keeps the shared activity clock recent, and the relay ends once the whole
  connection has been idle for `idle_timeout`. A blocked write retries the same
  offset, so a slow sink cannot lose bytes, and it cannot spin: every write is
  bounded and a zero-length write ends the direction. The one-way splice relay
  shares that clock, so a stalled splice sink is kept alive and cut by the same
  rule. Once the source has finished, a sink that no longer accepts the bytes
  still buffered in the pipe ends at the 30 s shutdown deadline and reports a
  timeout, so a half-open sink is not recorded as a completed copy. That error
  also drops the opposite Vision direction: an upload that stalls at the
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
  Non-push sockets get no client keepalive. When an authenticated relay's
  whole-connection idle timeout fires, both relay paths attempt one
  best-effort clean shutdown of the client writer and target writer, bounded
  by a shared 2 s deadline. A non-raw TLS writer sends `close_notify` before
  FIN; a Vision writer already switched to Direct raw skips `close_notify`
  and ends with a raw FIN. A shutdown error or timeout is logged at `debug`
  and does not replace the idle-timeout error. Both paths count that expiry
  once per direction in the `relay_shutdown_timeout` counter: only
  attempted shutdowns count (a direction dropped as a sibling before its
  final shutdown does not), a writer that itself reports `TimedOut` counts
  the same way, and a splice idle timeout while the source is still open
  does not. The counter is info-line only and never raises the periodic
  pressure warning.
- The splice fallback is counted by cause. `splice_permit_exhausted` means the
  Vision splice task budget was reached, and it is the only splice field that
  raises the periodic `warn`. `splice_fd_error` means a descriptor could not be
  duplicated, which is not resource pressure, so it appears in the info counter
  line only. Both feed the `splice_fallback` total on that line.
  `splice_permit_exhausted` counts only the first missed promotion. A
  direction that misses a permit retries acquisition on the async copy.
  A post-raw direction must carry 64 KiB before it promotes to splice.
  Short exchanges stay on the async copy and use no splice permit.
  Post-raw fallback async copies (permit-exhausted or fd-demoted) start at
  4 KiB and grow to 64 KiB once 16 KiB of raw bytes have been relayed in
  that phase (framed, cover, and generic copies stay capped at 16,645 B).
  The copy retries after every 1 MiB copied. The copy also retries after
  a write when 500 ms passed since the last try and bytes moved since
  that try. A freed permit then promotes the direction to splice in the
  same flow. `fill_async` loops splice from the source until the source
  blocks or ends. The loop stops at a full pipe or at the 1 MiB round
  budget. `drain_async` sets `SPLICE_F_MORE` only when bytes remain after
  the current slice. The slice that empties the pipe never sets the flag.
  Trickle traffic therefore never waits for a follow-up slice.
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
  than waiting for remote TCP ACKs directly; once the upstream send buffer (or
  Android's adaptive `TCP_NOTSENT_LOWAT` cap (32 KiB to 256 KiB)) fills,
  write acceptance becomes ACK-coupled, so the window then reflects
  upstream ACK progress indirectly.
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
  they are mapped to the embedded IPv4 for the exclude, bypass, and
  private-destination checks, as `::ffff:a.b.c.d` already is. `::1`, `::`, and
  genuine IPv6 destinations keep their own policy. The dial target is
  unchanged: a proxied destination is still sent as the address from the
  packet.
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
replacement for `sing-box`. It natively supports both **Linux** (`/dev/net/tun`
+ `iproute2` + `systemd`) and **Windows** (`WinTun` + IP Helper + dynamic WFP +
`BeamClient` Windows Service + unelevated `beam-tray.exe`), alongside the
platform-independent core shared with the Android `VpnService` backend.

- **Protocol & cover:** pure-Rust REALITY TLS 1.3 (`rustls` + `aws-lc-rs`,
  default cover SNI `whatsapp.net`), VLESS + Vision Direct handoff, and
  non-blocking full-cone XUDP. A client-link (`vless://`) host rejects legacy
  numeric IPv4 forms (for example `2130706433`, `0x7f000001`, `0177.0.0.1`)
  unless the form is a canonical IPv4 address. Hostnames with numeric labels
  (`node.123`, `123.example.com`) stay valid.
- **Happy Eyeballs to the server:** the client resolves a hostname server
  once before the TUN exists. It races at most 16 candidates under RFC 8305
  rules with a 250 ms stagger and at most 4 attempts in flight. One shared
  deadline bounds the race. The REALITY handshake runs on the winning
  stream. If that handshake fails, the client tries candidates that the
  race never launched, under the same deadline. It does not retry a
  candidate whose TCP connect was already attempted and aborted. If the
  first 4 attempts stall, later candidates stay unattempted in that dial;
  a fresh dial repeats the race. Every candidate IP goes into
  `exclude_ips`, and the desktop route guards install one OS host bypass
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
- **Client XUDP sharding:** the native TUN client spreads UDP sessions
  over lazy XUDP mux shards: 4 on desktop and 4 on mobile, clamped to
  `1..=8`. A session stays pinned to its shard for life. A shard opens only
  under concurrent sessions. Zero muxes exist at idle. An empty shard
  closes while the other shards stay open. Each shard queues at most 64
  datagrams before its mux connects.
- **Android validation-flap grace:** a same-handle network validation loss
  shorter than 5 s that regains validation before any handle change keeps
  flows (no native flow reset; the service still re-seats the underlying
  network and advances its baseline). A validation interruption whose loss
  measured at regain is at least 5 s, an unknown-duration interruption measured
  at regain (coalesced debounce preserves an unknown duration over later brief
  losses), a real handle change, a lost IPv4 address or lost IPv6 `/64` prefix,
  an interface change, a degraded tunnel, a pending reset, or the `onLost`
  recovery path still resets flows. Same-handle DNS, route, or MTU-only churn keeps flows: it does not
  invalidate existing TCP or XUDP sockets. A validation loss that never
  regains triggers no validation-driven reset; the native idle and
  `TCP_USER_TIMEOUT` bounds apply.
- **Android handover epochs:** a physical path change and a server candidate
  update are separate signals. The path signal resets TCP flows, XUDP
  sessions, the local DNS cache, and the REALITY warm pool, then allows one
  gated warm refill. A candidate-only update swaps the dial candidates and
  `exclude_ips` for future dials and resets nothing, so the DNS cache and
  active flows stay intact. Post-handover server re-resolution uses the
  candidate-only update, never a second reset. One handover therefore emits
  at most one reset wave: a wave delivered on network loss coalesces the
  following switch or wake-from-sleep wave, unless the tunnel is degraded or
  a reset is still pending; both cases redeliver conservatively.
- **Limit visibility:** a rejected SYN over `max_tcp_connections` logs a
  rate-limited `warn` (2 lines per 10 s), and a full UDP session table logs a
  rate-limited `info` (1 line per 30 s). Both lines carry the number of
  suppressed lines, so a flood cannot fill the journal. On Android the UDP
  session table is sized `clamp(max_tcp_connections, 64, 128)`, so a 64-flow
  low-RAM profile does not carry the full 128-session UDP budget and the
  table never grows past it. The `udp_dropped` counter is approximate on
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
  benchmarking (`2001:2::/48`) are also non-global. With `reject_ipv6`, a
  non-bypass IPv6 destination gets a TCP RST (TCP) or an ICMP/ICMPv6 Port
  Unreachable (UDP) instead of a silent drop. Other protocols stay silent.
  Bypass CIDR destinations stay silent, except UDP/53 DNS interception,
  which runs first by design. To reach
  Tailscale/CGNAT or private endpoints directly over the LAN, add them to
  `bypass.cidrs`; to send them through the tunnel, set
  `drop_private_destinations = false`.
- **Built-in DNS & bypass:** optional `[dns]` interceptor supporting DoH
  (`https://1.1.1.1/dns-query`) and plain DNS (`tcp://` / `udp://`) through the
  tunnel with a bounded LRU TTL cache, automatic `.lan`/`.local`/`.internal` + `[bypass]`
  (`cidrs` and `domains`) split to the pre-VPN local DNS, and `reject_quic = true`
  by default (immediate ICMP/ICMPv6 Port Unreachable on UDP/443 so browsers
  fall back cleanly to TCP/HTTPS + Vision Direct). The derived TUN DNS peer
  also serves RFC 1035 DNS-over-TCP on port 53 from the same resolver. It
  bounds each framed query to 16 KiB and serves queries in order. With a TCP
  or DoH upstream, it returns the full upstream response and keeps EDNS0 DO
  for queries up to 16 KiB. A tunneled UDP-only upstream accepts queries up
  to 1232 bytes and returns SERVFAIL for a larger one. Local-name truncation
  and TCP/53 handling are described in Compatibility § DNS. The
  `DnsConfig::mobile()` default keeps 2 idle DoH/TCP connections with a 60 s
  idle TTL and allows 8 concurrent pooled queries; the Android client builder
  overrides this to 4 idle connections and 16 concurrent pooled queries
  (passive pool, no idle timers or keepalives) to avoid serialized cold-start
  DNS waves while keeping the same 60 s idle TTL. The desktop profile keeps 8
  idle connections with a 60 s idle TTL and allows 16 concurrent pooled queries.
  `dns.stale_grace_secs` sets the serve-stale grace (default 300 s, 0
  disables it). Android takes the same setting as `dns_stale_grace_secs`. Android has no pre-VPN local DNS upstream
  for the interceptor, and sets the derived TUN DNS peer from its TUN DNS
  address (default `198.19.0.2`) whenever the interceptor is enabled, so
  TCP/53 to that peer is served by the local interceptor on Android too
  rather than proxied; TCP/853 to that peer is fast-rejected with RST so the
  Android Private DNS probe does not stall on the private-destination drop.
  Its profile sets `single_label_local = false`,
  so dotless names use the tunneled resolver. Other clients keep the local
  resolver default for dotless names. Note the LAN DNS trust
  boundary for `bypass.domains`: those names are resolved via the unauthenticated
  local LAN resolver (`dns.local_upstream` or auto-detected system DNS), and
  resolved IPs receive temporary, bounded, `info`-logged `/32` or `/128` host
  bypass routes (preserving any pre-existing exact routes); on untrusted LANs,
  prefer static `bypass.cidrs` or leave `bypass.domains` empty. Non-empty
  `bypass.domains` is rejected unless `dns.enabled = true`, because only the
  built-in resolver applies that split.
- **Always-on resilience & crash contract:** fail-closed kill-switch split
  routes (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`), automatic physical
  gateway & wake-from-sleep detection that migrates bypass routes, sends
  immediate `TCP RST` to dead flows, resets XUDP/local DNS, and publishes live
  state + RTT to `/run/beam-client/status` for `clients/linux-tray/tray.c`.
  Because the TUN interface is process-scoped (non-persistent), an abrupt
  crash (`SIGKILL`/OOM) causes the kernel to tear down `beamtun0` and its split
  routes automatically (ending the TUN kill-switch until systemd restarts the
  service), while `ExecStopPost=/usr/local/bin/beam-client --cleanup-routes`
  removes any orphaned bypass routes recorded in `/run/beam-client/routes.state`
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
  last-known gateways and bypass routes. It fires no generation bump.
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
  service and optional GTK tray together using [`clients/linux-tray/install.sh`](../clients/linux-tray/README.md).

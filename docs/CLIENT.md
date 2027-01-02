# Client setup

`beam` ships native Rust TUN clients for Linux, Windows, and Android (`clients/`).
Only these native clients are supported.

The server runbook is in [`DEPLOY.md`](DEPLOY.md).

## Release status (2.0.0)

- The native clients support Beam v2 `beam2://` profiles only. The v1
  `vless://` profile and transport were removed.
- Beam v2 UDP is full-cone per local source. Active `Bulk` and `Direct`
  sockets share a `12 MiB` receive / `1.5 MiB` send `SocketBudget`; `Control`
  keeps its 1.5 MiB receive / 128 KiB send buffers.
- Mobile v2 keepalive uses a 45 s active pong timeout (25 s ping interval, 60 s
  `io_timeout`) and a 120 s screen-off interval; a timed-out screen-off ping
  clears the pending entry without closing the lane.
- Android release APKs are signed with the persistent release keystore.
- CI: 6/6 workflows passed on the `2.0.0` version bump commit.

## Linux tray and DNS switch

`clients/linux-tray` packages the native Linux `beam-client` service (`beamtun0`),
a minimal tray (`beam-tray`), and a tiny setuid root helper
(`beam-helper`) so the desktop user can connect and disconnect without a sudo
prompt.

- **Single install path:** `clients/linux-tray/install.sh` installs
  [`deploy/beam-client.service`](../deploy/beam-client.service) directly,
  running `/usr/local/bin/beam-client -c /etc/beam/client.toml` on `beamtun0`.
- **Per-link DNS:** native `beam-client` sets DNS per-link on `beamtun0` via
  `resolvectl` and never writes a global `systemd-resolved` drop-in. When the
  service stops, the kernel tears down `beamtun0` and its per-link DNS vanishes
  automatically.
- **Optional `ctrld` drop-in adapter:** if the host has a competing global
  `/etc/systemd/resolved.conf.d/10-controld.conf` drop-in, uncommenting the
  two opt-in lines in `deploy/beam-client.service` lets `beam-helper ctrld-off`
  move that file aside to `10-controld.conf.beam-off` on start and
  `beam-helper dns-off` restore it on stop (with `beam-dns-reset.service`
  running `restore-dns` at boot if a crash left a saved copy or pending reload).
  If a new `10-controld.conf` appeared while connected, `beam-helper` keeps
  both files and logs a warning to the journal (`journalctl -e -t beam-helper`).

Build and install:

```bash
cargo build --release -p beam-client
cd clients/linux-tray
./build.sh
sudo env CONFIG_SRC=/path/to/client.toml ./install.sh
/usr/local/bin/beam-tray
```

| Input | Requirement |
|---|---|
| `CONFIG_SRC` | Path to `client.toml` (start from `config.client.example.toml`). Defaults to `/etc/beam/client.toml` on reinstalls. |
| `BEAM_CLIENT_BIN` | Path to the compiled `beam-client` binary. Defaults to `target/release/beam-client` or `/usr/local/bin/beam-client`. |
| `INSTALL_USER` | Desktop user allowed to run `beam-tray`. Taken from `SUDO_USER` under `sudo`; must resolve and must not be uid 0. |
| `beam-tray`, `beam-helper` | `beam-tray` is the Rust workspace crate `crates/beam-tray`; `./build.sh` builds both binaries. |

Before stopping `beam-client` or modifying live files, the installer stages
`beam-client` and validates `CONFIG_SRC` with `beam-client --check`. It snapshots
all managed paths for rollback, keeps the 3 newest timestamped `client.toml.bak-*`
copies, enables BBR + `fq` when `tcp_bbr` is available, and leaves the service
stopped and disabled. Run `sudo ./install.sh --uninstall` (add `--purge` to also
delete `/etc/beam/client.toml`) to remove it cleanly.

Run `bash tests/linux-tray/test_dns_state.sh` and `cargo test -p beam-tray`
after changing the helper, tray, or installer.

### Linux client TCP tuning

When `tcp_bbr` is available, the Linux tray installer writes
`/etc/sysctl.d/99-beam-client-bbr.conf` and loads it. Besides BBR and
`net.core.default_qdisc = fq`, the drop-in sets
`net.ipv4.tcp_slow_start_after_idle = 0` so bursty or idle-resumed tunnel TCP
streams keep their congestion window instead of restarting slow start.

For hosts that churn many short-lived outbound tunnel connections, also reuse
`TIME_WAIT` sockets and apply the `fq` pacing qdisc to the live interface
(`net.core.default_qdisc` only affects interfaces created afterwards):

```sysctl
# Reuse TIME_WAIT sockets for new outbound tunnel connections.
net.ipv4.tcp_tw_reuse = 1
```

```bash
sudo tc qdisc replace dev <iface> root fq
```

## Mobile profile

The primary Android path is the native Android client (`crates/beam-android` +
`clients/android`, `:vpn` process isolation, Keystore storage, and `beam2://`
link or QR import), documented in
[`clients/android/README.md`](../clients/android/README.md).

The native Windows client (`beam-client.exe` Windows Service + unelevated
`beam-tray.exe` + `%ProgramData%\beam\client.toml`) is documented in
[`clients/windows-tray/README.md`](../clients/windows-tray/README.md).

## Native client DNS names

The native `beam-client` resolver sends every name to the configured DoH
upstream through the tunnel. This includes dotless names such as `router`,
`nas`, and `localhost`. It does not send any name to a local resolver. There
is no suffix list and no per-name exception.

## Desktop server address

The client config carries one `v2_link = "beam2://..."` value; the legacy
`[server]` block is rejected. The link host accepts `ip:port` or
`hostname:port`. A hostname resolves once, at config load and before the TUN
exists. The client races every resolved candidate (deduplicated, capped at
16) and excludes every candidate IP from the tunnel. The candidate set stays
pinned for the life of the process. A desktop network change does not
re-resolve the host. Restart the client to refresh the candidates. Android
differs. Its initial connect resolves every candidate, and a network change
re-resolves and swaps the whole set.

The hostname must pass the link hostname rules. Legacy numeric forms
(such as `2130706433` or `0x7f000001`) are rejected. A trailing dot is
rejected. An underscore is rejected.

The operating system resolver has no caller deadline. The bounded load
paths therefore abandon the wait after 10 seconds. The blocked thread
is not killed. It finishes the resolver call and drops the result.
`beam-client --check` on a hostname config performs this resolution
under the same bound. It fails when resolution times out or fails.

The top-level client option `ktls = false` (default `true`) disables Linux
Direct kTLS upgrades on the client and keeps Direct on userspace TLS. Userspace
Direct has no artificial byte, record, or lifetime cap; it relies on rustls
automatic TLS 1.3 `KeyUpdate`. The server `[v2] ktls = false` switch does the
same for the server Direct path. Linux client kTLS Direct enforces an exact
12,000,000 write-unit cap on TX writes; server kTLS Direct caps both splice
directions at a soft 12,000,000 write-unit limit (post-limit partial drains
may overshoot by at most one pipe, 131,072 write units). A cap hit marks the
target temporarily huge
so later or resumed flows use the `Bulk` mux lane.

Set `stale_grace_secs` in `[dns]` to control serve-stale for tunneled
answers. The default is 300 s. An expired answer can serve with TTL 0 inside
the grace while one background refresh runs. Set the value to 0 to disable
serve-stale. The client accepts values up to 86400. Negative answers never
serve stale.

## beam-client diagnostics

`beam-client --check` prints the validated TUN and server policy, then one DNS
summary line: upstream kind and target and `cache_size`. The DoH target shows
the host and port only. The client omits the path because it can contain a
provider profile ID or token.

The client publishes `/run/beam-client/status` as `key=value` lines for
`beam-tray`: `state`, `ifname`, `ts`, `pid`, `rtt_ms`, `reason`, `generation`,
`dial_failures`, and, when non-zero, `drops`. DNS outcome counters stay
internal/API-level and are not published in the status file. The tray ignores
keys it does not know, so this list can grow without breaking an older tray. A
`reason` of `dial_failures` means authenticated upstream dials keep failing, so
a bare TCP connect to the server no longer reports the link as connected. The
client reports this state while a new dial failure is no more than 20 s old, and
only after three consecutive failures. A gap of more than 30 s between failures
starts a new failure count. A `reason` of `probe_ok` means a bare TCP connect
succeeded. The client reports `state=idle` with `reason=probe_ok` until a dial
verifies the tunnel.

The tray turns these keys into a status label. The health monitors emit these
states: `state=connected` with `reason=dial_activity` after a verified dial;
`state=idle` with `reason=probe_ok` after a bare TCP probe; `state=reconnecting`
with `reason=dial_failures` while fresh dial failures degrade the link; and
`state=waiting_network` when no gateway is available. They never emit
`state=degraded`. The tray shows green `Beam: connected` (with RTT when
reported) for `state=connected`. It shows `Beam: idle` for `state=idle`. The
Windows tray shows `beam: Idle` for the same state. It shows a degraded
warning for `state=reconnecting` with `reason=dial_failures`
(`Beam: degraded (dial failures)`), and plain `Beam: reconnecting...` or
`Beam: waiting for network...` otherwise. The `dial_failures` count is a
lifetime counter, so the tray matches on `reason`, not on the count. The tray
returns to green `Beam: connected` automatically once the status file reports
healthy again.

The `drops` value holds `key:value` pairs. The keys are `tun_tx_full`,
`ip_parse`, `frag`, `route`, `tcp_limit`, `dial_throttled`, `tcp_rx_ovf`,
`udp_mux_q`, `udp_sess_q`, `udp_pending`, `udp_payload`, `udp_sess_tbl`,
`udp_dropped`, `reasm`, `reasm_drop`, `reasm_timeout`, and `reasm_full`.
`tcp_limit` counts new TCP flows that the client resets when it reaches
`max_tcp_connections`, and `dial_throttled` counts new TCP flows aborted with
RST while queued behind too many slow dials. These resets are not `route` drops.
`tcp_rx_ovf` counts TCP packets dropped because the stack RX queue was full,
`udp_mux_q` counts UDP frames dropped by a full v2 mux queue (outbound or
inbound), and `udp_dropped` counts UDP datagrams lost on reset, mux writer
timeout, or a dead session (approximate on abort/reset paths).
`frag` counts a fragmented packet that the reassembly table did not accept,
such as an IPv6 fragment. `reasm` counts IPv4 datagrams reassembled from
fragments. `reasm_drop` counts a datagram with an overlapping, duplicate, or
contradictory fragment. `reasm_timeout` counts an incomplete datagram that
reached the deadline, and `reasm_full` counts a fragment refused by the table
or byte budget.

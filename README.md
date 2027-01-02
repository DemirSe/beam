# beam

`beam` is a **Beam v2** tunnel in Rust: a minimal Linux server (`beam`) paired
with native full-TUN clients for **Linux**, **Windows**, and **Android**. The
transport is TCP + TLS 1.3 with a configurable `whatsapp.net` SNI, published
`beam2://` client links, and personal multi-identity authentication.

One small, auditable codebase with explicit resource bounds provides the
server and the native clients for your devices. Only the native `beam`
clients are supported; other clients are not supported.

## Release status (2.0.0)

- The server and native clients are v2-only: wire protocol version 3
  (`PROTOCOL_VERSION = 3`), TLS 1.3 with a pinned self-signed certificate,
  `Control`/`Bulk`/`Direct` lanes, TCP `StreamHalfClose`, and 1..=64 named
  identities. The v1 REALITY/VLESS/Vision/XUDP stack was removed.
- Beam v2 UDP is full-cone over one stream per `stream_id`; the native clients
  share a `12 MiB` receive / `1.5 MiB` send `SocketBudget` across active v2
  heavy sockets.
- Mobile v2 keepalive uses a 45 s active pong timeout (25 s ping interval) and
  a 120 s screen-off interval.
- Android release APKs are signed with the persistent release keystore.

## Scope

**Built for:**

- One operator running one personal Linux server and full-TUN clients on Linux,
  Windows, or Android.
- Predictable memory, file-descriptor, and timeout bounds with zero external
  proxy core dependencies.

**Not built for:**

- Multi-tenant access, teams, reselling, panels, or billing. Beam v2 supports
  1..=64 personal identities, but it is not a multi-tenant or shared-proxy
  service.
- Per-app split tunneling (full-TUN only; LAN/CIDR bypass is supported).
- macOS or iOS clients, or Windows/macOS as the server.
- Protecting against an adversary who observes both ends or host-provider
  logging.

## Quick start: Server (Linux x86_64)

1. **Build the server:**

   ```bash
   make build
   ```

   `config.example.toml` is v2-only and carries the published fake sample
   `[[v2.users]]` key. `beam --check` and startup reject that sample key
   fail-closed; replace it with a generated key before validating or starting.
   Never commit real credentials.

2. **Generate a private identity (never commit secrets):**

   ```bash
   cp config.example.toml config.toml
   (umask 077; target/release/beam generate-v2 --host example.com --port 443 > identity.txt)
   chmod 600 config.toml identity.txt
   ```

   Paste the generated `[[v2.users]]` block into `config.toml` under the
   `[v2]` listener copied from `config.example.toml` and replace the sample key.
   The server config is v2-only:

   - Required sections are `[log]`, `[limits]`, and `[v2]` with `listen`.
   - `[v2]` accepts optional `sni` (default `whatsapp.net`),
     `replay_window_secs` (default 60, accepted 1..=300),
     `allow_private_egress` (default `false`), `ktls` (default `true`; `false`
     keeps Direct on userspace TLS), and the paired `cert_path` / `key_path`
     for a persistent DER certificate and key.
   - `[[v2.users]]` requires 1..=64 unique names and unique 32-byte keys.
   - `[limits]` keeps `max_connections`, `max_preauth_per_ip`,
     `listen_backlog`, `shutdown_drain_ms`, `handshake_timeout_ms`, and
     `idle_timeout_ms`.
   - Removed v1 sections (`[server]`, `[user]`, `[reality]`) are rejected.
   - v2 has no cover forwarding. The built-in DoH DNS interceptor sends queries
     over the v2 `Control` lane.

   `generate-v2` flags: `--port` default 8443 (pass `--port 443` for this
   config), `--sni` default `whatsapp.net`, `--name` default `phone`, optional
   `--pin`, and `--format all|server-toml|client-link`. It refuses loose stdout
   files (use umask 077/0600). Clients require a pinned `beam2://` link: start
   the server once, copy the public `cert_pin=...` value from its startup log,
   then run `generate-v2 --host example.com --port 443 --pin <CERT_PIN>` to
   emit a fresh `[[v2.users]]` block and pinned link. Replace the server block
   and restart, then keep the pinned link for the client.

   Verify the config:

   ```bash
   target/release/beam --check -c config.toml
   ```

3. **Install as a systemd service:**

   Follow [`docs/DEPLOY.md`](docs/DEPLOY.md) to install via
   [`deploy/beam-install.sh`](deploy/beam-install.sh) and
   [`deploy/beam.service`](deploy/beam.service) (runs as unprivileged `beam`
   user, config mode `root:beam 0640`).

Key server environment overrides: `RUST_LOG` (overrides `[log] level`),
`BEAM_MAX_BLOCKING_THREADS` (`1..=512`, default `160`), and build-time
`BEAM_BUILD_GIT_HASH`.

## Quick start: Clients

All three clients run the native Rust `beam-core` + `beam-tun` engine (custom
TCP/IP stack, built-in DoH/DNS cache, kill-switch, and automatic network
recovery). Clients use `beam2://` links only. The built-in DoH resolver works
over Beam v2 (including Android Kotlin `beam2://` profiles when a DoH URL is
configured; blank DoH falls back to `1.1.1.1` UDP/53). Only these native
clients are supported.

| Platform | Components | Setup |
|---|---|---|
| **Linux** | `beam-client` systemd service + `beam-tray` | Start from [`config.client.example.toml`](config.client.example.toml), then follow [`clients/linux-tray/README.md`](clients/linux-tray/README.md). |
| **Windows** | `BeamClient` Windows Service (WinTun + WFP) + `beam-tray.exe` | Run `install.cmd`, paste your `beam2://` link in the tray, click Connect. See [`clients/windows-tray/README.md`](clients/windows-tray/README.md). |
| **Android** | Native Rust (`beam-android`) + Kotlin `VpnService` app | Install APK, scan QR or paste a `beam2://` link, tap Connect. See [`clients/android/README.md`](clients/android/README.md). |

## Architecture and repository layout

| Path | Role |
|---|---|
| `crates/beam` | Linux server binary: CLI, config loading, signals, v2 listener. |
| `crates/beam-core` | Beam v2 protocol engine: TLS 1.3 framing, authentication, `Control`/`Bulk`/`Direct` lanes, v2 UDP, relay. |
| `crates/beam-sys` | Low-level OS primitives (`splice`, WinTun, WFP, IP Helper, sockets). Only crate with general `unsafe`. |
| `crates/beam-tun` | Native full-TUN packet engine, custom proxy TCP/IP stack, DNS interceptor, v2 transport, routing. |
| `crates/beam-client` | Native Linux & Windows client daemon/service and IPC. |
| `crates/beam-android` | JNI bridge for the Android `VpnService` client. |
| `crates/beam-tray` | Linux-only async Rust D-Bus tray (`beam-tray`) for `beam-client`. |
| `clients/` | Native Linux tray/installer, Windows Win32 tray/installer, and Android app. |
| `deploy/` | Systemd units (`beam.service`, `beam-client.service`), server installer, liveness probe, nftables rules. |
| `tests/`, `bench/`, `fuzz/` | Rootless tests, TUN/protocol/stress/benchmark harnesses, and `cargo-fuzz` targets. |

## Verify and develop

Run the local verification gate before every commit:

```bash
make verify
```

`make verify` runs `cargo fmt --all --check`,
`cargo clippy --workspace --all-targets -- -D warnings`, `make test-scripts`
(the single list of rootless script suites), and `cargo test --workspace`.
`make smoke` builds release binaries, checks a temporary synthetic-identity
copy of `config.example.toml` (the shipped file keeps clearly fake sample
values), and syntax-checks tracked shell scripts.

Root, TUN, netem, protocol, and benchmark campaigns are being redesigned
cleanly from scratch. The retired `lab-hosted.yml` workflow is deleted; wait
for the redesigned lab workflow before running those campaigns.

## Documentation

- **Wire protocol & TUN contract:** [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) (single source of truth for the Beam v2 listener, DNS, MTU, and `beam-client` semantics)
- **Server deployment & tuning:** [`docs/DEPLOY.md`](docs/DEPLOY.md)
- **Client setup & diagnostics:** [`docs/CLIENT.md`](docs/CLIENT.md)
- **Historical audits:** [`docs/COMPATIBILITY.md` appendix](docs/COMPATIBILITY.md#appendix-historical-audits)
- **Loopback benchmark:** [`docs/BENCHMARK_4ARM.md`](docs/BENCHMARK_4ARM.md)
- **Stock sing-box comparison:** [`docs/BENCHMARK_3WAY.md`](docs/BENCHMARK_3WAY.md)
- **Security & contributing:** [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`AGENTS.md`](AGENTS.md)

## Security

- **Personal multi-identity only (1..=64).** Do not expose `beam` as a shared
  proxy or multi-tenant service.
- Treat every byte from the network as hostile. Authentication failures close
  without an oracle, and secrets use constant-time comparison.
- Keep configs and private keys out of git (`0600` locally, `root:beam 0640` on
  the server). Report vulnerabilities privately per [`SECURITY.md`](SECURITY.md).

## License

Released under the [MIT License](LICENSE).

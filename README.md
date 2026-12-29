# beam

`beam` is a single-user **VLESS + REALITY + Vision + XUDP** tunnel in Rust: a
minimal Linux server (`beam`) paired with native full-TUN clients for **Linux**,
**Windows**, and **Android**.

One small, auditable codebase with explicit resource bounds provides the
server and the native clients for your devices. Only the native `beam`
clients are supported; other clients are not supported.

## Release status (2.0.0)

- The `2.0.0` release supports the v1 REALITY listener and the optional Beam
  v2 TLS 1.3 listener (`beam2://`).
- Beam v2 UDP is full-cone over one stream per `stream_id`; the native clients
  share a `12 MiB` receive / `1.5 MiB` send `SocketBudget` across active v2
  heavy sockets.
- Mobile v2 keepalive uses a 45 s active pong timeout (25 s ping interval) and
  a 120 s screen-off interval.
- Android release APKs are signed with the persistent release keystore.
- CI: 6/6 workflows passed on the `2.0.0` version bump commit.

## Scope

**Built for:**

- One operator running one personal Linux server and full-TUN clients on Linux,
  Windows, or Android.
- Predictable memory, file-descriptor, and timeout bounds with zero external
  proxy core dependencies.

**Not built for:**

- Multi-user access, teams, reselling, panels, or billing (v1 is a single UUID,
  single inbound; optional v2 is personal multi-identity, 1..=64 users, still
  not multi-tenant or shared-proxy use).
- Per-app split tunneling (full-TUN only; LAN/CIDR bypass is supported).
- macOS or iOS clients, or Windows/macOS as the server.
- Protecting against an adversary who observes both ends, host-provider
  logging, or a misconfigured host/cover site.

## Quick start: Server (Linux x86_64)

1. **Build the server:**

   ```bash
   make build
   ```

   `config.example.toml` carries the published fake sample identity. It must
   have its identity replaced before `--check` or startup: `beam --check` and
   startup reject the sample `user.id`, `reality.private_key`, and
   `reality.short_ids` fail-closed. Never commit real credentials.

2. **Generate a private identity (never commit secrets):**

   ```bash
   cp config.example.toml config.toml
   (umask 077; target/release/beam generate --host example.com --sni example.com > identity.txt)
   chmod 600 config.toml identity.txt
   ```

   Paste the generated server block into `config.toml`, replacing the sample
   `user.id`, `reality.private_key`, and `reality.short_ids`, set
   `reality.dest` to your chosen cover (`<sni>:443`), and verify:

   ```bash
   target/release/beam --check -c config.toml
   ```

   Optional Beam v2 listener:

   - **Side-by-side:** keep `[server] listen` on 443 and add
     `[v2] listen = "0.0.0.0:8443"` for side-by-side v2. The v2 listener
     uses TCP + TLS 1.3 with wire protocol version 3
     (`PROTOCOL_VERSION = 3`), including TCP `StreamHalfClose`, 1..=64
     named identities, and `Control`/`Bulk` lanes.
   - **v2-only:** omit `[server]`, `[user]`, and `[reality]` together and keep
     `[v2]` with `[log]` and `[limits]`. Partial v1 sections or a config with
     no listener are rejected. `--check` prints `v2-only listener ... not
     bound` and the `v2 listener:` line.
   - Generate:
     `(umask 077; target/release/beam generate-v2 --host <host-or-ipv4> > v2-identity.txt)`;
     paste the emitted `[[v2.users]]` under `[v2]`, keep the `beam2://` link,
     and run `beam --check -c config.toml`.
   - Flags: `--port` default 8443, `--sni` default `whatsapp.net`, `--name`
     default `phone`, `--format all|server-toml|client-link`.
   - `generate-v2` refuses group/other-readable stdout files (use umask
     077/0600); `[v2]` requires 1..=64 unique users; defaults
     `sni=whatsapp.net`, `replay_window_secs=60` (1..=300),
     `allow_private_egress=false`. v2 has no cover forwarding; the built-in
     DoH DNS interceptor sends queries over the v2 `Control` lane.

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
recovery). The built-in DoH resolver works over both v1 and Beam v2 (including
Android Kotlin `beam2://` profiles when a DoH URL is configured; blank DoH
falls back to `1.1.1.1` UDP/53). Only these native clients are supported.

| Platform | Components | Setup |
|---|---|---|
| **Linux** | `beam-client` systemd service + GTK `beam-tray` | Start from [`config.client.example.toml`](config.client.example.toml), then follow [`clients/linux-tray/README.md`](clients/linux-tray/README.md). |
| **Windows** | `BeamClient` Windows Service (WinTun + WFP) + `beam-tray.exe` | Run `install.cmd`, paste your `vless://` or `beam2://` link in the tray, click Connect. See [`clients/windows-tray/README.md`](clients/windows-tray/README.md). |
| **Android** | Native Rust (`beam-android`) + Kotlin `VpnService` app | Install APK, scan QR or paste a `vless://` or `beam2://` link, tap Connect. See [`clients/android/README.md`](clients/android/README.md). |

## Architecture and repository layout

| Path | Role |
|---|---|
| `crates/beam` | Linux server binary: CLI, config loading, signals, listener. |
| `crates/beam-core` | Protocol engine: REALITY, TLS records, VLESS, Vision, XUDP, Beam v2, relay. |
| `crates/beam-sys` | Low-level OS primitives (`splice`, WinTun, WFP, IP Helper, sockets). Only crate with general `unsafe`. |
| `crates/beam-tun` | Native full-TUN packet engine, custom proxy TCP/IP stack, DNS interceptor, v1/v2 transport, routing. |
| `crates/beam-client` | Native Linux & Windows client daemon/service and IPC. |
| `crates/beam-android` | JNI bridge for the Android `VpnService` client. |
| `clients/` | Native Linux GTK tray/installer, Windows Win32 tray/installer, and Android app. |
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
cleanly from scratch. The old long `.github/workflows/lab-hosted.yml` runs are
retired and must not be dispatched as-is; wait for the redesigned workflow
before running those campaigns.

## Documentation

- **Wire protocol & TUN contract:** [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) (single source of truth for REALITY, VLESS, Vision, XUDP, Beam v2, DNS, MTU, and `beam-client` semantics)
- **Server deployment & tuning:** [`docs/DEPLOY.md`](docs/DEPLOY.md)
- **Client setup & diagnostics:** [`docs/CLIENT.md`](docs/CLIENT.md)
- **Historical audits:** [`docs/COMPATIBILITY.md` appendix](docs/COMPATIBILITY.md#appendix-historical-audits)
- **Loopback 4-arm benchmark:** [`docs/BENCHMARK_4ARM.md`](docs/BENCHMARK_4ARM.md)
- **Security & contributing:** [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`AGENTS.md`](AGENTS.md)

## Security

- **Single-user only in v1; optional v2 supports personal multi-identity
  (1..=64).** Do not expose `beam` as a shared proxy or multi-tenant service.
- Treat every byte from the network as hostile; authentication failures forward
  to the cover without an oracle, and secrets use constant-time comparison.
- Keep configs and private keys out of git (`0600` locally, `root:beam 0640` on
  the server). Report vulnerabilities privately per [`SECURITY.md`](SECURITY.md).

## License

Released under the [MIT License](LICENSE).

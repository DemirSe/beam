# Contributing

## Before you change code

Read `AGENTS.md` first. It defines the architecture boundaries, the security
rules, and the commit rules. Keep each commit focused on one concern.

## Build and test

The Makefile defines the local commands:

- `make build` runs `cargo build --locked --release`.
- `make verify` is the local gate. It runs `cargo fmt --all --check`,
  `rustfmt --edition 2024 --check crates/build_shared.rs`,
  `cargo clippy --workspace --all-targets -- -D warnings`, `make test-scripts`,
  and `cargo test --workspace`.
- `make test-scripts` runs the rootless script suites (report, deploy, release,
  install, and client policy checks) and is also part of `make verify`.
- `make smoke` builds the release binary, checks `config.example.toml`, and
  runs `bash -n` on tracked shell scripts.
- `make fuzz-smoke` runs short fuzz campaigns. See `fuzz/README.md`.
- `make prune` prunes stale git refs/worktrees, merged local branches,
  `fuzz/target`, `tests/tun/h3-origin/target`, and `__pycache__` (leaves
  `target/` intact).

## Change rules

- Put unit tests in an inline `#[cfg(test)] mod tests` block. If that block
  would exceed about 500 lines, put it in a sibling `tests.rs` and declare it
  with `#[cfg(test)] mod tests;`. Existing files are not retrofitted.
- Cite symbol names, not line numbers, in documents and comments. A line number
  drifts on the first edit; the name survives.
- Use short conventional commits, for example `fix(frame): reject zero-length
  frames`. See [AGENTS.md](AGENTS.md#commits) for more examples.
- Keep `unsafe` in `crates/beam-sys`. See
  [AGENTS.md](AGENTS.md#golden-rules) for the `// SAFETY:` rule.
- A wire behavior change needs a compatibility update and a test. See
  [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

## Where things are

Crate rules live in [AGENTS.md](AGENTS.md#architecture-boundaries); this table
only says what each path is.

| Path | What it is |
| --- | --- |
| `crates/beam` | Server binary: CLI, config, signals, log setup |
| `crates/beam-core` | Beam v2 protocol core: listener, mux, Direct, DNS, relay |
| `crates/beam-tun` | Client TUN stack: packet handling, DNS, TCP/UDP proxying |
| `crates/beam-client` | Headless client binary, desktop service, Windows IPC |
| `crates/beam-sys` | Low-level primitives: `splice`, WinTun, WFP, IP Helper, socket options (unsafe rule: [AGENTS.md](AGENTS.md#golden-rules)) |
| `crates/beam-android` | JNI entry point for the Android `VpnService` client |
| `clients/` | The three graphical clients: Android, Linux tray, Windows tray |
| `tests/` | Scripted end-to-end, stress, deploy, and release suites |
| `deploy/` | systemd units, firewall template, installer, liveness probe |
| `bench/`, `scripts/` | Lab measurement and build helper tools |

## Where to start

- Run `make verify` first; it is the local gate.
- Server entry: `crates/beam/src/main.rs`. Client entry:
  `crates/beam-client/src/main.rs`.
- The data path starts at `crates/beam-core/src/v2/server.rs` (server) and
  `crates/beam-core/src/v2/client.rs` / `crates/beam-tun/src/engine.rs` (client).

## Further reading

- The historical-audits appendix in `docs/COMPATIBILITY.md` summarizes the
  implicit state in the server and both client launchers. Read it before
  changing a lifecycle or timeout path.
- `docs/AUDIT.md` is the historical 2026-11-11 hardening pass.
- `docs/DEPLOY.md` is the server runbook. `docs/CLIENT.md` covers the tray client and mobile profiles.

## Security reports

See `SECURITY.md` for the private reporting route and the scope.

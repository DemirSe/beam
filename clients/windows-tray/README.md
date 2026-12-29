# Native Windows client (`beam-client.exe` + `beam-tray.exe`)

`clients/windows-tray/` packages the native Windows client for `beam`: the Rust
`beam-client.exe` Windows Service, the unelevated `beam-tray.exe` system tray
UI, and the signed `wintun.dll` driver — with **no external
proxy-core dependency**.

Current release: `2.0.0`. The client accepts `vless://` and `beam2://` links,
uses full-cone UDP over Beam v2, and shares a `12 MiB` receive / `1.5 MiB` send
heavy-socket `SocketBudget`. CI: 6/6 workflows (including `windows-build`)
passed on the `2.0.0` version bump commit.

## Architecture

- **`BeamClient` Windows Service (`beam-client.exe`):** runs as `LocalSystem`
  and starts automatically at boot. It owns the WinTun adapter, IP Helper
  routes, dynamic Windows Filtering Platform (WFP) DNS and kill-switch filters,
  and `%ProgramData%\beam\client.toml` (ACL-locked to `SYSTEM` and
  `Administrators` only).
- **Unelevated tray (`beam-tray.exe`):** runs with an `asInvoker` manifest
  (**zero UAC prompts after install**). It communicates with `BeamClient` over
  the Named Pipe `\\.\pipe\beam-client-ipc`, whose DACL is restricted to
  `SYSTEM` (`SY`), `Administrators` (`BA`), and the installing user's SID
  recorded in `%ProgramData%\beam\allowed-user.sid`.

## Status icons and states

| Icon | State | Meaning |
|---|---|---|
| Gray (`-`) | Disconnected / Unavailable | Tunnel is stopped, or `BeamClient` is unreachable. |
| Amber (`...`) | Idle / Connecting / Reconnecting / WaitingNetwork / Stopping / Degraded | Tunnel is idle (probe succeeded, awaiting verified dial), starting, recovering, waiting for network, stopping, or degraded (for example, dial failures). |
| Green (`✓`) | Connected | Tunnel is up and healthy; tooltip shows live RTT. |
| Red (`!`) | Error / Access denied | The service reported a fatal or configuration error, or the tray user cannot open the service pipe because `allowed-user.sid` is missing, is invalid, or names a different user. Reinstall from the tray user's account to restore the file. |

## Install and uninstall (easy path)

Put `beam-client.exe`, `beam-tray.exe`, `wintun.dll`, `install.ps1`,
`install.cmd`, and `uninstall.cmd` in one folder. No pre-edited config file is
required beforehand.

1. Double-click **`install.cmd`** and accept the single UAC prompt. The
   installer deploys the binaries into `%ProgramFiles%\beam\`, registers and
   starts the `BeamClient` Windows Service, records the desktop user's SID in
   `%ProgramData%\beam\allowed-user.sid`, and launches `beam-tray.exe`.
2. Click the tray icon → **`Import vless:// or beam2:// link...`**, paste your
   `vless://` or `beam2://` URI, and save. The service writes `%ProgramData%\beam\client.toml` with
   `SYSTEM`/`Administrators`-only ACLs.
3. Click **`Connect`**.

To remove everything cleanly, double-click **`uninstall.cmd`** (or run
`install.ps1 -Uninstall`; pass `-KeepConfig` to preserve
`%ProgramData%\beam\client.toml`).

Uninstall deletes the `BeamClient` service only after
`beam-client.exe --cleanup-routes` succeeds. If route cleanup fails, uninstall
stops with the service and the files in place. Make sure that the problem is
resolved, then run `uninstall.cmd` again.

## Crash safety and DNS leak protection

- **Dynamic WFP session:** all WFP kill-switch and DNS filters are installed in
  a session created with `FWPM_SESSION_FLAG_DYNAMIC`. If `beam-client.exe`
  crashes or is terminated abruptly, the Windows kernel automatically removes
  the filters so the host is never left bricked offline.
- **Process-scoped WinTun adapter:** the WinTun interface is tied to the
  service process lifetime and tears down automatically on exit.
- **Orphaned route recovery:** `beam-client.exe --cleanup-routes` removes any
  leftover bypass routes recorded in `%ProgramData%\beam\routes.state` without
  touching pre-existing host routes.
- **SMHNR DNS leak protection:** WFP blocks plaintext UDP/TCP port 53 outside
  the WinTun adapter while connected, preventing Windows Smart Multi-Homed Name
  Resolution (SMHNR) from leaking DNS queries onto physical interfaces.

- **No resolver exception:** there is no local-resolver split and no
  physical-resolver permit. Queries to the LAN resolver do not enter the
  tunnel (its on-link `/24` route outranks the `/1` split routes); WFP
  blocks them like all plaintext DNS outside WinTun. Name resolution for
  apps comes from the TUN adapter's DNS peer (tunneled DoH). Known cost:
  callers that wait for every adapter's resolver (`Resolve-DnsName`) can
  stall about 12 s (run 46065050437) until the blocked physical query
  times out; a fail-fast block (for example a catch-all NRPT rule) is the
  follow-up. The WFP permit list contains only the server addresses
  (machine-wide with `strict_kill_switch = true`, the default; scoped to
  `beam-client.exe` otherwise).
- **Resolver latency:** a name resolved through the tunnel resolver answers in
  under 1 ms. `Resolve-DnsName` also reports about 18 ms because Windows races
  every adapter's resolver; that time is the Windows resolver, not the tunnel.

## Live verification

`windows-live-e2e` (manual dispatch) installs the packaged client on a Windows
runner, connects to a real VPS, and proves six checks: `route_fail_closed`,
`dns_leak`, `ipv6_egress`, `service_restart`, `hang_recovery`, and
`crash_recovery`.

Last comparative measurement (historical, run 46066033000, median of three
rounds; the comparison harness has since been removed):

| Metric | beam-client | sing-box |
|---|---|---|
| connect_ms | 2016 | 2813 |
| ram_mb | 23.7 | 64.8 |
| download_mbps | 154.8 | 158.8 |
| dns_ms | 1 | 1 |
| cpu_s per 100 MiB | 1.1 | 0.8 |
| sys_core_s per 100 MiB | 18.1 | 12.3 |

Throughput is at parity. Process CPU is higher for `beam-client` because it
reads and writes every packet in user space; whole-machine core-seconds include
the kernel stack that `sing-box` does not pay in its own process, and on a
shared four-vCPU runner those figures overlap between clients, so neither side
is shown to be cheaper.

## Build

1. **Rust service (`beam-client.exe`):**
   ```powershell
   cargo build --release -p beam-client --target x86_64-pc-windows-msvc
   ```
   (or `x86_64-pc-windows-gnu` with MinGW-w64).
2. **Tray executable (`beam-tray.exe`):** build from `clients/windows-tray/`
   with MSVC (`cl` / `rc`) or MinGW-w64 (`./build.sh` using
   `x86_64-w64-mingw32-gcc` and `x86_64-w64-mingw32-windres`). The embedded
   manifest requests `asInvoker` and `PerMonitorV2` DPI awareness.
3. **WinTun (`wintun.dll`):** bundle the pinned signed **WinTun 0.14.1**
   `amd64/wintun.dll` beside `beam-client.exe`.

## Troubleshooting

- **Service log:** `%ProgramData%\beam\beam-client.log`
- **Service status:** `sc query BeamClient`
- **Validate config:**
  ```powershell
  "%ProgramFiles%\beam\beam-client.exe" --check -c "%ProgramData%\beam\client.toml"
  ```
- **Clean up orphaned routes after an abnormal shutdown:**
  ```powershell
  "%ProgramFiles%\beam\beam-client.exe" --cleanup-routes
  ```

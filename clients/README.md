# Clients

All three clients run the native Rust `beam-core` + `beam-tun` tunnel engine
with no external proxy core required. Only these native clients are
supported against the `beam` server.

Current release: `2.0.0`. The clients support `vless://` (v1) and `beam2://`
(Beam v2) profiles, full-cone UDP over v2, a shared `12 MiB` receive /
`1.5 MiB` send heavy-socket `SocketBudget`, 45 s active / 120 s screen-off
mobile keepalive, and Android release APKs signed with the persistent release
keystore. CI: 6/6 workflows passed on the `2.0.0` version bump commit.

- [Linux](linux-tray/README.md): native `beam-client` systemd service, GTK tray (`beam-tray`), and fixed-command root helper (`beam-helper`).
- [Windows](windows-tray/README.md): native `beam-client.exe` Windows Service (WinTun + WFP) and unelevated `beam-tray.exe` with `vless://`/`beam2://` import.
- [Android](android/README.md): native Rust (`beam-android`) + Kotlin Android `VpnService` app with QR/link import.

# Clients

All three clients run the native Rust `beam-core` + `beam-tun` tunnel engine
with no external proxy core required. Standard Xray and sing-box clients also
continue to work against the `beam` server.

- [Linux](linux-tray/README.md): native `beam-client` systemd service, GTK tray (`beam-tray`), and fixed-command root helper (`beam-helper`).
- [Windows](windows-tray/README.md): native `beam-client.exe` Windows Service (WinTun + WFP) and unelevated `beam-tray.exe` with `vless://` import.
- [Android](android/README.md): native Rust (`beam-android`) + Kotlin Android `VpnService` app with QR/link import.

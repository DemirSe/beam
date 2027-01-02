# Native Linux client and tray (`beam-client` + `beam-tray`)

`clients/linux-tray/` builds the lightweight Rust D-Bus tray (`beam-tray`, the
workspace crate `crates/beam-tray`) and fixed-command root helper
(`beam-helper`), and installs them alongside the native Rust `beam-client`
service (`beamtun0`).

`beam-tray` implements `org.kde.StatusNotifierItem` and
`com.canonical.dbusmenu` over async Rust D-Bus (`zbus`) on Tokio. It has no
GTK, Qt, GLib, AppIndicator, or `unsafe` code. Status file updates come from
`inotify` on `/run/beam-client/status`, panel restarts re-register through the
`org.kde.StatusNotifierWatcher` `NameOwnerChanged` signal, netlink link events
cover tunnel interface changes, and a 60 s fallback timer refreshes state. It is compatible with GNOME
(AppIndicator), KDE Plasma, XFCE, Cinnamon, MATE, LXQt, Sway/Waybar, and
Hyprland.

Current release: `2.0.0`. `beam-client` supports Beam v2 `beam2://` configs,
full-cone UDP over v2, and the shared `12 MiB` receive /
`1.5 MiB` send heavy-socket `SocketBudget`. CI: 6/6 workflows passed on the
`2.0.0` version bump commit.

## Build

1. Build the native Rust client from the repository root:

   ```bash
   cargo build --release -p beam-client
   ```

2. Build the Rust `beam-tray` and C `beam-helper` (requires Cargo and a C11
   compiler):

   ```bash
   cd clients/linux-tray
   ./build.sh
   ```

   `./build.sh` runs `cargo build --release -p beam-tray` and copies the
   binary to `clients/linux-tray/beam-tray`.

## Install

Start from [`config.client.example.toml`](../../config.client.example.toml),
fill in your server details, and run the installer via `sudo` from your desktop
user:

```bash
sudo env CONFIG_SRC=/path/to/client.toml ./install.sh
```

Inputs:

- `CONFIG_SRC`: path to your `client.toml`. Defaults to `/etc/beam/client.toml`
  on reinstalls.
- `BEAM_CLIENT_BIN`: path to `beam-client`. Defaults to
  `target/release/beam-client` or `/usr/local/bin/beam-client`.
- `INSTALL_USER`: desktop user allowed to toggle the tunnel from the tray.
  Defaults to `SUDO_USER` (must not be `root` / uid 0).

What the installer does:

- Stages `beam-client` and validates `CONFIG_SRC` with `beam-client --check`
  before stopping the service or changing any live file.
- Installs `/usr/local/bin/beam-client`, `/usr/local/bin/beam-tray`,
  `/usr/local/libexec/beam-helper` (setuid root), `/etc/beam/client.toml`
  (`0600`), `/etc/beam/allowed-user`, and `deploy/beam-client.service`
  (plus `beam-dns-reset.service` and the desktop entry).
- Keeps up to 3 timestamped backups of `/etc/beam/client.toml` and rolls back
  all managed files if installation fails.
- Enables BBR + `fq` via `/etc/sysctl.d/99-beam-client-bbr.conf` when the
  kernel exposes `tcp_bbr`.
- Leaves `beam-client.service` stopped and disabled so you choose when to
  connect from `/usr/local/bin/beam-tray` or `systemctl`.

## Uninstall

```bash
sudo ./install.sh --uninstall
```

Stops `beam-client`, runs `beam-client --cleanup-routes`, and removes the
installed binaries, units, and desktop entry while keeping
`/etc/beam/client.toml`. Pass `--purge` to delete `/etc/beam/client.toml` too.

## Optional ctrld drop-in handling

Native `beam-client` configures per-link DNS directly on `beamtun0` via
`resolvectl`. If your host runs `ctrld` with a global
`/etc/systemd/resolved.conf.d/10-controld.conf` drop-in, you can uncomment the
`ctrld-off` / `dns-off` lines in `/etc/systemd/system/beam-client.service`.
To restore a saved ctrld drop-in by hand, run:

```bash
sudo /usr/local/libexec/beam-helper restore-dns
```

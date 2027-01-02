# Deployment guide

This guide covers installing, updating, and operating `beam` on a Linux host
with systemd.

The repository ships a distribution-agnostic service installer
([`deploy/beam-install.sh`](../deploy/beam-install.sh)), the systemd unit
([`deploy/beam.service`](../deploy/beam.service)), and an optional liveness
probe/timer. Host-level policy (SSH, firewall, sysctls, NTP, IPv6, journald) is
not managed by the installer and stays with the operator; recommended settings
are listed below.

## Install from a release archive

Download the release archive (`beam-<version>-<commit>-<target>.tar.gz`) and
its `.sha256` pin into one directory, or build one from a clean checkout with
`bash scripts/release-artifact.sh`.

1. Verify the archive and extract it (replace the example filename with your
   downloaded archive):

   ```bash
   ARCHIVE="beam-2.0.0-0123456789ab-x86_64-unknown-linux-gnu.tar.gz"
   sha256sum -c "$ARCHIVE.sha256"
   tar -xzf "$ARCHIVE"
   ```

2. Generate an identity and prepare your configuration:

   ```bash
   cp config.example.toml config.toml
   (umask 077; ./beam generate-v2 --host your.server.example --port 443 > identity.txt)
   chmod 600 config.toml identity.txt
   ```

   Copy the emitted `[[v2.users]]` block into `config.toml`; add the `[v2]`
   listener block from `config.example.toml` if it is missing. `[v2] listen`
   is required; `[log]` and `[limits]` stay. The published sample
   `[[v2.users]] key` in `config.example.toml` is rejected fail-closed by
   `beam --check` and startup, so replace it with a generated key before
   validating or starting. Validate it before installing:

   ```bash
   ./beam --check -c config.toml
   ```

   Clients accept only a pinned `beam2://` link. After the service starts,
   copy the public `cert_pin=...` value from its startup log, regenerate with
   `./beam generate-v2 --host your.server.example --port 443 --pin <CERT_PIN>`,
   replace the `[[v2.users]]` block in `config.toml`, restart the service, and
   keep the pinned link for the client.

3. Install the service, unprivileged `beam` account, unit, and liveness timer:

   ```bash
   sudo env BEAM_ARTIFACT="$ARCHIVE" BEAM_CONFIG=config.toml \
     bash beam-install.sh install
   ```

   `beam-install.sh` verifies both the outer archive SHA-256 and every
   staged member's inner `SHA256SUMS` pin (the binary, the unit, the
   example config, and the liveness set, each pinned when present in the
   bundle; a missing entry, a
   duplicate or malformed manifest line, or a mismatch fails closed),
   validates the staged binary as the `beam` user
   before replacing live files, creates `/etc/beam/config.toml` as
   `root:beam 0640`, runs `restorecon` when SELinux tools are present, enables
   and starts `beam.service` (and `beam-liveness.timer` when Python 3.11+ is
   available), and rolls back if the new binary fails readiness.

4. Remove any temporary secret-bearing files (`config.toml`, `identity.txt`)
   from the staging directory once the service is running.

The installer refuses a config that still contains the published sample
identity from `config.example.toml` (the sample `[[v2.users]] key`, optionally
padded, or in TOML escape/continuation spelling). The scan is whole-file and
fail-closed: a sample value appearing anywhere in the file — including in a
comment — rejects the config, even when the identity field holds a generated
value. Generated keys are unaffected.

`--allow-sample-identity` is deprecated and unconditionally rejected by
`beam-install.sh` (exit nonzero). `beam --check` and server startup also
reject unchanged published sample identity fields fail-closed before binding,
with no override flag. Replace the sample identity with a generated identity
before running `install`, `update`, or `apply-config`.

Archives built before every staged member was pinned (only `beam` in
`SHA256SUMS`) are now refused: the installer requires an entry for every
staged member it installs.

## Update an existing host

By default `beam-install.sh` preserves `/etc/beam/config.toml` and stops
`beam-liveness.timer` while swapping files:

```bash
ARCHIVE="beam-2.0.0-0123456789ab-x86_64-unknown-linux-gnu.tar.gz"
sha256sum -c "$ARCHIVE.sha256"
tar -xzf "$ARCHIVE" beam-install.sh
sudo env BEAM_ARTIFACT="$ARCHIVE" bash beam-install.sh update
```

Set `BEAM_KEEP_CONFIG=0` and `BEAM_CONFIG=<path>` explicitly only when you
intend to replace the live configuration. Up to five timestamped `.bak-<stamp>`
backups are kept beside each managed file (`/usr/local/bin/beam`,
`/etc/systemd/system/beam.service`, `/etc/beam/config.toml`, and the liveness
files). For a configuration-only change, use `apply-config` below instead.

## Change the configuration without a release

`apply-config` installs a staged configuration without a release archive.
It changes only the `/etc/beam/config.toml` file. It does not change the binary, the
unit, the example config, or the liveness files. It does restart the
service and pause the timer around the swap.

WARNING: A restart drops live sessions. Apply the change at low traffic.

Copy the live config to a staged file first. Edit the staged file:

```bash
sudo cp /etc/beam/config.toml /root/beam-config-next.toml
sudo chmod 600 /root/beam-config-next.toml
# Edit /root/beam-config-next.toml now.
```

WARNING: Do not edit `/etc/beam/config.toml` directly when you want rollback.
An in-place edit destroys the old config before the backup runs.
`apply-config` rejects the live path and any hard link to it.

Apply the staged config:

```bash
sudo bash beam-install.sh apply-config /root/beam-config-next.toml
```

The staged file must be a regular file that is not a symlink. It must not
be readable by other users or writable by the group. Use mode `0600` or
`0640`. It must be at most 262144 bytes (256 KiB). A host without an
installed `beam` binary, without a live config, with a symlinked binary or
live config, or without the `beam` account fails; run `install` first.
`BEAM_CONFIG` is ignored with a warning. The path argument is the source.

Guarantees, in order:

1. The script copies the staged file into a private staging directory. It
   rejects the published sample identity on that private copy
   (`--allow-sample-identity` is deprecated and always rejected).
2. It installs the copy as `config.toml.new` beside the live config, with
   mode `0640` and owner `root:beam`.
3. It validates `config.toml.new` with `--check`, as root and as user
   `beam`.
4. It stops `beam-liveness.timer` when that timer was active. A failed
   stop is ignored, so the timer can still fire during the rollout.
5. It backs up the live config to `config.toml.bak-<stamp>`. It refuses a
   symlink at that backup path.
6. It atomically renames `config.toml.new` over the live config. When
   `restorecon` exists, a failure to relabel is a warning only.
7. It restarts `beam.service` only when that service was active. It then
   proves five seconds of active state with `NRestarts=0`.
8. It starts `beam-liveness.timer` again when step 4 stopped it.
9. Only after a successful apply does it prune the config backups. It
   keeps the newest five.

Up to five `.bak-<stamp>` backups stay beside the live config.
`apply-config` prunes only those config backups, and only on success.
After a rollback, a sixth backup can stay until the next successful apply.

The liveness timer pauses during apply when it was active. It resumes
after a successful apply or after rollback. A timer that was inactive
stays inactive, enabled or not.

If `beam.service` was not exactly `active` (inactive, failed, or any
other state), apply leaves it stopped and warns. It names this command to
start and prove the new config:

```bash
systemctl start beam.service
```

Step 8 still resumes an active timer in this case. The probe restarts a
stopped service after three failed probes (about 15 minutes). Stop the
timer too when a stopped service must stay stopped.

Rollback runs when the restart fails, the readiness check fails, the
timer does not restart, or a rollout step after validation fails (for
example the backup or the rename). It restores the backed-up bytes and
mode. It restarts the service only when apply restarted it. It restores
the timer state captured before apply.

The readiness check proves only five seconds of active state with
`NRestarts=0`. It does not prove client authentication or end-to-end connectivity.
A fault that appears later gets no automatic rollback. Apply a backup file
by hand to return to the previous config:

```bash
sudo bash beam-install.sh apply-config /etc/beam/config.toml.bak-<stamp>
```

A backup keeps the mode of the live config it replaces. If that mode was
`0644`, the backup is other-readable and apply rejects it. Run
`chmod 600` on the backup file first:

```bash
sudo chmod 600 /etc/beam/config.toml.bak-<stamp>
```

Run one rollout at a time. Serialize `apply-config` with `install` and
`update`. The script takes no lock, so serialization is operator duty
only. Two concurrent applies can race on `config.toml.new` and on the
one-second backup stamp. A kill during apply gets no automatic rollback.
Before promotion, a kill can leave `config.toml.new` behind and the timer
stopped. After promotion, the new config is live while the old process
still runs. Restart `beam.service` and, when it was active,
`beam-liveness.timer`, or apply the backup file by hand in that case.

## Uninstall

```bash
sudo bash deploy/beam-install.sh uninstall
```

Pass `BEAM_PURGE=1` to also remove `/etc/beam/config.toml`, `.bak-*` backups,
and the `beam` system user/group.

## Self-recovery and liveness

- **`beam.service`** runs with `Restart=always`, `RestartSec=3s`,
  `RestartSteps=4`, `RestartMaxDelaySec=60s` (requires systemd 254+), and
  `StartLimitIntervalSec=300` / `StartLimitBurst=10`. On systemd 254+, crashes
  recover automatically with exponential backoff without hitting the start
  limit. On older systemd versions, `RestartSteps=` and `RestartMaxDelaySec=`
  are ignored, so a persistent crash loop retries every 3 seconds and can hit
  `StartLimitBurst=10` (requiring `systemctl reset-failed beam` after fixing
  the cause).
- **`beam-liveness.timer`** runs `/usr/local/lib/beam/liveness-check.py` every
  5 minutes (requires Python 3.11+ for stdlib `tomllib`; `beam-install.sh`
  skips enabling the timer with a warning on older Python). It reads
  `[v2].listen` and `[v2].sni` (default `whatsapp.net`) from
  `/etc/beam/config.toml`, completes a TLS 1.3 handshake with the v2
  listener, and restarts `beam.service` after three consecutive unresponsive
  probes (15 minutes). Resets or TLS errors after the probe connected are
  logged as `SKIP` so a live process is not restarted.
- If you stop `beam.service` intentionally for maintenance, stop
  `beam-liveness.timer` first so it does not restart the service after 15
  minutes.

## Recommended host settings

These settings are distribution-agnostic recommendations, not repo-maintained
scripts. Adapt file paths and service names to your Linux distribution and keep
provider console access open before changing SSH or firewall rules.

### Outbound egress policy

`[v2].allow_private_egress` defaults to `false` and fails closed. Unless
explicitly enabled, outbound TCP target dials and v2 UDP destinations block
the following addresses on both TCP and UDP: loopback, private (RFC 1918),
CGNAT (`100.64.0.0/10`), link-local and metadata (`169.254.0.0/16`,
`169.254.169.254`, `fe80::/10`), multicast, broadcast, IPv6 unique-local
(ULA, `fc00::/7`), documentation, and unspecified addresses. Keep the default
on production hosts; set `allow_private_egress = true` only when the server
must reach a private or loopback destination on a trusted network.

### Direct kTLS switch

`[v2].ktls` defaults to `true`. On Linux the server upgrades eligible Direct
connections to kTLS plus `splice(2)` and caps each server kTLS splice direction at a soft 12,000,000 write-unit limit
(~183.1 GiB / ~196.6 GB; post-limit partial drains may overshoot by at most 131,072 write units); cap
hit marks the target `(IP:port)`
temporarily huge and
later Direct opens receive `DirectAck(Limit)`, so the client resumes over the
`Bulk` mux lane. Set `ktls = false` to skip the server kTLS pre-check and
upgrade and keep the server Direct path on userspace TLS, which has no
artificial byte, record, or lifetime limit and relies on rustls automatic TLS
1.3 `KeyUpdate`. The client has a matching top-level `ktls` switch (default
`true`). No wire protocol change is involved.

### Network and conntrack tuning

Apply via `/etc/sysctl.d/99-beam.conf` (load `tcp_bbr`, `sch_fq`, and
`nf_conntrack` if built as modules):

```ini
# Leave headroom for v2 UDP socket buffers and H3 bursts.
net.core.rmem_max = 4194304
net.core.wmem_max = 4194304

# Recommended congestion control and pacing qdisc.
net.ipv4.tcp_congestion_control = bbr
net.core.default_qdisc = fq

# Keep cwnd across idle gaps for bursty authenticated tunnel streams.
net.ipv4.tcp_slow_start_after_idle = 0

# Match beam's 1024 listen backlog with burst headroom.
net.core.somaxconn = 4096
net.ipv4.tcp_max_syn_backlog = 8192
net.core.netdev_max_backlog = 4096

# High-concurrency Direct splice capacity. beam budgets splice permits and pipe
# buffers from this per-uid soft limit: at beam's 128 KiB target pipe size
# (32 pages at 4 KiB), the default 16,384 pages (~64 MiB) fits 480 splice
# directions (240 full-duplex connections) after beam's 1,024-page reserve,
# while 66,560 pages (~260 MiB) covers 1,024 full-duplex connections (2,048
# directions) including the reserve. Set 0 to disable the soft limit (up to 2x
# max_connections directions with 512 KiB pipes). Above the budget, relay
# directions fall back to async copy.
fs.pipe-user-pages-soft = 66560

# Bound conntrack for churn while keeping UDP entries alive past idle timeouts.
net.netfilter.nf_conntrack_max = 65536
net.netfilter.nf_conntrack_tcp_timeout_established = 3600
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30
net.netfilter.nf_conntrack_udp_timeout = 600
net.netfilter.nf_conntrack_udp_timeout_stream = 600
```

Note that `net.core.default_qdisc = fq` applies only to interfaces created
after the sysctl runs. On an existing NIC, apply `fq` live (or via your network
manager / boot hook):

```bash
tc qdisc replace dev <iface> root fq
```

Keep `net.ipv4.tcp_mtu_probing = 0` unless a measured PMTU failure justifies
changing it (see [COMPATIBILITY.md](COMPATIBILITY.md#tls-stack-and-mtu)).

### Firewall

Use a default-drop inbound policy and allow only:

- Loopback (`lo`) and `established,related` traffic
- ICMP / ICMPv6 as needed
- Your SSH port (verify it matches `sshd` before enabling the firewall)
- `beam`'s listening TCP port (default `443`)

`beam` opens outbound UDP sockets on ephemeral ports for v2 UDP sessions.
Their replies pass as `established,related`, so keep the inbound UDP range
closed. Do not add a rule
such as `udp dport 32768-60999 accept`: it admits new datagrams from any source
into a live relay. A ready template is in
[`deploy/beam-hardening.nft`](../deploy/beam-hardening.nft).

Change the SSH port in the template to match `sshd`, then install it as
`/etc/nftables.d/beam-hardening.nft` with mode `0644` owned by `root:root`:

```bash
sudo install -m 0644 -o root -g root deploy/beam-hardening.nft /etc/nftables.d/beam-hardening.nft
sudo nft -f /etc/nftables.d/beam-hardening.nft
```

The declare-then-delete pair makes `nft -f` idempotent on reload. Load the file
from its own oneshot unit so a second firewall manager cannot flush it.

Ensure only one firewall manager (`nftables`, `firewalld`, or `ufw`) is active
so rules are not flushed by a second daemon.

### Time synchronization

The v2 listener rejects `AuthHello` messages whose timestamp differs from the
server clock by more than `replay_window_secs` (default 60 seconds). Keep an
NTP daemon (`chrony` or `systemd-timesyncd`) enabled and synchronized. Prefer
non-smearing UTC sources if you configure explicit NTP servers.

### Optional IPv4-only service drop-in

If your host runs IPv4-only, you can narrow `beam.service`'s socket families
with a systemd drop-in at `/etc/systemd/system/beam.service.d/99-ipv4-only.conf`:

```ini
[Service]
# Reset the base unit's RestrictAddressFamilies= list before narrowing it.
RestrictAddressFamilies=
RestrictAddressFamilies=AF_INET AF_UNIX
```

Then run `systemctl daemon-reload && systemctl restart beam`.

### SSH, logging, and crash dumps

- Use key-only SSH (`PermitRootLogin no`, `PasswordAuthentication no`) and an
  optional brute-force jail (e.g. `fail2ban`).
- Cap persistent systemd journals (e.g. `Storage=persistent` and
  `SystemMaxUse=256M` in `/etc/systemd/journald.conf.d/`) so logs survive
  reboots without filling the root filesystem.
- `beam.service` sets `LimitCORE=0` to prevent core dumps of process memory.

## Health checks and rollback

Routine checks on the server:

```bash
systemctl status --no-pager -l beam
systemctl show beam -p NRestarts --value
sudo ss -ltnp 'sport = :443'
sudo journalctl -u beam --since "24 hours ago" -p warning --no-pager
```

Expect `active (running)`, `NRestarts=0`, `:443` owned by `beam`, and a quiet
warn-level journal. `runtime pressure counters increased` is actionable;
inspect its deltas. At most one warning is emitted per 60 s metrics tick. The
warning carries deltas for `preauth_rejected`, `preauth_rejected_global`,
`preauth_rejected_per_ip`, and `connection_limited`, plus the current
`preauth_active` and `authenticated_active` gauges. The info-level
`runtime counters` line also carries `accept_errors` and
`accept_errors_resource`, which do not raise the warning.

To roll back to a previous release:

```bash
sudo env BEAM_ARTIFACT=<previous.tar.gz> bash beam-install.sh update
```

`apply-config` keeps `.bak-<stamp>` backups beside `/etc/beam/config.toml`.
Apply such a backup file with `apply-config` to restore the old config.

## Troubleshooting

| Symptom | First check |
|---|---|
| `beam` will not start | `sudo runuser -u beam -- /usr/local/bin/beam --check -c /etc/beam/config.toml`, then `journalctl -u beam -n 100`. |
| Auth fails for a valid client | Check server clock drift (`chronyc tracking` or `timedatectl`); the v2 listener rejects timestamps outside the replay window. |
| Repeated restarts, then stopped | `journalctl -u beam -n 100`; after fixing the cause, `systemctl reset-failed beam && systemctl start beam`. |
| Stopped service comes back after 15 min | Stop `beam-liveness.timer` before a planned stop of `beam.service`. |
| Disk filling | `journalctl --disk-usage` then `journalctl --vacuum-size=256M`. |
| Config rejected after an upgrade | `diff -u /etc/beam/config.example.toml /etc/beam/config.toml`, then update with `BEAM_KEEP_CONFIG=0`. |
| Config change rolled back | `journalctl -u beam -n 100` and the `.bak-<stamp>` file beside `/etc/beam/config.toml`. |

## Client setup

The optional Linux/Windows tray clients and mobile profile notes are in
[`CLIENT.md`](CLIENT.md).

# Beam v2 TR VPS test runbook

This runbook tests a v2-only `beam` server on an Ubuntu/Debian TR VPS. The
legacy v1 listener and side-by-side mode are removed. Do not commit real keys,
`cert_pin` values, `beam2://` links, or config files. Keep temporary files at
mode `0600` and delete them when the test ends.

## 1. Prepare a v2-only server config

The server configuration is v2-only: `[log]`, `[limits]`, and a required `[v2]`
section with `listen` and at least one `[[v2.users]]` entry. Do not add
`[server]`, `[user]`, or `[reality]`; they are rejected.

The shared `deploy/beam.service` uses `ProtectSystem=strict` and does not make
`/etc/beam` writable, so it cannot create `cert_path` or `key_path` files on
first start. For this test, use the isolated `deploy/beam-v2.service` unit with
writable `/etc/beam-v2`, or pre-create the certificate and key files as the
`beam` user (key mode `0600`) before starting `beam.service`.

Recommended isolated path:

```bash
sudo install -d -o beam -g beam -m 0700 /etc/beam-v2
if sudo test -e /etc/beam-v2/config.toml; then
  sudo cp -p /etc/beam-v2/config.toml "/etc/beam-v2/config.toml.bak.$(date +%s)"
fi
sudo install -o beam -g beam -m 0600 /dev/null /etc/beam-v2/config.toml
```

Generate a temporary user block and `beam2://` link without a pin first (the
certificate does not exist yet):

```bash
(umask 077; beam generate-v2 --host <VPS_IP> --port 443 > /tmp/v2-bootstrap.txt)
```

Write `/etc/beam-v2/config.toml` from this template, replacing
`<VPS_IP>`, `<GENERATED_KEY>`, and `<GENERATED_NAME>` with the generated
values. Keep `cert_path` and `key_path` under `/etc/beam-v2`:

```toml
# /etc/beam-v2/config.toml - owner beam:beam, mode 0600
[log]
level = "info"

[limits]
max_connections = 1024
max_preauth_per_ip = 128
listen_backlog = 1024
shutdown_drain_ms = 2000
handshake_timeout_ms = 60000
idle_timeout_ms = 1800000

[v2]
listen = "0.0.0.0:443"
sni = "whatsapp.net"
replay_window_secs = 60
allow_private_egress = false
cert_path = "/etc/beam-v2/v2-cert.der"
key_path = "/etc/beam-v2/v2-key.der"

[[v2.users]]
name = "<GENERATED_NAME>"
key = "<GENERATED_KEY>"
```

Validate and start the isolated unit:

```bash
sudo beam --check -c /etc/beam-v2/config.toml
sudo install -m 0644 -o root -g root deploy/beam-v2.service /etc/systemd/system/beam-v2.service
sudo systemctl daemon-reload
sudo systemctl enable --now beam-v2
```

If you use the shared `beam.service` instead, back up
`/etc/beam/config.toml`, place the v2-only config there with permissions
`root:beam 0640`, make sure the cert/key paths are writable by the `beam`
service or already exist, then validate with
`sudo beam --check -c /etc/beam/config.toml` and run
`sudo systemctl restart beam`. A bad config stops `beam`.

## 2. Read `cert_pin` and generate the final link

Read the public certificate pin from the startup log:

```bash
sudo journalctl -u beam-v2 -b --no-pager | grep "Beam v2 TLS 1.3 certificate ready"
```

If the line needs `info` level, add a drop-in with
`sudo systemctl edit beam-v2` containing `[Service]` and
`Environment=RUST_LOG=info`, then restart the unit. Copy the
`cert_pin=<43-character-value>` value from the log line.

Generate the user block and pinned link:

```bash
(umask 077; beam generate-v2 --host <VPS_IP> --port 443 --pin <CERT_PIN> > /tmp/v2-user.txt)
```

Replace the temporary `[[v2.users]]` block in
`/etc/beam-v2/config.toml` with the generated block and restart the unit:

```bash
sudo systemctl restart beam-v2
```

Save the `beam2://...&pin=...` link from the generated output into a private
file on the VPS (`chmod 600 v2-link.txt`). The certificate files persist, so
the pin stays stable across restarts.

## 3. Test the live connection

Copy `v2-link.txt` to the **client** machine over a secure channel (for
example `scp`). Run this on the client, not on the VPS:

```bash
beam-client --probe-v2 < v2-link.txt
```

The command tests the certificate pin and v2 `AuthHello` authentication
without changing the TUN default route. Exit code `0` means success. On
failure, inspect the output and the server log. Never share `v2-link.txt` or
`v2-user.txt`; delete both files after the test.

The VPS firewall must allow inbound TCP/443 (or the `[v2].listen` port you
chose). Keep inbound UDP closed.

## 4. Enable BBR on the VPS

Follow [`docs/VPS_BBR.md`](VPS_BBR.md) and confirm that `sysctl` reports
`bbr` and `fq`. The rollback steps are in the same document.

## 5. Stock sing-box comparison benchmark

- Check the plan first (runs nothing and writes no files):

```bash
bash -n scripts/bench-3way.sh
bash scripts/bench-3way.sh --dry-run
```

- For a real run, use [`docs/BENCHMARK_3WAY.md`](BENCHMARK_3WAY.md) and
  `scripts/bench-3way.sh`. The script runs on the client. Arm A (sing-box)
  and arm B (Beam v2) both use server port 443, so use separate server
  hosts/IPs or an operator-controlled switch outside the script. Do not
  include production traffic in a benchmark without owner approval.
- Do not dispatch any GitHub Actions benchmark workflow. The old
  `lab-hosted.yml` workflow is deleted. Do not commit the `--out` directory.

## 6. Rollback

- Isolated unit: `sudo systemctl disable --now beam-v2`, remove
  `/etc/beam-v2` and `/etc/systemd/system/beam-v2.service`, then run
  `sudo systemctl daemon-reload`. The shared `beam.service` and its config are
  untouched.
- Shared unit: restore `/etc/beam/config.toml` from its backup, run
  `sudo beam --check -c /etc/beam/config.toml`, and restart `beam`
  (`sudo systemctl restart beam`).
- Optionally delete `/etc/beam-v2/v2-cert.der` and `/etc/beam-v2/v2-key.der`
  and remove any firewall rule opened for the test port.

# 3-Way Benchmark: stock sing-box vs Beam v1 vs Beam v2

`scripts/bench-3way.sh` is a client-side, reproducible comparison harness for
three arms, run in `A/B/C` order for each round (`A/B/C/A/B/C...`):

| Arm | Stack | Server port | Client process |
|---|---|---:|---|
| **A** | stock sing-box | 443 | `sing-box run -c <client-config>` |
| **B** | Beam v1 | 443 | `beam-client -c <client-config>` |
| **C** | Beam v2 | 8443 | `beam-client -c <client-config>` |

The default is 3 rounds (9 runs). `--rounds` is bounded to `1..=10`.

## Honest constraints

- **A and B both use server port 443.** This harness only drives the client.
  It does not restart or switch servers between arms. Use two equivalent server
  hosts/IPs for A and B, or have the operator switch the server between A and B
  outside the timed window. Beam v2 can run side-by-side with Beam v1 on port
  8443. Never point a benchmark at production while the owner has not approved it.
- **Full-TUN on Linux.** Both stacks are measured with their TUN clients so
  TCP and UDP probes traverse the tunnel. A real run needs root/CAP_NET_ADMIN,
  `/dev/net/tun`, `python3`, and `curl`. The harness refuses to treat a direct
  (non-TUN) HTTP response as tunnel traffic: it detects a new TUN interface
  (`/sys/class/net/*/tun_flags`) before measuring. `BENCH_ALLOW_NO_TUN=1` is a
  development escape hatch and is recorded as unverified in the summary.
- **No secrets.** The script never reads or prints config contents, credentials,
  UUIDs, or keys. URLs in reports have userinfo, query, and path redacted.
  Client stdout/stderr is discarded by default; `--client-logs` keeps it only
  under the private `--out` tree (`umask 077`). Do not commit `--out`.
- **No GitHub Actions dispatch.** The harness never calls `gh workflow dispatch`.
  In particular, it never dispatches the retired `lab-hosted.yml`. Local short
  runs are fine; any lab/stress campaign belongs to the redesigned CI/lab
  workflows with owner approval.

## Dry run

Dry run executes nothing, writes no files, makes no network calls, and exits 0
even when root, network, `sing-box`, or configs are missing. It prints the exact
arm commands, per-round measurement plan, output layout, and OK/MISS tool checks.

```bash
bash -n scripts/bench-3way.sh
bash scripts/bench-3way.sh --dry-run
bash scripts/bench-3way.sh --dry-run --rounds 5 --out /tmp/bench-plan
```

## Real run

```bash
sudo bash scripts/bench-3way.sh \
  --rounds 3 \
  --out bench-results/3way-local \
  --sing-box-bin /usr/bin/sing-box \
  --sing-box-config /etc/sing-box/client.json \
  --beam-client-bin target/release/beam-client \
  --beam-server-bin target/release/beam \
  --beam-v1-config /etc/beam/v1-client.toml \
  --beam-v2-config /etc/beam/v2-client.toml \
  --http-url 'https://speed.cloudflare.com/__down?bytes=100000000' \
  --udp-target 1.1.1.1:53
```

Optional flags: `--duration S` (per TCP test wall limit, default 10s, bounded
1..=120), `--flows N` (multi-flow count, default 4, bounded 1..=32),
`--udp-count` (5..=200, default 50), `--udp-interval-ms` (1..=1000, default 20),
`--connect-timeout`, `--reconnect-timeout`, `--reconnect-target` (default 5.0s),
`--server-host` (optional TCP 443/8443 preflight for the Beam host; hostname is
not written to reports), `--keepalive-notes`, `--client-logs`.

## Measurements

Each round runs each arm as follows, sequentially so only the active stack owns
the TUN default route:

1. Snapshot existing TUN interfaces; start the arm's client.
2. Wait up to `--connect-timeout` for a **new TUN interface**, client process
   alive, and HTTP 2xx/3xx from the health URL; then settle 1s.
3. Sample `/proc/<client-pid>/status` `VmHWM` (peak RSS) and `/proc/<pid>/stat`
   `utime+stime` every 0.2s for the client process only.
4. **TCP single-flow:** one bounded `curl` download through the tunnel;
   throughput in decimal Mbps from downloaded bytes and `time_total`.
5. **TCP multi-flow:** launch `--flows` concurrent bounded `curl` downloads;
   aggregate bytes divided by wall time in decimal Mbps.
6. **UDP latency/jitter:** send `--udp-count` DNS/UDP queries through the tunnel
   to `--udp-target`; report RTT p50/p95/p99 (linear interpolation), jitter as
   mean absolute difference of consecutive RTTs, and loss. All lost or parse
   failures are recorded, not zero-filled.
7. **Reconnect:** stop the client, wait for its TUN interface to disappear,
   restart it, and time until a new TUN interface plus health success. Target is
   `<= 5.0s` (expected 3–5s); `--reconnect-target` can adjust the report flag.
8. Stop the client and append the per-run row.

**Binary size** is recorded for the stock sing-box binary, Beam client binary,
and Beam server binary (the server binary is optional on a client-only host and
reported as `null` when absent). Beam v1 and v2 share the same Beam binaries.

**Screen-off keepalive** is intentionally manual and marked `automated: false`.
The harness cannot turn off a phone screen or validate Doze behavior; it embeds
your `--keepalive-notes` (never put secrets in them) and a checklist in both
summaries. Suggested procedure:

1. Android: connect, turn the screen off (power button or `adb shell input
   keyevent 26`), wait 10 minutes, wake, and verify traffic resumes. Note
   whether the `VpnService` survived Doze/battery optimization and reconnect
   time (3–5s target).
2. Windows/Linux: lock the screen or suspend 5–10 minutes, wake, verify the
   tunnel and reconnect time.
3. Record observations manually; keep account IDs, keys, UUIDs, and server
   addresses out of notes.

## Output

`--out` contains:

```text
summary.json   structured results: schema "beam-bench-3way/v1", config, arms,
               binary sizes, per-run metrics, per-arm aggregates (median/min/max),
               reconnect pass counts, manual keepalive notes
summary.md     Markdown tables: arms/binary sizes, aggregate metrics, per-run
               results, keepalive notes, caveats
runs.tsv       raw per-run rows used to build summaries
raw/round-<N>/<A|B|C>/  per-run raw files (client.log only with --client-logs)
```

Failed or partial runs stay in `runs` and `summary`; they are never silently
dropped. Reported aggregates include `n` (count of non-null measurements) so a
partial run is visible. `summary.json` contains no server hostname, config
contents, URLs with query/userinfo, or credentials.

## Fairness and reproducibility checklist

- Same client host, same network path, same time window; no concurrent VPN,
  downloads, or mirrors on the client host.
- Equivalent server hosts for A and B (same provider/region/link speed), or an
  explicit operator-controlled switch documented in the report; never compare a
  local server against a remote one without noting it.
- Same `--http-url`, `--health-url`, `--udp-target`, `--duration`, and
  `--flows` across arms; keep the test URL large enough for the duration (the
  default 100 MB target is a starting point).
- Disable client-host power saving; keep CPU governor and TCP congestion
  control stable across all runs.
- Run the default `A/B/C` order for at least 3 rounds and use medians; report
  variance (min..max), failures, and loss rather than best-case numbers.
- Prefer a warmed cache/connection path only if the same warm-up is applied to
  all arms and documented; otherwise say the first run is cold.
- Do not run the retired `lab-hosted.yml` as-is; use the redesigned lab workflow
  only after owner approval and record the commit, purpose, and success criteria.

## Verification

```bash
bash -n scripts/bench-3way.sh
bash scripts/bench-3way.sh --dry-run
```

Both must pass on any machine without root, network, or sing-box installed.

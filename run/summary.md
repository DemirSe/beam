# Local benchmark: baseline vs beam

Run: `20261223T155453Z-5940`  
Generated: 2026-12-23T15:58:59Z  
Worktree: `/home/runner/work/beam/beam`  
Commit: `a9fb13be6f75fd79dc89367e8de07f5ad9e0a8b4` (dirty=False)  
Kernel: `Linux 7.0.0-1018-aws x86_64 GNU/Linux`  CPU: Intel(R) Xeon(R) 6975P-C (4 logical threads)

## Conditions

- CPU roles: server `CPU 2`, client + driver `CPU 0,1`, target `CPU 3`; free: 
- Actual affinity masks: server `2`, client `0,1`, target `3`
- Repetitions: 2 per arm, 5 s per bulk scenario, warm-up excluded.
- netem RTT: 250 ms total (125 ms on each veth); injected loss: 0.0%; target link clean.
- Host load threshold: 4.0 (1-minute average).
- Client: beam-client full TUN, VLESS + REALITY + Vision, XUDP; byte-identical config for both arms.
- beam: `/home/runner/work/beam/beam/target/release/beam` sha256 `4f2a88c7108577b6…`
- baseline: `/home/runner/work/_temp/beam-baseline` sha256 `8c107353c045ca7d…`
- iperf3: `/usr/bin/iperf3` sha256 `39ac8bc6433ea045…`
- h3_origin: `/home/runner/work/beam/beam/tests/tun/h3-origin/target/debug/h3-origin` sha256 `24b118e747fd2298…`
- Host load: before 2.47, after 0.05.
- HTTPS payload: 16 MiB, sha256 `8f0a54d402baa818…`.
- HTTP/3 origin: ready

## Gates

| Gate | Requirement | Result |
|---|---|---|
| single_flow_throughput | informational (baseline comparison) | INFO |
| multi_flow_throughput | informational (baseline comparison) | INFO |
| p99_latency | informational (baseline comparison) | INFO |
| rss_after_warmup | informational (baseline comparison) | INFO |
| cpu_per_gib | informational (baseline comparison) | INFO |
| aggregate_throughput | informational (baseline comparison) | INFO |
| no_regression | informational (baseline comparison) | INFO |

## Throughput (median, min–max over repetitions)

| Metric | baseline | beam | ratio (beam/baseline) | Gate | Result |
|---|---|---|---|---|---|
| TCP download, 1 flow | 63.9 Mbit/s (54.51–73.38) | 71.2 Mbit/s (68.35–74.02) | 1.113x | >= 1.15x | FAIL |
| TCP download, 4 flows | 274.7 Mbit/s (265.23–284.11) | 269.4 Mbit/s (258.31–280.54) | 0.981x | >= 1.10x | FAIL |
| TCP upload, 1 flow | 57.2 Mbit/s (57.11–57.30) | 57.0 Mbit/s (56.91–57.10) | 0.997x | >= 1.15x | FAIL |
| TCP upload, 4 flows | 227.9 Mbit/s (227.62–228.20) | 227.8 Mbit/s (227.43–228.22) | 1.000x | >= 1.10x | FAIL |
| HTTPS Vision Direct, 16 MiB | 4.4 MiB/s (4.40–4.41) | 4.8 MiB/s (4.73–4.91) | 1.094x | >= 0.98x (no regression) | PASS |

## UDP

| Metric | baseline | beam | ratio (beam/baseline) | Requirement | Result |
|---|---|---|---|---|---|
| UDP echo packet rate | 0.12 kpps (0.11–0.12) | 0.14 kpps (0.12–0.15) | 1.159x | >= 0.98x (no regression) | PASS |
| UDP echo throughput | 1.1 Mbit/s (1.10–1.17) | 1.3 Mbit/s (1.15–1.48) | 1.159x | >= 0.98x (no regression) | PASS |
| UDP echo loss | 3.10% (3.00–3.20) | 2.55% (2.00–3.10) | 0.823x | informational | INFO |

## Latency (pooled samples, p50/p95/p99)

| Metric | baseline | beam | ratio (beam/baseline) | Requirement | Result |
|---|---|---|---|---|---|
| DNS A over UDP p50 | 250.752 ms | 250.874 ms | 1.000x | informational | INFO |
| DNS A over UDP p95 | 752.994 ms | 753.953 ms | 1.001x | informational | INFO |
| DNS A over UDP p99 | 753.009 ms | 1,004.080 ms | 1.333x | <= 1.00x | FAIL |
| QUIC/HTTP3 requests p50 | 511.319 ms | 507.184 ms | 0.992x | informational | INFO |
| QUIC/HTTP3 requests p95 | 1,050.228 ms | 1,049.455 ms | 0.999x | informational | INFO |
| QUIC/HTTP3 requests p99 | 1,050.228 ms | 1,049.455 ms | 0.999x | <= 1.00x | PASS |
| UDP echo p50 | 251.169 ms | 251.259 ms | 1.000x | informational | INFO |
| UDP echo p95 | 251.695 ms | 251.584 ms | 1.000x | informational | INFO |
| UDP echo p99 | 253.005 ms | 252.632 ms | 0.999x | informational | INFO |

## Resources

| Metric | baseline | beam | ratio | Requirement | Result |
|---|---|---|---|---|---|
| Server CPU per GiB, TCP download, 1 flow | 0.707 s/GiB (0.47–0.95) | 0.725 s/GiB (0.70–0.75) | 1.026x | < 1.00x | FAIL |
| Server CPU per GiB, TCP download, 4 flows | 0.691 s/GiB (0.60–0.78) | 0.797 s/GiB (0.80–0.80) | 1.154x | < 1.00x | FAIL |
| Server CPU per GiB, TCP upload, 1 flow | 1.716 s/GiB (1.43–2.00) | 1.865 s/GiB (1.72–2.00) | 1.087x | < 1.00x | FAIL |
| Server CPU per GiB, TCP upload, 4 flows | 1.112 s/GiB (1.08–1.15) | 1.185 s/GiB (1.15–1.22) | 1.065x | < 1.00x | FAIL |
| Server CPU per GiB, HTTPS Vision Direct | 0.480 s/GiB (0.32–0.64) | 0.160 s/GiB (0.00–0.32) | 0.333x | informational | INFO |
| Client proxy CPU per GiB (TCP median) | 1.451 s/GiB | 1.279 s/GiB | 0.882x | informational | INFO |
| Server RSS after warm-up (peak) | 9.1 MiB | 9.1 MiB | 0.991x | <= 0.50x | FAIL |
| Server file descriptors (max) | 27 | 27 | n/a | no leak | INFO |
| Server threads (max) | 2 | 2 | n/a | no leak | INFO |
| Client + driver core busy (TCP scenarios) | 1.41% (0.64–2.56) | 1.33% (0.48–2.56) | n/a | < 85% (median) | PASS |
| Target core busy (TCP scenarios) | 0.61% (0.44–1.29) | 0.59% (0.32–1.29) | n/a | < 85% (median) | PASS |
| Server cgroup CPU ceiling (cpu.max) | 50000 100000 | 50000 100000 | n/a | informational | INFO |
| Server cgroup memory ceiling (memory.max) | 1073741824 | 1073741824 | n/a | informational | INFO |
| Server memory peak (memory.peak) | unavailable | 20.6 MiB | n/a | informational | INFO |
| Server OOM kills (memory.events) | unavailable | 0 | n/a | informational | INFO |
| Server core busy (TCP scenarios) | 1.86% (0.81–3.86) | 2.13% (1.04–3.70) | n/a | 1-vCPU model | INFO |

## Validity

- Ratio-only mode: gate results are informational; summary.json keeps the strict verdicts.

## Diagnostics

### Server logs

- `baseline`: 2 log file(s) scanned; no ERROR, panic or non-zero replay/connection/splice counter.
- `beam`: 2 log file(s) scanned; no ERROR, panic or non-zero replay/connection/splice counter.

### Paired ratios (median of per-repetition candidate/reference)

| Scenario | Paired median | Reps | Spread |
|---|---|---|---|
| tcp-dl-1 | 1.131x | 2 | 1.243x |
| tcp-dl-4 | 0.983x | 2 | 1.163x |
| tcp-ul-1 | 0.997x | 2 | 1.007x |
| tcp-ul-4 | 1.000x | 2 | 1.001x |
| https-bulk | 1.094x | 2 | 1.038x |

### tcp-dl-1 socket snapshots

| Arm | Rep | Tag | rwnd_limited | Retrans max | cwnd min | Degraded |
|---|---|---|---|---|---|---|
| baseline | 1 | final | 1 | 0 | 10 | yes |
| baseline | 1 | t3 | 2 | 2 | 10 | yes |
| baseline | 1 | t6 | 2 | 8 | 10 | yes |
| baseline | 2 | final | 1 | 0 | 10 | yes |
| baseline | 2 | t3 | 2 | 3 | 10 | yes |
| baseline | 2 | t6 | 2 | 5 | 10 | yes |
| beam | 1 | final | 1 | 0 | 10 | yes |
| beam | 1 | t3 | 2 | 3 | 10 | yes |
| beam | 1 | t6 | 2 | 5 | 10 | yes |
| beam | 2 | final | 1 | 0 | 10 | yes |
| beam | 2 | t3 | 2 | 0 | 10 | yes |
| beam | 2 | t6 | 2 | 2 | 10 | yes |

No zero-throughput tcp-dl-1 interval.


## Limitations

- Unprivileged user namespace: perf tracepoints, IRQ affinity and sysctls are unavailable, so syscall/wakeup/splice gates are not measured. Use the privileged acceptance run for those.
- A throughput scenario whose client, target or driver core median is at or above 85% is reported as INVALID, not as a pass or fail. Single-repetition peaks are shown in the resource rows but do not condemn a scenario.
- Host-noise coverage: role cores and their hyperthread siblings claimed every logical CPU, so no core was left to observe and the CPU noise metric is empty. Only the settled host load average reports interference here, and it cannot see load that exists solely inside the measurement windows.
- HTTP/3 uses the test-only local origin; it is not a general QUIC capacity test.

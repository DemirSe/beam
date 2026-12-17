# Local benchmark: stock Xray v26.3.27 vs beam

Run: `20261217T182432Z-7232`  
Generated: 2026-12-17T18:49:56Z  
Worktree: `/home/runner/work/beam/beam`  
Commit: `87e283274076751c424a358e828d4355245b05a7` (dirty=False)  
Kernel: `Linux 7.0.0-1018-aws x86_64 GNU/Linux`  CPU: Intel(R) Xeon(R) 6975P-C (4 logical threads)

## Conditions

- CPU roles: server `CPU 2`, client + driver `CPU 0,1`, target `CPU 3`; free: 
- Actual affinity masks: server `2`, client `0,1`, target `3`
- Repetitions: 3 per arm, 10 s per bulk scenario, warm-up excluded.
- netem RTT: 250 ms total (125 ms on each veth); injected loss: 0.0%; target link clean.
- Host load threshold: 4.0 (1-minute average).
- Client: sing-box v1.14.3 full TUN, utls chrome, VLESS + REALITY + Vision, XUDP; byte-identical config for both arms.
- beam: `/home/runner/work/beam/beam/target/release/beam` sha256 `7d05600a12ca7eca…`
- stock: `/home/runner/work/_temp/tools/xray-bin` sha256 `8255dd939c34cf96…`
- singbox: `/home/runner/work/_temp/tools/sing-box` sha256 `1e73b556ea333f6c…`
- iperf3: `/usr/bin/iperf3` sha256 `39ac8bc6433ea045…`
- h3_origin: `/home/runner/work/beam/beam/tests/tun/h3-origin/target/debug/h3-origin` sha256 `24b118e747fd2298…`
- Host load: before 3.23, after 0.1.
- HTTPS payload: 64 MiB, sha256 `cc6c0660f3e88fe3…`.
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

| Metric | stock Xray | beam | ratio (beam/stock) | Gate | Result |
|---|---|---|---|---|---|
| TCP download, 1 flow | 58.4 Mbit/s (20.86–80.21) | 92.1 Mbit/s (82.30–101.70) | 1.576x | >= 1.15x | PASS |
| TCP download, 4 flows | 355.3 Mbit/s (345.36–395.59) | 360.5 Mbit/s (313.09–365.49) | 1.014x | >= 1.10x | FAIL |
| TCP upload, 1 flow | 98.1 Mbit/s (94.82–100.34) | 75.2 Mbit/s (74.87–75.18) | 0.766x | >= 1.15x | FAIL |
| TCP upload, 4 flows | 388.0 Mbit/s (387.84–390.50) | 300.0 Mbit/s (299.30–300.81) | 0.773x | >= 1.10x | FAIL |
| HTTPS Vision Direct, 64 MiB | 8.8 MiB/s (8.70–8.80) | 9.3 MiB/s (9.35–9.46) | 1.062x | >= 0.98x (no regression) | PASS |

## UDP

| Metric | stock Xray | beam | ratio (beam/stock) | Requirement | Result |
|---|---|---|---|---|---|
| UDP echo packet rate | 0.12 kpps (0.12–0.12) | 0.12 kpps (0.12–0.12) | 0.983x | >= 0.98x (no regression) | PASS |
| UDP echo throughput | 1.2 Mbit/s (1.20–1.20) | 1.2 Mbit/s (1.16–1.18) | 0.983x | >= 0.98x (no regression) | PASS |
| UDP echo loss | 0.00% (0.00–0.00) | 0.00% (0.00–0.00) | n/a | informational | INFO |

## Latency (pooled samples, p50/p95/p99)

| Metric | stock Xray | beam | ratio (beam/stock) | Requirement | Result |
|---|---|---|---|---|---|
| DNS A over UDP p50 | 250.992 ms | 251.247 ms | 1.001x | informational | INFO |
| DNS A over UDP p95 | 251.312 ms | 251.666 ms | 1.001x | informational | INFO |
| DNS A over UDP p99 | 251.492 ms | 251.868 ms | 1.001x | <= 1.00x | FAIL |
| QUIC/HTTP3 requests p50 | 1,009.270 ms | 511.474 ms | 0.507x | informational | INFO |
| QUIC/HTTP3 requests p95 | 1,009.822 ms | 1,043.069 ms | 1.033x | informational | INFO |
| QUIC/HTTP3 requests p99 | 1,009.972 ms | 1,043.345 ms | 1.033x | <= 1.00x | FAIL |
| UDP echo p50 | 251.037 ms | 251.381 ms | 1.001x | informational | INFO |
| UDP echo p95 | 251.402 ms | 251.830 ms | 1.002x | informational | INFO |
| UDP echo p99 | 251.559 ms | 251.990 ms | 1.002x | informational | INFO |

## Resources

| Metric | stock Xray | beam | ratio | Requirement | Result |
|---|---|---|---|---|---|
| Server CPU per GiB, TCP download, 1 flow | 0.750 s/GiB (0.74–0.82) | 0.676 s/GiB (0.65–0.73) | 0.901x | < 1.00x | PASS |
| Server CPU per GiB, TCP download, 4 flows | 0.630 s/GiB (0.63–0.65) | 0.739 s/GiB (0.70–0.80) | 1.173x | < 1.00x | FAIL |
| Server CPU per GiB, TCP upload, 1 flow | 0.795 s/GiB (0.77–0.92) | 1.560 s/GiB (1.11–1.68) | 1.962x | < 1.00x | FAIL |
| Server CPU per GiB, TCP upload, 4 flows | 0.756 s/GiB (0.76–0.82) | 1.257 s/GiB (1.20–1.32) | 1.662x | < 1.00x | FAIL |
| Server CPU per GiB, HTTPS Vision Direct | 0.213 s/GiB (0.21–0.27) | 0.213 s/GiB (0.16–0.27) | 1.000x | informational | INFO |
| Client proxy CPU per GiB (TCP median) | 3.735 s/GiB | 1.344 s/GiB | 0.360x | informational | INFO |
| Server RSS after warm-up (peak) | 9.4 MiB | 9.2 MiB | 0.981x | <= 0.50x | FAIL |
| Server file descriptors (max) | 50 | 35 | n/a | no leak | INFO |
| Server threads (max) | 2 | 2 | n/a | no leak | INFO |
| Client + driver core busy (TCP scenarios) | 5.09% (0.73–9.04) | 1.75% (0.74–3.74) | n/a | < 85% (median) | PASS |
| Target core busy (TCP scenarios) | 0.69% (0.25–1.72) | 0.69% (0.26–1.53) | n/a | < 85% (median) | PASS |
| Server cgroup CPU ceiling (cpu.max) | 50000 100000 | 50000 100000 | n/a | informational | INFO |
| Server cgroup memory ceiling (memory.max) | 1073741824 | 1073741824 | n/a | informational | INFO |
| Server memory peak (memory.peak) | unavailable | 21.3 MiB | n/a | informational | INFO |
| Server OOM kills (memory.events) | unavailable | 0 | n/a | informational | INFO |
| Server core busy (TCP scenarios) | 1.97% (0.25–3.47) | 2.65% (0.90–4.92) | n/a | 1-vCPU model | INFO |

## Validity

- Ratio-only mode: gate results are informational; summary.json keeps the strict verdicts.

## Limitations

- Unprivileged user namespace: perf tracepoints, IRQ affinity and sysctls are unavailable, so syscall/wakeup/splice gates are not measured. Use the privileged acceptance run for those.
- A throughput scenario whose client, target or driver core median is at or above 85% is reported as INVALID, not as a pass or fail. Single-repetition peaks are shown in the resource rows but do not condemn a scenario.
- Host-noise coverage: role cores and their hyperthread siblings claimed every logical CPU, so no core was left to observe and the CPU noise metric is empty. Only the settled host load average reports interference here, and it cannot see load that exists solely inside the measurement windows.
- HTTP/3 uses the test-only local origin; it is not a general QUIC capacity test.

# Local benchmark: stock Xray v26.3.27 vs beam

Run: `20261202T223707Z-3509`  
Generated: 2026-12-02T23:02:53Z  
Worktree: `/home/runner/work/beam/beam`  
Commit: `bf1ec8056c94005bfc2a99f7917c39a32108617d` (dirty=False)  
Kernel: `Linux 7.0.0-1018-aws x86_64 GNU/Linux`  CPU: Intel(R) Xeon(R) 6975P-C (4 logical threads)

## Conditions

- CPU roles: server `CPU 2`, client + driver `CPU 0,1`, target `CPU 3`; free: 
- Actual affinity masks: server `2`, client `0,1`, target `3`
- Repetitions: 3 per arm, 10 s per bulk scenario, warm-up excluded.
- netem RTT: 250 ms total (125 ms on each veth); injected loss: 0.0%; target link clean.
- Host load threshold: 4.0 (1-minute average).
- Client: sing-box v1.14.3 full TUN, utls chrome, VLESS + REALITY + Vision, XUDP; byte-identical config for both arms.
- beam: `/home/runner/work/beam/beam/target/release/beam` sha256 `05c5675b4b71c784…`
- stock: `/home/runner/work/_temp/tools/xray-bin` sha256 `8255dd939c34cf96…`
- singbox: `/home/runner/work/_temp/tools/sing-box` sha256 `1e73b556ea333f6c…`
- iperf3: `/usr/bin/iperf3` sha256 `39ac8bc6433ea045…`
- h3_origin: `/home/runner/work/beam/beam/tests/tun/h3-origin/target/debug/h3-origin` sha256 `24b118e747fd2298…`
- Host load: before 2.09, after 0.01.
- HTTPS payload: 64 MiB, sha256 `3f560c0a2fc406a4…`.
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
| TCP download, 1 flow | 96.7 Mbit/s (71.82–101.28) | 97.7 Mbit/s (92.68–101.60) | 1.011x | >= 1.15x | FAIL |
| TCP download, 4 flows | 401.8 Mbit/s (398.10–402.40) | 398.5 Mbit/s (397.26–399.25) | 0.992x | >= 1.10x | FAIL |
| TCP upload, 1 flow | 97.4 Mbit/s (96.45–97.47) | 97.7 Mbit/s (11.45–97.67) | 1.003x | >= 1.15x | FAIL |
| TCP upload, 4 flows | 384.0 Mbit/s (383.64–385.08) | 363.9 Mbit/s (354.38–370.64) | 0.948x | >= 1.10x | FAIL |
| HTTPS Vision Direct, 64 MiB | 8.9 MiB/s (4.82–9.01) | 8.6 MiB/s (7.59–8.91) | 0.967x | >= 0.98x (no regression) | FAIL |

## UDP

| Metric | stock Xray | beam | ratio (beam/stock) | Requirement | Result |
|---|---|---|---|---|---|
| UDP echo packet rate | 0.12 kpps (0.12–0.12) | 0.12 kpps (0.12–0.12) | 0.993x | >= 0.98x (no regression) | PASS |
| UDP echo throughput | 1.2 Mbit/s (1.20–1.20) | 1.2 Mbit/s (1.19–1.19) | 0.993x | >= 0.98x (no regression) | PASS |
| UDP echo loss | 0.00% (0.00–0.00) | 0.00% (0.00–0.00) | n/a | informational | INFO |

## Latency (pooled samples, p50/p95/p99)

| Metric | stock Xray | beam | ratio (beam/stock) | Requirement | Result |
|---|---|---|---|---|---|
| DNS A over UDP p50 | 251.074 ms | 251.259 ms | 1.001x | informational | INFO |
| DNS A over UDP p95 | 251.402 ms | 251.707 ms | 1.001x | informational | INFO |
| DNS A over UDP p99 | 251.625 ms | 251.837 ms | 1.001x | <= 1.00x | FAIL |
| QUIC/HTTP3 requests p50 | 1,009.295 ms | 507.201 ms | 0.503x | informational | INFO |
| QUIC/HTTP3 requests p95 | 1,009.918 ms | 507.627 ms | 0.503x | informational | INFO |
| QUIC/HTTP3 requests p99 | 1,010.159 ms | 508.000 ms | 0.503x | <= 1.00x | PASS |
| UDP echo p50 | 251.036 ms | 251.410 ms | 1.001x | informational | INFO |
| UDP echo p95 | 251.403 ms | 251.900 ms | 1.002x | informational | INFO |
| UDP echo p99 | 251.536 ms | 252.041 ms | 1.002x | informational | INFO |

## Resources

| Metric | stock Xray | beam | ratio | Requirement | Result |
|---|---|---|---|---|---|
| Server CPU per GiB, TCP download, 1 flow | 0.711 s/GiB (0.60–0.76) | 0.703 s/GiB (0.68–0.74) | 0.989x | < 1.00x | PASS |
| Server CPU per GiB, TCP download, 4 flows | 0.647 s/GiB (0.62–0.66) | 0.624 s/GiB (0.60–0.65) | 0.964x | < 1.00x | PASS |
| Server CPU per GiB, TCP upload, 1 flow | 0.861 s/GiB (0.86–0.87) | 0.944 s/GiB (0.86–1.46) | 1.097x | < 1.00x | FAIL |
| Server CPU per GiB, TCP upload, 4 flows | 0.830 s/GiB (0.81–0.87) | 0.783 s/GiB (0.78–0.81) | 0.943x | < 1.00x | PASS |
| Server CPU per GiB, HTTPS Vision Direct | 0.213 s/GiB (0.16–0.21) | 0.213 s/GiB (0.16–0.21) | 1.000x | informational | INFO |
| Client proxy CPU per GiB (TCP median) | 3.677 s/GiB | 2.461 s/GiB | 0.669x | informational | INFO |
| Server RSS after warm-up (peak) | 9.3 MiB | 9.1 MiB | 0.984x | <= 0.50x | FAIL |
| Server file descriptors (max) | 50 | 32 | n/a | no leak | INFO |
| Server threads (max) | 3 | 3 | n/a | no leak | INFO |
| Client + driver core busy (TCP scenarios) | 5.40% (1.72–10.72) | 3.27% (0.24–11.27) | n/a | < 85% (median) | PASS |
| Target core busy (TCP scenarios) | 0.73% (0.41–1.56) | 0.78% (0.25–1.80) | n/a | < 85% (median) | PASS |
| Server cgroup CPU ceiling (cpu.max) | 50000 100000 | 50000 100000 | n/a | informational | INFO |
| Server cgroup memory ceiling (memory.max) | 1073741824 | 1073741824 | n/a | informational | INFO |
| Server memory peak (memory.peak) | unavailable | 21.0 MiB | n/a | informational | INFO |
| Server OOM kills (memory.events) | unavailable | 0 | n/a | informational | INFO |
| Server core busy (TCP scenarios) | 2.17% (0.90–4.96) | 2.08% (0.33–4.27) | n/a | 1-vCPU model | INFO |

## Validity

- Ratio-only mode: gate results are informational; summary.json keeps the strict verdicts.

## Limitations

- Unprivileged user namespace: perf tracepoints, IRQ affinity and sysctls are unavailable, so syscall/wakeup/splice gates are not measured. Use the privileged acceptance run for those.
- A throughput scenario whose client, target or driver core median is at or above 85% is reported as INVALID, not as a pass or fail. Single-repetition peaks are shown in the resource rows but do not condemn a scenario.
- Host-noise coverage: role cores and their hyperthread siblings claimed every logical CPU, so no core was left to observe and the CPU noise metric is empty. Only the settled host load average reports interference here, and it cannot see load that exists solely inside the measurement windows.
- HTTP/3 uses the test-only local origin; it is not a general QUIC capacity test.

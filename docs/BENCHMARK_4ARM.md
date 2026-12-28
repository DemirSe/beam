# 4-arming Loopback Benchmark

`crates/beam-core/examples/bench_v2_4arm.rs` compares four tunnel arms on
loopback with identical driver-side scope:

| Arm | Stack | Client frontend | Server TLS |
|---|---|---|---|
| `v1` | Beam v1: REALITY + VLESS + Vision + XUDP | Beam SOCKS5 proxy | User-space rustls |
| `v2mux` | Beam v2: TLS 1.3 + Bulk channel per flow | Beam SOCKS5 proxy | User-space rustls |
| `v2direct` | Beam v2 Bulk-Direct: TLS 1.3 + Direct channel | Beam SOCKS5 proxy | kTLS + `splice(2)` on Linux |
| `singbox` | stock sing-box 1.14.11: VLESS + TLS 1.3 + Vision | `sing-box` `socks` inbound | User-space Go TLS |

Each arm runs as one server process and one client process. The driver starts
fresh processes per arm and per round, then runs every arm in `v1`, `v2mux`,
`v2direct`, `singbox` order for five interleaved rounds. The report gives the
median and the min-max range across the rounds.

## Scope

All four arms use the same SOCKS5-level driver journeys:

- fresh TCP connection, SOCKS5 CONNECT, and one-byte echo round trip (p50, p95)
- TCP single-flow download: 32 MiB and 128 MiB
- TCP 4-flow download: 4 x 32 MiB
- TCP 16-flow download: 16 x 8 MiB
- TCP single-flow upload: 32 MiB
- TCP 4-flow upload: 4 x 16 MiB
- UDP echo through SOCKS5 UDP ASSOCIATE (p50, p95, p99); the sustained probe
  matches replies by echoed payload tag and discards stale replies after a stall
- server plus client peak RSS (VmHWM sum)
- server plus client CPU time (user plus system)

The harness never prints configs, keys, UUIDs, or links. It writes temporary
configs with mode `0600` in a mode `0700` directory and removes them on exit.

## kTLS and sing-box parity

Stock sing-box 1.14.11 defaults `tls.kernel_tx` and `tls.kernel_rx` to
`false` for both inbound and outbound TLS. The benchmark leaves those defaults
unchanged. Beam v2 Direct uses Linux kTLS plus `splice(2)` on the server when
the host supports it. On Linux the client also uses kTLS when the host supports
TLS 1.3 kTLS and the pre-check passes. The client falls back to userspace TLS
1.3 when `probe_ktls_support()` is false, when `enable_secret_extraction` is
false, or when the pre-check fails. The client TLS path can therefore use
kernel TLS and does not match the stock sing-box default.

## Run

```bash
cargo build --release -p beam -p beam-core --example bench_v2_4arm
target/release/examples/bench_v2_4arm \
  --beam-bin target/release/beam \
  --sing-box-bin "$HOME/.local/bin/sing-box" \
  --rounds 5 \
  --out /tmp/beam-4arm.json
```

Options:

- `--arms v1,v2mux,v2direct,singbox` selects a subset of arms.
- `--keep-tmp` keeps the private configuration directory for diagnosis.
- `--help` prints the option list.

The benchmark needs Linux `/proc`, a built `beam` server binary, and a
`sing-box` binary when the `singbox` arm is selected.

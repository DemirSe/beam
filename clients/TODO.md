# Client backlog

The native Android client lives in [`clients/android/README.md`](android/README.md).
This file records client-platform constraints that affect the tunnel but are not
server defects.

## Rootless Android cannot enable BBR while preserving REALITY/TCP cover

Status: open, not planned for now.

A rootless Android client can keep the REALITY/TCP cover (`TCP/443` with the
`whatsapp.net` TLS ClientHello) or change congestion control, but not both on
this device class.

Device/lab evidence (2026-11-06):

- Samsung SM-S721B, Android 17 / SDK 37, kernel `6.1.162-android14-11`.
- `tcp_available_congestion_control` and `tcp_allowed_congestion_control` are
  both `reno cubic`; `tcp_congestion_control=cubic`; no `tcp_bbr` module.
- Root is absent (`ro.debuggable=0`, locked bootloader); `shell` cannot modify
  the sysctls or qdisc.
- Buffer tuning is already generous: `tcp_rmem` max 16 MiB, `tcp_wmem` max
  8 MiB, `rmem_max` 32 MiB, `wmem_max` 16 MiB.
- Stock SFA/sing-box is active; its VPN TUN is MTU 1500. sing-box exposes no
  TCP congestion-control field for standard VLESS/TCP outbounds.
- Lab, 20 Mbps UDP upload, client CUBIC, `30 ms ±8 ms`, 0.5% loss:
  `xudp` **61.5%**, `packetaddr` **51.2%**, `legacy` **73.1%** loss.
  The same client with BBR produced **0–0.74%** loss.
- Reproduction attempt (2026-12-01, `udp-upload-20mbit`, 19 Mbit/s offered,
  30 ms, 0.5% loss, no jitter): `xudp` **41.7%**, `packetaddr` **42.8%**,
  `legacy` **57.0%** delivered loss. The reference client lost the same or
  more (`xudp` 49.9%, `legacy` 50.7%), so the collapse is a property of one
  TCP-carried stream at that offered rate, not of one client's congestion
  control. The BBR contrast above is therefore not reproduced and must not be
  read as "BBR would fix the upload". See issue #276.
- Hysteria2/TUIC or other QUIC/UDP transports use userspace congestion control,
  but the WAN packet is UDP, not the visible `whatsapp.net` TCP/REALITY
  stream. They therefore violate the current cover requirement.
- A custom client on the same kernel TCP can add queueing/pacing or per-socket
  options, but cannot replace missing kernel BBR; it is mitigation only.
- Cover-preserving paths are: root/custom-kernel BBR, or an external BBR Linux
  gateway/router that terminates REALITY/TCP while the phone stays rootless.

Next probe when client work resumes: evaluate an external BBR Linux gateway as
the rootless cover-preserving path (TUN/MTU, 20 Mbps UDP upload, loss matrix,
latency, throughput, and whether the WAN side still shows `whatsapp.net`
TCP/443). If that fails, quantify custom-client pacing/queue only; a QUIC
transport is a separate product decision because it changes the visible
transport.

## Beam-side mobile upload fixes

Status: implemented in the client; awaiting Samsung SM-S721B (S24 FE)
measurement.

Beam-side mitigations are now in place: XUDP mux liveness refreshes on inbound
reads or outbound write progress and the batch writer is progress-aware; proxy
upload receive-window credit is held until upstream write acceptance with
prompt window reopen; Android enables mobile upstream socket tuning
(`TCP_USER_TIMEOUT=60 s`, adaptive `TCP_NOTSENT_LOWAT` (256 KiB initial,
32–256 KiB range), no `SO_SNDBUF`, and
`SO_MAX_PACING_RATE` off by default); Linux/Android clients run an opportunistic
once-per-process `TCP_CONGESTION=bbr` probe with readback (the SM-S721B target
has no `tcp_bbr`, so there the probe is expected to record `Unavailable` and
leave CUBIC); and a 5 s validation-flap grace measured at regain keeps flows on
brief same-network validation loss. The external BBR gateway/QUIC decision and
the evidence above that the BBR contrast was not reproduced remain unchanged.
Device measurement and the hosted clean-link benchmark stay open before
claiming any benefit.

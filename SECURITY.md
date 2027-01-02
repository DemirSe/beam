# Security policy

## Report a vulnerability

Use GitHub private vulnerability reporting on this repository (Security tab,
"Report a vulnerability"). If that is not enabled, contact the maintainer
through the repository's published contact before any public disclosure.

Do not open a public issue for a security report. Do not attach real keys,
client links, or captured traffic.

There is no bug bounty program.

## In scope

- Beam v2 TLS 1.3 listener, authentication, replay protection, and frame
  parsing in `crates/beam-core/src/v2`.
- Beam v2 Direct, UDP, DoH DNS, and TUN transport paths in `crates/beam-tun`
  and `crates/beam-core/src/{address,dns,relay}`.
- Release artifact and installer integrity. `scripts/release-artifact.sh`
  writes `SHA256SUMS` and an archive pin. `deploy/beam-install.sh` checks
  those hashes before it installs files.

## Out of scope

- A misconfigured personal deployment. Beam v2 supports 1..=64 personal
  identities and is not a multi-tenant or shared-proxy service. See
  [Security](README.md#security).

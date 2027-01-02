# Fuzz targets

The `fuzz/` crate has five targets. Each target is a binary in
`fuzz/fuzz_targets/`:

- `config`
- `tun_packet`
- `v2_frame`
- `v2_auth`
- `v2_link`

`fuzz/Cargo.toml` names the same five binaries. `scripts/fuzz-smoke.sh` and
`.github/workflows/fuzz.yml` both run all five targets by default; set
`BEAM_FUZZ_TARGETS` to run a subset locally.

## Run one target

Install `cargo-fuzz` with `cargo install cargo-fuzz --locked`. Then run a target
from the repository root:

```bash
cargo +nightly fuzz run <target>
```

`scripts/fuzz-smoke.sh` passes the corpus cache and, when present, the checked-in
seed directory `fuzz/seeds/<target>/` to `cargo +nightly fuzz run`, and sets
`-max_total_time=60`, `-timeout=10`, and `-rss_limit_mb=1536` by default.
`BEAM_FUZZ_SECONDS` changes the time limit.

## Seeds

`fuzz/seeds/<target>/` holds synthetic seed inputs. They are pattern data only:
synthetic test keys and documentation address ranges, never real credentials or
captured traffic. `config` holds a minimal valid v2-only configuration
(exercising `Config::from_toml_str` semantic/derived checks plus
`validate_fd_budget` inside the fuzz harness). The other four targets run
with the corpus cache only; they have no checked-in seed directory.
`crates/beam-core/tests/fuzz_seeds.rs` validates the checked-in bytes and
rebuilds them:

```bash
BEAM_WRITE_FUZZ_SEEDS=1 cargo test -p beam-core --test fuzz_seeds
```

The `v2_frame` target decodes arbitrary bytes as Beam v2 frame bodies and
round-trips valid frames through body and length-prefixed encoding. The
`v2_auth` target verifies decoded `AuthHello` frames with a fixed synthetic
identity and a bounded replay cache. The `v2_link` target parses `beam2://`
links up to the bounded rejected length, formats valid links, and exercises the
key-redacting `Debug` renderer and static error text. The `tun_packet` target
feeds packet and DNS bytes into the `beam-tun` parsers and a bounded TCP stack.

## Short campaign

```bash
make fuzz-smoke
```

The Makefile sets `BEAM_FUZZ_CACHE` to `~/.cache/beam/fuzz-corpus`. That keeps
the corpus cache outside the repository. `fuzz/.gitignore` excludes `/corpus`.

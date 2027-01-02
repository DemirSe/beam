//! Synthetic fuzz seed corpus checks.
//!
//! The checked-in seed under `fuzz/seeds/config/` gives the `config` fuzz
//! target a structurally valid starting input; the other four targets run with
//! the corpus cache only. The config seed is generated here from synthetic
//! values, never real credentials or captured traffic.
//!
//! Set `BEAM_WRITE_FUZZ_SEEDS=1` to rewrite the files after an intended format
//! change; the test otherwise compares the checked-in bytes.

use std::path::{Path, PathBuf};

use beam_core::config::Config;

fn seeds_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds")
}

fn check_seed(path: &Path, bytes: &[u8]) {
    if std::env::var_os("BEAM_WRITE_FUZZ_SEEDS").is_some() {
        std::fs::create_dir_all(path.parent().expect("seed path has a parent"))
            .expect("seed directory");
        std::fs::write(path, bytes).expect("seed file");
        return;
    }
    let actual = std::fs::read(path)
        .unwrap_or_else(|error| panic!("could not read {}: {error}", path.display()));
    assert_eq!(
        actual,
        bytes,
        "{} is stale; regenerate it with BEAM_WRITE_FUZZ_SEEDS=1",
        path.display()
    );
}

fn config_seeds() -> Vec<(&'static str, Vec<u8>)> {
    // Minimal synthetically valid v2-only TOML config (non-weak placeholder
    // key + RFC 5737 documentation address) so fuzzing starts inside
    // semantic/derived checks.
    let minimal = concat!(
        "[log]\n",
        "level = \"warn\"\n\n",
        "[limits]\n",
        "max_connections = 64\n",
        "max_preauth_per_ip = 16\n",
        "listen_backlog = 128\n",
        "shutdown_drain_ms = 1000\n",
        "handshake_timeout_ms = 5000\n",
        "idle_timeout_ms = 10000\n\n",
        "[v2]\n",
        "listen = \"127.0.0.1:8443\"\n",
        "sni = \"example.com\"\n\n",
        "[[v2.users]]\n",
        "name = \"phone\"\n",
        "key = \"AQIDBAUGBwgJCgsMDQ4PEBESEhMUFRYXGBkaGxwdHh8\"\n",
    );
    vec![("minimal_valid.toml", minimal.as_bytes().to_vec())]
}

#[test]
fn config_seeds_parse_and_pass_derived_checks() {
    for (name, bytes) in config_seeds() {
        check_seed(&seeds_dir().join("config").join(name), &bytes);
        let text = std::str::from_utf8(&bytes).expect("config seed must be UTF-8");
        let config = Config::from_toml_str(text).expect("config seed must validate");
        config
            .validate_fd_budget(65_536)
            .expect("config seed must fit deployment FD floor");
    }
}

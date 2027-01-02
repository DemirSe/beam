use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn unique_temp_path(label: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "beam-client-cli-{label}-{}-{n}.toml",
        std::process::id()
    ))
}

fn example_config() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config.client.example.toml")
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_beam-client"))
}

#[test]
fn version_flags_succeed_and_print_package_version() {
    let prefix = format!("beam-client {} (", env!("CARGO_PKG_VERSION"));
    for flag in ["-V", "--version"] {
        let output = bin().arg(flag).output().expect("spawn beam-client");
        assert!(output.status.success(), "{flag}: {output:?}");
        let line = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        assert!(
            line.starts_with(&prefix) && line.ends_with(')'),
            "{flag}: expected `{prefix}<hash>)`, got `{line}`"
        );
        assert!(output.stderr.is_empty(), "{flag}: {:?}", output.stderr);
    }
}

#[test]
fn help_flags_succeed_and_print_usage() {
    for flag in ["-h", "--help"] {
        let output = bin().arg(flag).output().expect("spawn beam-client");
        assert!(output.status.success(), "{flag}: {output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("Usage: beam-client"),
            "{flag}: unexpected stdout {stdout}"
        );
        assert!(output.stderr.is_empty(), "{flag}: {:?}", output.stderr);
    }
}

#[test]
fn unknown_argument_exits_with_code_2() {
    let output = bin()
        .arg("--does-not-exist")
        .output()
        .expect("spawn beam-client");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unknown argument: --does-not-exist"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn missing_config_value_exits_with_code_2() {
    for flag in ["-c", "--config"] {
        let output = bin().arg(flag).output().expect("spawn beam-client");
        assert_eq!(output.status.code(), Some(2), "{flag}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("missing path argument"),
            "{flag}: unexpected stderr: {stderr}"
        );
    }
}

#[test]
fn check_missing_config_file_exits_with_code_1() {
    let missing = unique_temp_path("missing");
    let _ = std::fs::remove_file(&missing);

    let output = bin()
        .args(["--check", "--config"])
        .arg(&missing)
        .output()
        .expect("spawn beam-client");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("config error"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn check_example_config_succeeds_without_leaking_identity_secrets() {
    let output = bin()
        .args(["--check", "-c"])
        .arg(example_config())
        .output()
        .expect("spawn beam-client");
    assert!(output.status.success(), "{output:?}");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("OK: config valid (tun=beamtun0, mtu=1500, server=203.0.113.10:8443"),
        "unexpected stdout: {stdout}"
    );
    assert!(
        stdout.contains("DNS: enabled"),
        "expected DNS summary in stdout: {stdout}"
    );

    for secret in [
        "AQIDBAUGBwgJCgsMDQ4PEBESEhMUFRYXGBkaGxwdHh8",
        "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8",
        "beam2://",
    ] {
        assert!(!stdout.contains(secret), "secret leaked in stdout");
        assert!(!stderr.contains(secret), "secret leaked in stderr");
    }
}

struct TempFile(PathBuf);

impl TempFile {
    fn write(label: &str, contents: &str) -> Self {
        let path = unique_temp_path(label);
        std::fs::write(&path, contents).expect("write temp config");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn check_rejects_unknown_config_field() {
    let base = std::fs::read_to_string(example_config()).expect("read example config");
    let bad = format!("{base}\n[unknown_section]\nfoo = 1\n");
    let file = TempFile::write("unknown-field", &bad);

    let output = bin()
        .args(["--check", "--config"])
        .arg(file.path())
        .output()
        .expect("spawn beam-client");

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unknown field") && stderr.contains("unknown_section"),
        "expected unknown_section rejection in stderr, got: {stderr}"
    );
}

#[test]
fn check_reports_disabled_dns() {
    let base = std::fs::read_to_string(example_config()).expect("read example config");
    let modified = base.replacen("[dns]\nenabled = true", "[dns]\nenabled = false", 1);
    assert_ne!(
        modified, base,
        "config.client.example.toml did not contain expected [dns] enabled = true block"
    );
    let file = TempFile::write("dns-disabled", &modified);

    let output = bin()
        .args(["--check", "--config"])
        .arg(file.path())
        .output()
        .expect("spawn beam-client");

    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("DNS: disabled"),
        "expected disabled DNS summary in stdout: {stdout}"
    );
}

#[test]
fn check_v2_config_succeeds_without_leaking_link_secrets() {
    // Synthetic test identity and certificate pin; never real credentials.
    let key = "ERgfJi00O0JJUFdeZWxzeoGIj5adpKuyucDHztXc4-o";
    let pin = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI";
    let link = format!("beam2://{key}@localhost:8443?sni=whatsapp.net&name=test&pin={pin}");
    let raw = format!(
        "v2_link = \"{link}\"\n\n\
         [tun]\nname = \"beamtun0\"\naddress = \"172.19.0.1/30\"\nmtu = 1500\n\
         auto_route = true\nreject_quic = true\n\n\
         [dns]\nenabled = false\n\n\
         [log]\nlevel = \"info\"\n"
    );
    let file = TempFile::write("v2-check", &raw);

    let output = bin()
        .args(["--check", "--config"])
        .arg(file.path())
        .output()
        .expect("spawn beam-client");

    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("OK: config valid (tun=beamtun0, mtu=1500"),
        "unexpected stdout: {stdout}"
    );
    assert!(
        stdout.contains("DNS: disabled"),
        "expected disabled DNS summary in stdout: {stdout}"
    );
    for secret in [link.as_str(), key, pin, "beam2://"] {
        assert!(
            !stdout.contains(secret),
            "secret leaked in stdout: {stdout}"
        );
        assert!(
            !stderr.contains(secret),
            "secret leaked in stderr: {stderr}"
        );
    }
}

#[test]
fn check_v2_ktls_default_accepts_false_and_rejects_non_bool() {
    let key = "ERgfJi00O0JJUFZeZWxzeoGIj5adpKuyucDHztXc4-o";
    let pin = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI";
    let link = format!("beam2://{key}@localhost:8443?sni=whatsapp.net&name=test&pin={pin}");
    let raw = format!(
        "v2_link = \"{link}\"\n\n\
         [tun]\nname = \"beamtun0\"\naddress = \"172.19.0.1/30\"\nmtu = 1500\n\
         auto_route = true\nreject_quic = true\n\n\
         [dns]\nenabled = false\n\n\
         [log]\nlevel = \"info\"\n"
    );
    for (label, config, accepted) in [
        ("default", raw.clone(), true),
        ("false", format!("ktls = false\n{raw}"), true),
        ("invalid", format!("ktls = \"yes\"\n{raw}"), false),
    ] {
        let file = TempFile::write(label, &config);
        let output = bin()
            .args(["--check", "--config"])
            .arg(file.path())
            .output()
            .expect("spawn beam-client");
        if accepted {
            assert!(output.status.success(), "{label}: {output:?}");
        } else {
            assert_eq!(output.status.code(), Some(1), "{label}: {output:?}");
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        for secret in [link.as_str(), key, pin, "beam2://"] {
            assert!(!stdout.contains(secret), "{label}: secret leaked in stdout");
            assert!(!stderr.contains(secret), "{label}: secret leaked in stderr");
        }
    }
}

#[test]
fn check_rejects_legacy_server_section_and_missing_v2_link() {
    let legacy = "[server]\naddress = \"203.0.113.10:443\"\n\
                  sni = \"whatsapp.net\"\npublic_key = \"x\"\nshort_id = \"00\"\n\
                  user_id = \"11111111-2222-3333-4444-555555555555\"\n";
    let file = TempFile::write("legacy-server", legacy);
    let output = bin()
        .args(["--check", "--config"])
        .arg(file.path())
        .output()
        .expect("spawn beam-client");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("[server]") && stderr.contains("v2_link"),
        "expected clear legacy rejection, got: {stderr}"
    );

    let missing = "[tun]\nname = \"beamtun0\"\nmtu = 1500\n";
    let file = TempFile::write("missing-v2-link", missing);
    let output = bin()
        .args(["--check", "--config"])
        .arg(file.path())
        .output()
        .expect("spawn beam-client");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("v2_link"),
        "expected missing v2_link rejection, got: {stderr}"
    );
}

#[test]
fn check_v2_config_missing_pin_is_rejected_without_leaking_link() {
    // Synthetic test identity; never real credentials.
    let key = "ERgfJi00O0JJUFdeZWxzeoGIj5adpKuyucDHztXc4-o";
    let link = format!("beam2://{key}@localhost:8443?sni=whatsapp.net&name=test");
    let raw = format!(
        "v2_link = \"{link}\"\n\n\
         [tun]\nname = \"beamtun0\"\naddress = \"172.19.0.1/30\"\nmtu = 1500\n\
         auto_route = true\nreject_quic = true\n\n\
         [dns]\nenabled = false\n\n\
         [log]\nlevel = \"info\"\n"
    );
    let file = TempFile::write("v2-missing-pin", &raw);

    let output = bin()
        .args(["--check", "--config"])
        .arg(file.path())
        .output()
        .expect("spawn beam-client");

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("pin"), "unexpected stderr: {stderr}");
    for secret in [link.as_str(), key, "beam2://"] {
        assert!(
            !stdout.contains(secret),
            "secret leaked in stdout: {stdout}"
        );
        assert!(
            !stderr.contains(secret),
            "secret leaked in stderr: {stderr}"
        );
    }
}

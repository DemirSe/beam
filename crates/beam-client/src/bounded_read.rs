//! Shared capped text-file reading for small local state/config files.

use std::io::{self, Read};
use std::path::Path;

/// Reads at most `max_bytes + 1` bytes from `path` so an oversized file
/// cannot exhaust memory. A file over the cap fails with `InvalidData` and
/// the static `too_large` label (never file content); a file at or under the
/// cap is then UTF-8-validated, with invalid UTF-8 also yielding
/// `InvalidData`. Size is judged before UTF-8 so oversize is never masked
/// by a boundary-split multibyte sequence. `NotFound` from opening the file
/// propagates unchanged.
pub(crate) fn read_bounded_text(
    path: &Path,
    max_bytes: u64,
    too_large: &str,
) -> io::Result<String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(io::Error::new(io::ErrorKind::InvalidData, too_large));
    }
    // Static message only: wrapping FromUtf8Error would embed every file
    // byte in the io error's Debug rendering, leaking config contents.
    String::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        )
    })
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::read_bounded_text;

    const CAP: u64 = 8;

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "beam-bounded-read-test-{}-{name}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
        ))
    }

    #[test]
    fn at_cap_and_below_load_over_cap_rejects_without_content() {
        let path = temp_path("cap");
        std::fs::write(&path, "x".repeat(CAP as usize)).expect("write at-cap file");
        assert_eq!(
            read_bounded_text(&path, CAP, "too large").expect("at-cap read"),
            "x".repeat(CAP as usize)
        );

        std::fs::write(&path, "x".repeat(CAP as usize + 1)).expect("write over-cap file");
        let error = read_bounded_text(&path, CAP, "too large").expect_err("over-cap must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "too large");
        assert!(!error.to_string().contains("xxxx"), "{error}");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn missing_file_preserves_not_found_and_invalid_utf8_is_invalid_data() {
        let path = temp_path("missing");
        let error = read_bounded_text(&path, CAP, "too large").expect_err("missing must fail");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);

        let mut secret = b"SECRETKEY".to_vec();
        secret.push(0xff);
        std::fs::write(&path, &secret).expect("write invalid utf8");
        let error =
            read_bounded_text(&path, CAP + 16, "too large").expect_err("invalid utf8 must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "stream did not contain valid UTF-8");
        let debug = format!("{error:?}");
        assert!(!debug.contains("SECRETKEY"), "{debug}");
        assert!(!debug.contains("83, 69, 67"), "{debug}");
        assert!(
            debug.contains("stream did not contain valid UTF-8"),
            "{debug}"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn over_cap_invalid_utf8_reports_the_oversize_label() {
        let path = temp_path("over-cap-invalid");
        std::fs::write(&path, vec![0xff; CAP as usize + 1]).expect("write over-cap invalid");
        let error = read_bounded_text(&path, CAP, "too large").expect_err("over-cap must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "too large");
        assert!(!format!("{error:?}").contains("255"), "{error:?}");

        let _ = std::fs::remove_file(&path);
    }
}

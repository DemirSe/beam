//! Shared capped text reading for small local config/state files.

use std::io::{self, Read};
use std::path::Path;

/// Reads at most `max_bytes + 1` bytes from `reader` so an oversized input
/// cannot exhaust memory. Input over the cap fails with `InvalidData` and
/// the caller-supplied `too_large` label exactly; input at or under the cap
/// is then UTF-8-validated, with invalid UTF-8 also yielding `InvalidData`.
///
/// Size is judged before UTF-8 so oversize is never masked by a
/// boundary-split multibyte sequence. Errors never contain input content:
/// the oversize error carries only `too_large`, and the UTF-8 error carries
/// only the static message below (wrapping `FromUtf8Error` would embed every
/// input byte in the error's `Debug` rendering).
pub fn read_bounded_text_from<R: Read>(
    reader: R,
    max_bytes: u64,
    too_large: &str,
) -> io::Result<String> {
    let mut bytes = Vec::new();
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(io::Error::new(io::ErrorKind::InvalidData, too_large));
    }
    // Static message only: wrapping FromUtf8Error would embed every input
    // byte in the io error's Debug rendering, leaking file contents.
    String::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        )
    })
}

/// Reads at most `max_bytes + 1` bytes from `path` so an oversized file
/// cannot exhaust memory. A file over the cap fails with `InvalidData` and
/// the caller-supplied `too_large` label exactly; a file at or under the cap
/// is then UTF-8-validated, with invalid UTF-8 also yielding `InvalidData`.
///
/// Size is judged before UTF-8 so oversize is never masked by a
/// boundary-split multibyte sequence. Errors never contain file content.
/// `NotFound` from opening the file propagates unchanged.
pub fn read_bounded_text(path: &Path, max_bytes: u64, too_large: &str) -> io::Result<String> {
    read_bounded_text_from(std::fs::File::open(path)?, max_bytes, too_large)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor};

    use super::{read_bounded_text, read_bounded_text_from};

    const CAP: u64 = 8;

    #[test]
    fn at_cap_and_below_load_over_cap_rejects_without_content() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("bounded.txt");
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
    }

    #[test]
    fn missing_file_preserves_not_found_and_invalid_utf8_is_invalid_data() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("missing.txt");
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
    }

    #[test]
    fn over_cap_invalid_utf8_reports_the_oversize_label() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("over-cap-invalid.txt");
        std::fs::write(&path, vec![0xff; CAP as usize + 1]).expect("write over-cap invalid");
        let error = read_bounded_text(&path, CAP, "too large").expect_err("over-cap must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "too large");
        assert!(!format!("{error:?}").contains("255"), "{error:?}");
    }

    #[test]
    fn cursor_empty_input_is_ok() {
        assert_eq!(
            read_bounded_text_from(Cursor::new(Vec::new()), CAP, "too large").expect("empty read"),
            ""
        );
    }

    #[test]
    fn cursor_at_and_over_cap() {
        assert_eq!(
            read_bounded_text_from(Cursor::new(vec![b'x'; CAP as usize]), CAP, "too large")
                .expect("at-cap read"),
            "x".repeat(CAP as usize)
        );

        let error =
            read_bounded_text_from(Cursor::new(vec![b'x'; CAP as usize + 1]), CAP, "too large")
                .expect_err("over-cap must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "too large");
    }
}

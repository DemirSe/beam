//! Shared capped text reading for small local config/state/payload inputs.

use std::io::{self, Read};
use std::path::Path;

/// Reads at most `max_bytes + 1` bytes from `reader` (the limit saturates
/// at `u64::MAX` for absurd caps, where the over-cap branch is unreachable;
/// in-tree callers pass 256 KiB) so an
/// oversized input cannot exhaust memory. Input over the cap fails with
/// `InvalidData` and the caller-supplied `too_large` label exactly; input
/// at or under the cap is then UTF-8-validated, with invalid UTF-8 also
/// yielding `InvalidData`.
///
/// Size is judged before UTF-8 so oversize is never masked by a
/// boundary-split multibyte sequence. Errors created here never contain
/// input content: the oversize error carries only `too_large` (reproduced
/// in `Display` and Debug-escaped in `Debug` — pass only static or numeric labels,
/// never content-derived text), and the UTF-8 error carries only the
/// static message below (wrapping `FromUtf8Error` would embed every input
/// byte in the error's `Debug` rendering). Errors returned by `reader`
/// itself propagate unchanged (`Interrupted` excepted: `read_to_end`
/// retries it); their content is the caller's responsibility.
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

/// File-opening wrapper; see [`read_bounded_text_from`]. `NotFound` from
/// opening the file propagates unchanged.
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

    #[test]
    fn cursor_invalid_utf8_is_static_invalid_data() {
        let error = read_bounded_text_from(Cursor::new(vec![0xff; CAP as usize]), CAP, "too large")
            .expect_err("invalid utf8 must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "stream did not contain valid UTF-8");
    }

    #[test]
    fn zero_cap_accepts_empty_and_rejects_one_byte() {
        assert_eq!(
            read_bounded_text_from(Cursor::new(Vec::new()), 0, "too large").expect("empty at 0"),
            ""
        );
        let error = read_bounded_text_from(Cursor::new(vec![b'x']), 0, "too large")
            .expect_err("one byte over zero cap");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "too large");
    }

    /// Reader that never reaches EOF and counts the bytes handed out, to
    /// prove the bound holds without `.take` being a no-op.
    struct InfiniteReader {
        produced: u64,
    }

    impl io::Read for InfiniteReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            for byte in buf.iter_mut() {
                *byte = b'x';
            }
            self.produced += buf.len() as u64;
            Ok(buf.len())
        }
    }

    #[test]
    fn infinite_reader_stops_at_cap_plus_one() {
        let mut reader = InfiniteReader { produced: 0 };
        let error = read_bounded_text_from(&mut reader, CAP, "too large")
            .expect_err("infinite reader must hit the cap");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "too large");
        assert_eq!(reader.produced, CAP + 1);
    }

    /// Reader that yields three bytes once, then fails mid-stream.
    struct FailAfter {
        sent: bool,
    }

    impl io::Read for FailAfter {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.sent {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "boom"));
            }
            self.sent = true;
            let n = buf.len().min(3);
            buf[..n].fill(b'x');
            Ok(n)
        }
    }

    #[test]
    fn max_cap_saturates_without_overflow() {
        assert_eq!(
            read_bounded_text_from(Cursor::new(Vec::new()), u64::MAX, "too large")
                .expect("empty at max cap"),
            ""
        );
        assert_eq!(
            read_bounded_text_from(Cursor::new(vec![b'x']), u64::MAX, "too large")
                .expect("one byte at max cap"),
            "x"
        );
    }

    /// Reader that fails with `Interrupted` twice, then serves "hello".
    struct FlakyReader {
        attempts: u8,
        served: bool,
    }

    impl io::Read for FlakyReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.attempts < 2 {
                self.attempts += 1;
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            if self.served || buf.is_empty() {
                return Ok(0);
            }
            self.served = true;
            let n = buf.len().min(5);
            buf[..n].copy_from_slice(&b"hello"[..n]);
            Ok(n)
        }
    }

    #[test]
    fn interrupted_reads_are_retried_by_read_to_end() {
        assert_eq!(
            read_bounded_text_from(
                FlakyReader {
                    attempts: 0,
                    served: false
                },
                CAP,
                "too large"
            )
            .expect("interrupted retries then succeeds"),
            "hello"
        );
    }

    #[test]
    fn mid_read_error_propagates_unchanged() {
        let error = read_bounded_text_from(FailAfter { sent: false }, CAP, "too large")
            .expect_err("mid-read failure must propagate");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(error.to_string(), "boom");
    }
}

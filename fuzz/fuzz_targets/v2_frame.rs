#![no_main]

use beam_core::v2::frame::{decode_frame, encode_frame, encode_frame_prefixed};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(frame) = decode_frame(data) else {
        return;
    };
    // A decoded frame must re-encode and decode again without panics; the
    // prefixed form also exercises stream framing on valid frames.
    let mut body = Vec::new();
    if encode_frame(&frame, &mut body).is_ok() {
        let _ = decode_frame(&body);
    }
    let mut wire = Vec::new();
    if encode_frame_prefixed(&frame, &mut wire).is_ok() {
        if let Some(prefixed_body) = wire.get(4..) {
            let _ = decode_frame(prefixed_body);
        }
    }
});

#![no_main]

use beam_core::resume::frame::{decode_frame, encode_frame};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((frame, _consumed)) = decode_frame(data) {
        let mut out = Vec::new();
        if encode_frame(&frame, &mut out).is_ok() {
            if let Ok((roundtripped, _)) = decode_frame(&out) {
                assert_eq!(roundtripped, frame);
            }
        }
    }
});

#![no_main]

use beam_core::v2::link::{MAX_LINK_LEN, parse};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Allow one byte over the limit so the bounded too-long rejection path is
    // reachable without converting arbitrarily large inputs to UTF-8.
    if data.len() > MAX_LINK_LEN + 1 {
        return;
    }
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    match parse(input) {
        Ok(link) => {
            // Exercise the key-redacting Debug renderer and canonical
            // formatter without echoing the link or key.
            let _ = format!("{link:?}");
            if let Ok(rendered) = link.to_link_string() {
                let _ = parse(&rendered);
            }
        }
        Err(error) => {
            let _ = format!("{error}");
        }
    }
});

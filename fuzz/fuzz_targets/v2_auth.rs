#![no_main]

use std::sync::LazyLock;

use beam_core::v2::auth::{IdentityStore, ReplayCache, UserIdentity};
use beam_core::v2::frame::{Frame, decode_frame};
use beam_core::v2::{AUTH_KEY_LEN, NONCE_LEN, REPLAY_WINDOW_SECS};
use libfuzzer_sys::fuzz_target;

/// Synthetic test-only identity reused across iterations (never a real
/// credential). The pattern key is non-weak and bounded to this fuzz target.
static STORE: LazyLock<IdentityStore> = LazyLock::new(|| {
    let mut key = [0u8; AUTH_KEY_LEN];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(7).wrapping_add(3);
    }
    IdentityStore::from_identities(vec![UserIdentity {
        name: "fuzz".to_owned(),
        key: key.into(),
    }])
    .expect("fixed fuzz identity is valid")
});

const NOW_SECS: u64 = 1_700_000_000;
const MAX_REPLAY_ENTRIES: usize = 16;

fuzz_target!(|data: &[u8]| {
    let Ok(Frame::AuthHello {
        version,
        channel,
        timestamp_secs,
        nonce,
        mac,
    }) = decode_frame(data)
    else {
        return;
    };
    let nonce: &[u8; NONCE_LEN] = &nonce;
    let replay = ReplayCache::new(REPLAY_WINDOW_SECS, MAX_REPLAY_ENTRIES);
    // Verify with the timestamp as "now" so MAC matching is always reached,
    // and again at a fixed clock so timestamp-window rejection is covered.
    let _ = STORE.verify_hello(
        &replay,
        timestamp_secs,
        version,
        channel as u8,
        timestamp_secs,
        nonce,
        &mac,
    );
    let _ = STORE.verify_hello(
        &replay,
        NOW_SECS,
        version,
        channel as u8,
        timestamp_secs,
        nonce,
        &mac,
    );
});

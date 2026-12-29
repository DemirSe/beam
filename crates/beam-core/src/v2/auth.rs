//! Beam v2 authenticated handshake.
//!
//! Each configured identity pairs a display name with a symmetric 32-byte
//! pre-shared key. A handshake carries an HMAC-SHA256 tag over the protocol
//! version, channel tag, Unix timestamp, and random nonce. Authentication
//! checks every configured identity in constant time without stopping at the
//! first match, and accepted nonces are retained in a bounded replay cache.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aws_lc_rs::hmac;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::v2::{AUTH_KEY_LEN, MAX_NAME_LEN, MAX_USERS, NONCE_LEN, PROTOCOL_VERSION, TAG_LEN};

const AUTH_CONTEXT: &[u8] = b"beam-v2-auth";
const AUTH_CONTEXT_LEN: usize = AUTH_CONTEXT.len();
const VERSION_OFFSET: usize = AUTH_CONTEXT_LEN;
const CHANNEL_TAG_OFFSET: usize = VERSION_OFFSET + 1;
const TIMESTAMP_OFFSET: usize = CHANNEL_TAG_OFFSET + 1;
const TIMESTAMP_LEN: usize = 8;
const NONCE_OFFSET: usize = TIMESTAMP_OFFSET + TIMESTAMP_LEN;
const AUTH_MESSAGE_LEN: usize = NONCE_OFFSET + NONCE_LEN;

/// Minimum interval between warn logs for full-cache rejections.
const REPLAY_FULL_WARN_INTERVAL: Duration = Duration::from_secs(10);

/// A configured Beam v2 client identity.
///
/// The pre-shared key is held in [`Zeroizing`] memory and never shown by the
/// [`fmt::Debug`] implementation.
pub struct UserIdentity {
    /// Unique human-readable identity label.
    pub name: String,
    /// Pre-shared authentication key for this identity.
    pub key: Zeroizing<[u8; AUTH_KEY_LEN]>,
}

impl fmt::Debug for UserIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UserIdentity")
            .field("name", &self.name)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// Errors returned when validating an [`IdentityStore`] configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthConfigError {
    /// No identities were configured.
    #[error("at least one identity must be configured")]
    NoIdentities,

    /// More than [`MAX_USERS`] identities were configured.
    #[error("too many identities configured (maximum {max})")]
    TooManyIdentities {
        /// Maximum number of identities accepted by the store.
        max: usize,
    },

    /// An identity name was empty.
    #[error("identity name must not be empty")]
    EmptyName,

    /// An identity name exceeded [`MAX_NAME_LEN`] bytes.
    #[error("identity name exceeds maximum length of {max} bytes")]
    NameTooLong {
        /// Maximum UTF-8 byte length of an identity name.
        max: usize,
    },

    /// An identity name contained a control character.
    #[error("identity name must not contain control characters")]
    ControlCharacterInName,

    /// Two identities used the same name.
    #[error("duplicate identity name")]
    DuplicateName,

    /// Two identities used the same authentication key.
    #[error("duplicate identity key")]
    DuplicateKey,

    /// An authentication key was all-zero or used one repeated byte.
    #[error("identity key must not be all-zero or all-same-byte")]
    WeakKey,

    /// The system random source failed while generating a key.
    #[error("system random source failed")]
    Entropy,
}

/// Result of authenticating a Beam v2 handshake hello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthResult {
    /// The handshake was authenticated with the expected protocol version.
    Accepted {
        /// Name of the identity whose key produced the valid MAC.
        user_name: String,
    },
    /// The MAC was valid for an identity, but the sender used the wrong version.
    VersionMismatch {
        /// Protocol version the server expects.
        expected: u8,
        /// Protocol version carried by the sender.
        got: u8,
    },
    /// Authentication failed, the timestamp was outside the window, or the
    /// nonce was replayed.
    Reject,
}

/// Validated collection of Beam v2 client identities.
pub struct IdentityStore {
    identities: Vec<UserIdentity>,
    hmac_keys: Vec<hmac::Key>,
}

impl fmt::Debug for IdentityStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdentityStore")
            .field("identities", &self.identities)
            .finish()
    }
}

impl IdentityStore {
    /// Validates and stores a bounded, non-empty set of identities.
    ///
    /// Rejects empty stores, more than [`MAX_USERS`] identities, invalid or
    /// duplicate names, duplicate keys, and weak keys made of a single
    /// repeated byte (including all-zero keys).
    pub fn from_identities(identities: Vec<UserIdentity>) -> Result<Self, AuthConfigError> {
        if identities.is_empty() {
            return Err(AuthConfigError::NoIdentities);
        }
        if identities.len() > MAX_USERS {
            return Err(AuthConfigError::TooManyIdentities { max: MAX_USERS });
        }

        let mut hmac_keys = Vec::with_capacity(identities.len());
        {
            let mut names = HashSet::with_capacity(identities.len());
            for (index, identity) in identities.iter().enumerate() {
                validate_name(&identity.name)?;
                if !names.insert(identity.name.as_str()) {
                    return Err(AuthConfigError::DuplicateName);
                }
                if is_weak_key(&identity.key) {
                    return Err(AuthConfigError::WeakKey);
                }
                for earlier in &identities[..index] {
                    if bool::from(identity.key[..].ct_eq(&earlier.key[..])) {
                        return Err(AuthConfigError::DuplicateKey);
                    }
                }
                hmac_keys.push(hmac::Key::new(hmac::HMAC_SHA256, &identity.key[..]));
            }
        }

        Ok(Self {
            identities,
            hmac_keys,
        })
    }

    /// Authenticates a handshake hello against every configured identity.
    ///
    /// The timestamp is checked first against the replay cache's window.
    /// When `version == PROTOCOL_VERSION`, every identity is checked against
    /// that version without early exit and the nonce is recorded on match.
    /// When `version != PROTOCOL_VERSION`, every identity is checked against
    /// the sender's `version` so only a valid key can receive `VersionMismatch`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_hello(
        &self,
        replay: &ReplayCache,
        now_secs: u64,
        version: u8,
        channel_tag: u8,
        timestamp_secs: u64,
        nonce: &[u8; NONCE_LEN],
        mac: &[u8; TAG_LEN],
    ) -> AuthResult {
        if !timestamp_in_window(timestamp_secs, now_secs, replay.window_secs()) {
            return AuthResult::Reject;
        }

        if version == PROTOCOL_VERSION {
            let expected_message =
                build_auth_message(PROTOCOL_VERSION, channel_tag, timestamp_secs, nonce);
            if let Some(user_name) = self.match_identities(&expected_message, mac) {
                if replay.check_and_record(nonce, now_secs) {
                    return AuthResult::Accepted {
                        user_name: user_name.to_owned(),
                    };
                }
                return AuthResult::Reject;
            }
            return AuthResult::Reject;
        }

        let sender_message = build_auth_message(version, channel_tag, timestamp_secs, nonce);
        if self.match_identities(&sender_message, mac).is_some() {
            return AuthResult::VersionMismatch {
                expected: PROTOCOL_VERSION,
                got: version,
            };
        }

        AuthResult::Reject
    }

    fn match_identities(
        &self,
        message: &[u8; AUTH_MESSAGE_LEN],
        mac: &[u8; TAG_LEN],
    ) -> Option<&str> {
        let mut matched = Choice::from(0u8);
        let mut matched_index = 0usize;

        for (index, hmac_key) in self.hmac_keys.iter().enumerate() {
            let tag = hmac::sign(hmac_key, message);
            let candidate = <[u8; TAG_LEN]>::try_from(tag.as_ref()).unwrap_or([0u8; TAG_LEN]);
            let equal = candidate[..].ct_eq(&mac[..]);
            let mask = 0usize.wrapping_sub(usize::from(equal.unwrap_u8()));
            matched_index = (matched_index & !mask) | (index & mask);
            matched |= equal;
        }

        if bool::from(matched) {
            self.identities
                .get(matched_index)
                .map(|identity| identity.name.as_str())
        } else {
            None
        }
    }
}

/// Authenticates a Beam v2 handshake hello against `store`.
///
/// Convenience wrapper around [`IdentityStore::verify_hello`].
#[allow(clippy::too_many_arguments)]
pub fn verify_hello(
    store: &IdentityStore,
    replay: &ReplayCache,
    now_secs: u64,
    version: u8,
    channel_tag: u8,
    timestamp_secs: u64,
    nonce: &[u8; NONCE_LEN],
    mac: &[u8; TAG_LEN],
) -> AuthResult {
    store.verify_hello(
        replay,
        now_secs,
        version,
        channel_tag,
        timestamp_secs,
        nonce,
        mac,
    )
}

/// Computes the Beam v2 HMAC-SHA256 authentication tag for a handshake hello.
///
/// The MAC input is `b"beam-v2-auth" || version || channel_tag ||
/// timestamp_secs.to_be_bytes() || nonce`.
pub fn compute_auth_mac(
    key: &[u8; AUTH_KEY_LEN],
    version: u8,
    channel_tag: u8,
    timestamp_secs: u64,
    nonce: &[u8; NONCE_LEN],
) -> [u8; TAG_LEN] {
    let message = build_auth_message(version, channel_tag, timestamp_secs, nonce);
    sign_auth_message(key, &message)
}

fn validate_name(name: &str) -> Result<(), AuthConfigError> {
    if name.is_empty() {
        return Err(AuthConfigError::EmptyName);
    }
    if name.len() > MAX_NAME_LEN {
        return Err(AuthConfigError::NameTooLong { max: MAX_NAME_LEN });
    }
    if name.chars().any(char::is_control) {
        return Err(AuthConfigError::ControlCharacterInName);
    }
    Ok(())
}

fn is_weak_key(key: &[u8; AUTH_KEY_LEN]) -> bool {
    let first = key[0];
    let mut all_same = Choice::from(1u8);
    for byte in &key[1..] {
        all_same &= byte.ct_eq(&first);
    }
    // All-zero keys are a special case of all-identical bytes.
    bool::from(all_same)
}

fn timestamp_in_window(timestamp_secs: u64, now_secs: u64, window_secs: u64) -> bool {
    timestamp_secs.saturating_sub(now_secs) <= window_secs
        && now_secs.saturating_sub(timestamp_secs) <= window_secs
}

fn build_auth_message(
    version: u8,
    channel_tag: u8,
    timestamp_secs: u64,
    nonce: &[u8; NONCE_LEN],
) -> [u8; AUTH_MESSAGE_LEN] {
    let mut message = [0u8; AUTH_MESSAGE_LEN];
    message[..AUTH_CONTEXT_LEN].copy_from_slice(AUTH_CONTEXT);
    message[VERSION_OFFSET] = version;
    message[CHANNEL_TAG_OFFSET] = channel_tag;
    message[TIMESTAMP_OFFSET..NONCE_OFFSET].copy_from_slice(&timestamp_secs.to_be_bytes());
    message[NONCE_OFFSET..].copy_from_slice(nonce);
    message
}

fn sign_auth_message(key: &[u8; AUTH_KEY_LEN], message: &[u8; AUTH_MESSAGE_LEN]) -> [u8; TAG_LEN] {
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &key[..]);
    let tag = hmac::sign(&hmac_key, message);
    <[u8; TAG_LEN]>::try_from(tag.as_ref()).unwrap_or([0u8; TAG_LEN])
}

/// Point-in-time snapshot of replay cache bounds and outcome counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplayCacheStats {
    /// Configured maximum number of retained nonces.
    pub capacity: usize,
    /// Current number of retained nonce entries.
    pub entries: usize,
    /// Nonces accepted and recorded as fresh.
    pub accepted: u64,
    /// Fresh nonces rejected because the cache was full.
    pub full: u64,
    /// Nonces rejected because they were already present.
    pub rejected: u64,
}

/// Bounded replay cache for authenticated handshake nonces.
pub struct ReplayCache {
    state: Mutex<ReplayState>,
    window_secs: u64,
    max_entries: usize,
    accepted: AtomicU64,
    full: AtomicU64,
    rejected: AtomicU64,
    full_log: Mutex<FullRejectionLog>,
}

/// Bounded-interval rate limiter for full-rejection warn logs.
#[derive(Default)]
struct FullRejectionLog {
    last_warn: Option<Instant>,
    suppressed: u64,
}

impl FullRejectionLog {
    /// Returns `Some(suppressed_count)` when a warning is due.
    fn record(&mut self, now: Instant, interval: Duration) -> Option<u64> {
        let due = self
            .last_warn
            .is_none_or(|last| now.saturating_duration_since(last) >= interval);
        if due {
            self.last_warn = Some(now);
            Some(std::mem::take(&mut self.suppressed))
        } else {
            self.suppressed = self.suppressed.saturating_add(1);
            None
        }
    }
}

struct ReplayState {
    entries: HashMap<[u8; NONCE_LEN], u64>,
    order: VecDeque<([u8; NONCE_LEN], u64)>,
}

enum ReplayRecord {
    Accepted,
    Duplicate,
    Full,
}

impl fmt::Debug for ReplayCache {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stats = self.stats();
        formatter
            .debug_struct("ReplayCache")
            .field("window_secs", &self.window_secs)
            .field("max_entries", &self.max_entries)
            .field("entries", &stats.entries)
            .field("accepted", &stats.accepted)
            .field("full", &stats.full)
            .field("rejected", &stats.rejected)
            .finish()
    }
}

impl ReplayCache {
    /// Creates a replay cache retaining nonces for twice `window_secs` up to
    /// `max_entries` concurrent entries so timestamps skewed forward by up to
    /// one window cannot replay after eviction.
    pub fn new(window_secs: u64, max_entries: usize) -> Self {
        Self {
            state: Mutex::new(ReplayState {
                entries: HashMap::new(),
                order: VecDeque::new(),
            }),
            window_secs,
            max_entries,
            accepted: AtomicU64::new(0),
            full: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            full_log: Mutex::new(FullRejectionLog::default()),
        }
    }

    /// Returns the replay and handshake timestamp window in seconds.
    pub fn window_secs(&self) -> u64 {
        self.window_secs
    }

    /// Returns the configured maximum number of retained nonces.
    pub fn capacity(&self) -> usize {
        self.max_entries
    }

    /// Returns the number of retained nonces.
    pub fn entries(&self) -> usize {
        match self.state.lock() {
            Ok(guard) => guard.entries.len(),
            Err(poisoned) => poisoned.into_inner().entries.len(),
        }
    }

    /// Returns the number of accepted nonces.
    pub fn accepted(&self) -> u64 {
        self.accepted.load(Ordering::Relaxed)
    }

    /// Returns the number of rejections caused by a full cache.
    pub fn full(&self) -> u64 {
        self.full.load(Ordering::Relaxed)
    }

    /// Returns the number of duplicate nonce rejections.
    pub fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    /// Returns a snapshot of bounds and outcome counters.
    pub fn stats(&self) -> ReplayCacheStats {
        ReplayCacheStats {
            capacity: self.max_entries,
            entries: self.entries(),
            accepted: self.accepted(),
            full: self.full(),
            rejected: self.rejected(),
        }
    }

    /// Records `nonce` if it is fresh.
    ///
    /// Returns `true` when the nonce was fresh and has been recorded, or
    /// `false` when it is a duplicate/replay or the cache remains full after
    /// expiring entries older than twice the configured window.
    pub fn check_and_record(&self, nonce: &[u8; NONCE_LEN], now_secs: u64) -> bool {
        if self.max_entries == 0 {
            self.record_full_rejection(Instant::now());
            return false;
        }
        let mut state = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        match state.check_and_record(nonce, now_secs, self.window_secs, self.max_entries) {
            ReplayRecord::Accepted => {
                self.accepted.fetch_add(1, Ordering::Relaxed);
                true
            }
            ReplayRecord::Duplicate => {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                false
            }
            ReplayRecord::Full => {
                self.record_full_rejection(Instant::now());
                false
            }
        }
    }

    /// Counts one full-cache rejection and emits a rate-limited warning with
    /// counters only.
    fn record_full_rejection(&self, now: Instant) -> Option<u64> {
        let full_rejections = self.full.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        let warned = {
            let mut log = match self.full_log.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            log.record(now, REPLAY_FULL_WARN_INTERVAL)
        };
        if let Some(suppressed) = warned {
            tracing::warn!(
                full_rejections,
                suppressed_full_rejections = suppressed,
                interval_secs = REPLAY_FULL_WARN_INTERVAL.as_secs(),
                "replay cache full; rejecting fresh handshake nonces"
            );
        }
        warned
    }
}

impl ReplayState {
    fn expire(&mut self, now_secs: u64, retention_secs: u64) {
        while let Some((nonce, seen_secs)) = self.order.front().copied() {
            if now_secs.saturating_sub(seen_secs) <= retention_secs {
                break;
            }
            self.order.pop_front();
            if let std::collections::hash_map::Entry::Occupied(entry) = self.entries.entry(nonce)
                && *entry.get() == seen_secs
            {
                entry.remove();
            }
        }
    }

    fn check_and_record(
        &mut self,
        nonce: &[u8; NONCE_LEN],
        now_secs: u64,
        window_secs: u64,
        max_entries: usize,
    ) -> ReplayRecord {
        self.expire(now_secs, window_secs.saturating_mul(2));
        if self.entries.contains_key(nonce) {
            return ReplayRecord::Duplicate;
        }
        if self.entries.len() >= max_entries {
            return ReplayRecord::Full;
        }
        self.entries.insert(*nonce, now_secs);
        self.order.push_back((*nonce, now_secs));
        ReplayRecord::Accepted
    }
}

/// Generates a random non-weak 32-byte Beam v2 pre-shared key.
///
/// Retries if the RNG ever yields a single-repeated-byte key (bounded to 4
/// attempts), and stores the result in [`Zeroizing`] memory.
pub fn generate_key() -> Result<Zeroizing<[u8; AUTH_KEY_LEN]>, AuthConfigError> {
    let mut key = Zeroizing::new([0u8; AUTH_KEY_LEN]);
    for _ in 0..4 {
        aws_lc_rs::rand::fill(key.as_mut_slice()).map_err(|_| AuthConfigError::Entropy)?;
        if !is_weak_key(&key) {
            return Ok(key);
        }
    }
    Err(AuthConfigError::WeakKey)
}

/// Encodes a Beam v2 pre-shared key as unpadded URL-safe base64.
pub fn encode_key_base64url(key: &[u8; AUTH_KEY_LEN]) -> Zeroizing<String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    Zeroizing::new(URL_SAFE_NO_PAD.encode(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_000;
    const CHANNEL: u8 = 1;

    fn test_key(seed: u8) -> [u8; AUTH_KEY_LEN] {
        let mut key = [0u8; AUTH_KEY_LEN];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = seed.wrapping_add((index as u8).wrapping_mul(7));
        }
        key
    }

    fn user(name: &str, seed: u8) -> UserIdentity {
        UserIdentity {
            name: name.to_owned(),
            key: Zeroizing::new(test_key(seed)),
        }
    }

    fn store_for(identities: Vec<UserIdentity>) -> IdentityStore {
        IdentityStore::from_identities(identities)
            .unwrap_or_else(|error| panic!("test identities must be valid: {error}"))
    }

    fn nonce(value: u8) -> [u8; NONCE_LEN] {
        [value; NONCE_LEN]
    }

    fn mac_for(
        key: &[u8; AUTH_KEY_LEN],
        version: u8,
        timestamp_secs: u64,
        nonce: &[u8; NONCE_LEN],
    ) -> [u8; TAG_LEN] {
        compute_auth_mac(key, version, CHANNEL, timestamp_secs, nonce)
    }

    #[test]
    fn compute_auth_mac_matches_known_vector() {
        let key: [u8; AUTH_KEY_LEN] = std::array::from_fn(|index| index as u8);
        let nonce = [0xA5; NONCE_LEN];
        let mac = compute_auth_mac(&key, 2, 1, 1_700_000_000, &nonce);
        assert_eq!(
            hex::encode(mac),
            "1de671c68a10b5674bbc0905645fc8e020a035d9e338f6813f337954dcff0aed"
        );
    }

    #[test]
    fn multi_identity_accepts_each_configured_user() {
        let alice_key = test_key(0x11);
        let bob_key = test_key(0x22);
        let carol_key = test_key(0x33);
        let store = store_for(vec![
            user("alice", 0x11),
            user("bob", 0x22),
            user("carol", 0x33),
        ]);
        let replay = ReplayCache::new(60, 16);

        for (name, key, nonce_byte) in [
            ("alice", alice_key, 1u8),
            ("bob", bob_key, 2u8),
            ("carol", carol_key, 3u8),
        ] {
            let nonce = nonce(nonce_byte);
            let mac = mac_for(&key, PROTOCOL_VERSION, NOW, &nonce);
            assert_eq!(
                store.verify_hello(&replay, NOW, PROTOCOL_VERSION, CHANNEL, NOW, &nonce, &mac),
                AuthResult::Accepted {
                    user_name: name.to_owned(),
                }
            );
        }
    }

    #[test]
    fn free_verify_helper_accepts_valid_hello() {
        let store = store_for(vec![user("alice", 0x11), user("bob", 0x22)]);
        let replay = ReplayCache::new(60, 16);
        let nonce = nonce(4);
        let mac = mac_for(&test_key(0x22), PROTOCOL_VERSION, NOW, &nonce);
        assert_eq!(
            verify_hello(
                &store,
                &replay,
                NOW,
                PROTOCOL_VERSION,
                CHANNEL,
                NOW,
                &nonce,
                &mac,
            ),
            AuthResult::Accepted {
                user_name: "bob".to_owned(),
            }
        );
    }

    #[test]
    fn wrong_key_is_rejected_without_consuming_nonce() {
        let store = store_for(vec![user("alice", 0x11), user("bob", 0x22)]);
        let replay = ReplayCache::new(60, 16);
        let nonce = nonce(9);
        let wrong_mac = mac_for(&test_key(0x99), PROTOCOL_VERSION, NOW, &nonce);
        assert_eq!(
            store.verify_hello(
                &replay,
                NOW,
                PROTOCOL_VERSION,
                CHANNEL,
                NOW,
                &nonce,
                &wrong_mac
            ),
            AuthResult::Reject
        );

        let good_mac = mac_for(&test_key(0x11), PROTOCOL_VERSION, NOW, &nonce);
        assert_eq!(
            store.verify_hello(
                &replay,
                NOW,
                PROTOCOL_VERSION,
                CHANNEL,
                NOW,
                &nonce,
                &good_mac
            ),
            AuthResult::Accepted {
                user_name: "alice".to_owned(),
            }
        );
    }

    #[test]
    fn revoked_user_is_rejected() {
        let active = store_for(vec![user("alice", 0x11), user("bob", 0x22)]);
        let revoked = store_for(vec![user("alice", 0x11)]);
        let bob_key = test_key(0x22);

        let before_nonce = nonce(10);
        let before_mac = mac_for(&bob_key, PROTOCOL_VERSION, NOW, &before_nonce);
        assert_eq!(
            active.verify_hello(
                &ReplayCache::new(60, 16),
                NOW,
                PROTOCOL_VERSION,
                CHANNEL,
                NOW,
                &before_nonce,
                &before_mac,
            ),
            AuthResult::Accepted {
                user_name: "bob".to_owned(),
            }
        );

        let after_nonce = nonce(11);
        let after_mac = mac_for(&bob_key, PROTOCOL_VERSION, NOW, &after_nonce);
        assert_eq!(
            revoked.verify_hello(
                &ReplayCache::new(60, 16),
                NOW,
                PROTOCOL_VERSION,
                CHANNEL,
                NOW,
                &after_nonce,
                &after_mac,
            ),
            AuthResult::Reject
        );
    }

    #[test]
    fn replay_is_rejected() {
        let store = store_for(vec![user("alice", 0x11)]);
        let replay = ReplayCache::new(60, 16);
        let nonce = nonce(12);
        let mac = mac_for(&test_key(0x11), PROTOCOL_VERSION, NOW, &nonce);

        assert_eq!(
            store.verify_hello(&replay, NOW, PROTOCOL_VERSION, CHANNEL, NOW, &nonce, &mac),
            AuthResult::Accepted {
                user_name: "alice".to_owned(),
            }
        );
        assert_eq!(
            store.verify_hello(&replay, NOW, PROTOCOL_VERSION, CHANNEL, NOW, &nonce, &mac),
            AuthResult::Reject
        );
    }

    #[test]
    fn expired_and_future_timestamps_are_rejected() {
        let store = store_for(vec![user("alice", 0x11)]);
        let replay = ReplayCache::new(60, 16);
        let key = test_key(0x11);

        for (nonce_byte, timestamp_secs) in [
            (20u8, NOW - 61),
            (21u8, NOW + 61),
            (22u8, u64::MAX),
            (23u8, 0),
        ] {
            let nonce = nonce(nonce_byte);
            let mac = mac_for(&key, PROTOCOL_VERSION, timestamp_secs, &nonce);
            assert_eq!(
                store.verify_hello(
                    &replay,
                    NOW,
                    PROTOCOL_VERSION,
                    CHANNEL,
                    timestamp_secs,
                    &nonce,
                    &mac,
                ),
                AuthResult::Reject
            );
        }

        for (nonce_byte, timestamp_secs) in [(24u8, NOW - 60), (25u8, NOW + 60)] {
            let nonce = nonce(nonce_byte);
            let mac = mac_for(&key, PROTOCOL_VERSION, timestamp_secs, &nonce);
            assert_eq!(
                store.verify_hello(
                    &replay,
                    NOW,
                    PROTOCOL_VERSION,
                    CHANNEL,
                    timestamp_secs,
                    &nonce,
                    &mac,
                ),
                AuthResult::Accepted {
                    user_name: "alice".to_owned(),
                }
            );
        }
    }

    #[test]
    fn valid_key_wrong_version_returns_version_mismatch() {
        let store = store_for(vec![user("alice", 0x11), user("bob", 0x22)]);
        let replay = ReplayCache::new(60, 16);
        let wrong_version = PROTOCOL_VERSION.wrapping_add(1);

        for (seed, nonce_byte) in [(0x11u8, 30u8), (0x22u8, 31u8)] {
            let nonce = nonce(nonce_byte);
            let mac = mac_for(&test_key(seed), wrong_version, NOW, &nonce);
            assert_eq!(
                store.verify_hello(&replay, NOW, wrong_version, CHANNEL, NOW, &nonce, &mac,),
                AuthResult::VersionMismatch {
                    expected: PROTOCOL_VERSION,
                    got: wrong_version,
                }
            );
        }

        let nonce = nonce(32);
        let wrong_mac = mac_for(&test_key(0x11), wrong_version, NOW, &nonce);
        assert_eq!(
            store.verify_hello(
                &replay,
                NOW,
                wrong_version,
                CHANNEL,
                NOW,
                &nonce,
                &wrong_mac,
            ),
            AuthResult::VersionMismatch {
                expected: PROTOCOL_VERSION,
                got: wrong_version,
            }
        );
        let right_mac = mac_for(&test_key(0x11), PROTOCOL_VERSION, NOW, &nonce);
        assert_eq!(
            store.verify_hello(
                &replay,
                NOW,
                PROTOCOL_VERSION,
                CHANNEL,
                NOW,
                &nonce,
                &right_mac
            ),
            AuthResult::Accepted {
                user_name: "alice".to_owned(),
            }
        );
    }

    #[test]
    fn invalid_key_wrong_version_returns_reject() {
        let store = store_for(vec![user("alice", 0x11)]);
        let replay = ReplayCache::new(60, 16);
        let wrong_version = PROTOCOL_VERSION.wrapping_add(1);
        let nonce = nonce(33);
        let mac = mac_for(&test_key(0x99), wrong_version, NOW, &nonce);
        assert_eq!(
            store.verify_hello(&replay, NOW, wrong_version, CHANNEL, NOW, &nonce, &mac,),
            AuthResult::Reject
        );
    }

    #[test]
    fn timestamp_is_checked_before_version_mismatch() {
        let store = store_for(vec![user("alice", 0x11)]);
        let replay = ReplayCache::new(60, 16);
        let wrong_version = PROTOCOL_VERSION.wrapping_add(1);
        let timestamp_secs = NOW - 61;
        let nonce = nonce(34);
        let mac = mac_for(&test_key(0x11), wrong_version, timestamp_secs, &nonce);
        assert_eq!(
            store.verify_hello(
                &replay,
                NOW,
                wrong_version,
                CHANNEL,
                timestamp_secs,
                &nonce,
                &mac,
            ),
            AuthResult::Reject
        );
    }

    #[test]
    fn secrets_are_redacted_in_debug_output() {
        let key = test_key(0x44);
        let identity = UserIdentity {
            name: "alice".to_owned(),
            key: Zeroizing::new(key),
        };
        let identity_debug = format!("{identity:?}");
        assert!(identity_debug.contains("alice"));
        assert!(identity_debug.contains(r#"key: "<redacted>""#));
        assert!(!identity_debug.contains(&hex::encode(key)));
        assert!(!identity_debug.contains(&format!("{key:?}")));

        let store = store_for(vec![identity]);
        let store_debug = format!("{store:?}");
        assert!(store_debug.contains(r#"key: "<redacted>""#));
        assert!(!store_debug.contains(&hex::encode(key)));
        assert!(!store_debug.contains(&format!("{key:?}")));

        let replay = ReplayCache::new(60, 4);
        let cached_nonce = nonce(1);
        assert!(replay.check_and_record(&cached_nonce, NOW));
        let replay_debug = format!("{replay:?}");
        assert!(!replay_debug.contains(&format!("{cached_nonce:?}")));
    }

    #[test]
    fn config_validation_rejects_invalid_identity_sets() {
        assert_eq!(
            IdentityStore::from_identities(Vec::new()).err(),
            Some(AuthConfigError::NoIdentities)
        );

        let too_many: Vec<UserIdentity> = (0..=MAX_USERS)
            .map(|index| user(&format!("user-{index}"), index as u8))
            .collect();
        assert_eq!(
            IdentityStore::from_identities(too_many).err(),
            Some(AuthConfigError::TooManyIdentities { max: MAX_USERS })
        );

        assert_eq!(
            IdentityStore::from_identities(vec![user("", 0x11)]).err(),
            Some(AuthConfigError::EmptyName)
        );

        let long_name = "a".repeat(MAX_NAME_LEN + 1);
        assert_eq!(
            IdentityStore::from_identities(vec![user(&long_name, 0x11)]).err(),
            Some(AuthConfigError::NameTooLong { max: MAX_NAME_LEN })
        );

        for name in ["bad\nname", "bad\tname", "bad\rname", "bad\0name", "\u{7f}"] {
            assert_eq!(
                IdentityStore::from_identities(vec![user(name, 0x11)]).err(),
                Some(AuthConfigError::ControlCharacterInName)
            );
        }

        assert_eq!(
            IdentityStore::from_identities(vec![user("alice", 0x11), user("alice", 0x22)]).err(),
            Some(AuthConfigError::DuplicateName)
        );

        assert_eq!(
            IdentityStore::from_identities(vec![user("alice", 0x11), user("bob", 0x11)]).err(),
            Some(AuthConfigError::DuplicateKey)
        );

        let all_zero = UserIdentity {
            name: "zero".to_owned(),
            key: Zeroizing::new([0u8; AUTH_KEY_LEN]),
        };
        assert_eq!(
            IdentityStore::from_identities(vec![all_zero]).err(),
            Some(AuthConfigError::WeakKey)
        );

        let all_same = UserIdentity {
            name: "same".to_owned(),
            key: Zeroizing::new([0x5A; AUTH_KEY_LEN]),
        };
        assert_eq!(
            IdentityStore::from_identities(vec![all_same]).err(),
            Some(AuthConfigError::WeakKey)
        );
    }

    #[test]
    fn config_validation_accepts_boundary_sizes() {
        let max_name = "a".repeat(MAX_NAME_LEN);
        let single = IdentityStore::from_identities(vec![user(&max_name, 0x11)]);
        assert!(single.is_ok());

        let max_users: Vec<UserIdentity> = (0..MAX_USERS)
            .map(|index| user(&format!("user-{index}"), index as u8))
            .collect();
        let store = IdentityStore::from_identities(max_users);
        assert!(store.is_ok());
    }

    #[test]
    fn replay_cache_enforces_bounds_and_expiry() {
        let cache = ReplayCache::new(60, 2);
        assert_eq!(cache.window_secs(), 60);

        let first = nonce(0x41);
        let second = nonce(0x42);
        let third = nonce(0x43);

        assert!(cache.check_and_record(&first, 100));
        assert!(!cache.check_and_record(&first, 100));
        assert!(cache.check_and_record(&second, 100));
        assert!(!cache.check_and_record(&third, 100));
        assert!(!cache.check_and_record(&first, 160));
        assert!(!cache.check_and_record(&third, 220));
        assert!(cache.check_and_record(&third, 221));
        assert!(cache.check_and_record(&first, 221));
        assert!(!cache.check_and_record(&third, 221));

        let zero_capacity = ReplayCache::new(60, 0);
        assert!(!zero_capacity.check_and_record(&nonce(0x44), 100));

        let zero_window = ReplayCache::new(0, 4);
        let instant = nonce(0x55);
        assert!(zero_window.check_and_record(&instant, 100));
        assert!(!zero_window.check_and_record(&instant, 100));
        assert!(zero_window.check_and_record(&instant, 101));
    }

    #[test]
    fn replay_cache_stats_count_duplicates_and_full_rejections() {
        let cache = ReplayCache::new(60, 2);
        assert_eq!(cache.capacity(), 2);
        assert_eq!(
            cache.stats(),
            ReplayCacheStats {
                capacity: 2,
                entries: 0,
                accepted: 0,
                full: 0,
                rejected: 0,
            }
        );

        let first = nonce(0xA1);
        let second = nonce(0xA2);
        let third = nonce(0xA3);
        assert!(cache.check_and_record(&first, 100));
        assert!(cache.check_and_record(&second, 100));
        assert!(!cache.check_and_record(&first, 100));
        assert!(!cache.check_and_record(&third, 100));
        let stats = cache.stats();
        assert_eq!(stats.entries, 2);
        assert_eq!(stats.accepted, 2);
        assert_eq!(stats.rejected, 1);
        assert_eq!(stats.full, 1);
        assert_eq!(cache.entries(), 2);
        assert_eq!(cache.accepted(), 2);
        assert_eq!(cache.rejected(), 1);
        assert_eq!(cache.full(), 1);

        // A duplicate while the cache is full counts as a duplicate rejection.
        assert!(!cache.check_and_record(&second, 100));
        let stats = cache.stats();
        assert_eq!(stats.rejected, 2);
        assert_eq!(stats.full, 1);

        // Expiry frees capacity, so a fresh nonce is accepted again.
        assert!(cache.check_and_record(&third, 221));
        let stats = cache.stats();
        assert_eq!(stats.entries, 1);
        assert_eq!(stats.accepted, 3);
        assert_eq!(stats.rejected, 2);
        assert_eq!(stats.full, 1);

        // Zero capacity rejects as full and retains no entries.
        let zero = ReplayCache::new(60, 0);
        assert_eq!(zero.capacity(), 0);
        assert!(!zero.check_and_record(&first, 100));
        let stats = zero.stats();
        assert_eq!(stats.capacity, 0);
        assert_eq!(stats.entries, 0);
        assert_eq!(stats.accepted, 0);
        assert_eq!(stats.full, 1);
        assert_eq!(stats.rejected, 0);
    }

    #[test]
    fn replay_cache_full_rejections_fail_closed_and_rate_limit_warns() {
        let cache = ReplayCache::new(60, 1);
        let first = nonce(0xB1);
        let second = nonce(0xB2);
        assert!(cache.check_and_record(&first, 100));
        assert!(!cache.check_and_record(&second, 100));
        assert!(!cache.check_and_record(&second, 100));
        assert!(!cache.check_and_record(&first, 100));
        let stats = cache.stats();
        assert_eq!(stats.accepted, 1);
        assert_eq!(stats.full, 2);
        assert_eq!(stats.rejected, 1);
        assert_eq!(stats.entries, 1);

        // Full rejections fail closed and never accept new nonces until expiry.
        assert!(!cache.check_and_record(&second, 100));
        assert_eq!(cache.full(), 3);
        assert_eq!(cache.rejected(), 1);

        let zero = ReplayCache::new(60, 0);
        assert!(!zero.check_and_record(&first, 100));
        let stats = zero.stats();
        assert_eq!(stats.accepted, 0);
        assert_eq!(stats.full, 1);
        assert_eq!(stats.rejected, 0);
        assert_eq!(stats.entries, 0);
    }

    #[test]
    fn replay_full_warn_rate_limiter_bounds_logs_and_counts_suppressed() {
        let cache = ReplayCache::new(60, 1);
        let start = Instant::now();
        assert_eq!(cache.full(), 0);
        assert_eq!(cache.record_full_rejection(start), Some(0));
        assert_eq!(
            cache.record_full_rejection(start + Duration::from_secs(1)),
            None
        );
        assert_eq!(
            cache.record_full_rejection(start + Duration::from_secs(9)),
            None
        );
        assert_eq!(
            cache.record_full_rejection(start + REPLAY_FULL_WARN_INTERVAL),
            Some(2)
        );
        assert_eq!(
            cache.record_full_rejection(start + REPLAY_FULL_WARN_INTERVAL + Duration::from_secs(1)),
            None
        );
        assert_eq!(
            cache.record_full_rejection(
                start + REPLAY_FULL_WARN_INTERVAL + REPLAY_FULL_WARN_INTERVAL
            ),
            Some(1)
        );
        assert_eq!(cache.full(), 6);
        assert_eq!(cache.rejected(), 0);
        assert_eq!(cache.accepted(), 0);
    }

    struct CapturedWarning {
        level: tracing::Level,
        message: Option<String>,
        fields: Vec<(String, String)>,
    }

    struct FieldRecorder<'a> {
        message: &'a mut Option<String>,
        fields: &'a mut Vec<(String, String)>,
    }

    impl FieldRecorder<'_> {
        fn record_value(&mut self, field: &tracing::field::Field, value: String) {
            if field.name() == "message" {
                *self.message = Some(value);
            } else {
                self.fields.push((field.name().to_owned(), value));
            }
        }
    }

    impl tracing::field::Visit for FieldRecorder<'_> {
        fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
            self.record_value(field, value.to_string());
        }

        fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
            self.record_value(field, value.to_string());
        }

        fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
            self.record_value(field, value.to_string());
        }

        fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
            self.record_value(field, value.to_string());
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.record_value(field, value.to_owned());
        }

        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.record_value(field, format!("{value:?}"));
        }
    }

    struct CapturingSubscriber {
        events: std::sync::Arc<Mutex<Vec<CapturedWarning>>>,
    }

    impl tracing::Subscriber for CapturingSubscriber {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= tracing::Level::WARN
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut message = None;
            let mut fields = Vec::new();
            {
                let mut recorder = FieldRecorder {
                    message: &mut message,
                    fields: &mut fields,
                };
                event.record(&mut recorder);
            }
            let mut events = self
                .events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            events.push(CapturedWarning {
                level: *event.metadata().level(),
                message,
                fields,
            });
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    #[test]
    fn full_rejection_warning_logs_counters_only_without_nonce_or_secrets() {
        let key = test_key(0x5A);
        let user_name = "secret-user-name";
        let store = store_for(vec![UserIdentity {
            name: user_name.to_owned(),
            key: Zeroizing::new(key),
        }]);
        let cache = ReplayCache::new(60, 1);
        let cached_nonce = nonce(0xC1);
        assert!(cache.check_and_record(&cached_nonce, NOW));
        let rejected_nonce = nonce(0xC2);
        let rejected_mac = mac_for(&key, PROTOCOL_VERSION, NOW, &rejected_nonce);
        let suppressed_nonce = nonce(0xC3);
        let suppressed_mac = mac_for(&key, PROTOCOL_VERSION, NOW, &suppressed_nonce);
        let events = std::sync::Arc::new(Mutex::new(Vec::new()));
        let subscriber = CapturingSubscriber {
            events: std::sync::Arc::clone(&events),
        };

        tracing::subscriber::with_default(subscriber, || {
            assert_eq!(
                store.verify_hello(
                    &cache,
                    NOW,
                    PROTOCOL_VERSION,
                    CHANNEL,
                    NOW,
                    &rejected_nonce,
                    &rejected_mac,
                ),
                AuthResult::Reject
            );
            assert_eq!(
                store.verify_hello(
                    &cache,
                    NOW,
                    PROTOCOL_VERSION,
                    CHANNEL,
                    NOW,
                    &suppressed_nonce,
                    &suppressed_mac,
                ),
                AuthResult::Reject
            );
        });

        let events = events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(
            events.len(),
            1,
            "one warning per bounded interval must be emitted"
        );
        let warning = &events[0];
        assert_eq!(warning.level, tracing::Level::WARN);
        let mut names: Vec<&str> = warning
            .fields
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            vec![
                "full_rejections",
                "interval_secs",
                "suppressed_full_rejections",
            ]
        );
        assert!(
            warning
                .fields
                .iter()
                .any(|(name, value)| { name == "full_rejections" && value == "1" })
        );
        assert!(
            warning
                .fields
                .iter()
                .any(|(name, value)| { name == "suppressed_full_rejections" && value == "0" })
        );
        let interval_secs = REPLAY_FULL_WARN_INTERVAL.as_secs().to_string();
        assert!(
            warning
                .fields
                .iter()
                .any(|(name, value)| name == "interval_secs" && value == &interval_secs)
        );
        let message = warning.message.as_deref().unwrap_or("");
        assert!(
            message.contains("replay cache full"),
            "message must describe full-cache rejection: {message:?}"
        );

        let rendered = format!("{:?} {:?}", warning.fields, warning.message);
        let forbidden = [
            user_name.to_owned(),
            hex::encode(cached_nonce),
            hex::encode(rejected_nonce),
            hex::encode(suppressed_nonce),
            format!("{cached_nonce:?}"),
            format!("{rejected_nonce:?}"),
            format!("{suppressed_nonce:?}"),
            hex::encode(key),
            format!("{key:?}"),
            hex::encode(rejected_mac),
            hex::encode(suppressed_mac),
            format!("{rejected_mac:?}"),
            format!("{suppressed_mac:?}"),
        ];
        for value in forbidden {
            assert!(
                !rendered.contains(&value),
                "warning leaked a forbidden value: {value}"
            );
        }
        assert_eq!(cache.full(), 2);
        assert_eq!(cache.rejected(), 0);
    }

    #[test]
    fn replay_cache_rejects_future_timestamp_nonce_past_window() {
        let cache = ReplayCache::new(60, 4);
        let future = nonce(0x66);
        let t = 1_000u64;
        assert!(cache.check_and_record(&future, t));
        assert!(!cache.check_and_record(&future, t + 61));
        assert!(!cache.check_and_record(&future, t + 120));
        assert!(cache.check_and_record(&future, t + 121));
    }

    #[test]
    fn wrong_version_with_expected_mac_is_rejected() {
        let test_key: [u8; AUTH_KEY_LEN] = std::array::from_fn(|i| 0x21u8.wrapping_add(i as u8));
        let store = IdentityStore::from_identities(vec![UserIdentity {
            name: "phone".to_owned(),
            key: Zeroizing::new(test_key),
        }])
        .expect("valid identity store");
        let cache = ReplayCache::new(60, 16);
        let n = nonce(0x77);
        let mac = compute_auth_mac(&test_key, PROTOCOL_VERSION, 1, 1000, &n);
        assert_eq!(
            store.verify_hello(&cache, 1000, PROTOCOL_VERSION + 1, 1, 1000, &n, &mac),
            AuthResult::Reject
        );
    }

    #[test]
    fn generate_key_returns_non_weak_random_keys_and_encodes_unpadded() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let k1 = generate_key().expect("first key");
        let k2 = generate_key().expect("second key");
        assert!(!is_weak_key(&k1));
        assert!(!is_weak_key(&k2));
        assert_ne!(&*k1, &*k2);

        let encoded = encode_key_base64url(&k1);
        assert_eq!(encoded.len(), 43);
        assert!(!encoded.contains('='));
        let decoded = URL_SAFE_NO_PAD.decode(encoded.as_str()).expect("valid b64");
        assert_eq!(decoded.as_slice(), &k1[..]);
    }
}

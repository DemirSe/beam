//! REALITY ClientHello envelope authentication.
//!
//! The envelope is carried in the TLS 1.3 `legacy_session_id` and is opened
//! with AES-256-GCM after deriving a key from the X25519 shared secret. See
//! the REALITY section of `README.md` for the wire format.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::error::Unspecified;
use aws_lc_rs::{aead, agreement, hkdf};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::tls::{ClientHello, MAX_RECORD_LEN};

const X25519_GROUP: u16 = 0x001d;
const X25519_MLKEM768_GROUP: u16 = 0x11ec;
const X25519_SHARE_LEN: usize = 32;
const X25519_MLKEM768_SHARE_LEN: usize = 1_216;
const SESSION_ID_LEN: usize = 32;
const AUTH_PLAINTEXT_LEN: usize = 16;
const SESSION_ID_START: usize = 39;
const SESSION_ID_END: usize = SESSION_ID_START + SESSION_ID_LEN;
const HKDF_INFO: &[u8] = b"REALITY";

/// Small-order peer shares frozen against the pre-migration dalek code:
/// each produced an all-zero shared secret (`was_contributory() == false`).
/// The list is the seven libsodium blocklist encodings (0, 1, the two
/// order-8 points, p-1, p, p+1) plus the top-bit-set variant of each,
/// which both implementations mask.
#[cfg(test)]
pub(crate) const SMALL_ORDER_SHARES: [&str; 14] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
];

/// Configuration needed to authenticate a REALITY ClientHello.
pub struct RealityAuthConfig<'a> {
    /// The server's static X25519 private key, parsed once at startup.
    pub static_key: &'a agreement::PrivateKey,
    /// Configured short ids, decoded and zero-padded to 8 bytes.
    pub short_ids: &'a [[u8; 8]],
    /// Accepted TLS server names.
    pub server_names: &'a [String],
    /// Minimum accepted client version.
    pub min_client_version: [u8; 3],
    /// Maximum accepted client version.
    pub max_client_version: [u8; 3],
    /// Optional maximum clock difference for the client timestamp.
    ///
    /// Validation operates at whole-second granularity because the REALITY
    /// wire timestamp is a 32-bit Unix second count; any sub-second component
    /// on `Duration` is truncated by [`check_timestamp`]. `None` disables the
    /// timestamp check.
    pub max_time_diff: Option<Duration>,
}

impl fmt::Debug for RealityAuthConfig<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealityAuthConfig")
            .field("private_key", &"<redacted>")
            .field("short_ids", &"<redacted>")
            .field("server_names", &self.server_names)
            .field("min_client_version", &self.min_client_version)
            .field("max_client_version", &self.max_client_version)
            .field("max_time_diff", &self.max_time_diff)
            .finish()
    }
}

/// The authenticated REALITY envelope fields and derived authentication key.
pub struct Auth {
    /// The REALITY authentication key used by the server flight.
    pub auth_key: Zeroizing<[u8; 32]>,
    /// Client version from the envelope.
    pub client_version: [u8; 3],
    /// Client Unix timestamp from the envelope.
    pub timestamp: u32,
    /// Client short id from the envelope, zero-padded to 8 bytes.
    pub short_id: [u8; 8],
    /// Encrypted 32-byte REALITY session id from the ClientHello.
    pub session_id: [u8; 32],
}

impl fmt::Debug for Auth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Auth")
            .field("auth_key", &"<redacted>")
            .field("client_version", &self.client_version)
            .field("timestamp", &self.timestamp)
            .field("short_id", &"<redacted>")
            .field("session_id", &"<redacted>")
            .finish()
    }
}

/// Errors returned by REALITY envelope authentication.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// The ClientHello did not advertise TLS 1.3.
    #[error("REALITY requires TLS 1.3")]
    Tls13Required,

    /// The SNI was absent or not configured.
    #[error("REALITY server name is missing or not configured")]
    ServerNameMismatch,

    /// No supported key share was present.
    #[error("REALITY requires an X25519 or X25519MLKEM768 key share")]
    MissingKeyShare,

    /// A key share had the wrong length.
    #[error("key share for group {group:#06x} has invalid length {length}")]
    InvalidKeyShareLength {
        /// The named group.
        group: u16,
        /// The observed key-exchange length.
        length: usize,
    },

    /// X25519 produced a non-contributory shared secret.
    #[error("X25519 key agreement failed")]
    KeyAgreement,

    /// HKDF expansion failed.
    #[error("REALITY key derivation failed")]
    KeyDerivation,

    /// AES-256-GCM initialization failed.
    #[error("REALITY cipher initialization failed")]
    CipherInit,

    /// The session id was not the required 32-byte envelope.
    #[error("REALITY session id must be exactly 32 bytes")]
    InvalidSessionId,

    /// The raw ClientHello could not hold the authentication envelope.
    #[error("ClientHello is not structurally usable for REALITY authentication")]
    InvalidClientHello,

    /// The temporary AAD buffer could not be allocated.
    #[error("REALITY authentication buffer allocation failed")]
    Allocation,

    /// AES-GCM authentication failed.
    #[error("REALITY envelope authentication failed")]
    DecryptFailed,

    /// The decrypted envelope had the wrong length.
    #[error("REALITY envelope plaintext has invalid length")]
    InvalidPlaintext,

    /// The client version was outside the configured range.
    #[error("client version is outside the configured REALITY range")]
    UnsupportedClientVersion,

    /// The system clock was before the Unix epoch.
    #[error("system clock is before the Unix epoch")]
    Clock,

    /// The client timestamp was outside the configured window.
    #[error("client timestamp is outside the configured REALITY window")]
    TimestampOutOfRange,

    /// The decrypted short id did not match any configured short id.
    #[error("client short id is not configured")]
    UnknownShortId,

    /// A configured short id was not a valid 2..=16 character hex string.
    #[error("REALITY short id configuration is invalid")]
    InvalidConfig,
}

/// Parses raw X25519 secret bytes into an aws-lc-rs private key.
///
/// The bytes are the same 32-byte seed the configuration stores. Parsing a
/// slice keeps the length check in the crypto library, so callers that hold
/// an array and callers that hold a slice share this one path.
pub(crate) fn parse_x25519_secret(secret: &[u8]) -> Result<agreement::PrivateKey, Unspecified> {
    agreement::PrivateKey::from_private_key(&agreement::X25519, secret).map_err(Unspecified::from)
}

/// Derives the X25519 public key for a raw secret.
pub(crate) fn x25519_public_key(secret: &[u8; 32]) -> Result<[u8; 32], Unspecified> {
    let public = parse_x25519_secret(secret)?.compute_public_key()?;
    public.as_ref().try_into().map_err(|_| Unspecified)
}

/// Runs X25519 agreement and copies the shared secret out of the closure.
///
/// A peer share that yields an all-zero secret is non-contributory. The
/// explicit constant-time zero check mirrors the removed dalek
/// `was_contributory()` check, so an aws-lc-rs build that returned a zero
/// buffer successfully could not silently accept a small-order share.
pub(crate) fn x25519_agree(
    private: &agreement::PrivateKey,
    peer: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, ()> {
    agreement::agree(
        private,
        agreement::UnparsedPublicKey::new(&agreement::X25519, peer),
        (),
        |shared| {
            let mut out = Zeroizing::new([0u8; 32]);
            if shared.len() != 32 {
                return Err(());
            }
            out.copy_from_slice(shared);
            if bool::from(out[..].ct_eq(&[0u8; 32][..])) {
                Err(())
            } else {
                Ok(out)
            }
        },
    )
}

/// Derives a 32-byte key with HKDF-SHA256, salt and IKM from the caller.
pub(crate) fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8; 32],
) -> Result<(), Unspecified> {
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(ikm)
        .expand(&[info], hkdf::HKDF_SHA256.hmac_algorithm())?
        .fill(&mut out[..])
}

/// Builds an AES-256-GCM opening key from a derived 32-byte key.
pub(crate) fn aes256gcm_opening_key(key: &[u8; 32]) -> Result<aead::LessSafeKey, Unspecified> {
    let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, key)?;
    Ok(aead::LessSafeKey::new(unbound))
}

/// Authenticates the REALITY envelope in `hello`.
pub fn authenticate(
    hello: &ClientHello<'_>,
    config: &RealityAuthConfig<'_>,
) -> Result<Auth, AuthError> {
    if !hello.supports_tls13() {
        return Err(AuthError::Tls13Required);
    }

    let server_name = hello.server_name.ok_or(AuthError::ServerNameMismatch)?;
    // Fold over every configured name without an early exit, mirroring the
    // short-id membership check below.
    let mut name_matched = Choice::from(0u8);
    for configured in config.server_names {
        name_matched |= configured.as_bytes().ct_eq(server_name.as_bytes());
    }
    if !bool::from(name_matched) {
        return Err(AuthError::ServerNameMismatch);
    }

    if hello.session_id.len() != SESSION_ID_LEN {
        return Err(AuthError::InvalidSessionId);
    }

    let client_share = select_client_share(hello)?;

    let shared_secret =
        x25519_agree(config.static_key, &client_share).map_err(|()| AuthError::KeyAgreement)?;

    let mut auth_key = Zeroizing::new([0u8; 32]);
    hkdf_sha256(
        &hello.random[..20],
        &shared_secret[..],
        HKDF_INFO,
        &mut auth_key,
    )
    .map_err(|_| AuthError::KeyDerivation)?;

    let aad = build_aad(hello.raw_client_hello)?;
    let cipher = aes256gcm_opening_key(&auth_key).map_err(|_| AuthError::CipherInit)?;
    let nonce = aead::Nonce::try_assume_unique_for_key(&hello.random[20..32])
        .map_err(|_| AuthError::CipherInit)?;
    let mut session_id = [0u8; 32];
    session_id.copy_from_slice(hello.session_id);
    let mut envelope = Zeroizing::new(session_id);
    let plaintext = cipher
        .open_in_place(nonce, aead::Aad::from(aad.as_slice()), &mut envelope[..])
        .map_err(|_| AuthError::DecryptFailed)?;

    if plaintext.len() != AUTH_PLAINTEXT_LEN {
        return Err(AuthError::InvalidPlaintext);
    }

    let client_version = copy_array::<3>(plaintext, 0)?;
    let timestamp = u32::from_be_bytes(copy_array::<4>(plaintext, 4)?);
    let short_id = copy_array::<8>(plaintext, 8)?;

    if version_value(client_version) < version_value(config.min_client_version)
        || version_value(client_version) > version_value(config.max_client_version)
    {
        return Err(AuthError::UnsupportedClientVersion);
    }

    check_timestamp(timestamp, config.max_time_diff)?;

    let mut matched = Choice::from(0u8);
    for configured in config.short_ids {
        matched |= configured.ct_eq(&short_id);
    }
    if !bool::from(matched) {
        return Err(AuthError::UnknownShortId);
    }

    Ok(Auth {
        auth_key,
        client_version,
        timestamp,
        short_id,
        session_id,
    })
}

fn select_client_share(hello: &ClientHello<'_>) -> Result<[u8; 32], AuthError> {
    let shares = hello
        .key_shares
        .as_ref()
        .ok_or(AuthError::MissingKeyShare)?;

    if let Some(share) = shares.get(X25519_GROUP) {
        return copy_x25519_share(share, X25519_GROUP);
    }

    if let Some(share) = shares.get(X25519_MLKEM768_GROUP) {
        if share.len() != X25519_MLKEM768_SHARE_LEN {
            return Err(AuthError::InvalidKeyShareLength {
                group: X25519_MLKEM768_GROUP,
                length: share.len(),
            });
        }
        let Some(offset) = share.len().checked_sub(X25519_SHARE_LEN) else {
            return Err(AuthError::InvalidKeyShareLength {
                group: X25519_MLKEM768_GROUP,
                length: share.len(),
            });
        };
        let Some(x25519) = share.get(offset..) else {
            return Err(AuthError::InvalidKeyShareLength {
                group: X25519_MLKEM768_GROUP,
                length: share.len(),
            });
        };
        return copy_x25519_share(x25519, X25519_MLKEM768_GROUP);
    }

    Err(AuthError::MissingKeyShare)
}

fn copy_x25519_share(share: &[u8], group: u16) -> Result<[u8; 32], AuthError> {
    if share.len() != X25519_SHARE_LEN {
        return Err(AuthError::InvalidKeyShareLength {
            group,
            length: share.len(),
        });
    }
    share
        .try_into()
        .map_err(|_| AuthError::InvalidKeyShareLength {
            group,
            length: share.len(),
        })
}

/// Largest ClientHello copied into the stack buffer by [`build_aad`].
///
/// Typical ClientHellos, including hybrid key-share hellos, fit here, so
/// authentication normally allocates nothing. Larger records up to
/// [`MAX_RECORD_LEN`] fall back to one heap allocation.
const AAD_STACK_CAPACITY: usize = 2048;

/// Associated data for envelope opening: the raw ClientHello with the
/// session-id envelope bytes zeroed.
// The stack path is the point of this type, so the large variant stays.
#[allow(clippy::large_enum_variant)]
enum AadBuffer {
    /// ClientHello copied into a fixed stack array; `len` bytes are valid.
    Stack {
        /// Backing storage; only the first `len` bytes are the AAD.
        buffer: [u8; AAD_STACK_CAPACITY],
        /// Number of valid bytes in `buffer`.
        len: usize,
    },
    /// ClientHello copied into one heap allocation (oversized records only).
    Heap(Vec<u8>),
}

impl AadBuffer {
    /// Returns the AAD bytes with the session-id range already zeroed.
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Stack { buffer, len } => &buffer[..*len],
            Self::Heap(bytes) => bytes,
        }
    }
}

fn build_aad(raw_client_hello: &[u8]) -> Result<AadBuffer, AuthError> {
    if raw_client_hello.len() < SESSION_ID_END || raw_client_hello.len() > MAX_RECORD_LEN {
        return Err(AuthError::InvalidClientHello);
    }

    if raw_client_hello.len() <= AAD_STACK_CAPACITY {
        let mut buffer = [0u8; AAD_STACK_CAPACITY];
        buffer[..raw_client_hello.len()].copy_from_slice(raw_client_hello);
        let session_id = buffer
            .get_mut(SESSION_ID_START..SESSION_ID_END)
            .ok_or(AuthError::InvalidClientHello)?;
        session_id.fill(0);
        return Ok(AadBuffer::Stack {
            buffer,
            len: raw_client_hello.len(),
        });
    }

    let mut aad = Vec::new();
    aad.try_reserve_exact(raw_client_hello.len())
        .map_err(|_| AuthError::Allocation)?;
    aad.extend_from_slice(raw_client_hello);

    let session_id = aad
        .get_mut(SESSION_ID_START..SESSION_ID_END)
        .ok_or(AuthError::InvalidClientHello)?;
    session_id.fill(0);
    Ok(AadBuffer::Heap(aad))
}

fn copy_array<const N: usize>(source: &[u8], offset: usize) -> Result<[u8; N], AuthError> {
    let end = offset.checked_add(N).ok_or(AuthError::InvalidPlaintext)?;
    source
        .get(offset..end)
        .ok_or(AuthError::InvalidPlaintext)?
        .try_into()
        .map_err(|_| AuthError::InvalidPlaintext)
}

fn version_value(version: [u8; 3]) -> u32 {
    u32::from_be_bytes([0, version[0], version[1], version[2]])
}

fn check_timestamp(timestamp: u32, max_time_diff: Option<Duration>) -> Result<(), AuthError> {
    let Some(max_time_diff) = max_time_diff else {
        return Ok(());
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AuthError::Clock)?
        .as_secs();
    check_timestamp_at(timestamp, max_time_diff, now)
}

fn check_timestamp_at(timestamp: u32, max_time_diff: Duration, now: u64) -> Result<(), AuthError> {
    let difference = now.abs_diff(u64::from(timestamp));
    if difference > max_time_diff.as_secs() {
        return Err(AuthError::TimestampOutOfRange);
    }
    Ok(())
}

/// Decodes a configured short id from hex, zero-padding it to 8 bytes.
///
/// Accepted values are 2 to 16 hexadecimal characters with an even length.
/// Configuration is decoded once at startup; authentication never parses hex.
pub(crate) fn decode_short_id(value: &str) -> Result<[u8; 8], AuthError> {
    let bytes = value.as_bytes();
    if bytes.len() < 2 || bytes.len() > 16 || !bytes.len().is_multiple_of(2) {
        return Err(AuthError::InvalidConfig);
    }

    let mut short_id = [0u8; 8];
    let decoded_len = bytes.len() / 2;
    let Some(target) = short_id.get_mut(..decoded_len) else {
        return Err(AuthError::InvalidConfig);
    };
    hex::decode_to_slice(bytes, target).map_err(|_| AuthError::InvalidConfig)?;
    Ok(short_id)
}

#[cfg(test)]
mod tests {
    // Test configurations are assembled field by field for readability.
    #![allow(clippy::field_reassign_with_default)]

    use super::*;
    use base64::Engine as _;
    use std::time::Duration;

    use crate::tls::ClientHello;

    // Test-only credentials. Never use these keys outside tests.
    const TEST_PRIVATE_KEY_B64: &str = "YLxrYleugiQ4iDDvCtbKHw3SNGAlEHJO6PR-BN6ypH4";
    const TEST_SHORT_ID_HEX: &str = "0123456789abcdef";
    const TEST_SHORT_ID: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    const TEST_SERVER_NAME: &str = "whatsapp.net";
    const TEST_CLIENT_VERSION: [u8; 3] = [26, 3, 27];
    const TEST_TIMESTAMP: u32 = 1_700_000_000;

    /// Builds one ClientHello sealed for the test server key, with the
    /// fixed client private key, random, version, timestamp, and short id
    /// above. The bytes are built once and shared by the tests below.
    fn test_client_hello() -> &'static [u8] {
        static HELLO: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        HELLO
            .get_or_init(|| {
                let server_private = test_private_key();
                let client_private = [0x22; 32];
                let client_public = client_public(client_private);
                let random = test_random();
                let mut record = build_client_hello(
                    &random,
                    &[0u8; SESSION_ID_LEN],
                    &[(X25519_GROUP, &client_public)],
                    true,
                );
                seal_envelope(
                    &mut record,
                    &random,
                    client_private,
                    &server_private,
                    TEST_CLIENT_VERSION,
                    TEST_TIMESTAMP,
                    TEST_SHORT_ID,
                );
                record
            })
            .as_slice()
    }

    struct TestConfig {
        static_key: agreement::PrivateKey,
        short_ids: Vec<[u8; 8]>,
        server_names: Vec<String>,
        min_client_version: [u8; 3],
        max_client_version: [u8; 3],
        max_time_diff: Option<Duration>,
    }

    impl TestConfig {
        fn new() -> Self {
            Self {
                static_key: parse_x25519_secret(&test_private_key())
                    .expect("test private key parses"),
                short_ids: vec![TEST_SHORT_ID],
                server_names: vec![TEST_SERVER_NAME.to_string()],
                min_client_version: [0, 0, 0],
                max_client_version: [255, 255, 255],
                max_time_diff: None,
            }
        }

        fn set_private_key(&mut self, private_key: [u8; 32]) {
            self.static_key = parse_x25519_secret(&private_key).expect("test private key parses");
        }

        fn auth_config(&self) -> RealityAuthConfig<'_> {
            RealityAuthConfig {
                static_key: &self.static_key,
                short_ids: &self.short_ids,
                server_names: &self.server_names,
                min_client_version: self.min_client_version,
                max_client_version: self.max_client_version,
                max_time_diff: self.max_time_diff,
            }
        }
    }

    fn test_private_key() -> [u8; 32] {
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(TEST_PRIVATE_KEY_B64)
            .expect("test private key is valid base64url");
        bytes.try_into().expect("test private key is 32 bytes")
    }

    fn test_random() -> [u8; 32] {
        let mut random = [0u8; 32];
        for (index, byte) in random.iter_mut().enumerate() {
            *byte = index as u8;
        }
        random
    }

    fn client_public(client_private: [u8; 32]) -> [u8; 32] {
        x25519_public_key(&client_private).expect("test public key derivation")
    }

    fn hex32(value: &str) -> [u8; 32] {
        hex::decode(value)
            .expect("test hex")
            .try_into()
            .expect("32-byte test value")
    }

    #[test]
    fn timestamp_boundary_is_symmetric() {
        let now: u32 = 1_700_000_000;
        let window = Duration::from_secs(300);
        assert!(check_timestamp_at(now + 300, window, u64::from(now)).is_ok());
        assert!(matches!(
            check_timestamp_at(now + 301, window, u64::from(now)),
            Err(AuthError::TimestampOutOfRange)
        ));
        assert!(check_timestamp_at(now - 300, window, u64::from(now)).is_ok());
        assert!(matches!(
            check_timestamp_at(now - 301, window, u64::from(now)),
            Err(AuthError::TimestampOutOfRange)
        ));
        assert!(check_timestamp(now - 301, None).is_ok());
    }

    #[test]
    fn timestamp_window_truncates_subsecond_duration() {
        let now: u32 = 1_700_000_000;
        // 1.9 seconds truncates to 1 whole second against the wire u32 timestamp.
        let fractional = Duration::from_millis(1_900);
        assert!(check_timestamp_at(now + 1, fractional, u64::from(now)).is_ok());
        assert!(matches!(
            check_timestamp_at(now + 2, fractional, u64::from(now)),
            Err(AuthError::TimestampOutOfRange)
        ));
        // A sub-second-only duration truncates to 0 whole seconds (exact second match only).
        let subsecond = Duration::from_millis(500);
        assert!(check_timestamp_at(now, subsecond, u64::from(now)).is_ok());
        assert!(matches!(
            check_timestamp_at(now + 1, subsecond, u64::from(now)),
            Err(AuthError::TimestampOutOfRange)
        ));
    }

    #[test]
    fn rejects_server_name_case_mismatch() {
        let hello = ClientHello::parse(test_client_hello()).expect("sealed hello must parse");
        let mut config = TestConfig::new();
        config.server_names = vec!["WhatsApp.net".to_string()];

        assert!(matches!(
            authenticate(&hello, &config.auth_config()),
            Err(AuthError::ServerNameMismatch)
        ));
    }

    #[test]
    fn authenticates_client_hello_envelope() {
        let hello = ClientHello::parse(test_client_hello()).expect("sealed hello must parse");
        let mut config = TestConfig::new();
        config.min_client_version = TEST_CLIENT_VERSION;
        config.max_client_version = TEST_CLIENT_VERSION;

        let auth =
            authenticate(&hello, &config.auth_config()).expect("sealed envelope must authenticate");

        assert_eq!(auth.client_version, TEST_CLIENT_VERSION);
        assert_eq!(auth.short_id, TEST_SHORT_ID);
        assert_eq!(auth.timestamp, TEST_TIMESTAMP);
        assert_ne!(&auth.auth_key[..], &[0u8; 32][..]);
    }

    #[test]
    fn rejects_wrong_private_key() {
        let hello = ClientHello::parse(test_client_hello()).expect("sealed hello must parse");
        let mut config = TestConfig::new();
        config.set_private_key([0x42; 32]);

        assert!(matches!(
            authenticate(&hello, &config.auth_config()),
            Err(AuthError::DecryptFailed)
        ));
    }

    #[test]
    fn rejects_wrong_server_name() {
        let hello = ClientHello::parse(test_client_hello()).expect("sealed hello must parse");
        let mut config = TestConfig::new();
        config.server_names = vec!["example.com".to_string()];

        assert!(matches!(
            authenticate(&hello, &config.auth_config()),
            Err(AuthError::ServerNameMismatch)
        ));
    }

    #[test]
    fn rejects_out_of_range_client_version() {
        let hello = ClientHello::parse(test_client_hello()).expect("sealed hello must parse");
        let mut config = TestConfig::new();
        config.min_client_version = [99, 0, 0];
        config.max_client_version = [99, 0, 0];

        assert!(matches!(
            authenticate(&hello, &config.auth_config()),
            Err(AuthError::UnsupportedClientVersion)
        ));
    }

    #[test]
    fn debug_redacts_authentication_secrets() {
        let config = TestConfig::new();
        let config_debug = format!("{:?}", config.auth_config());
        assert!(config_debug.contains("private_key: \"<redacted>\""));
        assert!(config_debug.contains("short_ids: \"<redacted>\""));

        let hello = ClientHello::parse(test_client_hello()).expect("sealed hello must parse");
        let auth =
            authenticate(&hello, &config.auth_config()).expect("test envelope must authenticate");
        let auth_debug = format!("{auth:?}");
        assert!(auth_debug.contains("auth_key: \"<redacted>\""));
        assert!(auth_debug.contains("short_id: \"<redacted>\""));
    }

    #[test]
    fn rejects_unknown_short_id_after_aead() {
        let hello = ClientHello::parse(test_client_hello()).expect("sealed hello must parse");
        let mut config = TestConfig::new();
        config.short_ids = vec![[0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0]];

        assert!(matches!(
            authenticate(&hello, &config.auth_config()),
            Err(AuthError::UnknownShortId)
        ));
    }

    #[test]
    fn decodes_short_ids_with_zero_padding() {
        assert_eq!(
            decode_short_id("01").expect("two-character short id"),
            [0x01, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            decode_short_id("0123").expect("four-character short id"),
            [0x01, 0x23, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            decode_short_id("AbCdEf").expect("mixed-case short id"),
            [0xab, 0xcd, 0xef, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            decode_short_id(TEST_SHORT_ID_HEX).expect("full-length short id"),
            TEST_SHORT_ID
        );
    }

    #[test]
    fn rejects_malformed_short_ids_when_decoding() {
        for value in ["", "0", "123", "zz", "0g", "0123456789abcdef00"] {
            assert_eq!(
                decode_short_id(value),
                Err(AuthError::InvalidConfig),
                "short id {value:?} must be rejected"
            );
        }
    }

    #[test]
    fn authenticates_zero_padded_short_id() {
        let server_private = test_private_key();
        let client_private = [0x44; 32];
        let client_public = client_public(client_private);
        let random = test_random();
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_secs() as u32;
        let short_id = decode_short_id("0123").expect("padded short id");
        let mut record = build_client_hello(
            &random,
            &[0u8; SESSION_ID_LEN],
            &[(X25519_GROUP, &client_public)],
            true,
        );
        seal_envelope(
            &mut record,
            &random,
            client_private,
            &server_private,
            TEST_CLIENT_VERSION,
            timestamp,
            short_id,
        );

        let hello = ClientHello::parse(&record).expect("signed hello must parse");
        let mut config = TestConfig::new();
        config.set_private_key(server_private);
        config.short_ids = vec![[0xff; 8], short_id];
        config.min_client_version = TEST_CLIENT_VERSION;
        config.max_client_version = TEST_CLIENT_VERSION;

        let auth = authenticate(&hello, &config.auth_config())
            .expect("zero-padded configured short id must authenticate");
        assert_eq!(auth.short_id, [0x01, 0x23, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn rejects_session_ids_that_are_not_32_bytes() {
        let config = TestConfig::new();
        let empty: &[u8] = &[];
        let short = [0xaa; 31];
        let x25519_share = [0x09; 32];

        for session_id in [empty, &short] {
            let record = build_client_hello(
                &test_random(),
                session_id,
                &[(X25519_GROUP, &x25519_share)],
                true,
            );
            let hello = ClientHello::parse(&record).expect("synthetic hello must parse");
            assert!(matches!(
                authenticate(&hello, &config.auth_config()),
                Err(AuthError::InvalidSessionId)
            ));
        }
    }

    #[test]
    fn rejects_tls12_client_hello() {
        let record = build_client_hello(
            &test_random(),
            &[0u8; SESSION_ID_LEN],
            &[(X25519_GROUP, &[0x09; 32])],
            false,
        );
        let hello = ClientHello::parse(&record).expect("synthetic hello must parse");
        let config = TestConfig::new();

        assert!(matches!(
            authenticate(&hello, &config.auth_config()),
            Err(AuthError::Tls13Required)
        ));
    }

    #[test]
    fn authenticates_hybrid_x25519_mlkem768_share() {
        let server_private = test_private_key();
        let client_private = [0x22; 32];
        let client_public = client_public(client_private);
        let mut hybrid_share = vec![0xaa; X25519_MLKEM768_SHARE_LEN];
        hybrid_share[X25519_MLKEM768_SHARE_LEN - X25519_SHARE_LEN..]
            .copy_from_slice(&client_public);

        let random = test_random();
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_secs() as u32;
        let mut record = build_client_hello(
            &random,
            &[0u8; SESSION_ID_LEN],
            &[(X25519_MLKEM768_GROUP, hybrid_share.as_slice())],
            true,
        );
        let expected_key = seal_envelope(
            &mut record,
            &random,
            client_private,
            &server_private,
            TEST_CLIENT_VERSION,
            timestamp,
            TEST_SHORT_ID,
        );

        let hello = ClientHello::parse(&record).expect("hybrid hello must parse");
        let mut config = TestConfig::new();
        config.set_private_key(server_private);
        config.min_client_version = TEST_CLIENT_VERSION;
        config.max_client_version = TEST_CLIENT_VERSION;
        config.max_time_diff = Some(Duration::from_secs(60));

        let auth = authenticate(&hello, &config.auth_config())
            .expect("hybrid REALITY envelope must authenticate");

        assert_eq!(auth.client_version, TEST_CLIENT_VERSION);
        assert_eq!(auth.timestamp, timestamp);
        assert_eq!(auth.short_id, TEST_SHORT_ID);
        assert_eq!(&auth.auth_key[..], &expected_key[..]);
        // Frozen pre-migration value for client [0x22;32] against the test
        // server key with random 0..31. Independent of the wall-clock
        // timestamp this test seals with.
        assert_eq!(
            hex::encode(&expected_key[..]),
            "385030cb79c30963dfea099f6f8dbb4ab816faeb807a4626e9eb95c285c8da34"
        );
    }

    #[test]
    fn rejects_hybrid_share_with_a_near_exact_length() {
        let short_hybrid = vec![0xaau8; X25519_MLKEM768_SHARE_LEN - 1];
        let record = build_client_hello(
            &test_random(),
            &[0u8; SESSION_ID_LEN],
            &[(X25519_MLKEM768_GROUP, short_hybrid.as_slice())],
            true,
        );
        let hello = ClientHello::parse(&record).expect("synthetic hello must parse");
        let config = TestConfig::new();

        assert!(
            matches!(
                authenticate(&hello, &config.auth_config()),
                Err(AuthError::InvalidKeyShareLength { group, length })
                    if group == X25519_MLKEM768_GROUP
                        && length == X25519_MLKEM768_SHARE_LEN - 1
            ),
            "a 1215-byte hybrid share must be rejected with its group and length"
        );
    }

    #[test]
    fn rejects_short_x25519_share_without_falling_back_to_the_hybrid_share() {
        let short_x25519 = [0x09u8; X25519_SHARE_LEN - 1];
        let hybrid = vec![0xaau8; X25519_MLKEM768_SHARE_LEN];
        let record = build_client_hello(
            &test_random(),
            &[0u8; SESSION_ID_LEN],
            &[
                (X25519_GROUP, short_x25519.as_slice()),
                (X25519_MLKEM768_GROUP, hybrid.as_slice()),
            ],
            true,
        );
        let hello = ClientHello::parse(&record).expect("synthetic hello must parse");
        let config = TestConfig::new();

        assert!(
            matches!(
                authenticate(&hello, &config.auth_config()),
                Err(AuthError::InvalidKeyShareLength { group, length })
                    if group == X25519_GROUP && length == X25519_SHARE_LEN - 1
            ),
            "a short X25519 share must be rejected, with no hybrid fallback"
        );
    }

    #[test]
    fn rejects_stale_timestamp() {
        let server_private = test_private_key();
        let client_private = [0x33; 32];
        let client_public = client_public(client_private);
        let random = test_random();
        let timestamp = 1_600_000_000;
        let mut record = build_client_hello(
            &random,
            &[0u8; SESSION_ID_LEN],
            &[(X25519_GROUP, &client_public)],
            true,
        );
        seal_envelope(
            &mut record,
            &random,
            client_private,
            &server_private,
            TEST_CLIENT_VERSION,
            timestamp,
            TEST_SHORT_ID,
        );

        let hello = ClientHello::parse(&record).expect("signed hello must parse");
        let mut config = TestConfig::new();
        config.set_private_key(server_private);
        config.max_time_diff = Some(Duration::from_secs(60));

        assert!(matches!(
            authenticate(&hello, &config.auth_config()),
            Err(AuthError::TimestampOutOfRange)
        ));
    }

    #[test]
    fn rejects_low_order_key_share() {
        let record = build_client_hello(
            &test_random(),
            &[0u8; SESSION_ID_LEN],
            &[(X25519_GROUP, &[0u8; 32])],
            true,
        );
        let hello = ClientHello::parse(&record).expect("synthetic hello must parse");
        let config = TestConfig::new();

        assert!(matches!(
            authenticate(&hello, &config.auth_config()),
            Err(AuthError::KeyAgreement)
        ));
    }

    #[test]
    fn rejects_every_small_order_key_share() {
        let config = TestConfig::new();
        for share in SMALL_ORDER_SHARES {
            let peer = hex32(share);
            let record = build_client_hello(
                &test_random(),
                &[0u8; SESSION_ID_LEN],
                &[(X25519_GROUP, &peer)],
                true,
            );
            let hello = ClientHello::parse(&record).expect("synthetic hello must parse");
            assert!(
                matches!(
                    authenticate(&hello, &config.auth_config()),
                    Err(AuthError::KeyAgreement)
                ),
                "small-order share {share} must be rejected"
            );
        }
    }

    #[test]
    fn rfc7748_x25519_vectors() {
        // X1/X2: RFC 7748 section 5.2 arbitrary scalar/u-coordinate pairs.
        let vectors = [
            (
                "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            ),
            (
                "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            ),
        ];
        for (scalar, u, expected) in vectors {
            let key = parse_x25519_secret(&hex32(scalar)).expect("RFC scalar parses");
            let shared = x25519_agree(&key, &hex32(u)).expect("RFC pair agrees");
            assert_eq!(hex::encode(&shared[..]), expected);
        }

        // X3-X6: RFC 7748 section 6.1 Alice/Bob through public derivation
        // and both agreement directions.
        let alice = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob = hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let alice_public =
            hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_public = hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        assert_eq!(
            x25519_public_key(&alice).expect("Alice public"),
            alice_public
        );
        assert_eq!(x25519_public_key(&bob).expect("Bob public"), bob_public);
        let shared = hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        let alice_key = parse_x25519_secret(&alice).expect("Alice parses");
        let bob_key = parse_x25519_secret(&bob).expect("Bob parses");
        assert_eq!(
            &x25519_agree(&alice_key, &bob_public).expect("Alice agrees")[..],
            &shared[..]
        );
        assert_eq!(
            &x25519_agree(&bob_key, &alice_public).expect("Bob agrees")[..],
            &shared[..]
        );

        // X7: scalars differing only in clamped bits give the same public
        // key. Clamp bits: low three of byte 0, top two of byte 31.
        let mut clamped_variant = [0x44u8; 32];
        clamped_variant[0] |= 0x07;
        clamped_variant[31] |= 0xc0;
        assert_eq!(
            x25519_public_key(&clamped_variant).expect("variant public"),
            x25519_public_key(&[0x44u8; 32]).expect("base public")
        );

        // X8/P10: the all-zero scalar is accepted (clamping makes it valid)
        // and parses through the new path. Value frozen pre-migration.
        assert_eq!(
            hex::encode(x25519_public_key(&[0u8; 32]).expect("zero scalar public")),
            "2fe57da347cd62431528daac5fbb290730fff684afc4cfc2ed90995f58cb3b74"
        );
    }

    #[test]
    fn rfc5869_hkdf_sha256_vectors() {
        struct OkmLen(usize);
        impl hkdf::KeyType for OkmLen {
            fn len(&self) -> usize {
                self.0
            }
        }
        fn expand(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
            let salt = if salt.is_empty() {
                hkdf::Salt::none(hkdf::HKDF_SHA256)
            } else {
                hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
            };
            salt.extract(ikm)
                .expand(&[info], OkmLen(out.len()))
                .expect("HKDF expand")
                .fill(out)
                .expect("HKDF fill");
        }
        fn seq(start: u8, len: usize) -> Vec<u8> {
            (0..len).map(|i| start.wrapping_add(i as u8)).collect()
        }

        // K1: RFC 5869 test case 1 (SHA-256).
        let mut okm = [0u8; 42];
        expand(&seq(0x00, 13), &[0x0bu8; 22], &seq(0xf0, 10), &mut okm);
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        // K2: RFC 5869 test case 2 (80-byte inputs, L=82).
        let mut okm82 = [0u8; 82];
        expand(&seq(0x60, 80), &seq(0x00, 80), &seq(0xb0, 80), &mut okm82);
        assert_eq!(
            hex::encode(okm82),
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"
        );
        // K3: RFC 5869 test case 3 (no salt, no info).
        let mut okm3 = [0u8; 42];
        expand(&[], &[0x0bu8; 22], &[], &mut okm3);
        assert_eq!(
            hex::encode(okm3),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
        // K4: wire shape (20-byte salt, info REALITY, 32-byte out) equals
        // the frozen R3 auth_key.
        let random = test_random();
        let shared = hex32("8f975355c92d70f0f094ca9689eac6d42474da7266b8c94693b6a3a4b7a45b5a");
        let mut auth_key = [0u8; 32];
        hkdf_sha256(&random[..20], &shared, HKDF_INFO, &mut auth_key).expect("wire HKDF");
        assert_eq!(
            hex::encode(auth_key),
            "7dd7a4f39f0779b3b9e10ac670931c8ce4cde045f8599e7bc51ea9b2e204666a"
        );
    }

    #[test]
    fn aes_gcm_zero_vectors_and_tag_failure() {
        // G1/G3 zero vectors, frozen with the pre-migration crates. The
        // sealed form is ciphertext||tag. (The brief swapped the 128/256
        // expectations; these are the measured values.)
        let nonce = || aead::Nonce::try_assume_unique_for_key(&[0u8; 12]).expect("zero nonce");
        let key128 = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_128_GCM, &[0u8; 16]).expect("128 key"),
        );
        let mut sealed128 = [0u8; 16].to_vec();
        key128
            .seal_in_place_append_tag(nonce(), aead::Aad::empty(), &mut sealed128)
            .expect("128 seal");
        assert_eq!(
            hex::encode(&sealed128),
            "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
        );
        let key256 = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, &[0u8; 32]).expect("256 key"),
        );
        let mut sealed256 = [0u8; 16].to_vec();
        key256
            .seal_in_place_append_tag(nonce(), aead::Aad::empty(), &mut sealed256)
            .expect("256 seal");
        assert_eq!(
            hex::encode(&sealed256),
            "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
        );
        // G2: a flipped tag byte fails to open.
        let mut tampered = sealed256.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(
            key256
                .open_in_place(nonce(), aead::Aad::empty(), &mut tampered)
                .is_err()
        );
    }

    #[test]
    fn golden_synthetic_envelope_r3() {
        let server_private = test_private_key();
        let client_private = [0x44u8; 32];
        let client_public = client_public(client_private);
        assert_eq!(
            hex::encode(client_public),
            "ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b"
        );
        let random = test_random();
        let short_id = decode_short_id("0123").expect("padded short id");
        let mut record = build_client_hello(
            &random,
            &[0u8; SESSION_ID_LEN],
            &[(X25519_GROUP, &client_public)],
            true,
        );
        let auth_key = seal_envelope(
            &mut record,
            &random,
            client_private,
            &server_private,
            TEST_CLIENT_VERSION,
            1_700_000_000,
            short_id,
        );
        assert_eq!(
            hex::encode(auth_key),
            "7dd7a4f39f0779b3b9e10ac670931c8ce4cde045f8599e7bc51ea9b2e204666a"
        );
        assert_eq!(
            hex::encode(&record[5 + SESSION_ID_START..5 + SESSION_ID_END]),
            "d986aec308d92038fe0a457886f66547479a04baa099f05ba1bbbc78af52590f"
        );
    }

    #[test]
    fn x25519_secret_parse_rejects_wrong_lengths() {
        for len in [0usize, 31, 33] {
            assert!(
                parse_x25519_secret(&vec![0x11u8; len]).is_err(),
                "{len}-byte secret must be rejected by the parse helper"
            );
        }
        assert!(parse_x25519_secret(&[0x11u8; 32]).is_ok());
    }

    #[test]
    fn mutated_client_hello_never_panics() {
        let config = TestConfig::new();
        let auth_config = config.auth_config();
        let hello_bytes = test_client_hello();

        for index in 0..hello_bytes.len() {
            let mut mutated = hello_bytes.to_vec();
            mutated[index] ^= 0xff;
            if let Ok(hello) = ClientHello::parse(&mutated) {
                let _ = authenticate(&hello, &auth_config);
            }
        }
    }

    #[test]
    fn build_aad_zeroes_session_id_on_stack_and_heap_paths() {
        // Stack path: a typical ClientHello size allocates nothing.
        let mut raw = vec![0xabu8; 512];
        raw[SESSION_ID_START..SESSION_ID_END].fill(0xcd);
        let aad = build_aad(&raw).expect("512-byte hello fits the stack buffer");
        assert!(
            matches!(aad, AadBuffer::Stack { .. }),
            "512 bytes must use the stack path"
        );
        let slice = aad.as_slice();
        assert_eq!(slice.len(), 512);
        assert!(
            slice[SESSION_ID_START..SESSION_ID_END]
                .iter()
                .all(|&byte| byte == 0)
        );
        assert_eq!(slice[0], 0xab);
        assert_eq!(slice[SESSION_ID_END], 0xab);
        assert_eq!(slice[511], 0xab);

        // Boundary: exactly the stack capacity stays on the stack.
        let mut raw = vec![0xabu8; AAD_STACK_CAPACITY];
        raw[SESSION_ID_START..SESSION_ID_END].fill(0xcd);
        let aad = build_aad(&raw).expect("stack-capacity hello must build");
        assert!(matches!(aad, AadBuffer::Stack { .. }));
        assert_eq!(aad.as_slice().len(), AAD_STACK_CAPACITY);

        // Heap path: one byte over the stack capacity up to MAX_RECORD_LEN.
        let mut raw = vec![0xcdu8; 4096];
        raw[SESSION_ID_START..SESSION_ID_END].fill(0xef);
        let aad = build_aad(&raw).expect("4096-byte hello fits the heap path");
        assert!(
            matches!(aad, AadBuffer::Heap(_)),
            "4096 bytes must use the heap path"
        );
        let slice = aad.as_slice();
        assert_eq!(slice.len(), 4096);
        assert!(
            slice[SESSION_ID_START..SESSION_ID_END]
                .iter()
                .all(|&byte| byte == 0)
        );
        assert_eq!(slice[SESSION_ID_END], 0xcd);
        assert_eq!(slice[4095], 0xcd);

        // Bounds: too short to hold the envelope, and over the record cap.
        assert_eq!(
            build_aad(&[0u8; SESSION_ID_END - 1]).err(),
            Some(AuthError::InvalidClientHello)
        );
        assert_eq!(
            build_aad(&vec![0u8; MAX_RECORD_LEN + 1]).err(),
            Some(AuthError::InvalidClientHello)
        );
    }

    fn build_client_hello(
        random: &[u8; 32],
        session_id: &[u8],
        key_shares: &[(u16, &[u8])],
        include_supported_versions: bool,
    ) -> Vec<u8> {
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&server_name_extension());
        if include_supported_versions {
            extensions.extend_from_slice(&supported_versions_extension());
        }
        extensions.extend_from_slice(&key_share_extension(key_shares));

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(random);
        body.push(session_id.len() as u8);
        body.extend_from_slice(session_id);

        let cipher_suites = [0x1301u16, 0x1302, 0x1303];
        body.extend_from_slice(&((cipher_suites.len() * 2) as u16).to_be_bytes());
        for suite in cipher_suites {
            body.extend_from_slice(&suite.to_be_bytes());
        }
        body.push(1);
        body.push(0);

        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(0x01);
        handshake.extend_from_slice(&u24(body.len() as u32));
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&0x0301u16.to_be_bytes());
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    fn seal_envelope(
        record: &mut [u8],
        random: &[u8; 32],
        client_private: [u8; 32],
        server_private: &[u8; 32],
        client_version: [u8; 3],
        timestamp: u32,
        short_id: [u8; 8],
    ) -> [u8; 32] {
        let client_secret = parse_x25519_secret(&client_private).expect("test client key parses");
        let server_public = x25519_public_key(server_private).expect("test server public");
        let shared_secret = x25519_agree(&client_secret, &server_public)
            .expect("test key exchange must be contributory");

        let mut auth_key = [0u8; 32];
        hkdf_sha256(&random[..20], &shared_secret[..], HKDF_INFO, &mut auth_key)
            .expect("test HKDF expansion");

        let mut plaintext = [0u8; AUTH_PLAINTEXT_LEN];
        plaintext[..3].copy_from_slice(&client_version);
        plaintext[3] = 0;
        plaintext[4..8].copy_from_slice(&timestamp.to_be_bytes());
        plaintext[8..].copy_from_slice(&short_id);

        let cipher = aes256gcm_opening_key(&auth_key).expect("test AES key");
        let nonce = aead::Nonce::try_assume_unique_for_key(&random[20..32]).expect("test nonce");
        let mut sealed = plaintext.to_vec();
        cipher
            .seal_in_place_append_tag(nonce, aead::Aad::from(&record[5..]), &mut sealed)
            .expect("test AES-GCM seal");
        assert_eq!(sealed.len(), SESSION_ID_LEN);
        record[5 + SESSION_ID_START..5 + SESSION_ID_END].copy_from_slice(&sealed);
        auth_key
    }

    fn server_name_extension() -> Vec<u8> {
        let name = TEST_SERVER_NAME.as_bytes();
        let mut data = Vec::new();
        data.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        data.push(0);
        data.extend_from_slice(&(name.len() as u16).to_be_bytes());
        data.extend_from_slice(name);
        extension(0x0000, &data)
    }

    fn supported_versions_extension() -> Vec<u8> {
        extension(0x002b, &[2, 0x03, 0x04])
    }

    fn key_share_extension(key_shares: &[(u16, &[u8])]) -> Vec<u8> {
        let entries_len: usize = key_shares.iter().map(|(_, key)| 4 + key.len()).sum();
        let mut data = Vec::new();
        data.extend_from_slice(&(entries_len as u16).to_be_bytes());
        for (group, key_exchange) in key_shares {
            data.extend_from_slice(&group.to_be_bytes());
            data.extend_from_slice(&(key_exchange.len() as u16).to_be_bytes());
            data.extend_from_slice(key_exchange);
        }
        extension(0x0033, &data)
    }

    fn extension(extension_type: u16, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + data.len());
        out.extend_from_slice(&extension_type.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn u24(value: u32) -> [u8; 3] {
        let bytes = value.to_be_bytes();
        [bytes[1], bytes[2], bytes[3]]
    }
}

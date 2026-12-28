//! TLS 1.3 helpers for Beam v2.
//!
//! Beam v2 uses TLS 1.3 only with the `aws-lc-rs` provider. Certificates are
//! self-signed and pinned: clients trust exactly one configured leaf
//! certificate, and the certificate SAN must match the configured SNI.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Maximum accepted size of a certificate or private key identity file.
const MAX_IDENTITY_FILE_SIZE: usize = 64 * 1024;

/// Errors returned while building Beam v2 TLS state.
///
/// Messages are static and never include certificate or key material.
#[derive(Debug, Error)]
pub enum V2TlsError {
    /// The supplied SNI is not a valid DNS name or IP address.
    #[error("invalid SNI")]
    InvalidSni,
    /// Self-signed certificate generation failed.
    #[error("certificate generation failed")]
    CertificateGeneration,
    /// The certificate and private key could not be used together.
    #[error("invalid TLS certificate or key")]
    InvalidCertificateOrKey,
    /// The pinned certificate could not be added to the root store.
    #[error("invalid pinned certificate")]
    InvalidPinnedCertificate,
    /// Only one of the certificate and key files exists.
    #[error("certificate and key must both exist")]
    IncompleteIdentity,
    /// An identity file exceeds the 64 KiB limit.
    #[error("identity file exceeds 64 KiB")]
    IdentityFileTooLarge,
    /// An identity file could not be read or written.
    #[error("identity file I/O failed")]
    IdentityIo,
    /// A loaded identity file is corrupt or the certificate and key do not match.
    #[error("invalid TLS certificate or key file")]
    InvalidIdentity,
    /// Rustls rejected the requested TLS 1.3 configuration.
    #[error("TLS configuration failed")]
    Configuration,
}

fn aws_lc_rs_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<Arc<rustls::crypto::CryptoProvider>> =
        std::sync::OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        // Prefer AES-128-GCM, then AES-256-GCM, then ChaCha20; keep every suite.
        provider
            .cipher_suites
            .sort_by_key(|suite| match suite.suite() {
                rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 => 0,
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 => 1,
                rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => 2,
                _ => 3,
            });
        // Put X25519 first so ClientHello includes an X25519 key share and
        // avoids HelloRetryRequest; keep the post-quantum groups in the list.
        if let Some(pos) = provider
            .kx_groups
            .iter()
            .position(|group| group.name() == rustls::NamedGroup::X25519)
        {
            let x25519 = provider.kx_groups.remove(pos);
            provider.kx_groups.insert(0, x25519);
        }
        Arc::new(provider)
    }))
}

/// Parse an SNI string into a static rustls [`ServerName`].
///
/// Rejects empty strings and strings that are neither a valid DNS name nor an
/// IP address.
pub fn server_name_from_str(sni: &str) -> Result<ServerName<'static>, V2TlsError> {
    ServerName::try_from(sni.to_owned()).map_err(|_| V2TlsError::InvalidSni)
}

/// Compute the SHA-256 fingerprint of a DER-encoded certificate.
pub fn cert_fingerprint_sha256(cert: &CertificateDer<'_>) -> [u8; 32] {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert.as_ref());
    let mut fingerprint = [0u8; 32];
    fingerprint.copy_from_slice(digest.as_ref());
    fingerprint
}

/// Encode a certificate SHA-256 fingerprint as unpadded base64url.
pub fn encode_cert_pin(cert: &CertificateDer<'_>) -> String {
    URL_SAFE_NO_PAD.encode(cert_fingerprint_sha256(cert))
}

/// Verify a certificate against an unpadded base64url SHA-256 pin.
///
/// Malformed pins return `false`, and valid pins are compared in constant
/// time.
pub fn verify_cert_pin(cert: &CertificateDer<'_>, expected_pin: &str) -> bool {
    let Ok(expected) = decode_cert_pin(expected_pin) else {
        return false;
    };
    let actual = cert_fingerprint_sha256(cert);
    bool::from(actual.as_slice().ct_eq(expected.as_slice()))
}

fn read_identity_file(path: &Path) -> Result<Vec<u8>, V2TlsError> {
    let file = fs::File::open(path).map_err(|_| V2TlsError::IdentityIo)?;
    let mut bytes = Vec::new();
    file.take((MAX_IDENTITY_FILE_SIZE + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| V2TlsError::IdentityIo)?;
    if bytes.len() > MAX_IDENTITY_FILE_SIZE {
        return Err(V2TlsError::IdentityFileTooLarge);
    }
    Ok(bytes)
}

fn write_identity_file(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<(), V2TlsError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|_| V2TlsError::IdentityIo)?;
    }

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let mut file = options.open(path).map_err(|_| V2TlsError::IdentityIo)?;
    if file.write_all(bytes).is_err() {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(V2TlsError::IdentityIo);
    }
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        if file
            .set_permissions(fs::Permissions::from_mode(mode))
            .is_err()
        {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(V2TlsError::IdentityIo);
        }
    }
    Ok(())
}

/// Load an existing DER certificate and PKCS#8 key, or generate and save a new
/// self-signed pair for `sni`.
///
/// Fails closed when only one file exists, when either file exceeds 64 KiB, or
/// when the files are corrupt or mismatched. Newly generated private keys are
/// saved with mode `0600` on Unix.
pub fn load_or_generate_self_signed(
    cert_path: &Path,
    key_path: &Path,
    sni: &str,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), V2TlsError> {
    let cert_exists = cert_path.try_exists().map_err(|_| V2TlsError::IdentityIo)?;
    let key_exists = key_path.try_exists().map_err(|_| V2TlsError::IdentityIo)?;

    match (cert_exists, key_exists) {
        (true, true) => {
            let cert_bytes = read_identity_file(cert_path)?;
            let key_bytes = read_identity_file(key_path)?;
            let cert = CertificateDer::from(cert_bytes);
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes));
            build_server_config(cert.clone(), key.clone_key())
                .map_err(|_| V2TlsError::InvalidIdentity)?;
            Ok((cert, key))
        }
        (false, false) => {
            let (cert, key) = generate_self_signed(sni)?;
            write_identity_file(cert_path, cert.as_ref(), None)?;
            if let Err(err) = write_identity_file(key_path, key.secret_der(), Some(0o600)) {
                let _ = fs::remove_file(cert_path);
                return Err(err);
            }
            Ok((cert, key))
        }
        _ => Err(V2TlsError::IncompleteIdentity),
    }
}

/// Generate a self-signed certificate and PKCS#8 private key for `sni`.
///
/// The generated certificate carries `sni` as its subject alternative name so
/// a client pinned to this certificate with
/// [`build_client_config_pinned`] can verify both the signature and hostname.
pub fn generate_self_signed(
    sni: &str,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), V2TlsError> {
    server_name_from_str(sni)?;
    let certified = rcgen::generate_simple_self_signed(vec![sni.to_owned()])
        .map_err(|_| V2TlsError::CertificateGeneration)?;
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    Ok((cert, key))
}

/// Build a TLS 1.3-only server configuration without client authentication.
///
/// Uses the `aws-lc-rs` provider and serves exactly the supplied certificate
/// chain (leaf first) and private key.
pub fn build_server_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<rustls::ServerConfig>, V2TlsError> {
    let mut config = rustls::ServerConfig::builder_with_provider(aws_lc_rs_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| V2TlsError::Configuration)?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|_| V2TlsError::InvalidCertificateOrKey)?;
    // Required so a Direct connection can hand traffic to Linux kTLS after
    // flushing the framed handshake; Control and Bulk never call extraction.
    config.enable_secret_extraction = true;
    // One ticket allows safe TLS 1.3 PSK session resumption with less per-connection
    // ticket overhead; 0-RTT early data stays disabled.
    config.send_tls13_tickets = 1;
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// Build a TLS 1.3-only client configuration pinned to a single certificate.
///
/// The provided certificate is the only trust anchor. It verifies both the
/// certificate signature chain and the hostname, so the server certificate must
/// include the client's SNI in its SAN (for example via
/// [`generate_self_signed`] with the same SNI) or the handshake will fail.
pub fn build_client_config_pinned(
    cert_der: CertificateDer<'static>,
) -> Result<Arc<rustls::ClientConfig>, V2TlsError> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(cert_der)
        .map_err(|_| V2TlsError::InvalidPinnedCertificate)?;
    let mut config = rustls::ClientConfig::builder_with_provider(aws_lc_rs_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| V2TlsError::Configuration)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // Required so a Direct connection can hand traffic to Linux kTLS after
    // receiving DirectAck; Control and Bulk never call extraction.
    config.enable_secret_extraction = true;
    // Keep PSK resumption in memory only; 0-RTT early data stays disabled.
    config.resumption = rustls::client::Resumption::in_memory_sessions(256);
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

/// Decode a canonical 43-char unpadded base64url SHA-256 certificate pin into 32 bytes.
pub fn decode_cert_pin(pin: &str) -> Result<[u8; 32], V2TlsError> {
    if pin.len() != 43 || pin.contains('=') {
        return Err(V2TlsError::InvalidPinnedCertificate);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(pin)
        .map_err(|_| V2TlsError::InvalidPinnedCertificate)?;
    decoded
        .as_slice()
        .try_into()
        .map_err(|_| V2TlsError::InvalidPinnedCertificate)
}

/// Build a TLS 1.3-only client configuration pinned solely to a leaf certificate's
/// SHA-256 fingerprint (as carried in `beam2://...?pin=...`).
///
/// The leaf certificate digest is compared in constant time; TLS 1.3 handshake
/// signatures are verified via `aws-lc-rs`, and TLS 1.2 signatures are rejected.
pub fn build_client_config_pinned_sha256(
    expected_pin: [u8; 32],
) -> Result<Arc<rustls::ClientConfig>, V2TlsError> {
    let provider = aws_lc_rs_provider();
    let verifier = Arc::new(Sha256PinVerifier {
        expected_pin,
        algorithms: provider.signature_verification_algorithms,
    });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| V2TlsError::Configuration)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    // Required so a Direct connection can hand traffic to Linux kTLS after
    // receiving DirectAck; Control and Bulk never call extraction.
    config.enable_secret_extraction = true;
    // Keep PSK resumption in memory only; 0-RTT early data stays disabled.
    config.resumption = rustls::client::Resumption::in_memory_sessions(256);
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct Sha256PinVerifier {
    expected_pin: [u8; 32],
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for Sha256PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let actual = cert_fingerprint_sha256(end_entity);
        if bool::from(actual.ct_eq(&self.expected_pin)) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::InvalidMessage(
            rustls::InvalidMessage::InvalidContentType,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use rustls::{ClientConnection, ProtocolVersion, ServerConnection};

    use super::*;

    struct HandshakeResult {
        client_kind: rustls::HandshakeKind,
        server_kind: rustls::HandshakeKind,
        client_suite: rustls::CipherSuite,
        server_suite: rustls::CipherSuite,
        client_group: rustls::NamedGroup,
        server_group: rustls::NamedGroup,
    }

    fn handshake(
        server_config: Arc<rustls::ServerConfig>,
        client_config: Arc<rustls::ClientConfig>,
        sni: &str,
    ) -> Result<HandshakeResult, rustls::Error> {
        let mut server = ServerConnection::new(server_config)?;
        let server_name = server_name_from_str(sni).expect("valid test SNI");
        let mut client = ClientConnection::new(client_config, server_name)?;

        for _ in 0..16 {
            let mut c2s = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut c2s).expect("client write");
            }
            let mut cursor = Cursor::new(c2s.as_slice());
            while (cursor.position() as usize) < c2s.len() {
                if server.read_tls(&mut cursor).expect("server read") == 0 {
                    break;
                }
            }
            server.process_new_packets()?;

            let mut s2c = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut s2c).expect("server write");
            }
            let mut cursor = Cursor::new(s2c.as_slice());
            while (cursor.position() as usize) < s2c.len() {
                if client.read_tls(&mut cursor).expect("client read") == 0 {
                    break;
                }
            }
            client.process_new_packets()?;

            if !client.is_handshaking() && !server.is_handshaking() {
                assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
                assert_eq!(server.protocol_version(), Some(ProtocolVersion::TLSv1_3));
                let client_kind = client.handshake_kind().ok_or_else(|| {
                    rustls::Error::General("client handshake kind missing".to_owned())
                })?;
                let server_kind = server.handshake_kind().ok_or_else(|| {
                    rustls::Error::General("server handshake kind missing".to_owned())
                })?;
                let missing = |what: &str| rustls::Error::General(format!("{what} missing"));
                return Ok(HandshakeResult {
                    client_kind,
                    server_kind,
                    client_suite: client
                        .negotiated_cipher_suite()
                        .map(|suite| suite.suite())
                        .ok_or_else(|| missing("client cipher suite"))?,
                    server_suite: server
                        .negotiated_cipher_suite()
                        .map(|suite| suite.suite())
                        .ok_or_else(|| missing("server cipher suite"))?,
                    client_group: client
                        .negotiated_key_exchange_group()
                        .map(|group| group.name())
                        .ok_or_else(|| missing("client key exchange group"))?,
                    server_group: server
                        .negotiated_key_exchange_group()
                        .map(|group| group.name())
                        .ok_or_else(|| missing("server key exchange group"))?,
                });
            }
        }
        Err(rustls::Error::General(
            "handshake did not complete".to_owned(),
        ))
    }

    #[test]
    fn generates_self_signed_certificate_and_key() {
        let (cert, key) = generate_self_signed("whatsapp.net").expect("certificate");
        assert!(!cert.as_ref().is_empty());
        let key_bytes = match &key {
            PrivateKeyDer::Pkcs8(inner) => inner.secret_pkcs8_der(),
            other => panic!("unexpected key type: {other:?}"),
        };
        assert!(!key_bytes.is_empty());
    }

    #[test]
    fn builds_tls13_configs_and_completes_pinned_handshake() {
        let (cert, key) = generate_self_signed("whatsapp.net").expect("certificate");
        let server_config = build_server_config(cert.clone(), key).expect("server config");
        let client_config = build_client_config_pinned(cert).expect("client config");

        handshake(server_config.clone(), client_config.clone(), "whatsapp.net")
            .expect("handshake with matching SNI");

        assert!(
            handshake(server_config, client_config, "example.com",).is_err(),
            "pinned client must reject a certificate whose SAN does not match SNI"
        );
    }

    #[test]
    fn provider_prefers_aes128_gcm_and_x25519() {
        let provider = aws_lc_rs_provider();
        let suites: Vec<_> = provider
            .cipher_suites
            .iter()
            .take(3)
            .map(|suite| suite.suite())
            .collect();
        assert_eq!(
            suites,
            vec![
                rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ]
        );
        assert_eq!(provider.kx_groups[0].name(), rustls::NamedGroup::X25519);
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|group| group.name() == rustls::NamedGroup::X25519MLKEM768),
            "post-quantum X25519MLKEM768 must stay in the provider list"
        );
    }

    #[test]
    fn resumption_enabled_and_early_data_disabled() {
        let (cert, key) = generate_self_signed("whatsapp.net").expect("certificate");
        let pin = cert_fingerprint_sha256(&cert);
        let server_config = build_server_config(cert.clone(), key).expect("server config");
        let pinned_client = build_client_config_pinned(cert).expect("pinned client config");
        let sha256_client = build_client_config_pinned_sha256(pin).expect("sha256 client config");

        assert_eq!(server_config.send_tls13_tickets, 1);
        assert_eq!(server_config.max_early_data_size, 0);
        assert!(server_config.enable_secret_extraction);
        assert!(pinned_client.enable_secret_extraction);
        assert!(sha256_client.enable_secret_extraction);
        assert!(!pinned_client.enable_early_data);
        assert!(!sha256_client.enable_early_data);

        for client_config in [pinned_client, sha256_client] {
            let first = handshake(
                Arc::clone(&server_config),
                Arc::clone(&client_config),
                "whatsapp.net",
            )
            .expect("first handshake");
            assert_eq!(first.client_kind, rustls::HandshakeKind::Full);
            assert_eq!(first.server_kind, rustls::HandshakeKind::Full);
            assert_eq!(
                first.client_suite,
                rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
            );
            assert_eq!(
                first.server_suite,
                rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
            );
            assert_eq!(first.client_group, rustls::NamedGroup::X25519);
            assert_eq!(first.server_group, rustls::NamedGroup::X25519);

            let resumed = handshake(
                Arc::clone(&server_config),
                Arc::clone(&client_config),
                "whatsapp.net",
            )
            .expect("resumed handshake");
            assert_eq!(resumed.client_kind, rustls::HandshakeKind::Resumed);
            assert_eq!(resumed.server_kind, rustls::HandshakeKind::Resumed);
            assert_eq!(
                resumed.client_suite,
                rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
            );
            assert_eq!(
                resumed.server_suite,
                rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
            );
            assert_eq!(resumed.client_group, rustls::NamedGroup::X25519);
            assert_eq!(resumed.server_group, rustls::NamedGroup::X25519);
        }
    }

    #[test]
    fn rejects_invalid_sni() {
        assert!(matches!(
            server_name_from_str(""),
            Err(V2TlsError::InvalidSni)
        ));
        assert!(matches!(
            server_name_from_str("not a valid sni!"),
            Err(V2TlsError::InvalidSni)
        ));
        assert!(matches!(
            generate_self_signed("bad name"),
            Err(V2TlsError::InvalidSni)
        ));
    }

    #[test]
    fn fingerprint_and_pin_round_trip() {
        let (cert, _) = generate_self_signed("whatsapp.net").expect("certificate");
        let fingerprint = cert_fingerprint_sha256(&cert);
        let pin = encode_cert_pin(&cert);
        assert_eq!(pin, URL_SAFE_NO_PAD.encode(fingerprint));
        assert!(verify_cert_pin(&cert, &pin));
    }

    #[test]
    fn certificate_pin_mismatch_is_rejected() {
        let (cert_a, _) = generate_self_signed("whatsapp.net").expect("certificate");
        let (cert_b, _) = generate_self_signed("whatsapp.net").expect("certificate");
        let pin_a = encode_cert_pin(&cert_a);
        assert!(!verify_cert_pin(&cert_b, &pin_a));

        let mut changes = pin_a.into_bytes();
        changes[0] = if changes[0] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(changes).expect("utf8 pin");
        assert!(!verify_cert_pin(&cert_a, &tampered));
        assert!(!verify_cert_pin(&cert_a, "not a valid pin"));
    }

    #[test]
    fn creates_and_reloads_identity_equal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("cert.der");
        let key_path = dir.path().join("key.der");

        let (cert, key) =
            load_or_generate_self_signed(&cert_path, &key_path, "whatsapp.net").expect("create");
        let (reloaded_cert, reloaded_key) =
            load_or_generate_self_signed(&cert_path, &key_path, "whatsapp.net").expect("reload");

        assert_eq!(cert.as_ref(), reloaded_cert.as_ref());
        assert_eq!(key.secret_der(), reloaded_key.secret_der());
    }

    #[test]
    fn rejects_when_only_one_identity_file_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("cert.der");
        let key_path = dir.path().join("key.der");
        std::fs::write(&cert_path, b"only cert").expect("write cert");
        assert!(matches!(
            load_or_generate_self_signed(&cert_path, &key_path, "whatsapp.net"),
            Err(V2TlsError::IncompleteIdentity)
        ));

        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("cert.der");
        let key_path = dir.path().join("key.der");
        std::fs::write(&key_path, b"only key").expect("write key");
        assert!(matches!(
            load_or_generate_self_signed(&cert_path, &key_path, "whatsapp.net"),
            Err(V2TlsError::IncompleteIdentity)
        ));
    }

    #[test]
    fn rejects_corrupt_identity_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("cert.der");
        let key_path = dir.path().join("key.der");
        std::fs::write(&cert_path, b"corrupt cert").expect("write cert");
        std::fs::write(&key_path, b"corrupt key").expect("write key");
        assert!(matches!(
            load_or_generate_self_signed(&cert_path, &key_path, "whatsapp.net"),
            Err(V2TlsError::InvalidIdentity)
        ));
    }

    #[test]
    fn rejects_oversized_identity_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("cert.der");
        let key_path = dir.path().join("key.der");
        std::fs::write(&cert_path, vec![0u8; MAX_IDENTITY_FILE_SIZE + 1]).expect("write cert");
        std::fs::write(&key_path, b"key").expect("write key");
        assert!(matches!(
            load_or_generate_self_signed(&cert_path, &key_path, "whatsapp.net"),
            Err(V2TlsError::IdentityFileTooLarge)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn generated_key_file_has_mode_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("cert.der");
        let key_path = dir.path().join("key.der");
        load_or_generate_self_signed(&cert_path, &key_path, "whatsapp.net").expect("create");

        let mode = std::fs::metadata(&key_path)
            .expect("key metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn sha256_pin_verifier_accepts_matching_pin_and_rejects_mismatch() {
        let (cert, key) = generate_self_signed("whatsapp.net").expect("cert");
        let pin_str = encode_cert_pin(&cert);
        let pin_bytes = decode_cert_pin(&pin_str).expect("decode pin");
        assert_eq!(pin_bytes, cert_fingerprint_sha256(&cert));

        let server_cfg = build_server_config(cert, key).expect("server cfg");
        let ok_client = build_client_config_pinned_sha256(pin_bytes).expect("ok client");
        assert!(handshake(Arc::clone(&server_cfg), ok_client, "whatsapp.net").is_ok());

        let mut wrong_pin = pin_bytes;
        wrong_pin[0] ^= 0xff;
        let bad_client = build_client_config_pinned_sha256(wrong_pin).expect("bad client");
        assert!(handshake(server_cfg, bad_client, "whatsapp.net").is_err());

        assert!(decode_cert_pin("short").is_err());
        assert!(decode_cert_pin(&format!("{pin_str}=")).is_err());
    }
}

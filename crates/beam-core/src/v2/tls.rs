//! TLS 1.3 helpers for Beam v2.
//!
//! Beam v2 uses TLS 1.3 only with the `aws-lc-rs` provider. Certificates are
//! self-signed and pinned: clients trust exactly one configured leaf
//! certificate, and the certificate SAN must match the configured SNI.

use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use thiserror::Error;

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
    /// Rustls rejected the requested TLS 1.3 configuration.
    #[error("TLS configuration failed")]
    Configuration,
}

fn aws_lc_rs_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Parse an SNI string into a static rustls [`ServerName`].
///
/// Rejects empty strings and strings that are neither a valid DNS name nor an
/// IP address.
pub fn server_name_from_str(sni: &str) -> Result<ServerName<'static>, V2TlsError> {
    ServerName::try_from(sni.to_owned()).map_err(|_| V2TlsError::InvalidSni)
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
    let config = rustls::ServerConfig::builder_with_provider(aws_lc_rs_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| V2TlsError::Configuration)?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|_| V2TlsError::InvalidCertificateOrKey)?;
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
    let config = rustls::ClientConfig::builder_with_provider(aws_lc_rs_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| V2TlsError::Configuration)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use rustls::{ClientConnection, ProtocolVersion, ServerConnection};

    use super::*;

    fn handshake(
        server_config: Arc<rustls::ServerConfig>,
        client_config: Arc<rustls::ClientConfig>,
        sni: &str,
    ) -> Result<(), rustls::Error> {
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
                return Ok(());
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
}

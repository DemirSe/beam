#![allow(dead_code)]

//! Shared in-process Beam v2 test server harness for integration tests.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use beam_core::v2::auth::{IdentityStore, UserIdentity};
use beam_core::v2::server::{V2ServerConfig, handle_connection};
use beam_core::v2::tls::{build_server_config, encode_cert_pin, generate_self_signed};
use beam_tun::V2EngineConfig;
use tokio::net::TcpListener;

const TEST_KEY_B64: &str = "ERgfJi00O0JJUFdeZWxzeoGIj5adpKuyucDHztXc4-o";
const TEST_SNI: &str = "whatsapp.net";
/// Offline v2 link with a valid key and pin; only used to build a transport
/// that never completes a dial.
const OFFLINE_V2_LINK: &str = "beam2://\
AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw@203.0.113.10:8443?sni=whatsapp.net&\
pin=ERERERERERERERERERERERERERERERERERERERERERE";

/// Builds a v2 engine config pointed at `addr`; no server is required when the
/// test never dials it.
pub fn dummy_v2_config(addr: SocketAddr) -> Arc<V2EngineConfig> {
    let parsed = beam_core::v2::link::parse(OFFLINE_V2_LINK).expect("parse offline v2 link");
    Arc::new(V2EngineConfig::from_link(&parsed, [addr], None).expect("v2 engine config"))
}

/// Starts a loopback v2 server with a generated cert and returns its engine
/// config plus the accept-loop task handle.
pub async fn start_test_v2_server() -> (SocketAddr, Arc<V2EngineConfig>, tokio::task::JoinHandle<()>)
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test v2 server");
    let addr = listener.local_addr().expect("test v2 server addr");
    let (cert, key) = generate_self_signed(TEST_SNI).expect("self-signed cert");
    let pin = encode_cert_pin(&cert);
    let tls = build_server_config(cert, key).expect("server TLS config");
    let link = format!("beam2://{TEST_KEY_B64}@{addr}?sni={TEST_SNI}&pin={pin}");
    let parsed = beam_core::v2::link::parse(&link).expect("parse test v2 link");
    let identity = UserIdentity {
        name: "test".to_owned(),
        key: parsed.key.clone(),
    };
    let identities =
        Arc::new(IdentityStore::from_identities(vec![identity]).expect("identity store"));
    let server_config =
        Arc::new(V2ServerConfig::new(tls, identities).with_allow_private_egress(true));
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let config = Arc::clone(&server_config);
            tokio::spawn(async move {
                let _ = handle_connection(stream, config).await;
            });
        }
    });
    let config =
        Arc::new(V2EngineConfig::from_link(&parsed, [addr], None).expect("v2 engine config"));
    (addr, config, task)
}

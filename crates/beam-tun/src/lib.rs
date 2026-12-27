#![forbid(unsafe_code)]

//! Platform-independent TUN packet engine for `beam-client`.
//!
//! Translates raw Layer 3 IPv4/IPv6 packets from a [`device::TunDevice`] into:
//! - TCP streams through a pluggable [`stack::NetStack`] (default:
//!   [`proxy_tcp::ProxyTcpStack`], RFC 7323 Window Scaling, zero external TCP
//!   stack dependencies), relayed over `beam_core::client::dial_tcp`.
//! - UDP datagrams through [`udp::UdpNatBridge`], relayed directly over
//!   `beam_core::client::XudpClient` (full-cone, non-blocking reconnect).
//! - Immediate ICMP/ICMPv6 Port Unreachable replies for UDP/443 when
//!   `reject_quic` is enabled.

pub mod device;
pub mod dns;
pub mod engine;
pub mod packet;
pub mod proxy_tcp;
pub mod ratelimit;
pub mod reassembly;
pub mod router;
pub mod rx_batch;
pub mod stack;
pub mod stats;
pub mod udp;
pub mod v2_transport;

pub use beam_core::client::SocketProtector;
pub use device::{MemoryTun, TUN_TX_WRITABLE_TIMEOUT, TunDevice};
pub use dns::{DnsConfig, DnsInterceptor, DnsUpstream};
pub use engine::{
    DialFailure, DialFailureKind, DialFailureStage, EngineError, EngineTelemetry,
    TelemetrySnapshot, TunEngineConfig, TunnelActivity, run_tun_engine,
    run_tun_engine_with_activity, run_tun_engine_with_activity_and_transport,
    run_tun_engine_with_telemetry, run_tun_engine_with_telemetry_and_candidate_epoch,
    run_tun_engine_with_telemetry_and_candidate_epoch_and_transport, run_tun_engine_with_transport,
};
pub use proxy_tcp::ProxyTcpStack;
pub use ratelimit::RateLimiter;
pub use router::{ExcludeIps, IpNet, RouteDecision, RoutePolicy, TUN_V6_NET};
pub use rx_batch::{
    BatchDecoder, RX_BATCH_FRAME_LEN, RX_BATCH_MAX_BYTES, RX_BATCH_MAX_PACKET_LEN,
    RX_BATCH_MAX_PACKETS, pop_frame, push_frame, push_frame_forced,
};
pub use stack::{AcceptedTcpStream, NetStack, TcpStackConfig, TunTcpStream};
pub use stats::{DnsCounters, DnsSnapshot, DropCounters, DropSnapshot};
pub use udp::{
    DEFAULT_XUDP_SHARDS, MAX_XUDP_SHARDS, MOBILE_XUDP_SHARDS, UdpBridgeConfig, UdpNatBridge,
};
pub use v2_transport::{
    TransportCandidates, TunTransport, V2EngineConfig, V2Transport, V2UdpConnection, V2UdpNatBridge,
};

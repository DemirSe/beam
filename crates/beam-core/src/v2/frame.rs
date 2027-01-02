//! Beam v2 frame wire codec.
//!
//! A frame body is an explicit 1-byte type tag followed by big-endian fields.
//! On stream transports [`read_frame`] and [`write_frame`] prefix each body
//! with a 4-byte big-endian length. Hostile length prefixes are rejected
//! before any body allocation, and every allocation is bounded by
//! [`MAX_ENCODED_FRAME_LEN`], [`MAX_FRAME_PAYLOAD`], and
//! [`MAX_TLS_ALIGNED_STREAM_PAYLOAD`].

use std::io::ErrorKind;
use std::net::Ipv4Addr;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{MAX_FRAME_PAYLOAD, MAX_TARGET_LEN, NONCE_LEN, TAG_LEN};

const FRAME_TAG_AUTH_HELLO: u8 = 1;
const FRAME_TAG_AUTH_ACK: u8 = 2;
const FRAME_TAG_STREAM_OPEN: u8 = 3;
const FRAME_TAG_STREAM_DATA: u8 = 4;
const FRAME_TAG_STREAM_CLOSE: u8 = 5;
const FRAME_TAG_UDP_DATAGRAM: u8 = 6;
const FRAME_TAG_PING: u8 = 7;
const FRAME_TAG_PONG: u8 = 8;
const FRAME_TAG_STREAM_HALF_CLOSE: u8 = 9;
const FRAME_TAG_DIRECT_OPEN: u8 = 10;
const FRAME_TAG_DIRECT_ACK: u8 = 11;

const TARGET_TAG_IPV4: u8 = 1;
const TARGET_TAG_DOMAIN: u8 = 2;

const MAX_TARGET_ENCODED_LEN: usize = 1 + 1 + 2 + MAX_TARGET_LEN;
const MAX_UDP_HEADER_LEN: usize = 1 + 4 + MAX_TARGET_ENCODED_LEN + 2;

/// Maximum encoded frame body length, excluding the 4-byte stream prefix.
pub const MAX_ENCODED_FRAME_LEN: usize = 1 + 4 + MAX_TARGET_ENCODED_LEN + 2 + MAX_FRAME_PAYLOAD;

/// Maximum `StreamData` payload that fits in one 16 KiB TLS record together
/// with its 4-byte length prefix and 7-byte frame header.
pub const MAX_TLS_ALIGNED_STREAM_PAYLOAD: usize = 16_384 - 4 - 7;

/// Logical channel carried by a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ChannelKind {
    /// Interactive control traffic.
    Control = 1,
    /// Bulk transfer traffic.
    Bulk = 2,
    /// Dedicated raw TCP+TLS 1.3 data plane.
    Direct = 3,
}

impl ChannelKind {
    fn from_u8(value: u8) -> Result<Self, FrameError> {
        match value {
            1 => Ok(Self::Control),
            2 => Ok(Self::Bulk),
            3 => Ok(Self::Direct),
            other => Err(FrameError::InvalidChannel(other)),
        }
    }

    const fn as_u8(self) -> u8 {
        match self {
            Self::Control => 1,
            Self::Bulk => 2,
            Self::Direct => 3,
        }
    }
}

/// Authentication outcome code carried by [`Frame::AuthAck`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AuthCode {
    /// Authentication succeeded.
    Ok = 0,
    /// The peer protocol version is not supported.
    VersionMismatch = 1,
}

impl AuthCode {
    fn from_u8(value: u8) -> Result<Self, FrameError> {
        match value {
            0 => Ok(Self::Ok),
            1 => Ok(Self::VersionMismatch),
            other => Err(FrameError::InvalidAuthCode(other)),
        }
    }

    const fn as_u8(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::VersionMismatch => 1,
        }
    }
}

/// Stream close reason code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CloseCode {
    /// Normal close.
    Normal = 0,
    /// Connection reset by peer.
    Reset = 1,
    /// Stream rejected.
    Rejected = 2,
    /// Egress is blocked by policy.
    EgressBlocked = 3,
    /// Stream timed out.
    Timeout = 4,
}

impl CloseCode {
    fn from_u8(value: u8) -> Result<Self, FrameError> {
        match value {
            0 => Ok(Self::Normal),
            1 => Ok(Self::Reset),
            2 => Ok(Self::Rejected),
            3 => Ok(Self::EgressBlocked),
            4 => Ok(Self::Timeout),
            other => Err(FrameError::InvalidCloseCode(other)),
        }
    }

    const fn as_u8(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::Reset => 1,
            Self::Rejected => 2,
            Self::EgressBlocked => 3,
            Self::Timeout => 4,
        }
    }
}

/// Outcome code carried by [`Frame::DirectAck`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DirectAckCode {
    /// The dedicated direct stream is open.
    Ok = 0,
    /// The target was rejected or could not be dialed.
    Rejected = 1,
    /// The server does not support dedicated direct streams.
    Unsupported = 2,
    /// The per-user direct connection limit was reached or the target is
    /// temporarily marked huge after a kTLS write-unit cap.
    Limit = 3,
}

impl DirectAckCode {
    fn from_u8(value: u8) -> Result<Self, FrameError> {
        match value {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Rejected),
            2 => Ok(Self::Unsupported),
            3 => Ok(Self::Limit),
            other => Err(FrameError::InvalidDirectAckCode(other)),
        }
    }

    const fn as_u8(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::Rejected => 1,
            Self::Unsupported => 2,
            Self::Limit => 3,
        }
    }
}

/// Validated stream or datagram target. IPv6 is intentionally unsupported.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    /// IPv4 address and nonzero port.
    Ipv4(Ipv4Addr, u16),
    /// Domain name and nonzero port.
    Domain(String, u16),
}

/// Beam v2 frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    /// Client authentication hello.
    AuthHello {
        /// Protocol version.
        version: u8,
        /// Logical channel kind.
        channel: ChannelKind,
        /// Unix timestamp in seconds.
        timestamp_secs: u64,
        /// Random nonce.
        nonce: [u8; NONCE_LEN],
        /// Authentication tag.
        mac: [u8; TAG_LEN],
    },
    /// Server authentication acknowledgement.
    AuthAck {
        /// Protocol version.
        version: u8,
        /// Whether authentication succeeded.
        ok: bool,
        /// Authentication outcome code.
        code: AuthCode,
    },
    /// Open a TCP stream to a target.
    StreamOpen {
        /// Stream identifier.
        stream_id: u32,
        /// Destination address.
        target: TargetAddr,
    },
    /// Carry TCP stream bytes.
    StreamData {
        /// Stream identifier.
        stream_id: u32,
        /// Payload bytes, at most [`MAX_FRAME_PAYLOAD`].
        data: Bytes,
    },
    /// Half-close a TCP stream: the sender will send no more `StreamData`,
    /// but the reverse direction stays open.
    StreamHalfClose {
        /// Stream identifier.
        stream_id: u32,
    },
    /// Fully close or abort a TCP stream.
    StreamClose {
        /// Stream identifier.
        stream_id: u32,
        /// Close reason.
        code: CloseCode,
    },
    /// Carry a UDP datagram to a target.
    UdpDatagram {
        /// Stream identifier.
        stream_id: u32,
        /// Destination address.
        target: TargetAddr,
        /// Payload bytes, at most [`MAX_FRAME_PAYLOAD`].
        data: Bytes,
    },
    /// Keepalive ping.
    Ping {
        /// Sequence number.
        seq: u64,
    },
    /// Keepalive pong.
    Pong {
        /// Sequence number.
        seq: u64,
    },
    /// Open the single direct TCP stream on a `Direct` channel.
    DirectOpen {
        /// Destination address.
        target: TargetAddr,
    },
    /// Response to [`Frame::DirectOpen`].
    DirectAck {
        /// Whether the direct stream was opened.
        ok: bool,
        /// Direct open outcome code.
        code: DirectAckCode,
    },
}

impl Frame {
    /// Returns whether this frame is valid on `channel`.
    pub fn is_valid_for_channel(&self, channel: ChannelKind) -> bool {
        match channel {
            ChannelKind::Direct => {
                matches!(self, Self::DirectOpen { .. } | Self::DirectAck { .. })
            }
            ChannelKind::Control | ChannelKind::Bulk => {
                !matches!(self, Self::DirectOpen { .. } | Self::DirectAck { .. })
            }
        }
    }

    /// Rejects a frame that is not valid on `channel`.
    pub fn validate_for_channel(&self, channel: ChannelKind) -> Result<(), FrameError> {
        if self.is_valid_for_channel(channel) {
            Ok(())
        } else {
            Err(FrameError::WrongChannel)
        }
    }
}

/// Errors from frame encoding, decoding, and stream I/O.
///
/// Error messages contain only static text and numeric fields, never frame
/// payloads, nonces, tags, or domain contents.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// Underlying stream I/O error.
    #[error("frame i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// Input ended before the frame was complete.
    #[error("truncated frame")]
    Truncated,
    /// A stream length prefix was zero.
    #[error("invalid frame length 0")]
    InvalidLength,
    /// `AuthAck.ok` disagrees with `AuthAck.code`.
    #[error("inconsistent auth ack status and code")]
    InvalidAuthAck,
    /// Encoded frame or length prefix exceeds [`MAX_ENCODED_FRAME_LEN`].
    #[error("encoded frame length {0} exceeds maximum")]
    FrameTooLarge(usize),
    /// Payload exceeds [`MAX_FRAME_PAYLOAD`].
    #[error("frame payload length {0} exceeds maximum")]
    PayloadTooLarge(usize),
    /// Unknown frame type tag.
    #[error("unknown frame tag {0}")]
    UnknownTag(u8),
    /// Unknown channel kind discriminant.
    #[error("invalid channel kind {0}")]
    InvalidChannel(u8),
    /// Unknown authentication code discriminant.
    #[error("invalid auth code {0}")]
    InvalidAuthCode(u8),
    /// Unknown direct acknowledgement code discriminant.
    #[error("invalid direct ack code {0}")]
    InvalidDirectAckCode(u8),
    /// `DirectAck.ok` disagrees with `DirectAck.code`.
    #[error("inconsistent direct ack status and code")]
    InvalidDirectAck,
    /// Frame is not allowed on the connection's channel.
    #[error("frame is not valid on this channel")]
    WrongChannel,
    /// Unknown close code discriminant.
    #[error("invalid close code {0}")]
    InvalidCloseCode(u8),
    /// Boolean field was neither 0 nor 1.
    #[error("invalid boolean value {0}")]
    InvalidBool(u8),
    /// Unknown target address tag.
    #[error("unknown target tag {0}")]
    UnknownTargetTag(u8),
    /// Target domain was empty, invalid UTF-8, too long, or contained
    /// whitespace or control characters.
    #[error("invalid target domain")]
    InvalidDomain,
    /// Target port was zero.
    #[error("invalid target port")]
    InvalidPort,
    /// Bytes remained after decoding a frame.
    #[error("trailing bytes after frame")]
    TrailingBytes,
}

/// Encodes a frame body (without the stream length prefix) into `out`.
///
/// On validation failure `out` is left unchanged.
pub fn encode_frame(frame: &Frame, out: &mut Vec<u8>) -> Result<(), FrameError> {
    match frame {
        Frame::AuthHello {
            version,
            channel,
            timestamp_secs,
            nonce,
            mac,
        } => {
            out.push(FRAME_TAG_AUTH_HELLO);
            out.push(*version);
            out.push(channel.as_u8());
            out.extend_from_slice(&timestamp_secs.to_be_bytes());
            out.extend_from_slice(nonce);
            out.extend_from_slice(mac);
        }
        Frame::AuthAck { version, ok, code } => {
            if *ok != (*code == AuthCode::Ok) {
                return Err(FrameError::InvalidAuthAck);
            }
            out.push(FRAME_TAG_AUTH_ACK);
            out.push(*version);
            out.push(u8::from(*ok));
            out.push(code.as_u8());
        }
        Frame::StreamOpen { stream_id, target } => {
            validate_target(target)?;
            out.push(FRAME_TAG_STREAM_OPEN);
            out.extend_from_slice(&stream_id.to_be_bytes());
            write_target(target, out)?;
        }
        Frame::StreamData { stream_id, data } => {
            let len = payload_len(data.len())?;
            out.push(FRAME_TAG_STREAM_DATA);
            out.extend_from_slice(&stream_id.to_be_bytes());
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(data);
        }
        Frame::StreamHalfClose { stream_id } => {
            out.push(FRAME_TAG_STREAM_HALF_CLOSE);
            out.extend_from_slice(&stream_id.to_be_bytes());
        }
        Frame::StreamClose { stream_id, code } => {
            out.push(FRAME_TAG_STREAM_CLOSE);
            out.extend_from_slice(&stream_id.to_be_bytes());
            out.push(code.as_u8());
        }
        Frame::UdpDatagram {
            stream_id,
            target,
            data,
        } => {
            let len = payload_len(data.len())?;
            validate_target(target)?;
            out.push(FRAME_TAG_UDP_DATAGRAM);
            out.extend_from_slice(&stream_id.to_be_bytes());
            write_target(target, out)?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(data);
        }
        Frame::Ping { seq } => {
            out.push(FRAME_TAG_PING);
            out.extend_from_slice(&seq.to_be_bytes());
        }
        Frame::Pong { seq } => {
            out.push(FRAME_TAG_PONG);
            out.extend_from_slice(&seq.to_be_bytes());
        }
        Frame::DirectOpen { target } => {
            validate_target(target)?;
            out.push(FRAME_TAG_DIRECT_OPEN);
            write_target(target, out)?;
        }
        Frame::DirectAck { ok, code } => {
            if *ok != (*code == DirectAckCode::Ok) {
                return Err(FrameError::InvalidDirectAck);
            }
            out.push(FRAME_TAG_DIRECT_ACK);
            out.push(u8::from(*ok));
            out.push(code.as_u8());
        }
    }
    Ok(())
}

/// Decodes exactly one frame body, rejecting trailing bytes.
pub fn decode_frame(bytes: &[u8]) -> Result<Frame, FrameError> {
    let mut decoder = Decoder::new(bytes);
    let tag = decoder.take_u8()?;
    let frame = match tag {
        FRAME_TAG_AUTH_HELLO => {
            let version = decoder.take_u8()?;
            let channel = ChannelKind::from_u8(decoder.take_u8()?)?;
            let timestamp_secs = decoder.take_u64()?;
            let nonce = decoder.take_array::<NONCE_LEN>()?;
            let mac = decoder.take_array::<TAG_LEN>()?;
            Frame::AuthHello {
                version,
                channel,
                timestamp_secs,
                nonce,
                mac,
            }
        }
        FRAME_TAG_AUTH_ACK => {
            let version = decoder.take_u8()?;
            let ok = match decoder.take_u8()? {
                0 => false,
                1 => true,
                other => return Err(FrameError::InvalidBool(other)),
            };
            let code = AuthCode::from_u8(decoder.take_u8()?)?;
            if ok != (code == AuthCode::Ok) {
                return Err(FrameError::InvalidAuthAck);
            }
            Frame::AuthAck { version, ok, code }
        }
        FRAME_TAG_STREAM_OPEN => {
            let stream_id = decoder.take_u32()?;
            let target = decode_target(&mut decoder)?;
            Frame::StreamOpen { stream_id, target }
        }
        FRAME_TAG_STREAM_DATA => {
            let stream_id = decoder.take_u32()?;
            let data = decode_payload(&mut decoder)?;
            Frame::StreamData { stream_id, data }
        }
        FRAME_TAG_STREAM_HALF_CLOSE => {
            let stream_id = decoder.take_u32()?;
            Frame::StreamHalfClose { stream_id }
        }
        FRAME_TAG_STREAM_CLOSE => {
            let stream_id = decoder.take_u32()?;
            let code = CloseCode::from_u8(decoder.take_u8()?)?;
            Frame::StreamClose { stream_id, code }
        }
        FRAME_TAG_UDP_DATAGRAM => {
            let stream_id = decoder.take_u32()?;
            let target = decode_target(&mut decoder)?;
            let data = decode_payload(&mut decoder)?;
            Frame::UdpDatagram {
                stream_id,
                target,
                data,
            }
        }
        FRAME_TAG_PING => {
            let seq = decoder.take_u64()?;
            Frame::Ping { seq }
        }
        FRAME_TAG_PONG => {
            let seq = decoder.take_u64()?;
            Frame::Pong { seq }
        }
        FRAME_TAG_DIRECT_OPEN => {
            let target = decode_target(&mut decoder)?;
            Frame::DirectOpen { target }
        }
        FRAME_TAG_DIRECT_ACK => {
            let ok = match decoder.take_u8()? {
                0 => false,
                1 => true,
                other => return Err(FrameError::InvalidBool(other)),
            };
            let code = DirectAckCode::from_u8(decoder.take_u8()?)?;
            if ok != (code == DirectAckCode::Ok) {
                return Err(FrameError::InvalidDirectAck);
            }
            Frame::DirectAck { ok, code }
        }
        other => return Err(FrameError::UnknownTag(other)),
    };
    if !decoder.is_empty() {
        return Err(FrameError::TrailingBytes);
    }
    Ok(frame)
}

/// Decodes one frame body and rejects frames that are not valid on `channel`.
pub fn decode_frame_for_channel(bytes: &[u8], channel: ChannelKind) -> Result<Frame, FrameError> {
    let frame = decode_frame(bytes)?;
    frame.validate_for_channel(channel)?;
    Ok(frame)
}

/// Reads one length-prefixed frame from `reader`.
///
/// Returns `Ok(None)` on a clean EOF at a frame boundary and
/// [`FrameError::Truncated`] on EOF in the middle of a prefix or body.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Frame>, FrameError> {
    let mut body = Vec::new();
    read_frame_with_buf(reader, &mut body).await
}

/// Reads one length-prefixed frame bounded by `max_len` (at most [`MAX_ENCODED_FRAME_LEN`]).
///
/// Use this before authentication so untrusted peers cannot trigger a full
/// 16 KiB frame allocation when only a small handshake frame is valid.
pub async fn read_frame_max<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Result<Option<Frame>, FrameError> {
    let mut body = Vec::new();
    let limit = max_len.min(MAX_ENCODED_FRAME_LEN);
    let mut prefix = [0u8; 4];
    if !read_fill(reader, &mut prefix, true).await? {
        return Ok(None);
    }
    let raw_len = u32::from_be_bytes(prefix);
    if raw_len == 0 {
        return Err(FrameError::InvalidLength);
    }
    let len = usize::try_from(raw_len).map_err(|_| FrameError::FrameTooLarge(usize::MAX))?;
    if len > limit {
        return Err(FrameError::FrameTooLarge(len));
    }
    body.resize(len, 0);
    read_fill(reader, &mut body[..len], false).await?;
    decode_frame(&body[..len]).map(Some)
}

/// Reads one length-prefixed frame reusing `body` to avoid per-frame allocations.
pub async fn read_frame_with_buf<R: AsyncRead + Unpin>(
    reader: &mut R,
    body: &mut Vec<u8>,
) -> Result<Option<Frame>, FrameError> {
    let mut prefix = [0u8; 4];
    if !read_fill(reader, &mut prefix, true).await? {
        return Ok(None);
    }
    let raw_len = u32::from_be_bytes(prefix);
    if raw_len == 0 {
        return Err(FrameError::InvalidLength);
    }
    let len = usize::try_from(raw_len).map_err(|_| FrameError::FrameTooLarge(usize::MAX))?;
    if len > MAX_ENCODED_FRAME_LEN {
        return Err(FrameError::FrameTooLarge(len));
    }
    let head_len = len.min(7);
    let mut head = [0u8; 7];
    read_fill(reader, &mut head[..head_len], false).await?;
    if head[0] == FRAME_TAG_STREAM_DATA {
        if len < 7 {
            return Err(FrameError::Truncated);
        }
        let stream_id = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
        let data_len = usize::from(u16::from_be_bytes([head[5], head[6]]));
        if data_len > MAX_FRAME_PAYLOAD {
            return Err(FrameError::PayloadTooLarge(data_len));
        }
        let payload_budget = len - 7;
        if data_len > payload_budget {
            return Err(FrameError::Truncated);
        }
        if data_len < payload_budget {
            return Err(FrameError::TrailingBytes);
        }
        if data_len == 0 {
            return Ok(Some(Frame::StreamData {
                stream_id,
                data: Bytes::new(),
            }));
        }
        let mut data = BytesMut::with_capacity(data_len);
        read_fill_bytes_mut(reader, &mut data, data_len).await?;
        return Ok(Some(Frame::StreamData {
            stream_id,
            data: data.freeze(),
        }));
    }
    if head[0] == FRAME_TAG_UDP_DATAGRAM {
        if len < 6 {
            return Err(FrameError::Truncated);
        }
        let mut header = [0u8; MAX_UDP_HEADER_LEN];
        header[..head_len].copy_from_slice(&head[..head_len]);
        let mut read_total = head_len;
        let stream_id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
        let (target, header_end) = match header[5] {
            TARGET_TAG_IPV4 => {
                if len < 12 {
                    return Err(FrameError::Truncated);
                }
                if read_total < 12 {
                    read_fill(reader, &mut header[read_total..12], false).await?;
                    read_total = 12;
                }
                let octets = [header[6], header[7], header[8], header[9]];
                let port = u16::from_be_bytes([header[10], header[11]]);
                validate_port(port)?;
                (TargetAddr::Ipv4(Ipv4Addr::from(octets), port), 12)
            }
            TARGET_TAG_DOMAIN => {
                if len < 7 {
                    return Err(FrameError::Truncated);
                }
                let domain_len = usize::from(header[6]);
                if domain_len == 0 || domain_len > MAX_TARGET_LEN {
                    return Err(FrameError::InvalidDomain);
                }
                let domain_end = 7 + domain_len;
                if len < domain_end {
                    return Err(FrameError::Truncated);
                }
                if read_total < domain_end {
                    read_fill(reader, &mut header[read_total..domain_end], false).await?;
                    read_total = domain_end;
                }
                let domain = std::str::from_utf8(&header[7..domain_end])
                    .map_err(|_| FrameError::InvalidDomain)?;
                validate_domain(domain)?;
                let domain = domain.to_owned();
                let port_end = domain_end + 2;
                if len < port_end {
                    return Err(FrameError::Truncated);
                }
                if read_total < port_end {
                    read_fill(reader, &mut header[read_total..port_end], false).await?;
                    read_total = port_end;
                }
                let port = u16::from_be_bytes([header[domain_end], header[domain_end + 1]]);
                validate_port(port)?;
                (TargetAddr::Domain(domain, port), port_end)
            }
            other => return Err(FrameError::UnknownTargetTag(other)),
        };
        let payload_start = header_end + 2;
        if len < payload_start {
            return Err(FrameError::Truncated);
        }
        if read_total < payload_start {
            read_fill(reader, &mut header[read_total..payload_start], false).await?;
        }
        let data_len = usize::from(u16::from_be_bytes([
            header[header_end],
            header[header_end + 1],
        ]));
        if data_len > MAX_FRAME_PAYLOAD {
            return Err(FrameError::PayloadTooLarge(data_len));
        }
        let expected_len = payload_start + data_len;
        if len < expected_len {
            return Err(FrameError::Truncated);
        }
        if len > expected_len {
            return Err(FrameError::TrailingBytes);
        }
        if data_len == 0 {
            return Ok(Some(Frame::UdpDatagram {
                stream_id,
                target,
                data: Bytes::new(),
            }));
        }
        let mut data = BytesMut::with_capacity(data_len);
        read_fill_bytes_mut(reader, &mut data, data_len).await?;
        return Ok(Some(Frame::UdpDatagram {
            stream_id,
            target,
            data: data.freeze(),
        }));
    }
    body.resize(len, 0);
    body[..head_len].copy_from_slice(&head[..head_len]);
    if len > head_len {
        read_fill(reader, &mut body[head_len..len], false).await?;
    }
    decode_frame(&body[..len]).map(Some)
}

/// Appends one 4-byte length-prefixed frame onto `wire` without clearing prior bytes.
///
/// On validation failure `wire` is restored to its original length.
pub fn encode_frame_prefixed(frame: &Frame, wire: &mut Vec<u8>) -> Result<(), FrameError> {
    let start = wire.len();
    let reserve_len = estimated_wire_len(frame)
        .saturating_add(4)
        .min(MAX_ENCODED_FRAME_LEN + 4);
    wire.reserve(reserve_len);
    wire.extend_from_slice(&[0u8; 4]);
    let result = (|| -> Result<(), FrameError> {
        encode_frame(frame, wire)?;
        let body_len = wire
            .len()
            .checked_sub(start + 4)
            .ok_or(FrameError::InvalidLength)?;
        if body_len > MAX_ENCODED_FRAME_LEN {
            return Err(FrameError::FrameTooLarge(body_len));
        }
        let prefix_len =
            u32::try_from(body_len).map_err(|_| FrameError::FrameTooLarge(body_len))?;
        let prefix = wire
            .get_mut(start..start + 4)
            .ok_or(FrameError::InvalidLength)?;
        prefix.copy_from_slice(&prefix_len.to_be_bytes());
        Ok(())
    })();
    if result.is_err() {
        wire.truncate(start);
    }
    result
}

/// Encodes the header of one length-prefixed frame into `out` and returns the
/// payload slice when the frame carries bytes, so writers can send payloads
/// with vectored I/O without copying them into an intermediate buffer.
///
/// Frames without a payload are encoded completely into `out` and return
/// `None`. On validation failure `out` is restored to its original length.
pub(crate) fn encode_frame_prefixed_vectored<'a>(
    frame: &'a Frame,
    out: &mut Vec<u8>,
) -> Result<Option<&'a [u8]>, FrameError> {
    let start = out.len();
    let result = (|| -> Result<Option<&'a [u8]>, FrameError> {
        match frame {
            Frame::StreamData { stream_id, data } => {
                let len = payload_len(data.len())?;
                let body_len = 1 + 4 + 2 + data.len();
                if body_len > MAX_ENCODED_FRAME_LEN {
                    return Err(FrameError::FrameTooLarge(body_len));
                }
                let prefix =
                    u32::try_from(body_len).map_err(|_| FrameError::FrameTooLarge(body_len))?;
                out.reserve(11);
                out.extend_from_slice(&prefix.to_be_bytes());
                out.push(FRAME_TAG_STREAM_DATA);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&len.to_be_bytes());
                Ok(Some(data.as_ref()))
            }
            _ => {
                encode_frame_prefixed(frame, out)?;
                Ok(None)
            }
        }
    })();
    if result.is_err() {
        out.truncate(start);
    }
    result
}

/// Writes one length-prefixed frame to `writer` and flushes it.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
) -> Result<(), FrameError> {
    let mut wire = Vec::with_capacity(estimated_wire_len(frame).min(MAX_ENCODED_FRAME_LEN + 4));
    write_frame_with_buf(writer, frame, &mut wire).await
}

/// Writes one length-prefixed frame reusing `wire` and flushes it.
pub async fn write_frame_with_buf<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
    wire: &mut Vec<u8>,
) -> Result<(), FrameError> {
    wire.clear();
    encode_frame_prefixed(frame, wire)?;
    writer.write_all(wire).await?;
    writer.flush().await?;
    Ok(())
}

fn estimated_wire_len(frame: &Frame) -> usize {
    match frame {
        Frame::StreamData { data, .. } => data.len().saturating_add(16),
        Frame::UdpDatagram { data, .. } => data.len().saturating_add(64),
        _ => 128,
    }
}

fn payload_len(len: usize) -> Result<u16, FrameError> {
    if len > MAX_FRAME_PAYLOAD {
        return Err(FrameError::PayloadTooLarge(len));
    }
    u16::try_from(len).map_err(|_| FrameError::PayloadTooLarge(len))
}

fn validate_port(port: u16) -> Result<(), FrameError> {
    if port == 0 {
        Err(FrameError::InvalidPort)
    } else {
        Ok(())
    }
}

fn validate_domain(domain: &str) -> Result<(), FrameError> {
    if domain.is_empty() || domain.len() > MAX_TARGET_LEN {
        return Err(FrameError::InvalidDomain);
    }
    if domain
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(FrameError::InvalidDomain);
    }
    Ok(())
}

fn validate_target(target: &TargetAddr) -> Result<(), FrameError> {
    match target {
        TargetAddr::Ipv4(_, port) => validate_port(*port),
        TargetAddr::Domain(domain, port) => {
            validate_domain(domain)?;
            validate_port(*port)
        }
    }
}

fn write_target(target: &TargetAddr, out: &mut Vec<u8>) -> Result<(), FrameError> {
    match target {
        TargetAddr::Ipv4(address, port) => {
            validate_port(*port)?;
            out.push(TARGET_TAG_IPV4);
            out.extend_from_slice(&address.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(domain, port) => {
            validate_domain(domain)?;
            validate_port(*port)?;
            let len = u8::try_from(domain.len()).map_err(|_| FrameError::InvalidDomain)?;
            out.push(TARGET_TAG_DOMAIN);
            out.push(len);
            out.extend_from_slice(domain.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

fn decode_target(decoder: &mut Decoder<'_>) -> Result<TargetAddr, FrameError> {
    let tag = decoder.take_u8()?;
    match tag {
        TARGET_TAG_IPV4 => {
            let octets = decoder.take_array::<4>()?;
            let port = decoder.take_u16()?;
            validate_port(port)?;
            Ok(TargetAddr::Ipv4(Ipv4Addr::from(octets), port))
        }
        TARGET_TAG_DOMAIN => {
            let domain_len = usize::from(decoder.take_u8()?);
            if domain_len == 0 || domain_len > MAX_TARGET_LEN {
                return Err(FrameError::InvalidDomain);
            }
            let domain_bytes = decoder.take(domain_len)?;
            let domain =
                std::str::from_utf8(domain_bytes).map_err(|_| FrameError::InvalidDomain)?;
            validate_domain(domain)?;
            let port = decoder.take_u16()?;
            validate_port(port)?;
            Ok(TargetAddr::Domain(domain.to_owned(), port))
        }
        other => Err(FrameError::UnknownTargetTag(other)),
    }
}

fn decode_payload(decoder: &mut Decoder<'_>) -> Result<Bytes, FrameError> {
    let len = usize::from(decoder.take_u16()?);
    if len > MAX_FRAME_PAYLOAD {
        return Err(FrameError::PayloadTooLarge(len));
    }
    let bytes = decoder.take(len)?;
    Ok(Bytes::copy_from_slice(bytes))
}

async fn read_fill<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut [u8],
    allow_clean_eof: bool,
) -> Result<bool, FrameError> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        let Some(slice) = buffer.get_mut(filled..) else {
            return Err(FrameError::Truncated);
        };
        match reader.read(slice).await {
            Ok(0) => {
                if filled == 0 && allow_clean_eof {
                    return Ok(false);
                }
                return Err(FrameError::Truncated);
            }
            Ok(read) => {
                filled = filled.checked_add(read).ok_or(FrameError::Truncated)?;
                if filled > buffer.len() {
                    return Err(FrameError::Truncated);
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(FrameError::Io(error)),
        }
    }
    Ok(true)
}

async fn read_fill_bytes_mut<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    target_len: usize,
) -> Result<(), FrameError> {
    let remaining = target_len.saturating_sub(buf.len()) as u64;
    let mut limited = reader.take(remaining);
    while buf.len() < target_len {
        match limited.read_buf(buf).await {
            Ok(0) => return Err(FrameError::Truncated),
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(FrameError::Io(error)),
        }
    }
    Ok(())
}

struct Decoder<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], FrameError> {
        let end = self.pos.checked_add(len).ok_or(FrameError::Truncated)?;
        let slice = self.bytes.get(self.pos..end).ok_or(FrameError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], FrameError> {
        let bytes = self.take(N)?;
        bytes.try_into().map_err(|_| FrameError::Truncated)
    }

    fn take_u8(&mut self) -> Result<u8, FrameError> {
        self.take(1)?.first().copied().ok_or(FrameError::Truncated)
    }

    fn take_u16(&mut self) -> Result<u16, FrameError> {
        Ok(u16::from_be_bytes(self.take_array::<2>()?))
    }

    fn take_u32(&mut self) -> Result<u32, FrameError> {
        Ok(u32::from_be_bytes(self.take_array::<4>()?))
    }

    fn take_u64(&mut self) -> Result<u64, FrameError> {
        Ok(u64::from_be_bytes(self.take_array::<8>()?))
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use bytes::Bytes;

    use super::*;
    use crate::v2::PROTOCOL_VERSION;

    fn ipv4_target() -> TargetAddr {
        TargetAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 10), 443)
    }

    fn domain_target() -> TargetAddr {
        TargetAddr::Domain("example.com".to_owned(), 8443)
    }

    fn encoded(frame: &Frame) -> Vec<u8> {
        let mut out = Vec::new();
        encode_frame(frame, &mut out).expect("encode frame");
        out
    }

    #[test]
    fn discriminants_match_wire_values() {
        assert_eq!(ChannelKind::Control as u8, 1);
        assert_eq!(ChannelKind::Bulk as u8, 2);
        assert_eq!(ChannelKind::Direct as u8, 3);
        assert_eq!(AuthCode::Ok as u8, 0);
        assert_eq!(AuthCode::VersionMismatch as u8, 1);
        assert_eq!(CloseCode::Normal as u8, 0);
        assert_eq!(CloseCode::Reset as u8, 1);
        assert_eq!(CloseCode::Rejected as u8, 2);
        assert_eq!(CloseCode::EgressBlocked as u8, 3);
        assert_eq!(CloseCode::Timeout as u8, 4);
        assert_eq!(DirectAckCode::Ok as u8, 0);
        assert_eq!(DirectAckCode::Rejected as u8, 1);
        assert_eq!(DirectAckCode::Unsupported as u8, 2);
        assert_eq!(DirectAckCode::Limit as u8, 3);
        assert_eq!(FRAME_TAG_AUTH_HELLO, 1);
        assert_eq!(FRAME_TAG_AUTH_ACK, 2);
        assert_eq!(FRAME_TAG_STREAM_OPEN, 3);
        assert_eq!(FRAME_TAG_STREAM_DATA, 4);
        assert_eq!(FRAME_TAG_STREAM_CLOSE, 5);
        assert_eq!(FRAME_TAG_UDP_DATAGRAM, 6);
        assert_eq!(FRAME_TAG_PING, 7);
        assert_eq!(FRAME_TAG_PONG, 8);
        assert_eq!(FRAME_TAG_STREAM_HALF_CLOSE, 9);
        assert_eq!(FRAME_TAG_DIRECT_OPEN, 10);
        assert_eq!(FRAME_TAG_DIRECT_ACK, 11);
    }

    #[test]
    fn max_tls_aligned_stream_payload_fills_exactly_one_tls_record() {
        let frame = Frame::StreamData {
            stream_id: 0x0102_0304,
            data: Bytes::from(vec![0x5A; MAX_TLS_ALIGNED_STREAM_PAYLOAD]),
        };
        let mut wire = Vec::new();
        encode_frame_prefixed(&frame, &mut wire).expect("encode aligned stream frame");
        assert_eq!(wire.len(), 16_384);
        assert_eq!(decode_frame(&wire[4..]).expect("decode frame"), frame);
    }

    #[test]
    fn round_trip_every_frame_variant() {
        let mut frames = vec![
            Frame::AuthHello {
                version: PROTOCOL_VERSION,
                channel: ChannelKind::Control,
                timestamp_secs: 1_700_000_000,
                nonce: [0x11; NONCE_LEN],
                mac: [0x22; TAG_LEN],
            },
            Frame::AuthHello {
                version: u8::MAX,
                channel: ChannelKind::Bulk,
                timestamp_secs: u64::MAX,
                nonce: [0x00; NONCE_LEN],
                mac: [0xFF; TAG_LEN],
            },
            Frame::AuthAck {
                version: PROTOCOL_VERSION,
                ok: true,
                code: AuthCode::Ok,
            },
            Frame::AuthAck {
                version: PROTOCOL_VERSION.wrapping_add(1),
                ok: false,
                code: AuthCode::VersionMismatch,
            },
            Frame::StreamOpen {
                stream_id: 0,
                target: ipv4_target(),
            },
            Frame::StreamOpen {
                stream_id: u32::MAX,
                target: domain_target(),
            },
            Frame::StreamOpen {
                stream_id: 1,
                target: TargetAddr::Domain("a".repeat(MAX_TARGET_LEN), 1),
            },
            Frame::StreamData {
                stream_id: 7,
                data: Bytes::new(),
            },
            Frame::StreamData {
                stream_id: 7,
                data: Bytes::from_static(b"hello"),
            },
            Frame::StreamData {
                stream_id: u32::MAX,
                data: Bytes::from(vec![0xA5; MAX_FRAME_PAYLOAD]),
            },
            Frame::StreamHalfClose { stream_id: 0 },
            Frame::StreamHalfClose { stream_id: 11 },
            Frame::StreamHalfClose {
                stream_id: u32::MAX,
            },
            Frame::UdpDatagram {
                stream_id: 9,
                target: ipv4_target(),
                data: Bytes::from_static(b"dns query"),
            },
            Frame::UdpDatagram {
                stream_id: 10,
                target: domain_target(),
                data: Bytes::from(vec![0x5A; MAX_FRAME_PAYLOAD]),
            },
            Frame::Ping { seq: 0 },
            Frame::Ping { seq: u64::MAX },
            Frame::Pong { seq: 42 },
            Frame::Pong { seq: u64::MAX },
            Frame::DirectOpen {
                target: ipv4_target(),
            },
            Frame::DirectOpen {
                target: domain_target(),
            },
            Frame::DirectAck {
                ok: true,
                code: DirectAckCode::Ok,
            },
            Frame::DirectAck {
                ok: false,
                code: DirectAckCode::Rejected,
            },
            Frame::DirectAck {
                ok: false,
                code: DirectAckCode::Unsupported,
            },
            Frame::DirectAck {
                ok: false,
                code: DirectAckCode::Limit,
            },
        ];
        for code in [
            CloseCode::Normal,
            CloseCode::Reset,
            CloseCode::Rejected,
            CloseCode::EgressBlocked,
            CloseCode::Timeout,
        ] {
            frames.push(Frame::StreamClose {
                stream_id: 11,
                code,
            });
        }

        for frame in frames {
            let bytes = encoded(&frame);
            assert!(!bytes.is_empty());
            assert!(bytes.len() <= MAX_ENCODED_FRAME_LEN);
            let decoded = decode_frame(&bytes).expect("decode frame");
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn invalid_tags_and_codes_are_rejected() {
        for tag in [0u8, 12, 42, 255] {
            assert!(matches!(
                decode_frame(&[tag]),
                Err(FrameError::UnknownTag(value)) if value == tag
            ));
        }

        let hello = encoded(&Frame::AuthHello {
            version: PROTOCOL_VERSION,
            channel: ChannelKind::Control,
            timestamp_secs: 1,
            nonce: [0; NONCE_LEN],
            mac: [0; TAG_LEN],
        });
        for channel in [0u8, 4, 255] {
            let mut bytes = hello.clone();
            bytes[2] = channel;
            assert!(matches!(
                decode_frame(&bytes),
                Err(FrameError::InvalidChannel(value)) if value == channel
            ));
        }

        let ack = encoded(&Frame::AuthAck {
            version: PROTOCOL_VERSION,
            ok: true,
            code: AuthCode::Ok,
        });
        for ok in [2u8, 255] {
            let mut bytes = ack.clone();
            bytes[2] = ok;
            assert!(matches!(
                decode_frame(&bytes),
                Err(FrameError::InvalidBool(value)) if value == ok
            ));
        }
        for code in [2u8, 7, 255] {
            let mut bytes = ack.clone();
            bytes[3] = code;
            assert!(matches!(
                decode_frame(&bytes),
                Err(FrameError::InvalidAuthCode(value)) if value == code
            ));
        }

        let close = encoded(&Frame::StreamClose {
            stream_id: 1,
            code: CloseCode::Normal,
        });
        for code in [5u8, 99, 255] {
            let mut bytes = close.clone();
            bytes[5] = code;
            assert!(matches!(
                decode_frame(&bytes),
                Err(FrameError::InvalidCloseCode(value)) if value == code
            ));
        }

        let open = encoded(&Frame::StreamOpen {
            stream_id: 1,
            target: ipv4_target(),
        });
        for tag in [0u8, 3, 255] {
            let mut bytes = open.clone();
            bytes[5] = tag;
            assert!(matches!(
                decode_frame(&bytes),
                Err(FrameError::UnknownTargetTag(value)) if value == tag
            ));
        }
    }

    #[test]
    fn trailing_and_truncated_bodies_are_rejected() {
        let mut ping = encoded(&Frame::Ping { seq: 9 });
        ping.push(0);
        assert!(matches!(
            decode_frame(&ping),
            Err(FrameError::TrailingBytes)
        ));

        let samples = [
            encoded(&Frame::AuthHello {
                version: PROTOCOL_VERSION,
                channel: ChannelKind::Control,
                timestamp_secs: 5,
                nonce: [1; NONCE_LEN],
                mac: [2; TAG_LEN],
            }),
            encoded(&Frame::StreamOpen {
                stream_id: 3,
                target: domain_target(),
            }),
            encoded(&Frame::StreamData {
                stream_id: 3,
                data: Bytes::from_static(b"payload"),
            }),
            encoded(&Frame::StreamHalfClose { stream_id: 3 }),
            encoded(&Frame::UdpDatagram {
                stream_id: 3,
                target: ipv4_target(),
                data: Bytes::from_static(b"dgram"),
            }),
            encoded(&Frame::DirectOpen {
                target: ipv4_target(),
            }),
            encoded(&Frame::DirectAck {
                ok: false,
                code: DirectAckCode::Limit,
            }),
        ];
        for frame in samples {
            for cut in 0..frame.len() {
                assert!(
                    matches!(decode_frame(&frame[..cut]), Err(FrameError::Truncated)),
                    "cut {cut} of {frame:?}"
                );
            }
        }
    }

    #[test]
    fn invalid_domains_and_ports_are_rejected() {
        let cases = [
            TargetAddr::Domain(String::new(), 443),
            TargetAddr::Domain(" ".to_owned(), 443),
            TargetAddr::Domain("exa mple.com".to_owned(), 443),
            TargetAddr::Domain("exa\nmple.com".to_owned(), 443),
            TargetAddr::Domain("exa\tmple.com".to_owned(), 443),
            TargetAddr::Domain("exa\0mple.com".to_owned(), 443),
            TargetAddr::Domain("\u{00a0}".to_owned(), 443),
            TargetAddr::Domain("a".repeat(MAX_TARGET_LEN + 1), 443),
        ];
        for target in cases {
            let frame = Frame::StreamOpen {
                stream_id: 1,
                target: target.clone(),
            };
            let mut out = Vec::new();
            assert!(matches!(
                encode_frame(&frame, &mut out),
                Err(FrameError::InvalidDomain)
            ));
            assert!(out.is_empty());
            let frame = Frame::UdpDatagram {
                stream_id: 1,
                target,
                data: Bytes::new(),
            };
            let mut out = Vec::new();
            assert!(matches!(
                encode_frame(&frame, &mut out),
                Err(FrameError::InvalidDomain)
            ));
            assert!(out.is_empty());
        }

        for target in [
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 0),
            TargetAddr::Domain("example.com".to_owned(), 0),
        ] {
            let frame = Frame::StreamOpen {
                stream_id: 1,
                target: target.clone(),
            };
            let mut out = Vec::new();
            assert!(matches!(
                encode_frame(&frame, &mut out),
                Err(FrameError::InvalidPort)
            ));
            assert!(out.is_empty());
            let frame = Frame::UdpDatagram {
                stream_id: 1,
                target,
                data: Bytes::new(),
            };
            let mut out = Vec::new();
            assert!(matches!(
                encode_frame(&frame, &mut out),
                Err(FrameError::InvalidPort)
            ));
            assert!(out.is_empty());
        }
    }

    #[test]
    fn invalid_encoded_targets_are_rejected() {
        let mut open = encoded(&Frame::StreamOpen {
            stream_id: 1,
            target: ipv4_target(),
        });
        // Layout: tag | stream_id(4) | target_tag | ipv4(4) | port(2)
        let port_index = open.len() - 2;
        open[port_index] = 0;
        open[port_index + 1] = 0;
        assert!(matches!(decode_frame(&open), Err(FrameError::InvalidPort)));

        // Domain tag with zero length.
        let mut zero_len = vec![
            FRAME_TAG_STREAM_OPEN,
            0,
            0,
            0,
            1,
            TARGET_TAG_DOMAIN,
            0,
            0x01,
        ];
        zero_len.push(0xBB); // port 443
        assert!(matches!(
            decode_frame(&zero_len),
            Err(FrameError::InvalidDomain)
        ));

        // Domain with invalid UTF-8.
        let bad_utf8 = [
            FRAME_TAG_STREAM_OPEN,
            0,
            0,
            0,
            1,
            TARGET_TAG_DOMAIN,
            2,
            0xC3,
            0x28,
            0x01,
            0xBB,
        ];
        assert!(matches!(
            decode_frame(&bad_utf8),
            Err(FrameError::InvalidDomain)
        ));

        // Domain containing a control character.
        let control = [
            FRAME_TAG_STREAM_OPEN,
            0,
            0,
            0,
            1,
            TARGET_TAG_DOMAIN,
            2,
            b'a',
            b'\n',
            0x01,
            0xBB,
        ];
        assert!(matches!(
            decode_frame(&control),
            Err(FrameError::InvalidDomain)
        ));

        // Domain with whitespace.
        let space = [
            FRAME_TAG_STREAM_OPEN,
            0,
            0,
            0,
            1,
            TARGET_TAG_DOMAIN,
            2,
            b'a',
            b' ',
            0x01,
            0xBB,
        ];
        assert!(matches!(
            decode_frame(&space),
            Err(FrameError::InvalidDomain)
        ));
    }

    #[test]
    fn oversized_payloads_are_rejected() {
        let too_large = MAX_FRAME_PAYLOAD + 1;
        let data = Bytes::from(vec![0u8; too_large]);

        let mut out = Vec::new();
        let frame = Frame::StreamData {
            stream_id: 1,
            data: data.clone(),
        };
        assert!(matches!(
            encode_frame(&frame, &mut out),
            Err(FrameError::PayloadTooLarge(len)) if len == too_large
        ));
        assert!(out.is_empty());

        let mut out = Vec::new();
        let frame = Frame::UdpDatagram {
            stream_id: 1,
            target: ipv4_target(),
            data,
        };
        assert!(matches!(
            encode_frame(&frame, &mut out),
            Err(FrameError::PayloadTooLarge(len)) if len == too_large
        ));
        assert!(out.is_empty());

        // Decode rejects an oversized announced length before consuming bytes.
        let mut stream_data = vec![FRAME_TAG_STREAM_DATA, 0, 0, 0, 1];
        stream_data.extend_from_slice(&(too_large as u16).to_be_bytes());
        assert!(matches!(
            decode_frame(&stream_data),
            Err(FrameError::PayloadTooLarge(len)) if len == too_large
        ));

        let mut udp = vec![FRAME_TAG_UDP_DATAGRAM, 0, 0, 0, 1, TARGET_TAG_IPV4];
        udp.extend_from_slice(&[127, 0, 0, 1]);
        udp.extend_from_slice(&443u16.to_be_bytes());
        udp.extend_from_slice(&(too_large as u16).to_be_bytes());
        assert!(matches!(
            decode_frame(&udp),
            Err(FrameError::PayloadTooLarge(len)) if len == too_large
        ));

        // A declared payload larger than the remaining body is truncated.
        let short = vec![FRAME_TAG_STREAM_DATA, 0, 0, 0, 1, 0, 4, 1, 2];
        assert!(matches!(decode_frame(&short), Err(FrameError::Truncated)));
    }

    #[test]
    fn max_payload_frames_fit_the_encoded_cap() {
        let frames = [
            Frame::StreamData {
                stream_id: 1,
                data: Bytes::from(vec![1u8; MAX_FRAME_PAYLOAD]),
            },
            Frame::UdpDatagram {
                stream_id: 1,
                target: TargetAddr::Domain("a".repeat(MAX_TARGET_LEN), 65535),
                data: Bytes::from(vec![2u8; MAX_FRAME_PAYLOAD]),
            },
        ];
        for frame in frames {
            let bytes = encoded(&frame);
            assert!(bytes.len() <= MAX_ENCODED_FRAME_LEN);
            assert_eq!(decode_frame(&bytes).expect("decode max frame"), frame);
        }
        assert!(encoded(&Frame::StreamHalfClose { stream_id: 1 }).len() <= MAX_ENCODED_FRAME_LEN);
    }

    #[test]
    fn vectored_frame_encoding_matches_prefixed_encoding() {
        let frames = [
            Frame::StreamData {
                stream_id: 7,
                data: Bytes::from(vec![0xA5; MAX_FRAME_PAYLOAD]),
            },
            Frame::StreamData {
                stream_id: 1,
                data: Bytes::new(),
            },
            Frame::UdpDatagram {
                stream_id: 9,
                target: TargetAddr::Domain("a".repeat(MAX_TARGET_LEN), 65535),
                data: Bytes::from(vec![0x5A; MAX_FRAME_PAYLOAD]),
            },
            Frame::UdpDatagram {
                stream_id: 3,
                target: ipv4_target(),
                data: Bytes::from_static(b"payload"),
            },
            Frame::Ping { seq: 5 },
            Frame::StreamClose {
                stream_id: 4,
                code: CloseCode::Timeout,
            },
            Frame::StreamOpen {
                stream_id: 2,
                target: ipv4_target(),
            },
        ];
        for frame in &frames {
            let mut expected = Vec::new();
            encode_frame_prefixed(frame, &mut expected).expect("prefixed encode");
            let mut actual = Vec::new();
            let payload =
                encode_frame_prefixed_vectored(frame, &mut actual).expect("vectored encode");
            if let Some(payload) = payload {
                actual.extend_from_slice(payload);
            }
            assert_eq!(actual, expected);
        }

        let invalid = Frame::StreamData {
            stream_id: 1,
            data: Bytes::from(vec![0u8; MAX_FRAME_PAYLOAD + 1]),
        };
        let mut out = b"prefix".to_vec();
        assert!(matches!(
            encode_frame_prefixed_vectored(&invalid, &mut out),
            Err(FrameError::PayloadTooLarge(_))
        ));
        assert_eq!(out, b"prefix");
    }

    #[tokio::test]
    async fn stream_round_trip_and_clean_eof() {
        let frames = [
            Frame::AuthHello {
                version: PROTOCOL_VERSION,
                channel: ChannelKind::Bulk,
                timestamp_secs: 123,
                nonce: [3; NONCE_LEN],
                mac: [4; TAG_LEN],
            },
            Frame::StreamOpen {
                stream_id: 5,
                target: domain_target(),
            },
            Frame::StreamData {
                stream_id: 5,
                data: Bytes::from_static(b"stream bytes"),
            },
            Frame::StreamHalfClose { stream_id: 5 },
            Frame::StreamClose {
                stream_id: 5,
                code: CloseCode::EgressBlocked,
            },
            Frame::UdpDatagram {
                stream_id: 6,
                target: ipv4_target(),
                data: Bytes::from_static(b"udp bytes"),
            },
            Frame::Ping { seq: 1 },
            Frame::Pong { seq: 1 },
        ];
        let mut wire = Vec::new();
        for frame in &frames {
            write_frame(&mut wire, frame).await.expect("write frame");
        }

        let mut cursor = wire.as_slice();
        for frame in &frames {
            let decoded = read_frame(&mut cursor)
                .await
                .expect("read frame")
                .expect("frame present");
            assert_eq!(&decoded, frame);
        }
        assert!(read_frame(&mut cursor).await.expect("clean eof").is_none());
        assert!(
            read_frame(&mut cursor)
                .await
                .expect("clean eof again")
                .is_none()
        );
    }

    #[tokio::test]
    async fn udp_body_matches_decoder_and_preserves_next_frame() {
        let udp = Frame::UdpDatagram {
            stream_id: 9,
            target: domain_target(),
            data: Bytes::from(vec![0x5A; 512]),
        };
        let ping = Frame::Ping { seq: 7 };
        let mut wire = Vec::new();
        write_frame(&mut wire, &udp).await.expect("write udp");
        write_frame(&mut wire, &ping).await.expect("write ping");
        let mut cursor = wire.as_slice();
        let mut body = Vec::with_capacity(128);
        assert_eq!(
            read_frame_with_buf(&mut cursor, &mut body)
                .await
                .expect("read udp"),
            Some(udp)
        );
        assert_eq!(
            read_frame_with_buf(&mut cursor, &mut body)
                .await
                .expect("read ping"),
            Some(ping)
        );

        let truncate = |body: &[u8]| {
            let mut wire = u32::try_from(body.len())
                .expect("fits u32")
                .to_be_bytes()
                .to_vec();
            wire.extend_from_slice(body);
            wire
        };
        let mut ipv4_body = Vec::new();
        encode_frame(
            &Frame::UdpDatagram {
                stream_id: 4,
                target: ipv4_target(),
                data: Bytes::from_static(b"ok"),
            },
            &mut ipv4_body,
        )
        .expect("encode ipv4 udp");
        let mut missing_id = ipv4_body.clone();
        missing_id.truncate(3);
        let mut port_zero = ipv4_body.clone();
        port_zero[10] = 0;
        port_zero[11] = 0;
        let mut extra = ipv4_body.clone();
        extra.push(0);
        let cases: Vec<(Vec<u8>, FrameErrorKind)> = vec![
            (missing_id, FrameErrorKind::Truncated),
            (port_zero, FrameErrorKind::InvalidPort),
            (extra, FrameErrorKind::TrailingBytes),
        ];
        for (body_bytes, expected) in cases {
            let wire = truncate(&body_bytes);
            let mut cursor = wire.as_slice();
            let err = read_frame_with_buf(&mut cursor, &mut body)
                .await
                .expect_err("malformed udp must fail");
            assert!(expected.matches(&err), "unexpected error: {err:?}");
            assert!(decode_frame(&body_bytes).is_err());
        }
        let mut overlong = ipv4_body;
        overlong[12] = 0x40;
        overlong[13] = 0x01;
        let wire = truncate(&overlong);
        let mut cursor = wire.as_slice();
        assert!(matches!(
            read_frame_with_buf(&mut cursor, &mut body).await,
            Err(FrameError::PayloadTooLarge(16_385))
        ));
    }

    enum FrameErrorKind {
        Truncated,
        InvalidPort,
        TrailingBytes,
    }

    impl FrameErrorKind {
        fn matches(&self, err: &FrameError) -> bool {
            matches!(
                (self, err),
                (Self::Truncated, FrameError::Truncated)
                    | (Self::InvalidPort, FrameError::InvalidPort)
                    | (Self::TrailingBytes, FrameError::TrailingBytes)
            )
        }
    }

    struct Fragmented<'a> {
        data: &'a [u8],
        max_read: usize,
    }

    impl tokio::io::AsyncRead for Fragmented<'_> {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let this = self.get_mut();
            let n = this.data.len().min(this.max_read).min(buf.remaining());
            let (head, tail) = this.data.split_at(n);
            buf.put_slice(head);
            this.data = tail;
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn udp_fast_path_round_trips_valid_frames() {
        let frames = [
            Frame::UdpDatagram {
                stream_id: 0x0102_0304,
                target: ipv4_target(),
                data: Bytes::new(),
            },
            Frame::UdpDatagram {
                stream_id: 7,
                target: ipv4_target(),
                data: Bytes::from_static(b"udp ipv4 payload"),
            },
            Frame::UdpDatagram {
                stream_id: 8,
                target: domain_target(),
                data: Bytes::new(),
            },
            Frame::UdpDatagram {
                stream_id: 9,
                target: domain_target(),
                data: Bytes::from(vec![0x5A; 512]),
            },
            Frame::UdpDatagram {
                stream_id: 10,
                target: TargetAddr::Domain("a".repeat(MAX_TARGET_LEN), 65535),
                data: Bytes::from(vec![0x3C; MAX_FRAME_PAYLOAD]),
            },
        ];
        let mut wire = Vec::new();
        for frame in &frames {
            encode_frame_prefixed(frame, &mut wire).expect("encode udp frame");
        }

        let mut body = Vec::new();
        let mut cursor = wire.as_slice();
        for frame in &frames {
            let decoded = read_frame_with_buf(&mut cursor, &mut body)
                .await
                .expect("read udp frame")
                .expect("frame present");
            assert_eq!(&decoded, frame);
            assert!(body.is_empty(), "udp fast path must not resize body");
            assert_eq!(body.capacity(), 0);
        }
        assert!(
            read_frame_with_buf(&mut cursor, &mut body)
                .await
                .expect("clean eof")
                .is_none()
        );

        for max_read in [1usize, 3, 7, 11] {
            let mut fragmented = Fragmented {
                data: &wire,
                max_read,
            };
            for frame in &frames {
                let decoded = read_frame_with_buf(&mut fragmented, &mut body)
                    .await
                    .expect("read fragmented udp frame")
                    .expect("frame present");
                assert_eq!(&decoded, frame);
                assert!(body.is_empty());
                assert_eq!(body.capacity(), 0);
            }
            assert!(
                read_frame_with_buf(&mut fragmented, &mut body)
                    .await
                    .expect("clean eof")
                    .is_none()
            );
        }
    }

    async fn read_udp_body(body_bytes: &[u8]) -> (Result<Option<Frame>, FrameError>, Vec<u8>) {
        let prefix = u32::try_from(body_bytes.len())
            .expect("body fits u32")
            .to_be_bytes();
        let mut wire = prefix.to_vec();
        wire.extend_from_slice(body_bytes);
        let mut cursor = wire.as_slice();
        let mut body = Vec::new();
        let result = read_frame_with_buf(&mut cursor, &mut body).await;
        (result, body)
    }

    #[tokio::test]
    async fn udp_fast_path_rejects_malformed_frames() {
        let valid_ipv4 = encoded(&Frame::UdpDatagram {
            stream_id: 5,
            target: ipv4_target(),
            data: Bytes::from_static(b"abc"),
        });
        let valid_domain = encoded(&Frame::UdpDatagram {
            stream_id: 5,
            target: domain_target(),
            data: Bytes::from_static(b"abc"),
        });

        for frame in [&valid_ipv4, &valid_domain] {
            for cut in 1..frame.len() {
                let (result, body) = read_udp_body(&frame[..cut]).await;
                assert!(
                    matches!(result, Err(FrameError::Truncated)),
                    "cut {cut} returned {result:?}"
                );
                assert!(body.is_empty());
                assert_eq!(body.capacity(), 0);
            }
        }

        let mut ipv4_zero_port = valid_ipv4.clone();
        ipv4_zero_port[10] = 0;
        ipv4_zero_port[11] = 0;

        let mut domain_zero_port = valid_domain.clone();
        let domain_port_index = 7 + "example.com".len();
        domain_zero_port[domain_port_index] = 0;
        domain_zero_port[domain_port_index + 1] = 0;

        let mut trailing_ipv4 = valid_ipv4.clone();
        trailing_ipv4.push(0);
        let mut trailing_domain = valid_domain.clone();
        trailing_domain.push(0);

        let mut payload_too_large = valid_ipv4[..14].to_vec();
        payload_too_large[12] = 0x40;
        payload_too_large[13] = 0x01;

        enum Expected {
            InvalidDomain,
            InvalidPort,
            UnknownTargetTag(u8),
            PayloadTooLarge(usize),
            TrailingBytes,
        }

        impl Expected {
            fn matches(&self, err: &FrameError) -> bool {
                match (self, err) {
                    (Self::InvalidDomain, FrameError::InvalidDomain) => true,
                    (Self::InvalidPort, FrameError::InvalidPort) => true,
                    (Self::UnknownTargetTag(expected), FrameError::UnknownTargetTag(actual)) => {
                        expected == actual
                    }
                    (Self::PayloadTooLarge(expected), FrameError::PayloadTooLarge(actual)) => {
                        expected == actual
                    }
                    (Self::TrailingBytes, FrameError::TrailingBytes) => true,
                    _ => false,
                }
            }
        }

        let cases: Vec<(Vec<u8>, Expected)> = vec![
            (
                vec![FRAME_TAG_UDP_DATAGRAM, 0, 0, 0, 5, 3],
                Expected::UnknownTargetTag(3),
            ),
            (
                vec![FRAME_TAG_UDP_DATAGRAM, 0, 0, 0, 5, TARGET_TAG_DOMAIN, 0],
                Expected::InvalidDomain,
            ),
            (
                vec![
                    FRAME_TAG_UDP_DATAGRAM,
                    0,
                    0,
                    0,
                    5,
                    TARGET_TAG_DOMAIN,
                    1,
                    0xFF,
                    0x01,
                    0xBB,
                    0,
                    0,
                ],
                Expected::InvalidDomain,
            ),
            (
                vec![
                    FRAME_TAG_UDP_DATAGRAM,
                    0,
                    0,
                    0,
                    5,
                    TARGET_TAG_DOMAIN,
                    1,
                    b' ',
                    0x01,
                    0xBB,
                    0,
                    0,
                ],
                Expected::InvalidDomain,
            ),
            (
                vec![
                    FRAME_TAG_UDP_DATAGRAM,
                    0,
                    0,
                    0,
                    5,
                    TARGET_TAG_DOMAIN,
                    1,
                    b'\n',
                ],
                Expected::InvalidDomain,
            ),
            (ipv4_zero_port, Expected::InvalidPort),
            (domain_zero_port, Expected::InvalidPort),
            (
                payload_too_large,
                Expected::PayloadTooLarge(MAX_FRAME_PAYLOAD + 1),
            ),
            (trailing_ipv4, Expected::TrailingBytes),
            (trailing_domain, Expected::TrailingBytes),
        ];
        for (bytes, expected) in cases {
            let (result, body) = read_udp_body(&bytes).await;
            let err = result.expect_err("malformed udp frame must fail");
            assert!(expected.matches(&err), "unexpected error: {err:?}");
            assert!(body.is_empty());
            assert_eq!(body.capacity(), 0);
        }

        let mut body = Vec::new();
        let zero = 0u32.to_be_bytes();
        let mut cursor = zero.as_slice();
        assert!(matches!(
            read_frame_with_buf(&mut cursor, &mut body).await,
            Err(FrameError::InvalidLength)
        ));
        assert_eq!(body.capacity(), 0);

        let oversized = u32::try_from(MAX_ENCODED_FRAME_LEN + 1).expect("cap fits u32");
        let prefix = oversized.to_be_bytes();
        let mut cursor = prefix.as_slice();
        assert!(matches!(
            read_frame_with_buf(&mut cursor, &mut body).await,
            Err(FrameError::FrameTooLarge(len)) if len == MAX_ENCODED_FRAME_LEN + 1
        ));
        assert_eq!(body.capacity(), 0);
    }

    #[tokio::test]
    async fn stream_truncated_prefix_and_body_rejected() {
        let mut full = Vec::new();
        write_frame(&mut full, &Frame::Ping { seq: 1 })
            .await
            .expect("write ping");

        // Partial length prefix.
        for cut in 1..4 {
            let mut cursor = &full[..cut];
            assert!(matches!(
                read_frame(&mut cursor).await,
                Err(FrameError::Truncated)
            ));
        }

        // Prefix complete but body truncated by one byte.
        let mut truncated_body = full.clone();
        truncated_body.pop();
        let mut cursor = truncated_body.as_slice();
        assert!(matches!(
            read_frame(&mut cursor).await,
            Err(FrameError::Truncated)
        ));

        // Prefix announces a body but no body bytes follow.
        let header_only = 9u32.to_be_bytes();
        let mut cursor = header_only.as_slice();
        assert!(matches!(
            read_frame(&mut cursor).await,
            Err(FrameError::Truncated)
        ));
    }

    #[tokio::test]
    async fn stream_rejects_zero_and_oversized_prefix() {
        let zero = 0u32.to_be_bytes();
        let mut cursor = zero.as_slice();
        assert!(matches!(
            read_frame(&mut cursor).await,
            Err(FrameError::InvalidLength)
        ));

        let oversized = u32::try_from(MAX_ENCODED_FRAME_LEN + 1).expect("cap fits u32");
        let prefix = oversized.to_be_bytes();
        let mut cursor = prefix.as_slice();
        assert!(matches!(
            read_frame(&mut cursor).await,
            Err(FrameError::FrameTooLarge(len)) if len == MAX_ENCODED_FRAME_LEN + 1
        ));

        let hostile = u32::MAX.to_be_bytes();
        let mut cursor = hostile.as_slice();
        assert!(matches!(
            read_frame(&mut cursor).await,
            Err(FrameError::FrameTooLarge(_))
        ));
    }

    #[tokio::test]
    async fn write_frame_rejects_invalid_frames_without_writing() {
        let mut wire = Vec::new();
        let frame = Frame::StreamData {
            stream_id: 1,
            data: Bytes::from(vec![0u8; MAX_FRAME_PAYLOAD + 1]),
        };
        let error = write_frame(&mut wire, &frame)
            .await
            .expect_err("oversize write must fail");
        assert!(matches!(error, FrameError::PayloadTooLarge(_)));
        assert!(wire.is_empty());

        let frame = Frame::StreamOpen {
            stream_id: 1,
            target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 0),
        };
        let error = write_frame(&mut wire, &frame)
            .await
            .expect_err("port zero write must fail");
        assert!(matches!(error, FrameError::InvalidPort));
        assert!(wire.is_empty());
    }

    #[test]
    fn direct_frames_are_valid_only_on_the_direct_channel() {
        let open = encoded(&Frame::DirectOpen {
            target: ipv4_target(),
        });
        let ack = encoded(&Frame::DirectAck {
            ok: false,
            code: DirectAckCode::Rejected,
        });
        assert!(decode_frame_for_channel(&open, ChannelKind::Direct).is_ok());
        assert!(decode_frame_for_channel(&ack, ChannelKind::Direct).is_ok());
        for channel in [ChannelKind::Control, ChannelKind::Bulk] {
            assert!(matches!(
                decode_frame_for_channel(&open, channel),
                Err(FrameError::WrongChannel)
            ));
            assert!(matches!(
                decode_frame_for_channel(&ack, channel),
                Err(FrameError::WrongChannel)
            ));
        }

        let stream_data = encoded(&Frame::StreamData {
            stream_id: 1,
            data: Bytes::from_static(b"payload"),
        });
        for frame in [
            stream_data,
            encoded(&Frame::StreamOpen {
                stream_id: 1,
                target: ipv4_target(),
            }),
            encoded(&Frame::Ping { seq: 1 }),
        ] {
            assert!(matches!(
                decode_frame_for_channel(&frame, ChannelKind::Direct),
                Err(FrameError::WrongChannel)
            ));
        }
    }

    #[test]
    fn inconsistent_direct_ack_and_invalid_code_are_rejected() {
        let mut out = Vec::new();
        let bad_ok = Frame::DirectAck {
            ok: true,
            code: DirectAckCode::Rejected,
        };
        assert!(matches!(
            encode_frame(&bad_ok, &mut out),
            Err(FrameError::InvalidDirectAck)
        ));
        assert!(out.is_empty());
        let bad_err = Frame::DirectAck {
            ok: false,
            code: DirectAckCode::Ok,
        };
        assert!(matches!(
            encode_frame(&bad_err, &mut out),
            Err(FrameError::InvalidDirectAck)
        ));
        assert!(out.is_empty());

        let raw_bad_ok = [FRAME_TAG_DIRECT_ACK, 1, DirectAckCode::Rejected.as_u8()];
        assert!(matches!(
            decode_frame(&raw_bad_ok),
            Err(FrameError::InvalidDirectAck)
        ));
        let raw_bad_err = [FRAME_TAG_DIRECT_ACK, 0, DirectAckCode::Ok.as_u8()];
        assert!(matches!(
            decode_frame(&raw_bad_err),
            Err(FrameError::InvalidDirectAck)
        ));
        let raw_bad_code = [FRAME_TAG_DIRECT_ACK, 0, 9];
        assert!(matches!(
            decode_frame(&raw_bad_code),
            Err(FrameError::InvalidDirectAckCode(9))
        ));
    }

    #[test]
    fn inconsistent_auth_ack_is_rejected() {
        let mut out = Vec::new();
        let bad_ok = Frame::AuthAck {
            version: PROTOCOL_VERSION,
            ok: true,
            code: AuthCode::VersionMismatch,
        };
        assert!(matches!(
            encode_frame(&bad_ok, &mut out),
            Err(FrameError::InvalidAuthAck)
        ));
        assert!(out.is_empty());

        let bad_err = Frame::AuthAck {
            version: PROTOCOL_VERSION,
            ok: false,
            code: AuthCode::Ok,
        };
        assert!(matches!(
            encode_frame(&bad_err, &mut out),
            Err(FrameError::InvalidAuthAck)
        ));
        assert!(out.is_empty());

        let raw_bad_ok = [
            FRAME_TAG_AUTH_ACK,
            PROTOCOL_VERSION,
            1,
            AuthCode::VersionMismatch.as_u8(),
        ];
        assert!(matches!(
            decode_frame(&raw_bad_ok),
            Err(FrameError::InvalidAuthAck)
        ));

        let raw_bad_err = [
            FRAME_TAG_AUTH_ACK,
            PROTOCOL_VERSION,
            0,
            AuthCode::Ok.as_u8(),
        ];
        assert!(matches!(
            decode_frame(&raw_bad_err),
            Err(FrameError::InvalidAuthAck)
        ));
    }
}

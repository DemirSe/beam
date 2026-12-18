//! Wire codec for `beam-resume-v1` frames (Phase C, master plan Section C.3).
//!
//! Every frame is `type: u8 | flags: u8 | len: u16 BE | payload[len]`, with
//! `len <= MAX_PAYLOAD_LEN` checked from the header *before* any payload
//! buffer is allocated or copied. All multi-byte integers are big-endian.
//! Payload layouts:
//!
//! - `OPEN`: `version u8 (=1) | requested_window u32 | initial_data`
//! - `OPEN_OK`: `session_id[16] | token[32] | epoch u32 | granted_window u32`
//! - `OPEN_DENIED`: `reason u8`
//! - `DATA`: `payload` (1..=16_384 bytes; empty is rejected)
//! - `ACK`: `cumulative_accepted_offset u64`
//! - `FIN`: `final_offset u64`
//! - `RESUME_REQ`: `session_id[16] | token[32] | epoch u32 | client_recv_offset u64`
//! - `RESUME_OK`: `new_epoch u32 | new_token[32] | server_recv_offset u64`
//! - `PROMOTE_PREP` / `PROMOTE_COMMIT` / `PROMOTE_ACK`: empty payload
//!
//! `flags` must be zero in v1; a non-zero value is rejected rather than
//! silently dropped. Tokens never appear in `Debug` output or error text.

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Common header length in bytes.
pub const HEADER_LEN: usize = 4;
/// Maximum payload length in bytes. Checked before any payload allocation.
pub const MAX_PAYLOAD_LEN: usize = 16_384;
/// Only supported `OPEN` payload version.
pub const RESUME_VERSION: u8 = 1;

pub const FRAME_TYPE_OPEN: u8 = 0x01;
pub const FRAME_TYPE_OPEN_OK: u8 = 0x02;
pub const FRAME_TYPE_OPEN_DENIED: u8 = 0x03;
pub const FRAME_TYPE_DATA: u8 = 0x04;
pub const FRAME_TYPE_ACK: u8 = 0x05;
pub const FRAME_TYPE_FIN: u8 = 0x06;
pub const FRAME_TYPE_RESUME_REQ: u8 = 0x07;
pub const FRAME_TYPE_RESUME_OK: u8 = 0x08;
pub const FRAME_TYPE_PROMOTE_PREP: u8 = 0x09;
pub const FRAME_TYPE_PROMOTE_COMMIT: u8 = 0x0a;
pub const FRAME_TYPE_PROMOTE_ACK: u8 = 0x0b;

const OPEN_OK_PAYLOAD_LEN: usize = 56;
const OPEN_DENIED_PAYLOAD_LEN: usize = 1;
const OFFSET_PAYLOAD_LEN: usize = 8;
const RESUME_REQ_PAYLOAD_LEN: usize = 60;
const RESUME_OK_PAYLOAD_LEN: usize = 44;

/// Errors from encoding or decoding a resume frame. No variant ever
/// contains frame payload bytes, so tokens cannot leak through errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Input ended before the header or declared payload was complete.
    #[error("truncated resume frame: need {needed} bytes, {remaining} remain")]
    Truncated {
        /// Bytes required to complete the read.
        needed: usize,
        /// Bytes present in the input.
        remaining: usize,
    },
    /// Declared or actual payload length exceeds the 16 KiB bound.
    #[error("resume frame payload length {len} exceeds the {MAX_PAYLOAD_LEN}-byte limit")]
    PayloadTooLarge {
        /// Offending payload length.
        len: usize,
    },
    /// The frame type byte is not a defined `beam-resume-v1` type.
    #[error("unknown resume frame type {0}")]
    UnknownType(u8),
    /// The flags byte is non-zero; v1 defines no flags.
    #[error("unsupported resume frame flags {0}")]
    NonZeroFlags(u8),
    /// A fixed-size payload has the wrong length for its frame type.
    #[error("invalid payload length {len} for resume frame type {frame_type}")]
    InvalidPayloadLen {
        /// Frame type with the bad payload.
        frame_type: u8,
        /// Actual payload length.
        len: usize,
    },
    /// A `DATA` frame carried zero payload bytes.
    #[error("empty resume DATA frame")]
    EmptyData,
    /// An `OPEN` frame carried a version other than 1.
    #[error("unsupported resume version {0}")]
    UnsupportedVersion(u8),
}

/// A decoded `beam-resume-v1` frame.
#[derive(Clone, PartialEq, Eq)]
pub enum ResumeFrame {
    /// `OPEN (0x01)`
    Open {
        /// Protocol version; always [`RESUME_VERSION`] on the wire.
        version: u8,
        /// Requested replay window in bytes.
        requested_window: u32,
        /// Initial application bytes coalesced with the open.
        initial_data: Vec<u8>,
    },
    /// `OPEN_OK (0x02)`
    OpenOk {
        /// Server-assigned session identifier.
        session_id: [u8; 16],
        /// Fresh 256-bit session token. Secret: never logged.
        token: [u8; 32],
        /// Session epoch; always 0 for a fresh session.
        epoch: u32,
        /// Granted replay window in bytes.
        granted_window: u32,
    },
    /// `OPEN_DENIED (0x03)`
    OpenDenied {
        /// Denial reason byte (budget full, disabled, ...).
        reason: u8,
    },
    /// `DATA (0x04)`; payload is 1..=16_384 bytes.
    Data {
        /// Application payload bytes.
        payload: Vec<u8>,
    },
    /// `ACK (0x05)`; cumulative and idempotent.
    Ack {
        /// Cumulative accepted byte offset in this direction.
        cumulative_accepted_offset: u64,
    },
    /// `FIN (0x06)`; half-close at the final offset.
    Fin {
        /// Final byte offset of the sending direction.
        final_offset: u64,
    },
    /// `RESUME_REQ (0x07)`
    ResumeReq {
        /// Session identifier issued by `OPEN_OK`.
        session_id: [u8; 16],
        /// Current session token. Secret: never logged.
        token: [u8; 32],
        /// Epoch the client expects next (`current + 1`).
        epoch: u32,
        /// Client's received offset into the server-to-client stream.
        client_recv_offset: u64,
    },
    /// `RESUME_OK (0x08)`
    ResumeOk {
        /// Rotated session epoch.
        new_epoch: u32,
        /// Rotated 256-bit session token. Secret: never logged.
        new_token: [u8; 32],
        /// Server's received offset into the client-to-server stream.
        server_recv_offset: u64,
    },
    /// `PROMOTE_PREP (0x09)`; reserved for Phase D, empty payload.
    PromotePrep,
    /// `PROMOTE_COMMIT (0x0a)`; reserved for Phase D, empty payload.
    PromoteCommit,
    /// `PROMOTE_ACK (0x0b)`; reserved for Phase D, empty payload.
    PromoteAck,
}

impl ResumeFrame {
    /// Returns the one-byte wire frame type.
    pub const fn frame_type(&self) -> u8 {
        match self {
            Self::Open { .. } => FRAME_TYPE_OPEN,
            Self::OpenOk { .. } => FRAME_TYPE_OPEN_OK,
            Self::OpenDenied { .. } => FRAME_TYPE_OPEN_DENIED,
            Self::Data { .. } => FRAME_TYPE_DATA,
            Self::Ack { .. } => FRAME_TYPE_ACK,
            Self::Fin { .. } => FRAME_TYPE_FIN,
            Self::ResumeReq { .. } => FRAME_TYPE_RESUME_REQ,
            Self::ResumeOk { .. } => FRAME_TYPE_RESUME_OK,
            Self::PromotePrep => FRAME_TYPE_PROMOTE_PREP,
            Self::PromoteCommit => FRAME_TYPE_PROMOTE_COMMIT,
            Self::PromoteAck => FRAME_TYPE_PROMOTE_ACK,
        }
    }
}

impl fmt::Debug for ResumeFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Tokens are redacted unconditionally; bulk payloads are shown by
        // length only so a Debug render can never dump traffic or secrets.
        match self {
            Self::Open {
                version,
                requested_window,
                initial_data,
            } => formatter
                .debug_struct("Open")
                .field("version", version)
                .field("requested_window", requested_window)
                .field("initial_data_len", &initial_data.len())
                .finish(),
            Self::OpenOk {
                session_id,
                token: _,
                epoch,
                granted_window,
            } => formatter
                .debug_struct("OpenOk")
                .field("session_id", session_id)
                .field("token", &"[REDACTED]")
                .field("epoch", epoch)
                .field("granted_window", granted_window)
                .finish(),
            Self::OpenDenied { reason } => formatter
                .debug_struct("OpenDenied")
                .field("reason", reason)
                .finish(),
            Self::Data { payload } => formatter
                .debug_struct("Data")
                .field("payload_len", &payload.len())
                .finish(),
            Self::Ack {
                cumulative_accepted_offset,
            } => formatter
                .debug_struct("Ack")
                .field("cumulative_accepted_offset", cumulative_accepted_offset)
                .finish(),
            Self::Fin { final_offset } => formatter
                .debug_struct("Fin")
                .field("final_offset", final_offset)
                .finish(),
            Self::ResumeReq {
                session_id,
                token: _,
                epoch,
                client_recv_offset,
            } => formatter
                .debug_struct("ResumeReq")
                .field("session_id", session_id)
                .field("token", &"[REDACTED]")
                .field("epoch", epoch)
                .field("client_recv_offset", client_recv_offset)
                .finish(),
            Self::ResumeOk {
                new_epoch,
                new_token: _,
                server_recv_offset,
            } => formatter
                .debug_struct("ResumeOk")
                .field("new_epoch", new_epoch)
                .field("new_token", &"[REDACTED]")
                .field("server_recv_offset", server_recv_offset)
                .finish(),
            Self::PromotePrep => formatter.debug_tuple("PromotePrep").finish(),
            Self::PromoteCommit => formatter.debug_tuple("PromoteCommit").finish(),
            Self::PromoteAck => formatter.debug_tuple("PromoteAck").finish(),
        }
    }
}

/// Encodes `frame` (header + payload) onto the end of `out`.
///
/// Validation completes before anything is appended, so a rejected frame
/// leaves `out` unchanged.
pub fn encode_frame(frame: &ResumeFrame, out: &mut Vec<u8>) -> Result<(), FrameError> {
    let payload_len = match frame {
        ResumeFrame::Open {
            version,
            initial_data,
            ..
        } => {
            if *version != RESUME_VERSION {
                return Err(FrameError::UnsupportedVersion(*version));
            }
            let len = 5usize.saturating_add(initial_data.len());
            if len > MAX_PAYLOAD_LEN {
                return Err(FrameError::PayloadTooLarge { len });
            }
            len
        }
        ResumeFrame::OpenOk { .. } => OPEN_OK_PAYLOAD_LEN,
        ResumeFrame::OpenDenied { .. } => OPEN_DENIED_PAYLOAD_LEN,
        ResumeFrame::Data { payload } => {
            if payload.is_empty() {
                return Err(FrameError::EmptyData);
            }
            if payload.len() > MAX_PAYLOAD_LEN {
                return Err(FrameError::PayloadTooLarge { len: payload.len() });
            }
            payload.len()
        }
        ResumeFrame::Ack { .. } | ResumeFrame::Fin { .. } => OFFSET_PAYLOAD_LEN,
        ResumeFrame::ResumeReq { .. } => RESUME_REQ_PAYLOAD_LEN,
        ResumeFrame::ResumeOk { .. } => RESUME_OK_PAYLOAD_LEN,
        ResumeFrame::PromotePrep | ResumeFrame::PromoteCommit | ResumeFrame::PromoteAck => 0,
    };
    let len =
        u16::try_from(payload_len).map_err(|_| FrameError::PayloadTooLarge { len: payload_len })?;
    out.reserve(HEADER_LEN + payload_len);
    out.push(frame.frame_type());
    out.push(0);
    out.extend_from_slice(&len.to_be_bytes());
    match frame {
        ResumeFrame::Open {
            version,
            requested_window,
            initial_data,
        } => {
            out.push(*version);
            out.extend_from_slice(&requested_window.to_be_bytes());
            out.extend_from_slice(initial_data);
        }
        ResumeFrame::OpenOk {
            session_id,
            token,
            epoch,
            granted_window,
        } => {
            out.extend_from_slice(session_id);
            out.extend_from_slice(token);
            out.extend_from_slice(&epoch.to_be_bytes());
            out.extend_from_slice(&granted_window.to_be_bytes());
        }
        ResumeFrame::OpenDenied { reason } => out.push(*reason),
        ResumeFrame::Data { payload } => out.extend_from_slice(payload),
        ResumeFrame::Ack {
            cumulative_accepted_offset,
        } => out.extend_from_slice(&cumulative_accepted_offset.to_be_bytes()),
        ResumeFrame::Fin { final_offset } => out.extend_from_slice(&final_offset.to_be_bytes()),
        ResumeFrame::ResumeReq {
            session_id,
            token,
            epoch,
            client_recv_offset,
        } => {
            out.extend_from_slice(session_id);
            out.extend_from_slice(token);
            out.extend_from_slice(&epoch.to_be_bytes());
            out.extend_from_slice(&client_recv_offset.to_be_bytes());
        }
        ResumeFrame::ResumeOk {
            new_epoch,
            new_token,
            server_recv_offset,
        } => {
            out.extend_from_slice(&new_epoch.to_be_bytes());
            out.extend_from_slice(new_token);
            out.extend_from_slice(&server_recv_offset.to_be_bytes());
        }
        ResumeFrame::PromotePrep | ResumeFrame::PromoteCommit | ResumeFrame::PromoteAck => {}
    }
    Ok(())
}

/// Encodes `frame` into a fresh bounded buffer.
pub fn encode_frame_to_vec(frame: &ResumeFrame) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::new();
    encode_frame(frame, &mut out)?;
    Ok(out)
}

fn read_array<const N: usize>(payload: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0u8; N];
    if let Some(slice) = payload.get(offset..offset.saturating_add(N)) {
        out.copy_from_slice(slice);
    }
    out
}

fn read_u32(payload: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(read_array::<4>(payload, offset))
}

fn read_u64(payload: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(read_array::<8>(payload, offset))
}

fn expect_len(frame_type: u8, payload: &[u8], expected: usize) -> Result<(), FrameError> {
    if payload.len() == expected {
        Ok(())
    } else {
        Err(FrameError::InvalidPayloadLen {
            frame_type,
            len: payload.len(),
        })
    }
}

fn decode_payload(frame_type: u8, payload: &[u8]) -> Result<ResumeFrame, FrameError> {
    match frame_type {
        FRAME_TYPE_OPEN => {
            if payload.len() < 5 {
                return Err(FrameError::InvalidPayloadLen {
                    frame_type,
                    len: payload.len(),
                });
            }
            let version = payload[0];
            if version != RESUME_VERSION {
                return Err(FrameError::UnsupportedVersion(version));
            }
            Ok(ResumeFrame::Open {
                version,
                requested_window: read_u32(payload, 1),
                initial_data: payload[5..].to_vec(),
            })
        }
        FRAME_TYPE_OPEN_OK => {
            expect_len(frame_type, payload, OPEN_OK_PAYLOAD_LEN)?;
            Ok(ResumeFrame::OpenOk {
                session_id: read_array::<16>(payload, 0),
                token: read_array::<32>(payload, 16),
                epoch: read_u32(payload, 48),
                granted_window: read_u32(payload, 52),
            })
        }
        FRAME_TYPE_OPEN_DENIED => {
            expect_len(frame_type, payload, OPEN_DENIED_PAYLOAD_LEN)?;
            Ok(ResumeFrame::OpenDenied { reason: payload[0] })
        }
        FRAME_TYPE_DATA => {
            if payload.is_empty() {
                return Err(FrameError::EmptyData);
            }
            Ok(ResumeFrame::Data {
                payload: payload.to_vec(),
            })
        }
        FRAME_TYPE_ACK => {
            expect_len(frame_type, payload, OFFSET_PAYLOAD_LEN)?;
            Ok(ResumeFrame::Ack {
                cumulative_accepted_offset: read_u64(payload, 0),
            })
        }
        FRAME_TYPE_FIN => {
            expect_len(frame_type, payload, OFFSET_PAYLOAD_LEN)?;
            Ok(ResumeFrame::Fin {
                final_offset: read_u64(payload, 0),
            })
        }
        FRAME_TYPE_RESUME_REQ => {
            expect_len(frame_type, payload, RESUME_REQ_PAYLOAD_LEN)?;
            Ok(ResumeFrame::ResumeReq {
                session_id: read_array::<16>(payload, 0),
                token: read_array::<32>(payload, 16),
                epoch: read_u32(payload, 48),
                client_recv_offset: read_u64(payload, 52),
            })
        }
        FRAME_TYPE_RESUME_OK => {
            expect_len(frame_type, payload, RESUME_OK_PAYLOAD_LEN)?;
            Ok(ResumeFrame::ResumeOk {
                new_epoch: read_u32(payload, 0),
                new_token: read_array::<32>(payload, 4),
                server_recv_offset: read_u64(payload, 36),
            })
        }
        FRAME_TYPE_PROMOTE_PREP => {
            expect_len(frame_type, payload, 0)?;
            Ok(ResumeFrame::PromotePrep)
        }
        FRAME_TYPE_PROMOTE_COMMIT => {
            expect_len(frame_type, payload, 0)?;
            Ok(ResumeFrame::PromoteCommit)
        }
        FRAME_TYPE_PROMOTE_ACK => {
            expect_len(frame_type, payload, 0)?;
            Ok(ResumeFrame::PromoteAck)
        }
        other => Err(FrameError::UnknownType(other)),
    }
}

/// Decodes one frame from the front of `input`.
///
/// Returns the frame and the number of bytes consumed, so a caller holding
/// coalesced frames can decode the next one from `&input[consumed..]`. The
/// declared payload length is checked against [`MAX_PAYLOAD_LEN`] from the
/// header alone, before any payload byte is copied.
pub fn decode_frame(input: &[u8]) -> Result<(ResumeFrame, usize), FrameError> {
    if input.len() < HEADER_LEN {
        return Err(FrameError::Truncated {
            needed: HEADER_LEN,
            remaining: input.len(),
        });
    }
    let frame_type = input[0];
    let flags = input[1];
    if flags != 0 {
        return Err(FrameError::NonZeroFlags(flags));
    }
    let len = usize::from(u16::from_be_bytes([input[2], input[3]]));
    // Bound from the header alone: an oversized declaration is rejected
    // even when the payload itself has not arrived yet.
    if len > MAX_PAYLOAD_LEN {
        return Err(FrameError::PayloadTooLarge { len });
    }
    let total = HEADER_LEN + len;
    if input.len() < total {
        return Err(FrameError::Truncated {
            needed: total,
            remaining: input.len(),
        });
    }
    let payload = &input[HEADER_LEN..total];
    let frame = decode_payload(frame_type, payload)?;
    Ok((frame, total))
}

/// Errors from the async frame reader/writer.
#[derive(Debug, thiserror::Error)]
pub enum ResumeIoError {
    /// The underlying transport failed.
    #[error("resume frame transport error")]
    Io(#[from] std::io::Error),
    /// The peer sent an invalid frame (static text; never contains payload).
    #[error("invalid resume frame")]
    Frame(#[from] FrameError),
    /// The stream ended in the middle of a frame.
    #[error("unexpected end of resume stream")]
    UnexpectedEof,
}

/// Reads one frame from `reader`.
///
/// Returns `Ok(None)` on a clean EOF exactly at a frame boundary, and
/// [`ResumeIoError::UnexpectedEof`] on EOF mid-header or mid-payload. The
/// payload buffer is bounded by [`MAX_PAYLOAD_LEN`] and allocated only
/// after the header length check passes. The caller owns any timeout or
/// shutdown deadline (for example `tokio::time::timeout` at the server
/// handshake layer); this function itself installs no timer.
pub async fn read_frame<R>(reader: &mut R) -> Result<Option<ResumeFrame>, ResumeIoError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; HEADER_LEN];
    // One-byte first read distinguishes a clean boundary EOF from a
    // truncated header. tokio retries `Interrupted` internally.
    if reader.read(&mut header[0..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut header[1..]).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            ResumeIoError::UnexpectedEof
        } else {
            ResumeIoError::Io(err)
        }
    })?;
    let frame_type = header[0];
    let flags = header[1];
    if flags != 0 {
        return Err(FrameError::NonZeroFlags(flags).into());
    }
    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if len > MAX_PAYLOAD_LEN {
        return Err(FrameError::PayloadTooLarge { len }.into());
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await.map_err(|err| {
            if err.kind() == std::io::ErrorKind::UnexpectedEof {
                ResumeIoError::UnexpectedEof
            } else {
                ResumeIoError::Io(err)
            }
        })?;
    }
    let frame = if frame_type == FRAME_TYPE_DATA {
        if payload.is_empty() {
            return Err(FrameError::EmptyData.into());
        }
        ResumeFrame::Data { payload }
    } else {
        decode_payload(frame_type, &payload)?
    };
    Ok(Some(frame))
}

/// Writes one frame to `writer` and flushes.
///
/// Encoding (and its size validation) completes before any byte is
/// written, so a rejected frame leaves the stream untouched. The caller
/// owns any write deadline.
pub async fn write_frame<W>(writer: &mut W, frame: &ResumeFrame) -> Result<(), ResumeIoError>
where
    W: AsyncWrite + Unpin,
{
    let buf = encode_frame_to_vec(frame)?;
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

/// Stateful frame reader whose progress survives a dropped poll.
///
/// [`read_frame`] composes several reads into one future, so dropping
/// that future mid-frame (as a losing `tokio::select!` arm does) loses
/// the bytes it already copied out of the transport and desynchronizes
/// the stream. `FrameReader` keeps the header/payload progress in the
/// struct instead: [`poll_next_frame`](Self::poll_next_frame) can be
/// polled from a fresh `poll_fn` wrapper on every `select!` iteration
/// and resumes exactly where the last poll stopped, so a competing
/// ready arm (target bytes, a handoff, a deadline) can no longer eat
/// half a frame. The payload buffer is allocated only after the
/// header length passes the [`MAX_PAYLOAD_LEN`] check, exactly like
/// [`read_frame`]. On a decode or I/O error the state is terminal:
/// callers drop the transport, as they already do for [`read_frame`]
/// errors.
///
/// Writes delegate straight to the inner reader, so one owned
/// `FrameReader` can serve both directions of a session loop.
/// `AsyncRead` is deliberately not implemented: mixing a trait read
/// with an in-progress frame would skip the buffered bytes.
pub struct FrameReader<R> {
    reader: R,
    header: [u8; HEADER_LEN],
    header_filled: usize,
    header_done: bool,
    frame_type: u8,
    payload: Vec<u8>,
    payload_filled: usize,
}

impl<R> FrameReader<R> {
    /// Wraps `reader` positioned exactly at a frame boundary.
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            header: [0u8; HEADER_LEN],
            header_filled: 0,
            header_done: false,
            frame_type: 0,
            payload: Vec::new(),
            payload_filled: 0,
        }
    }

    /// Returns the inner reader, discarding any partial-frame state.
    pub fn into_inner(self) -> R {
        self.reader
    }

    /// Clears the partial-frame counters after a complete payload was
    /// taken, returning the reader to a frame boundary. Extraction of
    /// the inner reader is `into_inner`'s job, and callers must not do
    /// it while `poll_next_frame` has a frame in progress.
    fn reset(&mut self) {
        self.header_filled = 0;
        self.header_done = false;
        self.payload.clear();
        self.payload_filled = 0;
    }
}

impl<R> FrameReader<R>
where
    R: AsyncRead + Unpin,
{
    /// Polls for the next complete frame.
    ///
    /// Returns `Ok(None)` only on a clean EOF exactly at a frame
    /// boundary and [`ResumeIoError::UnexpectedEof`] on EOF
    /// mid-header or mid-payload, matching [`read_frame`]. `Poll::Pending`
    /// retains every byte consumed so far inside the struct.
    pub fn poll_next_frame(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<ResumeFrame>, ResumeIoError>> {
        loop {
            if !self.header_done {
                if self.header_filled == HEADER_LEN {
                    let flags = self.header[1];
                    if flags != 0 {
                        return Poll::Ready(Err(FrameError::NonZeroFlags(flags).into()));
                    }
                    let len = usize::from(u16::from_be_bytes([self.header[2], self.header[3]]));
                    if len > MAX_PAYLOAD_LEN {
                        return Poll::Ready(Err(FrameError::PayloadTooLarge { len }.into()));
                    }
                    self.frame_type = self.header[0];
                    self.payload = vec![0u8; len];
                    self.payload_filled = 0;
                    self.header_done = true;
                } else {
                    let mut buf = ReadBuf::new(&mut self.header[self.header_filled..]);
                    match Pin::new(&mut self.reader).poll_read(cx, &mut buf) {
                        Poll::Pending => return Poll::Pending,
                        // `read_frame` gets this retry from tokio's
                        // `AsyncReadExt`; a raw poll must do it itself,
                        // or one EINTR tears the lane down mid-frame.
                        Poll::Ready(Err(error))
                            if error.kind() == std::io::ErrorKind::Interrupted =>
                        {
                            continue;
                        }
                        Poll::Ready(Err(error)) => {
                            return Poll::Ready(Err(map_read_error(error)));
                        }
                        Poll::Ready(Ok(())) => {
                            let filled = buf.filled().len();
                            if filled == 0 {
                                // EOF with nothing in flight is a clean
                                // frame-boundary EOF; EOF after part of the
                                // header is a truncation.
                                if self.header_filled == 0 {
                                    return Poll::Ready(Ok(None));
                                }
                                return Poll::Ready(Err(ResumeIoError::UnexpectedEof));
                            }
                            self.header_filled += filled;
                        }
                    }
                    continue;
                }
            }

            if self.payload_filled == self.payload.len() {
                let frame_type = self.frame_type;
                let payload = std::mem::take(&mut self.payload);
                self.reset();
                if frame_type == FRAME_TYPE_DATA {
                    if payload.is_empty() {
                        return Poll::Ready(Err(FrameError::EmptyData.into()));
                    }
                    return Poll::Ready(Ok(Some(ResumeFrame::Data { payload })));
                }
                return Poll::Ready(match decode_payload(frame_type, &payload) {
                    Ok(frame) => Ok(Some(frame)),
                    Err(error) => Err(error.into()),
                });
            }

            let mut buf = ReadBuf::new(&mut self.payload[self.payload_filled..]);
            match Pin::new(&mut self.reader).poll_read(cx, &mut buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) if error.kind() == std::io::ErrorKind::Interrupted => {
                    continue;
                }
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(map_read_error(error)));
                }
                Poll::Ready(Ok(())) => {
                    let filled = buf.filled().len();
                    if filled == 0 {
                        return Poll::Ready(Err(ResumeIoError::UnexpectedEof));
                    }
                    self.payload_filled += filled;
                }
            }
        }
    }
}

fn map_read_error(error: std::io::Error) -> ResumeIoError {
    if error.kind() == std::io::ErrorKind::UnexpectedEof {
        ResumeIoError::UnexpectedEof
    } else {
        ResumeIoError::Io(error)
    }
}

impl<R> AsyncWrite for FrameReader<R>
where
    R: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.as_mut().get_mut().reader).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().reader).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().reader).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    const SECRET: [u8; 32] = [0xab; 32];

    fn roundtrip(frame: &ResumeFrame) -> ResumeFrame {
        let mut wire = Vec::new();
        encode_frame(frame, &mut wire).expect("encode");
        let (decoded, consumed) = decode_frame(&wire).expect("decode");
        assert_eq!(consumed, wire.len());
        decoded
    }

    #[test]
    fn roundtrips_every_frame_type() {
        let frames = [
            ResumeFrame::Open {
                version: RESUME_VERSION,
                requested_window: 32_768,
                initial_data: b"hello".to_vec(),
            },
            ResumeFrame::Open {
                version: RESUME_VERSION,
                requested_window: 0,
                initial_data: Vec::new(),
            },
            ResumeFrame::OpenOk {
                session_id: [7u8; 16],
                token: SECRET,
                epoch: 0,
                granted_window: 32_768,
            },
            ResumeFrame::OpenDenied { reason: 9 },
            ResumeFrame::Data {
                payload: b"x".to_vec(),
            },
            ResumeFrame::Data {
                payload: vec![0x5a; MAX_PAYLOAD_LEN],
            },
            ResumeFrame::Ack {
                cumulative_accepted_offset: u64::MAX,
            },
            ResumeFrame::Fin {
                final_offset: 12345,
            },
            ResumeFrame::ResumeReq {
                session_id: [9u8; 16],
                token: SECRET,
                epoch: 41,
                client_recv_offset: 999,
            },
            ResumeFrame::ResumeOk {
                new_epoch: 42,
                new_token: SECRET,
                server_recv_offset: 555,
            },
            ResumeFrame::PromotePrep,
            ResumeFrame::PromoteCommit,
            ResumeFrame::PromoteAck,
        ];
        for frame in &frames {
            assert_eq!(&roundtrip(frame), frame, "roundtrip failed for {frame:?}");
        }
    }

    #[test]
    fn encodes_exact_wire_bytes() {
        // ACK: type 5, flags 0, len 8 BE, offset BE.
        let mut out = Vec::new();
        encode_frame(
            &ResumeFrame::Ack {
                cumulative_accepted_offset: 0x0102_0304_0506_0708,
            },
            &mut out,
        )
        .expect("encode ack");
        assert_eq!(out, [0x05, 0x00, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8]);

        // OPEN: type 1, flags 0, len 5+3, version, window BE, data.
        let mut out = Vec::new();
        encode_frame(
            &ResumeFrame::Open {
                version: 1,
                requested_window: 32_768,
                initial_data: b"abc".to_vec(),
            },
            &mut out,
        )
        .expect("encode open");
        assert_eq!(out[0], FRAME_TYPE_OPEN);
        assert_eq!(out[1], 0);
        assert_eq!(u16::from_be_bytes([out[2], out[3]]), 8);
        assert_eq!(out[4], 1);
        assert_eq!(&out[5..9], &32_768u32.to_be_bytes());
        assert_eq!(&out[9..], b"abc");

        // PROMOTE_PREP: header only, zero payload.
        let mut out = Vec::new();
        encode_frame(&ResumeFrame::PromotePrep, &mut out).expect("encode promote");
        assert_eq!(out, [FRAME_TYPE_PROMOTE_PREP, 0, 0, 0]);
    }

    #[test]
    fn decode_consumes_one_frame_from_coalesced_input() {
        let mut wire = Vec::new();
        encode_frame(&ResumeFrame::Fin { final_offset: 7 }, &mut wire).expect("encode fin");
        encode_frame(
            &ResumeFrame::Ack {
                cumulative_accepted_offset: 8,
            },
            &mut wire,
        )
        .expect("encode ack");

        let (first, consumed) = decode_frame(&wire).expect("first frame");
        assert_eq!(first, ResumeFrame::Fin { final_offset: 7 });
        let (second, consumed2) = decode_frame(&wire[consumed..]).expect("second frame");
        assert_eq!(
            second,
            ResumeFrame::Ack {
                cumulative_accepted_offset: 8
            }
        );
        assert_eq!(consumed + consumed2, wire.len());
    }

    #[test]
    fn oversized_declared_len_is_rejected_from_header_alone() {
        // Header declares 16_385 bytes; no payload present at all. The
        // bound must fire from the header, not as a truncation error.
        let len = (MAX_PAYLOAD_LEN as u16) + 1;
        let wire = [
            FRAME_TYPE_DATA,
            0,
            len.to_be_bytes()[0],
            len.to_be_bytes()[1],
        ];
        assert_eq!(
            decode_frame(&wire),
            Err(FrameError::PayloadTooLarge {
                len: MAX_PAYLOAD_LEN + 1
            })
        );
        // u16::MAX declaration likewise, with a partial payload present.
        let mut wire = vec![FRAME_TYPE_DATA, 0, 0xff, 0xff];
        wire.extend_from_slice(&[1, 2, 3]);
        assert_eq!(
            decode_frame(&wire),
            Err(FrameError::PayloadTooLarge {
                len: usize::from(u16::MAX)
            })
        );
    }

    #[test]
    fn rejects_truncated_and_malformed_input() {
        // Shorter than a header.
        for wire in [&[][..], &[0x05][..], &[0x05, 0, 0][..]] {
            assert!(matches!(
                decode_frame(wire),
                Err(FrameError::Truncated { .. })
            ));
        }
        // Header declares 8 payload bytes; only 3 present.
        let wire = [FRAME_TYPE_ACK, 0, 0, 8, 1, 2, 3];
        assert_eq!(
            decode_frame(&wire),
            Err(FrameError::Truncated {
                needed: 12,
                remaining: 7
            })
        );
        // Unknown type.
        assert_eq!(
            decode_frame(&[0x7f, 0, 0, 0]),
            Err(FrameError::UnknownType(0x7f))
        );
        assert_eq!(
            decode_frame(&[0x00, 0, 0, 0]),
            Err(FrameError::UnknownType(0))
        );
        // Non-zero flags.
        assert_eq!(
            decode_frame(&[FRAME_TYPE_PROMOTE_PREP, 0x01, 0, 0]),
            Err(FrameError::NonZeroFlags(1))
        );
    }

    #[test]
    fn rejects_wrong_fixed_payload_lengths() {
        fn raw(frame_type: u8, payload: &[u8]) -> Vec<u8> {
            let mut out = vec![frame_type, 0];
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            out.extend_from_slice(payload);
            out
        }
        // ACK with 7 bytes.
        assert_eq!(
            decode_frame(&raw(FRAME_TYPE_ACK, &[0; 7])),
            Err(FrameError::InvalidPayloadLen {
                frame_type: FRAME_TYPE_ACK,
                len: 7
            })
        );
        // OPEN_OK with 55 bytes.
        assert!(matches!(
            decode_frame(&raw(FRAME_TYPE_OPEN_OK, &[0; 55])),
            Err(FrameError::InvalidPayloadLen { .. })
        ));
        // RESUME_REQ with 59 bytes.
        assert!(matches!(
            decode_frame(&raw(FRAME_TYPE_RESUME_REQ, &[0; 59])),
            Err(FrameError::InvalidPayloadLen { .. })
        ));
        // RESUME_OK with 45 bytes.
        assert!(matches!(
            decode_frame(&raw(FRAME_TYPE_RESUME_OK, &[0; 45])),
            Err(FrameError::InvalidPayloadLen { .. })
        ));
        // OPEN below the 5-byte minimum.
        assert!(matches!(
            decode_frame(&raw(FRAME_TYPE_OPEN, &[1, 0, 0, 0])),
            Err(FrameError::InvalidPayloadLen { .. })
        ));
        // OPEN_DENIED empty and 2-byte payloads.
        assert!(matches!(
            decode_frame(&raw(FRAME_TYPE_OPEN_DENIED, &[])),
            Err(FrameError::InvalidPayloadLen { .. })
        ));
        assert!(matches!(
            decode_frame(&raw(FRAME_TYPE_OPEN_DENIED, &[1, 2])),
            Err(FrameError::InvalidPayloadLen { .. })
        ));
        // Promote frames must be empty.
        for ty in [
            FRAME_TYPE_PROMOTE_PREP,
            FRAME_TYPE_PROMOTE_COMMIT,
            FRAME_TYPE_PROMOTE_ACK,
        ] {
            assert_eq!(
                decode_frame(&raw(ty, &[0])),
                Err(FrameError::InvalidPayloadLen {
                    frame_type: ty,
                    len: 1
                })
            );
        }
    }

    #[test]
    fn rejects_empty_data_and_bad_open_version() {
        // Empty DATA on the wire.
        assert_eq!(
            decode_frame(&[FRAME_TYPE_DATA, 0, 0, 0]),
            Err(FrameError::EmptyData)
        );
        // Empty DATA on encode; output stays untouched.
        let mut out = vec![0xee];
        assert_eq!(
            encode_frame(
                &ResumeFrame::Data {
                    payload: Vec::new()
                },
                &mut out
            ),
            Err(FrameError::EmptyData)
        );
        assert_eq!(out, [0xee]);

        // OPEN version 2 on the wire and on encode.
        let mut wire = vec![FRAME_TYPE_OPEN, 0, 0, 5, 2];
        wire.extend_from_slice(&1u32.to_be_bytes());
        assert_eq!(decode_frame(&wire), Err(FrameError::UnsupportedVersion(2)));
        assert_eq!(
            encode_frame(
                &ResumeFrame::Open {
                    version: 2,
                    requested_window: 1,
                    initial_data: Vec::new(),
                },
                &mut out,
            ),
            Err(FrameError::UnsupportedVersion(2))
        );
        assert_eq!(out, [0xee]);
    }

    #[test]
    fn rejects_oversized_encode_without_touching_output() {
        let mut out = vec![0xee];
        let frame = ResumeFrame::Data {
            payload: vec![0u8; MAX_PAYLOAD_LEN + 1],
        };
        assert_eq!(
            encode_frame(&frame, &mut out),
            Err(FrameError::PayloadTooLarge {
                len: MAX_PAYLOAD_LEN + 1
            })
        );
        assert_eq!(out, [0xee]);

        // OPEN whose initial_data pushes the payload past the bound:
        // 5 header bytes + 16_380 data = 16_385.
        let frame = ResumeFrame::Open {
            version: RESUME_VERSION,
            requested_window: 1,
            initial_data: vec![0u8; MAX_PAYLOAD_LEN - 4],
        };
        assert_eq!(
            encode_frame(&frame, &mut out),
            Err(FrameError::PayloadTooLarge {
                len: MAX_PAYLOAD_LEN + 1
            })
        );
        assert_eq!(out, [0xee]);

        // Exactly at the bound encodes fine: 5 + 16_379 = 16_384.
        let frame = ResumeFrame::Open {
            version: RESUME_VERSION,
            requested_window: 1,
            initial_data: vec![0u8; MAX_PAYLOAD_LEN - 5],
        };
        let mut ok = Vec::new();
        encode_frame(&frame, &mut ok).expect("at-bound open encodes");
        assert_eq!(ok.len(), HEADER_LEN + MAX_PAYLOAD_LEN);
    }

    #[test]
    fn debug_redacts_tokens_and_payloads() {
        let cases = [
            format!(
                "{:?}",
                ResumeFrame::OpenOk {
                    session_id: [1u8; 16],
                    token: SECRET,
                    epoch: 0,
                    granted_window: 1,
                }
            ),
            format!(
                "{:?}",
                ResumeFrame::ResumeReq {
                    session_id: [1u8; 16],
                    token: SECRET,
                    epoch: 1,
                    client_recv_offset: 2,
                }
            ),
            format!(
                "{:?}",
                ResumeFrame::ResumeOk {
                    new_epoch: 1,
                    new_token: SECRET,
                    server_recv_offset: 2,
                }
            ),
        ];
        for rendered in &cases {
            assert!(rendered.contains("[REDACTED]"), "{rendered}");
            // 0xab in decimal (171) or hex (abab) must never appear.
            assert!(!rendered.contains("171"), "{rendered}");
            assert!(!rendered.contains("abab"), "{rendered}");
            assert!(!rendered.contains("0xab"), "{rendered}");
        }

        // Error text is likewise free of token material.
        let rendered = format!(
            "{:?}",
            FrameError::InvalidPayloadLen {
                frame_type: FRAME_TYPE_RESUME_REQ,
                len: 3
            }
        );
        assert!(!rendered.contains("171"), "{rendered}");

        // Data payloads are reported by length, not dumped.
        let rendered = format!(
            "{:?}",
            ResumeFrame::Data {
                payload: b"SECRET".to_vec()
            }
        );
        assert!(!rendered.contains("SECRET"), "{rendered}");
        assert!(rendered.contains("payload_len"), "{rendered}");
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        // Deterministic sweep over type/len shapes, mirroring fuzz smoke.
        for frame_type in 0u8..=0xff {
            for payload_len in [0usize, 1, 4, 5, 8, 44, 56, 60] {
                let mut wire = vec![frame_type, 0];
                wire.extend_from_slice(&(payload_len as u16).to_be_bytes());
                wire.extend_from_slice(&vec![0xa5; payload_len]);
                if let Ok((frame, consumed)) = decode_frame(&wire) {
                    let mut out = Vec::new();
                    encode_frame(&frame, &mut out).expect("decoded frame re-encodes");
                    let (again, _) = decode_frame(&out).expect("re-encoded frame decodes");
                    assert_eq!(again, frame);
                    assert_eq!(consumed, wire.len());
                }
            }
        }
    }

    #[tokio::test]
    async fn async_roundtrip_over_duplex() {
        let (client, mut server) = duplex(64 * 1024);
        let frames = vec![
            ResumeFrame::Open {
                version: RESUME_VERSION,
                requested_window: 32_768,
                initial_data: b"hi".to_vec(),
            },
            ResumeFrame::Data {
                payload: vec![7u8; 1000],
            },
            ResumeFrame::Ack {
                cumulative_accepted_offset: 1000,
            },
            ResumeFrame::PromoteAck,
        ];
        let to_write = frames.clone();
        let writer = tokio::spawn(async move {
            let mut client = client;
            for frame in &to_write {
                write_frame(&mut client, frame).await.expect("write frame");
            }
            client
        });
        for expected in &frames {
            let got = read_frame(&mut server)
                .await
                .expect("read frame")
                .expect("frame present");
            assert_eq!(&got, expected);
        }
        let _ = writer.await.expect("writer task");
    }

    #[tokio::test]
    async fn async_clean_eof_and_truncated_eof() {
        // Clean EOF at a frame boundary.
        let mut empty = tokio::io::empty();
        assert!(read_frame(&mut empty).await.expect("clean eof").is_none());

        // EOF after a partial header (duplex peer writes 2 bytes, drops).
        let (mut peer, mut reader) = duplex(64);
        {
            use tokio::io::AsyncWriteExt as _;
            peer.write_all(&[FRAME_TYPE_ACK, 0]).await.expect("write");
        }
        drop(peer);
        assert!(matches!(
            read_frame(&mut reader).await,
            Err(ResumeIoError::UnexpectedEof)
        ));

        // EOF mid-payload.
        let (mut peer, mut reader) = duplex(64);
        {
            use tokio::io::AsyncWriteExt as _;
            peer.write_all(&[FRAME_TYPE_ACK, 0, 0, 8, 1, 2])
                .await
                .expect("write");
        }
        drop(peer);
        assert!(matches!(
            read_frame(&mut reader).await,
            Err(ResumeIoError::UnexpectedEof)
        ));
    }

    #[tokio::test]
    async fn async_oversized_header_is_rejected_without_reading_payload() {
        let (mut peer, mut reader) = duplex(64);
        {
            use tokio::io::AsyncWriteExt as _;
            let len = (MAX_PAYLOAD_LEN as u16) + 1;
            peer.write_all(&[
                FRAME_TYPE_DATA,
                0,
                len.to_be_bytes()[0],
                len.to_be_bytes()[1],
            ])
            .await
            .expect("write header");
        }
        // Peer stays open with no payload: rejection must come from the
        // header check, proven by completing without more bytes.
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(1), read_frame(&mut reader))
                .await
                .expect("header rejection is immediate");
        assert!(matches!(
            result,
            Err(ResumeIoError::Frame(FrameError::PayloadTooLarge { .. }))
        ));
        drop(peer);
    }

    async fn next_frame(
        reader: &mut FrameReader<tokio::io::DuplexStream>,
    ) -> Result<Option<ResumeFrame>, ResumeIoError> {
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            std::future::poll_fn(|cx| reader.poll_next_frame(cx)),
        )
        .await
        .expect("frame poll timed out")
    }

    #[tokio::test]
    async fn frame_reader_survives_a_dropped_poll_mid_payload() {
        use tokio::io::AsyncWriteExt as _;

        let payload: Vec<u8> = (0u8..40).collect();
        let frame = ResumeFrame::Data {
            payload: payload.clone(),
        };
        let mut wire = Vec::new();
        encode_frame(&frame, &mut wire).expect("encode");
        assert!(wire.len() > 16);

        let (mut peer, stream) = duplex(64);
        let mut reader = FrameReader::new(stream);

        // Deliver only the header and part of the payload, then poll:
        // the poll goes Pending with bytes already copied out of the
        // transport. Dropping the poll wrapper here is exactly what a
        // losing `select!` arm does; a composed `read_frame` future
        // would lose those bytes and desynchronize the stream.
        peer.write_all(&wire[..16]).await.expect("write partial");
        let first = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            std::future::poll_fn(|cx| reader.poll_next_frame(cx)),
        )
        .await;
        assert!(first.is_err(), "partial frame must pend, got {first:?}");

        // The remainder lands later (as a second TLS record would):
        // the frame must still decode byte-for-byte, and the reader
        // must be reusable for the next frame.
        peer.write_all(&wire[16..]).await.expect("write rest");
        assert_eq!(next_frame(&mut reader).await.expect("frame"), Some(frame));

        let ack = ResumeFrame::Ack {
            cumulative_accepted_offset: 7,
        };
        let mut ack_wire = Vec::new();
        encode_frame(&ack, &mut ack_wire).expect("encode ack");
        peer.write_all(&ack_wire).await.expect("write ack");
        assert_eq!(next_frame(&mut reader).await.expect("ack"), Some(ack));
    }

    #[tokio::test]
    async fn frame_reader_eof_matches_read_frame() {
        use tokio::io::AsyncWriteExt as _;

        // Clean EOF at a frame boundary.
        let (peer, stream) = duplex(64);
        drop(peer);
        let mut reader = FrameReader::new(stream);
        assert_eq!(next_frame(&mut reader).await.expect("clean eof"), None);

        // EOF after a partial header.
        let (mut peer, stream) = duplex(64);
        peer.write_all(&[FRAME_TYPE_ACK, 0]).await.expect("write");
        drop(peer);
        let mut reader = FrameReader::new(stream);
        assert!(matches!(
            next_frame(&mut reader).await,
            Err(ResumeIoError::UnexpectedEof)
        ));

        // EOF mid-payload.
        let (mut peer, stream) = duplex(64);
        peer.write_all(&[FRAME_TYPE_ACK, 0, 0, 8, 1, 2])
            .await
            .expect("write");
        drop(peer);
        let mut reader = FrameReader::new(stream);
        assert!(matches!(
            next_frame(&mut reader).await,
            Err(ResumeIoError::UnexpectedEof)
        ));
    }

    #[tokio::test]
    async fn frame_reader_rejects_oversized_header_without_payload() {
        use tokio::io::AsyncWriteExt as _;

        let (mut peer, stream) = duplex(64);
        let len = (MAX_PAYLOAD_LEN as u16) + 1;
        peer.write_all(&[
            FRAME_TYPE_DATA,
            0,
            len.to_be_bytes()[0],
            len.to_be_bytes()[1],
        ])
        .await
        .expect("write header");
        let mut reader = FrameReader::new(stream);
        // The peer stays open with no payload: rejection must come
        // from the header check alone (the helper bounds the poll).
        assert!(matches!(
            next_frame(&mut reader).await,
            Err(ResumeIoError::Frame(FrameError::PayloadTooLarge { .. }))
        ));
        drop(peer);
    }

    #[tokio::test]
    async fn frame_reader_retries_interrupted_reads() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        use tokio::io::{AsyncRead, ReadBuf};

        // Reader that interrupts once up front (header stage) and once
        // after the header bytes were served (payload stage), then
        // serves bytes; both stages must retry in place.
        struct InterruptedThenCursor {
            data: std::io::Cursor<Vec<u8>>,
            interrupted_at_start: bool,
            interrupted_after_header: bool,
            bytes_served: usize,
        }
        impl AsyncRead for InterruptedThenCursor {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                let interrupt =
                    || Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::Interrupted)));
                if !self.interrupted_at_start {
                    self.interrupted_at_start = true;
                    return interrupt();
                }
                if self.bytes_served >= HEADER_LEN && !self.interrupted_after_header {
                    self.interrupted_after_header = true;
                    return interrupt();
                }
                let before = buf.filled().len();
                let result = Pin::new(&mut self.data).poll_read(cx, buf);
                if result.is_ready() {
                    self.bytes_served += buf.filled().len() - before;
                }
                result
            }
        }

        let frame = ResumeFrame::Ack {
            cumulative_accepted_offset: 9,
        };
        let mut wire = Vec::new();
        encode_frame(&frame, &mut wire).expect("encode");
        let inner = InterruptedThenCursor {
            data: std::io::Cursor::new(wire),
            interrupted_at_start: false,
            interrupted_after_header: false,
            bytes_served: 0,
        };
        let mut reader = FrameReader::new(inner);
        let got = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            std::future::poll_fn(|cx| reader.poll_next_frame(cx)),
        )
        .await
        .expect("frame poll timed out")
        .expect("frame");
        assert_eq!(got, Some(frame));
        let inner = reader.into_inner();
        assert!(inner.interrupted_at_start, "header-stage interrupt fired");
        assert!(
            inner.interrupted_after_header,
            "payload-stage interrupt fired"
        );
    }
}

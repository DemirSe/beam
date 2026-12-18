//! `beam-resume-v1` selective resumable lane (Phase C).
//!
//! Inside the outer REALITY TLS stream (after VLESS authentication), a
//! client that negotiated the `beam-resume-v1` flow exchanges bounded
//! frames ([`frame`]) with the server. Sent-but-unacknowledged bytes are
//! retained in a bounded [`ring::ReplayRing`] so a session can survive a
//! transport loss by resuming with a rotated token and replaying only
//! the unacknowledged tail; live sessions are tracked by the server-side
//! [`registry::ResumeRegistry`].
//!
//! Stock `xtls-rprx-vision` traffic never enters this module.

pub mod frame;
pub mod registry;
pub mod ring;

pub use frame::{
    FRAME_TYPE_ACK, FRAME_TYPE_DATA, FRAME_TYPE_FIN, FRAME_TYPE_OPEN, FRAME_TYPE_OPEN_DENIED,
    FRAME_TYPE_OPEN_OK, FRAME_TYPE_PROMOTE_ACK, FRAME_TYPE_PROMOTE_COMMIT, FRAME_TYPE_PROMOTE_PREP,
    FRAME_TYPE_RESUME_OK, FRAME_TYPE_RESUME_REQ, FrameError, FrameReader, HEADER_LEN,
    MAX_PAYLOAD_LEN, RESUME_VERSION, ResumeFrame, ResumeIoError, decode_frame, encode_frame,
    encode_frame_to_vec, read_frame, write_frame,
};
pub use registry::{
    CreatedSession, DEFAULT_MAX_SESSIONS, DEFAULT_ORPHAN_GRACE, DEFAULT_WINDOW_BYTES,
    RegistryError, ResumeConfig, ResumeRegistry, ResumeRequest, ResumedSession, Session, SessionId,
    SessionState, SessionToken, token_matches,
};
pub use ring::{DEFAULT_RING_CAPACITY, MAX_RING_CAPACITY, ReplayRing, RingError};

//! Minimal process-wide admission counters.
//!
//! Counters are logged periodically instead of exposing a statistics API,
//! which is out of scope for the first release.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::admission::IpLimitReject;

/// Counters for admission, XUDP pressure, and relay fallbacks.
#[derive(Debug, Default)]
pub struct Metrics {
    preauth_rejected_global: AtomicU64,
    preauth_rejected_per_ip: AtomicU64,
    cover_limited_global: AtomicU64,
    cover_limited_per_ip: AtomicU64,
    connection_limited: AtomicU64,
    accept_errors: AtomicU64,
    accept_errors_resource: AtomicU64,
    xudp_rejected_per_stream: AtomicU64,
    xudp_rejected_global: AtomicU64,
    xudp_retained_evicted: AtomicU64,
    xudp_replies_dropped: AtomicU64,
    xudp_send_dropped: AtomicU64,
    replay_rejected: AtomicU64,
    replay_cache_full: AtomicU64,
    auth_parse_failed: AtomicU64,
    auth_tls13_required: AtomicU64,
    auth_server_name_mismatch: AtomicU64,
    auth_invalid_session_id: AtomicU64,
    auth_key_share_invalid: AtomicU64,
    auth_key_agreement_failed: AtomicU64,
    auth_decrypt_failed: AtomicU64,
    auth_unsupported_client_version: AtomicU64,
    auth_timestamp_out_of_range: AtomicU64,
    auth_unknown_short_id: AtomicU64,
    auth_other_failed: AtomicU64,
    xudp_end_dropped: AtomicU64,
    legacy_udp_limited: AtomicU64,
    splice_permit_exhausted: AtomicU64,
    splice_fd_error: AtomicU64,
    relay_shutdown_timeout: AtomicU64,
    xudp_new_frames: AtomicU64,
    xudp_new_global_id: AtomicU64,
    xudp_new_failed: AtomicU64,
    xudp_resolution_rejected: AtomicU64,
    xudp_end_frames: AtomicU64,
    xudp_admitted_fresh: AtomicU64,
    xudp_admitted_reattach: AtomicU64,
    xudp_closed_end: AtomicU64,
    xudp_closed_replaced: AtomicU64,
    xudp_closed_idle: AtomicU64,
    xudp_closed_error: AtomicU64,
    xudp_closed_mux: AtomicU64,
    xudp_retained_inserted: AtomicU64,
    xudp_retained_reattached: AtomicU64,
    xudp_retained_expired: AtomicU64,
    xudp_retained_cleared_mux: AtomicU64,
    xudp_retained_replaced: AtomicU64,
    xudp_retained_discarded: AtomicU64,
}

/// Low-cardinality reason a REALITY ClientHello was not authenticated.
///
/// Counters only: no address, SNI, short id, or other peer data is ever
/// attached, so an operator can tell clock skew from a wrong-short-id fleet
/// without the log line becoming an oracle or leaking peer input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFailureReason {
    /// The ClientHello record did not parse (or was structurally unusable).
    ParseFailed,
    /// The ClientHello did not advertise TLS 1.3.
    Tls13Required,
    /// The SNI was absent or not configured.
    ServerNameMismatch,
    /// The `legacy_session_id` was not the required 32-byte envelope.
    InvalidSessionId,
    /// No usable X25519/X25519MLKEM768 key share.
    KeyShareInvalid,
    /// X25519 produced a non-contributory shared secret.
    KeyAgreementFailed,
    /// AES-256-GCM opening of the envelope failed.
    DecryptFailed,
    /// The client version was outside the configured range.
    UnsupportedClientVersion,
    /// The client timestamp was outside the configured window (or the
    /// server clock was unavailable while checking it).
    TimestampOutOfRange,
    /// The decrypted short id is not configured.
    UnknownShortId,
    /// Any other authentication failure (internal crypto/config errors that
    /// are not peer-controlled).
    Other,
}

/// A point-in-time copy of the counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MetricsSnapshot {
    /// Connections dropped because no pre-auth permit was available.
    pub preauth_rejected: u64,
    /// Connections dropped because the global pre-auth permit pool was full.
    pub preauth_rejected_global: u64,
    /// Connections dropped because one source reached its per-IP pre-auth cap.
    pub preauth_rejected_per_ip: u64,
    /// Probes closed because the cover limiter was full.
    pub cover_limited: u64,
    /// Probes closed because the global cover permit pool was full.
    pub cover_limited_global: u64,
    /// Probes closed because one source reached its per-IP cover cap.
    pub cover_limited_per_ip: u64,
    /// Authenticated connections closed because the connection limit was full.
    pub connection_limited: u64,
    /// Listener accept errors.
    pub accept_errors: u64,
    /// Listener accept errors caused by a resource shortage (`EMFILE`,
    /// `ENFILE`, `ENOBUFS`, `ENOMEM`) rather than one bad connection.
    pub accept_errors_resource: u64,
    /// XUDP `New` frames rejected by the per-stream session limit.
    pub xudp_rejected_per_stream: u64,
    /// XUDP `New` frames rejected by the process-wide session limit.
    pub xudp_rejected_global: u64,
    /// Retained XUDP sockets evicted to admit a live session.
    pub xudp_retained_evicted: u64,
    /// XUDP reply datagrams dropped at the queue, byte budget, or size checks.
    pub xudp_replies_dropped: u64,
    /// XUDP request datagrams dropped because the send queue or socket was full.
    pub xudp_send_dropped: u64,
    /// Authenticated ClientHellos refused by the replay cache, either before the
    /// TLS handshake (reservation) or after it (settled id or full cache).
    pub replay_rejected: u64,
    /// Authenticated handshakes rejected because the replay cache was full;
    /// distinct from a duplicate ClientHello.
    pub replay_cache_full: u64,
    /// Total unauthenticated ClientHellos (parse + auth reasons below).
    pub auth_failures: u64,
    /// ClientHellos that failed to parse as a TLS ClientHello.
    pub auth_parse_failed: u64,
    /// ClientHellos that did not advertise TLS 1.3.
    pub auth_tls13_required: u64,
    /// ClientHellos whose SNI was absent or not configured.
    pub auth_server_name_mismatch: u64,
    /// ClientHellos whose session id was not the 32-byte REALITY envelope.
    pub auth_invalid_session_id: u64,
    /// ClientHellos with a missing or malformed key share.
    pub auth_key_share_invalid: u64,
    /// ClientHellos whose key agreement was non-contributory.
    pub auth_key_agreement_failed: u64,
    /// ClientHellos whose envelope failed AES-256-GCM authentication.
    pub auth_decrypt_failed: u64,
    /// Authenticated envelopes with a client version out of range.
    pub auth_unsupported_client_version: u64,
    /// Authenticated envelopes whose timestamp was out of window.
    pub auth_timestamp_out_of_range: u64,
    /// Authenticated envelopes whose short id is not configured.
    pub auth_unknown_short_id: u64,
    /// Other authentication failures (internal crypto/config errors).
    pub auth_other_failed: u64,
    /// XUDP `End` frames that could not be queued before their deadline.
    pub xudp_end_dropped: u64,
    /// Legacy UDP / packetaddr streams rejected by their separate cap.
    pub legacy_udp_limited: u64,
    /// Vision relays that used the async copy path instead of `splice`; the
    /// sum of `splice_permit_exhausted` and `splice_fd_error`.
    pub splice_fallback: u64,
    /// Vision relays that fell back because no splice permit was available.
    /// This is the only splice fallback that reports capacity pressure.
    pub splice_permit_exhausted: u64,
    /// Vision relays that fell back because a raw socket descriptor could not
    /// be duplicated. This is a per-connection descriptor error, not capacity
    /// pressure.
    pub splice_fd_error: u64,
    /// Relay directions whose final shutdown did not complete within the
    /// capped shutdown timeout, on either path: the async-copy writer
    /// shutdown (including a writer that itself reports `TimedOut`) and the
    /// splice shutdown phase (source closed, buffered bytes still draining).
    /// Only attempted shutdowns count, once per direction: a direction
    /// dropped as a sibling (`select!`/`try_join!`) before it reaches its
    /// final shutdown is not counted, and neither is a splice idle timeout
    /// while the source is still open. Info-line only: this counter is
    /// deliberately absent from the periodic pressure warning, which
    /// reserves `warn` for capacity pressure.
    pub relay_shutdown_timeout: u64,
    /// XUDP `New` frames that reached an outcome, either in the session layer
    /// or as a queued frame whose destination lookup failed.
    pub xudp_new_frames: u64,
    /// XUDP `New` frames carrying a nonzero GlobalID.
    pub xudp_new_global_id: u64,
    /// XUDP `New` frames handled without creating a session for a reason other
    /// than a session limit: non-UDP target, missing destination, failed
    /// resolution, conflicting GlobalID, or a socket bind failure. Together
    /// with the admitted and rejected counters it accounts for every
    /// `xudp_new_frames` count. An oversize `New` is rejected before that count
    /// starts, so it is outside the identity.
    pub xudp_new_failed: u64,
    /// XUDP drop events at the pending-resolution table, its request queue, the
    /// per-id queued-frame bound, or the queued-frame byte budget. One event
    /// can cover the whole rejected suffix of a queue, and only the head `New`
    /// of a drop is answered with an error `End`.
    pub xudp_resolution_rejected: u64,
    /// XUDP `End` frames observed.
    pub xudp_end_frames: u64,
    /// Fresh XUDP sessions inserted into an active table.
    pub xudp_admitted_fresh: u64,
    /// Retained XUDP sockets successfully reattached and inserted.
    pub xudp_admitted_reattach: u64,
    /// Active sessions closed after an explicit client `End` frame.
    pub xudp_closed_end: u64,
    /// Active sessions closed because a newer `New` frame replaced the session
    /// id or migrated its GlobalID.
    pub xudp_closed_replaced: u64,
    /// Active sessions selected for idle expiry.
    pub xudp_closed_idle: u64,
    /// Active sessions closed after a relay/socket error.
    pub xudp_closed_error: u64,
    /// Active sessions drained when the mux stream ended.
    pub xudp_closed_mux: u64,
    /// Retained sockets inserted after a clean GlobalID close.
    pub xudp_retained_inserted: u64,
    /// Retained sockets successfully reattached.
    pub xudp_retained_reattached: u64,
    /// Retained sockets removed because their retention deadline expired.
    pub xudp_retained_expired: u64,
    /// Retained sockets cleared when the owning mux stream ended or dropped.
    pub xudp_retained_cleared_mux: u64,
    /// Retained sockets overwritten by a newer retained socket for the same GlobalID.
    pub xudp_retained_replaced: u64,
    /// Retained sockets discarded because the family changed, reattachment
    /// failed before the first datagram was sent, or a late socket error retired
    /// the retained entry.
    pub xudp_retained_discarded: u64,
}

impl Metrics {
    /// Counts one pre-auth rejection and its admission limit reason.
    pub fn record_preauth_rejection(&self, reject: IpLimitReject) {
        match reject {
            IpLimitReject::Global => self.preauth_rejected_global.fetch_add(1, Ordering::Relaxed),
            IpLimitReject::PerIp => self.preauth_rejected_per_ip.fetch_add(1, Ordering::Relaxed),
        };
    }

    /// Counts one cover-limit rejection and its admission limit reason.
    pub fn record_cover_limit(&self, reject: IpLimitReject) {
        match reject {
            IpLimitReject::Global => self.cover_limited_global.fetch_add(1, Ordering::Relaxed),
            IpLimitReject::PerIp => self.cover_limited_per_ip.fetch_add(1, Ordering::Relaxed),
        };
    }

    /// Counts one authenticated-connection limit rejection.
    pub fn record_connection_limit(&self) {
        self.connection_limited.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one listener accept error and whether it was a resource
    /// shortage rather than a transient failure.
    pub fn record_accept_error(&self, resource_shortage: bool) {
        self.accept_errors.fetch_add(1, Ordering::Relaxed);
        if resource_shortage {
            self.accept_errors_resource.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Counts one XUDP per-stream session rejection.
    pub fn record_xudp_rejected_per_stream(&self) {
        self.xudp_rejected_per_stream
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one XUDP global session rejection.
    pub fn record_xudp_rejected_global(&self) {
        self.xudp_rejected_global.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one evicted retained XUDP socket.
    pub fn record_xudp_retained_evicted(&self) {
        self.xudp_retained_evicted.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one dropped XUDP reply datagram.
    pub fn record_xudp_reply_dropped(&self) {
        self.xudp_replies_dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one XUDP `End` frame that could not be queued in time.
    pub fn record_xudp_end_dropped(&self) {
        self.xudp_end_dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Records an authenticated handshake rejected by the replay cache.
    pub fn record_replay_rejected(&self) {
        self.replay_rejected.fetch_add(1, Ordering::Relaxed);
    }

    /// Records an authenticated handshake rejected because the replay cache
    /// reached its configured bound.
    pub fn record_replay_cache_full(&self) {
        self.replay_cache_full.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one unauthenticated ClientHello by its failure reason.
    pub fn record_auth_failure(&self, reason: AuthFailureReason) {
        let counter = match reason {
            AuthFailureReason::ParseFailed => &self.auth_parse_failed,
            AuthFailureReason::Tls13Required => &self.auth_tls13_required,
            AuthFailureReason::ServerNameMismatch => &self.auth_server_name_mismatch,
            AuthFailureReason::InvalidSessionId => &self.auth_invalid_session_id,
            AuthFailureReason::KeyShareInvalid => &self.auth_key_share_invalid,
            AuthFailureReason::KeyAgreementFailed => &self.auth_key_agreement_failed,
            AuthFailureReason::DecryptFailed => &self.auth_decrypt_failed,
            AuthFailureReason::UnsupportedClientVersion => &self.auth_unsupported_client_version,
            AuthFailureReason::TimestampOutOfRange => &self.auth_timestamp_out_of_range,
            AuthFailureReason::UnknownShortId => &self.auth_unknown_short_id,
            AuthFailureReason::Other => &self.auth_other_failed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one XUDP request datagram dropped by the send path.
    pub fn record_xudp_send_dropped(&self) {
        self.xudp_send_dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one legacy UDP / packetaddr limit rejection.
    pub fn record_legacy_udp_limit(&self) {
        self.legacy_udp_limited.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one Vision relay async fallback because no splice permit was
    /// available.
    pub fn record_splice_permit_exhausted(&self) {
        self.splice_permit_exhausted.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one Vision relay async fallback because a raw descriptor could
    /// not be duplicated.
    pub fn record_splice_fd_error(&self) {
        self.splice_fd_error.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one relay final shutdown that exceeded its capped timeout (or
    /// reported `TimedOut` itself), on the async-copy or splice path.
    /// Only attempted shutdowns count, once per direction; see
    /// [`MetricsSnapshot::relay_shutdown_timeout`].
    pub fn record_relay_shutdown_timeout(&self) {
        self.relay_shutdown_timeout.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one XUDP `New` frame and whether it carried a GlobalID.
    pub fn record_xudp_new(&self, global_id: bool) {
        self.xudp_new_frames.fetch_add(1, Ordering::Relaxed);
        if global_id {
            self.xudp_new_global_id.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Counts one XUDP `New` frame that failed before a session existed.
    pub fn record_xudp_new_failed(&self) {
        self.xudp_new_failed.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one frame dropped by the pending-resolution admission bounds.
    pub fn record_xudp_resolution_rejected(&self) {
        self.xudp_resolution_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one XUDP `End` frame.
    pub fn record_xudp_end(&self) {
        self.xudp_end_frames.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one successfully inserted fresh XUDP session.
    pub fn record_xudp_admitted_fresh(&self) {
        self.xudp_admitted_fresh.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one successfully inserted retained XUDP reattachment.
    pub fn record_xudp_admitted_reattach(&self) {
        self.xudp_admitted_reattach.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts an active session closed by an explicit client `End` frame.
    pub fn record_xudp_closed_end(&self) {
        self.xudp_closed_end.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts an active session closed because a newer `New` frame replaced it.
    pub fn record_xudp_closed_replaced(&self) {
        self.xudp_closed_replaced.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one idle-selected session.
    pub fn record_xudp_closed_idle(&self) {
        self.xudp_closed_idle.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one relay/socket error closure.
    pub fn record_xudp_closed_error(&self) {
        self.xudp_closed_error.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one mux-teardown closure.
    pub fn record_xudp_closed_mux(&self) {
        self.xudp_closed_mux.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one retained socket insertion.
    pub fn record_xudp_retained_inserted(&self) {
        self.xudp_retained_inserted.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one successful retained socket reattachment.
    pub fn record_xudp_retained_reattached(&self) {
        self.xudp_retained_reattached
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts retained sockets removed because their retention deadline expired.
    pub fn record_xudp_retained_expired(&self, count: usize) {
        self.xudp_retained_expired
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// Counts retained sockets cleared during mux teardown.
    pub fn record_xudp_retained_cleared_mux(&self, count: usize) {
        self.xudp_retained_cleared_mux
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// Counts one retained socket overwritten by a newer retained entry for the
    /// same GlobalID.
    pub fn record_xudp_retained_replaced(&self) {
        self.xudp_retained_replaced.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts retained sockets discarded on a family change, failed
    /// reattachment, or late socket failure.
    pub fn record_xudp_retained_discarded(&self) {
        self.xudp_retained_discarded.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns a snapshot of all counters.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        let preauth_rejected_global = self.preauth_rejected_global.load(Ordering::Relaxed);
        let preauth_rejected_per_ip = self.preauth_rejected_per_ip.load(Ordering::Relaxed);
        let cover_limited_global = self.cover_limited_global.load(Ordering::Relaxed);
        let cover_limited_per_ip = self.cover_limited_per_ip.load(Ordering::Relaxed);
        let splice_permit_exhausted = self.splice_permit_exhausted.load(Ordering::Relaxed);
        let splice_fd_error = self.splice_fd_error.load(Ordering::Relaxed);
        let auth_parse_failed = self.auth_parse_failed.load(Ordering::Relaxed);
        let auth_tls13_required = self.auth_tls13_required.load(Ordering::Relaxed);
        let auth_server_name_mismatch = self.auth_server_name_mismatch.load(Ordering::Relaxed);
        let auth_invalid_session_id = self.auth_invalid_session_id.load(Ordering::Relaxed);
        let auth_key_share_invalid = self.auth_key_share_invalid.load(Ordering::Relaxed);
        let auth_key_agreement_failed = self.auth_key_agreement_failed.load(Ordering::Relaxed);
        let auth_decrypt_failed = self.auth_decrypt_failed.load(Ordering::Relaxed);
        let auth_unsupported_client_version =
            self.auth_unsupported_client_version.load(Ordering::Relaxed);
        let auth_timestamp_out_of_range = self.auth_timestamp_out_of_range.load(Ordering::Relaxed);
        let auth_unknown_short_id = self.auth_unknown_short_id.load(Ordering::Relaxed);
        let auth_other_failed = self.auth_other_failed.load(Ordering::Relaxed);
        let auth_failures = [
            auth_parse_failed,
            auth_tls13_required,
            auth_server_name_mismatch,
            auth_invalid_session_id,
            auth_key_share_invalid,
            auth_key_agreement_failed,
            auth_decrypt_failed,
            auth_unsupported_client_version,
            auth_timestamp_out_of_range,
            auth_unknown_short_id,
            auth_other_failed,
        ]
        .into_iter()
        .fold(0u64, u64::saturating_add);
        MetricsSnapshot {
            preauth_rejected: preauth_rejected_global.saturating_add(preauth_rejected_per_ip),
            preauth_rejected_global,
            preauth_rejected_per_ip,
            cover_limited: cover_limited_global.saturating_add(cover_limited_per_ip),
            cover_limited_global,
            cover_limited_per_ip,
            connection_limited: self.connection_limited.load(Ordering::Relaxed),
            accept_errors: self.accept_errors.load(Ordering::Relaxed),
            accept_errors_resource: self.accept_errors_resource.load(Ordering::Relaxed),
            xudp_rejected_per_stream: self.xudp_rejected_per_stream.load(Ordering::Relaxed),
            xudp_rejected_global: self.xudp_rejected_global.load(Ordering::Relaxed),
            xudp_retained_evicted: self.xudp_retained_evicted.load(Ordering::Relaxed),
            xudp_replies_dropped: self.xudp_replies_dropped.load(Ordering::Relaxed),
            xudp_send_dropped: self.xudp_send_dropped.load(Ordering::Relaxed),
            replay_rejected: self.replay_rejected.load(Ordering::Relaxed),
            replay_cache_full: self.replay_cache_full.load(Ordering::Relaxed),
            auth_failures,
            auth_parse_failed,
            auth_tls13_required,
            auth_server_name_mismatch,
            auth_invalid_session_id,
            auth_key_share_invalid,
            auth_key_agreement_failed,
            auth_decrypt_failed,
            auth_unsupported_client_version,
            auth_timestamp_out_of_range,
            auth_unknown_short_id,
            auth_other_failed,
            xudp_end_dropped: self.xudp_end_dropped.load(Ordering::Relaxed),
            legacy_udp_limited: self.legacy_udp_limited.load(Ordering::Relaxed),
            splice_fallback: splice_permit_exhausted.saturating_add(splice_fd_error),
            splice_permit_exhausted,
            splice_fd_error,
            relay_shutdown_timeout: self.relay_shutdown_timeout.load(Ordering::Relaxed),
            xudp_new_frames: self.xudp_new_frames.load(Ordering::Relaxed),
            xudp_new_global_id: self.xudp_new_global_id.load(Ordering::Relaxed),
            xudp_new_failed: self.xudp_new_failed.load(Ordering::Relaxed),
            xudp_resolution_rejected: self.xudp_resolution_rejected.load(Ordering::Relaxed),
            xudp_end_frames: self.xudp_end_frames.load(Ordering::Relaxed),
            xudp_admitted_fresh: self.xudp_admitted_fresh.load(Ordering::Relaxed),
            xudp_admitted_reattach: self.xudp_admitted_reattach.load(Ordering::Relaxed),
            xudp_closed_end: self.xudp_closed_end.load(Ordering::Relaxed),
            xudp_closed_replaced: self.xudp_closed_replaced.load(Ordering::Relaxed),
            xudp_closed_idle: self.xudp_closed_idle.load(Ordering::Relaxed),
            xudp_closed_error: self.xudp_closed_error.load(Ordering::Relaxed),
            xudp_closed_mux: self.xudp_closed_mux.load(Ordering::Relaxed),
            xudp_retained_inserted: self.xudp_retained_inserted.load(Ordering::Relaxed),
            xudp_retained_reattached: self.xudp_retained_reattached.load(Ordering::Relaxed),
            xudp_retained_expired: self.xudp_retained_expired.load(Ordering::Relaxed),
            xudp_retained_cleared_mux: self.xudp_retained_cleared_mux.load(Ordering::Relaxed),
            xudp_retained_replaced: self.xudp_retained_replaced.load(Ordering::Relaxed),
            xudp_retained_discarded: self.xudp_retained_discarded.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate() {
        let metrics = Metrics::default();
        assert_eq!(metrics.snapshot(), MetricsSnapshot::default());
        metrics.record_preauth_rejection(IpLimitReject::Global);
        metrics.record_preauth_rejection(IpLimitReject::PerIp);
        metrics.record_cover_limit(IpLimitReject::Global);
        metrics.record_cover_limit(IpLimitReject::PerIp);
        metrics.record_connection_limit();
        metrics.record_accept_error(false);
        metrics.record_accept_error(true);
        metrics.record_xudp_rejected_per_stream();
        metrics.record_xudp_rejected_global();
        metrics.record_xudp_retained_evicted();
        metrics.record_xudp_reply_dropped();
        metrics.record_xudp_send_dropped();
        metrics.record_xudp_end_dropped();
        metrics.record_legacy_udp_limit();
        metrics.record_replay_rejected();
        metrics.record_replay_cache_full();
        metrics.record_splice_permit_exhausted();
        metrics.record_splice_fd_error();
        metrics.record_relay_shutdown_timeout();
        metrics.record_xudp_new(true);
        metrics.record_xudp_new_failed();
        metrics.record_xudp_resolution_rejected();
        metrics.record_xudp_end();
        metrics.record_xudp_admitted_fresh();
        metrics.record_xudp_admitted_reattach();
        metrics.record_xudp_closed_end();
        metrics.record_xudp_closed_replaced();
        metrics.record_xudp_closed_idle();
        metrics.record_xudp_closed_error();
        metrics.record_xudp_closed_mux();
        metrics.record_xudp_retained_inserted();
        metrics.record_xudp_retained_reattached();
        metrics.record_xudp_retained_expired(2);
        metrics.record_xudp_retained_cleared_mux(3);
        metrics.record_xudp_retained_replaced();
        metrics.record_xudp_retained_discarded();
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.preauth_rejected, 2);
        assert_eq!(snapshot.preauth_rejected_global, 1);
        assert_eq!(snapshot.preauth_rejected_per_ip, 1);
        assert_eq!(snapshot.cover_limited, 2);
        assert_eq!(snapshot.cover_limited_global, 1);
        assert_eq!(snapshot.cover_limited_per_ip, 1);
        assert_eq!(snapshot.connection_limited, 1);
        assert_eq!(snapshot.accept_errors, 2);
        assert_eq!(snapshot.accept_errors_resource, 1);
        assert_eq!(snapshot.xudp_rejected_per_stream, 1);
        assert_eq!(snapshot.xudp_rejected_global, 1);
        assert_eq!(snapshot.xudp_retained_evicted, 1);
        assert_eq!(snapshot.xudp_replies_dropped, 1);
        assert_eq!(snapshot.xudp_send_dropped, 1);
        assert_eq!(snapshot.xudp_end_dropped, 1);
        assert_eq!(snapshot.legacy_udp_limited, 1);
        assert_eq!(snapshot.replay_rejected, 1);
        assert_eq!(snapshot.replay_cache_full, 1);
        assert_eq!(snapshot.splice_fallback, 2);
        assert_eq!(snapshot.splice_permit_exhausted, 1);
        assert_eq!(snapshot.splice_fd_error, 1);
        assert_eq!(snapshot.relay_shutdown_timeout, 1);
        assert_eq!(snapshot.xudp_new_frames, 1);
        assert_eq!(snapshot.xudp_new_global_id, 1);
        assert_eq!(snapshot.xudp_new_failed, 1);
        assert_eq!(snapshot.xudp_resolution_rejected, 1);
        assert_eq!(snapshot.xudp_end_frames, 1);
        assert_eq!(snapshot.xudp_admitted_fresh, 1);
        assert_eq!(snapshot.xudp_admitted_reattach, 1);
        assert_eq!(snapshot.xudp_closed_end, 1);
        assert_eq!(snapshot.xudp_closed_replaced, 1);
        assert_eq!(snapshot.xudp_closed_idle, 1);
        assert_eq!(snapshot.xudp_closed_error, 1);
        assert_eq!(snapshot.xudp_closed_mux, 1);
        assert_eq!(snapshot.xudp_retained_inserted, 1);
        assert_eq!(snapshot.xudp_retained_reattached, 1);
        assert_eq!(snapshot.xudp_retained_expired, 2);
        assert_eq!(snapshot.xudp_retained_cleared_mux, 3);
        assert_eq!(snapshot.xudp_retained_replaced, 1);
        assert_eq!(snapshot.xudp_retained_discarded, 1);
    }

    #[test]
    fn auth_failure_reasons_accumulate_separately() {
        use AuthFailureReason::*;
        let metrics = Metrics::default();
        for reason in [
            ParseFailed,
            Tls13Required,
            ServerNameMismatch,
            InvalidSessionId,
            KeyShareInvalid,
            KeyAgreementFailed,
            DecryptFailed,
            UnsupportedClientVersion,
            TimestampOutOfRange,
            UnknownShortId,
            Other,
        ] {
            metrics.record_auth_failure(reason);
        }
        metrics.record_auth_failure(DecryptFailed);
        let s = metrics.snapshot();
        assert_eq!(s.auth_failures, 12);
        assert_eq!(s.auth_parse_failed, 1);
        assert_eq!(s.auth_tls13_required, 1);
        assert_eq!(s.auth_server_name_mismatch, 1);
        assert_eq!(s.auth_invalid_session_id, 1);
        assert_eq!(s.auth_key_share_invalid, 1);
        assert_eq!(s.auth_key_agreement_failed, 1);
        assert_eq!(s.auth_decrypt_failed, 2);
        assert_eq!(s.auth_unsupported_client_version, 1);
        assert_eq!(s.auth_timestamp_out_of_range, 1);
        assert_eq!(s.auth_unknown_short_id, 1);
        assert_eq!(s.auth_other_failed, 1);
    }
}

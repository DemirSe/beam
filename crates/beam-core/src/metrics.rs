//! Minimal process-wide admission counters.
//!
//! Counters are logged periodically instead of exposing a statistics API,
//! which is out of scope for the first release.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::admission::IpLimitReject;

/// Counters for admission and listener accept failures.
#[derive(Debug, Default)]
pub struct Metrics {
    preauth_rejected_global: AtomicU64,
    preauth_rejected_per_ip: AtomicU64,
    connection_limited: AtomicU64,
    accept_errors: AtomicU64,
    accept_errors_resource: AtomicU64,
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
    /// Authenticated connections closed because the connection limit was full.
    pub connection_limited: u64,
    /// Listener accept errors.
    pub accept_errors: u64,
    /// Listener accept errors caused by a resource shortage (`EMFILE`,
    /// `ENFILE`, `ENOBUFS`, `ENOMEM`) rather than one bad connection.
    pub accept_errors_resource: u64,
}

impl Metrics {
    /// Counts one pre-auth rejection and its admission limit reason.
    pub fn record_preauth_rejection(&self, reject: IpLimitReject) {
        match reject {
            IpLimitReject::Global => self.preauth_rejected_global.fetch_add(1, Ordering::Relaxed),
            IpLimitReject::PerIp => self.preauth_rejected_per_ip.fetch_add(1, Ordering::Relaxed),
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

    /// Returns a snapshot of all counters.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        let preauth_rejected_global = self.preauth_rejected_global.load(Ordering::Relaxed);
        let preauth_rejected_per_ip = self.preauth_rejected_per_ip.load(Ordering::Relaxed);
        MetricsSnapshot {
            preauth_rejected: preauth_rejected_global.saturating_add(preauth_rejected_per_ip),
            preauth_rejected_global,
            preauth_rejected_per_ip,
            connection_limited: self.connection_limited.load(Ordering::Relaxed),
            accept_errors: self.accept_errors.load(Ordering::Relaxed),
            accept_errors_resource: self.accept_errors_resource.load(Ordering::Relaxed),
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
        metrics.record_connection_limit();
        metrics.record_accept_error(false);
        metrics.record_accept_error(true);
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.preauth_rejected, 2);
        assert_eq!(snapshot.preauth_rejected_global, 1);
        assert_eq!(snapshot.preauth_rejected_per_ip, 1);
        assert_eq!(snapshot.connection_limited, 1);
        assert_eq!(snapshot.accept_errors, 2);
        assert_eq!(snapshot.accept_errors_resource, 1);
    }
}

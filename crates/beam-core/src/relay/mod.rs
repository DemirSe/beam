//! Zero-copy relay between two connected streams.
//!
//! [`copy_one_way_async`] moves bytes with `splice(2)` through a single pipe
//! driven by Tokio's epoll reactor ([`tokio::io::unix::AsyncFd`]). The
//! descriptors are owned, connected nonblocking stream sockets. A shared
//! [`RelayActivity`] clock coordinates the idle deadline and cancellation with
//! the other direction.
//!
//! The loop bounds work per round and awaits source or sink readiness only when
//! nonblocking `splice(2)` cannot make progress. After EOF it drains buffered
//! bytes and shuts down the sink's write half.
//!
//! Timeouts:
//!
//! - [`RelayConfig::idle_timeout`] bounds inactivity while the source is open.
//! - [`RelayConfig::shutdown_timeout`] bounds inactivity after the source
//!   closes or after [`RelayConfig::max_bytes`] is reached. A direction
//!   that is still moving bytes is not interrupted.
//!
//! Errors are returned to the caller; the descriptors and pipe are closed when
//! the future completes or is dropped.

mod splice_copy;

pub use splice_copy::{
    DEFAULT_PIPE_SIZE, MAX_PIPE_SIZE, MIN_PIPE_SIZE, RelayActivity, RelayConfig, RelayStats,
    copy_one_way_async, copy_one_way_async_with_write_limit_signal, pipe_size_for_budget,
};

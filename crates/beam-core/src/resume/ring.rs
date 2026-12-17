//! Bounded replay ring for `beam-resume-v1` (Phase C).
//!
//! The ring retains sent-but-unacknowledged bytes so a resumed session can
//! replay exactly the bytes the peer has not yet accepted. Capacity is
//! fixed at construction (default 32 KiB); every offset is a `u64` moved
//! only with checked arithmetic. Invariants, held after every operation:
//!
//! - `end_offset - base_offset == self.len()` (logical unacknowledged bytes, `buf.len() - head`)
//! - `self.len() <= capacity` and `buf.len() <= capacity`
//! - `base_offset` is the oldest unacknowledged byte offset.

/// Default ring capacity in bytes (one direction, per session).
pub const DEFAULT_RING_CAPACITY: usize = 32_768;
/// Hard upper bound accepted at construction.
pub const MAX_RING_CAPACITY: usize = 1_048_576;

/// Errors from ring operations. No variant contains payload bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RingError {
    /// Capacity was zero or above [`MAX_RING_CAPACITY`].
    #[error("invalid replay ring capacity {capacity}")]
    InvalidCapacity {
        /// Rejected capacity.
        capacity: usize,
    },
    /// A push does not fit in the currently available window.
    #[error("replay ring window full: requested {requested} bytes, {available} available")]
    WindowFull {
        /// Free bytes in the window.
        available: usize,
        /// Bytes the caller tried to push.
        requested: usize,
    },
    /// An offset addition would overflow `u64`.
    #[error("replay ring offset overflow")]
    OffsetOverflow,
    /// A cumulative ACK fell outside `[base_offset, end_offset]`.
    #[error("replay ring ack {cumulative} outside [{base}, {end}]")]
    AckOutOfRange {
        /// Rejected cumulative offset.
        cumulative: u64,
        /// Oldest unacknowledged offset.
        base: u64,
        /// Next byte offset to send.
        end: u64,
    },
    /// A replay offset fell outside `[base_offset, end_offset]`.
    #[error("replay ring offset {offset} outside [{base}, {end}]")]
    OffsetOutOfRange {
        /// Rejected replay offset.
        offset: u64,
        /// Oldest unacknowledged offset.
        base: u64,
        /// Next byte offset to send.
        end: u64,
    },
}

/// A bounded store of sent-but-unacknowledged bytes for one direction.
#[derive(Debug, Clone)]
pub struct ReplayRing {
    buf: Vec<u8>,
    head: usize,
    capacity: usize,
    base_offset: u64,
    end_offset: u64,
}

impl Default for ReplayRing {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayRing {
    /// Alias for [`MAX_RING_CAPACITY`] used by the registry config bound.
    pub const MAX_CAPACITY_FOR_REGISTRY: usize = MAX_RING_CAPACITY;

    /// Creates an empty ring with [`DEFAULT_RING_CAPACITY`].
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            head: 0,
            capacity: DEFAULT_RING_CAPACITY,
            base_offset: 0,
            end_offset: 0,
        }
    }

    /// Creates an empty ring with `capacity` bytes.
    ///
    /// Rejects zero and capacities above [`MAX_RING_CAPACITY`].
    pub fn with_capacity(capacity: usize) -> Result<Self, RingError> {
        if capacity == 0 || capacity > MAX_RING_CAPACITY {
            return Err(RingError::InvalidCapacity { capacity });
        }
        Ok(Self {
            buf: Vec::new(),
            head: 0,
            capacity,
            base_offset: 0,
            end_offset: 0,
        })
    }

    /// Fixed capacity in bytes.
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Number of bytes currently buffered (sent but unacknowledged).
    pub fn len(&self) -> usize {
        self.buf.len().saturating_sub(self.head)
    }

    /// Returns `true` when no bytes are buffered.
    pub fn is_empty(&self) -> bool {
        self.head >= self.buf.len()
    }

    /// Offset of the oldest unacknowledged byte.
    pub const fn base_offset(&self) -> u64 {
        self.base_offset
    }

    /// Offset of the next byte to send (`base + buffered`).
    pub const fn end_offset(&self) -> u64 {
        self.end_offset
    }

    /// Bytes that can still be pushed before the window fills.
    pub fn available_window(&self) -> usize {
        self.capacity.saturating_sub(self.len())
    }

    fn compact(&mut self) {
        if self.head == 0 {
            return;
        }
        if self.head >= self.buf.len() {
            self.buf.clear();
        } else {
            self.buf.drain(..self.head);
        }
        self.head = 0;
    }

    /// Appends `data`, returning the offset at which it starts.
    ///
    /// Rejects when `data` exceeds [`Self::available_window`] or when the
    /// end offset would overflow `u64`. An empty push is a no-op that
    /// returns the current end offset.
    pub fn push(&mut self, data: &[u8]) -> Result<u64, RingError> {
        if data.len() > self.available_window() {
            return Err(RingError::WindowFull {
                available: self.available_window(),
                requested: data.len(),
            });
        }
        let start = self.end_offset;
        let added = u64::try_from(data.len()).map_err(|_| RingError::OffsetOverflow)?;
        let end = start.checked_add(added).ok_or(RingError::OffsetOverflow)?;
        if self.head > 0 && self.buf.len().saturating_add(data.len()) > self.capacity {
            self.compact();
        }
        self.buf.extend_from_slice(data);
        self.end_offset = end;
        Ok(start)
    }

    /// Drops every byte before `cumulative_offset`, returning how many
    /// bytes were dropped.
    ///
    /// Rejects offsets below `base_offset` (already acknowledged) and
    /// above `end_offset` (never sent).
    pub fn ack(&mut self, cumulative_offset: u64) -> Result<usize, RingError> {
        if cumulative_offset < self.base_offset || cumulative_offset > self.end_offset {
            return Err(RingError::AckOutOfRange {
                cumulative: cumulative_offset,
                base: self.base_offset,
                end: self.end_offset,
            });
        }
        let drop_len = usize::try_from(cumulative_offset - self.base_offset).map_err(|_| {
            RingError::AckOutOfRange {
                cumulative: cumulative_offset,
                base: self.base_offset,
                end: self.end_offset,
            }
        })?;
        self.head = self.head.saturating_add(drop_len);
        if self.head >= self.buf.len() {
            self.buf.clear();
            self.head = 0;
        } else if self.head >= self.capacity / 2 && self.head > 0 {
            self.compact();
        }
        self.base_offset = cumulative_offset;
        Ok(drop_len)
    }

    /// Returns a borrowed slice of the buffered bytes starting at
    /// `offset`. `offset == end_offset` yields an empty slice.
    pub fn slice_from(&self, offset: u64) -> Result<&[u8], RingError> {
        let index = self.index_of(offset)?;
        Ok(&self.buf[self.head + index..])
    }

    /// Copies the buffered bytes starting at `offset` (the replay tail).
    ///
    /// The copy is at most `capacity` bytes by construction.
    pub fn replay_from(&self, offset: u64) -> Result<Vec<u8>, RingError> {
        Ok(self.slice_from(offset)?.to_vec())
    }

    fn index_of(&self, offset: u64) -> Result<usize, RingError> {
        if offset < self.base_offset || offset > self.end_offset {
            return Err(RingError::OffsetOutOfRange {
                offset,
                base: self.base_offset,
                end: self.end_offset,
            });
        }
        usize::try_from(offset - self.base_offset).map_err(|_| RingError::OffsetOutOfRange {
            offset,
            base: self.base_offset,
            end: self.end_offset,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_32k_and_rejects_bad_capacities() {
        let ring = ReplayRing::new();
        assert_eq!(ring.capacity(), DEFAULT_RING_CAPACITY);
        assert_eq!(ring.available_window(), DEFAULT_RING_CAPACITY);
        assert_eq!(ring.base_offset(), 0);
        assert_eq!(ring.end_offset(), 0);
        assert!(ring.is_empty());

        assert_eq!(
            ReplayRing::with_capacity(0).err(),
            Some(RingError::InvalidCapacity { capacity: 0 })
        );
        assert_eq!(
            ReplayRing::with_capacity(MAX_RING_CAPACITY + 1).err(),
            Some(RingError::InvalidCapacity {
                capacity: MAX_RING_CAPACITY + 1
            })
        );
        assert!(ReplayRing::with_capacity(MAX_RING_CAPACITY).is_ok());
        assert!(ReplayRing::with_capacity(1).is_ok());
    }

    #[test]
    fn push_ack_and_replay_track_offsets() {
        let mut ring = ReplayRing::with_capacity(8).expect("capacity");
        assert_eq!(ring.push(b"abcd").expect("push"), 0);
        assert_eq!(ring.push(b"ef").expect("push"), 4);
        assert_eq!(ring.len(), 6);
        assert_eq!(ring.end_offset(), 6);
        assert_eq!(ring.available_window(), 2);

        // Replay from the middle and from the very end.
        assert_eq!(ring.replay_from(2).expect("replay"), b"cdef");
        assert_eq!(ring.slice_from(6).expect("slice at end"), b"");
        assert_eq!(ring.replay_from(0).expect("replay all"), b"abcdef");

        // Partial ack advances the base and drops acknowledged bytes.
        assert_eq!(ring.ack(3).expect("ack"), 3);
        assert_eq!(ring.base_offset(), 3);
        assert_eq!(ring.len(), 3);
        assert_eq!(ring.replay_from(3).expect("replay"), b"def");
        assert_eq!(ring.available_window(), 5);

        // Ack to the end empties the buffer; offsets stay monotonic.
        assert_eq!(ring.ack(6).expect("ack all"), 3);
        assert!(ring.is_empty());
        assert_eq!(ring.base_offset(), 6);
        assert_eq!(ring.end_offset(), 6);
        assert_eq!(ring.push(b"gh").expect("push after drain"), 6);
        assert_eq!(ring.replay_from(6).expect("replay"), b"gh");
    }

    #[test]
    fn empty_push_is_a_noop_at_end_offset() {
        let mut ring = ReplayRing::with_capacity(4).expect("capacity");
        assert_eq!(ring.push(&[]).expect("empty push"), 0);
        ring.push(b"ab").expect("push");
        assert_eq!(ring.push(&[]).expect("empty push"), 2);
        assert_eq!(ring.len(), 2);
    }

    #[test]
    fn rejects_push_past_the_window() {
        let mut ring = ReplayRing::with_capacity(4).expect("capacity");
        ring.push(b"abc").expect("push");
        assert_eq!(
            ring.push(b"de"),
            Err(RingError::WindowFull {
                available: 1,
                requested: 2
            })
        );
        // State is unchanged after the rejected push.
        assert_eq!(ring.len(), 3);
        assert_eq!(ring.end_offset(), 3);
        // A single oversized push into an empty ring is rejected too.
        let mut empty = ReplayRing::with_capacity(2).expect("capacity");
        assert!(matches!(
            empty.push(b"toolong"),
            Err(RingError::WindowFull { .. })
        ));
        assert!(empty.is_empty());
    }

    #[test]
    fn rejects_out_of_range_ack_and_replay() {
        let mut ring = ReplayRing::with_capacity(16).expect("capacity");
        ring.push(b"abcd").expect("push");
        ring.ack(2).expect("ack");

        // Below base (already acked) and above end (never sent).
        assert!(matches!(ring.ack(1), Err(RingError::AckOutOfRange { .. })));
        assert!(matches!(ring.ack(5), Err(RingError::AckOutOfRange { .. })));
        assert!(matches!(
            ring.replay_from(1),
            Err(RingError::OffsetOutOfRange { .. })
        ));
        assert!(matches!(
            ring.replay_from(0),
            Err(RingError::OffsetOutOfRange { .. })
        ));
        assert!(matches!(
            ring.replay_from(u64::MAX),
            Err(RingError::OffsetOutOfRange { .. })
        ));
        // Boundary acks are idempotent no-ops.
        assert_eq!(ring.ack(2).expect("ack at base"), 0);
        assert_eq!(ring.ack(4).expect("ack at end"), 2);
        assert_eq!(ring.ack(4).expect("ack at end again"), 0);
    }

    #[test]
    fn rejects_offset_overflow() {
        // Construct a ring whose end sits one byte below u64::MAX via
        // direct field setup (same-module test).
        let mut ring = ReplayRing {
            buf: b"ab".to_vec(),
            head: 0,
            capacity: 16,
            base_offset: u64::MAX - 2,
            end_offset: u64::MAX,
        };
        // One more byte would overflow the end offset.
        assert_eq!(ring.push(b"c"), Err(RingError::OffsetOverflow));
        assert_eq!(ring.len(), 2);
        // Ack/replay still work at the top of the offset space.
        assert_eq!(ring.ack(u64::MAX).expect("ack to max"), 2);
        assert_eq!(ring.replay_from(u64::MAX).expect("replay at max"), b"");
    }

    #[test]
    fn wraparound_fill_drain_cycles_keep_bytes_intact() {
        let mut ring = ReplayRing::with_capacity(6).expect("capacity");
        let mut sent = 0u64;
        for chunk in [&b"aaa"[..], &b"bbb"[..], &b"ccc"[..], &b"ddd"[..]] {
            let start = ring.push(chunk).expect("push");
            assert_eq!(start, sent);
            sent += chunk.len() as u64;
            // Keep the window drained to the last 3 bytes each round.
            if ring.len() > 3 {
                let keep_from = ring.end_offset() - 3;
                ring.ack(keep_from).expect("ack");
            }
            assert_eq!(
                ring.replay_from(ring.base_offset()).expect("replay").len(),
                ring.len()
            );
        }
        assert_eq!(ring.replay_from(ring.base_offset()).expect("tail"), b"ddd");
    }

    #[test]
    fn head_cursor_compacts_without_exceeding_capacity() {
        let mut ring = ReplayRing::with_capacity(16).expect("capacity");
        // Exercise push-triggered compaction: fill 12 bytes, ack 4 (head=4 < cap/2),
        // then push 8 bytes (buf.len()+8 = 20 > 16) so `push` compacts in place.
        ring.push(b"0123456789ab").expect("push 12");
        assert_eq!(ring.ack(4).expect("ack 4"), 4);
        assert_eq!(ring.head, 4);
        ring.push(b"CDEFGHIJ").expect("push 8 triggers compact");
        assert_eq!(ring.head, 0);
        assert!(ring.buf.len() <= ring.capacity());
        assert_eq!(ring.slice_from(4).expect("slice"), b"456789abCDEFGHIJ");
        let remaining = ring.len();
        assert_eq!(ring.ack(ring.end_offset()).expect("ack all"), remaining);
        assert!(ring.is_empty());
        assert_eq!(ring.head, 0);
        assert!(ring.buf.is_empty());
    }
}

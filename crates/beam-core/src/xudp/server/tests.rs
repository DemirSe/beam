use super::{
    MuxError, MuxState, MuxTeardown, OutboundDatagram, OwnedFrame, PendingFrame, ResolutionState,
    SEND_QUEUE_CAPACITY, handle_mux_stream,
};
use crate::address::{Address, NetLocation};
use crate::tls::test_support::PendingWriter;
use crate::xudp::frame::{
    FrameOption, FrameSpec, GLOBAL_ID_LEN, MAX_PAYLOAD_LEN, SessionStatus, TargetNetwork,
    XudpError, encode_frame, parse_frame,
};
use crate::xudp::session::{
    ActiveSession, DEFAULT_RESOLUTION_QUEUE_BUDGET, DEFAULT_STREAM_REPLY_BUDGET, ExpiringSession,
    GlobalSlot, QueuedFrame, ReplyQueueBudget, RetainedLookup, Session, SessionTable, SlotGuard,
    SocketFamily, XudpConfig, XudpConfigError, XudpSessionLimiter, spawn_reply_task,
    test_resolve_calls,
};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

fn test_send_sender() -> mpsc::Sender<OutboundDatagram> {
    let (tx, mut rx) = mpsc::channel(SEND_QUEUE_CAPACITY);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    tx
}

#[tokio::test]
async fn send_queue_drops_when_full_without_blocking() {
    let config = test_config();
    let limiter = XudpSessionLimiter::default();
    let metrics = limiter.metrics();
    let table = Arc::new(Mutex::new(SessionTable::default()));
    let (outbound, _outbound_rx) = mpsc::channel(1);
    let (send_tx, mut send_rx) = mpsc::channel(1);
    let state = MuxState {
        config: Arc::clone(&config),
        table,
        outbound,
        queued: Arc::new(AtomicUsize::new(0)),
        stream_reply_budget: ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        limiter,
        send_tx,
    };
    let socket = Arc::new(
        UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("socket"),
    );
    let destination = socket.local_addr().expect("local address");
    let session = Arc::new(Session::new(
        1,
        None,
        Arc::clone(&socket),
        SocketFamily::V4,
        destination,
        None,
    ));
    state
        .send_tx
        .try_send(OutboundDatagram {
            session: Arc::clone(&session),
            destination,
            payload: vec![1],
        })
        .expect("prefill queue");
    let before = metrics.snapshot().xudp_send_dropped;
    let last_activity = session.last_activity_for_test();
    sleep(Duration::from_millis(2)).await;
    state
        .enqueue_datagram(&session, b"second", destination)
        .expect("a full queue drops rather than fails the session");
    assert_eq!(metrics.snapshot().xudp_send_dropped, before + 1);
    assert_eq!(session.last_activity_for_test(), last_activity);
    assert!(send_rx.try_recv().is_ok());
}

#[tokio::test]
async fn stale_send_failure_does_not_close_the_replacement() {
    let config = test_config();
    let limiter = XudpSessionLimiter::default();
    let metrics = limiter.metrics();
    let table = Arc::new(Mutex::new(SessionTable::default()));
    let (outbound, mut outbound_rx) = mpsc::channel(SEND_QUEUE_CAPACITY);
    let state = MuxState {
        config,
        table: Arc::clone(&table),
        outbound,
        queued: Arc::new(AtomicUsize::new(0)),
        stream_reply_budget: ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        limiter,
        send_tx: test_send_sender(),
    };

    // Two distinct sessions share id 7, so an id-based close would hit the
    // replacement instead of the session that reported the failure.
    let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let stale = Arc::new(Session::new(
        7,
        None,
        Arc::new(
            UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("stale session socket"),
        ),
        SocketFamily::V4,
        destination,
        None,
    ));
    let current = Arc::new(Session::new(
        7,
        None,
        Arc::new(
            UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("current session socket"),
        ),
        SocketFamily::V4,
        destination,
        None,
    ));

    table.lock().expect("table").insert(ActiveSession {
        session: Arc::clone(&stale),
        reply_task: None,
    });
    let replaced = table
        .lock()
        .expect("table")
        .insert(ActiveSession {
            session: Arc::clone(&current),
            reply_task: None,
        })
        .expect("the reused id must replace the stale session");
    drop(replaced);

    state
        .close_if_same(&stale)
        .await
        .expect("a stale failure is a no-op");
    {
        let table = table.lock().expect("table");
        let entry = table.active(7).expect("the replacement must stay resident");
        assert!(Arc::ptr_eq(&entry.session, &current));
        assert_eq!(table.active_len(), 1);
    }
    assert!(
        outbound_rx.try_recv().is_err(),
        "a stale failure must not queue an End"
    );
    assert_eq!(metrics.snapshot().xudp_closed_error, 0);

    let active = table
        .lock()
        .expect("table")
        .take(7)
        .expect("current session");
    // A reply failure can already be visible when the read loop owns
    // the table entry. The owner still owes one terminal outcome.
    current.mark_failed();
    current.mark_closed();
    state
        .close_active(active, super::CloseReason::ClientEnd, true)
        .await
        .expect("the current owner closes");
    assert!(table.lock().expect("table").active(7).is_none());
    let queued = outbound_rx.try_recv().expect("exactly one error End");
    let encoded = queued.encoded();
    let (frame, used) = parse_frame(&encoded)
        .expect("valid End")
        .expect("complete End");
    assert_eq!(used, encoded.len());
    assert_eq!(frame.session_id, 7);
    assert_eq!(frame.status, SessionStatus::End);
    assert_eq!(frame.option, FrameOption::ERROR);
    assert!(
        outbound_rx.try_recv().is_err(),
        "the close must queue exactly one End"
    );
    assert_eq!(metrics.snapshot().xudp_closed_error, 1);
    assert_eq!(metrics.snapshot().xudp_closed_end, 0);
}

#[test]
fn send_error_classification_matches_the_legacy_policy() {
    // A signal interruption, a full buffer, and the bounded send deadline
    // affect one datagram. They must never close the session. The classifier
    // is shared with the session reply loop, so this pins that one copy.
    for kind in [
        std::io::ErrorKind::Interrupted,
        std::io::ErrorKind::WouldBlock,
        std::io::ErrorKind::TimedOut,
    ] {
        assert!(
            crate::xudp::session::is_transient_reply_recv_error(&std::io::Error::from(kind)),
            "{kind:?} must be transient"
        );
    }
    for kind in [
        std::io::ErrorKind::ConnectionRefused,
        std::io::ErrorKind::PermissionDenied,
    ] {
        assert!(
            !crate::xudp::session::is_transient_reply_recv_error(&std::io::Error::from(kind)),
            "{kind:?} must be fatal"
        );
    }
}

#[tokio::test]
async fn late_send_failure_releases_the_retained_socket() {
    let limiter = XudpSessionLimiter::new(2);
    let metrics = limiter.metrics();
    let table = Arc::new(Mutex::new(SessionTable::default()));
    let (outbound, _outbound_rx) = mpsc::channel(SEND_QUEUE_CAPACITY);
    let state = MuxState {
        config: test_config(),
        table: Arc::clone(&table),
        outbound,
        queued: Arc::new(AtomicUsize::new(0)),
        stream_reply_budget: ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        limiter: limiter.clone(),
        send_tx: test_send_sender(),
    };
    let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let global_id = [3u8; GLOBAL_ID_LEN];
    let socket = Arc::new(
        UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("session socket"),
    );
    let session = Arc::new(Session::new(
        7,
        Some(global_id),
        Arc::clone(&socket),
        SocketFamily::V4,
        destination,
        Some(limiter.try_acquire().expect("session permit")),
    ));

    // A clean close of a GlobalID session retains the socket and its permit.
    state
        .close_active(
            ActiveSession {
                session,
                reply_task: None,
            },
            super::CloseReason::ClientEnd,
            true,
        )
        .await
        .expect("clean close");
    assert_eq!(
        limiter.stats().retained,
        1,
        "retained socket moved to the global pool"
    );
    assert_eq!(
        limiter.stats().available,
        1,
        "retained socket keeps its permit"
    );

    // A stale session that shares the GlobalID but not the socket belongs
    // to another attachment and must not evict the retained entry.
    let other = Arc::new(Session::new(
        7,
        Some(global_id),
        Arc::new(
            UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("other socket"),
        ),
        SocketFamily::V4,
        destination,
        None,
    ));
    state
        .close_if_same(&other)
        .await
        .expect("unrelated failure");
    assert_eq!(limiter.stats().retained, 1);

    // A late failure of the session whose socket is retained reaches the
    // entry: a failed socket must not stay available for a reattach.
    let stale = Arc::new(Session::new(
        7,
        Some(global_id),
        Arc::clone(&socket),
        SocketFamily::V4,
        destination,
        None,
    ));
    state.close_if_same(&stale).await.expect("late failure");
    assert_eq!(limiter.stats().retained, 0);
    assert_eq!(
        limiter.stats().available,
        2,
        "the retained permit is released once"
    );
    assert_eq!(metrics.snapshot().xudp_retained_discarded, 1);
    assert_eq!(metrics.snapshot().xudp_retained_expired, 0);
}

#[tokio::test]
async fn permit_is_released_with_the_socket_after_a_non_retaining_close() {
    let limiter = XudpSessionLimiter::new(2);
    let table = Arc::new(Mutex::new(SessionTable::default()));
    let (outbound, _outbound_rx) = mpsc::channel(SEND_QUEUE_CAPACITY);
    let state = MuxState {
        config: test_config(),
        table: Arc::clone(&table),
        outbound,
        queued: Arc::new(AtomicUsize::new(0)),
        stream_reply_budget: ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        limiter: limiter.clone(),
        send_tx: test_send_sender(),
    };
    let session = Arc::new(Session::new(
        5,
        None,
        Arc::new(
            UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("session socket"),
        ),
        SocketFamily::V4,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
        Some(limiter.try_acquire().expect("session permit")),
    ));
    // A queued datagram holds the session, and with it the socket, after
    // the close released the table entry.
    let queued_work = Arc::clone(&session);

    state
        .close_active(
            ActiveSession {
                session: Arc::clone(&session),
                reply_task: None,
            },
            super::CloseReason::RelayError,
            true,
        )
        .await
        .expect("failed close");
    assert_eq!(table.lock().expect("table").active_len(), 0);
    assert_eq!(
        limiter.stats().available,
        1,
        "the permit must stay with the socket that queued work still owns"
    );

    drop(queued_work);
    drop(session);
    assert_eq!(
        limiter.stats().available,
        2,
        "the permit is released together with the socket"
    );
}

#[tokio::test]
async fn retained_slot_survives_eviction_and_expiry_until_queued_work_drops() {
    let limiter = XudpSessionLimiter::new(2);
    let table = Arc::new(Mutex::new(SessionTable::default()));
    let (outbound, _outbound_rx) = mpsc::channel(SEND_QUEUE_CAPACITY);
    let state = MuxState {
        config: test_config(),
        table: Arc::clone(&table),
        outbound,
        queued: Arc::new(AtomicUsize::new(0)),
        stream_reply_budget: ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        limiter: limiter.clone(),
        send_tx: test_send_sender(),
    };

    for evict in [true, false] {
        let queued_work = retain_queued_session(&state, &limiter, &table, 11).await;
        assert_eq!(
            limiter.stats().available,
            1,
            "the retained entry keeps the slot"
        );

        // Evicting or expiring the optional entry must not release a slot
        // whose socket is still owned by queued work.
        if evict {
            assert!(limiter.evict_one_retained());
        } else {
            let expired =
                limiter.expire_global_retained(Instant::now() + state.config.close_expiry);
            assert_eq!(expired, 1);
        }
        assert_eq!(
            limiter.stats().available,
            1,
            "queued work still owns the retained socket"
        );

        drop(queued_work);
        assert_eq!(
            limiter.stats().available,
            2,
            "the last socket owner releases the slot"
        );
    }
}

/// Creates a session, retains its GlobalID socket, and returns the queued
/// work's handle so a test can observe when the socket's last owner drops.
async fn retain_queued_session(
    state: &MuxState,
    limiter: &XudpSessionLimiter,
    _table: &Arc<Mutex<SessionTable>>,
    id: u16,
) -> Arc<Session> {
    let session = Arc::new(Session::new(
        id,
        Some([4u8; GLOBAL_ID_LEN]),
        Arc::new(
            UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("session socket"),
        ),
        SocketFamily::V4,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
        Some(limiter.try_acquire().expect("session permit")),
    ));
    let queued_work = Arc::clone(&session);
    state
        .close_active(
            ActiveSession {
                session,
                reply_task: None,
            },
            super::CloseReason::ClientEnd,
            true,
        )
        .await
        .expect("clean close");
    assert_eq!(limiter.stats().retained, 1);
    queued_work
}

#[tokio::test]
async fn reattach_shares_the_retained_slot_with_queued_work() {
    let limiter = XudpSessionLimiter::new(2);
    let table = Arc::new(Mutex::new(SessionTable::default()));
    let (outbound, _outbound_rx) = mpsc::channel(SEND_QUEUE_CAPACITY);
    let state = MuxState {
        config: test_config(),
        table: Arc::clone(&table),
        outbound,
        queued: Arc::new(AtomicUsize::new(0)),
        stream_reply_budget: ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        limiter: limiter.clone(),
        send_tx: test_send_sender(),
    };
    let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let global_id = [5u8; GLOBAL_ID_LEN];
    let session = Arc::new(Session::new(
        12,
        Some(global_id),
        Arc::new(
            UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("session socket"),
        ),
        SocketFamily::V4,
        destination,
        Some(limiter.try_acquire().expect("session permit")),
    ));
    let queued_work = Arc::clone(&session);
    state
        .close_active(
            ActiveSession {
                session,
                reply_task: None,
            },
            super::CloseReason::ClientEnd,
            true,
        )
        .await
        .expect("clean close");
    let entry = match limiter.take_global_retained(global_id, Instant::now()) {
        Some(RetainedLookup::Live(entry)) => entry,
        _ => panic!("the retained entry must still be live"),
    };

    let replacement = Arc::new(Session::reattached(
        13,
        Some(global_id),
        entry.socket,
        entry.family,
        destination,
        entry.permit,
    ));
    assert_eq!(
        limiter.stats().available,
        1,
        "an old queued session and its reattached replacement share one slot"
    );

    drop(queued_work);
    assert_eq!(
        limiter.stats().available,
        1,
        "the replacement keeps the shared slot"
    );
    drop(replacement);
    assert_eq!(
        limiter.stats().available,
        2,
        "the last owner of the shared socket releases the slot"
    );
}

#[tokio::test]
async fn wouldblock_datagram_is_queued_instead_of_stalling() {
    let receiver = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("receiver");
    let destination = receiver.local_addr().expect("receiver address");
    let sender = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("sender");
    let payload = vec![0u8; 60_000];
    let mut filled = false;
    for _ in 0..10_000 {
        match sender.try_send_to(&payload, destination) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                filled = true;
                break;
            }
            Err(error) => panic!("unexpected send error: {error}"),
        }
    }
    assert!(filled, "the UDP send buffer did not fill");

    let config = test_config();
    let limiter = XudpSessionLimiter::default();
    let (outbound, _outbound_rx) = mpsc::channel(1);
    let (send_tx, mut send_rx) = mpsc::channel(1);
    let state = MuxState {
        config,
        table: Arc::new(Mutex::new(SessionTable::default())),
        outbound,
        queued: Arc::new(AtomicUsize::new(0)),
        stream_reply_budget: ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        limiter,
        send_tx,
    };
    let socket = Arc::new(sender);
    let session = Arc::new(Session::new(
        1,
        None,
        Arc::clone(&socket),
        SocketFamily::V4,
        destination,
        None,
    ));
    state
        .dispatch_datagram(&session, b"queued", destination)
        .expect("a full send buffer queues instead of failing");
    let queued = send_rx.try_recv().expect("datagram is queued");
    assert_eq!(queued.destination, destination);
    assert_eq!(queued.payload, b"queued");
    assert!(Arc::ptr_eq(&queued.session, &session));
}

#[tokio::test]
async fn end_enqueue_is_bounded_when_the_queue_is_full() {
    let config = Arc::new(XudpConfig {
        max_queued_replies: 2,
        io_timeout: Duration::from_secs(10),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let limiter = XudpSessionLimiter::default();
    let (outbound, _inbound) = mpsc::channel(config.max_queued_replies);
    outbound
        .send(QueuedFrame::new(vec![1], None, None))
        .await
        .expect("first slot");
    outbound
        .send(QueuedFrame::new(vec![2], None, None))
        .await
        .expect("second slot");
    let state = MuxState {
        config: Arc::clone(&config),
        table: Arc::new(Mutex::new(SessionTable::default())),
        outbound,
        queued: Arc::new(AtomicUsize::new(0)),
        stream_reply_budget: ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        limiter: limiter.clone(),
        send_tx: test_send_sender(),
    };

    let started = Instant::now();
    state
        .enqueue_end(7, true)
        .expect("a full queue must drop End without failing the mux");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "End waited for the full io_timeout"
    );
    assert_eq!(limiter.metrics().snapshot().xudp_end_dropped, 1);
}

#[tokio::test]
async fn write_frame_times_out_on_a_slow_reader() {
    let mut writer = PendingWriter;
    let error = super::write_frame(&mut writer, b"frame", Duration::from_millis(10))
        .await
        .expect_err("a stalled writer must hit the write timeout");
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn write_loop_times_out_on_a_slow_reader_and_marks_the_writer_failed() {
    let (outbound, inbound) = mpsc::channel(1);
    outbound
        .send(QueuedFrame::new(vec![1, 2, 3], None, None))
        .await
        .expect("queue one frame");
    let (failed_tx, failed_rx) = tokio::sync::watch::channel(false);

    let error = super::write_loop(PendingWriter, inbound, Duration::from_millis(10), failed_tx)
        .await
        .expect_err("a stalled writer must hit the write timeout");
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    assert!(
        *failed_rx.borrow(),
        "the read loop must learn that the writer failed"
    );
}

#[tokio::test]
async fn data_pressure_cannot_consume_the_control_reserve() {
    // Drive the real reply task: a sender floods the session socket while
    // the writer channel is not drained. Data may fill only
    // `max_queued_replies - reserve`, so the End must still fit.
    let config = Arc::new(XudpConfig {
        max_datagram_size: 64,
        max_queued_replies: 16,
        io_timeout: Duration::from_secs(1),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let limiter = XudpSessionLimiter::default();
    let (outbound, mut inbound) = mpsc::channel(config.max_queued_replies);
    let queued = Arc::new(AtomicUsize::new(0));
    let table = Arc::new(Mutex::new(SessionTable::default()));
    let state = MuxState {
        config: Arc::clone(&config),
        table: Arc::clone(&table),
        outbound: outbound.clone(),
        queued: Arc::clone(&queued),
        stream_reply_budget: ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        limiter: limiter.clone(),
        send_tx: test_send_sender(),
    };

    let socket = Arc::new(
        UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("session socket"),
    );
    let address = socket.local_addr().expect("session address");
    let session = Arc::new(Session::new(
        1,
        None,
        Arc::clone(&socket),
        SocketFamily::V4,
        address,
        None,
    ));
    let task = spawn_reply_task(
        Arc::clone(&session),
        outbound,
        Arc::clone(&queued),
        Arc::clone(&table),
        Arc::clone(&config),
        limiter.clone(),
        ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
    );

    let sender = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("sender socket");
    for byte in 0..20u8 {
        sender.send_to(&[byte], address).await.expect("flood send");
    }
    let mut waited = Duration::ZERO;
    while limiter.metrics().snapshot().xudp_replies_dropped < 12 {
        assert!(waited < TEST_TIMEOUT, "the flood was not admitted");
        sleep(Duration::from_millis(5)).await;
        waited += Duration::from_millis(5);
    }

    // Eight data replies hold the data class; the End uses the reserve.
    state.try_send_end(7, false);
    for _ in 0..8 {
        let queued_frame = timeout(TEST_TIMEOUT, inbound.recv())
            .await
            .expect("data reply timed out")
            .expect("data frame");
        let encoded = queued_frame.encoded();
        let (frame, _) = parse_frame(&encoded)
            .expect("data parse")
            .expect("complete data frame");
        assert_eq!(frame.status, SessionStatus::Keep);
    }
    let queued_frame = timeout(TEST_TIMEOUT, inbound.recv())
        .await
        .expect("end frame timed out")
        .expect("end frame");
    let encoded = queued_frame.encoded();
    let (frame, _) = parse_frame(&encoded)
        .expect("end parse")
        .expect("complete end frame");
    assert_eq!(frame.session_id, 7);
    assert_eq!(frame.status, SessionStatus::End);
    assert_eq!(limiter.metrics().snapshot().xudp_end_dropped, 0);

    session.stop();
    timeout(TEST_TIMEOUT, task)
        .await
        .expect("reply task must stop")
        .expect("reply task panicked");
}

#[tokio::test]
async fn control_reserve_bounds_concurrent_ends() {
    let config = Arc::new(XudpConfig {
        max_queued_replies: 16,
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let limiter = XudpSessionLimiter::default();
    let (outbound, mut inbound) = mpsc::channel(config.max_queued_replies);
    let queued = Arc::new(AtomicUsize::new(0));
    let state = MuxState {
        config: Arc::clone(&config),
        table: Arc::new(Mutex::new(SessionTable::default())),
        outbound: outbound.clone(),
        queued: Arc::clone(&queued),
        stream_reply_budget: ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        limiter: limiter.clone(),
        send_tx: test_send_sender(),
    };

    let mut held = Vec::new();
    for _ in 0..config.max_queued_replies {
        held.push(
            SlotGuard::try_acquire(&queued, config.max_queued_replies).expect("control slot"),
        );
    }
    state.try_send_end(7, false);
    assert_eq!(limiter.metrics().snapshot().xudp_end_dropped, 1);
    assert!(
        inbound.try_recv().is_err(),
        "a dropped End must not reach the queue"
    );

    drop(held);
    state.try_send_end(7, false);
    assert!(
        inbound.try_recv().is_ok(),
        "a released slot must admit the next End"
    );
}

/// UDP echo that prefixes every reply with `tag`, so a test can tell which
/// destination the server actually used. The task ends when the caller
/// aborts it.
async fn tagged_echo(tag: u8) -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("tagged echo");
    let address = socket.local_addr().expect("echo address");
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_PAYLOAD_LEN];
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            let mut reply = Vec::with_capacity(len + 1);
            reply.push(tag);
            reply.extend_from_slice(&buffer[..len]);
            let _ = socket.send_to(&reply, peer).await;
        }
    });
    (address, task)
}

#[tokio::test]
async fn keep_with_destination_is_rejected() {
    let (first_addr, first_task) = tagged_echo(b'A').await;
    let (second_addr, second_task) = tagged_echo(b'B').await;
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();
    let (first_loc, second_loc) = (net_location(first_addr), net_location(second_addr));

    write_frame(&mut client, new_spec(7, &first_loc, b"hello", None)).await;
    let first = read_frame(&mut client, &mut buffer)
        .await
        .expect("first reply");
    assert_eq!(first.payload, b"Ahello", "session starts on A");

    // A Data Keep carrying a destination is rejected and closes the mux;
    // the session destination comes from New only and never retargets.
    write_frame(&mut client, keep_spec(7, Some(&second_loc), b"x")).await;
    assert_eq!(
        read_frame(&mut client, &mut buffer).await,
        None,
        "a Keep with a destination must close the mux"
    );
    finish_with_frame_error(client, task).await;
    first_task.abort();
    second_task.abort();
}

#[tokio::test]
async fn new_with_zero_global_id_is_rejected() {
    let (first_addr, first_task) = tagged_echo(b'A').await;
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    // Hand-built because the encoder refuses an all-zero GlobalID: a
    // New+Data+UDP frame whose GlobalID is all zero is malformed and
    // closes the mux instead of opening a session without retention.
    let mut bytes = vec![0, 0];
    bytes.extend_from_slice(&7_u16.to_be_bytes());
    bytes.push(0x01); // New
    bytes.push(0x01); // Data
    bytes.push(0x02); // UDP
    bytes.extend_from_slice(&first_addr.port().to_be_bytes());
    bytes.push(0x01); // IPv4
    bytes.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    bytes.extend_from_slice(&[0; GLOBAL_ID_LEN]);
    let metadata_len = u16::try_from(bytes.len() - 2).expect("metadata length fits");
    bytes[..2].copy_from_slice(&metadata_len.to_be_bytes());
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    client
        .write_all(&bytes)
        .await
        .expect("write zero-GlobalID New");

    assert_eq!(
        read_frame(&mut client, &mut buffer).await,
        None,
        "a zero GlobalID must close the mux"
    );
    drop(client);
    let result = timeout(TEST_TIMEOUT, task)
        .await
        .expect("mux handler did not finish")
        .expect("mux handler panicked");
    assert!(
        matches!(result, Err(MuxError::Frame(XudpError::InvalidGlobalId))),
        "mux must reject a zero GlobalID: {result:?}"
    );
    first_task.abort();
}

#[tokio::test]
async fn new_without_global_id_is_rejected() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let limiter = XudpSessionLimiter::default();
    let metrics = limiter.metrics();
    let (mut client, task) = start_mux_with_limiter(test_config(), limiter);
    let mut buffer = Vec::new();

    // Without the Data option the parser never assigns a GlobalID, so this
    // New reaches `handle_new` with none: it must be rejected, not open an
    // unkeyed session that a later Keep could use.
    write_frame(
        &mut client,
        FrameSpec {
            session_id: 7,
            status: SessionStatus::New,
            option: FrameOption::new(0),
            network: Some(TargetNetwork::Udp),
            destination: Some(&destination),
            global_id: None,
            payload: b"",
        },
    )
    .await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("a New without a GlobalID must be rejected");
    assert_eq!(end.session_id, 7);
    assert_eq!(end.status, SessionStatus::End);
    assert!(end.option.has_error());

    // No session was created: a Keep on the id gets the clean unknown-id End
    // instead of an echo.
    write_frame(&mut client, keep_spec(7, None, b"stale")).await;
    let stale_end = read_frame(&mut client, &mut buffer)
        .await
        .expect("an unknown id must get a clean End");
    assert_eq!(stale_end.session_id, 7);
    assert_eq!(stale_end.status, SessionStatus::End);
    assert!(!stale_end.option.has_error());

    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.xudp_new_frames, 1);
    assert_eq!(snapshot.xudp_new_failed, 1);
    assert_eq!(snapshot.xudp_admitted_fresh, 0);
    finish(client, task).await;
}

#[tokio::test]
async fn empty_keep_with_destination_is_rejected() {
    let (first_addr, first_task) = tagged_echo(b'A').await;
    let (second_addr, second_task) = tagged_echo(b'B').await;
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();
    let (first_loc, second_loc) = (net_location(first_addr), net_location(second_addr));

    write_frame(&mut client, new_spec(7, &first_loc, b"hello", None)).await;
    let first = read_frame(&mut client, &mut buffer)
        .await
        .expect("first reply");
    assert_eq!(first.payload, b"Ahello", "session starts on A");

    // Even an empty-payload Data Keep carrying a destination is rejected.
    write_frame(&mut client, keep_spec(7, Some(&second_loc), b"")).await;
    assert_eq!(
        read_frame(&mut client, &mut buffer).await,
        None,
        "an empty Keep with a destination must close the mux"
    );
    finish_with_frame_error(client, task).await;
    first_task.abort();
    second_task.abort();
}

#[tokio::test]
async fn non_data_keep_with_destination_is_rejected() {
    let (first_addr, first_task) = tagged_echo(b'A').await;
    let (second_addr, second_task) = tagged_echo(b'B').await;
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();
    let (first_loc, second_loc) = (net_location(first_addr), net_location(second_addr));

    write_frame(&mut client, new_spec(7, &first_loc, b"hello", None)).await;
    let first = read_frame(&mut client, &mut buffer)
        .await
        .expect("first reply");
    assert_eq!(first.payload, b"Ahello");

    // A control-only Keep (no Data option) carrying a destination is
    // rejected like any other Keep with a destination.
    let control_only = FrameSpec {
        session_id: 7,
        status: SessionStatus::Keep,
        option: FrameOption::new(0),
        network: Some(TargetNetwork::Udp),
        destination: Some(&second_loc),
        global_id: None,
        payload: b"",
    };
    write_frame(&mut client, control_only).await;

    assert_eq!(
        read_frame(&mut client, &mut buffer).await,
        None,
        "a non-Data Keep with a destination must close the mux"
    );
    finish_with_frame_error(client, task).await;
    first_task.abort();
    second_task.abort();
}

#[tokio::test]
async fn empty_keep_with_an_unusable_family_destination_is_rejected() {
    let (first_addr, first_task) = tagged_echo(b'A').await;
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();
    let first_loc = net_location(first_addr);
    let ipv6_loc = NetLocation {
        address: Address::Ipv6(Ipv6Addr::LOCALHOST),
        port: first_addr.port(),
    };

    write_frame(&mut client, new_spec(7, &first_loc, b"hello", None)).await;
    let first = read_frame(&mut client, &mut buffer)
        .await
        .expect("first reply");
    assert_eq!(first.payload, b"Ahello");

    // A destination on a received Keep is rejected before any family or
    // payload check, so the mux closes instead of keeping the session.
    write_frame(&mut client, keep_spec(7, Some(&ipv6_loc), b"")).await;

    assert_eq!(
        read_frame(&mut client, &mut buffer).await,
        None,
        "an empty Keep with a destination must close the mux"
    );
    finish_with_frame_error(client, task).await;
    first_task.abort();
}

#[tokio::test]
async fn aborting_the_mux_handler_releases_sessions_and_permits() {
    // D8e: when the handler future is dropped (runtime shutdown, a
    // cancelled task), nothing runs the teardown, so the reply tasks keep
    // the sessions, their sockets, and their global permits alive.
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    // The per-stream active cap is max(global / 2, 1), so a global limit of
    // 8 admits the three sessions this test needs.
    let max = 8;
    let limiter = XudpSessionLimiter::new(max);
    let (mut client, task) = start_mux_with_limiter(test_config(), limiter.clone());

    for (index, id) in (1..=3u16).enumerate() {
        let tag = u8::try_from(index + 1).expect("three test sessions");
        write_frame(
            &mut client,
            new_spec(id, &destination, b"hello", Some([tag; GLOBAL_ID_LEN])),
        )
        .await;
    }
    for _ in 0..200 {
        if limiter.stats().active >= 3 {
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    let admitted = limiter.stats();
    assert_eq!(admitted.active, 3, "sessions did not admit: {admitted:?}");
    assert_eq!(
        admitted.available,
        max - 3,
        "permits did not account: {admitted:?}"
    );

    task.abort();
    let joined = task.await;
    assert!(joined.is_err(), "the handler task must be cancelled");
    // Let the aborted future finish dropping its locals.
    sleep(Duration::from_millis(200)).await;

    let after = limiter.stats();
    assert_eq!(
        after.active, 0,
        "aborted mux left sessions registered: {after:?}"
    );
    assert_eq!(
        after.retained, 0,
        "aborted mux must not park GlobalID sockets: {after:?}"
    );
    assert_eq!(
        limiter.metrics().snapshot().xudp_retained_inserted,
        0,
        "handler abort must not park into the global retained pool"
    );
    assert_eq!(
        after.available, max,
        "aborted mux leaked session permits: {after:?}"
    );
    drop(client);
}

#[tokio::test]
async fn panicking_in_the_mux_stream_releases_sessions_and_permits() {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    struct PanicOnTriggerStream {
        inner: DuplexStream,
        trigger: Arc<AtomicBool>,
    }

    impl AsyncRead for PanicOnTriggerStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.trigger.load(Ordering::Acquire) {
                panic!("simulated mux stream panic");
            }
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for PanicOnTriggerStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let max = 8;
    let limiter = XudpSessionLimiter::new(max);
    let trigger = Arc::new(AtomicBool::new(false));
    let (mut client, server) = tokio::io::duplex(256 * 1024);
    let stream = PanicOnTriggerStream {
        inner: server,
        trigger: Arc::clone(&trigger),
    };
    let task = tokio::spawn(handle_mux_stream(stream, test_config(), limiter.clone()));

    for (index, id) in (1..=3u16).enumerate() {
        let tag = u8::try_from(index + 1).expect("three test sessions");
        write_frame(
            &mut client,
            new_spec(id, &destination, b"hello", Some([tag; GLOBAL_ID_LEN])),
        )
        .await;
    }
    for _ in 0..200 {
        if limiter.stats().active >= 3 {
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    let admitted = limiter.stats();
    assert_eq!(admitted.active, 3, "sessions did not admit: {admitted:?}");
    assert_eq!(
        admitted.available,
        max - 3,
        "permits did not account: {admitted:?}"
    );

    // Arm the panic trigger and poke the reader without failing if the server
    // task already panicked and dropped its half of the duplex stream.
    trigger.store(true, Ordering::Release);
    let _ = client.write_all(&[0]).await;

    let joined = timeout(TEST_TIMEOUT, task)
        .await
        .expect("mux handler did not exit within TEST_TIMEOUT");
    assert!(
        joined.as_ref().is_err_and(|e| e.is_panic()),
        "expected handler task to exit via panic, got {joined:?}"
    );

    // Poll until background reply tasks finish dropping their session permits.
    for _ in 0..200 {
        let stats = limiter.stats();
        if stats.active == 0 && stats.available == max {
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    let after = limiter.stats();
    assert_eq!(
        after.active, 0,
        "panicking mux left sessions registered: {after:?}"
    );
    assert_eq!(
        after.retained, 0,
        "panicking mux must not park GlobalID sockets: {after:?}"
    );
    assert_eq!(
        limiter.metrics().snapshot().xudp_retained_inserted,
        0,
        "handler panic must not park into the global retained pool"
    );
    assert_eq!(
        after.available, max,
        "panicking mux leaked session permits: {after:?}"
    );
    drop(client);
}

fn test_config() -> Arc<XudpConfig> {
    Arc::new(XudpConfig {
        session_idle_timeout: Duration::from_secs(30),
        close_expiry: Duration::from_secs(5),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    })
}

fn start_mux(config: Arc<XudpConfig>) -> (DuplexStream, JoinHandle<Result<(), MuxError>>) {
    start_mux_with_limiter(config, XudpSessionLimiter::default())
}

fn start_mux_with_limiter(
    config: Arc<XudpConfig>,
    limiter: XudpSessionLimiter,
) -> (DuplexStream, JoinHandle<Result<(), MuxError>>) {
    let (client, server) = tokio::io::duplex(256 * 1024);
    let task = tokio::spawn(handle_mux_stream(server, config, limiter));
    (client, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolver_churn_stays_bounded() {
    let config = Arc::new(XudpConfig {
        io_timeout: Duration::from_millis(200),
        session_idle_timeout: Duration::from_secs(30),
        close_expiry: Duration::from_secs(5),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let (mut client, task) = start_mux(config);
    let baseline = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();
    let sampler = tokio::spawn(async move {
        let mut peak = baseline;
        for _ in 0..50 {
            sleep(Duration::from_millis(20)).await;
            peak = peak.max(
                tokio::runtime::Handle::current()
                    .metrics()
                    .num_alive_tasks(),
            );
        }
        peak
    });
    for round in 0..150u16 {
        for lane in 0..64u16 {
            let destination = NetLocation {
                address: Address::Domain("localhost".to_owned()),
                port: 20_000 + round * 64 + lane,
            };
            write_frame(
                &mut client,
                new_spec(lane, &destination, b"x", Some([0x55; GLOBAL_ID_LEN])),
            )
            .await;
        }
    }
    let peak = sampler.await.expect("sampler panicked");
    let delta = peak.saturating_sub(baseline);
    assert!(
        delta < 100,
        "resolver churn spawned {delta} extra tasks (peak {peak}, baseline {baseline})"
    );
    // This test intentionally never drains server replies from `client`, so
    // dropping `client` while a queued frame is flushing can surface
    // `WriterClosed` on the server writer task.
    drop(client);
    let result = timeout(TEST_TIMEOUT, task)
        .await
        .expect("mux handler did not finish")
        .expect("mux handler panicked");
    assert!(
        matches!(result, Ok(()) | Err(MuxError::WriterClosed)),
        "mux handler failed: {result:?}"
    );
}

async fn insert_test_session(state: &MuxState, id: u16) {
    let socket = Arc::new(
        UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("test session socket must bind"),
    );
    let permit = state
        .limiter
        .try_acquire()
        .expect("test session permit must be available");
    let session = Arc::new(Session::new(
        id,
        None,
        socket,
        SocketFamily::V4,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
        Some(permit),
    ));
    let reply_task = spawn_reply_task(
        Arc::clone(&session),
        state.outbound.clone(),
        Arc::clone(&state.queued),
        Arc::clone(&state.table),
        Arc::clone(&state.config),
        state.limiter.clone(),
        state.stream_reply_budget.clone(),
    );
    let replaced = state
        .table
        .lock()
        .expect("test session table")
        .insert(ActiveSession {
            session,
            reply_task: Some(reply_task),
        });
    assert!(replaced.is_none(), "test session id must be unique");
}

async fn read_frame(client: &mut DuplexStream, buffer: &mut Vec<u8>) -> Option<OwnedFrame> {
    loop {
        match parse_frame(buffer) {
            Ok(Some((frame, used))) => {
                let owned = OwnedFrame::from_borrowed(&frame);
                buffer.drain(..used);
                return Some(owned);
            }
            Ok(None) => {}
            Err(error) => panic!("server wrote a malformed frame: {error}"),
        }

        let mut chunk = [0u8; 8192];
        let count = timeout(TEST_TIMEOUT, client.read(&mut chunk))
            .await
            .expect("timed out waiting for a frame")
            .expect("stream read failed");
        if count == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..count]);
    }
}

async fn write_frame(client: &mut DuplexStream, spec: FrameSpec<'_>) {
    let mut bytes = Vec::new();
    encode_frame(&mut bytes, spec).expect("test frame must encode");
    timeout(TEST_TIMEOUT, client.write_all(&bytes))
        .await
        .expect("timed out writing a frame")
        .expect("stream write failed");
}

fn net_location(address: SocketAddr) -> NetLocation {
    match address {
        SocketAddr::V4(address) => NetLocation {
            address: Address::Ipv4(*address.ip()),
            port: address.port(),
        },
        SocketAddr::V6(address) => NetLocation {
            address: Address::Ipv6(*address.ip()),
            port: address.port(),
        },
    }
}

fn new_spec<'a>(
    session_id: u16,
    destination: &'a NetLocation,
    payload: &'a [u8],
    global_id: Option<[u8; GLOBAL_ID_LEN]>,
) -> FrameSpec<'a> {
    FrameSpec {
        session_id,
        status: SessionStatus::New,
        option: FrameOption::DATA,
        network: Some(TargetNetwork::Udp),
        destination: Some(destination),
        // Frame validation requires a nonzero GlobalID on New+Data+UDP, so
        // a `None` here means "some unique test id", never "no id". Each
        // call gets a fresh id so unrelated sessions cannot migrate into or
        // reattach each other.
        global_id: global_id.or_else(|| Some(unique_test_global_id())),
        payload,
    }
}

fn unique_test_global_id() -> [u8; GLOBAL_ID_LEN] {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let value = NEXT.fetch_add(1, Ordering::Relaxed) + 1;
    let mut id = [0u8; GLOBAL_ID_LEN];
    id.copy_from_slice(&value.to_be_bytes());
    id
}

fn keep_spec<'a>(
    session_id: u16,
    destination: Option<&'a NetLocation>,
    payload: &'a [u8],
) -> FrameSpec<'a> {
    FrameSpec {
        session_id,
        status: SessionStatus::Keep,
        option: FrameOption::DATA,
        network: destination.map(|_| TargetNetwork::Udp),
        destination,
        global_id: None,
        payload,
    }
}

struct Echo {
    address: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn try_spawn_echo(bind: SocketAddr) -> Option<Echo> {
    let socket = UdpSocket::bind(bind).await.ok()?;
    let address = socket.local_addr().ok()?;
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_PAYLOAD_LEN];
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            let _ = socket.send_to(&buffer[..len], peer).await;
        }
    });
    let echo = Echo { address, task };
    let probe_bind = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let probe = UdpSocket::bind(probe_bind).await.ok()?;
    probe.send_to(b"probe", address).await.ok()?;
    let mut reply = [0; 5];
    let (length, peer) = timeout(Duration::from_secs(1), probe.recv_from(&mut reply))
        .await
        .ok()?
        .ok()?;
    if peer != address || &reply[..length] != b"probe" {
        return None;
    }
    Some(echo)
}

async fn spawn_echo(bind: SocketAddr) -> Echo {
    try_spawn_echo(bind)
        .await
        .expect("test echo socket must bind")
}

async fn spawn_ipv4_echo() -> Echo {
    spawn_echo(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await
}

async fn finish(client: DuplexStream, task: JoinHandle<Result<(), MuxError>>) {
    drop(client);
    let result = timeout(TEST_TIMEOUT, task)
        .await
        .expect("mux handler did not finish")
        .expect("mux handler panicked");
    assert!(result.is_ok(), "mux handler failed: {result:?}");
}

/// Asserts the mux handler ended by rejecting a frame, not cleanly.
async fn finish_with_frame_error(client: DuplexStream, task: JoinHandle<Result<(), MuxError>>) {
    drop(client);
    let result = timeout(TEST_TIMEOUT, task)
        .await
        .expect("mux handler did not finish")
        .expect("mux handler panicked");
    assert!(
        matches!(
            result,
            Err(MuxError::Frame(XudpError::UnexpectedDestination(
                SessionStatus::Keep
            )))
        ),
        "mux must reject a Keep destination: {result:?}"
    );
}

#[tokio::test]
async fn full_queue_end_does_not_starve_a_live_session() {
    let echo = spawn_ipv4_echo().await;
    let config = Arc::new(XudpConfig {
        max_queued_replies: 4,
        io_timeout: Duration::from_secs(10),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let limiter = XudpSessionLimiter::new(2);
    let table = Arc::new(Mutex::new(SessionTable::default()));
    let (outbound, mut inbound) = mpsc::channel(config.max_queued_replies);
    let queued = Arc::new(AtomicUsize::new(0));

    // Victim session: closed while the writer queue is full.
    let victim_socket = Arc::new(
        UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("victim socket"),
    );
    let victim_permit = limiter.try_acquire().expect("victim permit");
    let victim = Arc::new(Session::new(
        1,
        None,
        victim_socket,
        SocketFamily::V4,
        echo.address,
        Some(victim_permit),
    ));
    assert!(
        table
            .lock()
            .expect("table")
            .insert(ActiveSession {
                session: victim,
                reply_task: None,
            })
            .is_none()
    );

    // Live session: its reply task must keep working after the victim's
    // bounded End and the queue drain.
    let live_socket = Arc::new(
        UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("live socket"),
    );
    let live_permit = limiter.try_acquire().expect("live permit");
    let live = Arc::new(Session::new(
        2,
        None,
        Arc::clone(&live_socket),
        SocketFamily::V4,
        echo.address,
        Some(live_permit),
    ));
    let live_task = spawn_reply_task(
        Arc::clone(&live),
        outbound.clone(),
        Arc::clone(&queued),
        Arc::clone(&table),
        Arc::clone(&config),
        limiter.clone(),
        ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
    );
    assert!(
        table
            .lock()
            .expect("table")
            .insert(ActiveSession {
                session: live,
                reply_task: Some(live_task),
            })
            .is_none()
    );

    // Fill the writer queue, then close the victim. Both sessions hold
    // permits; the victim's End must time out and its permit must return.
    for byte in 0..4u8 {
        outbound
            .send(QueuedFrame::new(vec![byte], None, None))
            .await
            .expect("queue slot");
    }
    let state = MuxState {
        config: Arc::clone(&config),
        table: Arc::clone(&table),
        outbound: outbound.clone(),
        queued,
        stream_reply_budget: ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        limiter: limiter.clone(),
        send_tx: test_send_sender(),
    };
    let active = table
        .lock()
        .expect("table")
        .take(1)
        .expect("victim session");
    let started = Instant::now();
    state
        .close_active(active, super::CloseReason::ClientEnd, true)
        .await
        .expect("victim close");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "close waited for the full io_timeout"
    );
    assert_eq!(limiter.metrics().snapshot().xudp_end_dropped, 1);
    drop(
        limiter
            .try_acquire()
            .expect("victim permit must be reusable"),
    );

    // Drain the queue, then prove the live session can still echo.
    while inbound.try_recv().is_ok() {}
    live_socket
        .send_to(b"live", echo.address)
        .await
        .expect("live send");
    let queued = timeout(TEST_TIMEOUT, inbound.recv())
        .await
        .expect("live reply timed out")
        .expect("live reply channel closed");
    let encoded = queued.encoded();
    let (frame, used) = parse_frame(&encoded)
        .expect("live reply parse")
        .expect("complete live reply");
    assert_eq!(used, encoded.len());
    let reply = OwnedFrame::from_borrowed(&frame);
    assert_eq!(reply.session_id, 2);
    assert_eq!(reply.status, SessionStatus::Keep);
    assert_eq!(reply.payload, b"live");
}

#[tokio::test]
async fn empty_stream_closes_after_the_idle_timeout() {
    let config = Arc::new(XudpConfig {
        session_idle_timeout: Duration::from_millis(200),
        close_expiry: Duration::from_secs(5),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let (_client, task) = start_mux(config);
    let result = timeout(TEST_TIMEOUT, task)
        .await
        .expect("empty stream did not close")
        .expect("mux handler panicked");
    assert!(result.is_ok(), "empty stream close failed: {result:?}");
}

#[tokio::test]
async fn sweep_is_armed_only_for_active_sessions() {
    let config = test_config();
    let table = Arc::new(Mutex::new(SessionTable::default()));
    let (outbound, _outbound_rx) = mpsc::channel(SEND_QUEUE_CAPACITY);
    let state = MuxState {
        config,
        table: Arc::clone(&table),
        outbound,
        queued: Arc::new(AtomicUsize::new(0)),
        stream_reply_budget: ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        limiter: XudpSessionLimiter::default(),
        send_tx: test_send_sender(),
    };
    assert!(
        !state.needs_sweep(),
        "an empty mux must keep the periodic sweep disarmed"
    );

    insert_test_session(&state, 1).await;
    assert!(state.needs_sweep(), "an active session must arm the sweep");
    let taken = table
        .lock()
        .expect("test session table")
        .take(1)
        .expect("inserted session");
    taken.session.stop();
    drop(taken);
    assert!(
        !state.needs_sweep(),
        "removing the last session must disarm the sweep"
    );

    let socket = Arc::new(
        UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("retained test socket must bind"),
    );
    assert!(state.limiter.park_global_retained(
        [9; GLOBAL_ID_LEN],
        ExpiringSession {
            socket,
            family: SocketFamily::V4,
            expires_at: Instant::now() + Duration::from_secs(60),
            permit: GlobalSlot::new(None),
        },
        Duration::from_secs(60),
    ));
    assert!(
        !state.needs_sweep(),
        "a globally retained socket must not arm this mux sweep; it expires lazily in the pool"
    );
    let expired = state
        .limiter
        .expire_global_retained(Instant::now() + Duration::from_secs(61));
    assert_eq!(expired, 1);
}

#[tokio::test]
async fn empty_mux_one_shot_deadline_closes_without_periodic_sweep() {
    let config = Arc::new(XudpConfig {
        session_idle_timeout: Duration::from_millis(300),
        close_expiry: Duration::from_secs(5),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let (_client, task) = start_mux(config);
    sleep(Duration::from_millis(120)).await;
    assert!(
        !task.is_finished(),
        "an empty mux must stay open before its idle deadline"
    );
    let result = timeout(TEST_TIMEOUT, task)
        .await
        .expect("empty mux did not close at its idle deadline")
        .expect("mux handler panicked");
    assert!(result.is_ok(), "empty mux close failed: {result:?}");
}

#[tokio::test]
async fn empty_mux_keepalive_does_not_extend_idle() {
    let config = Arc::new(XudpConfig {
        session_idle_timeout: Duration::from_millis(300),
        close_expiry: Duration::from_secs(1),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let (mut client, task) = start_mux(config);
    let mut bytes = Vec::new();
    encode_frame(
        &mut bytes,
        FrameSpec {
            option: FrameOption::DATA,
            ..FrameSpec::new(1, SessionStatus::KeepAlive)
        },
    )
    .expect("keepalive must encode");

    // Keep transmitting for the whole observation window. If a KeepAlive
    // resets the empty-stream deadline, this writer prevents closure and
    // the timeout below fails; the old test stopped writing first and
    // could not detect that regression.
    let writer = tokio::spawn(async move {
        loop {
            if client.write_all(&bytes).await.is_err() {
                return;
            }
            sleep(Duration::from_millis(25)).await;
        }
    });

    let result = timeout(Duration::from_secs(2), task).await;
    writer.abort();
    let result = result
        .expect("keepalive-only mux stayed open while KeepAlive continued")
        .expect("mux handler panicked");
    assert!(result.is_ok(), "keepalive-only mux failed: {result:?}");
}

#[tokio::test(start_paused = true)]
async fn mux_read_deadline_is_not_extended_by_sweeps() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let config = Arc::new(XudpConfig {
        // Longer than the read backstop, so a session stays active and the
        // empty-mux timer cannot close the stream first.
        session_idle_timeout: Duration::from_secs(25 * 3600),
        close_expiry: Duration::from_secs(5),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let limiter = XudpSessionLimiter::default();
    let (mut client, task) = start_mux_with_limiter(config, limiter.clone());

    // Empty payload: session 1 is created but no datagram is relayed, so
    // only sweep ticks and the read deadline run.
    write_frame(&mut client, new_spec(1, &destination, b"", None)).await;
    // The handler is spawned but not yet polled, and `advance` moves the
    // clock before yielding. Wait for admission so the pinned deadline is
    // armed at 0 h and the New read cannot reset it at 23 h.
    for _ in 0..64 {
        if limiter.metrics().snapshot().xudp_admitted_fresh == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(limiter.metrics().snapshot().xudp_admitted_fresh, 1);

    tokio::time::advance(Duration::from_secs(23 * 3600)).await;
    assert!(
        !task.is_finished(),
        "23 h of peer silence must not close the mux"
    );
    tokio::time::advance(Duration::from_secs(2 * 3600)).await;
    let result = timeout(Duration::from_secs(10), task)
        .await
        .expect("the 24 h read deadline did not fire");
    assert!(
        matches!(
            result,
            Ok(Err(MuxError::Timeout {
                stage: "mux stream read"
            }))
        ),
        "unexpected mux result: {result:?}"
    );
}

#[tokio::test]
async fn coalesced_new_end_restarts_the_empty_timer() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let config = Arc::new(XudpConfig {
        session_idle_timeout: Duration::from_millis(500),
        close_expiry: Duration::from_secs(2),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let (mut client, task) = start_mux(config);
    let global_id = Some([0x44; GLOBAL_ID_LEN]);

    let mut batch = Vec::new();
    encode_frame(&mut batch, new_spec(1, &destination, b"", global_id)).expect("New must encode");
    encode_frame(&mut batch, FrameSpec::new(1, SessionStatus::End)).expect("End must encode");
    sleep(Duration::from_millis(300)).await;
    timeout(TEST_TIMEOUT, client.write_all(&batch))
        .await
        .expect("coalesced New+End write timed out")
        .expect("coalesced New+End write failed");

    let mut buffer = Vec::new();
    let end = read_frame(&mut client, &mut buffer).await.expect("End ack");
    assert_eq!(end.session_id, 1);
    assert_eq!(end.status, SessionStatus::End);

    // The old deadline was five hundred milliseconds from mux creation.
    // Reattach after it, but before a full idle interval from the End.
    sleep(Duration::from_millis(250)).await;
    write_frame(
        &mut client,
        new_spec(2, &destination, b"reattach", global_id),
    )
    .await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("reattached session must echo");
    assert_eq!(reply.session_id, 2);
    assert_eq!(reply.payload, b"reattach");

    write_frame(&mut client, FrameSpec::new(2, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("second End ack");
    assert_eq!(end.session_id, 2);
    assert_eq!(end.status, SessionStatus::End);

    let result = timeout(TEST_TIMEOUT, task)
        .await
        .expect("mux did not close after the reattached session ended")
        .expect("mux handler panicked");
    assert!(result.is_ok(), "mux handler failed: {result:?}");
}

#[tokio::test]
async fn short_globalid_flow_does_not_wait_for_retention() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let config = Arc::new(XudpConfig {
        session_idle_timeout: Duration::from_millis(300),
        close_expiry: Duration::from_secs(30),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let limiter = XudpSessionLimiter::new(1);
    let (mut client, task) = start_mux_with_limiter(config, limiter.clone());
    let mut buffer = Vec::new();

    write_frame(
        &mut client,
        new_spec(7, &destination, b"data", Some([0x33; GLOBAL_ID_LEN])),
    )
    .await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("global-id session must echo");
    assert_eq!(reply.payload, b"data");
    write_frame(&mut client, FrameSpec::new(7, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);

    let started = Instant::now();
    let result = timeout(TEST_TIMEOUT, task)
        .await
        .expect("retained global id kept the empty mux alive")
        .expect("mux handler panicked");
    assert!(result.is_ok(), "mux handler failed: {result:?}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "mux waited {:?} for close_expiry",
        started.elapsed()
    );
    let stats = limiter.stats();
    assert_eq!(
        (stats.used, stats.active, stats.retained, stats.unattributed),
        (1, 0, 1, 0),
        "the retained GlobalID socket must survive in the global pool: {stats:?}"
    );
}

#[tokio::test]
async fn slow_mux_does_not_starve_an_unrelated_reply() {
    let echo = spawn_ipv4_echo().await;
    let limiter = XudpSessionLimiter::default();
    let config = Arc::new(XudpConfig {
        max_datagram_size: 8192,
        max_queued_replies: 512,
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let mut stalled = Vec::new();
    for id in 0..10u16 {
        let socket = Arc::new(
            UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("stalled session socket"),
        );
        let address = socket.local_addr().expect("stalled address");
        let session = Arc::new(Session::new(
            id,
            None,
            Arc::clone(&socket),
            SocketFamily::V4,
            address,
            None,
        ));
        let (outbound, inbound) = mpsc::channel(config.max_queued_replies);
        let task = spawn_reply_task(
            Arc::clone(&session),
            outbound,
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(SessionTable::default())),
            Arc::clone(&config),
            limiter.clone(),
            ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        );
        stalled.push((session, task, inbound, address));
    }

    let sender = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("flood sender");
    let payload = vec![0x5a; 8192];
    for (_, _, _, address) in &stalled {
        for index in 0..1_200 {
            sender
                .send_to(&payload, *address)
                .await
                .expect("flood send");
            if index % 32 == 31 {
                sleep(Duration::from_millis(1)).await;
            }
        }
    }
    sleep(Duration::from_secs(2)).await;

    let (mut client, mux) = start_mux_with_limiter(Arc::clone(&config), limiter.clone());
    let mut buffer = Vec::new();
    let probe = vec![0x61; 8192];
    write_frame(
        &mut client,
        new_spec(7, &net_location(echo.address), &probe, None),
    )
    .await;
    let reply = timeout(
        Duration::from_millis(700),
        read_frame(&mut client, &mut buffer),
    )
    .await
    .expect("an unrelated mux was starved by the reply budget")
    .expect("unrelated reply failed");
    assert_eq!(reply.session_id, 7);
    assert_eq!(reply.payload, probe);
    assert!(
        limiter.metrics().snapshot().xudp_replies_dropped > 0,
        "the stalled muxes must have hit the per-stream budget"
    );

    finish(client, mux).await;
    for (session, task, inbound, _) in stalled {
        session.stop();
        let _ = timeout(TEST_TIMEOUT, task).await;
        drop(inbound);
    }
}

#[tokio::test]
async fn shutdown_releases_a_session_whose_reply_task_has_not_run() {
    // A spawned task is not polled until the current task yields. If the
    // mux closes in that window, `watch::Sender::send` would drop the stop
    // value and the reply task would keep the socket and global permit
    // forever. Use a one-slot limiter so a leaked permit is visible.
    let limiter = XudpSessionLimiter::new(1);
    // Retention expires almost immediately: the clean teardown parks the
    // socket, so expire it before checking the permit came back.
    let config = Arc::new(XudpConfig {
        close_expiry: Duration::from_millis(1),
        ..test_config().as_ref().clone()
    });
    let (mut client, task) = start_mux_with_limiter(config, limiter.clone());
    let destination = NetLocation {
        address: Address::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        port: 9,
    };

    // An empty New binds the socket but performs no send, so the handler
    // can reach EOF without yielding to the reply task.
    write_frame(&mut client, new_spec(1, &destination, b"", None)).await;
    drop(client);

    let result = timeout(TEST_TIMEOUT, task)
        .await
        .expect("mux handler did not finish")
        .expect("mux handler panicked");
    assert!(result.is_ok(), "mux handler failed: {result:?}");
    sleep(Duration::from_millis(20)).await;
    limiter.expire_global_retained(Instant::now());
    assert!(
        limiter.try_acquire().is_some(),
        "shutdown leaked the session's global permit"
    );
}

#[tokio::test]
async fn invalid_config_is_rejected_before_reading() {
    let (_client, server) = tokio::io::duplex(1024);
    let config = Arc::new(XudpConfig {
        max_sessions: 0,
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let result = handle_mux_stream(server, config, XudpSessionLimiter::default()).await;
    assert!(matches!(
        result,
        Err(MuxError::Config(XudpConfigError::MaxSessions))
    ));
}

#[tokio::test]
async fn new_keep_end_round_trip() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(1, &destination, b"hello", None)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("New must produce an echo reply");
    assert_eq!(reply.session_id, 1);
    assert_eq!(reply.status, SessionStatus::Keep);
    assert_eq!(reply.option, FrameOption::DATA);
    assert_eq!(reply.network, Some(TargetNetwork::Udp));
    assert_eq!(reply.destination, Some(destination.clone()));
    assert_eq!(reply.payload, b"hello");

    // Xray omits the address on later frames; the session remembers it.
    write_frame(&mut client, keep_spec(1, None, b"more")).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("Keep must produce an echo reply");
    assert_eq!(reply.session_id, 1);
    assert_eq!(reply.status, SessionStatus::Keep);
    assert_eq!(reply.destination, Some(destination));
    assert_eq!(reply.payload, b"more");

    write_frame(
        &mut client,
        FrameSpec {
            option: FrameOption::DATA,
            ..FrameSpec::new(1, SessionStatus::End)
        },
    )
    .await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.session_id, 1);
    assert_eq!(end.status, SessionStatus::End);
    assert!(!end.option.has_error());

    finish(client, task).await;
}

#[tokio::test]
async fn global_session_limit_rejects_new() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let limiter = XudpSessionLimiter::new(2);
    let (mut first, first_task) = start_mux_with_limiter(test_config(), limiter.clone());
    let (mut second, second_task) = start_mux_with_limiter(test_config(), limiter.clone());
    let (mut third, third_task) = start_mux_with_limiter(test_config(), limiter);
    let mut buffer = Vec::new();

    write_frame(&mut first, new_spec(1, &destination, b"first", None)).await;
    let reply = read_frame(&mut first, &mut buffer)
        .await
        .expect("the first session must be admitted");
    assert_eq!(reply.payload, b"first");

    write_frame(&mut second, new_spec(2, &destination, b"second", None)).await;
    let reply = read_frame(&mut second, &mut buffer)
        .await
        .expect("the second stream must be admitted");
    assert_eq!(reply.payload, b"second");

    write_frame(&mut third, new_spec(3, &destination, b"third", None)).await;
    let end = read_frame(&mut third, &mut buffer)
        .await
        .expect("the globally rejected New must receive End");
    assert_eq!(end.session_id, 3);
    assert_eq!(end.status, SessionStatus::End);
    assert!(end.option.has_error());

    finish(first, first_task).await;
    finish(second, second_task).await;
    finish(third, third_task).await;
}

#[tokio::test]
async fn burst_of_short_muxes_releases_every_global_permit() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let limiter = XudpSessionLimiter::new(64);
    // Retention expires almost immediately: a clean mux EOF otherwise
    // parks each socket (and its permit) in the global pool for reattach.
    let config = Arc::new(XudpConfig {
        close_expiry: Duration::from_millis(1),
        ..test_config().as_ref().clone()
    });

    for _ in 0..16 {
        let (mut client, task) = start_mux_with_limiter(config.clone(), limiter.clone());
        let mut buffer = Vec::new();
        write_frame(&mut client, new_spec(1, &destination, b"q", None)).await;
        let reply = read_frame(&mut client, &mut buffer)
            .await
            .expect("short mux must echo");
        assert_eq!(reply.payload, b"q");
        // No End frame: teardown must release the session and its permit.
        finish(client, task).await;
    }

    // Expire the retained sockets the clean EOFs parked, then nothing may
    // be left accounting against the global limit.
    limiter.expire_global_retained(Instant::now() + Duration::from_secs(1));
    let stats = limiter.stats();
    assert_eq!(
        (stats.used, stats.active, stats.retained, stats.unattributed),
        (0, 0, 0, 0)
    );
    assert_eq!(stats.available, 64);
    let metrics = limiter.metrics().snapshot();
    assert_eq!(metrics.xudp_admitted_fresh, 16);
    assert_eq!(metrics.xudp_closed_mux, 16);
    assert_eq!(metrics.xudp_rejected_global, 0);
}

#[tokio::test]
async fn one_stream_cannot_take_all_global_sessions() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let limiter = XudpSessionLimiter::new(4);
    let (mut first, first_task) = start_mux_with_limiter(test_config(), limiter.clone());
    let (mut second, second_task) = start_mux_with_limiter(test_config(), limiter);
    let mut buffer = Vec::new();

    for id in 1..=2 {
        write_frame(&mut first, new_spec(id, &destination, b"first", None)).await;
        let reply = read_frame(&mut first, &mut buffer)
            .await
            .expect("first stream must admit half the global slots");
        assert_eq!(reply.session_id, id);
    }
    write_frame(&mut first, new_spec(3, &destination, b"reject", None)).await;
    let end = read_frame(&mut first, &mut buffer)
        .await
        .expect("fair-share rejection must receive End");
    assert_eq!(end.session_id, 3);
    assert_eq!(end.status, SessionStatus::End);
    assert!(end.option.has_error());

    write_frame(&mut second, new_spec(4, &destination, b"second", None)).await;
    let reply = read_frame(&mut second, &mut buffer)
        .await
        .expect("the other stream must still be admitted");
    assert_eq!(reply.session_id, 4);
    assert_eq!(reply.payload, b"second");

    finish(first, first_task).await;
    finish(second, second_task).await;
}

#[tokio::test]
async fn global_id_migrates_to_a_new_session_id() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let config = Arc::new(XudpConfig {
        session_idle_timeout: Duration::from_secs(30),
        close_expiry: Duration::from_secs(30),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let limiter = XudpSessionLimiter::new(4);
    let (mut client, task) = start_mux_with_limiter(config, limiter.clone());
    let mut buffer = Vec::new();
    let global_id = Some([0x55; GLOBAL_ID_LEN]);

    write_frame(&mut client, new_spec(1, &destination, b"first", global_id)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("first session must echo");
    assert_eq!(reply.payload, b"first");

    write_frame(&mut client, new_spec(2, &destination, b"second", global_id)).await;
    let old_end = read_frame(&mut client, &mut buffer)
        .await
        .expect("migrated session must receive End");
    assert_eq!(old_end.session_id, 1);
    assert_eq!(old_end.status, SessionStatus::End);
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("new session must echo");
    assert_eq!(reply.session_id, 2);
    assert_eq!(reply.payload, b"second");
    assert_eq!(
        limiter.metrics().snapshot().xudp_closed_replaced,
        1,
        "migration must count the replaced client session separately from End"
    );
    assert_eq!(limiter.metrics().snapshot().xudp_closed_end, 0);

    write_frame(&mut client, keep_spec(1, None, b"stale")).await;
    let stale_end = read_frame(&mut client, &mut buffer)
        .await
        .expect("old session id must be gone");
    assert_eq!(stale_end.session_id, 1);
    assert_eq!(stale_end.status, SessionStatus::End);

    write_frame(&mut client, keep_spec(2, None, b"still")).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("migrated session must still echo");
    assert_eq!(reply.session_id, 2);
    assert_eq!(reply.payload, b"still");

    write_frame(&mut client, FrameSpec::new(2, SessionStatus::End)).await;
    let _ = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(limiter.metrics().snapshot().xudp_closed_end, 1);
    assert_eq!(limiter.metrics().snapshot().xudp_closed_replaced, 1);
    finish(client, task).await;
}

#[tokio::test]
async fn global_limit_evicts_retained_socket_from_another_stream() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let config = Arc::new(XudpConfig {
        max_sessions: 2,
        session_idle_timeout: Duration::from_secs(30),
        close_expiry: Duration::from_secs(30),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let limiter = XudpSessionLimiter::new(1);
    let (mut first, first_task) = start_mux_with_limiter(Arc::clone(&config), limiter.clone());
    let (mut second, second_task) = start_mux_with_limiter(config, limiter);
    let mut buffer = Vec::new();

    write_frame(
        &mut first,
        new_spec(1, &destination, b"retained", Some([0x44; GLOBAL_ID_LEN])),
    )
    .await;
    let reply = read_frame(&mut first, &mut buffer)
        .await
        .expect("first session must echo");
    assert_eq!(reply.payload, b"retained");

    write_frame(&mut first, FrameSpec::new(1, SessionStatus::End)).await;
    let end = read_frame(&mut first, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);

    // The first stream's clean GlobalID close retains its socket and holds
    // the only global permit. A new session in another stream must evict
    // that optional state instead of failing the live flow.
    write_frame(&mut second, new_spec(2, &destination, b"fresh", None)).await;
    let reply = read_frame(&mut second, &mut buffer)
        .await
        .expect("a retained socket must not reject a live session");
    assert_eq!(reply.session_id, 2);
    assert_eq!(reply.payload, b"fresh");

    write_frame(&mut second, FrameSpec::new(2, SessionStatus::End)).await;
    let _ = read_frame(&mut second, &mut buffer)
        .await
        .expect("End must be acknowledged");

    finish(first, first_task).await;
    finish(second, second_task).await;
}

#[tokio::test]
async fn global_limit_does_not_evict_an_active_session_in_another_stream() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let config = Arc::new(XudpConfig {
        max_sessions: 2,
        session_idle_timeout: Duration::from_secs(30),
        close_expiry: Duration::from_secs(30),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let limiter = XudpSessionLimiter::new(1);
    let (mut first, first_task) = start_mux_with_limiter(Arc::clone(&config), limiter.clone());
    let (mut second, second_task) = start_mux_with_limiter(config, limiter);
    let mut buffer = Vec::new();

    write_frame(&mut first, new_spec(1, &destination, b"active", None)).await;
    let reply = read_frame(&mut first, &mut buffer)
        .await
        .expect("first session must echo");
    assert_eq!(reply.payload, b"active");

    write_frame(&mut second, new_spec(2, &destination, b"rejected", None)).await;
    let end = read_frame(&mut second, &mut buffer)
        .await
        .expect("the rejected New must receive End");
    assert_eq!(end.session_id, 2);
    assert_eq!(end.status, SessionStatus::End);
    assert!(end.option.has_error());

    // The active session in the first stream still owns the permit.
    write_frame(&mut first, keep_spec(1, None, b"still")).await;
    let reply = read_frame(&mut first, &mut buffer)
        .await
        .expect("active session must survive global pressure");
    assert_eq!(reply.payload, b"still");

    write_frame(&mut first, FrameSpec::new(1, SessionStatus::End)).await;
    let _ = read_frame(&mut first, &mut buffer)
        .await
        .expect("End must be acknowledged");

    finish(first, first_task).await;
    finish(second, second_task).await;
}

#[tokio::test]
async fn sweep_with_a_full_queue_does_not_stall_the_mux() {
    let config = Arc::new(XudpConfig {
        max_sessions: 16,
        session_idle_timeout: Duration::from_millis(30),
        close_expiry: Duration::from_secs(1),
        max_queued_replies: 1,
        io_timeout: Duration::from_millis(200),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let limiter = XudpSessionLimiter::new(16);
    let table = Arc::new(Mutex::new(SessionTable::default()));
    let (outbound, _inbound) = mpsc::channel(1);
    let state = MuxState {
        config: Arc::clone(&config),
        table: Arc::clone(&table),
        outbound: outbound.clone(),
        queued: Arc::new(AtomicUsize::new(0)),
        stream_reply_budget: ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        limiter: limiter.clone(),
        send_tx: test_send_sender(),
    };
    outbound
        .try_send(QueuedFrame::new(vec![0], None, None))
        .expect("fill the only queue slot");

    for id in 0..10 {
        insert_test_session(&state, id).await;
    }
    sleep(Duration::from_millis(60)).await;

    let started = Instant::now();
    state.sweep().await.expect("full queue must not fail sweep");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "ten idle closes must not each wait for the End deadline"
    );
    assert_eq!(
        table.lock().expect("test session table").active_len(),
        0,
        "sweep must remove every expired session"
    );
    assert_eq!(
        limiter.metrics().snapshot().xudp_end_dropped,
        10,
        "each idle End should be dropped and counted"
    );
    timeout(TEST_TIMEOUT, async {
        loop {
            let Some(first) = limiter.try_acquire() else {
                sleep(Duration::from_millis(10)).await;
                continue;
            };
            if let Some(second) = limiter.try_acquire() {
                drop((first, second));
                break;
            }
            drop(first);
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("sweep leaked global session permits");
}

#[tokio::test]
async fn new_domain_destination() {
    let v4 = spawn_ipv4_echo().await;
    let port = v4.address.port();
    // A dual-stack localhost fixture: whichever family the resolver picks
    // first echoes on the same port and payload.
    let _v6 = try_spawn_echo(SocketAddr::from((Ipv6Addr::LOCALHOST, port))).await;

    let destination = NetLocation {
        address: Address::Domain("localhost".to_owned()),
        port,
    };
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(2, &destination, b"domain", None)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("domain destination must echo");
    assert_eq!(reply.session_id, 2);
    assert_eq!(reply.status, SessionStatus::Keep);
    assert_eq!(reply.payload, b"domain");
    assert_eq!(reply.network, Some(TargetNetwork::Udp));
    let source = reply.destination.expect("reply source");
    assert_eq!(source.port, port);
    assert!(
        source.address == Address::Ipv4(Ipv4Addr::LOCALHOST)
            || source.address == Address::Ipv6(Ipv6Addr::LOCALHOST)
    );

    write_frame(&mut client, FrameSpec::new(2, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);

    finish(client, task).await;
}

#[tokio::test]
async fn new_failures_are_counted_and_account_for_every_new_frame() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let limiter = XudpSessionLimiter::default();
    let metrics = limiter.metrics();
    let (mut client, task) = start_mux_with_limiter(test_config(), limiter);
    let mut buffer = Vec::new();

    // A non-UDP target and a zero port both fail before a session exists.
    write_frame(
        &mut client,
        FrameSpec {
            network: Some(TargetNetwork::Tcp),
            global_id: None,
            ..new_spec(1, &destination, b"tcp", None)
        },
    )
    .await;
    let zero_port = NetLocation {
        address: destination.address.clone(),
        port: 0,
    };
    write_frame(&mut client, new_spec(2, &zero_port, b"zero", None)).await;
    for _ in 0..2 {
        let end = read_frame(&mut client, &mut buffer)
            .await
            .expect("a rejected New gets an error End");
        assert_eq!(end.status, SessionStatus::End);
        assert!(end.option.has_error());
    }

    write_frame(&mut client, new_spec(3, &destination, b"ok", None)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("the usable New still opens a session");
    assert_eq!(reply.payload, b"ok");

    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.xudp_new_frames, 3);
    assert_eq!(snapshot.xudp_new_failed, 2);
    assert_eq!(snapshot.xudp_admitted_fresh, 1);
    let accounted = snapshot.xudp_admitted_fresh
        + snapshot.xudp_admitted_reattach
        + snapshot.xudp_rejected_per_stream
        + snapshot.xudp_rejected_global
        + snapshot.xudp_new_failed;
    assert_eq!(
        accounted, snapshot.xudp_new_frames,
        "every counted New frame must have exactly one outcome"
    );

    write_frame(&mut client, FrameSpec::new(3, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    finish(client, task).await;
}

#[tokio::test]
async fn a_failed_domain_lookup_counts_the_new_frame() {
    // The lookup owner never reaches `handle_new`, so the New counters must
    // move in the lookup-error path instead. `slow.test` is the failing
    // fixture domain.
    let limiter = XudpSessionLimiter::default();
    let metrics = limiter.metrics();
    let (mut client, task) = start_mux_with_limiter(test_config(), limiter);
    let mut buffer = Vec::new();
    let destination = NetLocation {
        address: Address::Domain("slow.test".to_owned()),
        port: 53,
    };

    write_frame(&mut client, new_spec(1, &destination, b"x", None)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("a failed lookup rejects the New");
    assert_eq!(end.status, SessionStatus::End);
    assert!(end.option.has_error());

    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.xudp_new_frames, 1);
    assert_eq!(snapshot.xudp_new_failed, 1);
    assert_eq!(snapshot.xudp_admitted_fresh, 0);
    finish(client, task).await;
}

#[tokio::test]
async fn non_global_destinations_are_rejected_by_default() {
    let limiter = XudpSessionLimiter::default();
    let metrics = limiter.metrics();
    let config = Arc::new(XudpConfig {
        session_idle_timeout: Duration::from_secs(30),
        close_expiry: Duration::from_secs(5),
        io_timeout: Duration::from_secs(2),
        ..XudpConfig::new()
    });
    assert!(!config.allow_private_egress);
    let (mut client, task) = start_mux_with_limiter(config, limiter);
    let mut buffer = Vec::new();
    let targets = [
        NetLocation {
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: 53,
        },
        NetLocation {
            address: Address::Ipv4(Ipv4Addr::new(100, 100, 100, 200)),
            port: 53,
        },
        NetLocation {
            address: Address::Ipv4(Ipv4Addr::new(224, 0, 0, 1)),
            port: 53,
        },
        NetLocation {
            address: Address::Ipv4(Ipv4Addr::BROADCAST),
            port: 53,
        },
        NetLocation {
            address: Address::Ipv6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            port: 53,
        },
        NetLocation {
            address: Address::Ipv6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001)),
            port: 53,
        },
        NetLocation {
            address: Address::Domain("localhost".to_owned()),
            port: 53,
        },
    ];
    for (index, destination) in targets.iter().enumerate() {
        let id = u16::try_from(index + 1).expect("test id fits in u16");
        write_frame(&mut client, new_spec(id, destination, b"x", None)).await;
        let end = read_frame(&mut client, &mut buffer)
            .await
            .expect("a non-global destination must be rejected");
        assert_eq!(end.session_id, id);
        assert_eq!(end.status, SessionStatus::End);
        assert!(
            end.option.has_error(),
            "{destination:?} must be rejected with an error End"
        );
    }
    let snapshot = metrics.snapshot();
    assert_eq!(
        snapshot.xudp_new_frames,
        u64::try_from(targets.len()).expect("target count fits in u64")
    );
    assert_eq!(snapshot.xudp_new_failed, snapshot.xudp_new_frames);
    assert_eq!(snapshot.xudp_admitted_fresh, 0);
    assert_eq!(snapshot.xudp_admitted_reattach, 0);
    finish(client, task).await;
}

#[tokio::test]
async fn a_full_pending_resolution_table_is_counted() {
    let echo = spawn_ipv4_echo().await;
    let unresolved = NetLocation {
        address: Address::Domain("slow.test".to_owned()),
        port: echo.address.port(),
    };
    let limiter = XudpSessionLimiter::default();
    let metrics = limiter.metrics();
    let (mut client, task) = start_mux_with_limiter(test_config(), limiter);
    let mut buffer = Vec::new();

    // One pending entry per stream id fills the table; the next id cannot
    // be admitted and must be counted instead of only logged.
    let overflow = u16::try_from(super::MAX_PENDING_RESOLUTIONS).expect("fits in u16");
    for id in 0..=overflow {
        write_frame(&mut client, new_spec(id, &unresolved, b"x", None)).await;
    }
    for _ in 0..=overflow {
        let end = read_frame(&mut client, &mut buffer)
            .await
            .expect("each rejection gets an End");
        assert_eq!(end.status, SessionStatus::End);
        assert!(end.option.has_error());
    }
    assert_eq!(metrics.snapshot().xudp_resolution_rejected, 1);
    finish(client, task).await;
}

#[tokio::test]
async fn a_frame_the_byte_budget_rejects_is_counted() {
    let unresolved = NetLocation {
        address: Address::Domain("slow.test".to_owned()),
        port: 53,
    };
    let limiter = XudpSessionLimiter::default();
    let metrics = limiter.metrics();
    // Hold the whole resolution budget, so the pending reservation for the
    // first New cannot succeed. The permit lives until the check ends.
    let budget = limiter
        .try_reserve_resolution(DEFAULT_RESOLUTION_QUEUE_BUDGET)
        .expect("the whole resolution budget must be reservable");
    let (mut client, task) = start_mux_with_limiter(test_config(), limiter);
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(1, &unresolved, b"x", None)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("a byte-budget rejection must answer with an End");
    assert_eq!(end.status, SessionStatus::End);
    assert!(end.option.has_error());
    assert_eq!(metrics.snapshot().xudp_resolution_rejected, 1);

    drop(budget);
    finish(client, task).await;
}

#[tokio::test]
async fn coalesced_waiters_keep_their_arrival_order() {
    let mut resolutions = ResolutionState::new(XudpSessionLimiter::default(), false);
    let destination = NetLocation {
        address: Address::Domain("example.com".to_owned()),
        port: 53,
    };
    let frame = OwnedFrame {
        session_id: 0,
        status: SessionStatus::New,
        option: FrameOption::DATA,
        network: Some(TargetNetwork::Udp),
        destination: Some(destination.clone()),
        global_id: Some([0xab; GLOBAL_ID_LEN]),
        payload: b"x".to_vec(),
    };
    let make_frames = |resolutions: &ResolutionState| {
        VecDeque::from([
            PendingFrame::new(&frame.as_borrowed(), &resolutions.limiter)
                .expect("test frame fits the pending budget"),
        ])
    };
    assert!(
        resolutions
            .start(2, destination.clone(), None, make_frames(&resolutions))
            .is_ok()
    );
    assert!(
        resolutions
            .start(1, destination.clone(), None, make_frames(&resolutions))
            .is_ok()
    );
    let key = ResolutionState::lookup_key(&destination, None).expect("domain key");
    let generation = resolutions.inflight[&key];
    let waiters = resolutions.take_waiters(&key, generation);
    let order: Vec<u16> = waiters.iter().map(|(id, _)| *id).collect();
    assert_eq!(order, vec![2, 1], "waiters must run in arrival order");

    // A New queued behind its own lookup supersedes the owner without
    // changing the entry's arrival slot. The replacement must still run
    // before sessions 1 and 2, which join the lookup later.
    assert!(
        resolutions
            .start(3, destination.clone(), None, make_frames(&resolutions))
            .is_ok()
    );
    assert!(resolutions.push_frame(3, &frame.as_borrowed()).is_ok());
    assert!(
        resolutions
            .start(1, destination.clone(), None, make_frames(&resolutions))
            .is_ok()
    );
    assert!(
        resolutions
            .start(2, destination.clone(), None, make_frames(&resolutions))
            .is_ok()
    );
    let waiters = resolutions.take_waiters(&key, generation);
    let order: Vec<u16> = waiters.iter().map(|(id, _)| *id).collect();
    let seqs: Vec<u64> = waiters.iter().map(|(_, pending)| pending.seq).collect();
    assert_eq!(
        order,
        vec![3, 1, 2],
        "a superseded owner must keep its arrival slot"
    );
    assert!(
        seqs.windows(2).all(|pair| pair[0] < pair[1]),
        "waiters must be returned in arrival order, got {seqs:?}"
    );
}

#[tokio::test]
async fn coalesced_waiters_apply_in_order_when_the_first_is_superseded() {
    let echo = spawn_ipv4_echo().await;
    let destination = NetLocation {
        address: Address::Domain("slow-ok-cached.coalesced.test".to_owned()),
        port: echo.address.port(),
    };
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();
    let before = test_resolve_calls();

    // Session 3 owns the lookup and a replacement New for the same id is
    // queued behind it, so that owner is superseded. Sessions 1 and 2 then
    // join the same lookup after the supersession. The replacement must
    // still run in the owner's arrival slot, before the later sessions,
    // even though their ids sort first.
    write_frame(&mut client, new_spec(3, &destination, b"owner", None)).await;
    write_frame(&mut client, new_spec(3, &destination, b"replacement", None)).await;
    write_frame(&mut client, new_spec(1, &destination, b"second", None)).await;
    write_frame(&mut client, new_spec(2, &destination, b"third", None)).await;

    let mut served = Vec::new();
    for _ in 0..3 {
        let reply = read_frame(&mut client, &mut buffer)
            .await
            .expect("every waiter must be served");
        served.push((reply.session_id, reply.payload));
    }
    assert_eq!(
        test_resolve_calls() - before,
        1,
        "the four queued frames must share a single lookup"
    );
    // Each session has its own reply task, so the order of these three
    // replies on the mux stream is a scheduling race. Dispatch order is
    // pinned by the unit test above; here the per-session mapping is what
    // matters.
    served.sort_unstable_by_key(|(id, _)| *id);
    assert_eq!(
        served,
        vec![
            (1, b"second".to_vec()),
            (2, b"third".to_vec()),
            (3, b"replacement".to_vec()),
        ],
        "a superseded owner must not run and every waiter must keep its own payload"
    );

    for id in 1..=3 {
        write_frame(&mut client, FrameSpec::new(id, SessionStatus::End)).await;
    }
    for _ in 0..3 {
        let end = read_frame(&mut client, &mut buffer)
            .await
            .expect("End must be acknowledged");
        assert_eq!(end.status, SessionStatus::End);
    }
    finish(client, task).await;
}

#[tokio::test]
async fn concurrent_sessions_share_one_domain_lookup() {
    let echo = spawn_ipv4_echo().await;
    let destination = NetLocation {
        address: Address::Domain("slow-ok.test".to_owned()),
        port: echo.address.port(),
    };
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();
    let before = test_resolve_calls();

    // Two sessions ask for the same uncached domain. One resolver job must
    // answer both instead of starting a second lookup.
    write_frame(&mut client, new_spec(1, &destination, b"one", None)).await;
    write_frame(&mut client, new_spec(2, &destination, b"two", None)).await;

    let mut echoes = Vec::new();
    for _ in 0..2 {
        let frame = read_frame(&mut client, &mut buffer)
            .await
            .expect("both sessions must be served by the shared lookup");
        echoes.push((frame.session_id, frame.payload));
    }
    echoes.sort();
    assert_eq!(
        echoes,
        vec![(1, b"one".to_vec()), (2, b"two".to_vec())],
        "each session must receive its own datagram"
    );
    assert_eq!(
        test_resolve_calls() - before,
        1,
        "concurrent sessions for one domain must share a single lookup"
    );

    write_frame(&mut client, FrameSpec::new(1, SessionStatus::End)).await;
    write_frame(&mut client, FrameSpec::new(2, SessionStatus::End)).await;
    for _ in 0..2 {
        let end = read_frame(&mut client, &mut buffer)
            .await
            .expect("End must be acknowledged");
        assert_eq!(end.status, SessionStatus::End);
    }
    finish(client, task).await;
}

#[tokio::test]
async fn a_superseded_lookup_still_populates_the_cache() {
    let echo = spawn_ipv4_echo().await;
    let port = echo.address.port();
    let cached = NetLocation {
        address: Address::Domain("slow-ok-cached.superseded.test".to_owned()),
        port,
    };
    let superseding = NetLocation {
        address: Address::Domain("slow.test".to_owned()),
        port,
    };
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();
    let before = test_resolve_calls();
    let global_id = [0x11; GLOBAL_ID_LEN];

    // The first New owns a lookup that a later New for the same GlobalID
    // cancels before it completes.
    write_frame(&mut client, new_spec(1, &cached, b"first", Some(global_id))).await;
    write_frame(
        &mut client,
        new_spec(1, &superseding, b"second", Some(global_id)),
    )
    .await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("the failed replacement must be rejected");
    assert_eq!(end.status, SessionStatus::End);

    // The cancelled lookup's result is still valid: the next New for that
    // domain must use it instead of starting the lookup again.
    write_frame(&mut client, new_spec(1, &cached, b"after", None)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("a cached destination must not wait for a new lookup");
    assert_eq!(reply.payload, b"after");
    assert_eq!(
        test_resolve_calls() - before,
        2,
        "the cancelled lookup must still cache its result"
    );

    write_frame(&mut client, FrameSpec::new(1, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    finish(client, task).await;
}

#[tokio::test]
async fn resolution_cache_is_keyed_by_the_lookup_family() {
    let destination = NetLocation {
        address: Address::Domain("family-cache-test.invalid".to_owned()),
        port: 9,
    };
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 9));

    // A unified cache entry holding only IPv6 must answer V6 lookups and not
    // return an IPv6 address for an IPv4-constrained lookup.
    crate::dns::insert_cached_for_test(
        "family-cache-test.invalid",
        vec![std::net::IpAddr::V6(Ipv6Addr::LOCALHOST)],
    );
    assert_eq!(
        super::resolve_cached_destination(&destination, Some(SocketFamily::V6), true),
        Some(v6)
    );
    assert_eq!(
        super::resolve_cached_destination(&destination, Some(SocketFamily::V4), true),
        None
    );
    assert_eq!(
        super::resolve_cached_destination(&destination, Some(SocketFamily::V6), false),
        None,
        "a non-global cached address must be rejected by the default egress policy"
    );

    // Once both families are cached, unconstrained prefers IPv4 while V6
    // selects IPv6 from the same unified entry.
    crate::dns::insert_cached_for_test(
        "family-cache-test.invalid",
        vec![
            std::net::IpAddr::V6(Ipv6Addr::LOCALHOST),
            std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
        ],
    );
    assert_eq!(
        super::resolve_cached_destination(&destination, None, true),
        Some(v4)
    );
    assert_eq!(
        super::resolve_cached_destination(&destination, Some(SocketFamily::V6), true),
        Some(v6)
    );
    assert_eq!(
        super::resolve_cached_destination(&destination, None, false),
        None
    );
}

#[tokio::test]
async fn domain_new_and_keep_are_applied_in_order() {
    let echo = spawn_ipv4_echo().await;
    let port = echo.address.port();
    let destination = NetLocation {
        address: Address::Domain("localhost".to_owned()),
        port,
    };
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(9, &destination, b"first", None)).await;
    write_frame(&mut client, keep_spec(9, None, b"second")).await;
    let first = read_frame(&mut client, &mut buffer)
        .await
        .expect("New must echo after domain resolution");
    let second = read_frame(&mut client, &mut buffer)
        .await
        .expect("Keep must echo after the same resolution");
    assert_eq!(first.payload, b"first");
    assert_eq!(second.payload, b"second");
    assert_eq!(first.session_id, 9);
    assert_eq!(second.session_id, 9);

    write_frame(&mut client, FrameSpec::new(9, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    finish(client, task).await;
}

#[tokio::test]
async fn slow_domain_does_not_block_an_unrelated_session() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let slow = NetLocation {
        address: Address::Domain("slow.test".to_owned()),
        port: echo.address.port(),
    };
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(1, &destination, b"seed", None)).await;
    let seed = read_frame(&mut client, &mut buffer)
        .await
        .expect("seed echo");
    assert_eq!(seed.payload, b"seed");

    let started = Instant::now();
    write_frame(&mut client, new_spec(2, &slow, b"slow", None)).await;
    write_frame(&mut client, keep_spec(1, None, b"probe")).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("unrelated Keep must not wait for the slow domain");
    assert_eq!(reply.session_id, 1);
    assert_eq!(reply.payload, b"probe");
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "slow domain blocked an unrelated session for {:?}",
        started.elapsed()
    );

    write_frame(&mut client, FrameSpec::new(1, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    finish(client, task).await;
}

#[tokio::test]
async fn failed_domain_new_does_not_drop_later_frames() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let bad = NetLocation {
        address: Address::Domain("slow.test".to_owned()),
        port: echo.address.port(),
    };
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(1, &destination, b"seed", None)).await;
    let seed = read_frame(&mut client, &mut buffer)
        .await
        .expect("seed echo");
    assert_eq!(seed.payload, b"seed");

    // A New to an unresolvable domain is rejected on its own session; the
    // unrelated live session keeps working afterwards.
    write_frame(&mut client, new_spec(2, &bad, b"bad", None)).await;
    let rejected = read_frame(&mut client, &mut buffer)
        .await
        .expect("failed domain New must be answered");
    assert_eq!(rejected.session_id, 2);
    assert_eq!(rejected.status, SessionStatus::End);
    assert!(rejected.option.has_error());

    write_frame(&mut client, keep_spec(1, None, b"after")).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("later Keep must survive a failed domain lookup");
    assert_eq!(reply.session_id, 1);
    assert_eq!(reply.payload, b"after");

    write_frame(&mut client, FrameSpec::new(1, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    finish(client, task).await;
}

#[tokio::test]
async fn replacement_new_supersedes_a_pending_domain_new() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let bad = NetLocation {
        address: Address::Domain("slow.test".to_owned()),
        port: echo.address.port(),
    };
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(1, &bad, b"bad", None)).await;
    write_frame(&mut client, new_spec(1, &destination, b"good", None)).await;
    // The replacement owns the id now: the superseded lookup must not
    // create a session, reject it, or end the id.
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("replacement New must be processed");
    assert_eq!(reply.session_id, 1);
    assert_eq!(reply.status, SessionStatus::Keep);
    assert_eq!(reply.payload, b"good");

    // Let the superseded lookup settle, then check that it left the
    // replacement alone.
    sleep(Duration::from_millis(650)).await;
    write_frame(&mut client, keep_spec(1, None, b"alive")).await;
    let alive = read_frame(&mut client, &mut buffer)
        .await
        .expect("replacement session must still echo");
    assert_eq!(alive.session_id, 1);
    assert_eq!(alive.payload, b"alive");

    // A stale End would be written before the acknowledgement of this one.
    write_frame(&mut client, FrameSpec::new(1, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    assert!(
        !end.option.has_error(),
        "the superseded lookup must not end the replacement"
    );
    finish(client, task).await;
}

#[tokio::test]
async fn rejected_replacement_new_does_not_supersede_a_pending_new() {
    let echo = spawn_ipv4_echo().await;
    let slow = NetLocation {
        address: Address::Domain("slow-ok.test".to_owned()),
        port: echo.address.port(),
    };
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(1, &slow, b"owner", None)).await;
    // A later New that `acceptable_new` rejects must not supersede the
    // accepted lookup: it has no session to take over and is rejected on
    // its own when its turn in the queue arrives.
    write_frame(
        &mut client,
        FrameSpec {
            network: Some(TargetNetwork::Tcp),
            global_id: None,
            ..new_spec(1, &slow, b"reject", None)
        },
    )
    .await;
    // The queued suffix still belongs to the accepted owner and must run
    // after it.
    write_frame(&mut client, keep_spec(1, None, b"after")).await;

    let mut echoes = Vec::new();
    for _ in 0..2 {
        let frame = read_frame(&mut client, &mut buffer)
            .await
            .expect("owner and suffix replies");
        assert_eq!(frame.session_id, 1);
        assert_eq!(
            frame.status,
            SessionStatus::Keep,
            "a rejected replacement must not end the live owner"
        );
        echoes.push(frame.payload);
    }
    assert_eq!(
        echoes,
        vec![b"owner".to_vec(), b"after".to_vec()],
        "the accepted UDP New and its queued suffix must run"
    );

    write_frame(&mut client, FrameSpec::new(1, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    assert!(!end.option.has_error(), "the session ended cleanly");
    finish(client, task).await;
}

#[tokio::test]
async fn port_zero_replacement_new_does_not_supersede_a_pending_new() {
    let echo = spawn_ipv4_echo().await;
    let slow = NetLocation {
        address: Address::Domain("slow-ok.test".to_owned()),
        port: echo.address.port(),
    };
    let zero_port = NetLocation {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: 0,
    };
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(1, &slow, b"owner", None)).await;
    // Port 0 is never an acceptable XUDP destination, so this New must not
    // supersede the pending owner (same rule as the TCP-network variant).
    write_frame(&mut client, new_spec(1, &zero_port, b"reject", None)).await;
    write_frame(&mut client, keep_spec(1, None, b"after")).await;

    let mut echoes = Vec::new();
    for _ in 0..2 {
        let frame = read_frame(&mut client, &mut buffer)
            .await
            .expect("owner and suffix replies");
        assert_eq!(frame.session_id, 1);
        assert_eq!(
            frame.status,
            SessionStatus::Keep,
            "a port-0 replacement must not end the live owner"
        );
        echoes.push(frame.payload);
    }
    assert_eq!(
        echoes,
        vec![b"owner".to_vec(), b"after".to_vec()],
        "the accepted UDP New and its queued suffix must run"
    );

    write_frame(&mut client, FrameSpec::new(1, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    assert!(!end.option.has_error(), "the session ended cleanly");
    finish(client, task).await;
}

#[tokio::test]
async fn port_zero_new_with_same_global_id_does_not_cancel_a_pending_new() {
    let echo = spawn_ipv4_echo().await;
    let slow = NetLocation {
        address: Address::Domain("slow-ok.test".to_owned()),
        port: echo.address.port(),
    };
    let zero_port = NetLocation {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: 0,
    };
    let global_id = [21_u8; GLOBAL_ID_LEN];
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(1, &slow, b"owner", Some(global_id))).await;
    // Same GlobalID, but port 0 can never be accepted, so it must not cancel
    // the pending owner lookup.
    write_frame(
        &mut client,
        new_spec(2, &zero_port, b"reject", Some(global_id)),
    )
    .await;
    write_frame(&mut client, keep_spec(1, None, b"after")).await;

    // The port-0 New for id 2 is rejected at once, so its error End can
    // arrive before the pending owner's echoes. Collect by session id.
    let mut echoes = Vec::new();
    for _ in 0..6 {
        if echoes.len() == 2 {
            break;
        }
        let frame = read_frame(&mut client, &mut buffer)
            .await
            .expect("owner and suffix replies");
        if frame.session_id == 1 && frame.status == SessionStatus::Keep {
            echoes.push(frame.payload);
        }
    }
    assert_eq!(
        echoes,
        vec![b"owner".to_vec(), b"after".to_vec()],
        "the accepted UDP New and its queued suffix must run"
    );

    write_frame(&mut client, FrameSpec::new(1, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.session_id, 1);
    assert_eq!(end.status, SessionStatus::End);
    assert!(!end.option.has_error(), "the session ended cleanly");
    finish(client, task).await;
}

#[tokio::test]
async fn replacement_new_does_not_inherit_pending_work() {
    check_queued_replacements(1).await;
}

#[tokio::test]
async fn multiple_queued_replacements_do_not_end_the_final_attachment() {
    check_queued_replacements(3).await;
}

async fn check_queued_replacements(replacements: usize) {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let slow = NetLocation {
        address: Address::Domain("slow-ok.test".to_owned()),
        port: echo.address.port(),
    };
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(1, &slow, b"old", None)).await;
    // Queued behind the lookup: work of the superseded attachment and a
    // replacement New without a GlobalID. A client treats an `End` on the
    // id as terminal, so none of this may answer with one.
    write_frame(&mut client, keep_spec(1, None, b"stale")).await;
    write_frame(
        &mut client,
        FrameSpec {
            network: Some(TargetNetwork::Tcp),
            global_id: None,
            ..new_spec(1, &destination, b"reject", None)
        },
    )
    .await;
    for _ in 1..replacements {
        write_frame(
            &mut client,
            new_spec(1, &destination, b"intermediate", None),
        )
        .await;
        write_frame(&mut client, keep_spec(1, None, b"intermediate-keep")).await;
        write_frame(&mut client, FrameSpec::new(1, SessionStatus::End)).await;
    }
    write_frame(&mut client, new_spec(1, &destination, b"new", None)).await;

    // The next frame on the id belongs to the replacement: an echo, not the
    // clean `End` an unknown id gets, and no inherited stale datagram.
    let first = read_frame(&mut client, &mut buffer)
        .await
        .expect("the replacement must answer");
    assert_eq!(first.session_id, 1);
    assert_eq!(
        first.status,
        SessionStatus::Keep,
        "the superseded attachment must not end the replacement"
    );
    assert_eq!(first.payload, b"new");

    write_frame(&mut client, keep_spec(1, None, b"alive")).await;
    let alive = read_frame(&mut client, &mut buffer)
        .await
        .expect("the replacement must still answer");
    assert_eq!(alive.status, SessionStatus::Keep);
    assert_eq!(alive.payload, b"alive");

    write_frame(&mut client, FrameSpec::new(1, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    assert!(!end.option.has_error(), "the client's own End is clean");
    finish(client, task).await;
}

#[tokio::test]
async fn resolver_rejection_does_not_end_a_live_session() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(1, &destination, b"seed", None)).await;
    let seed = read_frame(&mut client, &mut buffer)
        .await
        .expect("seed echo");
    assert_eq!(seed.payload, b"seed");

    // Fill the resolver queue with distinct uncached domains so a lookup
    // started now is rejected. `slow.test` keeps the entries pending.
    for offset in 0..64u16 {
        let pending = NetLocation {
            address: Address::Domain("slow.test".to_owned()),
            port: 20_000 + offset,
        };
        write_frame(&mut client, new_spec(100 + offset, &pending, b"x", None)).await;
    }
    let replacement = NetLocation {
        address: Address::Domain("slow.test".to_owned()),
        port: 30_000,
    };
    write_frame(&mut client, new_spec(1, &replacement, b"replacement", None)).await;

    write_frame(&mut client, keep_spec(1, None, b"alive")).await;
    let mut alive = None;
    for _ in 0..200 {
        let Some(frame) = read_frame(&mut client, &mut buffer).await else {
            break;
        };
        assert!(
            !(frame.session_id == 1 && frame.status == SessionStatus::End),
            "a rejected lookup must not end the live session"
        );
        if frame.session_id == 1 && frame.payload == b"alive" {
            alive = Some(frame);
            break;
        }
    }
    assert!(
        alive.is_some(),
        "the live session must survive the resolver rejection"
    );

    write_frame(&mut client, FrameSpec::new(1, SessionStatus::End)).await;
    for _ in 0..200 {
        let Some(frame) = read_frame(&mut client, &mut buffer).await else {
            break;
        };
        if frame.session_id == 1 && frame.status == SessionStatus::End {
            assert!(!frame.option.has_error(), "the live session closes cleanly");
            break;
        }
    }
    finish(client, task).await;
}

#[tokio::test]
async fn stale_resolution_does_not_consume_same_id_replacement() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let slow = NetLocation {
        address: Address::Domain("slow.test".to_owned()),
        port: echo.address.port(),
    };
    let local = NetLocation {
        address: Address::Domain("localhost".to_owned()),
        port: echo.address.port(),
    };
    let global = [9_u8; GLOBAL_ID_LEN];
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(1, &slow, b"old", Some(global))).await;
    write_frame(&mut client, new_spec(2, &destination, b"new", Some(global))).await;
    let newer = read_frame(&mut client, &mut buffer)
        .await
        .expect("newer attachment echo");
    assert_eq!(newer.session_id, 2);

    // Reuse id 1 with a different GlobalID while the first lookup is still
    // in flight. The stale slow.test failure must not consume this queue.
    write_frame(&mut client, new_spec(1, &local, b"replacement", None)).await;
    let replacement = read_frame(&mut client, &mut buffer)
        .await
        .expect("replacement New must not be consumed by stale result");
    assert_eq!(replacement.session_id, 1);
    assert_eq!(replacement.payload, b"replacement");

    sleep(Duration::from_millis(650)).await;
    write_frame(&mut client, keep_spec(1, None, b"alive")).await;
    let alive = read_frame(&mut client, &mut buffer)
        .await
        .expect("replacement session must survive stale completion");
    assert_eq!(alive.session_id, 1);
    assert_eq!(alive.payload, b"alive");

    write_frame(&mut client, FrameSpec::new(1, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    finish(client, task).await;
}

#[tokio::test]
async fn newer_global_id_attachment_removes_a_queued_older_new() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let slow = NetLocation {
        address: Address::Domain("slow.test".to_owned()),
        port: echo.address.port(),
    };
    let global = [11_u8; GLOBAL_ID_LEN];
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(1, &destination, b"seed", None)).await;
    let seed = read_frame(&mut client, &mut buffer)
        .await
        .expect("seed echo");
    assert_eq!(seed.payload, b"seed");

    write_frame(&mut client, new_spec(1, &slow, b"pending", None)).await;
    write_frame(&mut client, FrameSpec::new(1, SessionStatus::End)).await;
    write_frame(&mut client, new_spec(1, &destination, b"old", Some(global))).await;
    write_frame(&mut client, new_spec(2, &destination, b"new", Some(global))).await;
    let mut newer = None;
    for _ in 0..4 {
        let frame = read_frame(&mut client, &mut buffer)
            .await
            .expect("reply while waiting for the newer attachment");
        if frame.session_id == 2 && frame.payload == b"new" {
            newer = Some(frame);
            break;
        }
    }
    assert!(
        newer.is_some(),
        "newer GlobalID attachment did not echo before the old reply drained"
    );

    sleep(Duration::from_millis(650)).await;
    write_frame(&mut client, keep_spec(2, None, b"alive")).await;
    let mut alive = None;
    for _ in 0..4 {
        let frame = read_frame(&mut client, &mut buffer)
            .await
            .expect("reply while draining old attachment data");
        if frame.session_id == 2 && frame.payload == b"alive" {
            alive = Some(frame);
            break;
        }
    }
    assert!(
        alive.is_some(),
        "newer attachment must survive the old queued New"
    );

    write_frame(&mut client, FrameSpec::new(2, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    finish(client, task).await;
}

#[tokio::test]
async fn canceled_lookup_owner_does_not_reject_the_suffix() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let slow = NetLocation {
        address: Address::Domain("slow.test".to_owned()),
        port: echo.address.port(),
    };
    let original = [13_u8; GLOBAL_ID_LEN];
    let replacement = [14_u8; GLOBAL_ID_LEN];
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(1, &slow, b"slow", Some(original))).await;
    write_frame(
        &mut client,
        new_spec(1, &destination, b"suffix", Some(replacement)),
    )
    .await;
    write_frame(
        &mut client,
        new_spec(2, &destination, b"newer", Some(original)),
    )
    .await;

    // The newer G attachment is accepted immediately.
    let mut newer = None;
    for _ in 0..4 {
        let frame = read_frame(&mut client, &mut buffer)
            .await
            .expect("reply while draining the newer attachment");
        if frame.session_id == 2 && frame.payload == b"newer" {
            newer = Some(frame);
            break;
        }
    }
    assert!(newer.is_some(), "newer G attachment must be accepted");

    // After the stale slow lookup fails, the H New suffix must run.
    sleep(Duration::from_millis(650)).await;
    write_frame(&mut client, keep_spec(1, None, b"alive")).await;
    let mut alive = None;
    for _ in 0..5 {
        let frame = read_frame(&mut client, &mut buffer)
            .await
            .expect("reply while waiting for the suffix New");
        if frame.session_id == 1 && frame.payload == b"alive" {
            alive = Some(frame);
            break;
        }
    }
    assert!(
        alive.is_some(),
        "canceled lookup owner must not reject the H New suffix"
    );

    write_frame(&mut client, FrameSpec::new(1, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    finish(client, task).await;
}

#[tokio::test(start_paused = true)]
async fn unknown_domain_keep_does_not_wait_on_resolution() {
    let config = Arc::new(XudpConfig {
        session_idle_timeout: Duration::from_millis(200),
        ..test_config().as_ref().clone()
    });
    let (mut client, task) = start_mux(config);
    write_frame(&mut client, keep_spec(1, None, b"late")).await;

    let reply = timeout(
        Duration::from_millis(100),
        read_frame(&mut client, &mut Vec::new()),
    )
    .await
    .expect("unknown Keep must not start a lookup")
    .expect("unknown Keep must get an End");
    assert_eq!(reply.status, SessionStatus::End);
    assert_eq!(reply.option, FrameOption(0));
    timeout(Duration::from_millis(300), task)
        .await
        .expect("empty mux must expire")
        .expect("mux task did not panic")
        .expect("clean mux expiry");
}

#[tokio::test]
async fn first_pending_resolution_keeps_the_mux_alive() {
    let echo = spawn_ipv4_echo().await;
    let destination = NetLocation {
        address: Address::Domain("slow-ok.test".to_owned()),
        port: echo.address.port(),
    };
    let config = Arc::new(XudpConfig {
        session_idle_timeout: Duration::from_millis(200),
        ..test_config().as_ref().clone()
    });
    let (mut client, task) = start_mux(config);
    write_frame(&mut client, new_spec(1, &destination, b"echo", None)).await;

    let reply = read_frame(&mut client, &mut Vec::new())
        .await
        .expect("the accepted lookup must finish before empty-mux expiry");
    assert_eq!(reply.payload, b"echo");
    finish(client, task).await;
}

#[tokio::test(start_paused = true)]
async fn rejected_tcp_new_does_not_start_a_lookup() {
    let config = Arc::new(XudpConfig {
        session_idle_timeout: Duration::from_millis(200),
        ..test_config().as_ref().clone()
    });
    let destination = NetLocation {
        address: Address::Domain("slow-ok.test".to_owned()),
        port: 9,
    };
    let (mut client, task) = start_mux(config);
    let rejected = FrameSpec {
        network: Some(TargetNetwork::Tcp),
        global_id: None,
        ..new_spec(1, &destination, b"stream", None)
    };
    write_frame(&mut client, rejected).await;

    let reply = timeout(
        Duration::from_millis(100),
        read_frame(&mut client, &mut Vec::new()),
    )
    .await
    .expect("a rejected TCP New must not wait for a lookup")
    .expect("a rejected TCP New must get an End");
    assert_eq!(reply.status, SessionStatus::End);
    assert_eq!(reply.option, FrameOption::ERROR);
    finish(client, task).await;
}

#[tokio::test(start_paused = true)]
async fn oversize_new_does_not_start_a_lookup() {
    let config = Arc::new(XudpConfig {
        max_datagram_size: 64,
        session_idle_timeout: Duration::from_millis(200),
        ..test_config().as_ref().clone()
    });
    let destination = NetLocation {
        address: Address::Domain("slow-ok.test".to_owned()),
        port: 9,
    };
    let (mut client, task) = start_mux(config);
    let payload = vec![0u8; 65];
    write_frame(&mut client, new_spec(1, &destination, &payload, None)).await;

    let reply = timeout(
        Duration::from_millis(100),
        read_frame(&mut client, &mut Vec::new()),
    )
    .await
    .expect("an oversize New must not wait for a lookup")
    .expect("an oversize New must get an End");
    assert_eq!(reply.status, SessionStatus::End);
    assert_eq!(reply.option, FrameOption::ERROR);
    finish(client, task).await;
}

#[tokio::test]
async fn rejected_new_does_not_cancel_a_pending_lookup() {
    let echo = spawn_ipv4_echo().await;
    let destination = NetLocation {
        address: Address::Domain("slow-ok.test".to_owned()),
        port: echo.address.port(),
    };
    let global_id = [7u8; GLOBAL_ID_LEN];
    let config = Arc::new(XudpConfig {
        max_datagram_size: 64,
        ..test_config().as_ref().clone()
    });
    let (mut client, task) = start_mux(config);
    write_frame(
        &mut client,
        new_spec(1, &destination, b"echo", Some(global_id)),
    )
    .await;
    // An oversize New for the same GlobalID is rejected without a session,
    // so it must not supersede the accepted lookup that is still running.
    let payload = vec![0u8; 65];
    write_frame(
        &mut client,
        new_spec(2, &destination, &payload, Some(global_id)),
    )
    .await;

    let end = read_frame(&mut client, &mut Vec::new())
        .await
        .expect("the rejected New must get an End");
    assert_eq!(end.session_id, 2);
    assert_eq!(end.status, SessionStatus::End);
    assert_eq!(end.option, FrameOption::ERROR);

    let reply = timeout(TEST_TIMEOUT, read_frame(&mut client, &mut Vec::new()))
        .await
        .expect("the accepted lookup must still finish")
        .expect("the pending New must still reach the echo");
    assert_eq!(reply.session_id, 1);
    assert_eq!(reply.status, SessionStatus::Keep);
    assert_eq!(reply.payload, b"echo");
    finish(client, task).await;
}

#[tokio::test]
async fn teardown_reports_observed_reply_failures_once() {
    let limiter = XudpSessionLimiter::default();
    let metrics = limiter.metrics();
    let table = Arc::new(Mutex::new(SessionTable::default()));
    let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let failed_socket = Arc::new(
        UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("failed session socket"),
    );
    let clean_socket = Arc::new(
        UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("clean session socket"),
    );
    let failed = Arc::new(Session::new(
        1,
        None,
        failed_socket,
        SocketFamily::V4,
        destination,
        None,
    ));
    let clean = Arc::new(Session::new(
        2,
        None,
        clean_socket,
        SocketFamily::V4,
        destination,
        None,
    ));
    failed.mark_failed();
    {
        let mut table = table.lock().expect("table");
        table.insert(ActiveSession {
            session: Arc::clone(&failed),
            reply_task: None,
        });
        table.insert(ActiveSession {
            session: Arc::clone(&clean),
            reply_task: None,
        });
    }

    drop(MuxTeardown {
        table: Arc::clone(&table),
        metrics: Arc::clone(&metrics),
    });

    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.xudp_closed_error, 1);
    assert_eq!(snapshot.xudp_closed_mux, 1);
    assert_eq!(table.lock().expect("table").active_len(), 0);
}

#[tokio::test]
async fn newer_global_id_attachment_supersedes_pending_domain_new() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let slow = NetLocation {
        address: Address::Domain("slow-ok.test".to_owned()),
        port: echo.address.port(),
    };
    let global = [7_u8; GLOBAL_ID_LEN];
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(1, &slow, b"old", Some(global))).await;
    write_frame(&mut client, new_spec(2, &destination, b"new", Some(global))).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("newer GlobalID attachment must echo");
    assert_eq!(reply.session_id, 2);
    assert_eq!(reply.payload, b"new");

    sleep(Duration::from_millis(650)).await;
    write_frame(&mut client, keep_spec(2, None, b"still")).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("newer attachment must remain active");
    assert_eq!(reply.session_id, 2);
    assert_eq!(reply.payload, b"still");

    write_frame(&mut client, FrameSpec::new(2, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    finish(client, task).await;
}

#[tokio::test]
async fn domain_tcp_new_is_rejected_without_becoming_udp() {
    let echo = spawn_ipv4_echo().await;
    let destination = NetLocation {
        address: Address::Domain("localhost".to_owned()),
        port: echo.address.port(),
    };
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(
        &mut client,
        FrameSpec {
            session_id: 4,
            status: SessionStatus::New,
            option: FrameOption::DATA,
            network: Some(TargetNetwork::Tcp),
            destination: Some(&destination),
            global_id: None,
            payload: b"tcp",
        },
    )
    .await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("TCP domain New must be rejected");
    assert_eq!(end.session_id, 4);
    assert_eq!(end.status, SessionStatus::End);
    assert!(end.option.has_error());

    finish(client, task).await;
}

#[tokio::test]
async fn new_ipv6_destination() {
    let Some(echo) = try_spawn_echo(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).await else {
        assert!(
            std::env::var_os("BEAM_REQUIRE_IPV6_TESTS").is_none(),
            "IPv6 loopback unavailable"
        );
        return;
    };
    let destination = net_location(echo.address);
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(3, &destination, b"v6", None)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("IPv6 destination must echo");
    assert_eq!(reply.session_id, 3);
    assert_eq!(reply.payload, b"v6");
    assert_eq!(reply.destination, Some(destination));

    write_frame(&mut client, FrameSpec::new(3, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);

    finish(client, task).await;
}

#[tokio::test]
async fn multiple_destinations_use_separate_sessions() {
    let first = spawn_ipv4_echo().await;
    let second = spawn_ipv4_echo().await;
    let first_destination = net_location(first.address);
    let second_destination = net_location(second.address);
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(4, &first_destination, b"one", None)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("first destination must echo");
    assert_eq!(reply.payload, b"one");
    assert_eq!(reply.destination, Some(first_destination.clone()));

    // A session never retargets: a second destination needs its own New.
    write_frame(&mut client, new_spec(5, &second_destination, b"two", None)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("second destination must echo");
    assert_eq!(reply.session_id, 5);
    assert_eq!(reply.payload, b"two");
    assert_eq!(reply.destination, Some(second_destination.clone()));

    // Without an address a session reuses the destination from its New.
    write_frame(&mut client, keep_spec(4, None, b"three")).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("first destination must still echo");
    assert_eq!(reply.session_id, 4);
    assert_eq!(reply.payload, b"three");
    assert_eq!(reply.destination, Some(first_destination));

    write_frame(&mut client, FrameSpec::new(5, SessionStatus::End)).await;
    let _ = read_frame(&mut client, &mut buffer)
        .await
        .expect("second End must be acknowledged");
    write_frame(&mut client, FrameSpec::new(4, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);

    finish(client, task).await;
}

#[tokio::test]
async fn replies_carry_the_actual_source_address() {
    // The destination socket never answers. A different socket sends the
    // reply, so the forwarded source must be the responder, not the
    // original destination.
    let destination = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("destination socket");
    let responder = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("responder socket");
    let destination_address = destination.local_addr().expect("destination address");
    let responder_address = responder.local_addr().expect("responder address");
    let responder_task = tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        let (len, peer) = destination
            .recv_from(&mut buffer)
            .await
            .expect("destination receive");
        responder
            .send_to(&buffer[..len], peer)
            .await
            .expect("responder send");
    });

    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(
        &mut client,
        new_spec(5, &net_location(destination_address), b"source", None),
    )
    .await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("responder must reach the client");
    assert_eq!(reply.payload, b"source");
    assert_eq!(reply.destination, Some(net_location(responder_address)));

    write_frame(&mut client, FrameSpec::new(5, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);

    responder_task.await.expect("responder task");
    finish(client, task).await;
}

#[tokio::test]
async fn unknown_keep_gets_a_clean_end() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, keep_spec(7, None, b"orphan")).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("unknown Keep must get End");
    assert_eq!(end.session_id, 7);
    assert_eq!(end.status, SessionStatus::End);
    assert!(!end.option.has_error());

    // The stream remains usable for unrelated sessions.
    write_frame(&mut client, new_spec(8, &destination, b"alive", None)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("new session after unknown Keep must work");
    assert_eq!(reply.session_id, 8);
    assert_eq!(reply.payload, b"alive");

    write_frame(&mut client, FrameSpec::new(8, SessionStatus::End)).await;
    let _ = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");

    finish(client, task).await;
}

#[tokio::test]
async fn keep_alive_is_accepted_and_discarded() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(9, &destination, b"first", None)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("echo reply");
    assert_eq!(reply.payload, b"first");

    write_frame(
        &mut client,
        FrameSpec {
            option: FrameOption::DATA,
            ..FrameSpec::new(9, SessionStatus::KeepAlive)
        },
    )
    .await;
    // No reply is expected for KeepAlive; a following Keep proves the
    // stream and session are still healthy.
    write_frame(&mut client, keep_spec(9, None, b"second")).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("Keep after KeepAlive must echo");
    assert_eq!(reply.payload, b"second");

    write_frame(&mut client, FrameSpec::new(9, SessionStatus::End)).await;
    let _ = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");

    finish(client, task).await;
}

#[tokio::test]
async fn malformed_frame_closes_the_stream() {
    let (mut client, task) = start_mux(test_config());
    // Metadata length 3 is below the four-byte minimum.
    timeout(TEST_TIMEOUT, client.write_all(&[0x00, 0x03]))
        .await
        .expect("write")
        .expect("write failed");
    drop(client);
    let result = timeout(TEST_TIMEOUT, task)
        .await
        .expect("mux handler did not finish")
        .expect("mux handler panicked");
    assert!(matches!(
        result,
        Err(MuxError::Frame(XudpError::InvalidMetadataLength(3)))
    ));
}

#[tokio::test]
async fn unknown_status_closes_the_stream() {
    let (mut client, task) = start_mux(test_config());
    let frame = [0x00, 0x04, 0x00, 0x01, 0x05, 0x00];
    timeout(TEST_TIMEOUT, client.write_all(&frame))
        .await
        .expect("write")
        .expect("write failed");
    drop(client);
    let result = timeout(TEST_TIMEOUT, task)
        .await
        .expect("mux handler did not finish")
        .expect("mux handler panicked");
    assert!(matches!(
        result,
        Err(MuxError::Frame(XudpError::UnknownStatus(0x05)))
    ));
}

#[tokio::test]
async fn truncated_frame_at_eof_is_reported() {
    let (mut client, task) = start_mux(test_config());
    // A four-byte prefix of a six-byte End frame.
    timeout(TEST_TIMEOUT, client.write_all(&[0x00, 0x04, 0x00, 0x01]))
        .await
        .expect("write")
        .expect("write failed");
    drop(client);
    let result = timeout(TEST_TIMEOUT, task)
        .await
        .expect("mux handler did not finish")
        .expect("mux handler panicked");
    assert!(matches!(
        result,
        Err(MuxError::TruncatedFrame { buffered: 4 })
    ));
}

#[tokio::test]
async fn sweep_releases_sessions_when_writer_is_closed() {
    let config = Arc::new(XudpConfig {
        max_sessions: 2,
        session_idle_timeout: Duration::from_millis(30),
        close_expiry: Duration::from_secs(1),
        max_queued_replies: 4,
        io_timeout: Duration::from_millis(200),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let limiter = XudpSessionLimiter::new(2);
    let table = Arc::new(Mutex::new(SessionTable::default()));
    let (outbound, inbound) = mpsc::channel(4);
    drop(inbound);
    let state = MuxState {
        config: Arc::clone(&config),
        table: Arc::clone(&table),
        outbound: outbound.clone(),
        queued: Arc::new(AtomicUsize::new(0)),
        stream_reply_budget: ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        limiter: limiter.clone(),
        send_tx: test_send_sender(),
    };

    insert_test_session(&state, 21).await;
    insert_test_session(&state, 22).await;
    sleep(Duration::from_millis(60)).await;

    // Idle End is best-effort: a closed writer must not turn a sweep into
    // a fatal read-loop error, because the session is already being
    // removed and its permits must still be released.
    state
        .sweep()
        .await
        .expect("a closed writer must not fail the idle sweep");
    assert_eq!(
        table.lock().expect("test session table").active_len(),
        0,
        "sweep must remove every expired session"
    );
    assert_eq!(
        limiter.metrics().snapshot().xudp_end_dropped,
        2,
        "both idle End frames should be counted as dropped"
    );

    timeout(TEST_TIMEOUT, async {
        loop {
            let Some(first) = limiter.try_acquire() else {
                sleep(Duration::from_millis(10)).await;
                continue;
            };
            if let Some(second) = limiter.try_acquire() {
                drop((first, second));
                break;
            }
            drop(first);
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("sweep leaked a global session permit");
}

#[tokio::test]
async fn sweep_queues_one_end_for_every_idle_session() {
    let config = Arc::new(XudpConfig {
        max_sessions: 2,
        session_idle_timeout: Duration::from_millis(30),
        close_expiry: Duration::from_secs(1),
        max_queued_replies: 4,
        io_timeout: Duration::from_millis(200),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let limiter = XudpSessionLimiter::new(2);
    let table = Arc::new(Mutex::new(SessionTable::default()));
    let (outbound, mut inbound) = mpsc::channel(8);
    let state = MuxState {
        config: Arc::clone(&config),
        table: Arc::clone(&table),
        outbound: outbound.clone(),
        queued: Arc::new(AtomicUsize::new(0)),
        stream_reply_budget: ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        limiter: limiter.clone(),
        send_tx: test_send_sender(),
    };

    insert_test_session(&state, 31).await;
    insert_test_session(&state, 32).await;
    sleep(Duration::from_millis(60)).await;

    state.sweep().await.expect("healthy sweep must succeed");

    let mut ended = Vec::new();
    for _ in 0..2 {
        let queued = timeout(TEST_TIMEOUT, inbound.recv())
            .await
            .expect("sweep did not queue both End frames")
            .expect("sweep closed the outbound queue");
        let encoded = queued.encoded();
        let (frame, used) = parse_frame(&encoded)
            .expect("sweep queued a malformed frame")
            .expect("sweep queued an incomplete frame");
        assert_eq!(used, encoded.len());
        assert_eq!(frame.status, SessionStatus::End);
        ended.push(frame.session_id);
    }
    ended.sort_unstable();
    assert_eq!(ended, [31, 32]);
    assert!(
        inbound.try_recv().is_err(),
        "sweep must queue exactly one End per expired session"
    );
    assert_eq!(
        table.lock().expect("test session table").active_len(),
        0,
        "healthy sweep must remove every expired session"
    );
}

#[tokio::test]
async fn keepalive_does_not_extend_session_idle() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let config = Arc::new(XudpConfig {
        session_idle_timeout: Duration::from_millis(300),
        close_expiry: Duration::from_secs(5),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let (mut client, task) = start_mux(config);
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(21, &destination, b"before", None)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("echo reply before expiry");
    assert_eq!(reply.payload, b"before");

    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        write_frame(
            &mut client,
            FrameSpec {
                option: FrameOption::DATA,
                ..FrameSpec::new(21, SessionStatus::KeepAlive)
            },
        )
        .await;
        write_frame(&mut client, FrameSpec::new(21, SessionStatus::Keep)).await;
    }

    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("empty keepalives must not refresh idle");
    assert_eq!(end.session_id, 21);
    assert_eq!(end.status, SessionStatus::End);
    finish(client, task).await;
}

#[tokio::test]
async fn idle_session_expires_with_a_clean_end() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let config = Arc::new(XudpConfig {
        session_idle_timeout: Duration::from_millis(500),
        close_expiry: Duration::from_secs(5),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let (mut client, task) = start_mux(config);
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(10, &destination, b"before", None)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("echo reply before expiry");
    assert_eq!(reply.payload, b"before");

    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("expiry must send End");
    assert_eq!(end.session_id, 10);
    assert_eq!(end.status, SessionStatus::End);
    assert!(!end.option.has_error());

    // The session is gone, so a later Keep is unknown and gets a clean End.
    write_frame(&mut client, keep_spec(10, None, b"late")).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("late Keep must get End");
    assert_eq!(end.status, SessionStatus::End);
    assert!(!end.option.has_error());

    finish(client, task).await;
}

#[tokio::test]
async fn max_sessions_limit_rejects_extra_new() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let config = Arc::new(XudpConfig {
        max_sessions: 1,
        session_idle_timeout: Duration::from_secs(30),
        close_expiry: Duration::from_secs(5),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let (mut client, task) = start_mux(config);
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(11, &destination, b"one", None)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("first session must work");
    assert_eq!(reply.payload, b"one");

    write_frame(&mut client, new_spec(12, &destination, b"two", None)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("session limit must send End");
    assert_eq!(end.session_id, 12);
    assert_eq!(end.status, SessionStatus::End);
    assert!(end.option.has_error());

    // The rejected New must not disturb the live session.
    write_frame(&mut client, keep_spec(11, None, b"still")).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("live session must still work");
    assert_eq!(reply.session_id, 11);
    assert_eq!(reply.payload, b"still");

    write_frame(&mut client, FrameSpec::new(11, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);

    // The slot is free again.
    write_frame(&mut client, new_spec(12, &destination, b"retry", None)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("slot reuse must work");
    assert_eq!(reply.session_id, 12);
    assert_eq!(reply.payload, b"retry");

    write_frame(&mut client, FrameSpec::new(12, SessionStatus::End)).await;
    let _ = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");

    finish(client, task).await;
}

#[tokio::test]
async fn dense_frames_are_parsed_across_reads() {
    let (mut client, task) = start_mux(test_config());
    let mut frames = Vec::with_capacity(1365 * 6 + 6);
    for id in 0..1365 {
        encode_frame(&mut frames, FrameSpec::new(id, SessionStatus::KeepAlive))
            .expect("KeepAlive must encode");
    }
    timeout(TEST_TIMEOUT, client.write_all(&frames))
        .await
        .expect("write")
        .expect("write failed");

    // A second write forces the next read to start from a fully consumed
    // buffer instead of an incomplete tail.
    let mut extra = Vec::new();
    encode_frame(&mut extra, FrameSpec::new(65_535, SessionStatus::KeepAlive))
        .expect("KeepAlive must encode");
    timeout(TEST_TIMEOUT, client.write_all(&extra))
        .await
        .expect("write")
        .expect("write failed");

    drop(client);
    let result = timeout(TEST_TIMEOUT, task)
        .await
        .expect("mux handler did not finish")
        .expect("mux handler panicked");
    assert!(result.is_ok(), "dense frames failed: {result:?}");
}

#[tokio::test]
async fn dense_frames_keep_an_incomplete_tail() {
    let (mut client, task) = start_mux(test_config());
    let mut frames = Vec::with_capacity(1360 * 6 + 4);
    for id in 0..1360 {
        encode_frame(&mut frames, FrameSpec::new(id, SessionStatus::KeepAlive))
            .expect("KeepAlive must encode");
    }
    // Metadata prefix plus two bytes of the session id: a genuinely
    // incomplete frame that must survive the single compaction.
    frames.extend_from_slice(&[0x00, 0x04, 0x00, 0x07]);
    timeout(TEST_TIMEOUT, client.write_all(&frames))
        .await
        .expect("write")
        .expect("write failed");
    drop(client);

    let result = timeout(TEST_TIMEOUT, task)
        .await
        .expect("mux handler did not finish")
        .expect("mux handler panicked");
    assert!(
        matches!(result, Err(MuxError::TruncatedFrame { buffered: 4 })),
        "dense frame tail was not preserved: {result:?}"
    );
}

#[tokio::test]
async fn back_to_back_frames_and_maximum_payload() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();
    let payload = vec![0x5a; MAX_PAYLOAD_LEN];

    // Two frames in one write, each at the 8192-byte payload boundary.
    let mut frames = Vec::new();
    encode_frame(&mut frames, new_spec(13, &destination, &payload, None)).expect("New must encode");
    encode_frame(&mut frames, keep_spec(13, None, &payload)).expect("Keep must encode");
    timeout(TEST_TIMEOUT, client.write_all(&frames))
        .await
        .expect("write")
        .expect("write failed");

    for _ in 0..2 {
        let reply = read_frame(&mut client, &mut buffer)
            .await
            .expect("coalesced frame must get a reply");
        assert_eq!(reply.session_id, 13);
        assert_eq!(reply.status, SessionStatus::Keep);
        assert_eq!(reply.payload.len(), MAX_PAYLOAD_LEN);
        assert!(reply.payload.iter().all(|&byte| byte == 0x5a));
    }

    write_frame(&mut client, FrameSpec::new(13, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);

    finish(client, task).await;
}

#[tokio::test]
async fn frame_split_across_reads_is_reassembled() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    let mut frame = Vec::new();
    encode_frame(&mut frame, new_spec(14, &destination, b"split", None)).expect("New must encode");
    for byte in &frame {
        timeout(TEST_TIMEOUT, client.write_all(std::slice::from_ref(byte)))
            .await
            .expect("write")
            .expect("write failed");
        tokio::task::yield_now().await;
    }

    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("split frame must echo");
    assert_eq!(reply.payload, b"split");

    write_frame(&mut client, FrameSpec::new(14, SessionStatus::End)).await;
    let _ = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");

    finish(client, task).await;
}

#[tokio::test]
async fn datagram_above_the_configured_limit_is_rejected() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let config = Arc::new(XudpConfig {
        max_datagram_size: 4,
        session_idle_timeout: Duration::from_secs(30),
        close_expiry: Duration::from_secs(5),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let (mut client, task) = start_mux(config);
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(15, &destination, b"hello", None)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("oversize datagram must send End");
    assert_eq!(end.session_id, 15);
    assert_eq!(end.status, SessionStatus::End);
    assert!(end.option.has_error());

    finish(client, task).await;
}

#[tokio::test]
async fn replied_frames_are_serialized_across_sessions() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();
    let payloads: [&[u8]; 4] = [b"a", b"b", b"c", b"d"];

    let mut frames = Vec::new();
    for (index, payload) in payloads.iter().enumerate() {
        let session_id = 20 + u16::try_from(index).expect("small index");
        encode_frame(
            &mut frames,
            new_spec(session_id, &destination, payload, None),
        )
        .expect("New must encode");
    }
    timeout(TEST_TIMEOUT, client.write_all(&frames))
        .await
        .expect("write")
        .expect("write failed");

    let mut seen = Vec::new();
    for _ in 0..payloads.len() {
        let reply = read_frame(&mut client, &mut buffer)
            .await
            .expect("each session must get a reply");
        assert_eq!(reply.status, SessionStatus::Keep);
        assert!(reply.session_id >= 20 && reply.session_id < 24);
        seen.push((reply.session_id, reply.payload));
    }
    seen.sort();
    let expected: Vec<(u16, Vec<u8>)> = payloads
        .iter()
        .enumerate()
        .map(|(index, payload)| (20 + u16::try_from(index).unwrap(), payload.to_vec()))
        .collect();
    assert_eq!(
        seen, expected,
        "each session id must receive its own reply payload"
    );

    for session_id in 20..24 {
        write_frame(&mut client, FrameSpec::new(session_id, SessionStatus::End)).await;
    }
    let mut ended_ids = Vec::new();
    for _ in 20..24 {
        let end = read_frame(&mut client, &mut buffer)
            .await
            .expect("End must be acknowledged after data");
        assert_eq!(end.status, SessionStatus::End);
        ended_ids.push(end.session_id);
    }
    ended_ids.sort();
    assert_eq!(ended_ids, vec![20, 21, 22, 23]);

    finish(client, task).await;
}

#[tokio::test]
async fn retained_socket_is_evicted_before_a_new_session_is_rejected() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let config = Arc::new(XudpConfig {
        max_sessions: 1,
        session_idle_timeout: Duration::from_secs(30),
        close_expiry: Duration::from_secs(30),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let (mut client, task) = start_mux(config);
    let mut buffer = Vec::new();

    write_frame(
        &mut client,
        new_spec(32, &destination, b"retained", Some([0x44; GLOBAL_ID_LEN])),
    )
    .await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("first session must echo");
    assert_eq!(reply.payload, b"retained");

    write_frame(&mut client, FrameSpec::new(32, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    // The clean close retains the GlobalID socket and uses the only slot.

    write_frame(&mut client, new_spec(33, &destination, b"fresh", None)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("a retained socket must not reject a live session");
    assert_eq!(reply.session_id, 33);
    assert_eq!(reply.payload, b"fresh");

    write_frame(&mut client, FrameSpec::new(33, SessionStatus::End)).await;
    let _ = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");

    finish(client, task).await;
}

#[tokio::test]
async fn new_send_failure_reports_an_error_end_and_keeps_the_stream() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    // An unconnected UDP socket cannot send to the limited broadcast
    // address without SO_BROADCAST, so the first datagram fails.
    let unroutable = NetLocation {
        address: Address::Ipv4(Ipv4Addr::BROADCAST),
        port: 9,
    };
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(17, &unroutable, b"drop", None)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("failed New must send End");
    assert_eq!(end.session_id, 17);
    assert_eq!(end.status, SessionStatus::End);
    assert!(end.option.has_error());

    // A per-session failure must not close the stream.
    write_frame(&mut client, new_spec(18, &destination, b"works", None)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("unrelated New must still work");
    assert_eq!(reply.session_id, 18);
    assert_eq!(reply.payload, b"works");

    write_frame(&mut client, FrameSpec::new(18, SessionStatus::End)).await;
    let _ = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");

    finish(client, task).await;
}

#[tokio::test]
async fn keep_with_another_family_destination_is_rejected() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let other_family = NetLocation {
        address: Address::Ipv6(Ipv6Addr::LOCALHOST),
        port: echo.address.port(),
    };
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(&mut client, new_spec(19, &destination, b"v4", None)).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("IPv4 session must echo");
    assert_eq!(reply.payload, b"v4");

    // A Keep frame must not carry a destination at all, so the mux closes
    // instead of dropping just this datagram.
    write_frame(&mut client, keep_spec(19, Some(&other_family), b"v6")).await;

    assert_eq!(
        read_frame(&mut client, &mut buffer).await,
        None,
        "a family-mismatched Keep destination must close the mux"
    );
    finish_with_frame_error(client, task).await;
}

#[tokio::test]
async fn oversize_reply_is_dropped_without_losing_the_session() {
    let destination = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("destination socket");
    let destination_address = destination.local_addr().expect("destination address");
    let responder_task = tokio::spawn(async move {
        let mut buffer = [0u8; 16];
        let (_, peer) = destination
            .recv_from(&mut buffer)
            .await
            .expect("destination receive");
        let oversize = vec![0x5a; MAX_PAYLOAD_LEN + 1];
        let _ = destination.send_to(&oversize, peer).await;
        let _ = destination.send_to(b"ok", peer).await;
    });

    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(
        &mut client,
        new_spec(16, &net_location(destination_address), b"go", None),
    )
    .await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("normal reply must survive a dropped oversize datagram");
    assert_eq!(reply.payload, b"ok");

    write_frame(&mut client, FrameSpec::new(16, SessionStatus::End)).await;
    let _ = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");

    responder_task.await.expect("responder task");
    finish(client, task).await;
}

#[tokio::test]
async fn global_id_reattaches_within_close_expiry() {
    // The responder prepends the server's observed source port, so the
    // test can see whether the retained socket was reused.
    let responder = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("responder socket");
    let responder_address = responder.local_addr().expect("responder address");
    let responder_task = tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        while let Ok((len, peer)) = responder.recv_from(&mut buffer).await {
            let mut reply = peer.port().to_be_bytes().to_vec();
            reply.extend_from_slice(&buffer[..len]);
            let _ = responder.send_to(&reply, peer).await;
        }
    });

    let destination = net_location(responder_address);
    let config = Arc::new(XudpConfig {
        session_idle_timeout: Duration::from_secs(30),
        close_expiry: Duration::from_secs(5),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let (mut client, task) = start_mux(config);
    let mut buffer = Vec::new();
    let global_id = Some([0x11; GLOBAL_ID_LEN]);

    write_frame(&mut client, new_spec(30, &destination, b"first", global_id)).await;
    let first = read_frame(&mut client, &mut buffer)
        .await
        .expect("first session must echo");
    assert_eq!(first.payload.len(), 2 + 5);
    let first_port = u16::from_be_bytes([first.payload[0], first.payload[1]]);

    write_frame(&mut client, FrameSpec::new(30, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);

    write_frame(
        &mut client,
        new_spec(31, &destination, b"second", global_id),
    )
    .await;
    let second = read_frame(&mut client, &mut buffer)
        .await
        .expect("reattached session must echo");
    assert_eq!(second.payload.len(), 2 + 6);
    let second_port = u16::from_be_bytes([second.payload[0], second.payload[1]]);
    assert_eq!(first_port, second_port, "GlobalID must reuse the socket");

    write_frame(&mut client, FrameSpec::new(31, SessionStatus::End)).await;
    let _ = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");

    responder_task.abort();
    finish(client, task).await;
}

#[tokio::test]
async fn duplicate_session_id_with_another_global_id_is_rejected() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();

    write_frame(
        &mut client,
        new_spec(40, &destination, b"original", Some([0x22; GLOBAL_ID_LEN])),
    )
    .await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("first session must echo");
    assert_eq!(reply.payload, b"original");

    write_frame(
        &mut client,
        new_spec(40, &destination, b"intruder", Some([0x33; GLOBAL_ID_LEN])),
    )
    .await;
    // The conflicting New is dropped, not ended: the live session keeps
    // the id, so the peer must not get the terminal `End` it would apply
    // to that id. The next frame on the id is the live session's echo.
    write_frame(&mut client, keep_spec(40, None, b"still-original")).await;
    let reply = read_frame(&mut client, &mut buffer)
        .await
        .expect("original session must survive");
    assert_eq!(reply.session_id, 40);
    assert_eq!(
        reply.status,
        SessionStatus::Keep,
        "a conflicting duplicate must not end the live session"
    );
    assert_eq!(reply.payload, b"still-original");

    write_frame(&mut client, FrameSpec::new(40, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    assert!(
        !end.option.has_error(),
        "the live session's own End is clean"
    );

    finish(client, task).await;
}

#[tokio::test]
async fn same_id_same_global_id_retarget_does_not_end_the_session() {
    let (first_addr, first_task) = tagged_echo(b'A').await;
    let (second_addr, second_task) = tagged_echo(b'B').await;
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();
    let global_id = Some([0x66; GLOBAL_ID_LEN]);
    let (first_loc, second_loc) = (net_location(first_addr), net_location(second_addr));

    write_frame(&mut client, new_spec(7, &first_loc, b"hello", global_id)).await;
    let first = read_frame(&mut client, &mut buffer)
        .await
        .expect("first session must echo");
    assert_eq!(first.session_id, 7);
    assert_eq!(first.payload, b"Ahello", "session starts on A");

    // A fresh New with the same id and GlobalID retargets the session. The
    // old attachment closes without an End: the client would treat one as
    // terminal for the id the replacement is about to reuse.
    write_frame(&mut client, new_spec(7, &second_loc, b"world", global_id)).await;
    let retargeted = read_frame(&mut client, &mut buffer)
        .await
        .expect("retargeted session must echo");
    assert_eq!(retargeted.session_id, 7);
    assert_eq!(
        retargeted.status,
        SessionStatus::Keep,
        "a same-id retarget must not queue an End for the id"
    );
    assert_eq!(retargeted.payload, b"Bworld", "session now targets B");

    write_frame(&mut client, keep_spec(7, None, b"again")).await;
    let again = read_frame(&mut client, &mut buffer)
        .await
        .expect("retargeted session must keep answering");
    assert_eq!(again.status, SessionStatus::Keep);
    assert_eq!(again.payload, b"Bagain");

    write_frame(&mut client, FrameSpec::new(7, SessionStatus::End)).await;
    let end = read_frame(&mut client, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    assert!(!end.option.has_error());

    finish(client, task).await;
    first_task.abort();
    second_task.abort();
}

#[tokio::test]
async fn retained_counters_separate_mux_teardown_replacement_and_expiry() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let limiter = XudpSessionLimiter::new(8);
    let metrics = limiter.metrics();
    let config = Arc::new(XudpConfig {
        close_expiry: Duration::from_secs(60),
        ..*test_config()
    });

    let (mut client, task) = start_mux_with_limiter(config, limiter.clone());
    let mut buffer = Vec::new();
    let gid = [0x92; GLOBAL_ID_LEN];

    // Opening a second session with the same GlobalID supersedes session 1
    // (`xudp_closed_replaced`), then cleanly closing session 2 retains its
    // socket (`xudp_retained_inserted`).
    write_frame(&mut client, new_spec(1, &destination, b"first", Some(gid))).await;
    let reply1 = read_frame(&mut client, &mut buffer).await.expect("echo 1");
    assert_eq!(reply1.payload, b"first");
    write_frame(&mut client, new_spec(2, &destination, b"second", Some(gid))).await;
    let mut saw_replaced_end = false;
    let mut saw_second_reply = false;
    while !(saw_replaced_end && saw_second_reply) {
        let frame = read_frame(&mut client, &mut buffer)
            .await
            .expect("replaced End or session 2 echo");
        if frame.session_id == 1 && frame.status == SessionStatus::End {
            saw_replaced_end = true;
        } else if frame.session_id == 2 && frame.payload == b"second" {
            saw_second_reply = true;
        } else {
            panic!("unexpected frame: {frame:?}");
        }
    }

    write_frame(&mut client, FrameSpec::new(2, SessionStatus::End)).await;
    let end2 = read_frame(&mut client, &mut buffer).await.expect("end 2");
    assert_eq!(end2.status, SessionStatus::End);

    // Ending the mux while the retained entry is still live must not
    // count `xudp_retained_expired`: the socket lives in the process-wide
    // pool and survives this mux.
    finish(client, task).await;
    let snap = metrics.snapshot();
    assert_eq!(snap.xudp_closed_replaced, 1);
    assert_eq!(snap.xudp_closed_end, 1);
    assert_eq!(snap.xudp_retained_inserted, 2);
    let stats = limiter.stats();
    assert_eq!(
        (stats.used, stats.active, stats.retained, stats.unattributed),
        (1, 0, 1, 0),
        "the retained socket must survive the mux in the global pool: {stats:?}"
    );
    assert_eq!(snap.xudp_retained_expired, 0);
    assert_eq!(snap.xudp_retained_replaced, 0);

    // Behaviorally exercise PendingRejectReason causes on ResolutionState.
    use super::{MAX_PENDING_FRAMES, MAX_PENDING_RESOLUTIONS, PendingFrame, PendingRejectReason};
    let make_frame = |id: u16, payload: Vec<u8>| OwnedFrame {
        session_id: id,
        status: SessionStatus::Keep,
        option: FrameOption::DATA,
        network: None,
        destination: None,
        global_id: None,
        payload,
    };
    let domain_dest = NetLocation {
        address: Address::Domain("pending-reason.test".to_owned()),
        port: 53,
    };
    let res_limiter = XudpSessionLimiter::new(4);
    let mut resolutions = ResolutionState::new(res_limiter.clone(), false);
    assert_eq!(
        resolutions.push_frame(99, &make_frame(99, b"x".to_vec()).as_borrowed()),
        Err(PendingRejectReason::NoPendingEntry)
    );

    let owner =
        PendingFrame::new(&make_frame(1, b"o".to_vec()).as_borrowed(), &res_limiter).unwrap();
    let mut initial = VecDeque::new();
    initial.push_back(owner);
    resolutions
        .start(1, domain_dest.clone(), None, initial)
        .expect("first pending entry starts");

    for _ in 0..MAX_PENDING_FRAMES {
        resolutions
            .push_frame(1, &make_frame(1, b"k".to_vec()).as_borrowed())
            .expect("within per-id frame limit");
    }
    assert_eq!(
        resolutions.push_frame(1, &make_frame(1, b"overflow".to_vec()).as_borrowed()),
        Err(PendingRejectReason::PerIdFrameLimit)
    );

    for id in 2..=u16::try_from(MAX_PENDING_RESOLUTIONS).unwrap() {
        let owner =
            PendingFrame::new(&make_frame(id, b"o".to_vec()).as_borrowed(), &res_limiter).unwrap();
        let mut frames = VecDeque::new();
        frames.push_back(owner);
        resolutions
            .start(id, domain_dest.clone(), None, frames)
            .expect("within pending resolution table limit");
    }
    let extra =
        PendingFrame::new(&make_frame(500, b"o".to_vec()).as_borrowed(), &res_limiter).unwrap();
    let mut extra_frames = VecDeque::new();
    extra_frames.push_back(extra);
    assert_eq!(
        resolutions.start(500, domain_dest, None, extra_frames),
        Err(PendingRejectReason::TableFull)
    );

    // Exhausting the global pending byte budget reports ByteBudget.
    let budget_limiter = XudpSessionLimiter::new(1);
    let mut held = Vec::new();
    while let Some(permit) = budget_limiter.try_reserve_resolution(4096) {
        held.push(permit);
    }
    let mut budget_res = ResolutionState::new(budget_limiter, false);
    assert_eq!(
        budget_res.push_frame(1, &make_frame(1, vec![0u8; 4096]).as_borrowed()),
        Err(PendingRejectReason::ByteBudget)
    );
    drop(held);
}

#[tokio::test]
async fn cached_domain_dispatch_reuses_entry_without_repeating_lookup() {
    let echo = spawn_ipv4_echo().await;
    let destination = NetLocation {
        address: Address::Domain("slow-ok-cached.dispatch.test".to_owned()),
        port: echo.address.port(),
    };
    let (mut client, task) = start_mux(test_config());
    let mut buffer = Vec::new();
    let before = test_resolve_calls();

    // First New resolves and populates the cache.
    write_frame(&mut client, new_spec(1, &destination, b"cold", None)).await;
    let cold = read_frame(&mut client, &mut buffer)
        .await
        .expect("cold echo");
    assert_eq!(cold.session_id, 1);
    assert_eq!(cold.payload, b"cold");
    let after_cold = test_resolve_calls();
    assert_eq!(after_cold - before, 1);

    // Second New hits the borrowed `family = None` cache key without
    // starting another resolver job.
    write_frame(&mut client, new_spec(2, &destination, b"warm-new", None)).await;
    let warm_new = read_frame(&mut client, &mut buffer)
        .await
        .expect("warm New echo");
    assert_eq!(warm_new.session_id, 2);
    assert_eq!(warm_new.payload, b"warm-new");
    assert_eq!(test_resolve_calls(), after_cold);

    // An address-less Keep reuses the session destination, so it also
    // needs no second lookup.
    write_frame(&mut client, keep_spec(2, None, b"keep-prime")).await;
    let keep_prime = read_frame(&mut client, &mut buffer)
        .await
        .expect("first Keep echo");
    assert_eq!(keep_prime.session_id, 2);
    assert_eq!(keep_prime.payload, b"keep-prime");
    let after_keep_prime = test_resolve_calls();
    assert_eq!(after_keep_prime, after_cold);

    write_frame(&mut client, keep_spec(2, None, b"warm-keep")).await;
    let warm_keep = read_frame(&mut client, &mut buffer)
        .await
        .expect("warm Keep echo");
    assert_eq!(warm_keep.session_id, 2);
    assert_eq!(warm_keep.payload, b"warm-keep");
    assert_eq!(test_resolve_calls(), after_keep_prime);

    finish(client, task).await;
}

#[tokio::test]
async fn coalesced_valid_burst_after_partial_frame_does_not_trip_frame_too_large() {
    let echo = spawn_ipv4_echo().await;
    let destination = NetLocation {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: echo.address.port(),
    };
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(handle_mux_stream(
        server,
        test_config(),
        XudpSessionLimiter::default(),
    ));
    let mut reply_buf = Vec::new();

    // Send a >516 B partial prefix of the first frame so the server's
    // reassembly buffer reserves `READ_CHUNK_LEN` and doubles its capacity
    // past `MAX_BUFFERED_LEN` (16_900 B).
    let first_payload = vec![0x41_u8; 1200];
    let mut first_wire = Vec::new();
    encode_frame(
        &mut first_wire,
        new_spec(1, &destination, &first_payload, None),
    )
    .expect("encode");
    client
        .write_all(&first_wire[..700])
        .await
        .expect("write partial prefix");
    sleep(Duration::from_millis(20)).await;

    // Now flush the tail of the first frame plus a >20 KiB coalesced burst of
    // valid Keep frames in one write. A bounded `read_buf` must never swallow
    // >READ_CHUNK_LEN bytes and falsely trip `MuxError::FrameTooLarge`.
    let burst_count = 20usize;
    let mut burst = Vec::with_capacity(24 * 1024);
    burst.extend_from_slice(&first_wire[700..]);
    for i in 0..burst_count {
        let payload = vec![(i as u8).wrapping_add(1); 1024];
        encode_frame(&mut burst, keep_spec(1, None, &payload)).expect("encode");
    }
    assert!(
        burst.len() > super::MAX_BUFFERED_LEN,
        "burst must exceed MAX_BUFFERED_LEN to exercise the read cap"
    );
    client.write_all(&burst).await.expect("write burst");

    // Verify all 1 + burst_count echoes arrive and the mux stays healthy.
    for _ in 0..=burst_count {
        let reply = read_frame(&mut client, &mut reply_buf)
            .await
            .expect("burst echo reply");
        assert_eq!(reply.session_id, 1);
    }

    finish(client, task).await;
}

async fn spawn_port_echo() -> (NetLocation, JoinHandle<()>) {
    let socket = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("port echo socket must bind");
    let destination = net_location(socket.local_addr().expect("port echo address"));
    let task = tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            let mut reply = peer.port().to_be_bytes().to_vec();
            reply.extend_from_slice(&buffer[..len]);
            let _ = socket.send_to(&reply, peer).await;
        }
    });
    (destination, task)
}

fn echoed_port(frame: &OwnedFrame) -> u16 {
    let bytes: [u8; 2] = frame.payload[..2]
        .try_into()
        .expect("port echo reply must carry a source port");
    u16::from_be_bytes(bytes)
}

#[tokio::test]
async fn cross_mux_reattach_after_clean_close_reuses_the_same_port() {
    let (destination, responder) = spawn_port_echo().await;
    let limiter = XudpSessionLimiter::new(4);
    let global_id = Some([0xC1; GLOBAL_ID_LEN]);

    let (mut first, first_task) = start_mux_with_limiter(test_config(), limiter.clone());
    let mut buffer = Vec::new();
    write_frame(&mut first, new_spec(1, &destination, b"first", global_id)).await;
    let reply = read_frame(&mut first, &mut buffer)
        .await
        .expect("first mux must echo");
    assert!(reply.payload.ends_with(b"first"));
    let first_port = echoed_port(&reply);

    write_frame(&mut first, FrameSpec::new(1, SessionStatus::End)).await;
    let end = read_frame(&mut first, &mut buffer)
        .await
        .expect("End must be acknowledged");
    assert_eq!(end.status, SessionStatus::End);
    finish(first, first_task).await;

    let stats = limiter.stats();
    assert_eq!(
        (stats.used, stats.active, stats.retained, stats.unattributed),
        (1, 0, 1, 0),
        "parked socket must count as retained across muxes: {stats:?}"
    );

    let (mut second, second_task) = start_mux_with_limiter(test_config(), limiter.clone());
    write_frame(&mut second, new_spec(9, &destination, b"second", global_id)).await;
    let reply = read_frame(&mut second, &mut buffer)
        .await
        .expect("second mux must echo");
    assert!(reply.payload.ends_with(b"second"));
    assert_eq!(
        echoed_port(&reply),
        first_port,
        "second mux must reattach the parked socket"
    );
    assert_eq!(limiter.metrics().snapshot().xudp_admitted_reattach, 1);

    write_frame(&mut second, FrameSpec::new(9, SessionStatus::End)).await;
    let _ = read_frame(&mut second, &mut buffer)
        .await
        .expect("second End must be acknowledged");
    finish(second, second_task).await;
    responder.abort();
}

#[tokio::test]
async fn clean_mux_eof_parks_an_active_global_id_session_for_reattach() {
    let (destination, responder) = spawn_port_echo().await;
    let limiter = XudpSessionLimiter::new(4);
    let global_id = Some([0xC2; GLOBAL_ID_LEN]);

    let (mut first, first_task) = start_mux_with_limiter(test_config(), limiter.clone());
    let mut buffer = Vec::new();
    write_frame(&mut first, new_spec(1, &destination, b"first", global_id)).await;
    let reply = read_frame(&mut first, &mut buffer)
        .await
        .expect("first session must echo");
    assert!(reply.payload.ends_with(b"first"));
    let first_port = echoed_port(&reply);

    // No End frame: the client closes the mux cleanly (EOF) with the
    // session still active. The reply task stops cleanly, so the socket
    // is parked instead of dropped for cross-mux reattach.
    finish(first, first_task).await;
    let stats = limiter.stats();
    assert_eq!(
        (stats.used, stats.active, stats.retained, stats.unattributed),
        (1, 0, 1, 0),
        "clean mux EOF must park the active GlobalID socket: {stats:?}"
    );
    let snapshot = limiter.metrics().snapshot();
    assert_eq!(snapshot.xudp_closed_mux, 1);
    assert_eq!(snapshot.xudp_retained_inserted, 1);

    let (mut second, second_task) = start_mux_with_limiter(test_config(), limiter.clone());
    write_frame(&mut second, new_spec(2, &destination, b"second", global_id)).await;
    let reply = read_frame(&mut second, &mut buffer)
        .await
        .expect("reattached session must echo");
    assert_eq!(
        echoed_port(&reply),
        first_port,
        "second mux must reattach the socket parked at mux EOF"
    );

    write_frame(&mut second, FrameSpec::new(2, SessionStatus::End)).await;
    let _ = read_frame(&mut second, &mut buffer)
        .await
        .expect("End must be acknowledged");
    finish(second, second_task).await;
    responder.abort();
}

#[tokio::test]
async fn cross_mux_family_mismatch_drops_the_parked_socket_and_binds_fresh() {
    let Some(v6_echo) = try_spawn_echo(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).await else {
        assert!(
            std::env::var_os("BEAM_REQUIRE_IPV6_TESTS").is_none(),
            "IPv6 loopback unavailable"
        );
        return;
    };
    let v4_echo = spawn_ipv4_echo().await;
    let v4_destination = net_location(v4_echo.address);
    let v6_destination = net_location(v6_echo.address);
    let limiter = XudpSessionLimiter::new(4);
    let global_id = Some([0xC3; GLOBAL_ID_LEN]);

    let (mut first, first_task) = start_mux_with_limiter(test_config(), limiter.clone());
    let mut buffer = Vec::new();
    write_frame(&mut first, new_spec(1, &v4_destination, b"v4", global_id)).await;
    let reply = read_frame(&mut first, &mut buffer)
        .await
        .expect("IPv4 session must echo");
    assert_eq!(reply.payload, b"v4");
    write_frame(&mut first, FrameSpec::new(1, SessionStatus::End)).await;
    let _ = read_frame(&mut first, &mut buffer)
        .await
        .expect("End must be acknowledged");
    finish(first, first_task).await;
    assert_eq!(
        limiter.stats().retained,
        1,
        "the IPv4 socket must be parked"
    );

    let (mut second, second_task) = start_mux_with_limiter(test_config(), limiter.clone());
    write_frame(&mut second, new_spec(1, &v6_destination, b"v6", global_id)).await;
    let reply = read_frame(&mut second, &mut buffer)
        .await
        .expect("IPv6 session must echo on a fresh socket");
    assert_eq!(reply.payload, b"v6");
    assert_eq!(reply.destination, Some(v6_destination));

    let snapshot = limiter.metrics().snapshot();
    assert_eq!(snapshot.xudp_retained_discarded, 1);
    assert_eq!(snapshot.xudp_retained_expired, 0);
    assert_eq!(snapshot.xudp_admitted_reattach, 0);
    assert_eq!(snapshot.xudp_admitted_fresh, 2);
    let stats = limiter.stats();
    assert_eq!(
        (stats.used, stats.active, stats.retained, stats.unattributed),
        (1, 1, 0, 0),
        "the mismatched parked slot must be released: {stats:?}"
    );

    write_frame(&mut second, FrameSpec::new(1, SessionStatus::End)).await;
    let _ = read_frame(&mut second, &mut buffer)
        .await
        .expect("End must be acknowledged");
    finish(second, second_task).await;
}

#[tokio::test]
async fn cross_mux_global_id_expires_without_reattach() {
    let (destination, responder) = spawn_port_echo().await;
    let config = Arc::new(XudpConfig {
        session_idle_timeout: Duration::from_secs(30),
        close_expiry: Duration::from_millis(120),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let limiter = XudpSessionLimiter::new(4);
    let global_id = Some([0xC4; GLOBAL_ID_LEN]);

    let (mut first, first_task) = start_mux_with_limiter(Arc::clone(&config), limiter.clone());
    let mut buffer = Vec::new();
    write_frame(&mut first, new_spec(1, &destination, b"first", global_id)).await;
    let reply = read_frame(&mut first, &mut buffer)
        .await
        .expect("first session must echo");
    assert!(reply.payload.ends_with(b"first"));
    write_frame(&mut first, FrameSpec::new(1, SessionStatus::End)).await;
    let _ = read_frame(&mut first, &mut buffer)
        .await
        .expect("End must be acknowledged");
    finish(first, first_task).await;
    sleep(Duration::from_millis(300)).await;

    let (mut second, second_task) = start_mux_with_limiter(config, limiter.clone());
    write_frame(&mut second, new_spec(1, &destination, b"second", global_id)).await;
    let reply = read_frame(&mut second, &mut buffer)
        .await
        .expect("expired GlobalID must bind a fresh socket and echo");
    assert!(reply.payload.ends_with(b"second"));

    let snapshot = limiter.metrics().snapshot();
    assert_eq!(snapshot.xudp_admitted_reattach, 0);
    assert!(
        snapshot.xudp_retained_expired >= 1,
        "the expired parked socket must be counted: {snapshot:?}"
    );
    let stats = limiter.stats();
    assert_eq!(
        (stats.used, stats.active, stats.retained, stats.unattributed),
        (1, 1, 0, 0),
        "the expired parked slot must be released: {stats:?}"
    );

    write_frame(&mut second, FrameSpec::new(1, SessionStatus::End)).await;
    let _ = read_frame(&mut second, &mut buffer)
        .await
        .expect("End must be acknowledged");
    finish(second, second_task).await;
    responder.abort();
}

#[tokio::test]
async fn active_global_id_on_one_mux_is_not_stolen_by_another_mux() {
    let (destination, responder) = spawn_port_echo().await;
    let limiter = XudpSessionLimiter::new(4);
    let global_id = Some([0xC5; GLOBAL_ID_LEN]);
    let (mut first, first_task) = start_mux_with_limiter(test_config(), limiter.clone());
    let (mut second, second_task) = start_mux_with_limiter(test_config(), limiter.clone());
    let mut first_buffer = Vec::new();
    let mut second_buffer = Vec::new();

    write_frame(&mut first, new_spec(1, &destination, b"one", global_id)).await;
    let reply = read_frame(&mut first, &mut first_buffer)
        .await
        .expect("first session must echo");
    let first_port = echoed_port(&reply);

    write_frame(&mut second, new_spec(1, &destination, b"two", global_id)).await;
    let reply = read_frame(&mut second, &mut second_buffer)
        .await
        .expect("second mux must echo on its own socket");
    let second_port = echoed_port(&reply);
    assert_ne!(
        first_port, second_port,
        "each live mux must own its own socket"
    );

    // The first session is untouched: it still echoes on the first mux.
    write_frame(&mut first, keep_spec(1, None, b"still-one")).await;
    let reply = read_frame(&mut first, &mut first_buffer)
        .await
        .expect("first session must survive");
    assert!(reply.payload.ends_with(b"still-one"));
    assert_eq!(limiter.metrics().snapshot().xudp_admitted_reattach, 0);
    let stats = limiter.stats();
    assert_eq!(
        (stats.used, stats.active, stats.retained, stats.unattributed),
        (2, 2, 0, 0),
        "both live sessions must stay active: {stats:?}"
    );

    write_frame(&mut first, FrameSpec::new(1, SessionStatus::End)).await;
    let _ = read_frame(&mut first, &mut first_buffer)
        .await
        .expect("first End must be acknowledged");
    write_frame(&mut second, FrameSpec::new(1, SessionStatus::End)).await;
    let _ = read_frame(&mut second, &mut second_buffer)
        .await
        .expect("second End must be acknowledged");
    finish(first, first_task).await;
    finish(second, second_task).await;
    responder.abort();
}

#[tokio::test]
async fn global_permit_pressure_evicts_a_socket_parked_by_an_ended_mux() {
    let echo = spawn_ipv4_echo().await;
    let destination = net_location(echo.address);
    let config = Arc::new(XudpConfig {
        max_sessions: 2,
        session_idle_timeout: Duration::from_secs(30),
        close_expiry: Duration::from_secs(30),
        io_timeout: Duration::from_secs(2),
        allow_private_egress: true,
        ..XudpConfig::default()
    });
    let limiter = XudpSessionLimiter::new(1);
    let (mut first, first_task) = start_mux_with_limiter(Arc::clone(&config), limiter.clone());
    let mut buffer = Vec::new();

    write_frame(
        &mut first,
        new_spec(1, &destination, b"retained", Some([0xC6; GLOBAL_ID_LEN])),
    )
    .await;
    let reply = read_frame(&mut first, &mut buffer)
        .await
        .expect("first session must echo");
    assert_eq!(reply.payload, b"retained");
    write_frame(&mut first, FrameSpec::new(1, SessionStatus::End)).await;
    let _ = read_frame(&mut first, &mut buffer)
        .await
        .expect("End must be acknowledged");
    finish(first, first_task).await;

    let stats = limiter.stats();
    assert_eq!(
        (stats.used, stats.active, stats.retained, stats.unattributed),
        (1, 0, 1, 0),
        "the ended mux must leave its parked socket in the pool: {stats:?}"
    );

    let (mut second, second_task) = start_mux_with_limiter(config, limiter.clone());
    write_frame(&mut second, new_spec(2, &destination, b"fresh", None)).await;
    let reply = read_frame(&mut second, &mut buffer)
        .await
        .expect("a parked socket must not starve a live session");
    assert_eq!(reply.payload, b"fresh");
    assert_eq!(limiter.metrics().snapshot().xudp_retained_evicted, 1);
    let stats = limiter.stats();
    assert_eq!(
        (stats.used, stats.active, stats.retained, stats.unattributed),
        (1, 1, 0, 0),
        "eviction must hand the only slot to the live session: {stats:?}"
    );

    write_frame(&mut second, FrameSpec::new(2, SessionStatus::End)).await;
    let _ = read_frame(&mut second, &mut buffer)
        .await
        .expect("End must be acknowledged");
    finish(second, second_task).await;
}

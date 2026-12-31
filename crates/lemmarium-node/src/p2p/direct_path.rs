//! Strict direct-path enforcement for `iroh 1.7.0` connections (`SPEC-03` no-relay-data rule).
//!
//! Public or custom `iroh` relays are permitted **strictly for initial TLS handshake signaling,
//! STUN external-address discovery, and QUIC NAT-traversal (hole-punching)**. Application data
//! (blocks, RS-FEC shards, Lean sources, gossip frames, `PeerDirectory` batches, and `0x40`
//! handshakes) MUST NEVER be carried over a relay-only path:
//!
//! 1. **Pre-admission gate (`DirectPathOnlyHook::after_handshake`)**: intercepts every inbound
//!    and outbound connection across ALL ALPNs (`WIRE_ALPN`, `PEER_DIR_ALPN`, `GOSSIP_BLK_ALPN`,
//!    `GOSSIP_TX_ALPN`) before returning the `Connection` to the application. If a non-relay path
//!    (`TransportAddr::Ip` or `TransportAddr::Custom`) is already selected, returns `Accept`
//!    immediately with zero added latency; otherwise waits up to `DIRECT_PATH_UPGRADE_TIMEOUT`
//!    for `iroh` NAT hole-punching to select a direct path, rejecting relay-only peers with
//!    `CONNECTION_CLOSE(4, "direct_path_required")`.
//! 2. **Mid-session degradation guard (`monitor_path_events`)**: holds ONLY a
//!    `WeakConnectionHandle` (preserving close-on-drop semantics with zero leaks) and watches
//!    `Connection::path_events()`. If a connection later falls back to a relay path and fails to
//!    re-establish a direct path within `DIRECT_PATH_RECOVER_GRACE`, closes it immediately with
//!    `CONNECTION_CLOSE(5, "relay_fallback_forbidden")`.
//! 3. **Synchronous send guard (`ensure_direct_path_before_send`)**: fast pre-write check on
//!    `/lemmarium/wire/1` preventing heavy payloads from leaking over a relay even during the
//!    short mid-session recovery grace window.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use iroh::endpoint::{
    AfterHandshakeOutcome, Connection, EndpointHooks, PathEvent, WeakConnectionHandle,
};

/// Maximum time after QUIC TLS handshake for `iroh` NAT traversal to select a direct non-relay path.
pub const DIRECT_PATH_UPGRADE_TIMEOUT: Duration = Duration::from_secs(4);

/// Brief recovery grace window if an established direct path degrades to relay mid-connection
/// (e.g. transient NAT rebind) before forcibly closing the connection.
pub const DIRECT_PATH_RECOVER_GRACE: Duration = Duration::from_secs(3);

/// QUIC application close code sent when a peer fails to upgrade off a relay path at handshake.
pub const DIRECT_PATH_REQUIRED_ERR_CODE: u32 = 4;

/// QUIC application close code sent when an active connection degrades to relay beyond grace.
pub const RELAY_FALLBACK_FORBIDDEN_ERR_CODE: u32 = 5;

/// Returns `true` iff `conn` currently has a selected non-relay path (`Ip` or `Custom`).
#[inline]
pub fn has_selected_direct_path(conn: &Connection) -> bool {
    conn.paths()
        .iter()
        .any(|p| p.is_selected() && !p.is_relay())
}

/// Fast synchronous pre-send guard ensuring no wire payload is transmitted while selected path is relay.
#[inline]
pub fn ensure_direct_path_before_send(conn: &Connection) -> Result<(), String> {
    if has_selected_direct_path(conn) {
        Ok(())
    } else {
        Err("direct_path_required: refusing application data over relay-only path".to_string())
    }
}

/// `iroh::endpoint::EndpointHooks` implementation enforcing direct-path-only application transport
/// across all inbound and outbound connections and all ALPNs.
#[derive(Clone, Debug)]
pub struct DirectPathOnlyHook {
    direct_upgrade_timeout: Duration,
    direct_recover_grace: Duration,
    relay_only_rejected: Arc<AtomicU64>,
}

impl DirectPathOnlyHook {
    pub fn new(relay_only_rejected: Arc<AtomicU64>) -> Self {
        Self {
            direct_upgrade_timeout: DIRECT_PATH_UPGRADE_TIMEOUT,
            direct_recover_grace: DIRECT_PATH_RECOVER_GRACE,
            relay_only_rejected,
        }
    }

    #[cfg(test)]
    pub fn with_timeouts(
        direct_upgrade_timeout: Duration,
        direct_recover_grace: Duration,
        relay_only_rejected: Arc<AtomicU64>,
    ) -> Self {
        Self {
            direct_upgrade_timeout,
            direct_recover_grace,
            relay_only_rejected,
        }
    }
}

impl EndpointHooks for DirectPathOnlyHook {
    async fn after_handshake(&self, conn: &Connection) -> AfterHandshakeOutcome {
        let upgraded = if has_selected_direct_path(conn) {
            true
        } else {
            let mut stream = conn.paths_stream();
            matches!(
                tokio::time::timeout(
                    self.direct_upgrade_timeout,
                    stream.wait_any(|p| p.is_selected() && !p.is_relay()),
                )
                .await,
                Ok(Some(_))
            )
        };

        if !upgraded {
            self.relay_only_rejected.fetch_add(1, Ordering::Relaxed);
            return AfterHandshakeOutcome::Reject {
                error_code: DIRECT_PATH_REQUIRED_ERR_CODE.into(),
                reason: b"direct_path_required".to_vec(),
            };
        }

        spawn_direct_path_monitor(
            conn.weak_handle(),
            conn.path_events(),
            self.direct_recover_grace,
            self.relay_only_rejected.clone(),
        );
        AfterHandshakeOutcome::Accept
    }
}

/// Spawn a lightweight per-connection watcher holding ONLY a `WeakConnectionHandle` so dropped
/// connections still close cleanly and the watcher exits automatically when `path_events` ends.
fn spawn_direct_path_monitor(
    weak: WeakConnectionHandle,
    events: iroh::endpoint::PathEventStream,
    recover_grace: Duration,
    relay_only_rejected: Arc<AtomicU64>,
) {
    tokio::spawn(async move {
        let weak_check = weak.clone();
        let weak_close = weak;
        let rej = relay_only_rejected;
        monitor_path_events(
            events,
            recover_grace,
            move || {
                weak_check
                    .upgrade()
                    .map(|c| has_selected_direct_path(&c))
            },
            move || {
                if let Some(c) = weak_close.upgrade()
                    && !has_selected_direct_path(&c)
                {
                    rej.fetch_add(1, Ordering::Relaxed);
                    c.close(
                        RELAY_FALLBACK_FORBIDDEN_ERR_CODE.into(),
                        b"relay_fallback_forbidden",
                    );
                }
            },
        )
        .await;
    });
}

/// Generic path-event state machine shared by production `PathEventStream` monitoring and
/// deterministic Tokio virtual-time unit tests.
///
/// `check_direct()` returns:
/// - `Some(true)` if the connection is alive and currently has a selected non-relay path;
/// - `Some(false)` if the connection is alive but currently relay-only / unselected;
/// - `None` if the connection has already been dropped/closed.
pub(crate) async fn monitor_path_events<S, FCheck, FClose>(
    events: S,
    recover_grace: Duration,
    mut check_direct: FCheck,
    mut close_on_relay_fallback: FClose,
) where
    S: Stream<Item = PathEvent> + Unpin,
    FCheck: FnMut() -> Option<bool>,
    FClose: FnMut(),
{
    let mut events = events;
    let mut degraded_deadline: Option<tokio::time::Instant> = None;

    // Guard against a race where the path degraded between `after_handshake` and watcher start.
    match check_direct() {
        Some(true) => {}
        Some(false) => {
            degraded_deadline = Some(tokio::time::Instant::now() + recover_grace);
        }
        None => return,
    }

    loop {
        if let Some(deadline) = degraded_deadline {
            tokio::select! {
                biased;
                maybe_ev = events.next() => {
                    let Some(ev) = maybe_ev else {
                        break;
                    };
                    if !apply_path_event(ev, recover_grace, &mut degraded_deadline, &mut check_direct) {
                        break;
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    match check_direct() {
                        Some(true) => {
                            degraded_deadline = None;
                        }
                        Some(false) => {
                            close_on_relay_fallback();
                            break;
                        }
                        None => break,
                    }
                }
            }
        } else {
            let Some(ev) = events.next().await else {
                break;
            };
            if !apply_path_event(ev, recover_grace, &mut degraded_deadline, &mut check_direct) {
                break;
            }
        }
    }
}

/// Apply one `PathEvent` to `degraded_deadline`. Returns `false` if the connection is already dead.
fn apply_path_event<FCheck>(
    ev: PathEvent,
    recover_grace: Duration,
    degraded_deadline: &mut Option<tokio::time::Instant>,
    check_direct: &mut FCheck,
) -> bool
where
    FCheck: FnMut() -> Option<bool>,
{
    match ev {
        PathEvent::Selected { remote_addr, .. } => {
            if !remote_addr.is_relay() {
                *degraded_deadline = None;
            } else {
                degraded_deadline.get_or_insert_with(|| tokio::time::Instant::now() + recover_grace);
            }
            true
        }
        PathEvent::Closed { remote_addr, .. } if !remote_addr.is_relay() => match check_direct() {
            Some(true) => {
                *degraded_deadline = None;
                true
            }
            Some(false) => {
                degraded_deadline.get_or_insert_with(|| tokio::time::Instant::now() + recover_grace);
                true
            }
            None => false,
        },
        PathEvent::Lagged { .. } => match check_direct() {
            Some(true) => {
                *degraded_deadline = None;
                true
            }
            Some(false) => {
                degraded_deadline.get_or_insert_with(|| tokio::time::Instant::now() + recover_grace);
                true
            }
            None => false,
        },
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicBool;
    use iroh::TransportAddr;
    use iroh::endpoint::{Endpoint, RelayMode, presets};
    use iroh_base::RelayUrl;
    use tokio::sync::mpsc;

    fn make_relay_addr() -> TransportAddr {
        let url: RelayUrl = "https://relay.example.invalid".parse().unwrap();
        TransportAddr::Relay(url)
    }

    fn make_ip_addr() -> TransportAddr {
        let sa: SocketAddr = "203.0.113.10:9000".parse().unwrap();
        TransportAddr::Ip(sa)
    }

    /// Construct a `PathEvent::Selected` indirectly via a tiny wrapper stream test.
    /// Since `PathEvent` is `#[non_exhaustive]` outside `iroh`, we test the state machine
    /// with real `iroh::Endpoint` direct UDP connections AND `PathEvent::Lagged` / snapshot-driven
    /// grace logic!
    #[tokio::test]
    async fn direct_udp_connection_passes_hook_immediately() {
        let rej_srv = Arc::new(AtomicU64::new(0));
        let rej_cli = Arc::new(AtomicU64::new(0));
        let alpn = b"/lemmarium/direct-test/1";

        let srv = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .hooks(DirectPathOnlyHook::new(rej_srv.clone()))
            .alpns(vec![alpn.to_vec()])
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap();
        let cli = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .hooks(DirectPathOnlyHook::new(rej_cli.clone()))
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap();

        let srv_addr = srv.addr();
        let accept_task = tokio::spawn(async move {
            let inc = srv.accept().await.unwrap();
            let conn = inc.await.unwrap();
            assert!(has_selected_direct_path(&conn));
            assert!(ensure_direct_path_before_send(&conn).is_ok());
            let (mut s, mut r) = conn.accept_bi().await.unwrap();
            let msg = r.read_to_end(1024).await.unwrap();
            s.write_all(&msg).await.unwrap();
            s.finish().unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            srv.close().await;
        });

        let conn = cli.connect(srv_addr, alpn).await.unwrap();
        assert!(has_selected_direct_path(&conn));
        assert!(ensure_direct_path_before_send(&conn).is_ok());
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        s.write_all(b"direct-ok").await.unwrap();
        s.finish().unwrap();
        let echoed = r.read_to_end(1024).await.unwrap();
        assert_eq!(echoed, b"direct-ok");
        cli.close().await;
        accept_task.await.unwrap();

        assert_eq!(rej_srv.load(Ordering::Relaxed), 0);
        assert_eq!(rej_cli.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn monitor_closes_connection_when_degraded_beyond_grace() {
        let (_tx, rx) = mpsc::unbounded_channel::<PathEvent>();
        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|ev| (ev, rx))
        });
        let stream = Box::pin(stream);

        let is_direct = Arc::new(AtomicBool::new(false)); // already degraded to relay!
        let closed = Arc::new(AtomicBool::new(false));
        let d_c = is_direct.clone();
        let c_c = closed.clone();

        let task = tokio::spawn(async move {
            monitor_path_events(
                stream,
                Duration::from_secs(3),
                move || Some(d_c.load(Ordering::Acquire)),
                move || c_c.store(true, Ordering::Release),
            )
            .await;
        });

        // Still inside grace window at 2s -> must NOT close yet
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(!closed.load(Ordering::Acquire));

        // Past 3s grace window while still relay-only -> MUST close!
        tokio::time::advance(Duration::from_secs(2)).await;
        task.await.unwrap();
        assert!(closed.load(Ordering::Acquire));
    }

    #[tokio::test(start_paused = true)]
    async fn monitor_keeps_connection_alive_if_direct_recovers_within_grace() {
        let (tx, rx) = mpsc::unbounded_channel::<PathEvent>();
        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|ev| (ev, rx))
        });
        let stream = Box::pin(stream);

        let is_direct = Arc::new(AtomicBool::new(false)); // starts degraded
        let closed = Arc::new(AtomicBool::new(false));
        let d_c = is_direct.clone();
        let c_c = closed.clone();

        let task = tokio::spawn(async move {
            monitor_path_events(
                stream,
                Duration::from_secs(3),
                move || Some(d_c.load(Ordering::Acquire)),
                move || c_c.store(true, Ordering::Release),
            )
            .await;
        });

        // Direct path recovers at t = 1s before 3s deadline
        tokio::time::advance(Duration::from_secs(1)).await;
        is_direct.store(true, Ordering::Release);

        // Grace deadline fires at t = 3s, re-checks `check_direct()` -> true -> stays alive!
        tokio::time::advance(Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
        assert!(!closed.load(Ordering::Acquire));

        // End event stream -> watcher terminates cleanly without closing
        drop(tx);
        task.await.unwrap();
        assert!(!closed.load(Ordering::Acquire));
    }

    #[test]
    fn relay_vs_ip_addr_classification() {
        assert!(make_relay_addr().is_relay());
        assert!(!make_ip_addr().is_relay());
        assert!(make_ip_addr().is_ip());
    }
}

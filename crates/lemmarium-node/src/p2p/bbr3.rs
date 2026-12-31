//! Production QUIC BBRv3 congestion control configuration (SPEC-01 §0.4).

use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::QuicTransportConfig;
use noq_proto::congestion::{Bbr3Config, Controller, ControllerFactory, ControllerMetrics};

/// Idle-safe wrapper around `noq-proto 1.7.0`'s IETF `Bbr3` congestion controller.
///
/// Fixes an upstream `noq-proto 1.7.0` interaction on long-lived sparse blockchain P2P connections:
/// `noq-proto` only marks `Bbr3.app_limited` inside `on_end_acks` (after ACK receipt) rather than
/// at send time (`MarkConnectionAppLimited`). After tens of seconds of tiny `500 B` BFT votes and
/// keep-alives, `Bbr3` stamps the first post-idle packet `is_app_limited = false`, exits `Startup`
/// prematurely at `max_bw ~ 10-50 KB/s` (`cwnd = 4 * SMSS`), and traps subsequent `3-4 MiB` block
/// proposals at `~50 KB/s` (`> 25s` timeout).
///
/// When a real bulk burst begins (`bytes >= 1000` or `on_cwnd_limited`) after `>= 3s` of idle/vote
/// traffic while the window/pacing rate has collapsed (`< 32 KiB` or `< 250 KB/s`), `LemmariumBbr3`
/// cleanly resets into fresh IETF `Bbr3` `Startup` (`initial_window = 64 KiB`), while leaving active
/// bulk transfers 100% pure unmodified IETF `Bbr3`.
#[derive(Clone, Debug)]
struct LemmariumBbr3Factory {
    inner: Arc<Bbr3Config>,
}

impl ControllerFactory for LemmariumBbr3Factory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let inner = self.inner.clone().build(now, current_mtu);
        Box::new(LemmariumBbr3 {
            config: self.inner.clone(),
            mtu: current_mtu,
            inner,
            last_now: now,
            last_bulk_activity: None,
        })
    }
}

#[derive(Debug)]
struct LemmariumBbr3 {
    config: Arc<Bbr3Config>,
    mtu: u16,
    inner: Box<dyn Controller>,
    last_now: Instant,
    last_bulk_activity: Option<Instant>,
}

impl LemmariumBbr3 {
    fn maybe_recover_from_idle_collapse(&mut self, now: Instant) {
        let idle_long = self
            .last_bulk_activity
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(3));
        if idle_long {
            let collapsed = self.inner.window() < 32 * 1024
                || self
                    .inner
                    .metrics()
                    .pacing_rate
                    .is_some_and(|r| r < 250_000);
            if collapsed {
                self.inner = self.config.clone().build(now, self.mtu);
            }
        }
        self.last_bulk_activity = Some(now);
    }
}

impl Controller for LemmariumBbr3 {
    fn on_sent(&mut self, now: Instant, bytes: u64, largest_pn: u64) {
        self.last_now = now;
        if bytes >= 1_000 {
            self.maybe_recover_from_idle_collapse(now);
        }
        self.inner.on_sent(now, bytes, largest_pn);
    }

    fn on_packet_sent(&mut self, now: Instant, bytes: u16, pn: u64) {
        self.last_now = now;
        if bytes >= 1_000 {
            self.maybe_recover_from_idle_collapse(now);
        }
        self.inner.on_packet_sent(now, bytes, pn);
    }

    fn on_cwnd_limited(&mut self) {
        let now = self.last_now;
        self.maybe_recover_from_idle_collapse(now);
        self.inner.on_cwnd_limited();
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        pn: u64,
        app_limited: bool,
        rtt: &noq_proto::RttEstimator,
    ) {
        self.last_now = now;
        let idle_vote = self
            .last_bulk_activity
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(1));
        self.inner
            .on_ack(now, sent, bytes, pn, app_limited || idle_vote, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.last_now = now;
        let idle_vote = in_flight < 16 * 1024
            && self
                .last_bulk_activity
                .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(1));
        self.inner
            .on_end_acks(now, in_flight, app_limited || idle_vote, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        is_ecn: bool,
        lost_bytes: u64,
        largest_lost_pn: u64,
    ) {
        self.last_now = now;
        self.inner.on_congestion_event(
            now,
            sent,
            is_persistent_congestion,
            is_ecn,
            lost_bytes,
            largest_lost_pn,
        );
    }

    fn on_packet_lost(&mut self, lost_bytes: u16, pn: u64, now: Instant) {
        self.last_now = now;
        self.inner.on_packet_lost(lost_bytes, pn, now);
    }

    fn on_spurious_congestion_event(&mut self) {
        self.inner.on_spurious_congestion_event();
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
        self.inner.on_mtu_update(new_mtu);
    }

    fn on_ack_frequency_update(
        &mut self,
        ack_eliciting_threshold: u64,
        requested_max_ack_delay: Duration,
    ) {
        self.inner
            .on_ack_frequency_update(ack_eliciting_threshold, requested_max_ack_delay);
    }

    fn window(&self) -> u64 {
        self.inner.window()
    }

    fn metrics(&self) -> ControllerMetrics {
        self.inner.metrics()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            config: self.config.clone(),
            mtu: self.mtu,
            inner: self.inner.clone_box(),
            last_now: self.last_now,
            last_bulk_activity: self.last_bulk_activity,
        })
    }

    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

/// Build Lemmarium's mandatory QUIC BBRv3 transport config (`SPEC-01 §0.4`).
///
/// Uses `LemmariumBbr3Factory` (idle-safe IETF BBRv3 with `64 KiB` initial window), paired with
/// per-stream RFC 9218 stream priorities (`+10` BFT/control, `0` S2d 256 KiB shards, `-5` `0x74`
/// fallback) in `wire.rs`.
pub fn lemmarium_bbr3_quic_config() -> QuicTransportConfig {
    let mut bbr3 = Bbr3Config::default();
    // 64 KiB initial window prevents multi-second cold-start ramp on 500-1000 ms intercontinental links.
    bbr3.initial_window(64 * 1024);
    let factory = LemmariumBbr3Factory {
        inner: Arc::new(bbr3),
    };
    QuicTransportConfig::builder()
        .congestion_controller_factory(Arc::new(factory))
        .send_window(8 * 1024 * 1024)
        .keep_alive_interval(Duration::from_secs(2))
        .max_idle_timeout(Some(
            Duration::from_secs(12)
                .try_into()
                .expect("valid idle timeout"),
        ))
        .build()
}


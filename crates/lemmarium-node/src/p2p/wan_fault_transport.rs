//! Multi-Continent Asymmetric WAN Fault-Injection `CustomTransport` for real `iroh 1.7.0` QUIC BBRv3.
//!
//! Runs the 100% real `iroh` + `noq` QUIC BBRv3 + TLS 1.3 + `iroh-gossip` stack over an in-process
//! programmable virtual WAN supporting:
//! - Realistic continental pairwise RTT matrix (CN/US/EU/SA: `30ms` intra-region, `200ms` CN-US,
//!   `500ms` CN-EU, `1000ms` EU-SA) + jitter
//! - Per-node NIC bandwidth shaping (e.g. `40 Mbps` home broadband) with bounded tail-drop queues
//! - Seeded UDP packet loss (random + 2-state Gilbert-Elliott burst loss) and packet reordering
//! - Hot-toggleable live hard network partitions (split-brain & heal) and sudden node death/isolation

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::address_lookup::{AddressLookup, EndpointData, EndpointInfo, Item};
use iroh::endpoint::transports::{CustomEndpoint, CustomSender, CustomTransport, RecvInfo, Transmit};
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointId, RelayMode, SecretKey};
use iroh_base::{CustomAddr, TransportAddr};
use tokio::sync::{Notify, mpsc};

pub const WAN_FAULT_TRANSPORT_ID: u64 = 0x22;

pub use super::bbr3::lemmarium_bbr3_quic_config;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Region {
    Cn,
    Us,
    Eu,
    Sa,
}

impl Region {
    /// Realistic one-way intercontinental propagation delay in ms (RTT = 2 * one-way).
    pub fn one_way_ms(a: Region, b: Region) -> u64 {
        use Region::*;
        match (a, b) {
            (Cn, Cn) | (Us, Us) | (Eu, Eu) | (Sa, Sa) => 15, // 30 ms intra-region RTT
            (Cn, Us) | (Us, Cn) => 100,                      // 200 ms CN <-> US RTT
            (Cn, Eu) | (Eu, Cn) => 250,                      // 500 ms CN <-> EU RTT
            (Us, Eu) | (Eu, Us) => 60,                       // 120 ms US <-> EU RTT
            (Us, Sa) | (Sa, Us) => 90,                       // 180 ms US <-> SA RTT
            (Eu, Sa) | (Sa, Eu) => 500,                      // 1000 ms East-EU <-> SA worst-case RTT
            (Cn, Sa) | (Sa, Cn) => 350,                      // 700 ms CN <-> SA RTT
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct WanFaultProfile {
    /// Per-node symmetric NIC rate cap in bits/sec (`0` = unthrottled).
    pub bandwidth_bps: u64,
    /// Scale factor on `Region::one_way_ms` in basis points (`10_000` = 100% real WAN, `2_000` = 20% fast CI).
    pub latency_scale_bps: u64,
    /// Extra uniform jitter in ms (`0..=jitter_ms`).
    pub jitter_ms: u64,
    /// Random UDP packet drop probability in basis points (`300` = 3.0% loss).
    pub loss_bps: u32,
    /// Gilbert-Elliott burst-loss enter probability in bps (`0` = disabled).
    pub burst_enter_bps: u32,
    /// Gilbert-Elliott burst-loss stay probability in bps (`7_000` = 70% burst continuation).
    pub burst_stay_bps: u32,
    /// Packet reorder probability in bps (`50` = 0.5% packets delayed by extra `4 ms` without advancing FIFO watermark).
    pub reorder_bps: u32,
    /// Per-node NIC queue cap in bytes (tail-drop on overflow).
    pub nic_queue_bytes: usize,
}

impl WanFaultProfile {
    /// Global 4-continent WAN with 40 Mbps home broadband, real 200ms/500ms/1000ms RTT,
    /// ~1.5% one-way (~3.0% round-trip) random + Gilbert-Elliott burst loss, and 0.5% ECMP reorder!
    pub fn global_40mbps_lossy(latency_scale_bps: u64) -> Self {
        Self {
            bandwidth_bps: 40_000_000,
            latency_scale_bps,
            jitter_ms: 12,
            loss_bps: 100,        // 1.0% baseline random loss per direction
            burst_enter_bps: 20,  // 0.2% chance to enter Gilbert-Elliott burst (~+0.5% loss)
            burst_stay_bps: 6000, // 60% stay in burst (~2.5 pkt avg burst -> ~3.0% round-trip loss)
            reorder_bps: 50,      // 0.5% out-of-order ECMP delivery
            nic_queue_bytes: 2 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Default)]
pub struct WanNodeStats {
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_packets: AtomicU64,
    pub rx_packets: AtomicU64,
    pub loss_dropped: AtomicU64,
    pub queue_dropped: AtomicU64,
    pub partition_dropped: AtomicU64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct WanNodeStatsSnapshot {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub loss_dropped: u64,
    pub queue_dropped: u64,
    pub partition_dropped: u64,
}

impl WanNodeStats {
    pub fn snapshot(&self) -> WanNodeStatsSnapshot {
        WanNodeStatsSnapshot {
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            loss_dropped: self.loss_dropped.load(Ordering::Relaxed),
            queue_dropped: self.queue_dropped.load(Ordering::Relaxed),
            partition_dropped: self.partition_dropped.load(Ordering::Relaxed),
        }
    }
}

struct FastRng(u64);
impl FastRng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_bps(&mut self) -> u32 {
        (self.next_u64() % 10_000) as u32
    }
}

#[derive(Debug, Clone)]
struct WirePacket {
    from: EndpointId,
    to: EndpointId,
    data: Bytes,
}

#[derive(Debug)]
struct BoundedQueue {
    buf: Mutex<VecDeque<WirePacket>>,
    queued_bytes: AtomicUsize,
    max_bytes: usize,
    notify: Notify,
}

impl BoundedQueue {
    fn new(max_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            buf: Mutex::new(VecDeque::new()),
            queued_bytes: AtomicUsize::new(0),
            max_bytes,
            notify: Notify::new(),
        })
    }

    fn try_push(&self, pkt: WirePacket) -> bool {
        let len = pkt.data.len();
        let prev = self.queued_bytes.fetch_add(len, Ordering::AcqRel);
        if prev + len > self.max_bytes {
            self.queued_bytes.fetch_sub(len, Ordering::AcqRel);
            return false;
        }
        self.buf.lock().unwrap().push_back(pkt);
        self.notify.notify_one();
        true
    }

    async fn pop(&self, stopped: &AtomicBool) -> Option<WirePacket> {
        loop {
            if stopped.load(Ordering::Acquire) {
                return None;
            }
            let notified = self.notify.notified();
            if let Some(pkt) = self.buf.lock().unwrap().pop_front() {
                self.queued_bytes.fetch_sub(pkt.data.len(), Ordering::AcqRel);
                return Some(pkt);
            }
            if stopped.load(Ordering::Acquire) {
                return None;
            }
            notified.await;
        }
    }
}

struct TokenBucket {
    bytes_per_sec: f64,
    burst_bytes: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(bandwidth_bps: u64) -> Self {
        let bytes_per_sec = (bandwidth_bps as f64) / 8.0;
        let burst_bytes = (bytes_per_sec * 0.025).max(32_768.0);
        Self {
            bytes_per_sec,
            burst_bytes,
            tokens: burst_bytes,
            last: Instant::now(),
        }
    }

    async fn consume(&mut self, wire_len: usize) {
        if self.bytes_per_sec <= 0.0 {
            return;
        }
        let now = Instant::now();
        let dt = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * self.bytes_per_sec).min(self.burst_bytes);
        self.tokens -= wire_len as f64;
        if self.tokens < 0.0 {
            let deficit = (-self.tokens) / self.bytes_per_sec;
            tokio::time::sleep(Duration::from_secs_f64(deficit)).await;
            let after = Instant::now();
            let actual_dt = after.duration_since(self.last).as_secs_f64();
            self.last = after;
            self.tokens = (self.tokens + actual_dt * self.bytes_per_sec).min(self.burst_bytes);
        }
    }
}

#[derive(Debug)]
struct VirtualNic {
    region: Region,
    egress: Arc<BoundedQueue>,
    deliver_tx: mpsc::Sender<WirePacket>,
    deliver_rx: Mutex<Option<mpsc::Receiver<WirePacket>>>,
    stats: Arc<WanNodeStats>,
}

#[derive(Debug, Default)]
struct FaultState {
    partition: Option<(BTreeSet<EndpointId>, BTreeSet<EndpointId>)>,
    isolated: BTreeSet<EndpointId>,
}

impl FaultState {
    fn is_blocked(&self, a: &EndpointId, b: &EndpointId) -> bool {
        if self.isolated.contains(a) || self.isolated.contains(b) {
            return true;
        }
        if let Some((ga, gb)) = &self.partition
            && ((ga.contains(a) && gb.contains(b)) || (gb.contains(a) && ga.contains(b)))
        {
            return true;
        }
        false
    }
}

#[derive(Debug)]
struct WanInner {
    profile: WanFaultProfile,
    nodes: RwLock<BTreeMap<EndpointId, Arc<VirtualNic>>>,
    faults: RwLock<FaultState>,
    stopped: Arc<AtomicBool>,
}

#[derive(Debug, Clone)]
pub struct WanFaultNetwork {
    inner: Arc<WanInner>,
}

impl WanFaultNetwork {
    pub fn new(profile: WanFaultProfile) -> Self {
        Self {
            inner: Arc::new(WanInner {
                profile,
                nodes: RwLock::new(BTreeMap::new()),
                faults: RwLock::new(FaultState::default()),
                stopped: Arc::new(AtomicBool::new(false)),
            }),
        }
    }

    /// Inject a hard bidirectional split-brain partition between `group_a` and `group_b`.
    pub fn set_partition(&self, group_a: BTreeSet<EndpointId>, group_b: BTreeSet<EndpointId>) {
        self.inner.faults.write().unwrap().partition = Some((group_a, group_b));
    }

    pub fn heal_partition(&self) {
        self.inner.faults.write().unwrap().partition = None;
    }

    pub fn isolate_node(&self, id: EndpointId) {
        self.inner.faults.write().unwrap().isolated.insert(id);
    }

    pub fn reconnect_node(&self, id: EndpointId) {
        self.inner.faults.write().unwrap().isolated.remove(&id);
    }

    pub fn shutdown(&self) {
        self.inner.stopped.store(true, Ordering::Release);
        for nic in self.inner.nodes.read().unwrap().values() {
            nic.egress.notify.notify_waiters();
        }
    }

    pub fn collect_stats(&self) -> BTreeMap<EndpointId, WanNodeStatsSnapshot> {
        self.inner
            .nodes
            .read()
            .unwrap()
            .iter()
            .map(|(id, nic)| (*id, nic.stats.snapshot()))
            .collect()
    }

    pub fn spawn_endpoint(&self, secret_key: SecretKey, region: Region) -> impl std::future::Future<Output = io::Result<Endpoint>> + Send {
        let net = self.clone();
        async move {
            let id = secret_key.public();
            let transport = net.register_node(id, region)?;
            Endpoint::builder(presets::Minimal)
                .secret_key(secret_key)
                .relay_mode(RelayMode::Disabled)
                .transport_config(lemmarium_bbr3_quic_config())
                .clear_ip_transports()
                .add_custom_transport(transport)
                .address_lookup(WanAddressLookup {
                    network: net.clone(),
                })
                .bind()
                .await
                .map_err(|e| io::Error::other(e.to_string()))
        }
    }

    fn register_node(&self, id: EndpointId, region: Region) -> io::Result<Arc<WanCustomTransport>> {
        let profile = self.inner.profile;
        let (deliver_tx, deliver_rx) = mpsc::channel(8192);
        let nic = Arc::new(VirtualNic {
            region,
            egress: BoundedQueue::new(profile.nic_queue_bytes),
            deliver_tx,
            deliver_rx: Mutex::new(Some(deliver_rx)),
            stats: Arc::new(WanNodeStats::default()),
        });
        {
            let mut g = self.inner.nodes.write().unwrap();
            if g.contains_key(&id) {
                return Err(io::Error::other("duplicate endpoint in WanFaultNetwork"));
            }
            g.insert(id, nic.clone());
        }

        // Per-NIC min-heap propagation delay pipe: preserves strict `(ready_at, seq)` FIFO order
        // without spawning one Tokio timer task per UDP datagram!
        struct ScheduledPacket {
            ready_at: Instant,
            seq: u64,
            pkt: WirePacket,
        }

        let (pipe_tx, mut pipe_rx) = mpsc::unbounded_channel::<(Arc<VirtualNic>, ScheduledPacket)>();
        let stop_pipe = self.inner.stopped.clone();
        let net_pipe = self.clone();
        tokio::spawn(async move {
            let mut heap: BinaryHeap<Reverse<(Instant, u64, usize)>> = BinaryHeap::new();
            let mut slots: HashMap<usize, (Arc<VirtualNic>, WirePacket)> = HashMap::new();
            let mut next_slot: usize = 0;

            loop {
                if stop_pipe.load(Ordering::Acquire) {
                    break;
                }
                let now = Instant::now();
                while let Some(&Reverse((ready_at, _, slot_id))) = heap.peek() {
                    if ready_at > now {
                        break;
                    }
                    heap.pop();
                    if let Some((dst_c, pkt)) = slots.remove(&slot_id) {
                        if !net_pipe
                            .inner
                            .faults
                            .read()
                            .unwrap()
                            .is_blocked(&pkt.from, &pkt.to)
                        {
                            let len = pkt.data.len() as u64;
                            if dst_c.deliver_tx.try_send(pkt).is_ok() {
                                dst_c.stats.rx_bytes.fetch_add(len, Ordering::Relaxed);
                                dst_c.stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                            } else {
                                dst_c.stats.queue_dropped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }

                let next_wake = heap.peek().map(|Reverse((t, _, _))| *t);
                match next_wake {
                    Some(t) => {
                        tokio::select! {
                            biased;
                            msg = pipe_rx.recv() => {
                                let Some((dst_c, sp)) = msg else { break; };
                                let sid = next_slot;
                                next_slot = next_slot.wrapping_add(1);
                                heap.push(Reverse((sp.ready_at, sp.seq, sid)));
                                slots.insert(sid, (dst_c, sp.pkt));
                                while let Ok((dst2, sp2)) = pipe_rx.try_recv() {
                                    let sid2 = next_slot;
                                    next_slot = next_slot.wrapping_add(1);
                                    heap.push(Reverse((sp2.ready_at, sp2.seq, sid2)));
                                    slots.insert(sid2, (dst2, sp2.pkt));
                                }
                            }
                            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(t)) => {}
                        }
                    }
                    None => match pipe_rx.recv().await {
                        Some((dst_c, sp)) => {
                            let sid = next_slot;
                            next_slot = next_slot.wrapping_add(1);
                            heap.push(Reverse((sp.ready_at, sp.seq, sid)));
                            slots.insert(sid, (dst_c, sp.pkt));
                        }
                        None => break,
                    },
                }
            }
        });

        // Egress pacing + per-flow FIFO delay + loss + explicit reorder worker
        let net_eg = self.clone();
        let nic_eg = nic.clone();
        let stop_eg = self.inner.stopped.clone();
        tokio::spawn(async move {
            let mut bucket = TokenBucket::new(profile.bandwidth_bps);
            let mut rng = FastRng(u64::from_be_bytes(id.as_bytes()[0..8].try_into().unwrap()) ^ 0x9E37_79B9_7F4A_7C15);
            let mut in_burst = false;
            let mut last_ready_per_dst: HashMap<EndpointId, Instant> = HashMap::new();
            let mut seq: u64 = 0;
            while let Some(pkt) = nic_eg.egress.pop(&stop_eg).await {
                bucket.consume(pkt.data.len() + 28).await;
                nic_eg.stats.tx_bytes.fetch_add(pkt.data.len() as u64, Ordering::Relaxed);
                nic_eg.stats.tx_packets.fetch_add(1, Ordering::Relaxed);

                // Check hard partition / isolation
                if net_eg.inner.faults.read().unwrap().is_blocked(&pkt.from, &pkt.to) {
                    nic_eg.stats.partition_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                // Gilbert-Elliott burst loss + random loss
                let mut dropped = false;
                if in_burst {
                    dropped = true;
                    if rng.next_bps() >= profile.burst_stay_bps {
                        in_burst = false;
                    }
                } else if profile.burst_enter_bps > 0 && rng.next_bps() < profile.burst_enter_bps {
                    in_burst = true;
                    dropped = true;
                } else if profile.loss_bps > 0 && rng.next_bps() < profile.loss_bps {
                    dropped = true;
                }
                if dropped {
                    nic_eg.stats.loss_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                let dst_nic = net_eg.inner.nodes.read().unwrap().get(&pkt.to).cloned();
                let Some(dst) = dst_nic else {
                    continue;
                };

                let base_one_way = Region::one_way_ms(nic_eg.region, dst.region);
                let scaled_ms = (base_one_way * profile.latency_scale_bps) / 10_000;
                let jitter = if profile.jitter_ms > 0 {
                    rng.next_u64() % (profile.jitter_ms + 1)
                } else {
                    0
                };
                let is_reordered = profile.reorder_bps > 0 && rng.next_bps() < profile.reorder_bps;
                let raw_ready = Instant::now() + Duration::from_millis((scaled_ms + jitter).max(1));
                let prev_ready = last_ready_per_dst.get(&pkt.to).copied().unwrap_or(raw_ready);
                let ready_at = if is_reordered {
                    // Explicit out-of-order ECMP fault: delay this packet by +4 ms without advancing FIFO watermark.
                    raw_ready.max(prev_ready) + Duration::from_millis(4)
                } else {
                    // Normal router jitter preserves per-link FIFO order (prevents bogus 50% QUIC RFC 9002 loss!).
                    let fifo_ready = raw_ready.max(prev_ready);
                    last_ready_per_dst.insert(pkt.to, fifo_ready);
                    fifo_ready
                };
                seq = seq.wrapping_add(1);
                let _ = pipe_tx.send((
                    dst,
                    ScheduledPacket {
                        ready_at,
                        seq,
                        pkt,
                    },
                ));
            }
        });

        let custom_addr = to_custom_addr(id);
        Ok(Arc::new(WanCustomTransport {
            id,
            addr_watch: n0_watcher::Watchable::new(vec![custom_addr]),
            nic,
        }))
    }
}

pub fn to_custom_addr(id: EndpointId) -> CustomAddr {
    CustomAddr::from((WAN_FAULT_TRANSPORT_ID, &id.as_bytes()[..]))
}

fn parse_custom_addr(addr: &CustomAddr) -> io::Result<EndpointId> {
    if addr.id() != WAN_FAULT_TRANSPORT_ID {
        return Err(io::Error::other("unexpected wan custom transport id"));
    }
    let key_bytes: &[u8; 32] = addr
        .data()
        .try_into()
        .map_err(|_| io::Error::other("bad endpoint id len"))?;
    EndpointId::from_bytes(key_bytes).map_err(|_| io::Error::other("bad endpoint id"))
}

#[derive(Debug, Clone)]
struct WanAddressLookup {
    network: WanFaultNetwork,
}

impl AddressLookup for WanAddressLookup {
    fn publish(&self, _data: &EndpointData) {}

    fn resolve(
        &self,
        endpoint_id: EndpointId,
    ) -> Option<n0_future::stream::Boxed<Result<Item, iroh::address_lookup::Error>>> {
        let exists = self
            .network
            .inner
            .nodes
            .read()
            .unwrap()
            .contains_key(&endpoint_id);
        if exists {
            Some(Box::pin(n0_future::stream::once(Ok(Item::new(
                EndpointInfo {
                    endpoint_id,
                    data: EndpointData::from_iter([TransportAddr::Custom(to_custom_addr(
                        endpoint_id,
                    ))]),
                },
                "wan-fault-lookup",
                None,
            )))))
        } else {
            None
        }
    }
}

#[derive(Debug)]
struct WanCustomTransport {
    id: EndpointId,
    addr_watch: n0_watcher::Watchable<Vec<CustomAddr>>,
    nic: Arc<VirtualNic>,
}

impl CustomTransport for WanCustomTransport {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        let rx = self
            .nic
            .deliver_rx
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| io::Error::other("WanCustomTransport already bound"))?;
        Ok(Box::new(WanCustomEndpoint {
            id: self.id,
            addr_watch: self.addr_watch.clone(),
            nic: self.nic.clone(),
            deliver_rx: rx,
        }))
    }
}

#[derive(Debug)]
struct WanCustomEndpoint {
    id: EndpointId,
    addr_watch: n0_watcher::Watchable<Vec<CustomAddr>>,
    nic: Arc<VirtualNic>,
    deliver_rx: mpsc::Receiver<WirePacket>,
}

#[derive(Debug)]
struct WanCustomSender {
    id: EndpointId,
    nic: Arc<VirtualNic>,
}

impl CustomSender for WanCustomSender {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        addr.id() == WAN_FAULT_TRANSPORT_ID
    }

    fn poll_send(
        &self,
        _cx: &mut Context<'_>,
        dst: &CustomAddr,
        _src: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        let to_id = parse_custom_addr(dst)?;
        let seg_size = transmit.segment_size.unwrap_or(transmit.contents.len()).max(1);
        for slice in transmit.contents.chunks(seg_size) {
            let pkt = WirePacket {
                from: self.id,
                to: to_id,
                data: Bytes::copy_from_slice(slice),
            };
            if !self.nic.egress.try_push(pkt) {
                self.nic.stats.queue_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl CustomEndpoint for WanCustomEndpoint {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.addr_watch.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(WanCustomSender {
            id: self.id,
            nic: self.nic.clone(),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        let n = bufs.len();
        if n == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut packets = Vec::with_capacity(n.min(32));
        match self.deliver_rx.poll_recv_many(cx, &mut packets, n) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(0) => return Poll::Ready(Err(io::Error::other("wan channel closed"))),
            Poll::Ready(_) => {}
        }
        let mut count = 0;
        let local_addr = to_custom_addr(self.id);
        for (i, pkt) in packets.into_iter().enumerate() {
            if bufs[i].len() < pkt.data.len() {
                continue;
            }
            bufs[i][..pkt.data.len()].copy_from_slice(&pkt.data);
            recv_infos[count] = RecvInfo::new(to_custom_addr(pkt.from), Some(local_addr.clone()));
            metas[count].len = pkt.data.len();
            metas[count].stride = pkt.data.len();
            count += 1;
        }
        if count > 0 {
            Poll::Ready(Ok(count))
        } else {
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies `noq` IETF BBRv3 sustains multi-Mbps throughput over lossy `500 ms` CN<->EU WAN
    /// (whereas CUBIC collapses below 1 Mbps under identical 1.5% loss!).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bbr3_sustains_throughput_over_500ms_lossy_wan() {
        let prof = WanFaultProfile::global_40mbps_lossy(10_000);
        let net = WanFaultNetwork::new(prof);
        let sk_a = SecretKey::from_bytes(&[0x11; 32]);
        let sk_b = SecretKey::from_bytes(&[0x22; 32]);
        let id_a = sk_a.public();
        let id_b = sk_b.public();
        let tr_a = net.register_node(id_a, Region::Cn).unwrap();
        let tr_b = net.register_node(id_b, Region::Eu).unwrap();
        let ep_a = Endpoint::builder(presets::Minimal)
            .secret_key(sk_a)
            .relay_mode(RelayMode::Disabled)
            .transport_config(lemmarium_bbr3_quic_config())
            .clear_ip_transports()
            .add_custom_transport(tr_a)
            .address_lookup(WanAddressLookup {
                network: net.clone(),
            })
            .bind()
            .await
            .unwrap();
        let ep_b = Endpoint::builder(presets::Minimal)
            .secret_key(sk_b)
            .alpns(vec![b"/diag/1".to_vec()])
            .relay_mode(RelayMode::Disabled)
            .transport_config(lemmarium_bbr3_quic_config())
            .clear_ip_transports()
            .add_custom_transport(tr_b)
            .address_lookup(WanAddressLookup {
                network: net.clone(),
            })
            .bind()
            .await
            .unwrap();

        let ep_b2 = ep_b.clone();
        let srv = tokio::spawn(async move {
            let inc = ep_b2.accept().await.unwrap();
            let conn = inc.await.unwrap();
            let (mut s, mut r) = conn.accept_bi().await.unwrap();
            let mut req = [0u8; 1];
            r.read_exact(&mut req).await.unwrap();
            let payload = vec![0xABu8; 1024 * 1024]; // 1 MiB
            s.write_all(&payload).await.unwrap();
            s.finish().unwrap();
            let _ = s.stopped().await;
        });

        let conn = ep_a.connect(id_b, b"/diag/1").await.unwrap();
        let t0 = Instant::now();
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        s.write_all(&[1u8]).await.unwrap();
        s.finish().unwrap();
        let mut buf = vec![0u8; 1024 * 1024];
        tokio::time::timeout(Duration::from_secs(8), r.read_exact(&mut buf))
            .await
            .expect("BBRv3 must transfer 1 MiB over 500ms 1.5% lossy WAN within 8s")
            .unwrap();
        let dt = t0.elapsed().as_secs_f64();
        assert!(dt < 6.0, "expected BBRv3 1 MiB over 500ms lossy WAN < 6s, got {dt:.2}s");
        srv.abort();
        net.shutdown();
        ep_a.close().await;
        ep_b.close().await;
    }

    /// Regression test for upstream `noq-proto 1.7.0` `Bbr3` idle-connection Startup exit bug:
    /// after 4.5s of tiny 200-byte BFT vote traffic on a 500 ms lossy WAN link, a subsequent 1 MiB
    /// block proposal MUST still transfer at multi-Mbps (instead of collapsing to ~50 KB/s!).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bbr3_recovers_full_throughput_after_idle_vote_phase() {
        let prof = WanFaultProfile::global_40mbps_lossy(10_000);
        let net = WanFaultNetwork::new(prof);
        let sk_a = SecretKey::from_bytes(&[0x33; 32]);
        let sk_b = SecretKey::from_bytes(&[0x44; 32]);
        let id_a = sk_a.public();
        let id_b = sk_b.public();
        let tr_a = net.register_node(id_a, Region::Cn).unwrap();
        let tr_b = net.register_node(id_b, Region::Eu).unwrap();
        let ep_a = Endpoint::builder(presets::Minimal)
            .secret_key(sk_a)
            .relay_mode(RelayMode::Disabled)
            .transport_config(lemmarium_bbr3_quic_config())
            .clear_ip_transports()
            .add_custom_transport(tr_a)
            .address_lookup(WanAddressLookup {
                network: net.clone(),
            })
            .bind()
            .await
            .unwrap();
        let ep_b = Endpoint::builder(presets::Minimal)
            .secret_key(sk_b)
            .alpns(vec![b"/diag/idle".to_vec()])
            .relay_mode(RelayMode::Disabled)
            .transport_config(lemmarium_bbr3_quic_config())
            .clear_ip_transports()
            .add_custom_transport(tr_b)
            .address_lookup(WanAddressLookup {
                network: net.clone(),
            })
            .bind()
            .await
            .unwrap();

        let ep_b2 = ep_b.clone();
        let srv = tokio::spawn(async move {
            let inc = ep_b2.accept().await.unwrap();
            let conn = inc.await.unwrap();
            loop {
                let Ok((mut s, mut r)) = conn.accept_bi().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 4];
                    if r.read_exact(&mut len_buf).await.is_ok() {
                        let n = u32::from_be_bytes(len_buf) as usize;
                        let mut body = vec![0u8; n];
                        if r.read_exact(&mut body).await.is_ok() {
                            let _ = s.write_all(&[1u8]).await;
                            let _ = s.finish();
                        }
                    }
                });
            }
        });

        let conn = ep_a.connect(id_b, b"/diag/idle").await.unwrap();
        // Phase 1: 4.5s of sparse tiny 200-byte BFT votes (poisons raw noq-proto 1.7.0 Bbr3!)
        for _ in 0..9 {
            let (mut s, mut r) = conn.open_bi().await.unwrap();
            let msg = vec![0x62u8; 200];
            s.write_all(&(msg.len() as u32).to_be_bytes()).await.unwrap();
            s.write_all(&msg).await.unwrap();
            s.finish().unwrap();
            let mut ack = [0u8; 1];
            let _ = r.read_exact(&mut ack).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        // Phase 2: Sudden 1 MiB heavy block proposal over the SAME long-lived connection!
        let t0 = Instant::now();
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let block = vec![0xCDu8; 1024 * 1024];
        s.write_all(&(block.len() as u32).to_be_bytes()).await.unwrap();
        s.write_all(&block).await.unwrap();
        s.finish().unwrap();
        let mut ack = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(8), r.read_exact(&mut ack))
            .await
            .expect("LemmariumBbr3 must transfer 1 MiB after idle vote phase within 8s")
            .unwrap();
        let dt = t0.elapsed().as_secs_f64();
        assert!(
            dt < 6.0,
            "expected post-idle 1 MiB over 500ms lossy WAN < 6s, got {dt:.2}s"
        );
        srv.abort();
        net.shutdown();
        ep_a.close().await;
        ep_b.close().await;
    }
}

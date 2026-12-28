//! 10,000-Node Lightweight Discrete-Event Global WAN Simulation (`v1.0.0-rc15` S2d).
//!
//! Runs 100% REAL `iroh-gossip 0.103.0` IO-less protocol state machines (`HyParView` + `PlumTree`)
//! paired with `v1.0.0-rc15` S2d RS-FEC cascade scheduling:
//! - Realistic `15,913 B` post-quantum `ML-DSA-44` `0x82 BLOCK_FINALIZED_ANNOUNCE` (`W = 5`)
//! - Geo-RTT-aware sparse overlay (`75%` intra-region + `25%` global bridges, `deg = 14`)
//! - `rc15` S2d scheduler: `max_upload_slots = 8`, `max_per_peer = 1`, `max_inflight_pulls = 6`,
//!   non-proposer regional-first (`RTT <= 250 ms`) pull ordering, strict `peer_backoff_until`,
//!   `0x7A(HAVE)` event-driven refill, and 0.5-RTT 1-hop Cut-Through (`fanout = 2`)
//! - 6-region harsh global WAN (`CN / US / WEU / EEU / SEA / SA`: `25-45 ms` intra-region,
//!   `200 ms` CN-US, `500 ms` CN-EU, `700 ms` CN-SA, `1,000 ms` EEU-SA) + `0.2%..5.0%` loss
//!   and QUIC BBRv3 flow-efficiency + tail-loss retransmission modeling.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh_gossip::proto::state::MessageKind;
use iroh_gossip::proto::{
    Command, Config as GossipConfig, Event as GossipProtoEvent, IO, InEvent, Message as GossipMsg,
    PeerData, Scope, State as GossipState, Timer as GossipTimer, TopicId,
};
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{RngExt, SeedableRng};

const CHUNK_256KIB: usize = 261_088; // Exact rc14/rc15 full-block RS-FEC shard size (4,177,408 / 16)
const ANNOUNCE_0X82_MLDSA_BYTES: usize = 15_913; // Real rc14/rc15 W=5 ML-DSA-44 0x82 announce size
const TX_0X80_TYPICAL_BYTES: usize = 16_384;
const QUIC_WIRE_OVERHEAD: f64 = 1.055; // Calibrated from real iroh 1.7.0 QUIC runs

/// 6-Region Harsh Real-World Ping Matrix (RTT in ms; one-way = RTT / 2):
/// 0=CN (18%), 1=US (24%), 2=WEU (22%), 3=EEU (12%), 4=SEA (12%), 5=SA/Emerging (12%)
const HARSH_RTT_MS: [[u64; 6]; 6] = [
    // CN    US    WEU   EEU   SEA   SA
    [  30,  200,  500,  520,   90,  700], // 0: CN
    [ 200,   35,  110,  160,  220,  190], // 1: US
    [ 500,  110,   25,   65,  240,  260], // 2: WEU
    [ 520,  160,   65,   35,  320, 1000], // 3: EEU <-> SA = 1,000 ms RTT
    [  90,  220,  240,  320,   30,  580], // 4: SEA
    [ 700,  190,  260, 1000,  580,   45], // 5: SA
];

/// Realistic directional packet loss in basis points (100 bps = 1.0%).
const HARSH_LOSS_BPS: [[u32; 6]; 6] = [
    [ 30, 180, 350, 400,  80, 400], // CN
    [180,  20,  80, 150, 160, 220], // US
    [350,  80,  20,  50, 180, 260], // WEU
    [400, 150,  50,  40, 280, 500], // EEU <-> SA = 5.0% loss
    [ 80, 160, 180, 280,  30, 380], // SEA
    [400, 220, 260, 500, 380,  60], // SA
];

#[derive(Clone, Copy, Debug)]
enum BandwidthModel {
    UniformMbps(u64),
    /// 20% 40 Mbps home broadband, 60% 100 Mbps standard VPS, 20% 500 Mbps datacenter
    HeteroGlobalWan,
}

#[derive(Clone, Copy, Debug)]
struct FecBlockShape {
    data_shards: usize,
    parity_shards: usize,
    shard_bytes: usize,
}

impl FecBlockShape {
    fn full_4mib() -> Self {
        Self {
            data_shards: 16,
            parity_shards: 4,
            shard_bytes: CHUNK_256KIB,
        }
    }

    fn medium_1_5mib() -> Self {
        Self {
            data_shards: 6,
            parity_shards: 2,
            shard_bytes: 262_144,
        }
    }

    fn total_shards(self) -> usize {
        self.data_shards + self.parity_shards
    }

    fn logical_body_bytes(self) -> usize {
        self.data_shards * self.shard_bytes
    }
}

fn link_metrics(reg_a: u8, reg_b: u8, u: u32, v: u32) -> (u64, f64) {
    let rtt_ms = HARSH_RTT_MS[reg_a as usize][reg_b as usize];
    let base_ow = rtt_ms / 2;
    let h = ((u.min(v) as u64).wrapping_mul(2_654_435_761)
        ^ (u.max(v) as u64).wrapping_mul(2_246_822_519))
        % 11;
    let jittered = base_ow.saturating_add(h).saturating_sub(5).max(8);
    let loss = HARSH_LOSS_BPS[reg_a as usize][reg_b as usize] as f64 / 10_000.0;
    (jittered * 1_000, loss)
}

#[derive(Debug)]
enum SimEventKind {
    GossipRecv {
        from: u32,
        to: u32,
        msg: GossipMsg<u32>,
    },
    GossipTimer {
        node: u32,
        timer: GossipTimer<u32>,
    },
    ChunkHave {
        from: u32,
        to: u32,
        height: u64,
        mask: u32,
    },
    ChunkReq {
        from: u32,
        to: u32,
        height: u64,
        cidx: u16,
    },
    ChunkData {
        from: u32,
        to: u32,
        height: u64,
        cidx: u16,
        pushed: bool,
    },
    ChunkUploadDone {
        sender: u32,
    },
    ChunkBusy {
        from: u32,
        to: u32,
        height: u64,
        cidx: u16,
    },
    PullRetryTick {
        node: u32,
        height: u64,
    },
}

struct SimEvent {
    time_us: u64,
    seq: u64,
    kind: SimEventKind,
}

impl PartialEq for SimEvent {
    fn eq(&self, other: &Self) -> bool {
        self.time_us == other.time_us && self.seq == other.seq
    }
}
impl Eq for SimEvent {}
impl PartialOrd for SimEvent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for SimEvent {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .time_us
            .cmp(&self.time_us)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

struct NodeNicState {
    region: u8,
    tx_bw_bps: u64,
    rx_bw_bps: u64,
    tx_free_us: u64,
    rx_free_us: u64,
    tx_wire_bytes: u64,
    offline: bool,
}

struct CollectedIO {
    sends: Vec<(u32, GossipMsg<u32>)>,
    events: Vec<(TopicId, GossipProtoEvent<u32>)>,
    timers: Vec<(Duration, GossipTimer<u32>)>,
}

impl CollectedIO {
    fn new() -> Self {
        Self {
            sends: Vec::new(),
            events: Vec::new(),
            timers: Vec::new(),
        }
    }
}

impl IO<u32> for CollectedIO {
    fn send(&mut self, peer: u32, message: GossipMsg<u32>) -> Option<GossipMsg<u32>> {
        self.sends.push((peer, message));
        None
    }
    fn emit(&mut self, topic: TopicId, event: GossipProtoEvent<u32>) {
        self.events.push((topic, event));
    }
    fn schedule(&mut self, delay: Duration, timer: GossipTimer<u32>) {
        self.timers.push((delay, timer));
    }
    fn peer_data(&mut self, _peer: u32, _data: PeerData) {}
}

#[derive(Default)]
struct NodeBlockState {
    have_mask: u32,
    inflight_mask: u32,
    inflight_peers: HashSet<u32>, // rc15: max_per_peer = 1
    completed: bool,
    announced: bool,
    proposer: Option<u32>,
    pushed_chunks_mask: u32,
    retry_scheduled: bool,
    neighbor_masks: HashMap<u32, u32>,
    busy_until_us: HashMap<u32, u64>,
}

struct Wan10kWorld {
    n: usize,
    topic: TopicId,
    base_instant: Instant,
    now_us: u64,
    next_seq: u64,
    shape: FecBlockShape,
    gossip_data_bytes: usize,
    gossip_states: Vec<GossipState<u32, StdRng>>,
    nics: Vec<NodeNicState>,
    heap: BinaryHeap<SimEvent>,
    wire_peers: Vec<Vec<u32>>,
    gossip_active: Vec<HashSet<u32>>,
    s2_blocks: Vec<HashMap<u64, NodeBlockState>>,
    upload_inflight: Vec<usize>,
    block_send_time: HashMap<u64, u64>,
    block_proposer: HashMap<u64, u32>,
    block_arrivals: HashMap<u64, Vec<(u32, f64)>>,
    total_pulls: u64,
    total_busy: u64,
    rng: StdRng,
}

impl Wan10kWorld {
    fn new(
        n: usize,
        bw: BandwidthModel,
        shape: FecBlockShape,
        gossip_data_bytes: usize,
        seed: u64,
    ) -> Self {
        let mut rng = StdRng::seed_from_u64(seed);
        let topic = TopicId::from_bytes([0x15; 32]);
        let mut cfg = GossipConfig::default();
        cfg.max_message_size = 4096;

        let mut gossip_states = Vec::with_capacity(n);
        let mut nics = Vec::with_capacity(n);
        for i in 0..n {
            let sub_rng = StdRng::from_rng(&mut rng);
            gossip_states.push(GossipState::new(
                i as u32,
                PeerData::default(),
                cfg.clone(),
                sub_rng,
            ));
            let bw_mbps = match bw {
                BandwidthModel::UniformMbps(m) => m,
                BandwidthModel::HeteroGlobalWan => {
                    let r = rng.random_range(0..100u32);
                    if r < 20 {
                        40
                    } else if r < 80 {
                        100
                    } else {
                        500
                    }
                }
            };
            let region = {
                let r = rng.random_range(0..100u32);
                if r < 18 {
                    0 // CN
                } else if r < 42 {
                    1 // US
                } else if r < 64 {
                    2 // WEU
                } else if r < 76 {
                    3 // EEU
                } else if r < 88 {
                    4 // SEA
                } else {
                    5 // SA
                }
            };
            nics.push(NodeNicState {
                region,
                tx_bw_bps: bw_mbps * 1_000_000,
                rx_bw_bps: bw_mbps * 1_000_000,
                tx_free_us: 0,
                rx_free_us: 0,
                tx_wire_bytes: 0,
                offline: false,
            });
        }

        // Build SPEC-03 rc15 Geo-RTT sparse overlay: degree = 14 (~75% regional + ~25% global bridges)
        let target_deg = 14usize.min(n - 1);
        let mut adj: Vec<HashSet<u32>> = vec![HashSet::new(); n];
        let mut by_reg: [Vec<usize>; 6] = Default::default();
        for (i, nic) in nics.iter().enumerate() {
            by_reg[nic.region as usize].push(i);
        }
        // Intra-region ring guarantee
        for reg_nodes in &mut by_reg {
            reg_nodes.shuffle(&mut rng);
            let len = reg_nodes.len();
            if len >= 2 {
                for k in 0..len {
                    let a = reg_nodes[k];
                    let b = reg_nodes[(k + 1) % len];
                    adj[a].insert(b as u32);
                    adj[b].insert(a as u32);
                }
            }
        }
        let local_target = ((target_deg * 3) / 4).max(2);
        let mut order: Vec<usize> = (0..n).collect();
        for _ in 0..local_target {
            order.shuffle(&mut rng);
            for &u in &order {
                if adj[u].len() >= local_target {
                    continue;
                }
                let pool = &by_reg[nics[u].region as usize];
                if pool.len() <= 2 {
                    continue;
                }
                for _ in 0..8 {
                    let v = pool[rng.random_range(0..pool.len())];
                    if v != u && !adj[u].contains(&(v as u32)) && adj[v].len() < local_target + 3 {
                        adj[u].insert(v as u32);
                        adj[v].insert(u as u32);
                        break;
                    }
                }
            }
        }
        // Cross-region bridge edges (anti-eclipse + 1-hop intercontinental shortcuts)
        for _ in 0..(target_deg - local_target + 1) {
            order.shuffle(&mut rng);
            for &u in &order {
                if adj[u].len() >= target_deg {
                    continue;
                }
                let mut best: Option<(u64, usize)> = None;
                for _ in 0..4 {
                    let v = rng.random_range(0..n);
                    if v != u && !adj[u].contains(&(v as u32)) && adj[v].len() < target_deg + 4 {
                        let rtt = HARSH_RTT_MS[nics[u].region as usize][nics[v].region as usize];
                        if best.is_none_or(|(br, _)| rtt < br) {
                            best = Some((rtt, v));
                        }
                    }
                }
                if let Some((_, v)) = best {
                    adj[u].insert(v as u32);
                    adj[v].insert(u as u32);
                }
            }
        }

        let wire_peers: Vec<Vec<u32>> = adj
            .into_iter()
            .enumerate()
            .map(|(u, s)| {
                let ru = nics[u].region as usize;
                let mut v: Vec<u32> = s.into_iter().collect();
                v.sort_by_key(|&p| (HARSH_RTT_MS[ru][nics[p as usize].region as usize], p));
                v
            })
            .collect();

        Self {
            n,
            topic,
            base_instant: Instant::now(),
            now_us: 0,
            next_seq: 1,
            shape,
            gossip_data_bytes,
            gossip_states,
            nics,
            heap: BinaryHeap::new(),
            wire_peers,
            gossip_active: (0..n).map(|_| HashSet::new()).collect(),
            s2_blocks: (0..n).map(|_| HashMap::new()).collect(),
            upload_inflight: vec![0; n],
            block_send_time: HashMap::new(),
            block_proposer: HashMap::new(),
            block_arrivals: HashMap::new(),
            total_pulls: 0,
            total_busy: 0,
            rng,
        }
    }

    fn push_event(&mut self, time_us: u64, kind: SimEventKind) {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.heap.push(SimEvent { time_us, seq, kind });
    }

    fn schedule_wire_transfer(
        &mut self,
        u: u32,
        v: u32,
        payload_bytes: usize,
        fair_share_div: usize,
    ) -> (u64, u64) {
        let u_idx = u as usize;
        let v_idx = v as usize;
        let (ow_us, loss_p) = link_metrics(self.nics[u_idx].region, self.nics[v_idx].region, u, v);
        let rtt_us = ow_us * 2;
        let loss_mult = 1.0 / (1.0 - loss_p).max(0.5);
        let wire_bytes = ((payload_bytes as f64) * QUIC_WIRE_OVERHEAD * loss_mult) as u64 + 64;

        // LemmariumBbr3 (rc15) realistic WAN flow efficiency under loss:
        // Immune to idle-collapse, gentle BBRv3 loss pacing overhead on lossy trans-oceanic links.
        let flow_efficiency = if loss_p > 0.0 && payload_bytes >= 16_384 {
            let rtt_sec = (rtt_us as f64) / 1_000_000.0;
            let penalty = (loss_p * 4.5 * (1.0 + rtt_sec * 2.0)).min(0.50);
            1.0 - penalty
        } else {
            1.0
        };

        let tx_bps = ((self.nics[u_idx].tx_bw_bps as f64) * flow_efficiency) as u64;
        let ser_tx_single_us =
            ((wire_bytes as u128 * 8 * 1_000_000) / (tx_bps.max(100_000) as u128)) as u64;
        let tx_start = self.now_us.max(self.nics[u_idx].tx_free_us);
        let tx_end = tx_start + ser_tx_single_us;
        self.nics[u_idx].tx_free_us = tx_end;
        self.nics[u_idx].tx_wire_bytes += wire_bytes;

        let effective_tx_done = if fair_share_div > 1 && payload_bytes >= 65_536 {
            tx_start + ser_tx_single_us.saturating_mul(fair_share_div as u64)
        } else {
            tx_end
        };

        let rx_bps = ((self.nics[v_idx].rx_bw_bps as f64) * flow_efficiency) as u64;
        let ser_rx_us =
            ((wire_bytes as u128 * 8 * 1_000_000) / (rx_bps.max(100_000) as u128)) as u64;
        let arr_start = tx_start + ow_us;
        let rx_start = arr_start.max(self.nics[v_idx].rx_free_us);
        let rx_end = (effective_tx_done + ow_us).max(rx_start + ser_rx_us);
        self.nics[v_idx].rx_free_us = rx_end;

        let mut retx_delay_us = 0u64;
        if loss_p > 0.0 {
            let tail_pkts = if payload_bytes >= 65_536 {
                10.0
            } else if payload_bytes >= 1_024 {
                3.0
            } else {
                1.0
            };
            let p_tail_loss = 1.0 - (1.0 - loss_p).powf(tail_pkts);
            if self.rng.random::<f64>() < p_tail_loss {
                retx_delay_us += rtt_us;
                if self.rng.random::<f64>() < loss_p * 1.8 {
                    retx_delay_us += rtt_us;
                }
            }
        }
        let tail_overhead_us = if payload_bytes >= 65_536 { ow_us } else { 0 };
        (effective_tx_done, rx_end + tail_overhead_us + retx_delay_us)
    }

    fn reset_nic_stats(&mut self) {
        for nic in &mut self.nics {
            nic.tx_wire_bytes = 0;
            nic.tx_free_us = self.now_us;
            nic.rx_free_us = self.now_us;
        }
        self.total_pulls = 0;
        self.total_busy = 0;
    }

    fn handle_gossip(&mut self, node: u32, ev: InEvent<u32>) {
        if self.nics[node as usize].offline {
            return;
        }
        let now_inst = self.base_instant + Duration::from_micros(self.now_us);
        let mut io = CollectedIO::new();
        self.gossip_states[node as usize].handle(ev, now_inst.into(), &mut io);

        let data_fanout = io
            .sends
            .iter()
            .filter(|(_, m)| matches!(m.kind(), MessageKind::Data))
            .count();

        for (peer, msg) in io.sends {
            if self.nics[peer as usize].offline {
                continue;
            }
            let is_data = matches!(msg.kind(), MessageKind::Data);
            let logical_bytes = if is_data {
                self.gossip_data_bytes
            } else {
                120
            };
            let (_, deliver_us) = self.schedule_wire_transfer(
                node,
                peer,
                logical_bytes,
                if is_data { data_fanout } else { 1 },
            );
            self.push_event(
                deliver_us,
                SimEventKind::GossipRecv {
                    from: node,
                    to: peer,
                    msg,
                },
            );
        }

        for (delay, timer) in io.timers {
            let fire_us = self.now_us + delay.as_micros() as u64;
            self.push_event(fire_us, SimEventKind::GossipTimer { node, timer });
        }

        for (_topic, app_ev) in io.events {
            match app_ev {
                GossipProtoEvent::NeighborUp(p) => {
                    self.gossip_active[node as usize].insert(p);
                }
                GossipProtoEvent::NeighborDown(p) => {
                    self.gossip_active[node as usize].remove(&p);
                }
                GossipProtoEvent::Received(gev) if gev.content.len() >= 9 => {
                    let tag = gev.content[0];
                    let id = u64::from_be_bytes(gev.content[1..9].try_into().unwrap());
                    if tag == 0x82 {
                        let parent = gev.delivered_from;
                        let parent_mask = self.s2_blocks[parent as usize]
                            .get(&id)
                            .map(|b| b.have_mask)
                            .unwrap_or(0);
                        let proposer = self.block_proposer.get(&id).copied();
                        let newly_ann = {
                            let st = self.s2_blocks[node as usize].entry(id).or_default();
                            st.proposer = proposer;
                            if !st.announced {
                                st.announced = true;
                                if parent_mask != 0 {
                                    st.neighbor_masks.insert(parent, parent_mask);
                                }
                                true
                            } else {
                                false
                            }
                        };
                        if newly_ann {
                            self.try_schedule_pulls(node, id);
                        }
                    } else if tag == 0x80
                        && let Some(&t0) = self.block_send_time.get(&id)
                    {
                        let lat_ms = self.now_us.saturating_sub(t0) as f64 / 1000.0;
                        self.block_arrivals.entry(id).or_default().push((node, lat_ms));
                    }
                }
                _ => {}
            }
        }
    }

    fn broadcast_have(&mut self, from: u32, height: u64, mask: u32) {
        if self.nics[from as usize].offline {
            return;
        }
        let peers = self.wire_peers[from as usize].clone();
        for peer in peers {
            if self.nics[peer as usize].offline {
                continue;
            }
            let (_, deliver_us) = self.schedule_wire_transfer(from, peer, 48, 1);
            self.push_event(
                deliver_us,
                SimEventKind::ChunkHave {
                    from,
                    to: peer,
                    height,
                    mask,
                },
            );
        }
    }

    fn s2d_proposer_striped_push(&mut self, prop: u32, height: u64) {
        let peers: Vec<u32> = self.wire_peers[prop as usize]
            .iter()
            .copied()
            .filter(|&p| !self.nics[p as usize].offline)
            .collect();
        if peers.is_empty() {
            return;
        }
        let total = self.shape.total_shards();
        let fanout = total.min(peers.len() * 2);
        for cidx in 0..(total as u16) {
            let dst = peers[(cidx as usize) % peers.len()];
            let (_, deliver_us) =
                self.schedule_wire_transfer(prop, dst, self.shape.shard_bytes, (fanout / 4).clamp(1, 4));
            self.push_event(
                deliver_us,
                SimEventKind::ChunkData {
                    from: prop,
                    to: dst,
                    height,
                    cidx,
                    pushed: true,
                },
            );
        }
    }

    fn s2d_forward_push_chunk(&mut self, node: u32, from: u32, height: u64, cidx: u16) {
        let targets = {
            let st = self.s2_blocks[node as usize].entry(height).or_default();
            if (st.pushed_chunks_mask & (1u32 << cidx)) != 0 {
                return;
            }
            st.pushed_chunks_mask |= 1u32 << cidx;
            let mut cands: Vec<u32> = self.wire_peers[node as usize]
                .iter()
                .copied()
                .filter(|&p| {
                    p != from
                        && !self.nics[p as usize].offline
                        && (st.neighbor_masks.get(&p).copied().unwrap_or(0) & (1u32 << cidx)) == 0
                })
                .collect();
            if !cands.is_empty() {
                let rot = ((node as usize).wrapping_add(cidx as usize * 3)) % cands.len();
                cands.rotate_left(rot);
            }
            cands.into_iter().take(2).collect::<Vec<_>>()
        };
        if targets.is_empty() {
            return;
        }
        let k = targets.len();
        for dst in targets {
            let (_, deliver_us) = self.schedule_wire_transfer(node, dst, self.shape.shard_bytes, k);
            self.push_event(
                deliver_us,
                SimEventKind::ChunkData {
                    from: node,
                    to: dst,
                    height,
                    cidx,
                    pushed: true,
                },
            );
        }
    }

    /// `v1.0.0-rc15` S2d pull scheduler:
    /// - `max_inflight_pulls = 6`, `max_per_peer = 1`
    /// - Tier 0: non-proposer regional (`RTT <= 250ms`), Tier 1: non-proposer remote, Tier 2: proposer
    /// - Strict `peer_backoff_until` enforcement + `100ms` retry tick when blocked by backoff
    fn try_schedule_pulls(&mut self, node: u32, height: u64) {
        if self.nics[node as usize].offline {
            return;
        }
        let now = self.now_us;
        let total = self.shape.total_shards();
        let my_reg = self.nics[node as usize].region as usize;
        const MAX_INFLIGHT_PULLS: usize = 6;

        let (cur_inflight, inflight_peers_snapshot, candidates, had_backed_off) = {
            let Some(st) = self.s2_blocks[node as usize].get(&height) else {
                return;
            };
            if st.completed {
                return;
            }
            let full_mask = (1u32 << total) - 1;
            let needed_mask = (!st.have_mask & !st.inflight_mask) & full_mask;
            if needed_mask == 0 {
                return;
            }
            let prop = st.proposer;
            let mut backed_off_any = false;
            type PullCand = (u16, Vec<(u8, u64, u32)>);
            let mut cands: Vec<PullCand> = Vec::new();
            for cidx in 0..(total as u16) {
                if (needed_mask & (1u32 << cidx)) == 0 {
                    continue;
                }
                let mut peers_with: Vec<(u8, u64, u32)> = Vec::new();
                for (&p, &m) in &st.neighbor_masks {
                    if (m & (1u32 << cidx)) == 0 || self.nics[p as usize].offline {
                        continue;
                    }
                    if st.inflight_peers.contains(&p) {
                        continue;
                    }
                    if st.busy_until_us.get(&p).copied().unwrap_or(0) > now {
                        backed_off_any = true;
                        continue;
                    }
                    let rtt = HARSH_RTT_MS[my_reg][self.nics[p as usize].region as usize];
                    let tier = if Some(p) == prop {
                        2u8
                    } else if rtt <= 250 {
                        0u8
                    } else {
                        1u8
                    };
                    peers_with.push((tier, rtt, p));
                }
                if !peers_with.is_empty() {
                    peers_with.sort_by_key(|&(tier, rtt, p)| (tier, rtt, p));
                    cands.push((cidx, peers_with));
                }
            }
            (
                st.inflight_mask.count_ones() as usize,
                st.inflight_peers.clone(),
                cands,
                backed_off_any,
            )
        };

        if cur_inflight >= MAX_INFLIGHT_PULLS {
            return;
        }
        if candidates.is_empty() {
            if had_backed_off
                && let Some(st) = self.s2_blocks[node as usize].get_mut(&height)
                && !st.retry_scheduled
            {
                st.retry_scheduled = true;
                self.push_event(now + 100_000, SimEventKind::PullRetryTick { node, height });
            }
            return;
        }

        let mut sorted = candidates;
        sorted.sort_by_key(|(cidx, peers)| {
            let (best_tier, best_rtt, _) = peers[0];
            let jitter = (((node as usize).wrapping_mul(13) + (*cidx as usize * 7)) % total) as u16;
            (best_tier, best_rtt / 60, peers.len(), jitter)
        });

        let mut used_peers = inflight_peers_snapshot;
        let mut launched = 0usize;
        let budget = MAX_INFLIGHT_PULLS - cur_inflight;
        for (cidx, peers) in sorted {
            if launched >= budget {
                break;
            }
            let eligible: Vec<u32> = peers
                .into_iter()
                .filter(|(_, _, p)| !used_peers.contains(p))
                .map(|(_, _, p)| p)
                .collect();
            if eligible.is_empty() {
                continue;
            }
            let top = eligible.len().min(2);
            let peer = eligible[((node as usize) + (cidx as usize)) % top];
            used_peers.insert(peer);
            launched += 1;
            self.total_pulls += 1;
            if let Some(st) = self.s2_blocks[node as usize].get_mut(&height) {
                st.inflight_mask |= 1u32 << cidx;
                st.inflight_peers.insert(peer);
            }
            let (_, deliver_us) = self.schedule_wire_transfer(node, peer, 48, 1);
            self.push_event(
                deliver_us,
                SimEventKind::ChunkReq {
                    from: node,
                    to: peer,
                    height,
                    cidx,
                },
            );
        }
    }

    fn join_all_and_warmup(&mut self, seed_offset: u64) {
        let mut rng = StdRng::seed_from_u64(0xB007_0000 + seed_offset);
        let topic = self.topic;
        let mut by_reg: [Vec<u32>; 6] = Default::default();
        self.handle_gossip(0, InEvent::Command(topic, Command::Join(vec![])));
        by_reg[self.nics[0].region as usize].push(0);

        let join_step_us: u64 = if self.n <= 250 { 25_000 } else { 3_000 };
        for i in 1..self.n {
            self.now_us = (i as u64) * join_step_us;
            let reg = self.nics[i].region as usize;
            let mut boot = Vec::with_capacity(3);
            if !by_reg[reg].is_empty() {
                let pool = &by_reg[reg];
                boot.push(pool[rng.random_range(0..pool.len())]);
                if pool.len() >= 2 {
                    boot.push(pool[rng.random_range(0..pool.len())]);
                }
                boot.push(rng.random_range(0..i) as u32);
            } else {
                boot.push(0u32);
                if i >= 2 {
                    boot.push((i - 1) as u32);
                    boot.push(rng.random_range(0..i) as u32);
                }
            }
            by_reg[reg].push(i as u32);
            self.handle_gossip(i as u32, InEvent::Command(topic, Command::Join(boot)));
            self.run_until(self.now_us + (join_step_us / 2).max(1_500));
        }
        let settle_end = self.now_us + 15_000_000;
        self.run_until(settle_end);

        // Merge HyParView active_view into wire_peers so gossip & S2d share direct QUIC peers
        for i in 0..self.n {
            let active: Vec<u32> = self.gossip_active[i].iter().copied().collect();
            for p in active {
                if !self.wire_peers[i].contains(&p) {
                    self.wire_peers[i].push(p);
                }
                if !self.wire_peers[p as usize].contains(&(i as u32)) {
                    self.wire_peers[p as usize].push(i as u32);
                }
            }
        }

        let mut warm = vec![0u8; 32];
        warm[0] = 0x00;
        self.handle_gossip(
            0,
            InEvent::Command(topic, Command::Broadcast(Bytes::from(warm), Scope::Swarm)),
        );
        self.run_until(self.now_us + 4_000_000);
    }

    fn apply_churn(&mut self, churn_pct: f64, keep_alive: &[u32], seed: u64) {
        if churn_pct <= 0.0 {
            return;
        }
        let mut rng = StdRng::seed_from_u64(seed);
        let target_dead = ((self.n as f64) * churn_pct / 100.0).round() as usize;
        let mut cands: Vec<u32> = (0..self.n as u32)
            .filter(|id| !keep_alive.contains(id))
            .collect();
        cands.shuffle(&mut rng);
        for dead in cands.into_iter().take(target_dead) {
            self.nics[dead as usize].offline = true;
            let peers = self.wire_peers[dead as usize].clone();
            for p in peers {
                if !self.nics[p as usize].offline {
                    self.handle_gossip(p, InEvent::PeerDisconnected(dead));
                }
            }
        }
    }

    fn run_until(&mut self, limit_us: u64) {
        const MAX_UPLOAD_SLOTS: usize = 8; // rc15 calibrated
        while let Some(top) = self.heap.peek() {
            if top.time_us > limit_us {
                break;
            }
            let ev = self.heap.pop().unwrap();
            self.now_us = ev.time_us;
            match ev.kind {
                SimEventKind::GossipRecv { from, to, msg } => {
                    self.handle_gossip(to, InEvent::RecvMessage(from, msg));
                }
                SimEventKind::GossipTimer { node, timer } => {
                    self.handle_gossip(node, InEvent::TimerExpired(timer));
                }
                SimEventKind::PullRetryTick { node, height } => {
                    if let Some(st) = self.s2_blocks[node as usize].get_mut(&height) {
                        st.retry_scheduled = false;
                    }
                    self.try_schedule_pulls(node, height);
                }
                SimEventKind::ChunkHave {
                    from,
                    to,
                    height,
                    mask,
                } => {
                    if self.nics[to as usize].offline {
                        continue;
                    }
                    let proposer = self.block_proposer.get(&height).copied();
                    let completed = {
                        let st = self.s2_blocks[to as usize].entry(height).or_default();
                        st.proposer = proposer;
                        *st.neighbor_masks.entry(from).or_insert(0) |= mask;
                        st.completed
                    };
                    if !completed {
                        self.try_schedule_pulls(to, height);
                    }
                }
                SimEventKind::ChunkReq {
                    from,
                    to,
                    height,
                    cidx,
                } => {
                    if self.nics[to as usize].offline {
                        continue;
                    }
                    let has_chunk = self.s2_blocks[to as usize]
                        .get(&height)
                        .is_some_and(|b| (b.have_mask & (1u32 << cidx)) != 0);
                    if !has_chunk || self.upload_inflight[to as usize] >= MAX_UPLOAD_SLOTS {
                        self.total_busy += 1;
                        let (_, deliver_us) = self.schedule_wire_transfer(to, from, 32, 1);
                        self.push_event(
                            deliver_us,
                            SimEventKind::ChunkBusy {
                                from: to,
                                to: from,
                                height,
                                cidx,
                            },
                        );
                        continue;
                    }
                    self.upload_inflight[to as usize] += 1;
                    let conc = self.upload_inflight[to as usize];
                    let (tx_done_us, deliver_us) = self.schedule_wire_transfer(
                        to,
                        from,
                        self.shape.shard_bytes,
                        conc.min(2),
                    );
                    self.push_event(tx_done_us, SimEventKind::ChunkUploadDone { sender: to });
                    self.push_event(
                        deliver_us,
                        SimEventKind::ChunkData {
                            from: to,
                            to: from,
                            height,
                            cidx,
                            pushed: false,
                        },
                    );
                }
                SimEventKind::ChunkUploadDone { sender } => {
                    self.upload_inflight[sender as usize] =
                        self.upload_inflight[sender as usize].saturating_sub(1);
                }
                SimEventKind::ChunkBusy {
                    from,
                    to,
                    height,
                    cidx,
                } => {
                    if self.nics[to as usize].offline {
                        continue;
                    }
                    if let Some(st) = self.s2_blocks[to as usize].get_mut(&height) {
                        st.inflight_mask &= !(1u32 << cidx);
                        st.inflight_peers.remove(&from);
                        st.busy_until_us.insert(from, self.now_us + 200_000);
                    }
                    self.try_schedule_pulls(to, height);
                }
                SimEventKind::ChunkData {
                    from,
                    to,
                    height,
                    cidx,
                    pushed,
                } => {
                    if self.nics[to as usize].offline {
                        continue;
                    }
                    let total = self.shape.total_shards();
                    let data_k = self.shape.data_shards;
                    let proposer = self.block_proposer.get(&height).copied();
                    let (newly_added, should_have, new_mask, just_done) = {
                        let st = self.s2_blocks[to as usize].entry(height).or_default();
                        st.proposer = proposer;
                        st.inflight_mask &= !(1u32 << cidx);
                        st.inflight_peers.remove(&from);
                        *st.neighbor_masks.entry(from).or_insert(0) |= 1u32 << cidx;
                        let newly = (st.have_mask & (1u32 << cidx)) == 0;
                        st.have_mask |= 1u32 << cidx;
                        let cnt = st.have_mask.count_ones() as usize;
                        let done = cnt >= data_k && !st.completed;
                        if done {
                            st.completed = true;
                            st.have_mask = (1u32 << total) - 1;
                            st.inflight_peers.clear();
                        }
                        let adv = newly && (cnt == 1 || cnt.is_multiple_of(3) || done);
                        (newly, adv, st.have_mask, done)
                    };
                    if newly_added && pushed {
                        self.s2d_forward_push_chunk(to, from, height, cidx);
                    }
                    if should_have {
                        self.broadcast_have(to, height, new_mask);
                    }
                    if just_done {
                        if let Some(&t0) = self.block_send_time.get(&height) {
                            let lat_ms = self.now_us.saturating_sub(t0) as f64 / 1000.0;
                            self.block_arrivals.entry(height).or_default().push((to, lat_ms));
                        }
                    } else {
                        self.try_schedule_pulls(to, height);
                    }
                }
            }
        }
        if self.now_us < limit_us {
            self.now_us = limit_us;
        }
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((p / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn make_tag_bytes(tag: u8, seq: u64) -> Bytes {
    let mut b = vec![0u8; 32];
    b[0] = tag;
    b[1..9].copy_from_slice(&seq.to_be_bytes());
    Bytes::from(b)
}

#[allow(clippy::too_many_arguments)]
fn run_s2d_scale_scenario(
    label: &str,
    n: usize,
    bw: BandwidthModel,
    shape: FecBlockShape,
    churn_pct: f64,
    num_blocks: usize,
    seed: u64,
) -> (f64, f64, f64, f64, f64, f64) {
    let wall = Instant::now();
    let mut world = Wan10kWorld::new(n, bw, shape, ANNOUNCE_0X82_MLDSA_BYTES, seed);
    world.join_all_and_warmup(seed);

    let proposers: Vec<u32> = (0..num_blocks)
        .map(|k| ((k * n) / num_blocks) as u32)
        .collect();
    world.apply_churn(churn_pct, &proposers, seed ^ 0xDEAD_BEEF);
    world.run_until(world.now_us + 2_000_000);
    world.reset_nic_stats();

    let total_mask = (1u32 << shape.total_shards()) - 1;
    let topic = world.topic;
    for (k, &prop) in proposers.iter().enumerate() {
        let height = (k + 1) as u64;
        world.block_send_time.insert(height, world.now_us);
        world.block_proposer.insert(height, prop);
        {
            let st = world.s2_blocks[prop as usize].entry(height).or_default();
            st.have_mask = total_mask;
            st.completed = true;
            st.announced = true;
            st.proposer = Some(prop);
        }
        world.s2d_proposer_striped_push(prop, height);
        world.broadcast_have(prop, height, total_mask);
        world.handle_gossip(
            prop,
            InEvent::Command(
                topic,
                Command::Broadcast(make_tag_bytes(0x82, height), Scope::Swarm),
            ),
        );
        world.run_until(world.now_us + 30_000_000);
        // Free completed block maps between heights to keep 10k-node memory tiny
        for m in &mut world.s2_blocks {
            m.remove(&height);
        }
    }

    let online = world.nics.iter().filter(|nc| !nc.offline).count();
    let expected = num_blocks * (online - 1);
    let mut lats = Vec::with_capacity(expected);
    for b in 1..=(num_blocks as u64) {
        if let Some(v) = world.block_arrivals.get(&b) {
            let mut seen = HashSet::new();
            for &(nd, lat) in v {
                if seen.insert(nd) {
                    lats.push(lat);
                }
            }
        }
    }
    lats.sort_by(|a, b| a.total_cmp(b));

    let deliv = (lats.len() as f64 / expected.max(1) as f64) * 100.0;
    let p50 = percentile(&lats, 50.0);
    let p95 = percentile(&lats, 95.0);
    let p99 = percentile(&lats, 99.0);
    let max = lats.last().copied().unwrap_or(0.0);
    let total_tx: u64 = world.nics.iter().map(|nc| nc.tx_wire_bytes).sum();
    let ideal = (expected * shape.logical_body_bytes()) as f64;
    let amp = total_tx as f64 / ideal.max(1.0);
    let mean_tx_mb = (total_tx as f64 / online.max(1) as f64) / 1_048_576.0;
    let prop_tx_mb: f64 = proposers
        .iter()
        .map(|&p| world.nics[p as usize].tx_wire_bytes as f64 / 1_048_576.0)
        .sum::<f64>()
        / proposers.len().max(1) as f64;

    println!(
        "[10K-SIM] {:<28} | N={:>5} (live={:>5}) | body={:>4.2}MiB | deliv={:>5.1}% | P50={:>5.0}ms P95={:>5.0}ms P99={:>5.0}ms MAX={:>5.0}ms | amp={:>4.2}x | avgTX={:>5.1}MiB propTX={:>5.1}MiB | pulls={} busy={} | wall={:.2}s",
        label,
        n,
        online,
        shape.logical_body_bytes() as f64 / 1_048_576.0,
        deliv,
        p50,
        p95,
        p99,
        max,
        amp,
        mean_tx_mb,
        prop_tx_mb,
        world.total_pulls,
        world.total_busy,
        wall.elapsed().as_secs_f64()
    );
    (deliv, p50, p95, p99, max, amp)
}

fn run_0x80_o1_scaling(n: usize, num_msgs: usize) -> (f64, f64, f64) {
    let wall = Instant::now();
    let mut world = Wan10kWorld::new(
        n,
        BandwidthModel::HeteroGlobalWan,
        FecBlockShape::full_4mib(),
        TX_0X80_TYPICAL_BYTES,
        0x80_0000 + n as u64,
    );
    world.join_all_and_warmup(0x80_0000 + n as u64);
    world.reset_nic_stats();

    let tx_per_sec = 8.53;
    let step_us = (1_000_000.0 / tx_per_sec) as u64;
    let start_us = world.now_us;
    let topic = world.topic;
    for m in 1..=(num_msgs as u64) {
        let sender = (((m - 1) as usize * 997) % n) as u32;
        world.block_send_time.insert(m, world.now_us);
        world.handle_gossip(
            sender,
            InEvent::Command(
                topic,
                Command::Broadcast(make_tag_bytes(0x80, m), Scope::Swarm),
            ),
        );
        world.run_until(world.now_us + step_us);
    }
    let emit_sec = (world.now_us - start_us) as f64 / 1_000_000.0;
    world.run_until(world.now_us + 8_000_000);

    let expected = num_msgs * (n - 1);
    let mut lats = Vec::with_capacity(expected);
    for m in 1..=(num_msgs as u64) {
        if let Some(v) = world.block_arrivals.get(&m) {
            let mut seen = HashSet::new();
            for &(nd, lat) in v {
                if seen.insert(nd) {
                    lats.push(lat);
                }
            }
        }
    }
    lats.sort_by(|a, b| a.total_cmp(b));
    let deliv = (lats.len() as f64 / expected.max(1) as f64) * 100.0;
    let p99 = percentile(&lats, 99.0);
    let total_tx: u64 = world.nics.iter().map(|nc| nc.tx_wire_bytes).sum();
    let mean_bw_mbps = ((total_tx as f64 / n as f64) * 8.0) / (emit_sec * 1_000_000.0);

    println!(
        "[10K-0x80-O1] N={:>5} | 16KiB @ 8.53 TX/s ({num_msgs} msgs) | deliv={:>5.1}% | P50={:>4.0}ms P99={:>5.0}ms | mean_node_bw={:.2} Mbps | wall={:.2}s",
        n,
        deliv,
        percentile(&lats, 50.0),
        p99,
        mean_bw_mbps,
        wall.elapsed().as_secs_f64()
    );
    (deliv, p99, mean_bw_mbps)
}

/// Subject 1: 10,000-Node Lightweight Discrete-Event Global WAN Torture Test (`v1.0.0-rc15` S2d).
///
/// Validates at `N = 10,000` (with real `iroh-gossip 0.103.0` HyParView/Plumtree state machines,
/// real `15.5 KiB` ML-DSA-44 `0x82`, `200-1,000 ms` RTT, up to `5.0%` loss, and `rc15` S2d scheduler):
/// 1. `10K-A`: 10,000 nodes heterogeneous WAN, full `4 MiB` (`16+4` RS-FEC)
/// 2. `10K-B`: 10,000 nodes + **10% sudden churn (`1,000` dead nodes!)**, full `4 MiB` RS-FEC
/// 3. `10K-C`: 10,000 nodes **all-40 Mbps home broadband** (`1.5 MiB` medium & `4 MiB` full)
/// 4. `10K-D`: `0x80` `8.53 TX/s` strict $O(1)$ per-node bandwidth from `N = 100 -> 1,000 -> 10,000`
#[test]
fn test_m3_scale_10000_nodes_rc15_s2d_global_wan_and_o1_0x80() {
    let (d_a, _p50_a, _p95_a, p99_a, _max_a, _amp_a) = run_s2d_scale_scenario(
        "10K-A_HETERO_4MiB_RS16+4",
        10_000,
        BandwidthModel::HeteroGlobalWan,
        FecBlockShape::full_4mib(),
        0.0,
        3,
        0x10_0001,
    );
    assert!(d_a >= 99.9, "10K-A must reach >=99.9% of 10,000 nodes, got {d_a:.2}%");
    assert!(p99_a < 8_000.0, "10K-A 4MiB P99 must stay < 8,000ms, got {p99_a:.1}ms");

    let (d_b, _p50_b, _p95_b, p99_b, _max_b, _amp_b) = run_s2d_scale_scenario(
        "10K-B_CHURN10_1000DEAD_4MiB",
        10_000,
        BandwidthModel::HeteroGlobalWan,
        FecBlockShape::full_4mib(),
        10.0,
        3,
        0x10_0002,
    );
    assert!(d_b >= 99.9, "10K-B (1,000 dead) must reach >=99.9% live nodes, got {d_b:.2}%");
    assert!(p99_b < 8_000.0, "10K-B 4MiB P99 under 10% churn must stay < 8,000ms, got {p99_b:.1}ms");

    let (d_c1, _p50_c1, _p95_c1, p99_c1, _max_c1, _amp_c1) = run_s2d_scale_scenario(
        "10K-C1_ALL40M_1.5MiB_RS6+2",
        10_000,
        BandwidthModel::UniformMbps(40),
        FecBlockShape::medium_1_5mib(),
        0.0,
        3,
        0x10_0003,
    );
    assert!(d_c1 >= 99.9, "10K-C1 all-40M 1.5MiB must reach >=99.9%, got {d_c1:.2}%");
    assert!(p99_c1 < 8_000.0, "10K-C1 all-40M 1.5MiB P99 must stay < 8,000ms, got {p99_c1:.1}ms");

    let (d_c2, _p50_c2, _p95_c2, p99_c2, _max_c2, _amp_c2) = run_s2d_scale_scenario(
        "10K-C2_ALL40M_4MiB_RS16+4",
        10_000,
        BandwidthModel::UniformMbps(40),
        FecBlockShape::full_4mib(),
        0.0,
        2,
        0x10_0004,
    );
    assert!(d_c2 >= 99.9, "10K-C2 all-40M 4MiB must reach >=99.9%, got {d_c2:.2}%");
    assert!(p99_c2 < 8_000.0, "10K-C2 all-40M 4MiB P99 must stay < 8,000ms, got {p99_c2:.1}ms");

    let (d100, _p99_100, bw100) = run_0x80_o1_scaling(100, 20);
    let (d1k, _p99_1k, bw1k) = run_0x80_o1_scaling(1_000, 20);
    let (d10k, p99_10k, bw10k) = run_0x80_o1_scaling(10_000, 15);
    assert!(d100 >= 99.5 && d1k >= 99.5 && d10k >= 99.5);
    assert!(p99_10k < 6_000.0, "10k 0x80 P99 too high: {p99_10k:.1}ms");
    assert!(
        (bw10k / bw100) < 1.35,
        "0x80 per-node bandwidth must remain O(1) across 100x scale (100={bw100:.2}M, 1k={bw1k:.2}M, 10k={bw10k:.2}M)"
    );
}

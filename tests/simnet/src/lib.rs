#![forbid(unsafe_code)]

//! Deterministic in-memory multi-node `SimNet` harness.
//!
//! Wires together real `lemmarium-crypto` (ML-DSA-44 / Ed25519 + RFC 9380 BLS12-381),
//! `lemmarium-protocol` (8-phase `apply_block` + `build_candidate_block`),
//! `lemmarium-verifier` (`MockVerifier` with fault injection), and
//! `lemmarium-node` (`SqliteChainStore`, `ConsensusWal`, `BftEngine`, `committee`)
//! under a 100% deterministic virtual clock.

pub mod committee;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use lemmarium_crypto::{
    AuthKeypair, AuthPubKey, AuthSig, BlsSecretKey, Hash32, NodeId, SIG_ALG_ED25519,
    SIG_ALG_ML_DSA_44, SeedPubKey, SeedReveal, WalletId, sha256,
};
use lemmarium_node::bft::{BftAction, BftEngine, BftHeightConfig, BftStep};
use crate::committee::{CommitteeRunOutcome, run_committee_verification};
use lemmarium_node::storage::SqliteChainStore;
use lemmarium_node::wal::ConsensusWal;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{
    BlockApplyResult, BlockHistoryView, LipRegistry, apply_block, bft_quorum_for_roster,
    bls_seed_reveal_digest, build_candidate_block, build_recovery_view, select_reviewers,
    select_witnesses,
};
use lemmarium_protocol::merkle::{chunk_root, merkle_root};
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, ProtocolParams};
use lemmarium_protocol::state_leaves::{
    CaseLeaf, GasSingletonLeaf, GoalLeaf, PREFIX_CASE, PREFIX_GOAL, PREFIX_ROSTER_NODE,
    PREFIX_STUB, PREFIX_UNBOND, PREFIX_WALLET, RosterNodeLeaf, StubLeaf, UnbondLeaf, WalletLeaf,
    compute_total_assets, key_gas_singleton, key_hash32, key_str,
};
use lemmarium_protocol::state_view::{BlockError, StateTreeId, StateView};
use lemmarium_protocol::types::{
    Block, BlockBody, ContentBlobRef, DoubleSignReport, GoalCloseSpec, Lemma,
    Network, NodeHeartbeatUpdate, NodeRegisterSpec, ProposeEvidence, RecoveryTuple, ReviewCert,
    ReviewRuling, SubgoalHeadSpec, TxExecutionRecord, TxHeader, TxPayloadHead, UnixSec, Vote,
    calc_goal_commit_hash, DOMAIN_BLS_POP_V1, DOMAIN_NODE_REG_V1, sign_digest,
};
use lemmarium_verifier::MockVerifier;

pub struct SimWallet {
    pub keypair: AuthKeypair,
    pub pubkey: AuthPubKey,
    pub wallet_id: WalletId,
    pub next_seq: u64,
    pub pubkey_cached: bool,
}

impl SimWallet {
    pub fn from_seed(alg_id: u8, seed: u8) -> Self {
        let mut s = [0u8; 32];
        s[0] = seed;
        s[31] = alg_id;
        Self::from_seed32(alg_id, s)
    }

    pub fn from_seed32(alg_id: u8, s: [u8; 32]) -> Self {
        let keypair = AuthKeypair::from_seed(alg_id, &s).expect("wallet keypair");
        let pubkey = keypair.public_key();
        let wallet_id = pubkey.derive_wallet_id();
        Self {
            keypair,
            pubkey,
            wallet_id,
            next_seq: 1,
            pubkey_cached: false,
        }
    }

    pub fn sign_tx(
        &mut self,
        network: Network,
        chain_ctx: Hash32,
        block_ref: u64,
        seq_override: Option<u64>,
        include_pubkey: Option<bool>,
        payload_head: TxPayloadHead,
    ) -> TxHeader {
        let seq_num = seq_override.unwrap_or_else(|| {
            let s = self.next_seq;
            self.next_seq += 1;
            s
        });
        let send_pk = include_pubkey.unwrap_or(!self.pubkey_cached);
        let mut hdr = TxHeader {
            version: 1,
            network,
            chain_context_hash: chain_ctx,
            sender: self.wallet_id,
            sender_pubkey_opt: if send_pk {
                Some(self.pubkey.clone())
            } else {
                None
            },
            seq_num,
            block_ref,
            payload_head,
            sig: AuthSig {
                alg_id: self.keypair.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let cid = hdr.tx_cid();
        hdr.sig = self.keypair.sign_deterministic(&cid).unwrap();
        hdr
    }
}

pub struct SimNode {
    pub node_id: NodeId,
    pub auth_kp: AuthKeypair,
    pub auth_pk: AuthPubKey,
    pub bls_sk: BlsSecretKey,
    pub seed_pk: SeedPubKey,
    pub reward_wallet: WalletId,
    pub store: SqliteChainStore,
    pub wal: ConsensusWal,
    pub online: bool,
}

impl SimNode {
    pub fn sign_bls_reveal(
        &self,
        network: Network,
        chain_ctx: &Hash32,
        block_height: u64,
        prev_block_seed: &Hash32,
    ) -> SeedReveal {
        let dig = bls_seed_reveal_digest(network, chain_ctx, block_height, prev_block_seed);
        self.bls_sk.sign_pop(&dig)
    }

    pub fn get_wallet_leaf(&self, wid: &WalletId) -> WalletLeaf {
        self.store
            .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, wid))
            .and_then(|raw| WalletLeaf::decode_canonical(&raw).ok())
            .unwrap_or_default()
    }

    pub fn get_gas(&self) -> GasSingletonLeaf {
        let raw = self
            .store
            .get_leaf(StateTreeId::Gas, &key_gas_singleton())
            .expect("0x30 exists");
        GasSingletonLeaf::decode_canonical(&raw).unwrap()
    }

    pub fn get_goal(&self, goal_id: &str) -> Option<GoalLeaf> {
        self.store
            .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id))
            .and_then(|raw| GoalLeaf::decode_canonical(&raw).ok())
    }

    pub fn get_stub(&self, cid: &Hash32) -> Option<StubLeaf> {
        self.store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, cid))
            .and_then(|raw| StubLeaf::decode_canonical(&raw).ok())
    }

    pub fn get_case(&self, case_id: &Hash32) -> Option<CaseLeaf> {
        self.store
            .get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_CASE, case_id))
            .and_then(|raw| CaseLeaf::decode_canonical(&raw).ok())
    }

    pub fn get_roster(&self) -> BTreeMap<NodeId, RosterNodeLeaf> {
        let mut out = BTreeMap::new();
        for (k, raw) in self
            .store
            .scan_prefix(StateTreeId::Roster, &[PREFIX_ROSTER_NODE])
        {
            if k.len() == 33
                && let Ok(leaf) = RosterNodeLeaf::decode_canonical(&raw)
            {
                let mut nid = [0u8; 32];
                nid.copy_from_slice(&k[1..33]);
                out.insert(nid, leaf);
            }
        }
        out
    }

    pub fn get_unbond(&self, nid: &NodeId) -> Option<UnbondLeaf> {
        self.store
            .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_UNBOND, nid))
            .and_then(|raw| UnbondLeaf::decode_canonical(&raw).ok())
    }
}

/// Complete deterministic multi-node simulation network with virtual clock & BFT router.
pub struct SimNet {
    pub network: Network,
    pub genesis: GenesisConfig,
    pub genesis_goals: Vec<GenesisGoalEntry>,
    pub base_params: ProtocolParams,
    pub lips: LipRegistry,
    pub verifier: Arc<MockVerifier>,
    pub nodes: BTreeMap<NodeId, SimNode>,
    pub node_order: Vec<NodeId>,
    pub virtual_utc: UnixSec,
    pub pending_double_signs: Vec<DoubleSignReport>,
    pub tx_records: BTreeMap<Hash32, TxExecutionRecord>,
    pub auto_pass_online_archives: bool,
    pub extra_signers: BTreeMap<NodeId, AuthKeypair>,
}

impl SimNet {
    /// Boot an `n`-node deterministic SimNet (using Ed25519 for fast multi-block tests,
    /// or `use_mldsa = true` for full NIST FIPS 204 ML-DSA-44 verification).
    pub fn new(
        network: Network,
        n: usize,
        archive_count: usize,
        use_mldsa: bool,
        base_params: ProtocolParams,
        lips: LipRegistry,
        mut genesis_goals: Vec<GenesisGoalEntry>,
    ) -> Self {
        genesis_goals.sort_by(|a, b| a.goal_id.as_bytes().cmp(b.goal_id.as_bytes()));
        let g_enc: Vec<(Vec<u8>, Vec<u8>)> = genesis_goals
            .iter()
            .map(|g| (g.goal_id.as_bytes().to_vec(), g.encode_canonical()))
            .collect();
        let g_refs: Vec<(&[u8], &[u8])> = g_enc
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect();
        let goals_root = merkle_root(&g_refs);

        let alg_id = if use_mldsa {
            SIG_ALG_ML_DSA_44
        } else {
            SIG_ALG_ED25519
        };

        let mut raw_nodes = Vec::with_capacity(n);
        for i in 0..n {
            let mut auth_seed = [0u8; 32];
            auth_seed[0] = (i as u8) + 1;
            auth_seed[1] = 0xA5;
            let auth_kp = AuthKeypair::from_seed(alg_id, &auth_seed).unwrap();
            let auth_pk = auth_kp.public_key();
            let node_id = auth_pk.derive_node_id();

            let mut bls_ikm = [0u8; 32];
            bls_ikm[0] = (i as u8) + 1;
            bls_ikm[1] = 0xB7;
            let bls_sk = BlsSecretKey::keygen_ietf(&bls_ikm, &[]).unwrap();
            let seed_pk = bls_sk.public_key();

            let reward_wallet = sha256(&[&b"sim-node-wallet-"[..], &[i as u8]].concat());
            raw_nodes.push((node_id, auth_kp, auth_pk, bls_sk, seed_pk, reward_wallet, i < archive_count));
        }
        raw_nodes.sort_by_key(|x| x.0);

        let seeds = raw_nodes
            .iter()
            .map(|(_, _, auth_pk, _, seed_pk, rw, is_arch)| lemmarium_protocol::params::GenesisSeed {
                auth_pubkey: auth_pk.clone(),
                seed_pubkey: seed_pk.clone(),
                reward_wallet: *rw,
                is_archive: *is_arch,
            })
            .collect();

        let genesis = GenesisConfig {
            version: 1,
            network,
            genesis_seed: sha256(b"simnet-genesis-seed-v1"),
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: sha256(b"mathlib-v4.36.0-manifest"),
            genesis_seeds: seeds,
            genesis_goals_merkle_root: goals_root,
            devnet_overrides: None,
        };

        let mut nodes = BTreeMap::new();
        let mut node_order = Vec::new();
        for (node_id, auth_kp, auth_pk, bls_sk, seed_pk, reward_wallet, _) in raw_nodes {
            let store = SqliteChainStore::open_in_memory(
                &genesis,
                &genesis_goals,
                base_params.clone(),
                lips.clone(),
            )
            .expect("init sqlite");
            let wal = ConsensusWal::in_memory();
            node_order.push(node_id);
            nodes.insert(
                node_id,
                SimNode {
                    node_id,
                    auth_kp,
                    auth_pk,
                    bls_sk,
                    seed_pk,
                    reward_wallet,
                    store,
                    wal,
                    online: true,
                },
            );
        }

        Self {
            network,
            genesis,
            genesis_goals,
            base_params,
            lips,
            verifier: Arc::new(MockVerifier::new()),
            nodes,
            node_order,
            virtual_utc: 1_700_000_000,
            pending_double_signs: Vec::new(),
            tx_records: BTreeMap::new(),
            auto_pass_online_archives: true,
            extra_signers: BTreeMap::new(),
        }
    }

    /// Add an auxiliary keypair/node to `SimNet` (for joining later via `0x11 NODE_BOND` or `recovery.toml`).
    pub fn make_extra_node_material(
        seed_byte: u8,
        alg_id: u8,
    ) -> (NodeId, AuthKeypair, AuthPubKey, BlsSecretKey, SeedPubKey, WalletId) {
        let mut auth_seed = [0u8; 32];
        auth_seed[0] = seed_byte;
        auth_seed[1] = 0xE9;
        let auth_kp = AuthKeypair::from_seed(alg_id, &auth_seed).unwrap();
        let auth_pk = auth_kp.public_key();
        let node_id = auth_pk.derive_node_id();
        let mut bls_ikm = [0u8; 32];
        bls_ikm[0] = seed_byte;
        bls_ikm[1] = 0xF3;
        let bls_sk = BlsSecretKey::keygen_ietf(&bls_ikm, &[]).unwrap();
        let seed_pk = bls_sk.public_key();
        let reward_wallet = sha256(&[&b"extra-node-wallet-"[..], &[seed_byte]].concat());
        (node_id, auth_kp, auth_pk, bls_sk, seed_pk, reward_wallet)
    }

    pub fn register_extra_signer(&mut self, node_id: NodeId, kp: AuthKeypair) {
        self.extra_signers.insert(node_id, kp);
    }

    pub fn genesis_hash(&self) -> Hash32 {
        self.genesis.genesis_hash()
    }

    pub fn any_online_node(&self) -> &SimNode {
        self.nodes.values().find(|n| n.online).expect("at least 1 online node")
    }

    pub fn latest_height(&self) -> u64 {
        self.any_online_node().store.latest_height()
    }

    pub fn active_chain_hash(&self, height: u64) -> Hash32 {
        self.any_online_node().store.active_chain_hash(height)
    }

    pub fn register_recovery_on_all(&mut self, rec: RecoveryTuple) {
        for n in self.nodes.values_mut() {
            n.store.register_recovery(rec.clone()).unwrap();
        }
    }

    /// Build a `0x11 NODE_BOND` registration tx for a new node.
    #[allow(clippy::too_many_arguments)]
    pub fn build_node_register_tx(
        &self,
        payer: &mut SimWallet,
        node_id: NodeId,
        node_kp: &AuthKeypair,
        node_bls: &BlsSecretKey,
        reward_wallet: WalletId,
        is_archive: bool,
        amount_lemma: Lemma,
        max_fee_lemma: Lemma,
        block_ref: u64,
        foundations: Vec<String>,
        features: Vec<u32>,
    ) -> TxHeader {
        let chain_ctx = self.active_chain_hash(block_ref + 1);
        let auth_pk = node_kp.public_key();
        let seed_pk = node_bls.public_key();
        let mut spec = NodeRegisterSpec {
            auth_pubkey: auth_pk,
            seed_pubkey: seed_pk,
            seed_pop_sig: node_bls.sign_pop(&[0u8; 32]),
            reward_wallet,
            is_archive,
            kernel_stack: "lean-cpp-4.36.0".into(),
            supported_foundations_sorted: foundations,
            supported_features_sorted: features,
            node_sig: node_kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let reg_dig = sign_digest(
            DOMAIN_NODE_REG_V1,
            self.network,
            &chain_ctx,
            spec.node_reg_unsigned_body(&payer.wallet_id, &node_id),
        );
        spec.node_sig = node_kp.sign_deterministic(&reg_dig).unwrap();
        let pop_dig = sign_digest(
            DOMAIN_BLS_POP_V1,
            self.network,
            &chain_ctx,
            spec.bls_pop_unsigned_body(&node_id),
        );
        spec.seed_pop_sig = node_bls.sign_pop(&pop_dig);

        payer.sign_tx(
            self.network,
            chain_ctx,
            block_ref,
            None,
            None,
            TxPayloadHead::NodeBond {
                node_id,
                amount_lemma,
                max_fee_lemma,
                register_opt: Some(spec),
            },
        )
    }

    /// Run fast-path committee verification via `MockVerifier` & store `TxExecutionRecord`.
    pub fn certify_compile_tx(
        &mut self,
        tx_header: TxHeader,
        source_utf8: &str,
        goal_statements_raw: Vec<Vec<u8>>,
        offline_checkers: &[NodeId],
        attempt_timeout_ms: u64,
    ) -> Option<CommitteeRunOutcome> {
        let ref_h = tx_header.block_ref;
        let node = self.any_online_node();
        let roster_ref = node.store.roster_at(ref_h)?;
        let meta_ref = node.store.block_meta(ref_h)?;
        let params_ref = node.store.params_at(ref_h);
        let chain_ctx = node.store.active_chain_hash(ref_h);
        let mut node_keys: BTreeMap<NodeId, &AuthKeypair> = self
            .nodes
            .iter()
            .map(|(&id, n)| (id, &n.auth_kp))
            .collect();
        for (&id, kp) in &self.extra_signers {
            node_keys.insert(id, kp);
        }

        let res = run_committee_verification(
            self.verifier.as_ref(),
            self.network,
            self.genesis_hash(),
            chain_ctx,
            &roster_ref,
            &meta_ref.next_block_seed,
            &params_ref,
            &node_keys,
            tx_header,
            source_utf8.to_string(),
            goal_statements_raw,
            offline_checkers,
            attempt_timeout_ms,
        )?;
        self.tx_records
            .insert(res.record.tx_header.tx_cid(), res.record.clone());
        Some(res)
    }

    /// Sign a `0x56 ReviewCert` from the deterministically selected review panel at `case.panel_height`.
    pub fn build_review_cert(
        &self,
        case_id: Hash32,
        verdict: u8,
        offending_nodes: Vec<NodeId>,
    ) -> ReviewCert {
        let node = self.any_online_node();
        let case_leaf = node.get_case(&case_id).expect("case exists");
        assert_eq!(case_leaf.status, CaseLeaf::STATUS_IN_REVIEW);
        let panel_h = case_leaf.panel_height;
        let panel_roster = node.store.roster_at(panel_h).expect("panel roster");
        let panel_meta = node.store.block_meta(panel_h).expect("panel meta");
        let panel_params = node.store.params_at(panel_h);
        let panel_ctx = node.store.active_chain_hash(panel_h);
        let panel = select_reviewers(
            &panel_roster,
            &panel_meta.next_block_seed,
            panel_h,
            &case_id,
            case_leaf.panel_epoch,
            &case_leaf.review_foundation,
            &case_leaf.excluded_nodes_sorted,
            &case_leaf.excluded_wallets_sorted,
            &panel_params,
        );
        assert!(
            panel.len() >= panel_params.review_quorum,
            "panel size {} < quorum {}",
            panel.len(),
            panel_params.review_quorum
        );
        let ruling = ReviewRuling {
            case_id,
            panel_height: panel_h,
            panel_epoch: case_leaf.panel_epoch,
            target_tx_cid: case_leaf.target_tx_cid,
            verdict,
            offending_nodes,
        };
        let mut votes = Vec::new();
        for nid in panel.into_iter().take(panel_params.review_quorum) {
            let kp = self
                .nodes
                .get(&nid)
                .map(|n| &n.auth_kp)
                .or_else(|| self.extra_signers.get(&nid))
                .expect("panel reviewer keypair registered in SimNet");
            let dig = ruling.vote_digest(self.network, &panel_ctx, &nid);
            let sig = kp.sign_deterministic(&dig).unwrap();
            votes.push((nid, sig));
        }
        votes.sort_by_key(|(nid, _)| *nid);
        ReviewCert { ruling, votes }
    }

    /// Produce and commit the next block through real multi-node Tendermint-Lite BFT
    /// (`0x61` -> `0x62` -> `0x63` -> `FinalityCert` + SQLite ACID commit + WAL purge),
    /// automatically advancing rounds via `8s` timeouts if the current round's proposer is offline!
    pub fn produce_block_bft(
        &mut self,
        mut body: BlockBody,
        filter_invalid_compile_txs: bool,
    ) -> Result<(Block, u32 /* final_round */, BlockApplyResult), BlockError> {
        let next_h = self.latest_height() + 1;
        self.virtual_utc += self.base_params.block_duration_sec;
        let ts = self.virtual_utc;

        // Compute effective pre-roster (accounting for Phase 0 recovery if active at `next_h`)
        let ref_node = self.any_online_node();
        let prev_meta = ref_node.store.block_meta(next_h - 1).unwrap();
        let prev_params = ref_node.store.params_at(next_h - 1);
        let chain_ctx = ref_node.store.active_chain_hash(next_h);

        let pre_roster = if let Some(rec) = ref_node.store.recovery_for_block(next_h) {
            build_recovery_view(
                &ref_node.store,
                rec,
                &ref_node.get_roster(),
                &ref_node.store.active_foundations_at(rec.halt_block),
                &prev_params,
            )?
        } else {
            ref_node.get_roster()
        };

        // Auto-populate `passed_archive_nodes` on audit blocks when `auto_pass_online_archives` is set
        // (simulating online honest archive nodes submitting valid `0x76 ARCHIVE_AUDIT_PROOF`s!)
        if next_h.is_multiple_of(prev_params.archive_audit_interval_blocks)
            && body.passed_archive_nodes.is_empty()
            && self.auto_pass_online_archives
        {
            let gas_prev = ref_node.get_gas();
            let pre_archives: Vec<NodeId> = pre_roster
                .iter()
                .filter(|(_, v)| v.is_archive)
                .map(|(&nid, _)| nid)
                .collect();
            if !pre_archives.is_empty() {
                let start = (gas_prev.audit_cursor as usize) % pre_archives.len();
                let end = pre_archives.len().min(start + prev_params.max_archive_audits_per_block);
                let slice = &pre_archives[start..end];
                if ref_node.store.archivable_list_len(next_h - 1) == 0 {
                    body.passed_archive_nodes = slice.to_vec();
                } else {
                    body.passed_archive_nodes = slice
                        .iter()
                        .copied()
                        .filter(|nid| self.nodes.get(nid).is_some_and(|n| n.online))
                        .collect();
                }
            }
        }

        let witnesses = select_witnesses(&pre_roster, &prev_meta.next_block_seed, next_h, &prev_params);
        let quorum = bft_quorum_for_roster(self.network, &prev_params, witnesses.len())
            .ok_or(BlockError::ProtocolRule("insufficient witnesses for BFT quorum"))?;
        let witness_pubkeys: BTreeMap<NodeId, AuthPubKey> = witnesses
            .iter()
            .map(|nid| (*nid, pre_roster[nid].auth_pubkey.clone()))
            .collect();

        let cfg = BftHeightConfig {
            network: self.network,
            chain_context_hash: chain_ctx,
            height: next_h,
            witnesses: witnesses.clone(),
            witness_pubkeys,
            quorum,
            enabled_sig_algs: prev_params.enabled_sig_algs.clone(),
        };

        // Instantiate BFT engine on every online witness
        let mut engines: BTreeMap<NodeId, BftEngine> = BTreeMap::new();
        for &wid in &witnesses {
            if let Some(n) = self.nodes.get(&wid)
                && n.online
            {
                engines.insert(wid, BftEngine::new(wid, cfg.clone(), &n.wal));
            }
        }

        let mut finalized_block: Option<Block> = None;
        let mut queue: Vec<(NodeId, BftAction)> = Vec::new();

        for round in 0u32..16 {
            let prop_id = witnesses[(round as usize) % witnesses.len()];
            if let Some(eng) = engines.get_mut(&prop_id)
                && eng.round == round
            {
                let node = self.nodes.get_mut(&prop_id).unwrap();
                let reveal = node.sign_bls_reveal(self.network, &chain_ctx, next_h, &prev_meta.next_block_seed);
                let built = build_candidate_block(
                    &node.store,
                    &node.store,
                    &self.lips,
                    next_h,
                    prop_id,
                    round,
                    ts,
                    reveal,
                    body.clone(),
                    &self.tx_records,
                    filter_invalid_compile_txs,
                )?;
                let acts = eng
                    .try_propose(&node.auth_kp, &mut node.wal, |_| {
                        Some((built.0.clone(), built.1.clone(), ProposeEvidence::default()))
                    })
                    .unwrap();
                for a in acts {
                    queue.push((prop_id, a));
                }
            }

            // Deliver all BFT messages deterministically
            while !queue.is_empty() {
                let batch = std::mem::take(&mut queue);
                for (from_id, act) in batch {
                    match act {
                        BftAction::BroadcastPropose(prop) => {
                            let targets: Vec<NodeId> = engines.keys().copied().collect();
                            for tid in targets {
                                if tid == from_id {
                                    continue;
                                }
                                let n = self.nodes.get_mut(&tid).unwrap();
                                let eng = engines.get_mut(&tid).unwrap();
                                let lips = &self.lips;
                                let recs = &self.tx_records;
                                let sub = eng
                                    .on_propose(prop.clone(), &n.auth_kp, &mut n.wal, |h, b| {
                                        apply_block(&n.store, &n.store, lips, h, b, recs).is_ok()
                                    })
                                    .unwrap();
                                for s in sub {
                                    queue.push((tid, s));
                                }
                            }
                        }
                        BftAction::BroadcastPrevote(vote) => {
                            let targets: Vec<NodeId> = engines.keys().copied().collect();
                            for tid in targets {
                                if tid == from_id {
                                    continue;
                                }
                                let n = self.nodes.get_mut(&tid).unwrap();
                                let eng = engines.get_mut(&tid).unwrap();
                                let sub = eng.on_prevote(vote.clone(), &n.auth_kp, &mut n.wal).unwrap();
                                for s in sub {
                                    queue.push((tid, s));
                                }
                            }
                        }
                        BftAction::BroadcastPrecommit(vote) => {
                            let targets: Vec<NodeId> = engines.keys().copied().collect();
                            for tid in targets {
                                if tid == from_id {
                                    continue;
                                }
                                let n = self.nodes.get_mut(&tid).unwrap();
                                let eng = engines.get_mut(&tid).unwrap();
                                let sub = eng.on_precommit(vote.clone(), &n.auth_kp, &mut n.wal).unwrap();
                                for s in sub {
                                    queue.push((tid, s));
                                }
                            }
                        }
                        BftAction::RequestProposal {
                            target_witnesses,
                            request,
                        } => {
                            for target in target_witnesses {
                                if let Some(eng) = engines.get(&target)
                                    && let Some(resp) = eng.on_want_proposal(from_id, &request)
                                {
                                    queue.push((target, resp));
                                    break;
                                }
                            }
                        }
                        BftAction::RespondProposal {
                            to_witness,
                            propose,
                        } => {
                            if let Some(eng) = engines.get_mut(&to_witness) {
                                let n = self.nodes.get_mut(&to_witness).unwrap();
                                let lips = &self.lips;
                                let recs = &self.tx_records;
                                let sub = eng
                                    .on_propose(propose, &n.auth_kp, &mut n.wal, |h, b| {
                                        apply_block(&n.store, &n.store, lips, h, b, recs).is_ok()
                                    })
                                    .unwrap();
                                for s in sub {
                                    queue.push((to_witness, s));
                                }
                            }
                        }
                        BftAction::EmitDoubleSign(ds) => {
                            self.pending_double_signs.push(ds);
                        }
                        BftAction::FinalizeBlock(blk) => {
                            if finalized_block.is_none() {
                                finalized_block = Some(blk);
                            }
                        }
                        BftAction::SafetyHalt(msg) => {
                            return Err(BlockError::ProtocolRule(msg));
                        }
                    }
                }
            }

            if finalized_block.is_some() {
                break;
            }

            // Virtual 8s round timeout on all online witnesses!
            let targets: Vec<NodeId> = engines.keys().copied().collect();
            for tid in targets {
                let n = self.nodes.get_mut(&tid).unwrap();
                let eng = engines.get_mut(&tid).unwrap();
                if eng.step != BftStep::Finalized {
                    let sub = eng.on_round_timeout(round, &n.auth_kp, &mut n.wal).unwrap();
                    for s in sub {
                        queue.push((tid, s));
                    }
                }
            }
        }

        let block = finalized_block
            .ok_or(BlockError::ProtocolRule("BFT failed to finalize block within 16 rounds"))?;
        let final_round = block.finality_cert.round;

        // Commit atomically (SQLite BEGIN IMMEDIATE -> WAL clean) across ALL nodes and assert byte-exact 4-root parity!
        let mut first_res: Option<BlockApplyResult> = None;
        for node in self.nodes.values_mut() {
            let res = apply_block(
                &node.store,
                &node.store,
                &self.lips,
                &block.header,
                &block.body,
                &self.tx_records,
            )?;
            let commit_out = node
                .store
                .commit_block_then_clean_wal(&mut node.wal, &block, &self.tx_records, &res)
                .map_err(|_| BlockError::ProtocolRule("sqlite atomic commit failed"))?;
            if commit_out.wal_cleanup_err.is_some() {
                return Err(BlockError::ProtocolRule("post-commit wal cleanup failed"));
            }
            // Verify global 1-lemma asset conservation inside SQLite directly
            let db_assets = compute_total_assets(&node.store);
            let db_gas = node.get_gas();
            assert_eq!(db_assets, db_gas.total_supply as u128);
            if let Some(ref fr) = first_res {
                assert_eq!(res.delta.new_roots, fr.delta.new_roots);
            } else {
                first_res = Some(res);
            }
        }

        Ok((block, final_round, first_res.unwrap()))
    }
}

/// Helper to create a valid `ContentBlobRef` from raw bytes.
pub fn make_blob_ref(role: u8, raw: &[u8]) -> ContentBlobRef {
    ContentBlobRef {
        role,
        cid: sha256(raw),
        raw_bytes: raw.len() as u32,
        chunk_root: chunk_root(raw).expect("non-empty blob chunk_root"),
    }
}

/// Helper to build a signed `0x01 PROOF_SUBMIT` header.
#[allow(clippy::too_many_arguments)]
pub fn build_proof_submit_tx(
    wallet: &mut SimWallet,
    network: Network,
    chain_ctx: Hash32,
    block_ref: u64,
    module_name: &str,
    foundation: &str,
    cu: u16,
    deps_lock: BTreeMap<String, Hash32>,
    goal_close: Option<GoalCloseSpec>,
    source: &str,
) -> TxHeader {
    wallet.sign_tx(
        network,
        chain_ctx,
        block_ref,
        None,
        None,
        TxPayloadHead::ProofSubmit {
            module_name: module_name.into(),
            foundation: foundation.into(),
            compute_units: cu,
            priority_tip_lemma: 0,
            deps_lock,
            tags: vec![],
            goal_close,
            content_manifest: vec![make_blob_ref(1, source.as_bytes())],
        },
    )
}

/// Helper to build a signed `0x03 PROOF_PATCH` header.
#[allow(clippy::too_many_arguments)]
pub fn build_proof_patch_tx(
    wallet: &mut SimWallet,
    network: Network,
    chain_ctx: Hash32,
    block_ref: u64,
    target_tx_cid: Hash32,
    foundation: &str,
    cu: u16,
    deps_lock: BTreeMap<String, Hash32>,
    source: &str,
) -> TxHeader {
    wallet.sign_tx(
        network,
        chain_ctx,
        block_ref,
        None,
        None,
        TxPayloadHead::ProofPatch {
            target_tx_cid,
            foundation: foundation.into(),
            compute_units: cu,
            priority_tip_lemma: 0,
            deps_lock,
            content_manifest: vec![make_blob_ref(6, source.as_bytes())],
        },
    )
}

/// Helper to build a signed `0x20 GOAL_CREATE` header.
#[allow(clippy::too_many_arguments)]
pub fn build_goal_create_tx(
    wallet: &mut SimWallet,
    network: Network,
    chain_ctx: Hash32,
    block_ref: u64,
    goal_id: &str,
    foundation: &str,
    deps_lock: BTreeMap<String, Hash32>,
    cu: u16,
    initial_escrow_lemma: Lemma,
    statement: &str,
) -> TxHeader {
    wallet.sign_tx(
        network,
        chain_ctx,
        block_ref,
        None,
        None,
        TxPayloadHead::GoalCreate {
            goal_id: goal_id.into(),
            title: goal_id.into(),
            foundation: foundation.into(),
            deps_lock,
            compute_units: cu,
            priority_tip_lemma: 0,
            initial_escrow_lemma,
            content_manifest: vec![make_blob_ref(2, statement.as_bytes())],
        },
    )
}

/// Helper to build a signed `0x22 GOAL_DECOMPOSE` header.
#[allow(clippy::too_many_arguments)]
pub fn build_goal_decompose_tx(
    wallet: &mut SimWallet,
    network: Network,
    chain_ctx: Hash32,
    block_ref: u64,
    parent_goal_id: &str,
    foundation: &str,
    bridge_weight_bps: u16,
    subgoals: Vec<(String, u16, String)>,
    sincerity_deposit_lemma: Lemma,
    cu: u16,
    deps_lock: BTreeMap<String, Hash32>,
    bridge_source: &str,
) -> TxHeader {
    let mut manifest = vec![make_blob_ref(3, bridge_source.as_bytes())];
    let mut sg_specs = Vec::new();
    for (gid, w, stmt) in subgoals {
        manifest.push(make_blob_ref(4, stmt.as_bytes()));
        sg_specs.push(SubgoalHeadSpec {
            goal_id: gid,
            weight_bps: w,
        });
    }
    wallet.sign_tx(
        network,
        chain_ctx,
        block_ref,
        None,
        None,
        TxPayloadHead::GoalDecompose {
            parent_goal_id: parent_goal_id.into(),
            foundation: foundation.into(),
            bridge_weight_bps,
            subgoals: sg_specs,
            sincerity_deposit_lemma,
            compute_units: cu,
            priority_tip_lemma: 0,
            deps_lock,
            content_manifest: manifest,
        },
    )
}

/// Helper to build a signed `0x23 GOAL_COMMIT` header.
#[allow(clippy::too_many_arguments)]
pub fn build_goal_commit_tx(
    wallet: &mut SimWallet,
    network: Network,
    chain_ctx: Hash32,
    block_ref: u64,
    goal_id: &str,
    reopen_epoch: u32,
    source_bytes: &[u8],
    commit_salt: Hash32,
    window_blocks: u64,
    max_deposit_lemma: Lemma,
    max_fee_lemma: Lemma,
) -> TxHeader {
    let source_cid = sha256(source_bytes);
    let commit_hash = calc_goal_commit_hash(
        network,
        &chain_ctx,
        &wallet.wallet_id,
        goal_id,
        reopen_epoch,
        &source_cid,
        &commit_salt,
    );
    wallet.sign_tx(
        network,
        chain_ctx,
        block_ref,
        None,
        None,
        TxPayloadHead::GoalCommit {
            goal_id: goal_id.into(),
            reopen_epoch,
            commit_hash,
            window_blocks,
            max_deposit_lemma,
            max_fee_lemma,
        },
    )
}

/// Helper to build a signed `0x02 PROOF_CHALLENGE` header.
#[allow(clippy::too_many_arguments)]
pub fn build_challenge_tx(
    wallet: &mut SimWallet,
    network: Network,
    chain_ctx: Hash32,
    block_ref: u64,
    challenge_kind: u8,
    target_tx_cid: Hash32,
    foundation: &str,
    max_bond_lemma: Lemma,
    max_fee_lemma: Lemma,
    evidence_bytes: &[u8],
) -> TxHeader {
    let content_manifest = if matches!(challenge_kind, 1 | 2) {
        Vec::new()
    } else {
        vec![make_blob_ref(5, evidence_bytes)]
    };
    wallet.sign_tx(
        network,
        chain_ctx,
        block_ref,
        None,
        None,
        TxPayloadHead::ProofChallenge {
            challenge_kind,
            target_tx_cid,
            foundation: foundation.into(),
            max_bond_lemma,
            max_fee_lemma,
            content_manifest,
        },
    )
}

/// Helper to produce a `NodeHeartbeatUpdate`.
pub fn hb_update(
    node_id: NodeId,
    is_archive: bool,
    foundations: Vec<&str>,
    features: Vec<u32>,
) -> NodeHeartbeatUpdate {
    NodeHeartbeatUpdate {
        node_id,
        is_archive,
        supported_foundations: foundations.into_iter().map(ToString::to_string).collect(),
        supported_features: features,
        seal_commitment_opt: None,
    }
}

/// Build a single-block `SPEC-01 §1.9`-compliant funding sequence crediting `recipient` with
/// `>= count` QED while issuing AT MOST ONE `0xF0 DevnetAirdrop` per `(recipient, block_height)`:
/// - 1 direct `0xF0 DevnetAirdrop` to `recipient` (`1.000 QED`), plus
/// - when `count > 1`, `extra` distinct deterministic temp wallets each receiving 1 `0xF0` airdrop
///   and immediately forwarding `0.950 QED` (`max_fee = 0.050 QED`) via `0x10 QED_TRANSFER` in
///   the exact same Phase 3 block!
pub fn spec_airdrop_batch(
    network: Network,
    chain_ctx: Hash32,
    faucet: &mut SimWallet,
    recipient: WalletId,
    count: usize,
    block_ref: u64,
) -> Vec<TxHeader> {
    if count == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(count * 2 + 2);
    let direct = faucet.sign_tx(
        network,
        chain_ctx,
        block_ref,
        None,
        None,
        TxPayloadHead::DevnetAirdrop { recipient },
    );
    faucet.pubkey_cached = true;
    out.push(direct);
    if count == 1 {
        return out;
    }
    // Need `(count - 1) QED` more via 0.95 QED transfers -> `ceil((count - 1) * 100 / 95)` temp wallets
    let extra = (count - 1).saturating_mul(100).div_ceil(95);
    for k in 0..extra {
        let mut seed_in = Vec::with_capacity(48);
        seed_in.extend_from_slice(b"lmr-tmp-fund-");
        seed_in.extend_from_slice(&recipient);
        seed_in.extend_from_slice(&block_ref.to_be_bytes());
        seed_in.extend_from_slice(&faucet.next_seq.to_be_bytes());
        seed_in.extend_from_slice(&(k as u64).to_be_bytes());
        let mut tmp = SimWallet::from_seed32(SIG_ALG_ED25519, sha256(&seed_in));
        let drop_tx = faucet.sign_tx(
            network,
            chain_ctx,
            block_ref,
            None,
            None,
            TxPayloadHead::DevnetAirdrop {
                recipient: tmp.wallet_id,
            },
        );
        let xfer_tx = tmp.sign_tx(
            network,
            chain_ctx,
            block_ref,
            None,
            Some(true),
            TxPayloadHead::QedTransfer {
                to_wallet: recipient,
                amount_lemma: 950_000_000,
                max_fee_lemma: 50_000_000,
                memo_opt: None,
            },
        );
        out.push(drop_tx);
        out.push(xfer_tx);
    }
    out
}

/// Create a unique temporary directory under `std::env::temp_dir()` for a test run.
pub fn temp_test_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "lemmarium_{tag}_{}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        seq,
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Compute the `p`-th percentile (`0.0..=100.0`) from an already-sorted slice of values.
pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((p / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Deterministic 64-bit XorShift PRNG for reproducible fuzz tests.
#[derive(Clone, Copy, Debug)]
pub struct XorShift64(pub u64);

impl XorShift64 {
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

/// Build and deterministically sign a BFT `Vote` (`is_precommit == false` -> prevote, `true` -> precommit).
pub fn sign_vote(
    kp: &AuthKeypair,
    network: Network,
    chain_ctx: &Hash32,
    block_height: u64,
    round: u32,
    header_hash_opt: Option<Hash32>,
    is_precommit: bool,
) -> Vote {
    let mut vote = Vote {
        block_height,
        round,
        header_hash_opt,
        witness_id: kp.node_id(),
        sig: AuthSig {
            alg_id: kp.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let dig = if is_precommit {
        vote.precommit_digest(network, chain_ctx)
    } else {
        vote.prevote_digest(network, chain_ctx)
    };
    vote.sig = kp.sign_deterministic(&dig).unwrap();
    vote
}

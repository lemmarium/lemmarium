//! Isolated Local Admin RPC backend operations (`SPEC-05 §6`):
//! sector sealing, node info, graceful leave (`0x31`), heartbeat (`0x32`),
//! local `NodeRegisterSpec` signing (`L04`), and peer inventory.

use lemmarium_crypto::{AuthSig, NodeId, WalletId};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::state_leaves::{
    PREFIX_EARNED_BOND, PREFIX_UNBOND, U64Leaf, UnbondLeaf, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ArchiveSealCommitment, DOMAIN_BLS_POP_V1, DOMAIN_NODE_REG_V1, Lemma, NodeRegisterSpec,
    sign_digest,
};

use crate::p2p::node::{
    emit_node_control_now, maybe_emit_auto_heartbeat, seal_pending_sectors_off_mutex,
};

use super::super::{AdminNodeInfo, AdminPeerInfo, LiveNodeHandle};

impl LiveNodeHandle {
    pub async fn seal_pending_sectors_now(
        &self,
    ) -> Result<(u64, Option<ArchiveSealCommitment>), String> {
        if !self.inner.is_archive {
            return Err("node is not an archive node".into());
        }
        let res = seal_pending_sectors_off_mutex(&self.inner, true).await?;
        maybe_emit_auto_heartbeat(self.inner.clone()).await;
        Ok(res)
    }

    pub async fn admin_node_info(&self) -> AdminNodeInfo {
        let connected_peers = self.inner.peers.read().await.len();
        let core = self.inner.core.lock().unwrap();
        let cfg = core.bundles.config();
        let h = core.store.latest_height();
        let roster_leaf_opt = core
            .store
            .roster_at(h)
            .and_then(|r| r.get(&self.inner.node_id).cloned());
        let earned_bond_lemma = core
            .store
            .get_leaf(
                StateTreeId::Gas,
                &key_hash32(PREFIX_EARNED_BOND, &self.inner.node_id),
            )
            .and_then(|raw| U64Leaf::decode_canonical(&raw).ok())
            .map_or(0, |u| u.0);
        let unbond_opt = core
            .store
            .get_leaf(
                StateTreeId::Roster,
                &key_hash32(PREFIX_UNBOND, &self.inner.node_id),
            )
            .and_then(|raw| UnbondLeaf::decode_canonical(&raw).ok());
        AdminNodeInfo {
            node_id: self.inner.node_id,
            endpoint_id: self.inner.endpoint_id,
            network: self.inner.network,
            latest_height: h,
            is_archive: self.inner.is_archive,
            serve_snapshots: cfg.serve_snapshots,
            serve_catalog: cfg.serve_catalog || cfg.serve_snapshots,
            bundle_interval: cfg.bundle_interval,
            connected_peers,
            sealed_sectors: core.archive.sealed_sector_count(),
            pack_files: core.archive.pack_file_count(),
            tail_zst_bytes: core.archive.tail_zst_bytes(),
            hot_cache_bytes: core.archive.hot_cache_bytes(),
            staging_bytes: core.archive.staging_bytes(),
            retained_bundles: core.bundles.retained_summary(),
            in_roster: roster_leaf_opt.is_some(),
            leave_deferred: roster_leaf_opt.as_ref().is_some_and(|l| l.leave_deferred),
            lease_until_block: roster_leaf_opt.as_ref().map(|l| l.lease_until_block),
            earned_bond_lemma,
            unbond_unlock_block: unbond_opt.as_ref().map(|u| u.unlock_block),
            unbond_amount_lemma: unbond_opt.as_ref().map(|u| u.bond_lemma),
        }
    }

    /// Broadcast a local node-signed `0x31 NODE_LEAVE` graceful exit request (`SPEC-01 §2.1`).
    pub async fn admin_node_leave(&self) -> Result<(NodeId, u64), String> {
        let h = self.latest_height();
        emit_node_control_now(self.inner.clone(), true).await?;
        Ok((self.inner.node_id, h))
    }

    /// Broadcast a local node-signed `0x32 NODE_HEARTBEAT` (`SPEC-01 §2.2`), optionally updating
    /// local archive intent and clearing any prior `local_leave_intended` / `leave_deferred`.
    pub async fn admin_node_heartbeat(
        &self,
        is_archive_opt: Option<bool>,
    ) -> Result<(NodeId, u64, bool), String> {
        let desired_archive = {
            let mut core = self.inner.core.lock().unwrap();
            if let Some(a) = is_archive_opt {
                if a && !self.inner.is_archive {
                    return Err(
                        "cannot advertise is_archive=true on a node started without --archive"
                            .into(),
                    );
                }
                core.local_heartbeat_target.is_archive = a;
            }
            core.local_heartbeat_target.is_archive
        };
        let h = self.latest_height();
        emit_node_control_now(self.inner.clone(), false).await?;
        Ok((self.inner.node_id, h, desired_archive))
    }

    /// Produce a locally signed `NodeRegisterSpec` (`LMR_BLS_POP_V1` + `LMR_NODE_REG_V1`)
    /// bound to `funder_wallet` for hot-cold `0x11 NODE_BOND` onboarding (`SPEC-01 §1.4b`, `L04`).
    /// Private node keys never leave the local node process!
    pub fn admin_sign_node_register(
        &self,
        funder_wallet: WalletId,
        reward_wallet: WalletId,
        is_archive_opt: Option<bool>,
        kernel_stack_opt: Option<String>,
        foundations_opt: Option<Vec<String>>,
        features_opt: Option<Vec<u32>>,
    ) -> Result<(NodeId, NodeRegisterSpec, Lemma), String> {
        let (chain_ctx, required_bond, default_foundations, default_archive) = {
            let core = self.inner.core.lock().unwrap();
            let h_next = core.store.latest_height() + 1;
            let params = core.store.params_at(h_next);
            let ctx = core.store.active_chain_hash(h_next);
            let active_f = core.store.active_foundations_at(h_next);
            let desired_f = core
                .local_heartbeat_target
                .normalized_foundations(&active_f);
            (
                ctx,
                params.earned_bond_floor_lemma,
                desired_f,
                core.local_heartbeat_target.is_archive,
            )
        };
        let is_archive = is_archive_opt.unwrap_or(default_archive);
        if is_archive && !self.inner.is_archive {
            return Err(
                "cannot register is_archive=true for a node started without --archive".into(),
            );
        }
        let kernel_stack = kernel_stack_opt.unwrap_or_else(|| "lean-cpp-4.36.0".to_string());
        if kernel_stack.is_empty() || kernel_stack.len() > 64 {
            return Err("kernel_stack must be 1..=64 bytes".into());
        }
        let mut supported_foundations_sorted = foundations_opt.unwrap_or(default_foundations);
        supported_foundations_sorted.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        supported_foundations_sorted.dedup();
        if supported_foundations_sorted.is_empty() || supported_foundations_sorted.len() > 4 {
            return Err("supported_foundations must contain 1..=4 entries".into());
        }
        let mut supported_features_sorted = features_opt.unwrap_or_default();
        supported_features_sorted.sort_unstable();
        supported_features_sorted.dedup();
        if supported_features_sorted.len() > 32 || supported_features_sorted.contains(&0) {
            return Err("supported_features must have <= 32 positive LIP IDs".into());
        }

        let node_id = self.inner.node_id;
        let auth_pubkey = self.inner.auth_keypair.public_key();
        let seed_pubkey = self.inner.bls_secret.public_key();
        let mut spec = NodeRegisterSpec {
            auth_pubkey,
            seed_pubkey,
            seed_pop_sig: self.inner.bls_secret.sign_pop(&[0u8; 32]),
            reward_wallet,
            is_archive,
            kernel_stack,
            supported_foundations_sorted,
            supported_features_sorted,
            node_sig: AuthSig {
                alg_id: self.inner.auth_keypair.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let pop_digest = sign_digest(
            DOMAIN_BLS_POP_V1,
            self.inner.network,
            &chain_ctx,
            spec.bls_pop_unsigned_body(&node_id),
        );
        spec.seed_pop_sig = self.inner.bls_secret.sign_pop(&pop_digest);
        let reg_digest = sign_digest(
            DOMAIN_NODE_REG_V1,
            self.inner.network,
            &chain_ctx,
            spec.node_reg_unsigned_body(&funder_wallet, &node_id),
        );
        spec.node_sig = self
            .inner
            .auth_keypair
            .sign_deterministic(&reg_digest)
            .map_err(|e| e.to_string())?;
        Ok((node_id, spec, required_bond))
    }

    pub async fn admin_peers_info(&self) -> Vec<AdminPeerInfo> {
        let peer_ids: Vec<NodeId> = self.inner.peers.read().await.keys().copied().collect();
        let endpoints = self.inner.known_endpoints.read().await;
        let core = self.inner.core.lock().unwrap();
        let mut out = Vec::with_capacity(peer_ids.len());
        for nid in peer_ids {
            out.push(AdminPeerInfo {
                node_id: nid,
                endpoint_id_opt: endpoints.get(&nid).copied(),
                rtt_ms: core.geo.rtt_ms(&nid),
                is_archive: core.archive_peers.contains(&nid),
                software_version_opt: core.peer_dir.get(&nid).map(|r| r.software_version.clone()),
            });
        }
        out.sort_by_key(|p| p.node_id);
        out
    }
}

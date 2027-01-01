//! Dedicated WAL SQLite read/write indexer store for `lemmascan`.
//!
//! Stores structured chain metadata (blocks, txs, goals, active stubs, roster/archive status)
//! for fast paginated queries, bounty leaderboards, and search — while leaving heavy full Lean
//! proof sources (`lmr_getSource`) to the bounded in-memory LRU proxy (`source_cache.rs`).

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};

pub(crate) struct ExplorerDb {
    conn: Connection,
}

#[derive(Clone, Debug)]
pub(crate) struct BlockInsertRow {
    pub height: u64,
    pub header_hash: String,
    pub prev_block_hash: String,
    pub timestamp_utc: u64,
    pub proposer_id: String,
    pub orig_round: u32,
    pub tx_count: u32,
    pub ledger_tx_count: u32,
    pub compile_tx_count: u32,
    pub dispute_tx_count: u32,
    pub base_rate_lemma: u64,
    pub ema_base_rate_lemma: u64,
    pub transfer_fee_lemma: u64,
    pub total_supply_lemma: u64,
    pub finality_signers: u32,
    pub header_json: String,
}

#[derive(Clone, Debug)]
pub(crate) struct TxInsertRow {
    pub tx_cid: String,
    pub block_height: u64,
    pub tx_index: u32,
    pub tx_kind: u8,
    pub tx_kind_name: String,
    pub sender: String,
    pub fee_lemma: u64,
    pub verdict_kind: Option<u8>,
    pub billed_cu: Option<u16>,
    pub module_name: Option<String>,
    pub goal_id: Option<String>,
    pub summary_json: String,
}

#[derive(Clone, Debug)]
pub(crate) struct GoalUpsertRow {
    pub goal_id: String,
    pub parent_id_opt: Option<String>,
    pub foundation: String,
    pub statement_cid: String,
    pub status: u8,
    pub escrow_lemma: u64,
    pub closed_by_tx_opt: Option<String>,
    pub winning_route_opt: Option<String>,
    pub deps_lock_json: String,
    pub statement_utf8_opt: Option<String>,
    pub updated_height: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct StubUpsertRow {
    pub orig_tx_cid: String,
    pub active_tx_cid: String,
    pub tx_kind: u8,
    pub status: u8,
    pub foundation: String,
    pub sender: String,
    pub cu_declared: u16,
    pub module_name_opt: Option<String>,
    pub exported_decls_json: Option<String>,
    pub transitive_axioms_json: Option<String>,
    pub stub_lean_utf8_opt: Option<String>,
    pub orig_revoked: bool,
    pub updated_height: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct RosterUpsertRow {
    pub node_id: String,
    pub reward_wallet: String,
    pub is_archive: bool,
    pub joined_block: u64,
    pub lease_until_block: u64,
    pub kernel_stack: String,
    pub foundations_json: String,
    pub leave_deferred: bool,
    pub updated_height: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct BlockMutationBatch {
    pub block: BlockInsertRow,
    pub txs: Vec<TxInsertRow>,
    pub roster_upserts: Vec<RosterUpsertRow>,
    pub roster_deletes: Vec<String>,
    pub archive_seals: Vec<(String, u64, String)>,
    pub stub_upserts: Vec<StubUpsertRow>,
    pub stub_deletes: Vec<String>,
    pub goal_upserts: Vec<GoalUpsertRow>,
    pub goal_deletes: Vec<String>,
}

impl ExplorerDb {
    pub(crate) fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create explorer db dir '{}': {e}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .map_err(|e| format!("open explorer sqlite '{}': {e}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| format!("set WAL: {e}"))?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| format!("set synchronous: {e}"))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| format!("set busy_timeout: {e}"))?;
        let db = Self { conn };
        db.init_schema()?;
        Ok(db)
    }

    #[cfg(test)]
    pub(crate) fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        let db = Self { conn };
        db.init_schema()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<(), String> {
        self.conn
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS blocks (
                    height INTEGER PRIMARY KEY,
                    header_hash TEXT NOT NULL,
                    prev_block_hash TEXT NOT NULL,
                    timestamp_utc INTEGER NOT NULL,
                    proposer_id TEXT NOT NULL,
                    orig_round INTEGER NOT NULL,
                    tx_count INTEGER NOT NULL,
                    ledger_tx_count INTEGER NOT NULL,
                    compile_tx_count INTEGER NOT NULL,
                    dispute_tx_count INTEGER NOT NULL,
                    base_rate_lemma INTEGER NOT NULL,
                    ema_base_rate_lemma INTEGER NOT NULL,
                    transfer_fee_lemma INTEGER NOT NULL,
                    total_supply_lemma INTEGER NOT NULL,
                    finality_signers INTEGER NOT NULL,
                    header_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_blocks_hash ON blocks(header_hash);

                CREATE TABLE IF NOT EXISTS txs (
                    tx_cid TEXT PRIMARY KEY,
                    block_height INTEGER NOT NULL,
                    tx_index INTEGER NOT NULL,
                    tx_kind INTEGER NOT NULL,
                    tx_kind_name TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    fee_lemma INTEGER NOT NULL,
                    verdict_kind INTEGER,
                    billed_cu INTEGER,
                    module_name TEXT,
                    goal_id TEXT,
                    summary_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_txs_height ON txs(block_height DESC, tx_index DESC);
                CREATE INDEX IF NOT EXISTS idx_txs_sender ON txs(sender, block_height DESC);
                CREATE INDEX IF NOT EXISTS idx_txs_kind ON txs(tx_kind, block_height DESC);
                CREATE INDEX IF NOT EXISTS idx_txs_goal ON txs(goal_id);

                CREATE TABLE IF NOT EXISTS goals (
                    goal_id TEXT PRIMARY KEY,
                    parent_id_opt TEXT,
                    foundation TEXT NOT NULL,
                    statement_cid TEXT NOT NULL,
                    status INTEGER NOT NULL,
                    escrow_lemma INTEGER NOT NULL,
                    closed_by_tx_opt TEXT,
                    winning_route_opt TEXT,
                    deps_lock_json TEXT NOT NULL,
                    statement_utf8 TEXT,
                    updated_height INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_goals_status_bounty ON goals(status, escrow_lemma DESC);
                CREATE INDEX IF NOT EXISTS idx_goals_parent ON goals(parent_id_opt);

                CREATE TABLE IF NOT EXISTS stubs (
                    orig_tx_cid TEXT PRIMARY KEY,
                    active_tx_cid TEXT NOT NULL,
                    tx_kind INTEGER NOT NULL,
                    status INTEGER NOT NULL,
                    foundation TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    cu_declared INTEGER NOT NULL,
                    module_name TEXT,
                    exported_decls_json TEXT,
                    transitive_axioms_json TEXT,
                    stub_lean_utf8 TEXT,
                    orig_revoked INTEGER NOT NULL DEFAULT 0,
                    updated_height INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_stubs_active ON stubs(active_tx_cid);
                CREATE INDEX IF NOT EXISTS idx_stubs_module ON stubs(module_name);
                CREATE INDEX IF NOT EXISTS idx_stubs_status ON stubs(status, updated_height DESC);

                CREATE TABLE IF NOT EXISTS roster (
                    node_id TEXT PRIMARY KEY,
                    reward_wallet TEXT NOT NULL,
                    is_archive INTEGER NOT NULL,
                    joined_block INTEGER NOT NULL,
                    lease_until_block INTEGER NOT NULL,
                    kernel_stack TEXT NOT NULL,
                    foundations_json TEXT NOT NULL,
                    leave_deferred INTEGER NOT NULL DEFAULT 0,
                    sealed_sectors INTEGER NOT NULL DEFAULT 0,
                    replica_super_root TEXT,
                    updated_height INTEGER NOT NULL
                );",
            )
            .map_err(|e| format!("init explorer schema: {e}"))
    }

    pub(crate) fn get_meta(&self, key: &str) -> Result<Option<String>, String> {
        self.conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| {
                r.get::<_, String>(0)
            })
            .optional()
            .map_err(|e| format!("get_meta({key}): {e}"))
    }

    pub(crate) fn set_meta(&self, key: &str, value: &str) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO meta(key, value) VALUES(?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map_err(|e| format!("set_meta({key}): {e}"))?;
        Ok(())
    }

    pub(crate) fn synced_height(&self) -> Result<u64, String> {
        Ok(self
            .get_meta("synced_height")?
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0))
    }

    pub(crate) fn upsert_genesis_seed_data(
        &mut self,
        roster: &[RosterUpsertRow],
        goals: &[GoalUpsertRow],
        stubs: &[StubUpsertRow],
    ) -> Result<(), String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        for r in roster {
            upsert_roster_in_tx(&tx, r)?;
        }
        for g in goals {
            upsert_goal_in_tx(&tx, g)?;
        }
        for s in stubs {
            upsert_stub_in_tx(&tx, s)?;
        }
        tx.commit().map_err(|e| e.to_string())
    }

    pub(crate) fn apply_block_batch(&mut self, batch: &BlockMutationBatch) -> Result<(), String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("begin block tx: {e}"))?;

        let b = &batch.block;
        tx.execute(
            "INSERT INTO blocks(
                height, header_hash, prev_block_hash, timestamp_utc, proposer_id, orig_round,
                tx_count, ledger_tx_count, compile_tx_count, dispute_tx_count,
                base_rate_lemma, ema_base_rate_lemma, transfer_fee_lemma, total_supply_lemma,
                finality_signers, header_json
             ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)
             ON CONFLICT(height) DO UPDATE SET
                header_hash=excluded.header_hash,
                tx_count=excluded.tx_count,
                base_rate_lemma=excluded.base_rate_lemma,
                ema_base_rate_lemma=excluded.ema_base_rate_lemma,
                transfer_fee_lemma=excluded.transfer_fee_lemma,
                total_supply_lemma=excluded.total_supply_lemma,
                finality_signers=excluded.finality_signers,
                header_json=excluded.header_json",
            params![
                b.height as i64,
                b.header_hash,
                b.prev_block_hash,
                b.timestamp_utc as i64,
                b.proposer_id,
                b.orig_round as i64,
                b.tx_count as i64,
                b.ledger_tx_count as i64,
                b.compile_tx_count as i64,
                b.dispute_tx_count as i64,
                b.base_rate_lemma as i64,
                b.ema_base_rate_lemma as i64,
                b.transfer_fee_lemma as i64,
                b.total_supply_lemma as i64,
                b.finality_signers as i64,
                b.header_json,
            ],
        )
        .map_err(|e| format!("insert block {}: {e}", b.height))?;

        for t in &batch.txs {
            tx.execute(
                "INSERT INTO txs(
                    tx_cid, block_height, tx_index, tx_kind, tx_kind_name, sender, fee_lemma,
                    verdict_kind, billed_cu, module_name, goal_id, summary_json
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
                 ON CONFLICT(tx_cid) DO UPDATE SET
                    block_height=excluded.block_height,
                    tx_index=excluded.tx_index,
                    verdict_kind=COALESCE(excluded.verdict_kind, txs.verdict_kind),
                    billed_cu=COALESCE(excluded.billed_cu, txs.billed_cu),
                    module_name=COALESCE(excluded.module_name, txs.module_name),
                    goal_id=COALESCE(excluded.goal_id, txs.goal_id),
                    summary_json=excluded.summary_json",
                params![
                    t.tx_cid,
                    t.block_height as i64,
                    t.tx_index as i64,
                    t.tx_kind as i64,
                    t.tx_kind_name,
                    t.sender,
                    t.fee_lemma as i64,
                    t.verdict_kind.map(i64::from),
                    t.billed_cu.map(i64::from),
                    t.module_name,
                    t.goal_id,
                    t.summary_json,
                ],
            )
            .map_err(|e| format!("insert tx {}: {e}", t.tx_cid))?;
        }

        for r in &batch.roster_upserts {
            upsert_roster_in_tx(&tx, r)?;
        }
        for nid in &batch.roster_deletes {
            tx.execute("DELETE FROM roster WHERE node_id = ?1", [nid])
                .map_err(|e| e.to_string())?;
        }
        for (nid, sealed, root) in &batch.archive_seals {
            tx.execute(
                "UPDATE roster SET sealed_sectors = ?2, replica_super_root = ?3 WHERE node_id = ?1",
                params![nid, *sealed as i64, root],
            )
            .map_err(|e| e.to_string())?;
        }
        for s in &batch.stub_upserts {
            upsert_stub_in_tx(&tx, s)?;
        }
        for cid in &batch.stub_deletes {
            tx.execute("DELETE FROM stubs WHERE orig_tx_cid = ?1", [cid])
                .map_err(|e| e.to_string())?;
        }
        for g in &batch.goal_upserts {
            upsert_goal_in_tx(&tx, g)?;
        }
        for gid in &batch.goal_deletes {
            tx.execute("DELETE FROM goals WHERE goal_id = ?1", [gid])
                .map_err(|e| e.to_string())?;
        }

        tx.execute(
            "INSERT INTO meta(key, value) VALUES('synced_height', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [b.height.to_string()],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO meta(key, value) VALUES('latest_header_hash', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [&b.header_hash],
        )
        .map_err(|e| e.to_string())?;

        tx.commit().map_err(|e| format!("commit block tx: {e}"))
    }

    pub(crate) fn update_goal_statement(
        &self,
        goal_id: &str,
        statement_utf8: &str,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE goals SET statement_utf8 = ?2 WHERE goal_id = ?1",
                params![goal_id, statement_utf8],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub(crate) fn query_summary_counts(&self) -> Result<Value, String> {
        let total_blocks: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM blocks", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let total_txs: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM txs", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let open_goals: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM goals WHERE status IN (1, 2, 6)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let open_bounty_lemma: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(SUM(escrow_lemma), 0) FROM goals WHERE status IN (1, 2, 6)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let active_stubs: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM stubs WHERE tx_kind IN (1, 3) AND status IN (1, 4)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let total_stubs: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM stubs WHERE tx_kind IN (1, 3)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let active_roster: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM roster", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let active_archives: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM roster WHERE is_archive = 1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let total_sealed_sectors: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(SUM(sealed_sectors), 0) FROM roster",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;

        Ok(json!({
            "total_blocks": total_blocks,
            "total_txs": total_txs,
            "open_goals": open_goals,
            "open_bounty_lemma": open_bounty_lemma.to_string(),
            "active_stubs": active_stubs,
            "total_stubs": total_stubs,
            "active_roster": active_roster,
            "active_archives": active_archives,
            "total_sealed_sectors": total_sealed_sectors,
        }))
    }

    pub(crate) fn list_blocks(
        &self,
        limit: usize,
        before_height: Option<u64>,
    ) -> Result<Vec<Value>, String> {
        let mut stmt = match before_height {
            Some(_) => self.conn.prepare(
                "SELECT height, header_hash, prev_block_hash, timestamp_utc, proposer_id,
                        orig_round, tx_count, ledger_tx_count, compile_tx_count, dispute_tx_count,
                        base_rate_lemma, ema_base_rate_lemma, transfer_fee_lemma,
                        total_supply_lemma, finality_signers
                 FROM blocks WHERE height < ?1 ORDER BY height DESC LIMIT ?2",
            ),
            None => self.conn.prepare(
                "SELECT height, header_hash, prev_block_hash, timestamp_utc, proposer_id,
                        orig_round, tx_count, ledger_tx_count, compile_tx_count, dispute_tx_count,
                        base_rate_lemma, ema_base_rate_lemma, transfer_fee_lemma,
                        total_supply_lemma, finality_signers
                 FROM blocks ORDER BY height DESC LIMIT ?1",
            ),
        }
        .map_err(|e| e.to_string())?;

        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<Value> {
            Ok(json!({
                "height": r.get::<_, i64>(0)?.to_string(),
                "header_hash": r.get::<_, String>(1)?,
                "prev_block_hash": r.get::<_, String>(2)?,
                "timestamp_utc": r.get::<_, i64>(3)?.to_string(),
                "proposer_id": r.get::<_, String>(4)?,
                "orig_round": r.get::<_, i64>(5)?,
                "tx_count": r.get::<_, i64>(6)?,
                "ledger_tx_count": r.get::<_, i64>(7)?,
                "compile_tx_count": r.get::<_, i64>(8)?,
                "dispute_tx_count": r.get::<_, i64>(9)?,
                "base_rate_lemma": r.get::<_, i64>(10)?.to_string(),
                "ema_base_rate_lemma": r.get::<_, i64>(11)?.to_string(),
                "transfer_fee_lemma": r.get::<_, i64>(12)?.to_string(),
                "total_supply_lemma": r.get::<_, i64>(13)?.to_string(),
                "finality_signers": r.get::<_, i64>(14)?,
            }))
        };

        let mut rows = Vec::new();
        match before_height {
            Some(bh) => {
                let mut q = stmt
                    .query(params![bh as i64, limit as i64])
                    .map_err(|e| e.to_string())?;
                while let Some(r) = q.next().map_err(|e| e.to_string())? {
                    rows.push(map_row(r).map_err(|e| e.to_string())?);
                }
            }
            None => {
                let mut q = stmt
                    .query(params![limit as i64])
                    .map_err(|e| e.to_string())?;
                while let Some(r) = q.next().map_err(|e| e.to_string())? {
                    rows.push(map_row(r).map_err(|e| e.to_string())?);
                }
            }
        }
        Ok(rows)
    }

    pub(crate) fn get_block(&self, height: u64) -> Result<Option<Value>, String> {
        let blk_opt = self
            .conn
            .query_row(
                "SELECT height, header_hash, prev_block_hash, timestamp_utc, proposer_id,
                        orig_round, tx_count, ledger_tx_count, compile_tx_count, dispute_tx_count,
                        base_rate_lemma, ema_base_rate_lemma, transfer_fee_lemma,
                        total_supply_lemma, finality_signers, header_json
                 FROM blocks WHERE height = ?1",
                [height as i64],
                |r| {
                    let header_raw: String = r.get(15)?;
                    let header_val: Value =
                        serde_json::from_str(&header_raw).unwrap_or(Value::Null);
                    Ok(json!({
                        "height": r.get::<_, i64>(0)?.to_string(),
                        "header_hash": r.get::<_, String>(1)?,
                        "prev_block_hash": r.get::<_, String>(2)?,
                        "timestamp_utc": r.get::<_, i64>(3)?.to_string(),
                        "proposer_id": r.get::<_, String>(4)?,
                        "orig_round": r.get::<_, i64>(5)?,
                        "tx_count": r.get::<_, i64>(6)?,
                        "ledger_tx_count": r.get::<_, i64>(7)?,
                        "compile_tx_count": r.get::<_, i64>(8)?,
                        "dispute_tx_count": r.get::<_, i64>(9)?,
                        "base_rate_lemma": r.get::<_, i64>(10)?.to_string(),
                        "ema_base_rate_lemma": r.get::<_, i64>(11)?.to_string(),
                        "transfer_fee_lemma": r.get::<_, i64>(12)?.to_string(),
                        "total_supply_lemma": r.get::<_, i64>(13)?.to_string(),
                        "finality_signers": r.get::<_, i64>(14)?,
                        "header": header_val,
                    }))
                },
            )
            .optional()
            .map_err(|e| e.to_string())?;

        let Some(mut blk) = blk_opt else {
            return Ok(None);
        };
        let txs = self.list_txs_for_block(height)?;
        blk["txs"] = Value::Array(txs);
        Ok(Some(blk))
    }

    fn list_txs_for_block(&self, height: u64) -> Result<Vec<Value>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT tx_cid, block_height, tx_index, tx_kind, tx_kind_name, sender, fee_lemma,
                        verdict_kind, billed_cu, module_name, goal_id
                 FROM txs WHERE block_height = ?1 ORDER BY tx_index ASC",
            )
            .map_err(|e| e.to_string())?;
        let mut q = stmt.query([height as i64]).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(r) = q.next().map_err(|e| e.to_string())? {
            out.push(row_to_tx_list_json(r).map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub(crate) fn list_txs(
        &self,
        limit: usize,
        offset: usize,
        kind: Option<u8>,
        sender: Option<&str>,
        include_summary: bool,
    ) -> Result<Vec<Value>, String> {
        let mut sql = String::from(if include_summary {
            "SELECT tx_cid, block_height, tx_index, tx_kind, tx_kind_name, sender, fee_lemma,
                    verdict_kind, billed_cu, module_name, goal_id, summary_json
             FROM txs WHERE 1=1"
        } else {
            "SELECT tx_cid, block_height, tx_index, tx_kind, tx_kind_name, sender, fee_lemma,
                    verdict_kind, billed_cu, module_name, goal_id
             FROM txs WHERE 1=1"
        });
        let mut binds: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(k) = kind {
            sql.push_str(" AND tx_kind = ?");
            binds.push(rusqlite::types::Value::Integer(i64::from(k)));
        }
        if let Some(s) = sender {
            sql.push_str(" AND sender = ?");
            binds.push(rusqlite::types::Value::Text(s.to_ascii_lowercase()));
        }
        sql.push_str(" ORDER BY block_height DESC, tx_index DESC LIMIT ? OFFSET ?");
        binds.push(rusqlite::types::Value::Integer(limit as i64));
        binds.push(rusqlite::types::Value::Integer(offset as i64));

        let mut stmt = self.conn.prepare(&sql).map_err(|e| e.to_string())?;
        let mut q = stmt
            .query(rusqlite::params_from_iter(binds))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(r) = q.next().map_err(|e| e.to_string())? {
            let row = if include_summary {
                row_to_tx_detail_json(r)
            } else {
                row_to_tx_list_json(r)
            }
            .map_err(|e| e.to_string())?;
            out.push(row);
        }
        Ok(out)
    }

    pub(crate) fn get_tx(&self, tx_cid: &str) -> Result<Option<Value>, String> {
        self.conn
            .query_row(
                "SELECT tx_cid, block_height, tx_index, tx_kind, tx_kind_name, sender, fee_lemma,
                        verdict_kind, billed_cu, module_name, goal_id, summary_json
                 FROM txs WHERE tx_cid = ?1",
                [tx_cid.to_ascii_lowercase()],
                row_to_tx_detail_json,
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    pub(crate) fn list_goals(
        &self,
        status_filter: &str,
        sort: &str,
        q_opt: Option<&str>,
        limit: usize,
        offset: usize,
        include_statement: bool,
    ) -> Result<Vec<Value>, String> {
        let mut sql = String::from(if include_statement {
            "SELECT goal_id, parent_id_opt, foundation, statement_cid, status, escrow_lemma,
                    closed_by_tx_opt, winning_route_opt, deps_lock_json, statement_utf8, updated_height
             FROM goals WHERE 1=1"
        } else {
            "SELECT goal_id, parent_id_opt, foundation, statement_cid, status, escrow_lemma,
                    closed_by_tx_opt, winning_route_opt, updated_height
             FROM goals WHERE 1=1"
        });
        let mut binds: Vec<rusqlite::types::Value> = Vec::new();
        match status_filter {
            "open" => sql.push_str(" AND status IN (1, 2, 6)"),
            "closed" => sql.push_str(" AND status IN (4, 5, 7)"),
            "proved" => sql.push_str(" AND status = 4"),
            "refuted" => sql.push_str(" AND status = 5"),
            _ => {}
        }
        if let Some(q) = q_opt.map(str::trim).filter(|s| !s.is_empty()) {
            let pat = format!("%{}%", q.to_ascii_lowercase());
            sql.push_str(" AND (LOWER(goal_id) LIKE ? OR LOWER(COALESCE(statement_utf8,'')) LIKE ?)");
            binds.push(rusqlite::types::Value::Text(pat.clone()));
            binds.push(rusqlite::types::Value::Text(pat));
        }
        match sort {
            "newest" => sql.push_str(" ORDER BY updated_height DESC, escrow_lemma DESC"),
            _ => sql.push_str(" ORDER BY escrow_lemma DESC, updated_height DESC"),
        }
        sql.push_str(" LIMIT ? OFFSET ?");
        binds.push(rusqlite::types::Value::Integer(limit as i64));
        binds.push(rusqlite::types::Value::Integer(offset as i64));

        let mut stmt = self.conn.prepare(&sql).map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query(rusqlite::params_from_iter(binds))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().map_err(|e| e.to_string())? {
            let row = if include_statement {
                row_to_goal_json(r)
            } else {
                row_to_goal_list_json(r)
            }
            .map_err(|e| e.to_string())?;
            out.push(row);
        }
        Ok(out)
    }

    pub(crate) fn get_goal(&self, goal_id: &str) -> Result<Option<Value>, String> {
        let g_opt = self
            .conn
            .query_row(
                "SELECT goal_id, parent_id_opt, foundation, statement_cid, status, escrow_lemma,
                        closed_by_tx_opt, winning_route_opt, deps_lock_json, statement_utf8, updated_height
                 FROM goals WHERE goal_id = ?1",
                [goal_id],
                row_to_goal_json,
            )
            .optional()
            .map_err(|e| e.to_string())?;

        let Some(mut g) = g_opt else {
            return Ok(None);
        };
        let mut sub_stmt = self
            .conn
            .prepare(
                "SELECT goal_id, status, escrow_lemma FROM goals WHERE parent_id_opt = ?1 ORDER BY goal_id ASC",
            )
            .map_err(|e| e.to_string())?;
        let mut sub_rows = sub_stmt.query([goal_id]).map_err(|e| e.to_string())?;
        let mut subgoals = Vec::new();
        while let Some(sr) = sub_rows.next().map_err(|e| e.to_string())? {
            let st: u8 = sr.get::<_, i64>(1).unwrap_or(0) as u8;
            subgoals.push(json!({
                "goal_id": sr.get::<_, String>(0).map_err(|e| e.to_string())?,
                "status": st,
                "status_name": goal_status_name(st),
                "escrow_lemma": sr.get::<_, i64>(2).map_err(|e| e.to_string())?.to_string(),
            }));
        }
        g["subgoals"] = Value::Array(subgoals);
        Ok(Some(g))
    }

    pub(crate) fn list_stubs(
        &self,
        status_filter: &str,
        q_opt: Option<&str>,
        limit: usize,
        offset: usize,
        include_stub: bool,
    ) -> Result<Vec<Value>, String> {
        let mut sql = String::from(if include_stub {
            "SELECT orig_tx_cid, active_tx_cid, tx_kind, status, foundation, sender, cu_declared,
                    module_name, exported_decls_json, transitive_axioms_json, stub_lean_utf8,
                    orig_revoked, updated_height
             FROM stubs WHERE tx_kind IN (1, 3)"
        } else {
            "SELECT orig_tx_cid, active_tx_cid, tx_kind, status, foundation, sender, cu_declared,
                    module_name, transitive_axioms_json, orig_revoked, updated_height
             FROM stubs WHERE tx_kind IN (1, 3)"
        });
        let mut binds: Vec<rusqlite::types::Value> = Vec::new();
        match status_filter {
            "active" => sql.push_str(" AND status IN (1, 4)"),
            "tainted" => sql.push_str(" AND status = 2"),
            "revoked" => sql.push_str(" AND status = 3"),
            _ => {}
        }
        if let Some(q) = q_opt.map(str::trim).filter(|s| !s.is_empty()) {
            let pat = format!("%{}%", q.to_ascii_lowercase());
            sql.push_str(
                " AND (LOWER(orig_tx_cid) LIKE ? OR LOWER(active_tx_cid) LIKE ?
                       OR LOWER(COALESCE(module_name,'')) LIKE ?
                       OR LOWER(COALESCE(exported_decls_json,'')) LIKE ?)",
            );
            for _ in 0..4 {
                binds.push(rusqlite::types::Value::Text(pat.clone()));
            }
        }
        sql.push_str(" ORDER BY updated_height DESC, orig_tx_cid ASC LIMIT ? OFFSET ?");
        binds.push(rusqlite::types::Value::Integer(limit as i64));
        binds.push(rusqlite::types::Value::Integer(offset as i64));

        let mut stmt = self.conn.prepare(&sql).map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query(rusqlite::params_from_iter(binds))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().map_err(|e| e.to_string())? {
            let row = if include_stub {
                row_to_stub_json(r)
            } else {
                row_to_stub_list_json(r)
            }
            .map_err(|e| e.to_string())?;
            out.push(row);
        }
        Ok(out)
    }

    pub(crate) fn get_stub(&self, key: &str) -> Result<Option<Value>, String> {
        let lower = key.to_ascii_lowercase();
        self.conn
            .query_row(
                "SELECT orig_tx_cid, active_tx_cid, tx_kind, status, foundation, sender, cu_declared,
                        module_name, exported_decls_json, transitive_axioms_json, stub_lean_utf8,
                        orig_revoked, updated_height
                 FROM stubs
                 WHERE orig_tx_cid = ?1 OR active_tx_cid = ?1 OR module_name = ?2
                 LIMIT 1",
                params![lower, key],
                row_to_stub_json,
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    pub(crate) fn list_roster(&self, archive_only: bool) -> Result<Vec<Value>, String> {
        let sql = if archive_only {
            "SELECT node_id, reward_wallet, is_archive, joined_block, lease_until_block,
                    kernel_stack, foundations_json, leave_deferred, sealed_sectors,
                    replica_super_root, updated_height
             FROM roster WHERE is_archive = 1 ORDER BY sealed_sectors DESC, node_id ASC"
        } else {
            "SELECT node_id, reward_wallet, is_archive, joined_block, lease_until_block,
                    kernel_stack, foundations_json, leave_deferred, sealed_sectors,
                    replica_super_root, updated_height
             FROM roster ORDER BY is_archive DESC, sealed_sectors DESC, node_id ASC"
        };
        let mut stmt = self.conn.prepare(sql).map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().map_err(|e| e.to_string())? {
            let f_raw: String = r.get(6).map_err(|e| e.to_string())?;
            let foundations: Value = serde_json::from_str(&f_raw).unwrap_or(json!([]));
            out.push(json!({
                "node_id": r.get::<_, String>(0).map_err(|e| e.to_string())?,
                "reward_wallet": r.get::<_, String>(1).map_err(|e| e.to_string())?,
                "is_archive": r.get::<_, i64>(2).map_err(|e| e.to_string())? != 0,
                "joined_block": r.get::<_, i64>(3).map_err(|e| e.to_string())?.to_string(),
                "lease_until_block": r.get::<_, i64>(4).map_err(|e| e.to_string())?.to_string(),
                "kernel_stack": r.get::<_, String>(5).map_err(|e| e.to_string())?,
                "supported_foundations": foundations,
                "leave_deferred": r.get::<_, i64>(7).map_err(|e| e.to_string())? != 0,
                "sealed_sectors": r.get::<_, i64>(8).map_err(|e| e.to_string())?.to_string(),
                "replica_super_root": r.get::<_, Option<String>>(9).map_err(|e| e.to_string())?,
                "updated_height": r.get::<_, i64>(10).map_err(|e| e.to_string())?.to_string(),
            }));
        }
        Ok(out)
    }

    pub(crate) fn fee_series(&self, limit: usize) -> Result<Vec<Value>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT height, timestamp_utc, tx_count, compile_tx_count,
                        base_rate_lemma, ema_base_rate_lemma, transfer_fee_lemma
                 FROM blocks ORDER BY height DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query([limit as i64]).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().map_err(|e| e.to_string())? {
            out.push(json!({
                "height": r.get::<_, i64>(0).map_err(|e| e.to_string())?.to_string(),
                "timestamp_utc": r.get::<_, i64>(1).map_err(|e| e.to_string())?.to_string(),
                "tx_count": r.get::<_, i64>(2).map_err(|e| e.to_string())?,
                "compile_tx_count": r.get::<_, i64>(3).map_err(|e| e.to_string())?,
                "base_rate_lemma": r.get::<_, i64>(4).map_err(|e| e.to_string())?.to_string(),
                "ema_base_rate_lemma": r.get::<_, i64>(5).map_err(|e| e.to_string())?.to_string(),
                "transfer_fee_lemma": r.get::<_, i64>(6).map_err(|e| e.to_string())?.to_string(),
            }));
        }
        out.reverse();
        Ok(out)
    }

    pub(crate) fn unified_search(&self, q_raw: &str) -> Result<Value, String> {
        let q = q_raw.trim();
        if q.is_empty() {
            return Ok(json!({
                "query": q,
                "blocks": [],
                "txs": [],
                "goals": [],
                "stubs": [],
                "roster": [],
            }));
        }
        let mut blocks = Vec::new();
        if let Ok(h) = q.parse::<u64>()
            && let Some(b) = self.get_block(h)?
        {
            blocks.push(b);
        }
        let lower = q.to_ascii_lowercase();
        let mut txs = Vec::new();
        if let Some(t) = self
            .conn
            .query_row(
                "SELECT tx_cid, block_height, tx_index, tx_kind, tx_kind_name, sender, fee_lemma,
                        verdict_kind, billed_cu, module_name, goal_id
                 FROM txs WHERE tx_cid = ?1",
                [&lower],
                row_to_tx_list_json,
            )
            .optional()
            .map_err(|e| e.to_string())?
        {
            txs.push(t);
        } else if lower.len() >= 6 && lower.chars().all(|c| c.is_ascii_hexdigit()) {
            let pat = format!("{lower}%");
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT tx_cid, block_height, tx_index, tx_kind, tx_kind_name, sender, fee_lemma,
                            verdict_kind, billed_cu, module_name, goal_id
                     FROM txs WHERE tx_cid LIKE ?1 OR sender LIKE ?1
                     ORDER BY block_height DESC LIMIT 10",
                )
                .map_err(|e| e.to_string())?;
            let mut rows = stmt.query([pat]).map_err(|e| e.to_string())?;
            while let Some(r) = rows.next().map_err(|e| e.to_string())? {
                txs.push(row_to_tx_list_json(r).map_err(|e| e.to_string())?);
            }
        }
        let goals = self.list_goals("all", "bounty", Some(q), 10, 0, false)?;
        let stubs = self.list_stubs("all", Some(q), 10, 0, false)?;
        let pat = format!("%{lower}%");
        let mut r_stmt = self
            .conn
            .prepare(
                "SELECT node_id, is_archive, sealed_sectors FROM roster
                 WHERE LOWER(node_id) LIKE ?1 OR LOWER(reward_wallet) LIKE ?1 LIMIT 10",
            )
            .map_err(|e| e.to_string())?;
        let mut r_rows = r_stmt.query([pat]).map_err(|e| e.to_string())?;
        let mut roster = Vec::new();
        while let Some(r) = r_rows.next().map_err(|e| e.to_string())? {
            roster.push(json!({
                "node_id": r.get::<_, String>(0).map_err(|e| e.to_string())?,
                "is_archive": r.get::<_, i64>(1).map_err(|e| e.to_string())? != 0,
                "sealed_sectors": r.get::<_, i64>(2).map_err(|e| e.to_string())?.to_string(),
            }));
        }

        Ok(json!({
            "query": q,
            "blocks": blocks,
            "txs": txs,
            "goals": goals,
            "stubs": stubs,
            "roster": roster,
        }))
    }
}

fn upsert_roster_in_tx(tx: &rusqlite::Transaction<'_>, r: &RosterUpsertRow) -> Result<(), String> {
    tx.execute(
        "INSERT INTO roster(
            node_id, reward_wallet, is_archive, joined_block, lease_until_block,
            kernel_stack, foundations_json, leave_deferred, updated_height
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)
         ON CONFLICT(node_id) DO UPDATE SET
            reward_wallet=excluded.reward_wallet,
            is_archive=excluded.is_archive,
            joined_block=excluded.joined_block,
            lease_until_block=excluded.lease_until_block,
            kernel_stack=excluded.kernel_stack,
            foundations_json=excluded.foundations_json,
            leave_deferred=excluded.leave_deferred,
            updated_height=excluded.updated_height",
        params![
            r.node_id,
            r.reward_wallet,
            i64::from(r.is_archive),
            r.joined_block as i64,
            r.lease_until_block as i64,
            r.kernel_stack,
            r.foundations_json,
            i64::from(r.leave_deferred),
            r.updated_height as i64,
        ],
    )
    .map_err(|e| format!("upsert roster {}: {e}", r.node_id))?;
    Ok(())
}

fn upsert_stub_in_tx(tx: &rusqlite::Transaction<'_>, s: &StubUpsertRow) -> Result<(), String> {
    tx.execute(
        "INSERT INTO stubs(
            orig_tx_cid, active_tx_cid, tx_kind, status, foundation, sender, cu_declared,
            module_name, exported_decls_json, transitive_axioms_json, stub_lean_utf8,
            orig_revoked, updated_height
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
         ON CONFLICT(orig_tx_cid) DO UPDATE SET
            active_tx_cid=excluded.active_tx_cid,
            status=excluded.status,
            module_name=COALESCE(excluded.module_name, stubs.module_name),
            exported_decls_json=COALESCE(excluded.exported_decls_json, stubs.exported_decls_json),
            transitive_axioms_json=COALESCE(excluded.transitive_axioms_json, stubs.transitive_axioms_json),
            stub_lean_utf8=COALESCE(excluded.stub_lean_utf8, stubs.stub_lean_utf8),
            orig_revoked=excluded.orig_revoked,
            updated_height=excluded.updated_height",
        params![
            s.orig_tx_cid,
            s.active_tx_cid,
            s.tx_kind as i64,
            s.status as i64,
            s.foundation,
            s.sender,
            s.cu_declared as i64,
            s.module_name_opt,
            s.exported_decls_json,
            s.transitive_axioms_json,
            s.stub_lean_utf8_opt,
            i64::from(s.orig_revoked),
            s.updated_height as i64,
        ],
    )
    .map_err(|e| format!("upsert stub {}: {e}", s.orig_tx_cid))?;
    Ok(())
}

fn upsert_goal_in_tx(tx: &rusqlite::Transaction<'_>, g: &GoalUpsertRow) -> Result<(), String> {
    tx.execute(
        "INSERT INTO goals(
            goal_id, parent_id_opt, foundation, statement_cid, status, escrow_lemma,
            closed_by_tx_opt, winning_route_opt, deps_lock_json, statement_utf8, updated_height
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
         ON CONFLICT(goal_id) DO UPDATE SET
            parent_id_opt=COALESCE(excluded.parent_id_opt, goals.parent_id_opt),
            foundation=excluded.foundation,
            statement_cid=excluded.statement_cid,
            status=excluded.status,
            escrow_lemma=excluded.escrow_lemma,
            closed_by_tx_opt=excluded.closed_by_tx_opt,
            winning_route_opt=excluded.winning_route_opt,
            deps_lock_json=excluded.deps_lock_json,
            statement_utf8=COALESCE(excluded.statement_utf8, goals.statement_utf8),
            updated_height=excluded.updated_height",
        params![
            g.goal_id,
            g.parent_id_opt,
            g.foundation,
            g.statement_cid,
            g.status as i64,
            g.escrow_lemma as i64,
            g.closed_by_tx_opt,
            g.winning_route_opt,
            g.deps_lock_json,
            g.statement_utf8_opt,
            g.updated_height as i64,
        ],
    )
    .map_err(|e| format!("upsert goal {}: {e}", g.goal_id))?;
    Ok(())
}

fn row_to_tx_list_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "tx_cid": r.get::<_, String>(0)?,
        "block_height": r.get::<_, i64>(1)?.to_string(),
        "tx_index": r.get::<_, i64>(2)?,
        "tx_kind": r.get::<_, i64>(3)?,
        "tx_kind_name": r.get::<_, String>(4)?,
        "sender": r.get::<_, String>(5)?,
        "fee_lemma": r.get::<_, i64>(6)?.to_string(),
        "verdict_kind": r.get::<_, Option<i64>>(7)?,
        "billed_cu": r.get::<_, Option<i64>>(8)?,
        "module_name": r.get::<_, Option<String>>(9)?,
        "goal_id": r.get::<_, Option<String>>(10)?,
    }))
}

fn row_to_tx_detail_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let summary_raw: String = r.get(11)?;
    let summary: Value = serde_json::from_str(&summary_raw).unwrap_or(Value::Null);
    Ok(json!({
        "tx_cid": r.get::<_, String>(0)?,
        "block_height": r.get::<_, i64>(1)?.to_string(),
        "tx_index": r.get::<_, i64>(2)?,
        "tx_kind": r.get::<_, i64>(3)?,
        "tx_kind_name": r.get::<_, String>(4)?,
        "sender": r.get::<_, String>(5)?,
        "fee_lemma": r.get::<_, i64>(6)?.to_string(),
        "verdict_kind": r.get::<_, Option<i64>>(7)?,
        "billed_cu": r.get::<_, Option<i64>>(8)?,
        "module_name": r.get::<_, Option<String>>(9)?,
        "goal_id": r.get::<_, Option<String>>(10)?,
        "summary": summary,
    }))
}

fn row_to_goal_list_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let status = r.get::<_, i64>(4)? as u8;
    Ok(json!({
        "goal_id": r.get::<_, String>(0)?,
        "parent_id_opt": r.get::<_, Option<String>>(1)?,
        "foundation": r.get::<_, String>(2)?,
        "statement_cid": r.get::<_, String>(3)?,
        "status": status,
        "status_name": goal_status_name(status),
        "escrow_lemma": r.get::<_, i64>(5)?.to_string(),
        "closed_by_tx_opt": r.get::<_, Option<String>>(6)?,
        "winning_route_opt": r.get::<_, Option<String>>(7)?,
        "updated_height": r.get::<_, i64>(8)?.to_string(),
    }))
}

fn row_to_goal_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let status = r.get::<_, i64>(4)? as u8;
    let deps_raw: String = r.get(8)?;
    let deps: Value = serde_json::from_str(&deps_raw).unwrap_or(json!({}));
    Ok(json!({
        "goal_id": r.get::<_, String>(0)?,
        "parent_id_opt": r.get::<_, Option<String>>(1)?,
        "foundation": r.get::<_, String>(2)?,
        "statement_cid": r.get::<_, String>(3)?,
        "status": status,
        "status_name": goal_status_name(status),
        "escrow_lemma": r.get::<_, i64>(5)?.to_string(),
        "closed_by_tx_opt": r.get::<_, Option<String>>(6)?,
        "winning_route_opt": r.get::<_, Option<String>>(7)?,
        "deps_lock": deps,
        "statement_utf8": r.get::<_, Option<String>>(9)?,
        "updated_height": r.get::<_, i64>(10)?.to_string(),
    }))
}

fn row_to_stub_list_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let status = r.get::<_, i64>(3)? as u8;
    let axioms: Value = r
        .get::<_, Option<String>>(8)?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(json!([]));
    Ok(json!({
        "orig_tx_cid": r.get::<_, String>(0)?,
        "active_tx_cid": r.get::<_, String>(1)?,
        "tx_kind": r.get::<_, i64>(2)?,
        "status": status,
        "status_name": stub_status_name(status),
        "foundation": r.get::<_, String>(4)?,
        "sender": r.get::<_, String>(5)?,
        "cu_declared": r.get::<_, i64>(6)?,
        "module_name": r.get::<_, Option<String>>(7)?,
        "transitive_axioms": axioms,
        "orig_revoked": r.get::<_, i64>(9)? != 0,
        "updated_height": r.get::<_, i64>(10)?.to_string(),
    }))
}

fn row_to_stub_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let status = r.get::<_, i64>(3)? as u8;
    let decls: Value = r
        .get::<_, Option<String>>(8)?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(json!([]));
    let axioms: Value = r
        .get::<_, Option<String>>(9)?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(json!([]));
    Ok(json!({
        "orig_tx_cid": r.get::<_, String>(0)?,
        "active_tx_cid": r.get::<_, String>(1)?,
        "tx_kind": r.get::<_, i64>(2)?,
        "status": status,
        "status_name": stub_status_name(status),
        "foundation": r.get::<_, String>(4)?,
        "sender": r.get::<_, String>(5)?,
        "cu_declared": r.get::<_, i64>(6)?,
        "module_name": r.get::<_, Option<String>>(7)?,
        "exported_decls": decls,
        "transitive_axioms": axioms,
        "stub_lean_utf8": r.get::<_, Option<String>>(10)?,
        "orig_revoked": r.get::<_, i64>(11)? != 0,
        "updated_height": r.get::<_, i64>(12)?.to_string(),
    }))
}

pub(crate) fn goal_status_name(status: u8) -> &'static str {
    match status {
        1 => "OPEN",
        2 => "PENDING_SUPERSEDE",
        4 => "PROVED",
        5 => "REFUTED",
        6 => "REOPENED",
        7 => "SUPERSEDED",
        _ => "UNKNOWN",
    }
}

pub(crate) fn stub_status_name(status: u8) -> &'static str {
    match status {
        1 => "CONFIRMED",
        2 => "TAINTED",
        3 => "REVOKED_UNSOUND",
        4 => "HEALED",
        _ => "UNKNOWN",
    }
}

//! `TopicId_tx` committee record ingestion, `0x70/0x72` record & source pull helpers,
//! DA receipt validation, and archive audit proof emission/verification.

mod audit;
mod record_ingest;
mod record_sync;

#[cfg(any(test, feature = "test-support"))]
pub(super) use self::audit::build_local_audit_proof;
pub(super) use self::audit::verify_and_store_archive_audit;
pub(in crate::p2p::node) use self::audit::{
    maybe_emit_archive_audit_for_height, on_chain_sealed_sectors,
};
#[cfg(test)]
pub(super) use self::record_ingest::verify_tx_record_auxiliary_zstd;
pub(in crate::p2p::node) use self::record_ingest::{
    broadcast_da_receipt_to_witnesses, handle_gossip_tx_bytes, ingest_committee_record,
    lookup_manifest_hash, verify_and_store_da_receipt,
};
#[cfg(test)]
pub(super) use self::record_sync::{FetchedTxRecord, FetchedTxRecordItem};
pub(super) use self::record_sync::{
    archive_candidate_peers, encode_tx_record_response_off_mutex, fetch_and_store_archivable_blob,
    send_want_source, snapshot_tx_records_for_0x70,
};
pub(in crate::p2p::node) use self::record_sync::{
    ensure_missing_tx_records, resolve_records_for_body, spawn_post_commit_archive_tasks,
};

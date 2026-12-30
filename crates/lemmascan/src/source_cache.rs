//! Bounded in-memory LRU cache + content-integrity verifier for immutable `lmr_getSource` payloads.
//!
//! Protects the upstream Archive DA node from repeated source reads: a Lean proof source blob is
//! content-addressed and immutable, so once fetched and checked against its `raw_bytes` and
//! `chunk_root`, thousands of browser views hit RAM without touching `lemmarium-node`.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use lemmarium_crypto::sha256;
use lemmarium_node::rpc::strict_json::parse_hash32_str;
use lemmarium_protocol::merkle::chunk_root;
use serde_json::{Value, json};

use crate::rpc_upstream::UpstreamRpcClient;

#[derive(Clone, Debug)]
pub(crate) struct CachedSource {
    pub tx_cid: String,
    pub blob_index: u16,
    pub content_role: u8,
    pub raw_bytes: u32,
    pub chunk_root: String,
    pub sha256_hex: String,
    pub source_utf8: Option<String>,
    pub evicted: bool,
}

impl CachedSource {
    pub(crate) fn to_json(&self, cache_hit: bool) -> Value {
        json!({
            "tx_cid": self.tx_cid,
            "blob_index": self.blob_index,
            "content_role": self.content_role,
            "raw_bytes": self.raw_bytes,
            "chunk_root": self.chunk_root,
            "sha256": self.sha256_hex,
            "source_utf8": self.source_utf8,
            "evicted": self.evicted,
            "cache_hit": cache_hit,
        })
    }

    fn approx_bytes(&self) -> usize {
        self.source_utf8.as_ref().map_or(0, String::len).saturating_add(256)
    }
}

struct LruInner {
    max_bytes: usize,
    used_bytes: usize,
    map: HashMap<(String, u16), CachedSource>,
    order: VecDeque<(String, u16)>,
    hits: u64,
    misses: u64,
}

#[derive(Clone)]
pub(crate) struct SourceLruCache {
    inner: Arc<Mutex<LruInner>>,
}

impl SourceLruCache {
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(LruInner {
                max_bytes: max_bytes.max(1024 * 1024),
                used_bytes: 0,
                map: HashMap::new(),
                order: VecDeque::new(),
                hits: 0,
                misses: 0,
            })),
        }
    }

    pub(crate) fn stats(&self) -> Value {
        let g = self.inner.lock().unwrap();
        json!({
            "entries": g.map.len(),
            "used_bytes": g.used_bytes,
            "max_bytes": g.max_bytes,
            "hits": g.hits,
            "misses": g.misses,
        })
    }

    fn get(&self, key: &(String, u16)) -> Option<CachedSource> {
        let mut g = self.inner.lock().unwrap();
        if let Some(item) = g.map.get(key).cloned() {
            g.hits = g.hits.saturating_add(1);
            if let Some(pos) = g.order.iter().position(|k| k == key) {
                g.order.remove(pos);
                g.order.push_back(key.clone());
            }
            return Some(item);
        }
        g.misses = g.misses.saturating_add(1);
        None
    }

    fn insert(&self, key: (String, u16), item: CachedSource) {
        // Never cache evicted responses permanently so archival backfill can populate later
        if item.evicted {
            return;
        }
        let sz = item.approx_bytes();
        let mut g = self.inner.lock().unwrap();
        if sz > g.max_bytes {
            return;
        }
        if let Some(prev) = g.map.remove(&key) {
            g.used_bytes = g.used_bytes.saturating_sub(prev.approx_bytes());
            if let Some(pos) = g.order.iter().position(|k| k == &key) {
                g.order.remove(pos);
            }
        }
        while g.used_bytes.saturating_add(sz) > g.max_bytes {
            let Some(oldest) = g.order.pop_front() else {
                break;
            };
            if let Some(removed) = g.map.remove(&oldest) {
                g.used_bytes = g.used_bytes.saturating_sub(removed.approx_bytes());
            }
        }
        g.used_bytes = g.used_bytes.saturating_add(sz);
        g.order.push_back(key.clone());
        g.map.insert(key, item);
    }

    pub(crate) async fn fetch_verified(
        &self,
        upstream: &UpstreamRpcClient,
        tx_cid_hex: &str,
        blob_index: u16,
    ) -> Result<(CachedSource, bool), String> {
        let key = (tx_cid_hex.to_ascii_lowercase(), blob_index);
        if let Some(hit) = self.get(&key) {
            return Ok((hit, true));
        }
        let val = upstream
            .call(
                "lmr_getSource",
                json!({ "tx_cid": key.0, "blob_index": blob_index }),
            )
            .await?;

        let evicted = val.get("evicted").and_then(Value::as_bool).unwrap_or(false);
        let content_role = val
            .get("content_role")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u8;
        let raw_bytes = val
            .get("raw_bytes")
            .and_then(Value::as_u64)
            .ok_or_else(|| "upstream lmr_getSource missing raw_bytes".to_string())?
            as u32;
        let croot_str = val
            .get("chunk_root")
            .and_then(Value::as_str)
            .ok_or_else(|| "upstream lmr_getSource missing chunk_root".to_string())?
            .to_ascii_lowercase();
        let expected_croot = parse_hash32_str(&croot_str, "chunk_root")?;

        let (source_utf8, sha256_hex) = if evicted {
            (None, String::new())
        } else {
            let src = val
                .get("source_utf8")
                .and_then(Value::as_str)
                .ok_or_else(|| "upstream lmr_getSource missing source_utf8".to_string())?;
            let bytes = src.as_bytes();
            if bytes.len() != raw_bytes as usize {
                return Err(format!(
                    "source integrity mismatch: raw_bytes {} != actual {}",
                    raw_bytes,
                    bytes.len()
                ));
            }
            let actual_croot = chunk_root(bytes).map_err(|e| format!("chunk_root: {e}"))?;
            if actual_croot != expected_croot {
                return Err("source integrity mismatch: chunk_root verification failed".into());
            }
            (Some(src.to_string()), hex::encode(sha256(bytes)))
        };

        let item = CachedSource {
            tx_cid: key.0.clone(),
            blob_index,
            content_role,
            raw_bytes,
            chunk_root: croot_str,
            sha256_hex,
            source_utf8,
            evicted,
        };
        self.insert(key, item.clone());
        Ok((item, false))
    }
}

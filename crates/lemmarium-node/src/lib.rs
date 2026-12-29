#![forbid(unsafe_code)]

//! Lemmarium full-node core (`SPEC-01..SPEC-05`):
//! - `wal`: External crash-safe sign-before-WAL (`SPEC-01 §3.3` & `SPEC-03 §3.2`)
//! - `storage`: SQLite ACID atomic block storage (`BEGIN IMMEDIATE ... COMMIT` before WAL cleanup)
//! - `bft`: Tendermint-Lite BFT engine (`witnesses[r % W]`, `0x65` lock sync, zero NIL resign, `0x66` double-sign detection)
//! - `committee`: Fast-path verification committee runner (`3 -> 5 -> 7` expansion, commit-reveal)
//! - `archive`: Single-copy Archive DA tail + DRG/Sloth-256 Pack Sector sealing & audit prover (`SPEC-03`)
//! - `snapshot` & `bundles`: Trusted checkpoint state snapshots and rolling `goals` / `stubs` catalog bundles
//! - `p2p`: Live `iroh` QUIC BBRv3 + dual-topic `iroh-gossip` + S2d RS-FEC dissemination + RPC bridge
//! - `rpc` & `admin`: Public 4-route JSON-RPC 2.0 / WebSocket server and isolated loopback Admin RPC (`SPEC-05`)

pub mod admin;
pub mod archive;
pub mod bft;
pub mod bundles;
pub mod committee;
pub mod dir_lock;
pub mod p2p;
pub mod rpc;
pub mod snapshot;
pub mod storage;
pub mod wal;

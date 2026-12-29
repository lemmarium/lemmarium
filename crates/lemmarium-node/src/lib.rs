#![forbid(unsafe_code)]

//! Lemmarium full-node core:
//! - `wal`: External crash-safe sign-before-WAL (`SPEC-01 §3.3` & `SPEC-03 §3.2`)
//! - `storage`: SQLite ACID atomic block storage (`BEGIN IMMEDIATE ... COMMIT` before WAL cleanup)
//! - `bft`: Tendermint-Lite BFT engine (`witnesses[r % W]`, `0x65` lock sync, zero NIL resign, `0x66` double-sign detection)

pub mod admin;
pub mod archive;
pub mod bft;
pub mod bundles;
pub mod committee;
pub mod p2p;
pub mod rpc;
pub mod snapshot;
pub mod storage;
pub mod wal;

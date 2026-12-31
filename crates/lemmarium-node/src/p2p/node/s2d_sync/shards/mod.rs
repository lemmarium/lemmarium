//! S2d RS-FEC block dissemination (`0x82` announce, `0x79` shard push, `0x7A` shard sync),
//! rarest-first pull, and bounded 1-block `0x74` fallback (`SPEC-01`).

mod fanout;
mod inbound;
mod pull_tick;

pub(in crate::p2p::node) use self::fanout::{announce_and_seed_s2d, broadcast_have_bitmask};
pub(super) use self::inbound::detect_and_halt_on_conflicting_committed_finality;
pub(in crate::p2p::node) use self::inbound::{
    handle_block_announce_0x82, handle_shard_push_0x79, handle_want_shard_0x7a,
};
pub(in crate::p2p::node) use self::pull_tick::run_s2d_pull_and_fallback_tick;

//! Fast-path verification committee (`0x50 -> ProofVerifier -> 0x51 -> 0x53 -> 0x80/0x81`) and
//! automatic committee `attempt` escalation (`SPEC-01 §3.2`).

mod admit;
mod commit_reveal;
mod escalation;
mod verify_exec;

pub(in crate::p2p::node) use self::admit::handle_committee_propose_stream;
pub(super) use self::admit::{handle_committee_propose, select_committee_for_tx};
pub(in crate::p2p::node) use self::commit_reveal::{
    handle_committee_commit_stream, handle_committee_reveal_stream,
};
#[cfg(test)]
pub(crate) use self::escalation::calc_committee_attempt_timeout_sec;
pub(in crate::p2p::node) use self::escalation::maybe_escalate_committee_attempts;

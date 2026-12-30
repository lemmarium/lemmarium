"""
Concrete Layer-1 `SandboxProofVerifier`:
Enforces SPEC-02 §1 CanonicalSource + §2.1 10ms static pre-screen, then dispatches
by `req.base_env_id` through Layer-2 `FoundationRegistry` -> `KernelDriver`.
"""
from __future__ import annotations

from tools import prescreen as ps

from .interfaces import FoundationRegistry, ProofVerifier
from .protocol import (
    PROFILE_LABELS,
    REJECT_SYNTAX_OR_CANONICAL,
    VERDICT_REJECT,
    BridgeCheckRequest,
    BridgeOutcome,
    GoalCloseOutcome,
    GoalCloseRequest,
    GoalCreateRequest,
    SubgoalBalanceOutcome,
    SubgoalBalanceRequest,
    VerifyFileRequest,
    VerifyOutcome,
    validate_bridge_outcome_v1,
    validate_goal_close_outcome_v1,
    validate_subgoal_balance_outcome_v1,
    validate_verify_outcome_v1,
)


class SandboxProofVerifier(ProofVerifier):
    """Production Layer-1 verifier delegating kernel execution to Layer-2 `KernelDriver`s."""

    def __init__(self, registry: FoundationRegistry, enforce_prescreen: bool = True) -> None:
        self.registry = registry
        self.enforce_prescreen = enforce_prescreen

    def verify_file(self, req: VerifyFileRequest) -> VerifyOutcome:
        if self.enforce_prescreen:
            ok, reason, ms = ps.static_prescreen(req.source)
            if not ok:
                out = VerifyOutcome(
                    export_profile=req.export_profile,
                    export_profile_label=PROFILE_LABELS.get(req.export_profile, "UNKNOWN"),
                    verdict_kind=VERDICT_REJECT,
                    reject_kind=REJECT_SYNTAX_OR_CANONICAL,
                    error=f"PRESCREEN_REJECT: {reason}",
                    heartbeats_raw=0,
                    elapsed_sec=round(ms / 1000.0, 6),
                )
                validate_verify_outcome_v1(out.to_dict())
                return out
        foundation, driver = self.registry.resolve(req.base_env_id)
        out = driver.verify_file(foundation, req)
        validate_verify_outcome_v1(out.to_dict())
        return out

    def verify_goal_create(self, req: GoalCreateRequest) -> VerifyOutcome:
        return self.verify_file(req.to_verify_request())

    def check_goal_close(self, req: GoalCloseRequest) -> GoalCloseOutcome:
        foundation, driver = self.registry.resolve(req.base_env_id)
        out = driver.check_goal_close(foundation, req)
        validate_goal_close_outcome_v1(out.to_dict())
        return out

    def check_subgoal_balance(self, req: SubgoalBalanceRequest) -> SubgoalBalanceOutcome:
        foundation, driver = self.registry.resolve(req.base_env_id)
        out = driver.check_subgoal_balance(foundation, req)
        validate_subgoal_balance_outcome_v1(out.to_dict())
        return out

    def check_bridge(self, req: BridgeCheckRequest) -> BridgeOutcome:
        foundation, driver = self.registry.resolve(req.base_env_id)
        out = driver.check_bridge(foundation, req)
        validate_bridge_outcome_v1(out.to_dict())
        return out

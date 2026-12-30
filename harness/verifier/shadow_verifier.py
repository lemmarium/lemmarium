"""
Concrete Layer-1 `ShadowProofVerifier` (`SPEC-02 §0` Shadow Mode Decorator):
Executes the authoritative `primary` ProofVerifier (e.g. official Lean 4.36.0 Reference Oracle)
and runs an experimental `shadow` ProofVerifier (e.g. third-party kernel / candidate Lean version)
for local divergence alerting ONLY — shadow failures or mismatches NEVER affect `primary`!
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, replace
from typing import Any, Callable

from .interfaces import ProofVerifier
from .protocol import (
    BridgeCheckRequest,
    BridgeOutcome,
    GoalCloseOutcome,
    GoalCloseRequest,
    GoalCreateRequest,
    SubgoalBalanceOutcome,
    SubgoalBalanceRequest,
    VerifyFileRequest,
    VerifyOutcome,
)


@dataclass(frozen=True)
class ShadowDiffRecord:
    op: str
    tx_cid: str
    diff_fields: tuple[str, ...]
    primary_summary: dict[str, Any]
    shadow_summary: dict[str, Any] | None
    shadow_error: str | None = None


def _compare_verify_outcomes(p: VerifyOutcome, s: VerifyOutcome) -> tuple[str, ...]:
    diffs: list[str] = []
    if p.verdict_kind != s.verdict_kind:
        diffs.append("verdict_kind")
    if p.reject_kind != s.reject_kind:
        diffs.append("reject_kind")
    if p.pe_iface_hash != s.pe_iface_hash:
        diffs.append("pe_iface_hash")
    if p.stub_sha256 != s.stub_sha256:
        diffs.append("stub_sha256")
    p_decls = [(d.name, d.kind, d.pe_type_hash) for d in p.exported_decls]
    s_decls = [(d.name, d.kind, d.pe_type_hash) for d in s.exported_decls]
    if p_decls != s_decls:
        diffs.append("exported_decls")
    if p.transitive_axioms != s.transitive_axioms:
        diffs.append("transitive_axioms")
    return tuple(diffs)


class ShadowEnvAdapter(ProofVerifier):
    """Adapts a `ProofVerifier` to route `verify_file`/`verify_goal_create` to a fixed `target_env_id`."""

    def __init__(self, verifier: ProofVerifier, target_env_id: str) -> None:
        self.verifier = verifier
        self.target_env_id = target_env_id

    def verify_file(self, req: VerifyFileRequest) -> VerifyOutcome:
        return self.verifier.verify_file(replace(req, base_env_id=self.target_env_id))

    def verify_goal_create(self, req: GoalCreateRequest) -> VerifyOutcome:
        return self.verify_file(req.to_verify_request())

    def check_goal_close(self, req: GoalCloseRequest) -> GoalCloseOutcome:
        return self.verifier.check_goal_close(req)

    def check_subgoal_balance(self, req: SubgoalBalanceRequest) -> SubgoalBalanceOutcome:
        return self.verifier.check_subgoal_balance(req)

    def check_bridge(self, req: BridgeCheckRequest) -> BridgeOutcome:
        return self.verifier.check_bridge(req)


class ShadowProofVerifier(ProofVerifier):
    """SPEC-02 §0 Shadow Mode: primary decides consensus; shadow alerts locally on divergence."""

    def __init__(
        self,
        primary: ProofVerifier,
        shadow: ProofVerifier,
        on_diff: Callable[[ShadowDiffRecord], None] | None = None,
    ) -> None:
        self.primary = primary
        self.shadow = shadow
        self._on_diff = on_diff
        self._lock = threading.Lock()
        self._diffs: list[ShadowDiffRecord] = []

    @property
    def diffs(self) -> list[ShadowDiffRecord]:
        with self._lock:
            return list(self._diffs)

    def _emit_diff(self, rec: ShadowDiffRecord) -> None:
        with self._lock:
            self._diffs.append(rec)
        if self._on_diff is not None:
            self._on_diff(rec)

    def verify_file(self, req: VerifyFileRequest) -> VerifyOutcome:
        p_out = self.primary.verify_file(req)
        try:
            s_out = self.shadow.verify_file(req)
            diffs = _compare_verify_outcomes(p_out, s_out)
            if diffs:
                self._emit_diff(
                    ShadowDiffRecord(
                        op="verify_file",
                        tx_cid=req.resolved_tx_cid(),
                        diff_fields=diffs,
                        primary_summary=p_out.to_dict(),
                        shadow_summary=s_out.to_dict(),
                    )
                )
        except Exception as exc:
            self._emit_diff(
                ShadowDiffRecord(
                    op="verify_file",
                    tx_cid=req.resolved_tx_cid(),
                    diff_fields=("shadow_exception",),
                    primary_summary=p_out.to_dict(),
                    shadow_summary=None,
                    shadow_error=str(exc),
                )
            )
        return p_out

    def verify_goal_create(self, req: GoalCreateRequest) -> VerifyOutcome:
        return self.verify_file(req.to_verify_request())

    def check_goal_close(self, req: GoalCloseRequest) -> GoalCloseOutcome:
        p_out = self.primary.check_goal_close(req)
        try:
            s_out = self.shadow.check_goal_close(req)
            diffs = tuple(
                k for k in ("verdict_kind", "reject_kind", "goal_match", "axioms")
                if getattr(p_out, k) != getattr(s_out, k)
            )
            if diffs:
                self._emit_diff(
                    ShadowDiffRecord(
                        op="goal_close", tx_cid=req.tx_cid or req.tag, diff_fields=diffs,
                        primary_summary=p_out.to_dict(), shadow_summary=s_out.to_dict(),
                    )
                )
        except Exception as exc:
            self._emit_diff(
                ShadowDiffRecord(
                    op="goal_close", tx_cid=req.tx_cid or req.tag, diff_fields=("shadow_exception",),
                    primary_summary=p_out.to_dict(), shadow_summary=None, shadow_error=str(exc),
                )
            )
        return p_out

    def check_subgoal_balance(self, req: SubgoalBalanceRequest) -> SubgoalBalanceOutcome:
        p_out = self.primary.check_subgoal_balance(req)
        try:
            s_out = self.shadow.check_subgoal_balance(req)
            if (p_out.verdict_kind, p_out.reject_kind) != (s_out.verdict_kind, s_out.reject_kind):
                self._emit_diff(
                    ShadowDiffRecord(
                        op="subgoal_balance", tx_cid=req.tx_cid or req.tag,
                        diff_fields=("verdict_kind", "reject_kind"),
                        primary_summary=p_out.to_dict(), shadow_summary=s_out.to_dict(),
                    )
                )
        except Exception as exc:
            self._emit_diff(
                ShadowDiffRecord(
                    op="subgoal_balance", tx_cid=req.tx_cid or req.tag, diff_fields=("shadow_exception",),
                    primary_summary=p_out.to_dict(), shadow_summary=None, shadow_error=str(exc),
                )
            )
        return p_out

    def check_bridge(self, req: BridgeCheckRequest) -> BridgeOutcome:
        p_out = self.primary.check_bridge(req)
        try:
            s_out = self.shadow.check_bridge(req)
            diffs = tuple(
                k for k in ("verdict_kind", "reject_kind", "axioms")
                if getattr(p_out, k) != getattr(s_out, k)
            )
            if diffs:
                self._emit_diff(
                    ShadowDiffRecord(
                        op="bridge_check", tx_cid=req.tx_cid or req.tag, diff_fields=diffs,
                        primary_summary=p_out.to_dict(), shadow_summary=s_out.to_dict(),
                    )
                )
        except Exception as exc:
            self._emit_diff(
                ShadowDiffRecord(
                    op="bridge_check", tx_cid=req.tx_cid or req.tag, diff_fields=("shadow_exception",),
                    primary_summary=p_out.to_dict(), shadow_summary=None, shadow_error=str(exc),
                )
            )
        return p_out

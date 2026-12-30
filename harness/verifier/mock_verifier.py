"""
`MockProofVerifier` (Layer 1) & `MockKernelDriver` (Layer 2) for Block-Production,
BFT Consensus, Dispute (`0x02`), and P2P Networking Tests.

Zero Lean / WSL / bwrap dependency (runs natively on Windows, macOS, and Linux!).

3-Tier Behavior Resolution Precedence:
  1. External Fault / Scenario Rule Table:
       `(node_id, tx_cid)` > `("*", tx_cid)` > `(node_id, "*")` > custom predicate matchers.
       Enables exact Byzantine divergence (e.g. only Node 2 votes REJECT or tampers VerdictHash,
       or simulates slow checker `delay_ms`, `REJECT(6)` OOM/wall-clock kill, or Priority-0 infra crash)
       without altering the signed transaction bytes!
  2. Inline Source Directives:
       Supports BOTH `-- @mock key=val ...` comments AND canonical-safe `"@mock key=val ..."`
       string literals (which survive SPEC-02 §1 canonicalization and pass `PROP_ONLY` / prescreen!).
       Keys: `verdict=PASS|REJECT`, `reject=0..6`, `delay_ms=N`, `hb=N`, `goal_match=NONE|PROVED|REFUTED`,
       `axioms=a,b`, `decls=name1,name2`, `error=...`, `infra_error=...`, `tamper=...`.
  3. Deterministic Default Baseline:
       Produces 100% `harness-protocol-v1` schema-valid outcomes with real RFC 8949
       `LMR_STUB_IFACE_V3` CBOR hashes so all honest nodes compute identical `VerdictHash`es!
"""
from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

from tools import canonicalize as canon
from tools import prescreen as ps

from .interfaces import FoundationConfig, KernelDriver, ProofVerifier, VerifierInfraError
from .protocol import (
    GOAL_MATCH_NONE,
    GOAL_MATCH_PROVED,
    GOAL_MATCH_REFUTED,
    MAX_STUB_RAW_BYTES,
    MAX_TOPLEVEL_DECLS,
    PROFILE_LABELS,
    PROFILE_PROP_ONLY,
    REJECT_HEARTBEAT_EXCEEDED,
    REJECT_NONE,
    REJECT_SYNTAX_OR_CANONICAL,
    REJECT_TYPE_ERROR,
    VERDICT_PASS,
    VERDICT_REJECT,
    BridgeCheckRequest,
    BridgeOutcome,
    ExportedDecl,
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

_MOCK_DIRECTIVE_RE = re.compile(r"(?:--\s*@mock\s+([^\n]+)|\"@mock\s+([^\"]+)\")")
_PUB_THM_RE = re.compile(r"^\s*(?:@\[[^\]]*\]\s*)*public\s+(?:theorem|lemma)\s+([A-Za-z_][A-Za-z0-9_.']*)", re.M)
_PUB_NON_PROP_RE = re.compile(
    r"^\s*(?:@\[[^\]]*\]\s*)*public\s+(?:noncomputable\s+)?(def|abbrev|structure|inductive|class|instance|opaque)\s+([A-Za-z_][A-Za-z0-9_.']*)?",
    re.M,
)

_GOAL_MATCH_NAMES = {
    "0": GOAL_MATCH_NONE, "NONE": GOAL_MATCH_NONE,
    "1": GOAL_MATCH_PROVED, "PROVED": GOAL_MATCH_PROVED,
    "2": GOAL_MATCH_REFUTED, "REFUTED": GOAL_MATCH_REFUTED,
}


@dataclass(frozen=True)
class MockRule:
    """Scripted override rule for `MockProofVerifier`."""

    verdict_kind: int | None = None
    reject_kind: int | None = None
    error: str | None = None
    heartbeats_raw: int | None = None
    delay_ms: int | None = None
    exported_decl_names: tuple[str, ...] | None = None
    transitive_axioms: tuple[str, ...] | None = None
    used_dep_cids: tuple[str, ...] | None = None
    stub_text: str | None = None
    goal_match: int | None = None
    message: str | None = None
    raise_infra_error: str | None = None
    verdict_tamper_salt: str | None = None


@dataclass(frozen=True)
class MockCallRecord:
    op: str
    tx_cid: str
    node_id: str
    base_env_id: str
    export_profile: int
    verdict_kind: int
    reject_kind: int
    elapsed_ms: float


def parse_inline_mock_directives(source: str) -> MockRule | None:
    """Parse `-- @mock k=v` or canonical-safe `"@mock k=v"` directives from Lean source."""
    matches = _MOCK_DIRECTIVE_RE.findall(source)
    if not matches:
        return None
    kv: dict[str, str] = {}
    for m_comment, m_str in matches:
        body = (m_comment or m_str).strip()
        for tok in body.split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                kv[k.strip().lower()] = v.strip()
    if not kv:
        return None

    vk: int | None = None
    rk: int | None = None
    if "verdict" in kv:
        val = kv["verdict"].upper()
        if val in ("PASS", "1"):
            vk = VERDICT_PASS
            rk = REJECT_NONE
        elif val in ("REJECT", "2"):
            vk = VERDICT_REJECT
            rk = REJECT_TYPE_ERROR if "reject" not in kv else int(kv["reject"])
    if "reject" in kv:
        rk = int(kv["reject"])
        vk = VERDICT_PASS if rk == 0 else VERDICT_REJECT

    gm = _GOAL_MATCH_NAMES.get(kv["goal_match"].upper()) if "goal_match" in kv else None
    axioms = tuple(x for x in kv["axioms"].split(",") if x) if "axioms" in kv else None
    decls = tuple(x for x in kv["decls"].split(",") if x) if "decls" in kv else None

    return MockRule(
        verdict_kind=vk,
        reject_kind=rk,
        error=kv.get("error"),
        heartbeats_raw=int(kv["hb"]) if "hb" in kv else None,
        delay_ms=int(kv["delay_ms"]) if "delay_ms" in kv else None,
        exported_decl_names=decls,
        transitive_axioms=axioms,
        goal_match=gm,
        message=kv.get("message"),
        raise_infra_error=kv.get("infra_error"),
        verdict_tamper_salt=kv.get("tamper"),
    )


def _merge_rules(high: MockRule | None, low: MockRule | None) -> MockRule:
    if high is None and low is None:
        return MockRule()
    if high is None:
        return low  # type: ignore[return-value]
    if low is None:
        return high
    return MockRule(
        verdict_kind=high.verdict_kind if high.verdict_kind is not None else low.verdict_kind,
        reject_kind=high.reject_kind if high.reject_kind is not None else low.reject_kind,
        error=high.error if high.error is not None else low.error,
        heartbeats_raw=high.heartbeats_raw if high.heartbeats_raw is not None else low.heartbeats_raw,
        delay_ms=high.delay_ms if high.delay_ms is not None else low.delay_ms,
        exported_decl_names=high.exported_decl_names if high.exported_decl_names is not None else low.exported_decl_names,
        transitive_axioms=high.transitive_axioms if high.transitive_axioms is not None else low.transitive_axioms,
        used_dep_cids=high.used_dep_cids if high.used_dep_cids is not None else low.used_dep_cids,
        stub_text=high.stub_text if high.stub_text is not None else low.stub_text,
        goal_match=high.goal_match if high.goal_match is not None else low.goal_match,
        message=high.message if high.message is not None else low.message,
        raise_infra_error=high.raise_infra_error if high.raise_infra_error is not None else low.raise_infra_error,
        verdict_tamper_salt=high.verdict_tamper_salt if high.verdict_tamper_salt is not None else low.verdict_tamper_salt,
    )


class MockProofVerifier(ProofVerifier):
    """
    Production-grade deterministic Mock Verifier for block-production, BFT, and networking tests.
    Thread-safe; supports simulated pacing (`ms_per_cu` / `delay_ms`), inline `@mock` directives,
    and per-`(node_id, tx_cid)` Byzantine fault injection.
    """

    def __init__(
        self,
        enforce_prescreen: bool = True,
        default_hb_per_cu: int = 100_000,
        ms_per_cu: float = 0.0,
        default_node_id: str = "",
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.enforce_prescreen = enforce_prescreen
        self.default_hb_per_cu = default_hb_per_cu
        self.ms_per_cu = ms_per_cu
        self.default_node_id = default_node_id
        self._sleep = sleep_fn
        self._lock = threading.Lock()
        self._rules: dict[tuple[str, str], MockRule] = {}
        self._matchers: list[Callable[[str, Any], MockRule | None]] = []
        self._history: list[MockCallRecord] = []

    def set_rule(self, rule: MockRule, tx_cid: str = "*", node_id: str = "*") -> None:
        with self._lock:
            self._rules[(node_id, tx_cid)] = rule

    def clear_rules(self) -> None:
        with self._lock:
            self._rules.clear()
            self._matchers.clear()

    def register_matcher(self, fn: Callable[[str, Any], MockRule | None]) -> None:
        with self._lock:
            self._matchers.append(fn)

    @property
    def history(self) -> list[MockCallRecord]:
        with self._lock:
            return list(self._history)

    def reset_history(self) -> None:
        with self._lock:
            self._history.clear()

    def _record(self, rec: MockCallRecord) -> None:
        with self._lock:
            self._history.append(rec)

    def _resolve_rule(self, op: str, req: Any, node_id: str, tx_cid: str, source: str = "") -> MockRule:
        inline = parse_inline_mock_directives(source) if source else None
        with self._lock:
            ext = (
                self._rules.get((node_id, tx_cid))
                or self._rules.get(("*", tx_cid))
                or self._rules.get((node_id, "*"))
                or self._rules.get(("*", "*"))
            )
            for fn in self._matchers:
                m = fn(op, req)
                if m is not None:
                    ext = _merge_rules(m, ext)
                    break
        return _merge_rules(ext, inline)

    def _apply_delay(self, rule: MockRule, cu_declared: int) -> None:
        if rule.delay_ms is not None and rule.delay_ms > 0:
            self._sleep(rule.delay_ms / 1000.0)
        elif self.ms_per_cu > 0 and cu_declared > 0:
            self._sleep((self.ms_per_cu * cu_declared) / 1000.0)

    def verify_file(self, req: VerifyFileRequest) -> VerifyOutcome:
        t0 = time.perf_counter()
        tx_cid = req.resolved_tx_cid()
        node_id = req.node_id or self.default_node_id
        rule = self._resolve_rule("verify_file", req, node_id, tx_cid, req.source)

        self._apply_delay(rule, req.cu_declared)

        if rule.raise_infra_error:
            raise VerifierInfraError(f"MOCK_INFRA_ERROR: {rule.raise_infra_error}")

        prof_label = PROFILE_LABELS.get(req.export_profile, "UNKNOWN")
        if req.export_profile not in PROFILE_LABELS:
            out = VerifyOutcome(
                export_profile=req.export_profile,
                export_profile_label="UNKNOWN",
                verdict_kind=VERDICT_REJECT,
                reject_kind=REJECT_SYNTAX_OR_CANONICAL,
                error=f"UNKNOWN_EXPORT_PROFILE:{req.export_profile}",
                heartbeats_raw=0,
                elapsed_sec=round(time.perf_counter() - t0, 6),
            )
            return self._finish_verify(out, "verify_file", tx_cid, node_id, req)

        # Optional real SPEC-02 §1 / §2.1 prescreen (skipped if an explicit external/inline verdict overrides it)
        if self.enforce_prescreen and rule.verdict_kind is None:
            ok_ps, reason_ps, _ = ps.static_prescreen(req.source)
            if not ok_ps:
                out = VerifyOutcome(
                    export_profile=req.export_profile,
                    export_profile_label=prof_label,
                    verdict_kind=VERDICT_REJECT,
                    reject_kind=REJECT_SYNTAX_OR_CANONICAL,
                    error=f"PRESCREEN_REJECT: {reason_ps}",
                    heartbeats_raw=0,
                    elapsed_sec=round(time.perf_counter() - t0, 6),
                )
                return self._finish_verify(out, "verify_file", tx_cid, node_id, req)

        # Fast PROP_ONLY non-Prop check when no explicit mock override is set
        if req.export_profile == PROFILE_PROP_ONLY and rule.verdict_kind is None:
            for kind_kw, dname in _PUB_NON_PROP_RE.findall(req.source):
                if req.allow_goal_statement and kind_kw == "def" and dname == "GoalStatement":
                    continue
                out = VerifyOutcome(
                    export_profile=req.export_profile,
                    export_profile_label=prof_label,
                    verdict_kind=VERDICT_REJECT,
                    reject_kind=REJECT_SYNTAX_OR_CANONICAL,
                    error=f"NON_PROP_EXPORT_FORBIDDEN:{kind_kw}",
                    heartbeats_raw=0,
                    elapsed_sec=round(time.perf_counter() - t0, 6),
                )
                return self._finish_verify(out, "verify_file", tx_cid, node_id, req)

        hb = rule.heartbeats_raw if rule.heartbeats_raw is not None else max(1, req.cu_declared) * self.default_hb_per_cu

        # Determine verdict
        if rule.verdict_kind == VERDICT_REJECT:
            rk = rule.reject_kind if rule.reject_kind and 1 <= rule.reject_kind <= 6 else REJECT_SYNTAX_OR_CANONICAL
            axs = tuple(rule.transitive_axioms) if (rk == 3 and rule.transitive_axioms) else ()
            out = VerifyOutcome(
                export_profile=req.export_profile,
                export_profile_label=prof_label,
                verdict_kind=VERDICT_REJECT,
                reject_kind=rk,
                error=rule.error or f"MOCK_REJECT_{rk}",
                heartbeats_raw=max(hb, req.budget_raw + 1) if (rk == REJECT_HEARTBEAT_EXCEEDED and req.budget_raw > 0) else hb,
                transitive_axioms=axs,
                elapsed_sec=round(time.perf_counter() - t0, 6),
            )
            return self._finish_verify(out, "verify_file", tx_cid, node_id, req)

        if req.budget_raw > 0 and hb > req.budget_raw and rule.verdict_kind != VERDICT_PASS:
            out = VerifyOutcome(
                export_profile=req.export_profile,
                export_profile_label=prof_label,
                verdict_kind=VERDICT_REJECT,
                reject_kind=REJECT_HEARTBEAT_EXCEEDED,
                error=f"HEARTBEAT_EXCEEDED: {hb} > {req.budget_raw}",
                heartbeats_raw=hb,
                elapsed_sec=round(time.perf_counter() - t0, 6),
            )
            return self._finish_verify(out, "verify_file", tx_cid, node_id, req)

        # Deterministic PASS synthesis (identical across all honest nodes!)
        salt = rule.verdict_tamper_salt or ""
        if rule.exported_decl_names is not None:
            names = list(rule.exported_decl_names)
        elif req.allow_goal_statement:
            # P3D-10: `0x20 GOAL_CREATE` strips `GoalStatement` -> `exported_decls == []` (SPEC-02 §6.1)
            names = []
        else:
            found = sorted(set(_PUB_THM_RE.findall(req.source)))
            names = found if found else [f"MockThm_{tx_cid[:8]}"]
        names = names[:MAX_TOPLEVEL_DECLS]

        decls: list[ExportedDecl] = []
        for nm in sorted(names):
            dkind = 2 if (req.allow_goal_statement and nm == "GoalStatement") else 1
            th = canon.sha256_hex(f"LMR_MOCK_EXPR_V3:{tx_cid}:{nm}:{salt}".encode("utf-8"))
            val_h = canon.sha256_hex(f"LMR_MOCK_VAL_V3:{tx_cid}:{nm}:{salt}".encode("utf-8")) if dkind == 2 else None
            decls.append(
                ExportedDecl(
                    name=nm, kind=dkind, reducibility=0,
                    type_hash=th, pe_type_hash=th, raw_val_hash=val_h, pe_val_hash=val_h, inst_prio=None,
                )
            )

        # Real RFC 8949 LMR_STUB_IFACE_V3 projection hash (matches Lean `Lemmarium.ExprHash`)
        slot1 = [
            [d.name, d.kind, d.reducibility, bytes.fromhex(d.pe_type_hash), bytes.fromhex(d.pe_val_hash or ("00" * 32)), None]
            for d in decls if d.kind in (2, 5)
        ]
        used_deps = tuple(sorted(set(rule.used_dep_cids if rule.used_dep_cids is not None else req.mod_to_cid.values())))
        slot4 = [bytes.fromhex(c) for c in used_deps]
        pe_cbor = canon.enc_cbor(["LMR_STUB_IFACE_V3", slot1, [], [], slot4, []])
        raw_cbor = canon.enc_cbor(["LMR_STUB_IFACE_RAW_V3", slot1, [], [], slot4, []])
        if salt:
            pe_cbor += salt.encode("utf-8")
            raw_cbor += salt.encode("utf-8")
        pe_iface_hash = canon.sha256_hex(pe_cbor)
        raw_iface_hash = canon.sha256_hex(raw_cbor)

        stub_text: str | None = None
        stub_bytes = 0
        stub_sha = ""
        if req.emit_stub:
            if rule.stub_text is not None:
                stub_text = rule.stub_text
            else:
                lines = ["module", ""]
                for d in decls:
                    esc = re.sub(r"[^A-Za-z0-9_]", "_", d.name)
                    lines.append(f"public axiom _root_.Lemmarium.Stub.tx{tx_cid}.{esc} : True")
                    lines.append(f"public theorem {d.name} : True := @_root_.Lemmarium.Stub.tx{tx_cid}.{esc}")
                    lines.append("")
                if salt:
                    lines.append(f"-- tamper:{salt}")
                stub_text = "\n".join(lines).rstrip() + "\n"
            stub_raw = stub_text.encode("utf-8")
            stub_bytes = len(stub_raw)
            if stub_bytes > MAX_STUB_RAW_BYTES:
                out = VerifyOutcome(
                    export_profile=req.export_profile,
                    export_profile_label=prof_label,
                    verdict_kind=VERDICT_REJECT,
                    reject_kind=REJECT_SYNTAX_OR_CANONICAL,
                    error=f"STUB_SIZE_EXCEEDED: {stub_bytes} > {MAX_STUB_RAW_BYTES}",
                    heartbeats_raw=hb,
                    stub_bytes=stub_bytes,
                    elapsed_sec=round(time.perf_counter() - t0, 6),
                )
                return self._finish_verify(out, "verify_file", tx_cid, node_id, req)
            stub_sha = canon.sha256_hex(stub_raw)

        # Transitive axioms union (upstream + rule)
        ax_set: set[str] = set()
        for up_list in req.up_axioms.values():
            ax_set.update(up_list)
        if rule.transitive_axioms is not None:
            ax_set = set(rule.transitive_axioms)
        trans_axioms = tuple(sorted(ax_set, key=lambda s: s.encode("utf-8")))

        out = VerifyOutcome(
            export_profile=req.export_profile,
            export_profile_label=prof_label,
            verdict_kind=VERDICT_PASS,
            reject_kind=REJECT_NONE,
            error="",
            heartbeats_raw=hb,
            exported_decls=tuple(decls),
            attrs=(),
            raw_iface_hash=raw_iface_hash,
            pe_iface_hash=pe_iface_hash,
            transitive_axioms=trans_axioms,
            used_dep_cids=used_deps,
            stub_bytes=stub_bytes,
            stub_sha256=stub_sha,
            stub_text=stub_text,
            elapsed_sec=round(time.perf_counter() - t0, 6),
        )
        return self._finish_verify(out, "verify_file", tx_cid, node_id, req)

    def _finish_verify(
        self, out: VerifyOutcome, op: str, tx_cid: str, node_id: str, req: VerifyFileRequest
    ) -> VerifyOutcome:
        validate_verify_outcome_v1(out.to_dict())
        self._record(
            MockCallRecord(
                op=op, tx_cid=tx_cid, node_id=node_id, base_env_id=req.base_env_id,
                export_profile=req.export_profile, verdict_kind=out.verdict_kind,
                reject_kind=out.reject_kind, elapsed_ms=round(out.elapsed_sec * 1000.0, 3),
            )
        )
        return out

    def verify_goal_create(self, req: GoalCreateRequest) -> VerifyOutcome:
        return self.verify_file(req.to_verify_request())

    def check_goal_close(self, req: GoalCloseRequest) -> GoalCloseOutcome:
        t0 = time.perf_counter()
        node_id = req.node_id or self.default_node_id
        tx_cid = req.tx_cid or req.tag
        rule = self._resolve_rule("goal_close", req, node_id, tx_cid)
        self._apply_delay(rule, 1)
        if rule.raise_infra_error:
            raise VerifierInfraError(f"MOCK_INFRA_ERROR: {rule.raise_infra_error}")

        vk = rule.verdict_kind if rule.verdict_kind is not None else VERDICT_PASS
        rk = rule.reject_kind if rule.reject_kind is not None else (REJECT_NONE if vk == VERDICT_PASS else 5)
        gm = rule.goal_match if rule.goal_match is not None else (GOAL_MATCH_PROVED if vk == VERDICT_PASS else GOAL_MATCH_NONE)
        msg = rule.message or ("PROVED" if gm == 1 else ("REFUTED" if gm == 2 else "GOAL_MISMATCH"))
        axs = rule.transitive_axioms if rule.transitive_axioms is not None else tuple(
            sorted({a for lst in req.up_axioms.values() for a in lst})
        )
        out = GoalCloseOutcome(verdict_kind=vk, reject_kind=rk, goal_match=gm, message=msg, axioms=axs)
        validate_goal_close_outcome_v1(out.to_dict())
        self._record(
            MockCallRecord(
                op="goal_close", tx_cid=tx_cid, node_id=node_id, base_env_id=req.base_env_id,
                export_profile=0, verdict_kind=vk, reject_kind=rk,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        )
        return out

    def check_subgoal_balance(self, req: SubgoalBalanceRequest) -> SubgoalBalanceOutcome:
        t0 = time.perf_counter()
        node_id = req.node_id or self.default_node_id
        tx_cid = req.tx_cid or req.tag
        rule = self._resolve_rule("subgoal_balance", req, node_id, tx_cid, req.source)
        self._apply_delay(rule, 1)
        if rule.raise_infra_error:
            raise VerifierInfraError(f"MOCK_INFRA_ERROR: {rule.raise_infra_error}")

        vk = rule.verdict_kind if rule.verdict_kind is not None else VERDICT_PASS
        rk = rule.reject_kind if rule.reject_kind is not None else (REJECT_NONE if vk == VERDICT_PASS else REJECT_SYNTAX_OR_CANONICAL)
        err = rule.error or ("" if vk == VERDICT_PASS else "UNBALANCED_SCOPE_UNDERFLOW")
        out = SubgoalBalanceOutcome(verdict_kind=vk, reject_kind=rk, error=err)
        validate_subgoal_balance_outcome_v1(out.to_dict())
        self._record(
            MockCallRecord(
                op="subgoal_balance", tx_cid=tx_cid, node_id=node_id, base_env_id=req.base_env_id,
                export_profile=0, verdict_kind=vk, reject_kind=rk,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        )
        return out

    def check_bridge(self, req: BridgeCheckRequest) -> BridgeOutcome:
        t0 = time.perf_counter()
        node_id = req.node_id or self.default_node_id
        tx_cid = req.tx_cid or req.tag
        rule = self._resolve_rule("bridge_check", req, node_id, tx_cid)
        self._apply_delay(rule, 1)
        if rule.raise_infra_error:
            raise VerifierInfraError(f"MOCK_INFRA_ERROR: {rule.raise_infra_error}")

        vk = rule.verdict_kind if rule.verdict_kind is not None else VERDICT_PASS
        rk = rule.reject_kind if rule.reject_kind is not None else (REJECT_NONE if vk == VERDICT_PASS else 5)
        msg = rule.message or ("BRIDGE_MATCH" if vk == VERDICT_PASS else "BRIDGE_TYPE_MISMATCH")
        axs = rule.transitive_axioms if rule.transitive_axioms is not None else tuple(
            sorted({a for lst in req.up_axioms.values() for a in lst})
        )
        out = BridgeOutcome(verdict_kind=vk, reject_kind=rk, message=msg, axioms=axs)
        validate_bridge_outcome_v1(out.to_dict())
        self._record(
            MockCallRecord(
                op="bridge_check", tx_cid=tx_cid, node_id=node_id, base_env_id=req.base_env_id,
                export_profile=0, verdict_kind=vk, reject_kind=rk,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        )
        return out


class MockKernelDriver(KernelDriver):
    """Layer-2 `KernelDriver` adapter (`loader_mode = "mock_v1"`) wrapping `MockProofVerifier`."""

    loader_mode = "mock_v1"

    def __init__(self, mock_verifier: MockProofVerifier | None = None) -> None:
        self.mock = mock_verifier or MockProofVerifier(enforce_prescreen=False)

    def verify_file(self, foundation: FoundationConfig, req: VerifyFileRequest) -> VerifyOutcome:
        return self.mock.verify_file(req)

    def check_goal_close(self, foundation: FoundationConfig, req: GoalCloseRequest) -> GoalCloseOutcome:
        return self.mock.check_goal_close(req)

    def check_subgoal_balance(self, foundation: FoundationConfig, req: SubgoalBalanceRequest) -> SubgoalBalanceOutcome:
        return self.mock.check_subgoal_balance(req)

    def check_bridge(self, foundation: FoundationConfig, req: BridgeCheckRequest) -> BridgeOutcome:
        return self.mock.check_bridge(req)

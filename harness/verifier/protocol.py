"""
Frozen `harness-protocol-v1` Data Types, Strict Schema Validator, and `LMR_VERDICT_V1` Hasher.

Matches `schema/harness-protocol-v1.schema.json` and `SPEC-02 v1.0.0-rc17` byte-for-byte.
Zero external dependencies (Python stdlib + `tools.canonicalize`).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from tools import canonicalize as canon

SCHEMA_VERSION = "harness-protocol-v1"

PROFILE_PROP_ONLY = 0
PROFILE_SLIM_ROUTE_C = 1
PROFILE_LABELS: dict[int, str] = {
    PROFILE_PROP_ONLY: "PROP_ONLY",
    PROFILE_SLIM_ROUTE_C: "SLIM_ROUTE_C",
}

MAX_TOPLEVEL_DECLS = 128
MAX_STUB_RAW_BYTES = 65536

VERDICT_PASS = 1
VERDICT_REJECT = 2

REJECT_NONE = 0
REJECT_HEARTBEAT_EXCEEDED = 1
REJECT_TYPE_ERROR = 2
REJECT_AXIOM_VIOLATION = 3
REJECT_SYNTAX_OR_CANONICAL = 4
REJECT_INVALID_GOAL_OR_BRIDGE = 5
REJECT_RESOURCE_LIMIT = 6

GOAL_MATCH_NONE = 0
GOAL_MATCH_PROVED = 1
GOAL_MATCH_REFUTED = 2

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class SchemaValidationError(ValueError):
    """Raised when a harness IPC payload violates `harness-protocol-v1.schema.json`."""


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _check_hex64(v: Any, name: str, allow_none: bool = False, allow_empty: bool = False) -> None:
    if v is None and allow_none:
        return
    if v == "" and allow_empty:
        return
    if not isinstance(v, str) or not _HEX64_RE.match(v):
        raise SchemaValidationError(f"{name}: expected 64-char lowercase hex, got {v!r}")


def _check_exact_keys(d: dict[str, Any], expected: set[str], label: str) -> None:
    if not isinstance(d, dict):
        raise SchemaValidationError(f"{label}: expected JSON object, got {type(d).__name__}")
    actual = set(d.keys())
    missing = expected - actual
    extra = actual - expected
    if missing or extra:
        raise SchemaValidationError(f"{label}: key mismatch missing={sorted(missing)} extra={sorted(extra)}")


# ==============================================================================
# Frozen v1 Output Types
# ==============================================================================
@dataclass(frozen=True)
class ExportedDecl:
    name: str
    kind: int          # 1=thm, 2=def/abbrev, 3=structure/class, 4=inductive, 5=instance
    reducibility: int  # 0=regular, 1=abbrev
    type_hash: str
    pe_type_hash: str
    raw_val_hash: str | None = None
    pe_val_hash: str | None = None
    inst_prio: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "reducibility": self.reducibility,
            "type_hash": self.type_hash,
            "pe_type_hash": self.pe_type_hash,
            "raw_val_hash": self.raw_val_hash,
            "pe_val_hash": self.pe_val_hash,
            "inst_prio": self.inst_prio,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ExportedDecl:
        validate_exported_decl_v1(d)
        return cls(
            name=d["name"],
            kind=d["kind"],
            reducibility=d["reducibility"],
            type_hash=d["type_hash"],
            pe_type_hash=d["pe_type_hash"],
            raw_val_hash=d["raw_val_hash"],
            pe_val_hash=d["pe_val_hash"],
            inst_prio=d["inst_prio"],
        )


@dataclass(frozen=True)
class AttrEntry:
    decl: str
    tag: int            # 1=simp, 2=ext, 3=gcongr, 4=fun_prop, 5=expose
    scope: str | None
    flags: int
    prio: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "decl": self.decl,
            "tag": self.tag,
            "scope": self.scope,
            "flags": self.flags,
            "prio": self.prio,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> AttrEntry:
        validate_attr_entry_v1(d)
        return cls(
            decl=d["decl"],
            tag=d["tag"],
            scope=d["scope"],
            flags=d["flags"],
            prio=d["prio"],
        )


@dataclass(frozen=True)
class VerifyOutcome:
    export_profile: int
    export_profile_label: str
    verdict_kind: int
    reject_kind: int
    error: str
    heartbeats_raw: int
    exported_decls: tuple[ExportedDecl, ...] = ()
    attrs: tuple[AttrEntry, ...] = ()
    raw_iface_hash: str | None = None
    pe_iface_hash: str | None = None
    transitive_axioms: tuple[str, ...] = ()
    used_dep_cids: tuple[str, ...] = ()
    stub_bytes: int = 0
    stub_sha256: str = ""
    schema_version: str = SCHEMA_VERSION
    # Non-wire sidecar payload (written to `out_stub.lean`, NOT part of out.json)
    stub_text: str | None = None
    elapsed_sec: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "export_profile": self.export_profile,
            "export_profile_label": self.export_profile_label,
            "verdict_kind": self.verdict_kind,
            "reject_kind": self.reject_kind,
            "error": self.error,
            "heartbeats_raw": self.heartbeats_raw,
            "exported_decls": [d.to_dict() for d in self.exported_decls],
            "attrs": [a.to_dict() for a in self.attrs],
            "raw_iface_hash": self.raw_iface_hash,
            "pe_iface_hash": self.pe_iface_hash,
            "transitive_axioms": list(self.transitive_axioms),
            "used_dep_cids": list(self.used_dep_cids),
            "stub_bytes": self.stub_bytes,
            "stub_sha256": self.stub_sha256,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any], stub_text: str | None = None, elapsed_sec: float = 0.0) -> VerifyOutcome:
        validate_verify_outcome_v1(d)
        return cls(
            schema_version=d["schema_version"],
            export_profile=d["export_profile"],
            export_profile_label=d["export_profile_label"],
            verdict_kind=d["verdict_kind"],
            reject_kind=d["reject_kind"],
            error=d["error"],
            heartbeats_raw=d["heartbeats_raw"],
            exported_decls=tuple(ExportedDecl.from_dict(x) for x in d["exported_decls"]),
            attrs=tuple(AttrEntry.from_dict(x) for x in d["attrs"]),
            raw_iface_hash=d["raw_iface_hash"],
            pe_iface_hash=d["pe_iface_hash"],
            transitive_axioms=tuple(d["transitive_axioms"]),
            used_dep_cids=tuple(d["used_dep_cids"]),
            stub_bytes=d["stub_bytes"],
            stub_sha256=d["stub_sha256"],
            stub_text=stub_text,
            elapsed_sec=elapsed_sec,
        )


@dataclass(frozen=True)
class GoalCloseOutcome:
    verdict_kind: int
    reject_kind: int
    goal_match: int
    message: str
    axioms: tuple[str, ...] = ()
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "verdict_kind": self.verdict_kind,
            "reject_kind": self.reject_kind,
            "goal_match": self.goal_match,
            "message": self.message,
            "axioms": list(self.axioms),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> GoalCloseOutcome:
        validate_goal_close_outcome_v1(d)
        return cls(
            schema_version=d["schema_version"],
            verdict_kind=d["verdict_kind"],
            reject_kind=d["reject_kind"],
            goal_match=d["goal_match"],
            message=d["message"],
            axioms=tuple(d["axioms"]),
        )


@dataclass(frozen=True)
class BridgeOutcome:
    verdict_kind: int
    reject_kind: int
    message: str
    axioms: tuple[str, ...] = ()
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "verdict_kind": self.verdict_kind,
            "reject_kind": self.reject_kind,
            "message": self.message,
            "axioms": list(self.axioms),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> BridgeOutcome:
        validate_bridge_outcome_v1(d)
        return cls(
            schema_version=d["schema_version"],
            verdict_kind=d["verdict_kind"],
            reject_kind=d["reject_kind"],
            message=d["message"],
            axioms=tuple(d["axioms"]),
        )


@dataclass(frozen=True)
class SubgoalBalanceOutcome:
    verdict_kind: int
    reject_kind: int
    error: str = ""
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "verdict_kind": self.verdict_kind,
            "reject_kind": self.reject_kind,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> SubgoalBalanceOutcome:
        validate_subgoal_balance_outcome_v1(d)
        return cls(
            schema_version=d["schema_version"],
            verdict_kind=d["verdict_kind"],
            reject_kind=d["reject_kind"],
            error=d["error"],
        )


# ==============================================================================
# Frozen v1 Request Types
# ==============================================================================
@dataclass(frozen=True)
class VerifyFileRequest:
    mod_name: str
    source: str
    base_env_id: str = "mathlib-v4.36.0"
    export_profile: int = PROFILE_PROP_ONLY
    emit_stub: bool = True
    tx_cid: str = ""
    budget_raw: int = 0
    cu_declared: int = 1
    own_exempt_cid: str = ""
    extra_arts: dict[str, Any] = field(default_factory=dict)
    mod_to_cid: dict[str, str] = field(default_factory=dict)
    up_axioms: dict[str, list[str]] = field(default_factory=dict)
    driver_imports: list[str] | None = None
    max_hb_cli: int | None = None
    allow_goal_statement: bool = False
    emit_ndjson: bool = False
    node_id: str = ""
    workdir: str | None = None
    use_bwrap: bool = False
    use_cgroup: bool = False
    mem_max: str = "6G"
    wall_timeout_sec: int = 120
    schema_version: str = SCHEMA_VERSION

    def resolved_tx_cid(self) -> str:
        return self.tx_cid if self.tx_cid else canon.sha256_hex(self.source.encode("utf-8"))

    def resolved_max_hb_cli(self) -> int | None:
        if self.max_hb_cli is not None:
            return self.max_hb_cli
        return self.budget_raw if self.budget_raw > 0 else None


@dataclass(frozen=True)
class GoalCreateRequest:
    mod_name: str
    source: str
    base_env_id: str = "mathlib-v4.36.0"
    export_profile: int = PROFILE_PROP_ONLY
    tx_cid: str = ""
    budget_raw: int = 0
    cu_declared: int = 1
    extra_arts: dict[str, Any] = field(default_factory=dict)
    mod_to_cid: dict[str, str] = field(default_factory=dict)
    up_axioms: dict[str, list[str]] = field(default_factory=dict)
    max_hb_cli: int | None = None
    node_id: str = ""
    workdir: str | None = None
    use_bwrap: bool = False
    use_cgroup: bool = False
    wall_timeout_sec: int = 120
    schema_version: str = SCHEMA_VERSION

    def to_verify_request(self) -> VerifyFileRequest:
        return VerifyFileRequest(
            mod_name=self.mod_name,
            source=self.source,
            base_env_id=self.base_env_id,
            export_profile=self.export_profile,
            emit_stub=False,
            tx_cid=self.tx_cid,
            budget_raw=self.budget_raw,
            cu_declared=self.cu_declared,
            extra_arts=self.extra_arts,
            mod_to_cid=self.mod_to_cid,
            up_axioms=self.up_axioms,
            max_hb_cli=self.max_hb_cli if self.max_hb_cli is not None else (self.budget_raw if self.budget_raw > 0 else None),
            allow_goal_statement=True,
            node_id=self.node_id,
            workdir=self.workdir,
            use_bwrap=self.use_bwrap,
            use_cgroup=self.use_cgroup,
            wall_timeout_sec=self.wall_timeout_sec,
        )


@dataclass(frozen=True)
class GoalCloseRequest:
    tag: str
    goal_mod: str
    sub_mod: str
    target_decl: str
    extra_arts: dict[str, Any] = field(default_factory=dict)
    up_axioms: dict[str, list[str]] = field(default_factory=dict)
    mod_to_cid: dict[str, str] = field(default_factory=dict)
    base_env_id: str = "mathlib-v4.36.0"
    tx_cid: str = ""
    node_id: str = ""
    workdir: str | None = None
    use_bwrap: bool = False
    use_cgroup: bool = False
    wall_timeout_sec: int = 60
    schema_version: str = SCHEMA_VERSION


@dataclass(frozen=True)
class SubgoalBalanceRequest:
    tag: str
    source: str
    base_env_id: str = "mathlib-v4.36.0"
    tx_cid: str = ""
    node_id: str = ""
    workdir: str | None = None
    use_bwrap: bool = False
    use_cgroup: bool = False
    wall_timeout_sec: int = 30
    schema_version: str = SCHEMA_VERSION


@dataclass(frozen=True)
class BridgeCheckRequest:
    tag: str
    bridge_mod: str
    num_subgoals: int
    extra_arts: dict[str, Any] = field(default_factory=dict)
    up_axioms: dict[str, list[str]] = field(default_factory=dict)
    mod_to_cid: dict[str, str] = field(default_factory=dict)
    base_env_id: str = "mathlib-v4.36.0"
    tx_cid: str = ""
    node_id: str = ""
    workdir: str | None = None
    use_bwrap: bool = False
    use_cgroup: bool = False
    wall_timeout_sec: int = 60
    schema_version: str = SCHEMA_VERSION


# ==============================================================================
# Strict `harness-protocol-v1` Validators
# ==============================================================================
_DECL_KEYS = {"name", "kind", "reducibility", "type_hash", "pe_type_hash", "raw_val_hash", "pe_val_hash", "inst_prio"}
_ATTR_KEYS = {"decl", "tag", "scope", "flags", "prio"}
_VERIFY_OUT_KEYS = {
    "schema_version", "export_profile", "export_profile_label", "verdict_kind", "reject_kind",
    "error", "heartbeats_raw", "exported_decls", "attrs", "raw_iface_hash", "pe_iface_hash",
    "transitive_axioms", "used_dep_cids", "stub_bytes", "stub_sha256",
}
_GOAL_CLOSE_KEYS = {"schema_version", "verdict_kind", "reject_kind", "goal_match", "message", "axioms"}
_BRIDGE_KEYS = {"schema_version", "verdict_kind", "reject_kind", "message", "axioms"}
_SUBGOAL_BAL_KEYS = {"schema_version", "verdict_kind", "reject_kind", "error"}


def validate_exported_decl_v1(d: dict[str, Any]) -> None:
    _check_exact_keys(d, _DECL_KEYS, "ExportedDecl")
    if not isinstance(d["name"], str) or not d["name"]:
        raise SchemaValidationError("ExportedDecl.name must be non-empty string")
    if not _is_int(d["kind"]) or d["kind"] not in (1, 2, 3, 4, 5):
        raise SchemaValidationError(f"ExportedDecl.kind invalid: {d['kind']!r}")
    if not _is_int(d["reducibility"]) or d["reducibility"] not in (0, 1):
        raise SchemaValidationError(f"ExportedDecl.reducibility invalid: {d['reducibility']!r}")
    _check_hex64(d["type_hash"], "ExportedDecl.type_hash")
    _check_hex64(d["pe_type_hash"], "ExportedDecl.pe_type_hash")
    _check_hex64(d["raw_val_hash"], "ExportedDecl.raw_val_hash", allow_none=True)
    _check_hex64(d["pe_val_hash"], "ExportedDecl.pe_val_hash", allow_none=True)
    if d["inst_prio"] is not None and (not _is_int(d["inst_prio"]) or d["inst_prio"] < 0):
        raise SchemaValidationError(f"ExportedDecl.inst_prio invalid: {d['inst_prio']!r}")


def validate_attr_entry_v1(d: dict[str, Any]) -> None:
    _check_exact_keys(d, _ATTR_KEYS, "AttrEntry")
    if not isinstance(d["decl"], str) or not d["decl"]:
        raise SchemaValidationError("AttrEntry.decl must be non-empty string")
    if not _is_int(d["tag"]) or d["tag"] not in (1, 2, 3, 4, 5):
        raise SchemaValidationError(f"AttrEntry.tag invalid: {d['tag']!r}")
    if d["scope"] is not None and not isinstance(d["scope"], str):
        raise SchemaValidationError("AttrEntry.scope must be str or null")
    if not _is_int(d["flags"]) or not (0 <= d["flags"] <= 255):
        raise SchemaValidationError(f"AttrEntry.flags invalid: {d['flags']!r}")
    if d["prio"] is not None and (not _is_int(d["prio"]) or d["prio"] < 0):
        raise SchemaValidationError(f"AttrEntry.prio invalid: {d['prio']!r}")


def validate_verify_outcome_v1(d: dict[str, Any]) -> None:
    _check_exact_keys(d, _VERIFY_OUT_KEYS, "VerifyOutcome")
    if d["schema_version"] != SCHEMA_VERSION:
        raise SchemaValidationError(f"schema_version mismatch: {d['schema_version']!r}")
    if not _is_int(d["export_profile"]) or d["export_profile"] < 0:
        raise SchemaValidationError(f"export_profile invalid: {d['export_profile']!r}")
    if d["export_profile_label"] not in ("PROP_ONLY", "SLIM_ROUTE_C", "UNKNOWN"):
        raise SchemaValidationError(f"export_profile_label invalid: {d['export_profile_label']!r}")
    if not _is_int(d["verdict_kind"]) or d["verdict_kind"] not in (1, 2):
        raise SchemaValidationError(f"verdict_kind invalid: {d['verdict_kind']!r}")
    if not _is_int(d["reject_kind"]) or not (0 <= d["reject_kind"] <= 6):
        raise SchemaValidationError(f"reject_kind invalid: {d['reject_kind']!r}")
    if d["verdict_kind"] == VERDICT_PASS and d["reject_kind"] != REJECT_NONE:
        raise SchemaValidationError("PASS outcome must have reject_kind == 0")
    if d["verdict_kind"] == VERDICT_REJECT and d["reject_kind"] == REJECT_NONE:
        raise SchemaValidationError("REJECT outcome must have reject_kind in 1..6")
    if not isinstance(d["error"], str):
        raise SchemaValidationError("error must be string")
    if not _is_int(d["heartbeats_raw"]) or d["heartbeats_raw"] < 0:
        raise SchemaValidationError("heartbeats_raw must be uint")
    if not isinstance(d["exported_decls"], list) or len(d["exported_decls"]) > MAX_TOPLEVEL_DECLS:
        raise SchemaValidationError("exported_decls must be list of len <= 128")
    for item in d["exported_decls"]:
        validate_exported_decl_v1(item)
    if not isinstance(d["attrs"], list):
        raise SchemaValidationError("attrs must be list")
    for item in d["attrs"]:
        validate_attr_entry_v1(item)
    _check_hex64(d["raw_iface_hash"], "raw_iface_hash", allow_none=True)
    _check_hex64(d["pe_iface_hash"], "pe_iface_hash", allow_none=True)
    if not isinstance(d["transitive_axioms"], list) or not all(isinstance(x, str) for x in d["transitive_axioms"]):
        raise SchemaValidationError("transitive_axioms must be list[str]")
    if not isinstance(d["used_dep_cids"], list):
        raise SchemaValidationError("used_dep_cids must be list[hex64]")
    for c in d["used_dep_cids"]:
        _check_hex64(c, "used_dep_cids[]")
    if not _is_int(d["stub_bytes"]) or d["stub_bytes"] < 0:
        raise SchemaValidationError("stub_bytes must be uint")
    if d["verdict_kind"] == VERDICT_PASS and d["stub_bytes"] > MAX_STUB_RAW_BYTES:
        raise SchemaValidationError("PASS stub_bytes must be <= 65536")
    _check_hex64(d["stub_sha256"], "stub_sha256", allow_empty=True)


def validate_goal_close_outcome_v1(d: dict[str, Any]) -> None:
    _check_exact_keys(d, _GOAL_CLOSE_KEYS, "GoalCloseOutcome")
    if d["schema_version"] != SCHEMA_VERSION:
        raise SchemaValidationError(f"schema_version mismatch: {d['schema_version']!r}")
    if not _is_int(d["verdict_kind"]) or d["verdict_kind"] not in (1, 2):
        raise SchemaValidationError(f"verdict_kind invalid: {d['verdict_kind']!r}")
    if not _is_int(d["reject_kind"]) or not (0 <= d["reject_kind"] <= 6):
        raise SchemaValidationError(f"reject_kind invalid: {d['reject_kind']!r}")
    if not _is_int(d["goal_match"]) or d["goal_match"] not in (0, 1, 2):
        raise SchemaValidationError(f"goal_match invalid: {d['goal_match']!r}")
    if not isinstance(d["message"], str):
        raise SchemaValidationError("message must be str")
    if not isinstance(d["axioms"], list) or not all(isinstance(x, str) for x in d["axioms"]):
        raise SchemaValidationError("axioms must be list[str]")


def validate_bridge_outcome_v1(d: dict[str, Any]) -> None:
    _check_exact_keys(d, _BRIDGE_KEYS, "BridgeOutcome")
    if d["schema_version"] != SCHEMA_VERSION:
        raise SchemaValidationError(f"schema_version mismatch: {d['schema_version']!r}")
    if not _is_int(d["verdict_kind"]) or d["verdict_kind"] not in (1, 2):
        raise SchemaValidationError(f"verdict_kind invalid: {d['verdict_kind']!r}")
    if not _is_int(d["reject_kind"]) or not (0 <= d["reject_kind"] <= 6):
        raise SchemaValidationError(f"reject_kind invalid: {d['reject_kind']!r}")
    if not isinstance(d["message"], str):
        raise SchemaValidationError("message must be str")
    if not isinstance(d["axioms"], list) or not all(isinstance(x, str) for x in d["axioms"]):
        raise SchemaValidationError("axioms must be list[str]")


def validate_subgoal_balance_outcome_v1(d: dict[str, Any]) -> None:
    _check_exact_keys(d, _SUBGOAL_BAL_KEYS, "SubgoalBalanceOutcome")
    if d["schema_version"] != SCHEMA_VERSION:
        raise SchemaValidationError(f"schema_version mismatch: {d['schema_version']!r}")
    if not _is_int(d["verdict_kind"]) or d["verdict_kind"] not in (1, 2):
        raise SchemaValidationError(f"verdict_kind invalid: {d['verdict_kind']!r}")
    if not _is_int(d["reject_kind"]) or not (0 <= d["reject_kind"] <= 6):
        raise SchemaValidationError(f"reject_kind invalid: {d['reject_kind']!r}")
    if not isinstance(d["error"], str):
        raise SchemaValidationError("error must be str")


def compute_verdict_hash_v1(
    outcome: VerifyOutcome | dict[str, Any],
    tx_cid_hex: str,
    network: int = 1,
    genesis_hash: bytes = b"\x00" * 32,
    foundation: str = "mathlib-v4.36.0",
    goal_match: int = 0,
    matched_decl_opt: str | None = None,
) -> str:
    """
    SPEC-01 §3.2 deterministic `LMR_VERDICT_V1` SHA-256 over RFC 8949 Canonical CBOR
    (byte-for-byte aligned with Rust `CommitteeOutcome::calc_verdict_hash`):
      `SHA256(CanonicalCBOR(["LMR_VERDICT_V1", network, genesis_hash, foundation, tx_cid,
        used_dep_cids, exported_decls, transitive_axioms, stub_cid_opt, goal_match,
        matched_decl_opt, verdict_kind, reject_kind]))`.
    """
    d = outcome.to_dict() if isinstance(outcome, VerifyOutcome) else outcome
    validate_verify_outcome_v1(d)
    if not _is_int(network) or network not in (1, 2, 3):
        raise ValueError(f"network must be 1 (Mainnet), 2 (Testnet), or 3 (Devnet), got {network!r}")
    if not isinstance(genesis_hash, (bytes, bytearray)) or len(genesis_hash) != 32:
        raise ValueError(f"genesis_hash must be 32 bytes, got {type(genesis_hash).__name__} len={len(genesis_hash) if isinstance(genesis_hash, (bytes, bytearray)) else 'N/A'}")
    if not isinstance(foundation, str) or not foundation:
        raise ValueError("foundation must be a non-empty string")
    _check_hex64(tx_cid_hex, "tx_cid_hex")
    if not _is_int(goal_match) or goal_match not in (0, 1, 2):
        raise ValueError(f"goal_match must be in 0..2, got {goal_match!r}")
    if matched_decl_opt is not None and not isinstance(matched_decl_opt, str):
        raise TypeError(f"matched_decl_opt must be str or None, got {type(matched_decl_opt).__name__}")

    is_pass = d["verdict_kind"] == VERDICT_PASS
    if is_pass:
        seen_names: set[str] = set()
        decls_sorted = []
        for x in sorted(d["exported_decls"], key=lambda item: item["name"].encode("utf-8")):
            if x["name"] not in seen_names:
                seen_names.add(x["name"])
                decls_sorted.append([x["name"], x["kind"], bytes.fromhex(x["pe_type_hash"])])
        decls = decls_sorted[:MAX_TOPLEVEL_DECLS]
        deps = sorted({bytes.fromhex(c) for c in d["used_dep_cids"]})
        stub_cid = bytes.fromhex(d["stub_sha256"]) if d["stub_sha256"] else None
        gm = goal_match
        md = matched_decl_opt
    else:
        decls = []
        deps = []
        stub_cid = None
        gm = 0
        md = None

    if is_pass or d["reject_kind"] == REJECT_AXIOM_VIOLATION:
        axioms = sorted(set(d["transitive_axioms"]), key=lambda s: s.encode("utf-8"))[:16]
    else:
        axioms = []

    payload = [
        "LMR_VERDICT_V1",
        network,
        bytes(genesis_hash),
        foundation,
        bytes.fromhex(tx_cid_hex),
        deps,
        decls,
        axioms,
        stub_cid,
        gm,
        md,
        d["verdict_kind"],
        d["reject_kind"],
    ]
    return canon.sha256_hex(canon.enc_cbor(payload))

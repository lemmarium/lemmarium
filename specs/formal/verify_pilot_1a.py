#!/usr/bin/env python3
"""Independent verifier for Lemmarium Pilot 1a (`0x02` unbonding bond settlement) golden vectors.

Re-implements SPEC-01 §6.1 / SPEC-04 §1.2 independently in pure Python and cross-checks
every step, final state, `unlock_block == h` divergence control, and invalid-input rejection
in `vectors/pilot_1a_unbond_0x02.json`.
"""

from __future__ import annotations

import copy
import json
import pathlib
import sys
from typing import Any


ACTIVE_CASE_STATUSES = {"PENDING_PANEL", "IN_REVIEW"}
STATUS_CODES = {
    "PENDING_PANEL": 1,
    "IN_REVIEW": 2,
    "UPHELD_LIE": 3,
    "UPHELD_BUG": 4,
    "DISMISSED": 5,
}
SUBSTAGE = {
    "double_sign_slash": 0,
    "resolve_dispute": 1,
    "file_dispute": 2,
}


class StepRejected(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def credit_wallet(wallets: dict[str, int], wallet_id: str, amount: int) -> None:
    if amount == 0:
        return
    wallets[wallet_id] = wallets.get(wallet_id, 0) + amount


def has_active_case_at_risk(cases: list[dict[str, Any]], node_id: str) -> bool:
    return any(
        c["status"] in ACTIVE_CASE_STATUSES and node_id in c["at_risk_nodes"]
        for c in cases
    )


def slash_tracked_bond(state: dict[str, Any], beneficiary: str) -> tuple[bool, int]:
    state["revoked_0x03"] = True
    bond = state["bond_0x02"]
    if bond is None:
        return False, 0
    amt = bond["bond_lemma"]
    bounty = amt // 2
    burn = amt - bounty
    state["bond_0x02"] = None
    credit_wallet(state["wallets_0x31"], beneficiary, bounty)
    state["burned_total"] += burn
    return True, amt


def replay_blocks(
    initial_state: dict[str, Any],
    blocks: list[dict[str, Any]],
    rule: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    state = copy.deepcopy(initial_state)
    steps: list[dict[str, Any]] = []
    prev_height: int | None = None

    for blk in blocks:
        h = blk["height"]
        if prev_height is not None and h <= prev_height:
            raise StepRejected("NON_MONOTONIC_HEIGHT")
        prev_height = h

        if state["bond_0x02"] is not None:
            if state["bond_0x02"]["node_id"] != state["tracked_node_id"]:
                raise StepRejected("BOND_NODE_MISMATCH")

        # Phase 2 strict sub-stage ordering check
        last_stage = 0
        for ev in blk["phase2_events"]:
            st = SUBSTAGE[ev["type"]]
            if st < last_stage:
                raise StepRejected("INVALID_PHASE2_ORDER")
            last_stage = st

        slashed_in_phase2 = False
        slashed_amount = 0

        # Phase 2 execution
        for ev in blk["phase2_events"]:
            etype = ev["type"]
            if etype == "double_sign_slash":
                if ev["target_node"] == state["tracked_node_id"]:
                    did_slash, amt = slash_tracked_bond(state, ev["whistleblower_wallet"])
                    slashed_in_phase2 = slashed_in_phase2 or did_slash
                    slashed_amount += amt
            elif etype == "resolve_dispute":
                cid = ev["case_id"]
                matches = [c for c in state["cases_0x24"] if c["case_id"] == cid]
                if not matches:
                    raise StepRejected("CASE_NOT_FOUND")
                case = matches[0]
                if case["status"] != "IN_REVIEW":
                    raise StepRejected("CASE_NOT_IN_REVIEW")
                ruling = ev["ruling"]
                rkind = ruling["kind"]
                if rkind == "UPHELD_COMMITTEE_LIE":
                    offending = ev["offending_nodes"]
                    if not offending:
                        raise StepRejected("EMPTY_OFFENDING_NODES")
                    for n in offending:
                        if n not in case["at_risk_nodes"]:
                            raise StepRejected("OFFENDING_NOT_SUBSET_AT_RISK")
                    case["status"] = "UPHELD_LIE"
                    case["status_code"] = STATUS_CODES["UPHELD_LIE"]
                    if state["tracked_node_id"] in offending:
                        did_slash, amt = slash_tracked_bond(state, ruling["payout_wallet"])
                        slashed_in_phase2 = slashed_in_phase2 or did_slash
                        slashed_amount += amt
                elif rkind == "UPHELD_KERNEL_OR_EXPORT_BUG":
                    case["status"] = "UPHELD_BUG"
                    case["status_code"] = STATUS_CODES["UPHELD_BUG"]
                elif rkind == "DISMISSED":
                    case["status"] = "DISMISSED"
                    case["status_code"] = STATUS_CODES["DISMISSED"]
                else:
                    raise AssertionError(f"Unknown ruling: {rkind}")
            elif etype == "file_dispute":
                cid = ev["case_id"]
                if any(c["case_id"] == cid for c in state["cases_0x24"]):
                    raise StepRejected("DUPLICATE_CASE_ID")
                state["cases_0x24"].append(
                    {
                        "case_id": cid,
                        "status_code": STATUS_CODES["PENDING_PANEL"],
                        "status": "PENDING_PANEL",
                        "at_risk_nodes": list(ev["at_risk_nodes"]),
                    }
                )
            else:
                raise AssertionError(f"Unknown phase2 event: {etype}")

        bond_after_phase2 = copy.deepcopy(state["bond_0x02"])

        # Phase 5 settlement
        refund_amount = 0
        refund_recipient = None
        blocked = False
        if state["bond_0x02"] is not None:
            entry = state["bond_0x02"]
            blocked = has_active_case_at_risk(state["cases_0x24"], entry["node_id"])
            if rule == "unlock_block <= h":
                is_due = entry["unlock_block"] <= h
            elif rule == "unlock_block == h":
                is_due = entry["unlock_block"] == h
            else:
                raise AssertionError(f"Unknown rule: {rule}")
            if is_due and not blocked:
                refund_amount = entry["bond_lemma"]
                refund_recipient = entry["reward_wallet"]
                credit_wallet(state["wallets_0x31"], refund_recipient, refund_amount)
                state["bond_0x02"] = None
                blocked = False

        bond_after_phase5 = copy.deepcopy(state["bond_0x02"])

        # Phase 6.5 panel seating
        for ev in blk["phase65_events"]:
            cid = ev["case_id"]
            matches = [c for c in state["cases_0x24"] if c["case_id"] == cid]
            if not matches:
                raise StepRejected("CASE_NOT_FOUND")
            case = matches[0]
            if ev["type"] == "seat_panel":
                if case["status"] != "PENDING_PANEL":
                    raise StepRejected("CASE_NOT_PENDING_PANEL")
                case["status"] = "IN_REVIEW"
                case["status_code"] = STATUS_CODES["IN_REVIEW"]
            elif ev["type"] == "unseat_panel":
                if case["status"] != "IN_REVIEW":
                    raise StepRejected("CASE_NOT_IN_REVIEW")
                case["status"] = "PENDING_PANEL"
                case["status_code"] = STATUS_CODES["PENDING_PANEL"]
            else:
                raise AssertionError(f"Unknown phase65 event: {ev['type']}")

        steps.append(
            {
                "height": h,
                "slashed_in_phase2": slashed_in_phase2,
                "slashed_amount": slashed_amount,
                "bond_after_phase2": bond_after_phase2,
                "blocked_at_phase5": blocked,
                "refund_amount": refund_amount,
                "refund_recipient": refund_recipient,
                "bond_after_phase5": bond_after_phase5,
                "cases_after_block": copy.deepcopy(state["cases_0x24"]),
                "wallets_after": copy.deepcopy(state["wallets_0x31"]),
                "burned_after": state["burned_total"],
                "revoked_after": state["revoked_0x03"],
            }
        )

    return state, steps


def total_assets(state: dict[str, Any]) -> int:
    bond_amt = 0 if state["bond_0x02"] is None else state["bond_0x02"]["bond_lemma"]
    return bond_amt + sum(state["wallets_0x31"].values()) + state["burned_total"]


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent
    vec_path = root / "vectors" / "pilot_1a_unbond_0x02.json"
    data = json.loads(vec_path.read_text(encoding="utf-8"))

    assert data["schema_version"] == "lemmarium-pilot-1a-unbond-0x02-v1"
    assert data["spec_version"] == "v1.0.0-rc7"
    assert data["rule"] == "unlock_block <= h"

    # 1. Cross-check all valid scenarios
    for sc in data["scenarios"]:
        init_total = total_assets(sc["initial_state"])
        final_state, steps = replay_blocks(sc["initial_state"], sc["blocks"], "unlock_block <= h")
        assert steps == sc["expected_steps"], f"Step mismatch in {sc['id']}"
        assert final_state == sc["expected_final_state"], f"Final state mismatch in {sc['id']}"
        assert total_assets(final_state) == init_total, f"Conservation violation in {sc['id']}"
        refund_events = [s for s in steps if s["refund_recipient"] is not None]
        assert len(refund_events) <= 1, f"Multiple refunds in {sc['id']}"

        # Independent check of == h negative control
        if "eq_control" in sc:
            eq_final, eq_steps = replay_blocks(sc["initial_state"], sc["blocks"], "unlock_block == h")
            div_h = None
            for s_le, s_eq in zip(steps, eq_steps):
                if (
                    s_le["refund_amount"] != s_eq["refund_amount"]
                    or s_le["bond_after_phase5"] != s_eq["bond_after_phase5"]
                ):
                    div_h = s_le["height"]
                    break
            assert div_h == sc["eq_control"]["first_divergence_height"], (
                f"Divergence mismatch in {sc['id']}: {div_h} vs {sc['eq_control']['first_divergence_height']}"
            )
            assert (eq_final["bond_0x02"] is not None) == sc["eq_control"]["final_bond_present"]
            assert [s["refund_amount"] for s in eq_steps] == sc["eq_control"]["refund_sequence"]

    # 2. Cross-check all invalid reject cases directly from exported JSON blocks
    assert len(data["invalid_reject_cases"]) == 5
    for ic in data["invalid_reject_cases"]:
        try:
            replay_blocks(ic["initial_state"], ic["blocks"], "unlock_block <= h")
        except StepRejected as exc:
            assert exc.code == ic["expected_error_code"], (
                f"Error code mismatch in {ic['id']}: got {exc.code}, expected {ic['expected_error_code']}"
            )
        else:
            raise AssertionError(f"Invalid case {ic['id']} unexpectedly succeeded in Python replay!")

    # Explicit independent check of the canonical §3 table values
    main_sc = next(s for s in data["scenarios"] if s["id"] == "delayed_refund_after_due_block")
    assert [st["refund_amount"] for st in main_sc["expected_steps"]] == [0, 0, 0, 100_000_000_000, 0]
    assert [st["bond_after_phase5"] is not None for st in main_sc["expected_steps"]] == [
        True,
        True,
        True,
        False,
        False,
    ]
    assert main_sc["eq_control"]["first_divergence_height"] == 1542

    print(
        f"PASS: verified {len(data['scenarios'])} valid scenarios "
        f"(with == h controls) and {len(data['invalid_reject_cases'])} reject specs "
        f"against {vec_path.name} with 0 mismatches."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

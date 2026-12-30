"""
Lemmarium v1.0.0-rc17 Conformance Golden Vector Generator & Verifier.
Generates `golden_vectors.json` (with `--generate`) or verifies all vectors against
the canonical RFC 8949 §4.2.1 CBOR, Merkle (LMR_EMPTY_TREE_V1), 256-bit Binary
SMT/JMT state trees, Genesis State[0] (no 0x05 calendar), 9-slot PQ TxHeader &
4-slot unified u64 64-slot wallet bitmap, 0x11 NODE_BOND, 12-slot self-contained
0x11 & 4-slot 0x15 leaves, dynamic bond-coupled instant payout threshold,
33-blob 0x02 FALSE_REJECT_PROOF, 0x65/0x66 wire budgets, V1 (5, 4) review panel,
Scheme A2 pure-bond 1D VRF, Channel-B Option A byte load, dual export_profile
(PROP_ONLY / SLIM_ROUTE_C), S2d Global WAN dual-topic gossip + 0x82 light
announce + 0x79/0x7A 16+4 Cauchy RS-FEC over GF(2^8)/0x11D, BlockHeader (<= 512 B)
/ BlockBody (<= 4,177,408 B) separation, rc17 32 MiB Sector DRG + Sloth-256 PoRep
archive sealing (0x07 / 4-slot 0x32 / 16 KiB 0x76), and Lean 4.36.0
interpolation-stack canonicalizer.
"""
import hashlib
import json
import sys
from itertools import permutations
from pathlib import Path

Q = 1_000_000_000
K = 1024
M = K * K
U64_MAX = 2**64 - 1


def cbor_head(major: int, n: int) -> bytes:
    if n < 0:
        raise ValueError(f"negative length/uint {n}")
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 256:
        return bytes([(major << 5) | 24, n])
    if n < 65536:
        return bytes([(major << 5) | 25]) + n.to_bytes(2, "big")
    if n < 2**32:
        return bytes([(major << 5) | 26]) + n.to_bytes(4, "big")
    if n < 2**64:
        return bytes([(major << 5) | 27]) + n.to_bytes(8, "big")
    raise OverflowError(n)


def enc_cbor(v) -> bytes:
    if v is None:
        return b"\xf6"
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if isinstance(v, int):
        if v >= 0:
            return cbor_head(0, v)
        return cbor_head(1, -1 - v)
    if isinstance(v, (bytes, bytearray)):
        return cbor_head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode("utf-8")
        return cbor_head(3, len(b)) + b
    if isinstance(v, (list, tuple)):
        return cbor_head(4, len(v)) + b"".join(enc_cbor(x) for x in v)
    if isinstance(v, dict):
        # RFC 8949 §4.2.1: sort by encoded key bytes (bytewise lexicographic order)
        pairs = sorted((enc_cbor(k), enc_cbor(val)) for k, val in v.items())
        return cbor_head(5, len(pairs)) + b"".join(k + val for k, val in pairs)
    raise TypeError(type(v))


def decode_strict_cbor(buf: bytes, max_depth: int = 16):
    """Strict RFC 8949 §4.2.1 decoder enforcing Lemmarium wire profile (SPEC-01 §0.2)."""
    pos = 0
    n_buf = len(buf)

    def take(count: int) -> bytes:
        nonlocal pos
        if pos + count > n_buf:
            raise ValueError("unexpected EOF")
        chunk = buf[pos : pos + count]
        pos += count
        return chunk

    def read(depth: int):
        start = pos
        tag = take(1)[0]
        if tag == 0xF4:
            return False
        if tag == 0xF5:
            return True
        if tag == 0xF6:
            return None
        major, addl = divmod(tag, 32)
        # Lemmarium profile permits only major 0 (uint), 2 (bstr), 3 (tstr), 4 (array), 5 (map)
        if major not in (0, 2, 3, 4, 5) or addl > 27:
            raise ValueError(f"forbidden CBOR major={major} addl={addl}")
        val = addl if addl < 24 else int.from_bytes(take(1 << (addl - 24)), "big")
        if cbor_head(major, val) != buf[start:pos]:
            raise ValueError("non-canonical integer width")
        if major == 0:
            return val
        if major == 2:
            return take(val)
        if major == 3:
            try:
                return take(val).decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("invalid UTF-8") from exc
        if depth >= max_depth:
            raise ValueError(f"nesting depth exceeds {max_depth}")
        if major == 4:
            return [read(depth + 1) for _ in range(val)]
        # major == 5 (map): enforce strict RFC 8949 §4.2.1 encoded-key ordering & uniqueness
        prev_key = b""
        out = {}
        for _ in range(val):
            k_start = pos
            k_val = read(depth + 1)
            k_bytes = buf[k_start:pos]
            if prev_key and k_bytes <= prev_key:
                raise ValueError("duplicate or unsorted map key")
            prev_key = k_bytes
            out[k_val] = read(depth + 1)
        return out

    res = read(0)
    if pos != n_buf:
        raise ValueError(f"trailing bytes: {n_buf - pos}")
    return res


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


EMPTY_TREE_ROOT = sha256(b"LMR_EMPTY_TREE_V1")


def merkle_leaf(key: bytes, value_tuple) -> bytes:
    # SPEC-01 §0.5 & D12: SHA256(0x00 || CanonicalCBOR([bstr(key), bstr(CanonicalCBOR(value_tuple))]))
    return sha256(b"\x00" + enc_cbor([key, enc_cbor(value_tuple)]))


def merkle_root(entries: list[tuple[bytes, object]]) -> bytes:
    """SPEC-01 §0.5 #2: Flat sorted binary Merkle tree (static bounded lists: chunk_root, files_merkle_root, genesis_goals_merkle_root)."""
    if not entries:
        return EMPTY_TREE_ROOT
    ordered = sorted(entries, key=lambda kv: kv[0])
    level = [merkle_leaf(k, v) for k, v in ordered]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(sha256(b"\x01" + level[i] + level[i + 1]))
            else:
                nxt.append(level[i])  # SPEC-01 §0.5 odd-leaf promotion
        level = nxt
    return level[0]


def jmt_bit(key_hash: bytes, depth: int) -> int:
    """SPEC-01 §0.5 #3: 256-bit MSB-first path bit (0 = LEFT, 1 = RIGHT)."""
    return (key_hash[depth >> 3] >> (7 - (depth & 7))) & 1


def jmt_leaf_hash(key_hash: bytes, val_hash: bytes) -> bytes:
    """SPEC-01 §0.5 #3: Fixed 65-byte input SHA256(0x00 || key_hash || val_hash)."""
    assert len(key_hash) == 32 and len(val_hash) == 32
    return sha256(b"\x00" + key_hash + val_hash)


def _jmt_root_hashes(items: list[tuple[bytes, bytes]], depth: int = 0) -> bytes:
    if not items:
        return EMPTY_TREE_ROOT
    if len(items) == 1:
        return jmt_leaf_hash(items[0][0], items[0][1])
    assert depth < 256, "JMT key_hash collision!"
    left = [it for it in items if jmt_bit(it[0], depth) == 0]
    right = [it for it in items if jmt_bit(it[0], depth) == 1]
    return sha256(b"\x01" + _jmt_root_hashes(left, depth + 1) + _jmt_root_hashes(right, depth + 1))


def jmt_root(entries: list[tuple[bytes, object]]) -> bytes:
    """SPEC-01 §0.5 #3: Canonical 256-bit path-compressed Binary SMT / JMT for the 4 dynamic state trees."""
    items = [(sha256(k), sha256(enc_cbor(v))) for k, v in entries]
    assert len({kh for kh, _ in items}) == len(items), "duplicate JMT key_hash"
    return _jmt_root_hashes(items, 0)


def jmt_prove(entries: list[tuple[bytes, object]], target_key: bytes) -> list:
    """SPEC-03 §4.2: Single-path SmtProof = [leaf_opt: Option<[Hash32, Hash32]>, siblings_top_down: Vec<Hash32>]."""
    items = [(sha256(k), sha256(enc_cbor(v))) for k, v in entries]
    target_kh = sha256(target_key)
    siblings: list[bytes] = []
    cur = items
    depth = 0
    while len(cur) >= 2:
        assert depth < 256
        left = [it for it in cur if jmt_bit(it[0], depth) == 0]
        right = [it for it in cur if jmt_bit(it[0], depth) == 1]
        if jmt_bit(target_kh, depth) == 0:
            siblings.append(_jmt_root_hashes(right, depth + 1))
            cur = left
        else:
            siblings.append(_jmt_root_hashes(left, depth + 1))
            cur = right
        depth += 1
    if not cur:
        return [None, siblings]
    return [[cur[0][0], cur[0][1]], siblings]


def _jmt_fold(start_hash: bytes, target_kh: bytes, siblings_top_down: list[bytes]) -> bytes:
    cur = start_hash
    for d in range(len(siblings_top_down) - 1, -1, -1):
        sib = siblings_top_down[d]
        if jmt_bit(target_kh, d) == 0:
            cur = sha256(b"\x01" + cur + sib)
        else:
            cur = sha256(b"\x01" + sib + cur)
    return cur


def jmt_verify_inclusion(root: bytes, target_key: bytes, value_tuple, proof: list) -> bool:
    leaf_opt, siblings = proof
    if leaf_opt is None or len(siblings) > 256:
        return False
    target_kh = sha256(target_key)
    target_vh = sha256(enc_cbor(value_tuple))
    if leaf_opt[0] != target_kh or leaf_opt[1] != target_vh:
        return False
    return _jmt_fold(jmt_leaf_hash(target_kh, target_vh), target_kh, siblings) == root


def jmt_verify_non_existence(root: bytes, target_key: bytes, proof: list) -> bool:
    """SPEC-03 §4.2: 2-branch non-existence (Case 1: empty slot; Case 2: compressed different-key leaf sharing prefix)."""
    leaf_opt, siblings = proof
    depth = len(siblings)
    if depth > 256:
        return False
    target_kh = sha256(target_key)
    if leaf_opt is None:
        return _jmt_fold(EMPTY_TREE_ROOT, target_kh, siblings) == root
    other_kh, other_vh = leaf_opt
    if other_kh == target_kh:
        return False
    if any(jmt_bit(other_kh, d) != jmt_bit(target_kh, d) for d in range(depth)):
        return False
    return _jmt_fold(jmt_leaf_hash(other_kh, other_vh), target_kh, siblings) == root


def select_vrf_top_k(
    candidates: list[tuple[str, int, int]],
    seed_tag: str,
    seed_args: list,
    limit: int,
) -> list[str]:
    """
    SPEC-01 §6.3 (Scheme A2): Exact 1D VRF Top-K deterministic selection over bonded node_id.
    Each candidate is (node_id, tier_priority, sub_tier); zero IP/subnet prefix, zero bipartite matching.
    """
    ranked = sorted(
        candidates,
        key=lambda c: (c[1], c[2], sha256(enc_cbor([seed_tag, seed_args, c[0]])), c[0]),
    )
    return [c[0] for c in ranked[:limit]]


def select_archive_reward_recipients(
    final_active_archives_sorted: list[bytes],
    next_block_seed: bytes,
    block_height: int,
    sample_k: int = 16,
) -> list[bytes]:
    """
    SPEC-01 §6.3 #5 (Option C): Capped VRF Archive DA Reward Sampling.
    - M <= K: fast path returns all sorted ascending node_id (100% equal split, zero variance).
    - M > K: flat equal-weight VRF top-K via LMR_SEL_ARCH_REWARD_V1([h, next_block_seed], node_id).
    """
    assert sample_k >= 1, "archive_da_reward_sample_k must be >= 1"
    if len(final_active_archives_sorted) <= sample_k:
        return list(final_active_archives_sorted)
    ranked = sorted(
        final_active_archives_sorted,
        key=lambda nid: (
            sha256(enc_cbor(["LMR_SEL_ARCH_REWARD_V1", [block_height, next_block_seed], nid])),
            nid,
        ),
    )
    return ranked[:sample_k]


def distribute_divmod(pool: int, count: int) -> list[int]:
    if count <= 0:
        return []
    q, r = divmod(pool, count)
    return [q + (1 if i < r else 0) for i in range(count)]


CROSS_ROUTE_SCALE = 1_000_000_000_000  # 10^12 fixed-point integer scale (zero u128 overflow across depth 1..=16!)


def calc_route_id(bridge_tx_cid: bytes) -> bytes:
    """SPEC-01 §1.7 / C01: route_id = SHA256(CanonicalCBOR(["LMR_ROUTE_V1", bridge_tx_cid]))."""
    return sha256(enc_cbor(["LMR_ROUTE_V1", bridge_tx_cid]))


def calc_claim_id(route_id_32b: bytes, subgoal_id: str) -> bytes:
    """SPEC-01 §6.1 / E01: claim_id = SHA256(CanonicalCBOR(["LMR_CLAIM_V1", route_id_32b, subgoal_id]))."""
    return sha256(enc_cbor(["LMR_CLAIM_V1", route_id_32b, subgoal_id]))


def cross_route_d09(pool: int, weights_bps: list[int]) -> tuple[list[int], int]:
    """SPEC-01 §6.1 / C10: 100% pure pro-rata normalization (10,000 bps cap / 0% magic floor, anti-theft)."""
    active = [(i, w) for i, w in enumerate(weights_bps) if w > 0]
    sum_bps = sum(w for _, w in active)
    if sum_bps == 0:
        return [0] * len(weights_bps), pool
    total_comp = pool * min(10_000, sum_bps) // 10_000
    shares = [0] * len(weights_bps)
    for i, w in active:
        shares[i] = total_comp * w // sum_bps
    rem = total_comp - sum(shares)
    for k in range(rem):
        shares[active[k][0]] += 1
    return shares, pool - total_comp


def cross_route_mode2(pool: int, root_children: list[dict], default_route_id: bytes = bytes(32)) -> tuple[dict[str, int], int]:
    """
    SPEC-01 §6.1 / C10 / E01 Mode 2: Hierarchical subtree-capped recursive cross-route compensation.
    Each node in `root_children` is either:
      - {"id": str, "weight_bps": int, "matched_whole": True, "route_id": bytes (optional)}
      - {"id": str, "weight_bps": int, "matched_whole": False, "children": [...], "route_id": bytes (optional)}
    Sibling remainder order strictly uses canonical 32-byte claim_id = SHA256(CanonicalCBOR(["LMR_CLAIM_V1", route_id, id])) (E01 fix!).
    Every tree node caps its subtree demand at CROSS_ROUTE_SCALE (100% of its own quota).
    """

    def eval_branch(children: list[dict]) -> tuple[int, int, list[tuple[bytes, int, dict]]]:
        entries: list[tuple[bytes, int, dict]] = []
        for ch in children:
            w = ch["weight_bps"]
            if w <= 0:
                continue
            rid = ch.get("route_id", default_route_id)
            cid = calc_claim_id(rid, ch["id"])
            if ch.get("matched_whole"):
                eff = w * CROSS_ROUTE_SCALE // 10_000
                if eff > 0:
                    entries.append((cid, eff, {"whole": ch["id"]}))
            else:
                sub_cap, sub_raw, sub_entries = eval_branch(ch.get("children", []))
                eff = w * sub_cap // 10_000
                if eff > 0:
                    entries.append((cid, eff, {"raw": sub_raw, "entries": sub_entries}))
        entries.sort(key=lambda x: x[0])
        raw_sum = sum(e[1] for e in entries)
        return min(CROSS_ROUTE_SCALE, raw_sum), raw_sum, entries

    def disburse(raw_sum: int, entries: list[tuple[bytes, int, dict]], sl: int, out: dict[str, int]) -> None:
        if sl <= 0 or raw_sum <= 0 or not entries:
            return
        bases = [sl * eff // raw_sum for _, eff, _ in entries]
        rem = sl - sum(bases)
        for idx, ((_, _, payload), base) in enumerate(zip(entries, bases)):
            part = base + (1 if idx < rem else 0)
            if part <= 0:
                continue
            if "whole" in payload:
                out[payload["whole"]] = out.get(payload["whole"], 0) + part
            else:
                disburse(payload["raw"], payload["entries"], part, out)

    root_cap, root_raw, root_entries = eval_branch(root_children)
    total_comp = pool * root_cap // CROSS_ROUTE_SCALE
    payouts: dict[str, int] = {}
    disburse(root_raw, root_entries, total_comp, payouts)
    return payouts, pool - total_comp


def reconcile_phase6_bond(
    active_ids: list[str],
    cand_drops: list[str],
    phase3_join_ids: list[str],
    min_seats: int = 4,
) -> tuple[list[str], list[str]]:
    """
    SPEC-01 §6.1 Phase 6c (Scheme A2): Pure-bond 4-seat safety guard with zero prefix conflicts.
    Evaluates candidate drops in ascending node_id order against `(len(active) - 1) + len(phase3_join_ids) >= min_seats`,
    then inserts all Phase-3 bonded joins into the final roster.
    Returns (final_roster_sorted, deferred_drop_ids_sorted).
    """
    active = set(active_ids)
    deferred: list[str] = []
    for nid in sorted(set(cand_drops)):
        if nid not in active:
            continue
        if (len(active) - 1) + len(phase3_join_ids) < min_seats:
            deferred.append(nid)
        else:
            active.remove(nid)
    final_roster = sorted(active.union(phase3_join_ids))
    return final_roster, sorted(deferred)


def winning_layer_split(pool: int, weights_bps: list[int]) -> list[int]:
    active = [(i, w) for i, w in enumerate(weights_bps) if w > 0]
    shares = [0] * len(weights_bps)
    for i, w in active:
        shares[i] = pool * w // 10_000
    rem = pool - sum(shares)
    for k in range(rem):
        shares[active[k][0]] += 1
    return shares


def calc_channel_a_capacity(effective_count: int, nominal_lanes: int = 2, committee_size_m: int = 3) -> int:
    """SPEC-01 §6.1 Phase 7 (v1.0.0-rc6): redundancy-adjusted effective Channel A block capacity."""
    return max(60, (effective_count * 60 * nominal_lanes) // committee_size_m)


def calc_wall_clock_timeout_sec(
    cu_declared: int,
    min_sec: int = 120,
    base_ms_per_cu: int = 2_041,
    slack_bps: int = 2_000,
) -> int:
    """SPEC-02 §2.2 & SPEC-01 §5.1: LIP-governed dynamic wall-clock fuse (V1 default +20% slack over 2_041 ms/CU = <=8.0s bar)."""
    assert 500 <= slack_bps <= 10_000
    num = cu_declared * base_ms_per_cu * (10_000 + slack_bps)
    return max(min_sec, (num + 10_000_000 - 1) // 10_000_000)


def calc_commit_grace_ms(elapsed_ms: int) -> int:
    """SPEC-01 §3.2 (v1.0.0-rc6): proportional commit grace clamp(elapsed_ms / 20, 3_000, 30_000)."""
    return max(3_000, min(30_000, elapsed_ms // 20))


def calc_reject6_split(total_comp: int) -> tuple[int, int, int]:
    """SPEC-01 §6.1 Phase 4 (v1.0.0-rc6): reject_kind=6 -> 5% proposer, ~95% burn, 0% checker."""
    proposer = (total_comp * 5) // 100
    burn = total_comp - proposer
    return proposer, burn, 0


def calc_channel_a(rate: int, cap: int, used: int) -> int:
    t = max(1, cap // 2)
    if used == t:
        return rate
    d = 10 if used > t else 20
    delta = min(rate // d, max(1, rate * abs(used - t) // (d * t)))
    if used > t:
        return min(100 * Q, rate + delta)
    return max(Q // 1000, rate - delta)


def calc_channel_b_effective_load(u_tr_count: int, paid_cbor_bytes: int = 0) -> int:
    """SPEC-01 §6.1 Phase 7 (Option A): U_tr_eff = max(U_tr_count, ceil(ledger_txs_paid_cbor_bytes / 2_048))."""
    byte_units = (paid_cbor_bytes + 2_047) // 2_048 if paid_cbor_bytes > 0 else 0
    return max(u_tr_count, byte_units)


def calc_channel_b(mult: int, u_tr: int, t_tr: int = 1024, paid_cbor_bytes: int = 0) -> int:
    u_eff = calc_channel_b_effective_load(u_tr, paid_cbor_bytes)
    if u_eff > t_tr:
        excess = min(t_tr, u_eff - t_tr)
        delta = max(1000, mult * excess // t_tr)
        return min(10_000_000, mult + delta)
    if mult > 10_000:
        return max(10_000, mult * 3 // 4)
    return mult


def _is_letter_like(cp: int) -> bool:
    """Exact Lean 4.36.0 `Lean.isLetterLike` character ranges (excludes Unicode delimiters/operators like `⟨`, `⟩`, `→`, `λ`, `Π`, `Σ`)."""
    return (
        (945 <= cp <= 969 and cp != 955)
        or (913 <= cp <= 937 and cp != 928 and cp != 931)
        or (970 <= cp <= 1019)
        or (7936 <= cp <= 8190)
        or (8448 <= cp <= 8527)
        or (119964 <= cp <= 120223)
        or (192 <= cp <= 255 and cp != 215 and cp != 247)
        or (256 <= cp <= 383)
    )


def _is_subscript_alnum(cp: int) -> bool:
    """Exact Lean 4.36.0 `Lean.isSubScriptAlnum` character ranges."""
    return (
        (0x2080 <= cp <= 0x2089)
        or (8336 <= cp <= 8348)
        or (7522 <= cp <= 7530)
        or cp == 11388
    )


def _is_ident_cont(c: str) -> bool:
    """Exact Lean 4.36.0 `Lean.isIdRest` (+ closing guillemet `»` U+00BB) so Unicode brackets like `⟨` never break `'\"'` or `r#\"...\"#`."""
    cp = ord(c)
    return (
        (c.isascii() and (c.isalnum() or c in ("_", "'", "?", "!")))
        or cp == 0x00BB
        or _is_letter_like(cp)
        or _is_subscript_alnum(cp)
    )


def canonicalize_lean_source(src: str) -> str:
    """
    Reference Lean 4.36.0 lexer for SPEC-02 §1 (L01 Option A fix):
    - Strips UTF-8 BOM and normalizes CRLF/CR to LF.
    - Preserves verbatim: normal strings "...", nested interpolated strings <ident>!"...{...}...",
      raw strings r#*"..."#*, char literals '...', and guillemet quoted identifiers «...».
    - Rejects unclosed strings, interpolated strings/holes, raw strings, char literals,
      guillemet idents, unclosed /- block comments, NUL/control chars, and non-string tabs.
    - Strips line comments -- ... and nested block comments /- ... -/ while preserving
      Lean layout indentation:
        * Multiline block comments containing '\\n' followed by code on the closing line emit
          '\\n' + (' ' * col_after_close) so tactic/let columns stay identical!
        * Single-line block comments in a line's leading indentation prefix followed by code
          emit ' ' * comment_len to preserve horizontal column alignment.
        * Inline single-line block comments emit ' ' iff both adjacent chars are non-separators.
    - Trims trailing spaces and collapses >=2 consecutive empty lines ONLY outside protected strings.
    """
    if src.startswith("\ufeff"):
        src = src[1:]
    src = src.replace("\r\n", "\n").replace("\r", "\n")

    out: list[tuple[str, bool]] = []
    i = 0
    n = len(src)
    sep_chars = set(" \t\n()[]{},;")
    hex_digits = set("0123456789abcdefABCDEF")

    def line_col(pos: int) -> int:
        nl = src.rfind("\n", 0, pos)
        return pos - (nl + 1)

    def is_line_indent_prefix(pos: int) -> bool:
        nl = src.rfind("\n", 0, pos)
        return all(c == " " for c in src[nl + 1 : pos])

    def scan_interp_str() -> None:
        nonlocal i
        while i < n:
            c = src[i]
            if ord(c) < 0x20 and c not in ("\n", "\t"):
                raise ValueError("Control character inside interpolated string literal")
            if c == "\\":
                if i + 1 >= n:
                    raise ValueError("Unclosed escape in interpolated string literal")
                nxt = src[i + 1]
                if ord(nxt) < 0x20 and nxt not in ("\n", "\t"):
                    raise ValueError("Control character in interpolated string escape")
                out.append((c, True))
                out.append((nxt, True))
                i += 2
            elif c == '"':
                out.append((c, True))
                i += 1
                return
            elif c == "{":
                out.append((c, True))
                i += 1
                scan_code(brace_stop=True)
            else:
                out.append((c, True))
                i += 1
        raise ValueError("Unclosed interpolated string literal")

    def scan_code(brace_stop: bool) -> None:
        nonlocal i
        brace_depth = 0
        while i < n:
            ch = src[i]

            # 1. Raw string literal: r#*"..."#* (only when not continuing an identifier)
            if ch == "r" and (i == 0 or not _is_ident_cont(src[i - 1])):
                j = i + 1
                while j < n and src[j] == "#":
                    j += 1
                if j < n and src[j] == '"':
                    hashes = j - (i + 1)
                    closing = '"' + ("#" * hashes)
                    close_idx = src.find(closing, j + 1)
                    if close_idx == -1:
                        raise ValueError("Unclosed raw string literal")
                    end_idx = close_idx + len(closing)
                    for c in src[i:end_idx]:
                        if ord(c) < 0x20 and c not in ("\n", "\t"):
                            raise ValueError("Control character inside raw string literal")
                        out.append((c, True))
                    i = end_idx
                    continue

            # 2. Interpolated string literal: <ident>!"...{...}..." (L01 Option A!)
            if (
                ch == '"'
                and i >= 2
                and src[i - 1] == "!"
                and _is_ident_cont(src[i - 2])
                and out
                and not out[-1][1]
                and out[-1][0] == "!"
            ):
                out.append((ch, True))
                i += 1
                scan_interp_str()
                continue

            # 3. Normal string literal: "..."
            if ch == '"':
                out.append((ch, True))
                i += 1
                closed = False
                while i < n:
                    c = src[i]
                    if ord(c) < 0x20 and c not in ("\n", "\t"):
                        raise ValueError("Control character inside string literal")
                    if c == "\\":
                        if i + 1 >= n:
                            raise ValueError("Unclosed escape in string literal")
                        nxt = src[i + 1]
                        if ord(nxt) < 0x20 and nxt not in ("\n", "\t"):
                            raise ValueError("Control character in string escape")
                        out.append((c, True))
                        out.append((nxt, True))
                        i += 2
                    elif c == '"':
                        out.append((c, True))
                        i += 1
                        closed = True
                        break
                    else:
                        out.append((c, True))
                        i += 1
                if not closed:
                    raise ValueError("Unclosed string literal")
                continue

            # 4. Char literal: '...' (closed & valid only; Mathlib `''`, `∑'`, `∏'`, `⁻¹'`, `a[i]'h` fall through)
            if ch == "'" and (
                i == 0
                or (
                    not _is_ident_cont(src[i - 1])
                    and src[i - 1] not in ("]", "'", "\u2211", "\u220f", "\u00b9")
                )
            ):
                j = i + 1
                matched_char = False
                if j < n:
                    if src[j] == "\\":
                        j += 1
                        if j < n:
                            esc = src[j]
                            if esc == "x" and j + 2 < n and all(c in hex_digits for c in src[j + 1 : j + 3]):
                                j += 3
                                matched_char = j < n and src[j] == "'"
                            elif esc == "u" and j + 4 < n and all(c in hex_digits for c in src[j + 1 : j + 5]):
                                j += 5
                                matched_char = j < n and src[j] == "'"
                            elif esc in ("\\", "n", "r", "t", "'", '"', "0"):
                                j += 1
                                matched_char = j < n and src[j] == "'"
                    elif src[j] not in ("\n", "'") and ord(src[j]) >= 0x20:
                        j += 1
                        matched_char = j < n and src[j] == "'"
                if matched_char:
                    for c in src[i : j + 1]:
                        out.append((c, True))
                    i = j + 1
                    continue

            # 5. Guillemet quoted identifier: «...»
            if ch == "\u00ab":
                j = i + 1
                while j < n and src[j] != "\u00bb":
                    if src[j] == "\n" or ord(src[j]) < 0x20:
                        raise ValueError("Newline or control char inside guillemet identifier")
                    j += 1
                if j >= n:
                    raise ValueError("Unclosed guillemet identifier")
                for c in src[i : j + 1]:
                    out.append((c, True))
                i = j + 1
                continue

            # 6. Line comment: -- ...
            if ch == "-" and i + 1 < n and src[i + 1] == "-":
                i += 2
                while i < n and src[i] != "\n":
                    i += 1
                continue

            # 7. Nested block comment: /- ... -/ (layout-preserving per SPEC-02 §1.2 L01 Option A!)
            if ch == "/" and i + 1 < n and src[i + 1] == "-":
                start_pos = i
                left_char = out[-1][0] if out else " "
                depth = 1
                i += 2
                while i < n and depth > 0:
                    if src[i] == "/" and i + 1 < n and src[i + 1] == "-":
                        depth += 1
                        i += 2
                    elif src[i] == "-" and i + 1 < n and src[i + 1] == "/":
                        depth -= 1
                        i += 2
                    else:
                        i += 1
                if depth != 0:
                    raise ValueError("Unclosed nested block comment '/-'")
                end_pos = i
                has_newline = "\n" in src[start_pos:end_pos]
                k = end_pos
                while k < n and src[k] == " ":
                    k += 1
                has_code_after_on_line = k < n and src[k] != "\n"
                if has_newline:
                    if has_code_after_on_line:
                        col = line_col(end_pos)
                        out.append(("\n", False))
                        for _ in range(col):
                            out.append((" ", False))
                else:
                    if is_line_indent_prefix(start_pos) and has_code_after_on_line:
                        for _ in range(end_pos - start_pos):
                            out.append((" ", False))
                    else:
                        right_char = src[end_pos] if end_pos < n else " "
                        if left_char not in sep_chars and right_char not in sep_chars:
                            out.append((" ", False))
                continue

            # 8. Brace nesting inside interpolated string expression hole { ... }
            if brace_stop:
                if ch == "{":
                    brace_depth += 1
                    out.append((ch, False))
                    i += 1
                    continue
                if ch == "}":
                    out.append((ch, True if brace_depth == 0 else False))
                    i += 1
                    if brace_depth == 0:
                        return
                    brace_depth -= 1
                    continue

            if ord(ch) < 0x20 and ch not in ("\n", "\t"):
                raise ValueError(f"Forbidden ASCII control character 0x{ord(ch):02x}")
            out.append((ch, False))
            i += 1

        if brace_stop:
            raise ValueError("Unclosed interpolation brace '{' in interpolated string")

    scan_code(brace_stop=False)

    # Split into logical lines ONLY on unprotected '\n' so multiline strings stay untouched!
    logical_lines: list[list[tuple[str, bool]]] = [[]]
    for item in out:
        if item[0] == "\n" and not item[1]:
            logical_lines.append([])
        else:
            logical_lines[-1].append(item)

    # Trim trailing unprotected spaces/tabs on each logical line and reject remaining unprotected tabs
    cleaned_lines: list[str] = []
    for line in logical_lines:
        while line and not line[-1][1] and line[-1][0] in (" ", "\t"):
            line.pop()
        for c, prot in line:
            if not prot and c == "\t":
                raise ValueError("Tab character forbidden outside string literals")
        cleaned_lines.append("".join(c for c, _ in line))

    # Strip leading/trailing empty logical lines and collapse >=2 consecutive empty lines to 1
    while cleaned_lines and cleaned_lines[0] == "":
        cleaned_lines.pop(0)
    while cleaned_lines and cleaned_lines[-1] == "":
        cleaned_lines.pop()
    if not cleaned_lines:
        raise ValueError("Empty canonical Lean source")

    collapsed: list[str] = []
    prev_empty = False
    for ln in cleaned_lines:
        if ln == "":
            if not prev_empty:
                collapsed.append("")
            prev_empty = True
        else:
            collapsed.append(ln)
            prev_empty = False
    return "\n".join(collapsed) + "\n"


def verify_canonical_source(raw_bytes: bytes) -> None:
    """Read-only SPEC-02 §1 validator for RPC/Checker/Archive (rejects non-canonical bytes)."""
    if not raw_bytes:
        raise ValueError("empty source")
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise ValueError("UTF-8 BOM forbidden")
    if b"\r" in raw_bytes or b"\x00" in raw_bytes:
        raise ValueError("CR or NUL byte forbidden")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid UTF-8") from exc
    if canonicalize_lean_source(text) != text:
        raise ValueError("source is not canonical")


# ---------------------------------------------------------------------------
# S2d Deterministic Systematic Cauchy RS-FEC over GF(2^8) / 0x11D (SPEC-01 §3.4)
# ---------------------------------------------------------------------------
GF256_POLY = 0x11D
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= GF256_POLY
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]
assert len(set(_GF_EXP[:255])) == 255


def gf256_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def gf256_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("GF(2^8) inverse of 0")
    return _GF_EXP[255 - _GF_LOG[a]]


_GF_MUL_TABLES = [bytes(gf256_mul(c, v) for v in range(256)) for c in range(256)]


def s2d_fec_params(body_cbor_len: int) -> tuple[int, int, int, int]:
    """Unique deterministic mapping body_cbor_len -> (fec_scheme, k, r, shard_size)."""
    if body_cbor_len < 1 or body_cbor_len > 4_177_408:
        raise ValueError(f"body_cbor_len out of bounds: {body_cbor_len}")
    if body_cbor_len <= 262_144:
        return (0, 1, 0, body_cbor_len)
    k = (body_cbor_len + 262_144 - 1) // 262_144
    r = (k + 3) // 4
    shard_size = (body_cbor_len + k - 1) // k
    assert 2 <= k <= 16 and 1 <= r <= 4 and 131_073 <= shard_size <= 262_144
    return (1, k, r, shard_size)


def s2d_rs_encode(raw: bytes) -> tuple[int, int, int, int, list[bytes]]:
    """Systematic Cauchy RS-FEC over GF(2^8) / 0x11D: M[p, j] = inv((k + p) ^ j)."""
    fec_scheme, k, r, shard_size = s2d_fec_params(len(raw))
    if fec_scheme == 0:
        return (0, 1, 0, shard_size, [raw])
    pad_len = k * shard_size - len(raw)
    padded = raw + bytes(pad_len)
    data = [padded[j * shard_size : (j + 1) * shard_size] for j in range(k)]
    parity: list[bytes] = []
    for p in range(r):
        acc = 0
        for j in range(k):
            coeff = gf256_inv((k + p) ^ j)
            acc ^= int.from_bytes(data[j].translate(_GF_MUL_TABLES[coeff]), "little")
        parity.append(acc.to_bytes(shard_size, "little"))
    return (1, k, r, shard_size, data + parity)


def _gf256_invert_matrix(mat: list[list[int]]) -> list[list[int]]:
    n = len(mat)
    aug = [row[:] + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(mat)]
    for col in range(n):
        piv = next((r for r in range(col, n) if aug[r][col] != 0), None)
        if piv is None:
            raise ValueError("singular GF(2^8) matrix")
        if piv != col:
            aug[col], aug[piv] = aug[piv], aug[col]
        inv_p = gf256_inv(aug[col][col])
        aug[col] = [gf256_mul(v, inv_p) for v in aug[col]]
        for r in range(n):
            if r != col and aug[r][col] != 0:
                factor = aug[r][col]
                aug[r] = [aug[r][c] ^ gf256_mul(factor, aug[col][c]) for c in range(2 * n)]
    return [row[n:] for row in aug]


def s2d_rs_decode(body_cbor_len: int, received: dict[int, bytes]) -> bytes:
    """Reconstruct exact CanonicalCBOR(BlockBody) from any k verified shards."""
    fec_scheme, k, r, shard_size = s2d_fec_params(body_cbor_len)
    if fec_scheme == 0:
        if 0 not in received or len(received[0]) != body_cbor_len:
            raise ValueError("missing or malformed single shard")
        return received[0]
    idxs = sorted(received.keys())[:k]
    if len(idxs) < k:
        raise ValueError(f"need {k} shards, got {len(idxs)}")
    for idx in idxs:
        if idx < 0 or idx >= k + r or len(received[idx]) != shard_size:
            raise ValueError(f"invalid shard {idx}")
    sub = []
    for idx in idxs:
        if idx < k:
            sub.append([1 if j == idx else 0 for j in range(k)])
        else:
            sub.append([gf256_inv(idx ^ j) for j in range(k)])
    inv_sub = _gf256_invert_matrix(sub)
    rec_shards = [received[idx] for idx in idxs]
    out_parts: list[bytes] = []
    for row in range(k):
        acc = 0
        for col in range(k):
            coeff = inv_sub[row][col]
            if coeff:
                acc ^= int.from_bytes(rec_shards[col].translate(_GF_MUL_TABLES[coeff]), "little")
        out_parts.append(acc.to_bytes(shard_size, "little"))
    padded = b"".join(out_parts)
    if padded[body_cbor_len:] != bytes(k * shard_size - body_cbor_len):
        raise ValueError("non-zero trailing RS-FEC padding bytes")
    return padded[:body_cbor_len]


def build_vectors() -> dict:
    b32 = lambda i: i.to_bytes(32, "big")
    sig64 = bytes(64)
    zero32 = bytes(32)

    # 1. RFC 8949 §4.2.1 Canonical CBOR edge cases (enum 23/24, 0xF0 nested [tag, head_tuple], 0x10 memo_opt, map order, unified u64 64-slot bitmap, 9-slot TxHeader)
    map_sorted = {"bb": 1, "a": 2, "aa": 3, "b": 4}
    # rc11 Crypto-Agility helpers: alg_id=1 (Ed25519: 32B pk / 64B sig), alg_id=2 (ML-DSA-44 FIPS 204 default: 1312B pk / 2420B sig)
    def derive_wallet_id(alg_id: int, pk_bytes: bytes) -> bytes:
        return sha256(enc_cbor(["LMR_ADDR_V1", alg_id, pk_bytes]))

    def derive_node_id(alg_id: int, pk_bytes: bytes) -> bytes:
        return sha256(enc_cbor(["LMR_NODE_ID_V1", alg_id, pk_bytes]))

    mldsa_pk = lambda seed: bytes([(seed + i) % 256 for i in range(1312)])
    mldsa_sig = [2, bytes([0xD4]) * 2420]
    ed_sig = [1, sig64]
    assert len(enc_cbor([2, mldsa_pk(1)])) == 1317
    assert len(enc_cbor(mldsa_sig)) == 2425
    assert len(enc_cbor([1, b32(1)])) == 36
    assert len(enc_cbor(ed_sig)) == 68

    bitmap_leaf = [0, 0, 2, None]  # 4-slot 0x31 wallet leaf [balance, base_seq, bitmap: u64, auth_pubkey_opt]
    bitmap_leaf_slot64 = [0, 0, 1 << 63, None]  # bit 63 set (seq 64 consumed -> 9-byte CBOR uint64)
    enum_23 = [23, None]
    enum_24 = [24, None]
    enum_f0 = [0xF0, [zero32]]  # C02 fix: [tag, head_tuple] = 38 bytes (8218f0815820...)
    # 9-slot TxHeader (rc11 crypto-agility): [version, network, genesis_hash, sender, sender_pubkey_opt, seq_num, block_ref, payload_head, sig]
    w10_pk_mldsa = [2, mldsa_pk(10)]
    w10_id = derive_wallet_id(2, w10_pk_mldsa[1])
    w11_id = derive_wallet_id(2, mldsa_pk(11))
    tx_0x10_first_mldsa = [1, 1, zero32, w10_id, w10_pk_mldsa, 1, 1, [0x10, [w11_id, 10 * Q, 2_000_000, None]], mldsa_sig]
    tx_0x10_none = [1, 1, zero32, w10_id, None, 2, 1, [0x10, [w11_id, 10 * Q, 2_000_000, None]], mldsa_sig]
    tx_0x10_some = [1, 1, zero32, w10_id, None, 2, 1, [0x10, [w11_id, 10 * Q, 2_000_000, 123456789]], mldsa_sig]
    tx_0x10_max = [1, 1, zero32, w10_id, None, U64_MAX, U64_MAX, [0x10, [w11_id, U64_MAX, U64_MAX, U64_MAX]], mldsa_sig]
    tx_0x10_ed25519 = [1, 1, zero32, derive_wallet_id(1, b32(10)), None, 1, 1, [0x10, [w11_id, 10 * Q, 2_000_000, None]], ed_sig]
    assert all(len(x) == 9 for x in (tx_0x10_first_mldsa, tx_0x10_none, tx_0x10_some, tx_0x10_max, tx_0x10_ed25519))
    tx_0x10_first_mldsa_cbor = enc_cbor(tx_0x10_first_mldsa)
    tx_0x10_none_cbor = enc_cbor(tx_0x10_none)
    tx_0x10_some_cbor = enc_cbor(tx_0x10_some)
    tx_0x10_max_cbor = enc_cbor(tx_0x10_max)
    tx_0x10_ed25519_cbor = enc_cbor(tx_0x10_ed25519)
    for raw in (tx_0x10_first_mldsa_cbor, tx_0x10_none_cbor, tx_0x10_some_cbor, tx_0x10_max_cbor, tx_0x10_ed25519_cbor, enc_cbor(bitmap_leaf_slot64)):
        decode_strict_cbor(raw)
    assert len(tx_0x10_some_cbor) - len(tx_0x10_none_cbor) == 4
    assert len(tx_0x10_first_mldsa_cbor) - len(tx_0x10_none_cbor) == 1316  # 0x31 pubkey cache saves 1,316 B per TX!
    assert len(tx_0x10_max_cbor) < 2650 and len(tx_0x10_ed25519_cbor) < 220

    # 2. D12 & C02 Static Flat Merkle (genesis_goals / files / chunks) + 256-bit Binary SMT / JMT State Trees (4 state roots)
    m_entries = [
        (b"\x31" + b"\x01" * 32, [100 * Q, 0, 2, None]),
        (b"\x31" + b"\x02" * 32, [50 * Q, 1, 0, None]),
        (b"\x31" + b"\x03" * 32, [1 * Q, 0, 0, None]),
    ]
    m_root = merkle_root(m_entries)
    assert merkle_root([]) == EMPTY_TREE_ROOT

    # 2b. 256-bit Path-Compressed Binary SMT / JMT (SPEC-01 §0.5 #3 & SPEC-03 §4.2)
    assert jmt_root([]) == EMPTY_TREE_ROOT
    jmt_1leaf_root = jmt_root(m_entries[:1])
    assert jmt_1leaf_root == jmt_leaf_hash(sha256(m_entries[0][0]), sha256(enc_cbor(m_entries[0][1])))
    jmt_3leaf_root = jmt_root(m_entries)
    # Insertion-order invariance across all 3! = 6 permutations
    for perm in permutations(m_entries):
        assert jmt_root(list(perm)) == jmt_3leaf_root
    # 4-leaf set including 0x08*32 (shares 6-bit MSB prefix 101000 with 0x03*32 -> deep depth-7 split + empty sibling slots!)
    jmt_entries_4 = m_entries + [(b"\x31" + b"\x08" * 32, [8 * Q, 0, 0, None])]
    jmt_4leaf_root = jmt_root(jmt_entries_4)
    for perm in permutations(jmt_entries_4):
        assert jmt_root(list(perm)) == jmt_4leaf_root
    # Empty-tree and 1-leaf inclusion + Case-2 non-existence
    jmt_empty_proof = jmt_prove([], m_entries[0][0])
    assert jmt_empty_proof == [None, []] and jmt_verify_non_existence(EMPTY_TREE_ROOT, m_entries[0][0], jmt_empty_proof)
    jmt_1leaf_inc = jmt_prove(m_entries[:1], m_entries[0][0])
    assert jmt_verify_inclusion(jmt_1leaf_root, m_entries[0][0], m_entries[0][1], jmt_1leaf_inc)
    jmt_1leaf_absent = jmt_prove(m_entries[:1], m_entries[1][0])
    assert jmt_1leaf_absent[0] is not None and len(jmt_1leaf_absent[1]) == 0
    assert jmt_verify_non_existence(jmt_1leaf_root, m_entries[1][0], jmt_1leaf_absent)
    # 4-leaf inclusion (including deep depth-7 leaf 0x03*32!) + deterministic Case-1 (empty slot) & Case-2 (compressed other leaf) non-existence
    jmt_inc_proof0 = jmt_prove(jmt_entries_4, jmt_entries_4[0][0])
    jmt_inc_proof_deep = jmt_prove(jmt_entries_4, jmt_entries_4[2][0])
    assert len(jmt_inc_proof_deep[1]) == 7
    jmt_inc_proof0_cbor = enc_cbor(jmt_inc_proof0)
    decode_strict_cbor(jmt_inc_proof0_cbor)
    assert jmt_verify_inclusion(jmt_4leaf_root, jmt_entries_4[0][0], jmt_entries_4[0][1], jmt_inc_proof0)
    assert jmt_verify_inclusion(jmt_4leaf_root, jmt_entries_4[2][0], jmt_entries_4[2][1], jmt_inc_proof_deep)
    assert not jmt_verify_inclusion(jmt_4leaf_root, jmt_entries_4[0][0], [99 * Q, 0, 2, None], jmt_inc_proof0)
    assert not jmt_verify_non_existence(jmt_4leaf_root, jmt_entries_4[0][0], jmt_inc_proof0)  # reject other_kh == target_kh
    assert not jmt_verify_non_existence(jmt_4leaf_root, jmt_entries_4[0][0], [None, jmt_inc_proof0[1]])  # reject fake empty slot

    existing_keys = {k for k, _ in jmt_entries_4}
    jmt_case1_key = jmt_case1_proof = None
    jmt_case2_key = jmt_case2_proof = None
    for probe in range(4, 256):
        cand_k = b"\x31" + bytes([probe]) * 32
        if cand_k in existing_keys:
            continue
        pr = jmt_prove(jmt_entries_4, cand_k)
        if pr[0] is None and jmt_case1_key is None:
            jmt_case1_key, jmt_case1_proof = cand_k, pr
        elif pr[0] is not None and jmt_case2_key is None:
            jmt_case2_key, jmt_case2_proof = cand_k, pr
        if jmt_case1_key is not None and jmt_case2_key is not None:
            break
    assert jmt_case1_key is not None and jmt_case2_key is not None
    assert jmt_verify_non_existence(jmt_4leaf_root, jmt_case1_key, jmt_case1_proof)
    assert jmt_verify_non_existence(jmt_4leaf_root, jmt_case2_key, jmt_case2_proof)
    jmt_case1_cbor = enc_cbor(jmt_case1_proof)
    jmt_case2_cbor = enc_cbor(jmt_case2_proof)
    decode_strict_cbor(jmt_case1_cbor)
    decode_strict_cbor(jmt_case2_cbor)
    # Reject forged Case-2 proof using a leaf from a sibling subtree (violating MSB prefix!)
    jmt_other_leaf_forged = [
        [sha256(jmt_entries_4[2][0]), sha256(enc_cbor(jmt_entries_4[2][1]))],
        jmt_case2_proof[1],
    ]
    if jmt_other_leaf_forged[0][0] == jmt_case2_proof[0][0]:
        jmt_other_leaf_forged[0] = [sha256(jmt_entries_4[0][0]), sha256(enc_cbor(jmt_entries_4[0][1]))]
    assert not jmt_verify_non_existence(jmt_4leaf_root, jmt_case2_key, jmt_other_leaf_forged)
    assert not jmt_verify_non_existence(jmt_4leaf_root, jmt_case1_key, [None, [zero32] * 257])

    # 3. C02 + Scheme A2 + rc11 Complete Genesis State[0] (4-slot seeds with default ML-DSA-44 auth_pubkey + SeedPubKey, 10-slot 0x01, 256-bit JMT state roots!)
    raw_seeds = [
        ([2, mldsa_pk(1)], [1, bytes([0xB1]) * 48], derive_wallet_id(2, mldsa_pk(11)), True),
        ([2, mldsa_pk(2)], [1, bytes([0xB2]) * 48], derive_wallet_id(2, mldsa_pk(12)), True),
        ([2, mldsa_pk(3)], [1, bytes([0xB3]) * 48], derive_wallet_id(2, mldsa_pk(13)), True),
        ([2, mldsa_pk(4)], [1, bytes([0xB4]) * 48], derive_wallet_id(2, mldsa_pk(14)), True),
    ]
    raw_seeds.sort(key=lambda s: derive_node_id(s[0][0], s[0][1]))
    genesis_seeds = [[s[0], s[1], s[2], s[3]] for s in raw_seeds]
    seed_node_ids = [derive_node_id(s[0][0], s[0][1]) for s in genesis_seeds]
    assert all(len(s) == 4 for s in genesis_seeds) and len(genesis_seeds) == 4
    assert len(set(seed_node_ids)) == 4 and len({s[1][1] for s in genesis_seeds}) == 4

    g0_stmt = b"def GoalStatement : Prop := True\n"
    verify_canonical_source(g0_stmt)
    g0_entry = ["goal-0000", "Bootstrap Trivial Goal", "mathlib-v4.36.0", {}, 10 * Q, g0_stmt]
    genesis_goals_root = merkle_root([(b"goal-0000", g0_entry)])  # Static bounded list -> flat sorted binary Merkle
    genesis_tuple = [
        1,
        1,  # MAINNET
        b"\x42" * 32,
        "mathlib-v4.36.0",
        b"\x77" * 32,
        genesis_seeds,
        genesis_goals_root,
    ]
    genesis_hash = sha256(enc_cbor(genesis_tuple))
    roster_entries_0 = []
    for s, nid in zip(genesis_seeds, seed_node_ids):
        # 10-slot 0x01 leaf: [auth_pubkey, seed_pubkey, reward_wallet, is_archive, joined_block, lease_until_block, kernel_stack, foundations, features, leave_deferred]
        leaf_0x01 = [s[0], s[1], s[2], s[3], 0, 30, "lean-cpp-4.36.0", ["mathlib-v4.36.0"], [], False]
        assert len(leaf_0x01) == 10
        roster_entries_0.append((b"\x01" + nid, leaf_0x01))
    roster_root_0 = jmt_root(roster_entries_0)
    stubs_root_0 = jmt_root([])
    goals_root_0 = jmt_root([
        (
            b"\x21" + b"goal-0000",
            [None, "mathlib-v4.36.0", sha256(g0_stmt), {}, 1, 0, 10 * Q, None, None, [], []],
        )
    ])
    active_archives_0 = [nid for s, nid in zip(genesis_seeds, seed_node_ids) if s[3]]
    gas_singleton_0 = [1_000_000, 1_000_000, 0, 0, 10_000, 10 * Q, 0, 0, 0, active_archives_0]
    assert len(gas_singleton_0) == 10
    gas_root_0 = jmt_root([(b"\x30", gas_singleton_0)])
    genesis_state_hash = sha256(
        enc_cbor(["LMR_GENESIS_STATE_V1", genesis_hash, roster_root_0, stubs_root_0, goals_root_0, gas_root_0])
    )
    decode_strict_cbor(enc_cbor(genesis_tuple))

    # 4. Scheme A2 + rc11: 0x11 NODE_BOND (9-slot NodeRegisterSpec with ML-DSA-44 AuthPubKey + SeedPubKey + AuthSig) & 0x40 PEER_HELLO
    node5_auth_pk = [2, mldsa_pk(5)]
    node5_id = derive_node_id(2, node5_auth_pk[1])
    seed_pk_5 = [1, bytes([0xB5]) * 48]
    seed_pop_5 = [1, bytes([0xC5]) * 96]
    reg_spec_5 = [
        node5_auth_pk,
        seed_pk_5,
        seed_pop_5,
        w11_id,
        True,
        "lean-cpp-4.36.0",
        ["mathlib-v4.36.0"],
        [],
        mldsa_sig,
    ]
    assert len(reg_spec_5) == 9
    tx_0x11_register = [1, 1, genesis_hash, w11_id, None, 1, 1, [0x11, [node5_id, 25 * Q, 2_000_000, reg_spec_5]], mldsa_sig]
    tx_0x11_topup = [1, 1, genesis_hash, w11_id, None, 2, 1, [0x11, [seed_node_ids[0], 25 * Q, 2_000_000, None]], mldsa_sig]
    tx_0x11_reg_cbor = enc_cbor(tx_0x11_register)
    tx_0x11_topup_cbor = enc_cbor(tx_0x11_topup)
    decode_strict_cbor(tx_0x11_reg_cbor)
    decode_strict_cbor(tx_0x11_topup_cbor)
    assert len(tx_0x11_reg_cbor) < 16 * K and len(tx_0x11_topup_cbor) < 2650
    lmr_node_reg_digest = sha256(
        enc_cbor([
            "LMR_NODE_REG_V1",
            1,
            genesis_hash,
            [w11_id, node5_id, node5_auth_pk, seed_pk_5, w11_id, True, "lean-cpp-4.36.0", ["mathlib-v4.36.0"], []],
        ])
    )
    lmr_bls_pop_digest = sha256(enc_cbor(["LMR_BLS_POP_V1", 1, genesis_hash, [node5_id, seed_pk_5]]))
    # 0x40 PEER_HELLO binding iroh EndpointId <-> ML-DSA-44 NodeId (<= 8 KiB)
    peer_hello_0x40 = [1, 1, genesis_hash, 100, b32(0xAA), True, "203.0.113.10:4433", node5_id, b32(0x40), node5_auth_pk, b32(0x99), mldsa_sig]
    peer_hello_0x40_cbor = enc_cbor(peer_hello_0x40)
    decode_strict_cbor(peer_hello_0x40_cbor)
    peer_hello_0x40_frame_bytes = 1 + len(peer_hello_0x40_cbor)
    assert peer_hello_0x40_frame_bytes <= 8 * K
    lmr_peer_hello_digest = sha256(enc_cbor(["LMR_PEER_HELLO_V1", 1, genesis_hash, [node5_id, b32(0x40), b32(0x99)]]))
    # 4-slot 0x02 unbonding leaf retaining auth_pubkey for checkpoint-sync-safe 0x66 double-sign verification
    leaf_0x02_unbond_4 = [w11_id, 25 * Q, 1540, node5_auth_pk]
    assert len(leaf_0x02_unbond_4) == 4
    decode_strict_cbor(enc_cbor(leaf_0x02_unbond_4))

    vrf_pool = [("N1", 0, 0), ("N2", 0, 0), ("N3", 0, 0), ("N4", 1, 10), ("N5", 1, 20)]
    vrf_expected_4 = select_vrf_top_k(vrf_pool, "LMR_SEL_WITNESS_V1", [100, zero32], 4)
    for perm in permutations(vrf_pool):
        res = select_vrf_top_k(list(perm), "LMR_SEL_WITNESS_V1", [100, zero32], 4)
        assert res == vrf_expected_4 and len(res) == 4
    assert vrf_expected_4[3] == "N4"  # unwarmed backfill strictly prefers earlier joined_block (10 < 20)

    # 5. D04 (rc11 ML-DSA-44) 0x61 round=0 vs round=u32::MAX + 5-sig ML-DSA-44 locked_qc exact delta (fits inside 16 KiB reserve!)
    r_max = 2**32 - 1
    qc_5_mldsa = [r_max - 1, zero32, [[b32(i), mldsa_sig] for i in range(1, 6)]]
    d04_delta = (len(enc_cbor(r_max)) - len(enc_cbor(0))) + (len(enc_cbor(qc_5_mldsa)) - len(enc_cbor(None)))
    assert d04_delta <= 16 * K
    assert (8 * M - 16 * K) + d04_delta <= 8 * M

    # 6. D09 / C10 exact 100%-cap pure pro-rata cross-route, single-route anti-theft, Mode-2 recursive subtree, & zero-weight vectors
    d09_shares, d09_win = cross_route_d09(100_000_000_003, [7000, 6000])
    d09_anti_theft_shares, d09_anti_theft_win = cross_route_d09(100_000_000_000, [4800, 4800])
    d09_zero = winning_layer_split(6_000_000_001, [0, 5000, 5000])
    m2_unsolved_parent_pay, m2_unsolved_parent_win = cross_route_mode2(
        100 * Q,
        [{"id": "Q1", "weight_bps": 6000, "matched_whole": False, "children": [{"id": "Q1a", "weight_bps": 5000, "matched_whole": True}]}],
    )
    m2_partial_leaf_pay, m2_partial_leaf_win = cross_route_mode2(
        15 * Q,
        [{"id": "Sub", "weight_bps": 5000, "matched_whole": False, "children": [{"id": "L", "weight_bps": 5000, "matched_whole": True}]}],
    )
    m2_subtree_cap_pay, m2_subtree_cap_win = cross_route_mode2(
        100 * Q,
        [
            {
                "id": "Q1",
                "weight_bps": 5000,
                "matched_whole": False,
                "children": [
                    {"id": "Q1a", "weight_bps": 9000, "matched_whole": True},
                    {"id": "Q1c", "weight_bps": 9000, "matched_whole": True},
                ],
            }
        ],
    )

    # 7. D11 + v1.0.0-rc6 exact Channel A (redundancy-adjusted) & Channel B integer vectors
    cap_4node_m3 = calc_channel_a_capacity(4, nominal_lanes=2, committee_size_m=3)
    cap_10node_m3 = calc_channel_a_capacity(10, nominal_lanes=2, committee_size_m=3)
    cap_4node_m5 = calc_channel_a_capacity(4, nominal_lanes=2, committee_size_m=5)
    assert cap_4node_m3 == 160 and cap_10node_m3 == 400 and cap_4node_m5 == 96
    ch_a = {
        "min_base_rate_lemma": 1_000_000,
        "cap_100_qed_ceiling": calc_channel_a(100 * Q, 300, 300),
        "idle_floor_clamp_0_001_qed": calc_channel_a(1_000_000, cap_4node_m3, 0),
        "decay_from_0_002_qed_idle": calc_channel_a(2_000_000, cap_4node_m3, 0),
        "cold_4node_m3_cap160_u90": calc_channel_a(200_000_000, cap_4node_m3, 90),
        "cold_4node_m3_cap160_heavy300_clamp_10pct": calc_channel_a(1_000_000, cap_4node_m3, 300),
        "odd_cap_3_u3_clamp_10pct": calc_channel_a(1_000_000, 3, 3),
    }
    assert ch_a["idle_floor_clamp_0_001_qed"] == 1_000_000
    assert ch_a["decay_from_0_002_qed_idle"] == 1_900_000
    assert ch_a["cold_4node_m3_cap160_heavy300_clamp_10pct"] == 1_100_000
    assert ch_a["odd_cap_3_u3_clamp_10pct"] == 1_100_000
    ch_b = {
        "transfer_base_fee_lemma": 2_000_000,
        "byte_quantum_bytes": 2_048,
        "u_1024_steady": calc_channel_b(10_000, 1024),
        "u_1025_surge": calc_channel_b(10_000, 1025),
        "u_1536_mid": calc_channel_b(10_000, 1536),
        "u_2048_cap_2x": calc_channel_b(10_000, 2048),
        "u_2048_fee_lemma": (2_000_000 * calc_channel_b(10_000, 2048)) // 10_000,
        "decay_20000_to_15000": calc_channel_b(20_000, 1024),
        "option_a_ed25519_1024_bytes_256k": calc_channel_b(10_000, 1024, 1024, 262_144),
        "option_a_exact_2mib_steady": calc_channel_b(10_000, 1024, 1024, 2_097_152),
        "option_a_2mib_plus_1b_surge": calc_channel_b(10_000, 1, 1024, 2_097_153),
        "option_a_mldsa_first_spend_1000_bytes_3880k_u_eff": calc_channel_b_effective_load(1000, 3_880_000),
        "option_a_mldsa_first_spend_1000_bytes_3880k_mult": calc_channel_b(10_000, 1000, 1024, 3_880_000),
        "option_a_mldsa_first_spend_1000_bytes_3880k_fee_lemma": (
            2_000_000 * calc_channel_b(10_000, 1000, 1024, 3_880_000)
        ) // 10_000,
        "option_a_full_4mib_block_body_bytes_4177408_u_eff": calc_channel_b_effective_load(1000, 4_177_408),
        "option_a_full_4mib_block_body_bytes_4177408_mult": calc_channel_b(10_000, 1000, 1024, 4_177_408),
    }
    assert ch_b["u_2048_fee_lemma"] == 4_000_000
    assert ch_b["option_a_ed25519_1024_bytes_256k"] == 10_000
    assert ch_b["option_a_exact_2mib_steady"] == 10_000
    assert ch_b["option_a_2mib_plus_1b_surge"] == 11_000
    assert ch_b["option_a_mldsa_first_spend_1000_bytes_3880k_u_eff"] == 1895
    assert ch_b["option_a_mldsa_first_spend_1000_bytes_3880k_mult"] == 18_505
    assert ch_b["option_a_mldsa_first_spend_1000_bytes_3880k_fee_lemma"] == 3_701_000
    assert ch_b["option_a_full_4mib_block_body_bytes_4177408_u_eff"] == 2040
    assert ch_b["option_a_full_4mib_block_body_bytes_4177408_mult"] == 19_921
    r6_prop, r6_burn, r6_chk = calc_reject6_split(30 * Q + 3)
    assert r6_prop == 1_500_000_000 and r6_burn == 28_500_000_003 and r6_chk == 0
    assert calc_wall_clock_timeout_sec(48) == 120 and calc_wall_clock_timeout_sec(60) == 147 and calc_wall_clock_timeout_sec(180) == 441 and calc_wall_clock_timeout_sec(300) == 735
    assert calc_wall_clock_timeout_sec(300, slack_bps=1_000) == 674
    assert calc_wall_clock_timeout_sec(300, slack_bps=5_000) == 919
    assert calc_commit_grace_ms(10_000) == 3_000 and calc_commit_grace_ms(300_000) == 15_000 and calc_commit_grace_ms(900_000) == 30_000
    # F1 Canonical CBOR 0x66 ordering: 58 20 ... (some hash) < f6 (none / NIL)
    assert enc_cbor(bytes(32)) < enc_cbor(None) and not (enc_cbor(None) < enc_cbor(bytes(32)))
    assert enc_cbor(bytes(32)) < enc_cbor(bytes(31) + b"\x01")

    # 8. N05 (rc11 worst-case 100% ML-DSA-44) real nested 4-tuple TxExecutionRecord budgets for n in {2, 3, 5, 7, 9} signers
    deps = {f"Dep{i:03}_" + "d" * 20: b32(i + 101) for i in range(128)}
    assert len(enc_cbor(deps)) <= 8 * K
    goals = [[f"G{i:02}".ljust(32, "x"), 300] for i in range(32)]
    manifest = [[3 if i == 0 else 4, b32(200 + i), 512, b32(300 + i)] for i in range(33)]
    action = ["Parent", "mathlib-v4.36.0", 400, goals, 5 * Q, 10, 0, deps, manifest]
    hdr_16k = [1, 1, zero32, w10_id, w10_pk_mldsa, 1, U64_MAX - 15, [0x22, action], mldsa_sig]
    gap = 16 * K - len(enc_cbor(hdr_16k))
    assert gap >= 0
    q_pad, rem_pad = divmod(gap, len(goals))
    for i, g in enumerate(goals):
        g[0] += "x" * (q_pad + int(i < rem_pad))
    assert all(len(g[0]) <= 256 for g in goals)
    assert len(enc_cbor(hdr_16k)) == 16 * K

    axioms_16 = [f"Bad{i:0125}" for i in range(16)]
    reject_outcome = [zero32, U64_MAX - 15, 2, 3, zero32, None, 0, None, [], axioms_16, []]
    att = lambda n: [[b32(i), zero32, U64_MAX, mldsa_sig] for i in range(1, n + 1)]

    reject_sizes_by_signers: dict[str, int] = {}
    pass_envelope_by_signers: dict[str, int] = {}
    for n_sig in (2, 3, 5, 7, 9):
        row = [hdr_16k, [2, reject_outcome, att(n_sig)], None, []]
        encoded_row = enc_cbor(row)
        decode_strict_cbor(encoded_row)
        frame_bytes = 1 + len(encoded_row)  # 1-byte wire frame tag 0x81 + CBOR body
        assert frame_bytes <= 64 * K
        reject_sizes_by_signers[str(n_sig)] = frame_bytes
        # Worst-case 0x80 PASS envelope with 32 KiB outcome (128 decls) + 64 KiB + 512 B zstd stub + n_sig ML-DSA-44 attestations
        pass_frame_bytes = 1 + 1 + 16 * K + 1 + 1 + 32 * K + len(enc_cbor(att(n_sig))) + len(enc_cbor(bytes(64 * K + 512))) + 1
        assert pass_frame_bytes <= 256 * K
        pass_envelope_by_signers[str(n_sig)] = pass_frame_bytes
    six_siblings_cbor_bytes = len(enc_cbor([zero32] * 6))
    assert six_siblings_cbor_bytes == 205
    # Verify worst-case ML-DSA-44 caps: 0x22 TxEnvelope <= 128 KiB, 0x53 Reveal <= 64 KiB, 0x65 <= 1 KiB, 0x66 <= 16 KiB, 0x56 (7 votes) <= 32 KiB
    env_0x22_worst_bytes = 1 + 16 * K + 2 + len(enc_cbor(bytes(64 * K))) + 32 * len(enc_cbor(bytes(1024)))
    assert env_0x22_worst_bytes == 114792 <= 128 * K
    reveal_0x53_worst_bytes = 1 + 1 + len(enc_cbor(zero32)) + 1 + 32 * K + len(enc_cbor(zero32)) + len(enc_cbor(zero32)) + len(enc_cbor(U64_MAX)) + len(enc_cbor(mldsa_sig))
    assert reveal_0x53_worst_bytes <= 64 * K
    want_prop_0x65 = [U64_MAX, 2**32 - 1, b32(0x65)]
    want_prop_0x65_cbor = enc_cbor(want_prop_0x65)
    decode_strict_cbor(want_prop_0x65_cbor)
    want_prop_0x65_frame_bytes = 1 + len(want_prop_0x65_cbor)
    assert want_prop_0x65_frame_bytes <= 1 * K
    vote_a_max = [U64_MAX, 2**32 - 1, b32(1), b32(7), mldsa_sig]
    vote_b_max = [U64_MAX, 2**32 - 1, b32(2), b32(7), mldsa_sig]
    ds_report_0x66 = [b32(7), U64_MAX, 2**32 - 1, 2, vote_a_max, vote_b_max, b32(9), mldsa_sig]
    ds_report_0x66_cbor = enc_cbor(ds_report_0x66)
    decode_strict_cbor(ds_report_0x66_cbor)
    ds_report_0x66_frame_bytes = 1 + len(ds_report_0x66_cbor)
    assert ds_report_0x66_frame_bytes <= 16 * K
    review_cert_0x56_7 = [[b32(0x56), U64_MAX, 2**32 - 1, b32(0x57), 1, [b32(1), b32(2)]], [[b32(i), mldsa_sig] for i in range(1, 8)]]
    review_cert_0x56_7_bytes = 1 + len(enc_cbor(review_cert_0x56_7))
    assert review_cert_0x56_7_bytes <= 32 * K
    lmr_whistleblower_digest = sha256(
        enc_cbor(["LMR_WHISTLEBLOWER_V1", 1, genesis_hash, [b32(7), U64_MAX, 2**32 - 1, 2, b32(9)]])
    )

    # 8b. Wave-5 C01/C02/C10/C11 & E01 real LMR_ROUTE_V1 / LMR_CLAIM_V1 2-level end-to-end vectors
    bridge_r1 = b32(0x101)
    bridge_r2 = b32(0x202)
    rid_r1 = calc_route_id(bridge_r1)
    rid_r2 = calc_route_id(bridge_r2)
    # E01 odd-pool dust order using real SHA256(CanonicalCBOR(["LMR_CLAIM_V1", zero32, label]))
    cid_b = calc_claim_id(zero32, "B")
    cid_c = calc_claim_id(zero32, "C")
    e01_odd_pay, e01_odd_win = cross_route_mode2(
        11,
        [
            {"id": "B", "weight_bps": 5000, "matched_whole": True, "route_id": zero32},
            {"id": "C", "weight_bps": 5000, "matched_whole": True, "route_id": zero32},
        ],
        default_route_id=zero32,
    )
    e01_first_label = "B" if cid_b < cid_c else "C"
    e01_second_label = "C" if cid_b < cid_c else "B"
    assert e01_odd_pay == {e01_first_label: 6, e01_second_label: 5} and e01_odd_win == 0
    # E01 2-level end-to-end tree from real bridge_tx_cid -> route_id -> claim_id -> lemma payouts
    e01_tree_pay, e01_tree_win = cross_route_mode2(
        180_000 * Q + 1,
        [
            {
                "id": "Q1",
                "weight_bps": 7000,
                "matched_whole": False,
                "route_id": rid_r1,
                "children": [
                    {"id": "Q1a", "weight_bps": 6000, "matched_whole": True, "route_id": rid_r2},
                    {"id": "Q1b", "weight_bps": 4000, "matched_whole": True, "route_id": rid_r2},
                ],
            },
            {"id": "Q3", "weight_bps": 6000, "matched_whole": True, "route_id": rid_r2},
        ],
    )
    assert sum(e01_tree_pay.values()) + e01_tree_win == 180_000 * Q + 1 and e01_tree_win == 0
    # Scheme A2 Phase 6c pure-bond 4-seat safety guard (zero prefix conflict!)
    a2_guard_defer_roster, a2_guard_defer = reconcile_phase6_bond(["N1", "N2", "N3", "N4"], ["N1"], [])
    assert a2_guard_defer == ["N1"] and len(a2_guard_defer_roster) == 4
    a2_guard_swap_roster, a2_guard_swap_defer = reconcile_phase6_bond(["N1", "N2", "N3", "N4"], ["N1", "N2"], ["N5"])
    assert a2_guard_swap_defer == ["N2"] and a2_guard_swap_roster == ["N2", "N3", "N4", "N5"]
    # C10 idempotent <= h && !blocked release
    c10_unlock = 100 + 1440
    c10_released = [h for h in range(c10_unlock - 1, c10_unlock + 4) if h >= c10_unlock and h > c10_unlock]
    assert c10_released[:1] == [1541]

    # 9. H10 & L01 Option A Lean 4.36.0 canonical source lexer suite (all 11 Appendix C cases + 2 extra!)
    raw_src = '\ufeff-- lead comment\r\ntheorem/-nested /- c -/ -/foo : "keep -- /* */  " = "keep -- /* */  " := by\r\n  rfl   \r\n\r\n\r\n'
    canon_src = canonicalize_lean_source(raw_src)
    assert canonicalize_lean_source(canon_src) == canon_src
    verify_canonical_source(canon_src.encode("utf-8"))

    lex_cases = {
        "basic": "theorem/-a/-b-/-/ok : True := by trivial -- trailing\n",
        "quoted_guillemet": "def \u00abA--B\u00bb : Nat := 1\n",
        "raw_string": 'def s : String := r#"x" -- y"#\n',
        "char_double_quote": "def x : Char := '\"' -- comment\n",
        "multiline_string_blanks": 'def s : String := "a\n\n\nb"\nexample : s.length = 5 := by decide\n',
        "prime_identifier": "def f (x' : Nat) (y'' : Nat) : Nat := x' + y'' -- ok\n",
        "layout": "def test : Nat := by\n  let x := 1 /-\n-/exact x\n",
        "layout2": "theorem test (a b : Prop) (ha : a) (hb : b) : a \u2227 b := by\n  constructor /-\n-/exact ha\n  exact hb\n",
        "interpolation": 'def s : String := s!"{"a--b"}"\n',
        "notation": 'def s : String := s!"{"a/-x-/b"}"\nexample : s.length = 7 := by decide\n',
        "scope": "namespace N\ntheorem same : True := by trivial\nend N\n",
        "nested_interp": 'def s : String := s!"a {s!"b {"c--d"} e"} f" -- real comment\nexample : s = "a b c--d e f" := by decide\n',
        "leading_block_comment": "def test : Nat := by\n  /- a -/ let x := 1\n          exact x\n",
        "unicode_angle_char_quote": 'module\n@[expose] public def p : Char × Nat := ⟨\'"\', 1⟩ -- C3b\n',
        "unicode_angle_raw_string": 'module\n@[expose] public def p : String × Nat := ⟨r#"a"b"#, 1⟩\n',
    }
    lex_results: dict[str, dict] = {}
    for name, sample in lex_cases.items():
        c_out = canonicalize_lean_source(sample)
        assert canonicalize_lean_source(c_out) == c_out
        verify_canonical_source(c_out.encode("utf-8"))
        lex_results[name] = {
            "raw": sample,
            "canonical": c_out,
            "sha256": sha256(c_out.encode("utf-8")).hex(),
        }
    assert lex_results["quoted_guillemet"]["canonical"] == "def \u00abA--B\u00bb : Nat := 1\n"
    assert lex_results["raw_string"]["canonical"] == 'def s : String := r#"x" -- y"#\n'
    assert lex_results["char_double_quote"]["canonical"] == "def x : Char := '\"'\n"
    assert lex_results["multiline_string_blanks"]["canonical"] == 'def s : String := "a\n\n\nb"\nexample : s.length = 5 := by decide\n'
    assert lex_results["prime_identifier"]["canonical"] == "def f (x' : Nat) (y'' : Nat) : Nat := x' + y''\n"
    assert lex_results["layout"]["canonical"] == "def test : Nat := by\n  let x := 1\n  exact x\n"
    assert lex_results["layout2"]["canonical"] == "theorem test (a b : Prop) (ha : a) (hb : b) : a \u2227 b := by\n  constructor\n  exact ha\n  exact hb\n"
    assert lex_results["interpolation"]["canonical"] == 'def s : String := s!"{"a--b"}"\n'
    assert lex_results["notation"]["canonical"] == 'def s : String := s!"{"a/-x-/b"}"\nexample : s.length = 7 := by decide\n'
    assert lex_results["nested_interp"]["canonical"] == 'def s : String := s!"a {s!"b {"c--d"} e"} f"\nexample : s = "a b c--d e f" := by decide\n'
    assert lex_results["unicode_angle_char_quote"]["canonical"] == 'module\n@[expose] public def p : Char × Nat := ⟨\'"\', 1⟩\n'
    assert lex_results["unicode_angle_raw_string"]["canonical"] == 'module\n@[expose] public def p : String × Nat := ⟨r#"a"b"#, 1⟩\n'

    invalid_lex_cases = [
        {"name": "unclosed_block_comment", "src": "def y : Nat := 1 /- unfinished\n"},
        {"name": "unclosed_string", "src": 'def s : String := "unclosed\n'},
        {"name": "unclosed_interp_string", "src": 'def s : String := s!"unclosed {1}\n'},
        {"name": "unclosed_interp_brace", "src": 'def s : String := s!"unclosed {1"\n'},
        {"name": "unclosed_raw_string", "src": 'def s : String := r#"unclosed"\n'},
        {"name": "unclosed_guillemet", "src": "def \u00abA--B : Nat := 1\n"},
        {"name": "tab_outside_string", "src": "\tdef x : Nat := 1\n"},
    ]
    for bad_lex in invalid_lex_cases:
        try:
            canonicalize_lean_source(bad_lex["src"])
        except ValueError:
            continue
        raise AssertionError(f"Expected lexer rejection for {bad_lex['name']}")

    # 10. Invalid CBOR rejection suite (actually executed through strict RFC 8949 decoder!)
    invalid_cbor = [
        {"name": "non_shortest_uint_23", "hex": "1817", "reason": "uint 23 MUST use 1-byte 0x17, not 2-byte 0x1817"},
        {"name": "indefinite_array", "hex": "9f0102ff", "reason": "indefinite-length arrays forbidden"},
        {"name": "float64_forbidden", "hex": "fb3ff0000000000000", "reason": "floating-point values forbidden"},
        {"name": "duplicate_map_keys", "hex": "a2616101616102", "reason": "duplicate map key 'a' forbidden"},
        {"name": "unsorted_map_keys", "hex": "a262616101616202", "reason": "key 'aa' (len 2) precedes 'b' (len 1) violates RFC 8949 §4.2.1"},
        {"name": "trailing_garbage_byte", "hex": "810100", "reason": "trailing byte 0x00 after root [1] forbidden"},
        {"name": "nesting_depth_17", "hex": "81" * 17 + "00", "reason": "nesting depth 17 exceeds hard limit 16"},
    ]
    for row in invalid_cbor:
        try:
            decode_strict_cbor(bytes.fromhex(row["hex"]))
        except ValueError:
            continue
        raise AssertionError(f"Strict CBOR decoder failed to reject {row['name']}")
    for positive in (
        enc_cbor(map_sorted),
        enc_cbor(bitmap_leaf),
        enc_cbor(enum_23),
        enc_cbor(enum_24),
        enc_cbor(enum_f0),
        bytes([0x81]) * 16 + b"\x00",
    ):
        decode_strict_cbor(positive)

    # 11. B-group 50% progressive bond split + W=60 1h bucketing + 0x33 wallet-in-key + Track 2 LIP cap adjustment (genesis 25 QED == immutable floor 25 QED)
    MIN_EARNED_BOND_FLOOR_LEMMA = 25 * Q
    DEFAULT_BOND_CAP_LEMMA = 25 * Q
    DEFAULT_BOND_RATIO_BPS = 5_000
    DEFAULT_BUCKET_WIDTH = 60
    DEFAULT_LOCK_BLOCKS = 1_440

    def route_node_reward_b(cur_bond: int, reward: int, cap: int = DEFAULT_BOND_CAP_LEMMA, ratio_bps: int = DEFAULT_BOND_RATIO_BPS) -> tuple[int, int]:
        room = max(0, cap - cur_bond)
        desired = (reward * ratio_bps) // 10_000
        to_bond = min(room, desired)
        to_queue = reward - to_bond
        assert to_bond + to_queue == reward
        return to_bond, to_queue

    def bucket_mature_block(h: int, lock_blocks: int = DEFAULT_LOCK_BLOCKS, bucket_width: int = DEFAULT_BUCKET_WIDTH) -> int:
        raw = h + lock_blocks
        return ((raw + bucket_width - 1) // bucket_width) * bucket_width

    def lip_adjust_bond_cap(bonds_by_node: dict[str, int], new_cap: int, activate_h: int, lock_blocks: int = DEFAULT_LOCK_BLOCKS, bucket_width: int = DEFAULT_BUCKET_WIDTH) -> tuple[dict[str, int], dict[str, tuple[int, int]]]:
        if new_cap < MIN_EARNED_BOND_FLOOR_LEMMA:
            raise ValueError(f"LIP new_cap {new_cap} below immutable floor {MIN_EARNED_BOND_FLOOR_LEMMA}")
        new_bonds = dict(bonds_by_node)
        refunds: dict[str, tuple[int, int]] = {}
        mature_blk = bucket_mature_block(activate_h, lock_blocks, bucket_width)
        for nid in sorted(new_bonds.keys()):
            if new_bonds[nid] > new_cap:
                excess = new_bonds[nid] - new_cap
                new_bonds[nid] = new_cap
                refunds[nid] = (mature_blk, excess)
        return new_bonds, refunds

    odd_bond, odd_queue = route_node_reward_b(0, 3)
    assert (odd_bond, odd_queue) == (1, 2)
    edge_bond, edge_queue = route_node_reward_b(24 * Q, 6 * Q)
    assert (edge_bond, edge_queue) == (1 * Q, 5 * Q)
    full_bond_0, full_queue_0 = route_node_reward_b(25 * Q, 250_000_000)
    assert (full_bond_0, full_queue_0) == (0, 250_000_000)

    # 4-archive genesis calibration (0.25 QED/block, D=1440, W=60, genesis cap=25 QED -> full at block 200!)
    b_cal_bond = 0
    b_full_blk = None
    b_buckets: dict[int, int] = {}
    for bh in range(1, 305):
        tb, tq = route_node_reward_b(b_cal_bond, 250_000_000)
        b_cal_bond += tb
        if b_cal_bond == 25 * Q and b_full_blk is None:
            b_full_blk = bh
        mb = bucket_mature_block(bh)
        b_buckets[mb] = b_buckets.get(mb, 0) + tq
    assert b_full_blk == 200
    assert min(b_buckets.keys()) == 1500
    assert b_buckets[1500] == 7_500_000_000   # 60 blocks (1..=60) x 0.125 QED = 7.50 QED
    assert b_buckets[1680] == 12_500_000_000  # 20 x 0.125 + 40 x 0.25 = 12.50 QED
    assert b_buckets[1740] == 15_000_000_000  # 60 x 0.25 = 15.00 QED (full speed!)

    # Exact 0x33 || u64_be(mature_blk) || node_id || reward_wallet -> [amount_lemma] CBOR leaf encoding
    b_node_id = bytes([0x11]) * 32
    b_wallet_old = bytes([0xAA]) * 32
    b_wallet_new = bytes([0xBB]) * 32
    key_0x33_old = b"\x33" + (1500).to_bytes(8, "big") + b_node_id + b_wallet_old
    key_0x33_new = b"\x33" + (1500).to_bytes(8, "big") + b_node_id + b_wallet_new
    assert len(key_0x33_old) == 73 and key_0x33_old != key_0x33_new
    val_0x33_old = enc_cbor([7_500_000_000])
    leaf_0x33_cbor = enc_cbor([key_0x33_old, val_0x33_old])
    decode_strict_cbor(leaf_0x33_cbor)
    assert len(leaf_0x33_cbor) == 87

    # Track 2 LIP floor enforcement + zero-migration raising 25 -> 100 QED + smooth lowering 100 -> 50 QED
    try:
        lip_adjust_bond_cap({"n0": 25 * Q}, 25 * Q - 1, 5760)
        raise AssertionError("Expected LIP floor rejection below 25 QED!")
    except ValueError:
        pass
    lip_bonds_up, lip_refunds_up = lip_adjust_bond_cap({"n0": 25 * Q, "n1": 25 * Q}, 100 * Q, 4320)
    assert lip_bonds_up == {"n0": 25 * Q, "n1": 25 * Q} and lip_refunds_up == {}
    up_tb, up_tq = route_node_reward_b(lip_bonds_up["n0"], 6 * Q, 100 * Q)
    assert (up_tb, up_tq) == (3 * Q, 3 * Q)
    lip_bonds_down, lip_refunds_down = lip_adjust_bond_cap({"n0": 100 * Q, "n1": 40 * Q}, 50 * Q, 5760)
    assert lip_bonds_down == {"n0": 50 * Q, "n1": 40 * Q}
    assert lip_refunds_down == {"n0": (7200, 50 * Q)}

    # 12. Protocol Simplification Bundle vectors:
    #     - 9-slot TxHeader (no expires_at), empty 0x31 NODE_LEAVE [], historical 3-slot 0x32 baseline (extended to 4-slot with seal_commitment_opt in rc17; see rc17_archive_sector_seal_vectors)
    #     - Flexible continuous GOAL_COMMIT window [10, 360] -> 10 QED + (W - 10) * 0.4 QED
    #     - Phase 5b post-closure GOAL_COMMIT with flipped same-block sub_order [0=direct | 1=route | 2=commit]
    #     - Fixed 1 QED/block Archive DA stipend (0 if 0 archives; no 2x spike below 3)
    node_leave_0x31 = enc_cbor([0x31, []])
    decode_strict_cbor(node_leave_0x31)
    assert node_leave_0x31.hex() == "82183180" and len(node_leave_0x31) == 4
    # Historical pre-rc17 3-slot 0x32 baseline (rc17 extends 0x32 NODE_HEARTBEAT to 4 slots with seal_commitment_opt)
    node_hb_0x32 = enc_cbor([0x32, [True, ["mathlib-v4.36.0"], []]])
    decode_strict_cbor(node_hb_0x32)

    MIN_COMMIT_W, MAX_COMMIT_W = 10, 360
    COMMIT_BASE_DEP, COMMIT_PER_BLK_DEP = 10 * Q, 400_000_000

    def required_commit_deposit(w: int) -> int:
        if w < MIN_COMMIT_W or w > MAX_COMMIT_W:
            raise ValueError(f"window_blocks {w} outside [{MIN_COMMIT_W}, {MAX_COMMIT_W}]")
        return COMMIT_BASE_DEP + (w - MIN_COMMIT_W) * COMMIT_PER_BLK_DEP

    flex_commit_deposits = {str(w): str(required_commit_deposit(w)) for w in (10, 20, 60, 180, 360)}
    assert flex_commit_deposits == {
        "10": str(10 * Q),
        "20": str(14 * Q),
        "60": str(30 * Q),
        "180": str(78 * Q),
        "360": str(150 * Q),
    }
    for bad_w in (0, 9, 361):
        try:
            required_commit_deposit(bad_w)
            raise AssertionError(f"Expected rejection for window_blocks={bad_w}")
        except ValueError:
            pass

    # Phase 5b flipped same-block sub_order [0=direct | 1=route | 2=commit]
    # Cross-block: earlier commit (1, 2) < later direct (2, 0) < later route (2, 1)
    # Same-block: Phase 4 direct (2, 0) < Phase 4/5a route (2, 1) < Phase 5b new commit (2, 2)
    cand_c1 = (1, 2, 0, b32(1))
    cand_d2 = (2, 0, 0, b32(2))
    cand_r2 = (2, 1, 0, b32(3))
    cand_c2 = (2, 2, 0, b32(4))
    assert cand_c1 < cand_d2 < cand_r2 < cand_c2

    # Fixed 1 QED/block Archive DA stipend across 0..4 archives
    fixed_archive_da = {
        str(n): str(0 if n == 0 else Q // n) for n in (0, 1, 2, 3, 4)
    }
    assert fixed_archive_da == {"0": "0", "1": str(Q), "2": str(Q // 2), "3": str(Q // 3), "4": str(Q // 4)}

    # Option C: Capped VRF Archive DA Reward Sampling (archive_da_reward_sample_k = 16 default, LIP 1..=1024)
    arch_seed_h = sha256(enc_cbor(["LMR_NEXT_SEED_V1", zero32, b32(0xAA)]))
    arch_pool_4 = [b32(i) for i in range(1, 5)]
    arch_pool_20 = [b32(i) for i in range(1, 21)]
    arch_rec_4_k16 = select_archive_reward_recipients(arch_pool_4, arch_seed_h, 200, 16)
    assert arch_rec_4_k16 == arch_pool_4
    arch_rec_20_k16 = select_archive_reward_recipients(arch_pool_20, arch_seed_h, 200, 16)
    arch_rec_20_k16_rev = select_archive_reward_recipients(list(reversed(arch_pool_20)), arch_seed_h, 200, 16)
    assert len(arch_rec_20_k16) == 16 and arch_rec_20_k16 == arch_rec_20_k16_rev
    assert len(set(arch_rec_20_k16)) == 16
    arch_rec_20_k1 = select_archive_reward_recipients(arch_pool_20, arch_seed_h, 200, 1)
    assert arch_rec_20_k1 == [arch_rec_20_k16[0]]
    arch_rec_20_k32 = select_archive_reward_recipients(arch_pool_20, arch_seed_h, 200, 32)
    assert arch_rec_20_k32 == arch_pool_20
    arch_pay_20_k16 = distribute_divmod(Q + 7, len(arch_rec_20_k16))
    assert sum(arch_pay_20_k16) == Q + 7 and arch_pay_20_k16[0] == 62_500_001 and arch_pay_20_k16[7] == 62_500_000

    # Blind 0x04 LIP Feature Gate (2-state LOCKED_IN / ACTIVE, 80% = 8_000 bps threshold, >=25% advisory alert)
    def blind_tally_epoch_end(
        warmed_signals: list[list[int]],
        existing_0x04: dict[int, tuple[int, int]],
        current_epoch: int,
        threshold_bps: int = 8_000,
        grace_epochs: int = 3,
    ) -> dict[int, tuple[int, int]]:
        eligible = len(warmed_signals)
        if eligible == 0:
            return {}
        counts: dict[int, int] = {}
        for feats in warmed_signals:
            for lid in feats:
                if lid >= 1 and lid not in existing_0x04:
                    counts[lid] = counts.get(lid, 0) + 1
        newly_locked: dict[int, tuple[int, int]] = {}
        for lid in sorted(counts):
            if counts[lid] * 10_000 >= threshold_bps * eligible:
                newly_locked[lid] = (2, current_epoch + 1 + grace_epochs)
        return newly_locked

    lip_3of5_no_lock = blind_tally_epoch_end([[42], [42], [42], [], []], {}, 10)
    assert lip_3of5_no_lock == {}  # 60% < 80% -> zero 0x04 writes (v1.0 == v1.1 state root!)
    lip_4of5_lock = blind_tally_epoch_end([[42], [42], [42], [42], []], {}, 10)
    assert lip_4of5_lock == {42: (2, 14)}  # 80% >= 80% -> [2 (LOCKED_IN), E=14]
    lip_already_in_0x04 = blind_tally_epoch_end([[42]] * 5, {42: (2, 14)}, 11)
    assert lip_already_in_0x04 == {}  # idempotent skip
    lip_zero_eligible = blind_tally_epoch_end([], {}, 10)
    assert lip_zero_eligible == {}
    lip_0x04_locked_cbor = enc_cbor([2, 14])
    lip_0x04_active_cbor = enc_cbor([3, 14])

    # Audit-1 vectors (A1, A3, L3, J6 10-slot 0x25)
    a3_0x82_bytes_by_w = {
        str(w): 4_177_920 + 9 + 2460 * w for w in (4, 5, 7, 10)
    }
    assert a3_0x82_bytes_by_w == {
        "4": 4_187_769,
        "5": 4_190_229,
        "7": 4_195_149,
        "10": 4_202_529,
    }
    assert a3_0x82_bytes_by_w["5"] <= 4 * K * K
    assert a3_0x82_bytes_by_w["7"] > 4 * K * K
    assert a3_0x82_bytes_by_w["10"] > 4 * K * K
    a3_0x64_max_bytes = 16 * K + 16
    assert a3_0x64_max_bytes == 16_400
    j6_leaf_0x25_10 = [
        "goal-60",
        0,
        b32(0x25),
        2,
        10,
        12,
        60 * Q,
        [b32(0x01)],
        [],
        1,  # frozen payout_tier: 0=INSTANT, 1=MEDIUM, 2=FLAGSHIP
    ]
    j6_leaf_0x25_10_cbor = enc_cbor(j6_leaf_0x25_10)
    # L3: base fee changed 2M -> 3M by Phase 1 LIP at h=5760, mult=10000 -> live current_transfer_fee = 3M
    l3_post_phase1_fee = (3_000_000 * 10_000) // 10_000
    assert l3_post_phase1_fee == 3_000_000 and 2_500_000 < l3_post_phase1_fee

    # 13. Wave-6 final audit vectors (A01, A02, A03, A04, B05-A, C03, C05)
    # A01 boundary routing
    a01_r0 = route_node_reward_b(0, 0)
    a01_r1 = route_node_reward_b(0, 1)
    a01_r3 = route_node_reward_b(0, 3)
    a01_room1 = route_node_reward_b(DEFAULT_BOND_CAP_LEMMA - 1, 10)
    assert a01_r0 == (0, 0) and a01_r1 == (0, 1) and a01_r3 == (1, 2) and a01_room1 == (1, 9)

    # A02 exact close_event_id, plan_id (reopen_epoch 0 & 1), and exported_decls_hash (empty & 2-decl sorted 3-tuples)
    a02_root_tx = b32(0xA1)
    a02_direct_cbor = enc_cbor(["LMR_CLOSE_DIRECT_V1", a02_root_tx])
    a02_direct_close_id = sha256(a02_direct_cbor)
    a02_direct_plan_e0 = sha256(enc_cbor(["LMR_PAYOUT_V1", "goal-alpha", 0, a02_direct_close_id]))
    a02_direct_plan_e1 = sha256(enc_cbor(["LMR_PAYOUT_V1", "goal-alpha", 1, a02_direct_close_id]))
    assert a02_direct_plan_e0 != a02_direct_plan_e1
    a02_route_cbor = enc_cbor(["LMR_CLOSE_ROUTE_V1", rid_r1])
    a02_route_close_id = sha256(a02_route_cbor)
    a02_route_plan_e0 = sha256(enc_cbor(["LMR_PAYOUT_V1", "goal-alpha", 0, a02_route_close_id]))
    a02_decls_empty_cbor = enc_cbor([])
    a02_decls_empty_hash = sha256(a02_decls_empty_cbor)
    a02_decls_2 = [["A.foo", 1, b32(0xD1)], ["B.bar", 2, b32(0xD2)]]
    a02_decls_2_cbor = enc_cbor(a02_decls_2)
    decode_strict_cbor(a02_decls_2_cbor)
    a02_decls_2_hash = sha256(a02_decls_2_cbor)

    # A03 Phase 5a-2 bottom-up deterministic ordering: (goal_depth DESC, goal_id_utf8 ASC)
    a03_goals = [(0, "P"), (1, "B"), (1, "A"), (2, "A1")]
    a03_sorted = sorted(a03_goals, key=lambda g: (-g[0], g[1].encode("utf-8")))
    assert a03_sorted == [(2, "A1"), (1, "A"), (1, "B"), (0, "P")]

    # A04 unified init_unlock_block + 101 lemma root winner difference
    def init_unlock_block(closed_blk: int, delay_blk: int, core_da: list[int | None]) -> int | None:
        if delay_blk == 0:
            return closed_blk
        if any(d is None for d in core_da):
            return None
        max_da = max(d for d in core_da if d is not None)
        return max(closed_blk, max_da) + delay_blk

    a04_phase5a_unlock = init_unlock_block(11, 10, [2])
    a04_late_da_unlock = init_unlock_block(1, 10, [4])
    a04_small_unlock = init_unlock_block(1, 0, [None])
    a04_pending_da_unlock = init_unlock_block(1, 10, [2, None])
    assert (a04_phase5a_unlock, a04_late_da_unlock, a04_small_unlock, a04_pending_da_unlock) == (21, 14, 1, None)
    a04_101_comp = (101 * (25 * 10**10)) // CROSS_ROUTE_SCALE
    a04_101_win = 101 - a04_101_comp
    assert (a04_101_comp, a04_101_win) == (25, 76)

    # B05 Option A single net cap migration on multi-LIP same-block activation
    def multi_lip_net_cap(old_cap: int, overrides_asc: list[int], cur_bond: int) -> tuple[int, int]:
        final_cap = overrides_asc[-1] if overrides_asc else old_cap
        if final_cap < old_cap and cur_bond > final_cap:
            return final_cap, cur_bond - final_cap
        return min(cur_bond, final_cap) if final_cap < old_cap else cur_bond, 0

    b05_noop_bond, b05_noop_excess = multi_lip_net_cap(100 * Q, [50 * Q, 100 * Q], 100 * Q)
    b05_net_bond, b05_net_excess = multi_lip_net_cap(100 * Q, [50 * Q, 70 * Q], 100 * Q)
    assert (b05_noop_bond, b05_noop_excess) == (100 * Q, 0)
    assert (b05_net_bond, b05_net_excess) == (70 * Q, 30 * Q)

    # C03 exact ArchivableList 5-tuple CBOR byte lengths: [tx_cid, blob_index, content_role, raw_bytes, chunk_root] (rc9 removed 0xFFFF dossier sentinel)
    c03_sizes = {
        "min_1b": len(enc_cbor([zero32, 0, 1, 1, zero32])),
        "normal_4096b": len(enc_cbor([zero32, 0, 1, 4096, zero32])),
        "max_256kib": len(enc_cbor([zero32, 0, 1, 262_144, zero32])),
    }
    assert c03_sizes == {"min_1b": 72, "normal_4096b": 74, "max_256kib": 76}

    # C05 exact 0x33 leaf entry CBOR byte lengths across uint tiers + maturity delay range [D, D + W - 1]
    c05_leaf_sizes = {
        str(amt): len(enc_cbor([key_0x33_old, enc_cbor([amt])]))
        for amt in (1, 24, 256, 65536, 4294967296)
    }
    assert c05_leaf_sizes == {"1": 79, "24": 80, "256": 81, "65536": 83, "4294967296": 87}
    c05_delays = [bucket_mature_block(bh) - bh for bh in range(1, 61)]
    assert min(c05_delays) == 1440 and max(c05_delays) == 1499

    # 14. Delta ($1/QED) economic baseline & one-way upward ratchet vectors:
    #     - 1-Epoch ema_base_rate (alpha = 1/8)
    #     - GOAL_COMMIT S[h-1].escrow uncapped Curve A (0.05% -> 0.40%) + ema floor ratchet
    #     - PROOF_CHALLENGE compute-proportional bond max(10 QED, 14 * target_cu * ema) + odd DISMISSED split
    #     - F_storage / GOAL_CREATE / GOAL_DECOMPOSE one-way upward ratchet
    MIN_RATE_DELTA = 1_000_000

    def calc_ema_epoch_end(ema_prev: int, rate_sum: int, block_count: int) -> int:
        epoch_avg = rate_sum // block_count
        return max(MIN_RATE_DELTA, (7 * ema_prev + epoch_avg) // 8)

    ema_surge_10x = calc_ema_epoch_end(1_000_000, 1440 * 10_000_000, 1440)
    ema_calm_floor = calc_ema_epoch_end(1_000_000, 1440 * 1_000_000, 1440)
    ema_cool_step = calc_ema_epoch_end(ema_surge_10x, 1440 * 1_000_000, 1440)
    assert ema_surge_10x == 2_125_000 and ema_calm_floor == 1_000_000 and ema_cool_step == 1_984_375

    def required_commit_deposit_curve_a(prev_escrow: int, ema: int, w: int) -> int:
        if w < MIN_COMMIT_W or w > MAX_COMMIT_W:
            raise ValueError(f"window_blocks {w} outside [{MIN_COMMIT_W}, {MAX_COMMIT_W}]")
        dw = w - MIN_COMMIT_W
        static_floor = COMMIT_BASE_DEP + dw * COMMIT_PER_BLK_DEP
        ratchet_floor = (10_000 + dw * 400) * ema
        floor_dep = max(static_floor, ratchet_floor)
        ppm = min(1_000_000, 500 + dw * 10)
        escrow_dep = (prev_escrow * ppm) // 1_000_000
        return max(floor_dep, escrow_dep)

    commit_curve_a_10k = {str(w): str(required_commit_deposit_curve_a(10_000 * Q, 1_000_000, w)) for w in (10, 60, 180, 360)}
    commit_curve_a_180k = {str(w): str(required_commit_deposit_curve_a(180_000 * Q, 1_000_000, w)) for w in (10, 60, 180, 360)}
    commit_curve_a_1m = {str(w): str(required_commit_deposit_curve_a(1_000_000 * Q, 1_000_000, w)) for w in (10, 60, 360)}
    commit_curve_a_10k_ema10x = {str(w): str(required_commit_deposit_curve_a(10_000 * Q, 10_000_000, w)) for w in (10, 60, 360)}
    assert commit_curve_a_10k == {"10": str(10 * Q), "60": str(30 * Q), "180": str(78 * Q), "360": str(150 * Q)}
    assert commit_curve_a_180k == {"10": str(90 * Q), "60": str(180 * Q), "180": str(396 * Q), "360": str(720 * Q)}
    assert commit_curve_a_1m == {"10": str(500 * Q), "60": str(1_000 * Q), "360": str(4_000 * Q)}
    assert commit_curve_a_10k_ema10x == {"10": str(100 * Q), "60": str(300 * Q), "360": str(1_500 * Q)}

    def required_challenge_bond(target_cu: int, ema: int) -> int:
        return max(10 * Q, 14 * target_cu * ema)

    def dismissed_bond_split(bond: int) -> tuple[int, int]:
        reviewers = bond // 2
        burn = bond - reviewers
        return reviewers, burn

    chal_bonds = {
        "ema_0_001_cu15": str(required_challenge_bond(15, 1_000_000)),
        "ema_0_001_cu300": str(required_challenge_bond(300, 1_000_000)),
        "ema_0_01_cu15": str(required_challenge_bond(15, 10_000_000)),
        "ema_0_01_cu300": str(required_challenge_bond(300, 10_000_000)),
        "ema_0_10_cu15": str(required_challenge_bond(15, 100_000_000)),
        "ema_0_10_cu300": str(required_challenge_bond(300, 100_000_000)),
    }
    assert chal_bonds == {
        "ema_0_001_cu15": str(10 * Q),
        "ema_0_001_cu300": str(10 * Q),
        "ema_0_01_cu15": str(10 * Q),
        "ema_0_01_cu300": str(42 * Q),
        "ema_0_10_cu15": str(21 * Q),
        "ema_0_10_cu300": str(420 * Q),
    }
    odd_chal_rev, odd_chal_burn = dismissed_bond_split(42 * Q + 1)
    assert odd_chal_rev == 21 * Q and odd_chal_burn == 21 * Q + 1

    ratchet_thresholds = {
        label: {
            "storage_per_kib": str(max(500_000, ema // 2)),
            "goal_min_escrow": str(max(1 * Q, 1_000 * ema)),
            "decompose_sincerity": str(max(5 * Q, 5_000 * ema)),
        }
        for label, ema in (("ema_0_001", 1_000_000), ("ema_0_01", 10_000_000), ("ema_0_10", 100_000_000))
    }
    assert ratchet_thresholds["ema_0_001"]["storage_per_kib"] == "500000"
    assert ratchet_thresholds["ema_0_01"]["decompose_sincerity"] == str(50 * Q)
    assert ratchet_thresholds["ema_0_10"]["goal_min_escrow"] == str(100 * Q)

    # 15. v1.0.0-rc9 Consensus Slimming Suite:
    #     - Unified u64 64-slot sliding window (seq in [base_seq + 1, base_seq + 64])
    #     - V1 Review panel (5, 4) + Flagship-only external review gate (>= 10,000 QED)
    #     - 0x02 FALSE_REJECT_PROOF (challenge_kind = 5) & simplified LMR_CASE_V1 / 13-slot 0x24 leaf
    #     - 0x65 WANT_PROPOSAL (<= 1 KiB) & 0x66 DOUBLE_SIGN_REPORT (<= 16 KiB)
    def consume_window64(base_seq: int, bitmap: int, seq: int) -> tuple[int, int]:
        if seq <= base_seq or seq > base_seq + 64:
            raise ValueError(f"seq {seq} out of window [{base_seq + 1}, {base_seq + 64}]")
        bit = 1 << (seq - base_seq - 1)
        if bitmap & bit:
            raise ValueError(f"duplicate seq {seq}")
        bitmap |= bit
        while bitmap & 1:
            base_seq += 1
            bitmap >>= 1
        return base_seq, bitmap

    w_base, w_bm = 0, 0
    w_base, w_bm = consume_window64(w_base, w_bm, 64)
    assert w_base == 0 and w_bm == (1 << 63)
    for bad_seq in (0, 64, 65):
        try:
            consume_window64(w_base, w_bm, bad_seq)
            raise AssertionError(f"Expected rejection for seq={bad_seq}")
        except ValueError:
            pass
    for s in range(1, 64):
        w_base, w_bm = consume_window64(w_base, w_bm, s)
    assert w_base == 64 and w_bm == 0
    w_base, w_bm = consume_window64(w_base, w_bm, 65)
    assert w_base == 65 and w_bm == 0

    def instant_payout_threshold_rc10(bond_cap: int) -> int:
        return min(100 * Q, bond_cap)

    def can_disburse_goal_rc10(
        combined_escrow: int,
        da_confirmed: bool,
        external_reviewers: int,
        bond_cap: int = 25 * Q,
        review_panel_size: int = 5,
    ) -> bool:
        if combined_escrow < instant_payout_threshold_rc10(bond_cap):
            return True
        if not da_confirmed:
            return False
        if combined_escrow >= 10_000 * Q:
            return external_reviewers >= review_panel_size
        return True

    rc10_gate_matrix = {
        "bond25_small_24qed_no_da_0rev": can_disburse_goal_rc10(24 * Q, False, 0, bond_cap=25 * Q),
        "bond25_25qed_no_da_blocked_2x_margin": can_disburse_goal_rc10(25 * Q, False, 0, bond_cap=25 * Q),
        "bond25_50qed_no_da_blocked_anti_arb": can_disburse_goal_rc10(50 * Q, False, 0, bond_cap=25 * Q),
        "bond25_99qed_no_da_blocked_anti_arb": can_disburse_goal_rc10(99 * Q, False, 0, bond_cap=25 * Q),
        "bond25_50qed_da_0rev_genesis4_unlocked": can_disburse_goal_rc10(50 * Q, True, 0, bond_cap=25 * Q),
        "bond100_50qed_no_da_instant": can_disburse_goal_rc10(50 * Q, False, 0, bond_cap=100 * Q),
        "bond100_100qed_no_da_blocked": can_disburse_goal_rc10(100 * Q, False, 0, bond_cap=100 * Q),
        "bond200_100qed_capped_at_100qed": can_disburse_goal_rc10(100 * Q, False, 0, bond_cap=200 * Q),
        "medium_500qed_no_da_0rev": can_disburse_goal_rc10(500 * Q, False, 0),
        "medium_500qed_da_0rev_genesis4": can_disburse_goal_rc10(500 * Q, True, 0),
        "medium_9999qed_da_0rev_genesis4": can_disburse_goal_rc10(9_999 * Q, True, 0),
        "flagship_10000qed_da_4rev_blocked": can_disburse_goal_rc10(10_000 * Q, True, 4),
        "flagship_10000qed_da_5rev_unlocked": can_disburse_goal_rc10(10_000 * Q, True, 5),
        "flagship_10000qed_lip7_5rev_blocked": can_disburse_goal_rc10(10_000 * Q, True, 5, review_panel_size=7),
        "flagship_10000qed_lip7_7rev_unlocked": can_disburse_goal_rc10(10_000 * Q, True, 7, review_panel_size=7),
    }
    assert rc10_gate_matrix == {
        "bond25_small_24qed_no_da_0rev": True,
        "bond25_25qed_no_da_blocked_2x_margin": False,
        "bond25_50qed_no_da_blocked_anti_arb": False,
        "bond25_99qed_no_da_blocked_anti_arb": False,
        "bond25_50qed_da_0rev_genesis4_unlocked": True,
        "bond100_50qed_no_da_instant": True,
        "bond100_100qed_no_da_blocked": False,
        "bond200_100qed_capped_at_100qed": False,
        "medium_500qed_no_da_0rev": False,
        "medium_500qed_da_0rev_genesis4": True,
        "medium_9999qed_da_0rev_genesis4": True,
        "flagship_10000qed_da_4rev_blocked": False,
        "flagship_10000qed_da_5rev_unlocked": True,
        "flagship_10000qed_lip7_5rev_blocked": False,
        "flagship_10000qed_lip7_7rev_unlocked": True,
    }

    # rc10 Self-contained 12-slot 0x11 leaf & 4-slot 0x15 leaf (zero historical block/roster lookup for 0x02!)
    rc10_leaf_0x11_12 = [0x01, 1, "mathlib-v4.36.0", b32(0xAA), b32(0xBB), [], [], None, False, b32(10), 15, [b32(1), b32(2)]]
    assert len(rc10_leaf_0x11_12) == 12
    rc10_leaf_0x11_cbor = enc_cbor(rc10_leaf_0x11_12)
    decode_strict_cbor(rc10_leaf_0x11_cbor)
    rc10_leaf_0x15_4 = [12, 2, 15, [b32(1), b32(2)]]
    rc10_leaf_0x15_revoked_4 = [12, 0, 15, [b32(1), b32(2)]]
    assert len(rc10_leaf_0x15_4) == 4 and len(rc10_leaf_0x15_revoked_4) == 4
    rc10_leaf_0x15_cbor = enc_cbor(rc10_leaf_0x15_4)
    decode_strict_cbor(rc10_leaf_0x15_cbor)
    decode_strict_cbor(enc_cbor(rc10_leaf_0x15_revoked_4))

    # rc10 Multi-blob 0x02 FALSE_REJECT_PROOF covering 33-blob 0x22 GOAL_DECOMPOSE within TxEnvelope <= 128 KiB
    rc9_target_tx_cid = b32(0x15)
    rc9_case_id_n0 = sha256(enc_cbor(["LMR_CASE_V1", rc9_target_tx_cid, 0]))
    rc9_case_id_n1 = sha256(enc_cbor(["LMR_CASE_V1", rc9_target_tx_cid, 1]))
    assert rc9_case_id_n0 != rc9_case_id_n1
    rc9_tx_0x02_false_reject = [
        1,
        1,
        genesis_hash,
        w10_id,
        None,
        1,
        10,
        [0x02, [rc9_target_tx_cid, 5, 10 * Q, [[5, b32(0x55), 1024, b32(0x56)]]]],
        mldsa_sig,
    ]
    rc9_tx_0x02_cbor = enc_cbor(rc9_tx_0x02_false_reject)
    decode_strict_cbor(rc9_tx_0x02_cbor)
    rc10_manifest_33 = [[5, b32(0x100 + i), 65536 if i == 0 else 1024, b32(0x200 + i)] for i in range(33)]
    rc10_tx_0x02_33blob_hdr = [
        1,
        1,
        genesis_hash,
        w10_id,
        w10_pk_mldsa,
        2,
        10,
        [0x02, [rc9_target_tx_cid, 5, 10 * Q, rc10_manifest_33]],
        mldsa_sig,
    ]
    rc10_tx_0x02_33blob_hdr_cbor = enc_cbor(rc10_tx_0x02_33blob_hdr)
    decode_strict_cbor(rc10_tx_0x02_33blob_hdr_cbor)
    assert len(rc10_tx_0x02_33blob_hdr_cbor) <= 16 * K
    rc10_tx_0x02_33blob_env_bytes = (
        1 + len(rc10_tx_0x02_33blob_hdr_cbor) + 2 + len(enc_cbor(bytes(64 * K))) + 32 * len(enc_cbor(bytes(1024)))
    )
    assert rc10_tx_0x02_33blob_env_bytes <= 128 * K
    rc9_leaf_0x24_13 = [
        rc9_target_tx_cid,
        0,
        11,
        11,
        0,
        "mathlib-v4.36.0",
        b32(20),
        b32(20),
        [b32(1), b32(2)],
        [b32(1), b32(2)],
        [b32(11), b32(12), b32(20)],
        10 * Q,
        2,
    ]
    assert len(rc9_leaf_0x24_13) == 13
    decode_strict_cbor(enc_cbor(rc9_leaf_0x24_13))

    # 16. v1.0.0-rc12 Dual Export Profile (`PROP_ONLY` / `SLIM_ROUTE_C`) & `LMR_STUB_IFACE_V3` 6-element CBOR baseline
    empty_iface_v3_cbor = enc_cbor(["LMR_STUB_IFACE_V3", [], [], [], [], []])
    empty_iface_raw_v3_cbor = enc_cbor(["LMR_STUB_IFACE_RAW_V3", [], [], [], [], []])
    decode_strict_cbor(empty_iface_v3_cbor)
    decode_strict_cbor(empty_iface_raw_v3_cbor)

    # 17. v1.0.0-rc13/rc14 BlockHeader / BlockBody Separation + S2d Global WAN Block Dissemination
    topic_tx_id = sha256(enc_cbor(["LMR_GOSSIP_TX_V1", 1, genesis_hash]))
    topic_blk_id = sha256(enc_cbor(["LMR_GOSSIP_BLK_V1", 1, genesis_hash]))
    assert topic_tx_id != topic_blk_id

    max_block_header_bytes = 512
    max_block_body_bytes = 4 * M - 16 * K - 512
    assert max_block_body_bytes == 4_177_408

    s2d_schedule_lens = [1, 2_048, 262_144, 262_145, 1_048_576, max_block_body_bytes]
    s2d_fec_schedule = {}
    for ln in s2d_schedule_lens:
        fs, fk, fr, fsz = s2d_fec_params(ln)
        s2d_fec_schedule[str(ln)] = {
            "fec_scheme": fs,
            "k": fk,
            "r": fr,
            "total_shards": fk + fr,
            "shard_size": fsz,
            "pad_bytes": fk * fsz - ln,
        }
    assert s2d_fec_schedule["2048"] == {"fec_scheme": 0, "k": 1, "r": 0, "total_shards": 1, "shard_size": 2048, "pad_bytes": 0}
    assert s2d_fec_schedule["262144"] == {"fec_scheme": 0, "k": 1, "r": 0, "total_shards": 1, "shard_size": 262144, "pad_bytes": 0}
    assert s2d_fec_schedule["262145"] == {"fec_scheme": 1, "k": 2, "r": 1, "total_shards": 3, "shard_size": 131073, "pad_bytes": 1}
    assert s2d_fec_schedule["1048576"] == {"fec_scheme": 1, "k": 4, "r": 1, "total_shards": 5, "shard_size": 262144, "pad_bytes": 0}
    assert s2d_fec_schedule["4177408"] == {"fec_scheme": 1, "k": 16, "r": 4, "total_shards": 20, "shard_size": 261088, "pad_bytes": 0}

    # Deterministic full-size 4,177,408 B (16+4, 0-pad) BlockBody RS-FEC encode + 4-erasure decode proof
    rs_full_body_raw = bytes((i * 131 + (i >> 8) * 17 + 42) & 0xFF for i in range(max_block_body_bytes))
    rs_full_body_hash = sha256(rs_full_body_raw)
    rs_scheme, rs_k, rs_r, rs_shard_sz, rs_shards = s2d_rs_encode(rs_full_body_raw)
    assert (rs_scheme, rs_k, rs_r, rs_shard_sz, len(rs_shards)) == (1, 16, 4, 261_088, 20)
    rs_shard_hashes = [sha256(s) for s in rs_shards]
    # Drop 4 data shards (0, 5, 11, 15) and reconstruct from remaining 12 data + 4 parity shards
    erased_set = {0, 5, 11, 15}
    rs_subset = {idx: rs_shards[idx] for idx in range(20) if idx not in erased_set}
    rs_recovered = s2d_rs_decode(len(rs_full_body_raw), rs_subset)
    assert rs_recovered == rs_full_body_raw and sha256(rs_recovered) == rs_full_body_hash

    # Small inline 2 KiB fast-path BlockBody (fec_scheme=0, k=1, r=0, inline_body_opt=Some(2048 B))
    small_inline_raw = bytes((i * 73 + 9) & 0xFF for i in range(2_048))
    small_inline_hash = sha256(small_inline_raw)
    sm_scheme, sm_k, sm_r, sm_sz, sm_shards = s2d_rs_encode(small_inline_raw)
    assert (sm_scheme, sm_k, sm_r, sm_sz) == (0, 1, 0, 2_048)
    assert s2d_rs_decode(2_048, {0: sm_shards[0]}) == small_inline_raw

    # Empty 9-field BlockBody tuple baseline
    empty_block_body = [[] for _ in range(9)]
    empty_block_body_cbor = enc_cbor(empty_block_body)
    decode_strict_cbor(empty_block_body_cbor)
    assert len(empty_block_body) == 9 and len(empty_block_body_cbor) == 10

    # 16-field BlockHeader (typical mainnet & worst-case u64::MAX/u32::MAX with BLS12-381 96B SeedReveal)
    bls_reveal_96 = [1, bytes([0xD1]) * 96]
    assert len(enc_cbor(bls_reveal_96)) == 100
    header_typical = [
        genesis_hash,
        100_000,
        genesis_state_hash,
        seed_node_ids[0],
        0,
        1_770_000_000,
        rs_full_body_hash,
        bls_reveal_96,
        roster_root_0,
        stubs_root_0,
        goals_root_0,
        gas_root_0,
        b32(0x55),
        1_000_000,
        1_000_000,
        2_000_000,
    ]
    header_typical_cbor = enc_cbor(header_typical)
    decode_strict_cbor(header_typical_cbor)
    header_typical_hash = sha256(header_typical_cbor)
    assert len(header_typical) == 16 and len(header_typical_cbor) <= max_block_header_bytes

    header_worst = [
        genesis_hash,
        U64_MAX,
        b32(0x11),
        seed_node_ids[0],
        2**32 - 1,
        U64_MAX,
        rs_full_body_hash,
        bls_reveal_96,
        roster_root_0,
        stubs_root_0,
        goals_root_0,
        gas_root_0,
        b32(0x55),
        U64_MAX,
        U64_MAX,
        U64_MAX,
    ]
    header_worst_cbor = enc_cbor(header_worst)
    decode_strict_cbor(header_worst_cbor)
    header_worst_hash = sha256(header_worst_cbor)
    assert len(header_worst) == 16 and len(header_worst_cbor) == 457 <= max_block_header_bytes

    header_inline = list(header_worst)
    header_inline[6] = small_inline_hash
    header_inline_cbor = enc_cbor(header_inline)
    decode_strict_cbor(header_inline_cbor)
    header_inline_hash = sha256(header_inline_cbor)
    assert len(header_inline_cbor) == 457

    # Exact 3-tuple Block = [BlockHeader, BlockBody, FinalityCert] worst-case sizes for W=4, 5, 7, 10 (ML-DSA-44)
    block_full_bytes_by_w = {}
    finality_cert_bytes_by_w = {}
    for w_cnt in (4, 5, 7, 10):
        fc_w = [2**32 - 1, [[b32(0xB0 + i), mldsa_sig] for i in range(w_cnt)]]
        fc_w_cbor = enc_cbor(fc_w)
        decode_strict_cbor(fc_w_cbor)
        finality_cert_bytes_by_w[str(w_cnt)] = len(fc_w_cbor)
        # Canonical CBOR of [header_worst, full_body_cbor_bytes, fc_w]: 0x83 (1B) + 457 + 4,177,408 + len(fc_w_cbor)
        block_full_bytes_by_w[str(w_cnt)] = 1 + len(header_worst_cbor) + max_block_body_bytes + len(fc_w_cbor)
    assert block_full_bytes_by_w["4"] <= 4 * M
    assert block_full_bytes_by_w["5"] <= 4 * M
    assert block_full_bytes_by_w["7"] > 4 * M
    assert block_full_bytes_by_w["10"] > 4 * M

    # 31-block StateSnapshotManifest certified_lookback_window.headers_sorted exact CBOR size
    fc_q4_mldsa = [2**32 - 1, [[b32(0xB0 + i), mldsa_sig] for i in range(4)]]
    fc_w5_mldsa = [2**32 - 1, [[b32(0xB0 + i), mldsa_sig] for i in range(5)]]
    lookback_31_q4_cbor = enc_cbor([[header_worst, fc_q4_mldsa] for _ in range(31)])
    lookback_31_w5_cbor = enc_cbor([[header_worst, fc_w5_mldsa] for _ in range(31)])
    decode_strict_cbor(lookback_31_q4_cbor)
    decode_strict_cbor(lookback_31_w5_cbor)
    assert len(lookback_31_q4_cbor) < 350 * K
    assert len(lookback_31_w5_cbor) < 420 * K

    # Consensus signing domain digests bound to header_hash (LMR_BLOCK_PROPOSE_V1 / PREVOTE / PRECOMMIT / ANNOUNCE)
    lmr_block_propose_digest = sha256(
        enc_cbor(["LMR_BLOCK_PROPOSE_V1", 1, genesis_hash, [U64_MAX, 2**32 - 1, seed_node_ids[0], header_worst_hash, None]])
    )
    lmr_prevote_digest = sha256(
        enc_cbor(["LMR_PREVOTE_V1", 1, genesis_hash, [U64_MAX, 2**32 - 1, header_worst_hash, seed_node_ids[0]]])
    )
    lmr_precommit_digest = sha256(
        enc_cbor(["LMR_PRECOMMIT_V1", 1, genesis_hash, [U64_MAX, 2**32 - 1, header_worst_hash, seed_node_ids[0]]])
    )
    ann_signer_id = b32(0xA1)
    ann_unsigned = [U64_MAX, header_worst_hash, len(rs_full_body_raw), 1, rs_shard_hashes]
    lmr_block_announce_digest = sha256(enc_cbor(["LMR_BLOCK_ANNOUNCE_V1", 1, genesis_hash, ann_unsigned]))

    # 8-field 0x82 BLOCK_FINALIZED_ANNOUNCE (embeds BlockHeader directly!) across W=5, 7, 10 (ML-DSA-44)
    s2d_0x82_large_bytes_by_w = {}
    s2d_0x82_inline2k_bytes_by_w = {}
    s2d_0x82_w5_tuple = None
    for w_cnt in (5, 7, 10):
        fc_w = [2**32 - 1, [[b32(0xB0 + i), mldsa_sig] for i in range(w_cnt)]]
        ann_large = [
            header_worst,
            len(rs_full_body_raw),
            1,
            rs_shard_hashes,
            fc_w,
            ann_signer_id,
            mldsa_sig,
            None,
        ]
        assert len(ann_large) == 8
        ann_large_cbor = enc_cbor(ann_large)
        decode_strict_cbor(ann_large_cbor)
        s2d_0x82_large_bytes_by_w[str(w_cnt)] = 1 + len(ann_large_cbor)
        assert s2d_0x82_large_bytes_by_w[str(w_cnt)] <= 32 * K
        if w_cnt == 5:
            s2d_0x82_w5_tuple = ann_large

        ann_inline = [
            header_inline,
            len(small_inline_raw),
            0,
            [small_inline_hash],
            fc_w,
            ann_signer_id,
            mldsa_sig,
            small_inline_raw,
        ]
        assert len(ann_inline) == 8
        ann_inline_cbor = enc_cbor(ann_inline)
        decode_strict_cbor(ann_inline_cbor)
        s2d_0x82_inline2k_bytes_by_w[str(w_cnt)] = 1 + len(ann_inline_cbor)
        assert s2d_0x82_inline2k_bytes_by_w[str(w_cnt)] <= 32 * K

    # 0x79 BLOCK_SHARD_PUSH worst-case (256 KiB max shard + W=5 0x82 announce_opt vs announce_opt=None)
    push_0x79_with_ann = [U64_MAX, header_worst_hash, 19, bytes([0xEE]) * (256 * K), s2d_0x82_w5_tuple]
    push_0x79_with_ann_bytes = 1 + len(enc_cbor(push_0x79_with_ann))
    push_0x79_bare = [U64_MAX, header_worst_hash, 19, bytes([0xEE]) * (256 * K), None]
    push_0x79_bare_bytes = 1 + len(enc_cbor(push_0x79_bare))
    decode_strict_cbor(enc_cbor(push_0x79_with_ann))
    decode_strict_cbor(enc_cbor(push_0x79_bare))
    assert push_0x79_with_ann_bytes <= 320 * K
    assert push_0x79_bare_bytes <= 264 * K

    # 0x7A BLOCK_SHARD_SYNC mode=1 (HAVE) and mode=2 (WANT_SHARD) keyed by header_hash
    sync_0x7a_have = [1, U64_MAX, header_worst_hash, (1 << 20) - 1]
    sync_0x7a_have_cbor = enc_cbor(sync_0x7a_have)
    sync_0x7a_want = [2, U64_MAX, header_worst_hash, 19]
    sync_0x7a_want_cbor = enc_cbor(sync_0x7a_want)
    decode_strict_cbor(sync_0x7a_have_cbor)
    decode_strict_cbor(sync_0x7a_want_cbor)
    assert 1 + len(sync_0x7a_have_cbor) <= 1 * K
    assert 1 + len(sync_0x7a_want_cbor) <= 1 * K

    # 20. rc17 Zero-ZK Per-Node 32 MiB Sector DRG + Sloth-256 PoRep Archive DA Vectors
    SLOTH_P = (1 << 256) - 189
    SLOTH_EXP = (SLOTH_P + 1) // 4
    assert SLOTH_P % 4 == 3

    def sloth256_encode(raw32: bytes, rounds: int) -> bytes:
        assert len(raw32) == 32
        z = int.from_bytes(raw32, "big")
        if z >= SLOTH_P:
            return raw32
        for _ in range(rounds):
            r = pow(z, SLOTH_EXP, SLOTH_P)
            if (r * r) % SLOTH_P == z:
                # Quadratic residue (or 0): choose even root
                z = r if (r & 1) == 0 else (SLOTH_P - r)
            else:
                # Non-residue: r^2 == -z (mod p); choose odd root
                z = r if (r & 1) == 1 else (SLOTH_P - r)
        return z.to_bytes(32, "big")

    def sloth256_decode(enc32: bytes, rounds: int) -> bytes:
        assert len(enc32) == 32
        y = int.from_bytes(enc32, "big")
        if y >= SLOTH_P:
            return enc32
        for _ in range(rounds):
            is_odd = (y & 1) == 1
            s = (y * y) % SLOTH_P
            y = (SLOTH_P - s) % SLOTH_P if is_odd else s
        return y.to_bytes(32, "big")

    def drg_parents(sector_id: int, k: int) -> list[int]:
        if k == 0:
            return []
        out = [k - 1]
        max_b = k.bit_length() - 1
        for j in (1, 2, 3):
            h = sha256(b"LMR_SEAL_DRG_V1" + sector_id.to_bytes(8, "big") + k.to_bytes(4, "big") + bytes([j]))
            b = int.from_bytes(h[0:4], "big") % (max_b + 1)
            lo = 1 << b
            hi_excl = min(1 << (b + 1), k + 1)
            dist = lo + (int.from_bytes(h[4:8], "big") % (hi_excl - lo))
            p_j = k - dist
            assert 0 <= p_j < k
            out.append(p_j)
        return out

    def seal_mask(node_id: bytes, sector_id: int, k: int, parent_vals: list[bytes]) -> bytes:
        buf = bytearray(b"LMR_SEAL_MASK_V1")
        buf.extend(node_id)
        buf.extend(sector_id.to_bytes(8, "big"))
        buf.extend(k.to_bytes(4, "big"))
        for pv in parent_vals:
            buf.extend(pv)
        return sha256(bytes(buf))

    def xor32(a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    def flat_merkle_root_and_proof(leaves: list[bytes], target_idx: int) -> tuple[bytes, list[bytes]]:
        assert leaves and 0 <= target_idx < len(leaves)
        level = list(leaves)
        idx = target_idx
        proof = []
        while len(level) > 1:
            if (idx & 1) == 0:
                if idx + 1 < len(level):
                    proof.append(level[idx + 1])
            else:
                proof.append(level[idx - 1])
            nxt = []
            for i in range(0, len(level), 2):
                if i + 1 < len(level):
                    nxt.append(sha256(b"\x01" + level[i] + level[i + 1]))
                else:
                    nxt.append(level[i])
            level = nxt
            idx >>= 1
        return level[0], proof

    def verify_flat_merkle(root: bytes, total: int, idx: int, leaf_hash: bytes, proof: list[bytes]) -> bool:
        if total == 0 or idx >= total:
            return False
        cur = leaf_hash
        cur_idx = idx
        cur_len = total
        p_it = iter(proof)
        while cur_len > 1:
            if (cur_idx & 1) == 0:
                if cur_idx + 1 < cur_len:
                    sib = next(p_it, None)
                    if sib is None:
                        return False
                    cur = sha256(b"\x01" + cur + sib)
            else:
                sib = next(p_it, None)
                if sib is None:
                    return False
                cur = sha256(b"\x01" + sib + cur)
            cur_idx >>= 1
            cur_len = (cur_len + 1) // 2
        return next(p_it, None) is None and cur == root

    # Test Sloth-256 bijection on QR, NQR, zero, p-1, and >= p tail (2^256 - 1)
    sloth_test_inputs = [
        bytes(32),
        (1).to_bytes(32, "big"),
        sha256(b"lemmarium-rc17-qr-nqr-sample-1"),
        sha256(b"lemmarium-rc17-qr-nqr-sample-2"),
        (SLOTH_P - 1).to_bytes(32, "big"),
        bytes([0xFF]) * 32,
    ]
    sloth_r4_hex = []
    for inp in sloth_test_inputs:
        enc = sloth256_encode(inp, 4)
        dec = sloth256_decode(enc, 4)
        assert dec == inp, "Sloth-256 roundtrip failed!"
        sloth_r4_hex.append(enc.hex())
    sloth_r20_sample = sloth256_encode(sha256(b"lemmarium-rc17-mainnet-20r"), 20)
    assert sloth256_decode(sloth_r20_sample, 20) == sha256(b"lemmarium-rc17-mainnet-20r")

    # Test DRG parents & full 2-chunk (256-node) sealed sector roundtrip
    rc17_node_id = sha256(b"rc17-archive-node-0")
    rc17_sector_chunks = 2
    rc17_sector_nodes = rc17_sector_chunks * 128
    rc17_raw_sector = b"".join(sha256(f"rc17-raw-node-{k}".encode()) for k in range(rc17_sector_nodes))
    rc17_sealed_nodes: list[bytes] = []
    for k in range(rc17_sector_nodes):
        ps = drg_parents(0, k)
        pvals = [rc17_sealed_nodes[p] for p in ps]
        mk = seal_mask(rc17_node_id, 0, k, pvals)
        raw_k = rc17_raw_sector[k * 32 : (k + 1) * 32]
        rc17_sealed_nodes.append(sloth256_encode(xor32(raw_k, mk), 4))
    rc17_sector_leaves = [sha256(b"\x00" + k.to_bytes(4, "big") + rc17_sealed_nodes[k]) for k in range(rc17_sector_nodes)]
    rc17_audit_k = 173
    rc17_sector_root, rc17_node_proof = flat_merkle_root_and_proof(rc17_sector_leaves, rc17_audit_k)
    rc17_super_leaf = sha256(b"\x00" + (0).to_bytes(8, "big") + rc17_sector_root)
    rc17_super_root, rc17_super_proof = flat_merkle_root_and_proof([rc17_super_leaf], 0)
    assert verify_flat_merkle(rc17_super_root, 1, 0, rc17_super_leaf, rc17_super_proof)
    assert verify_flat_merkle(rc17_sector_root, rc17_sector_nodes, rc17_audit_k, rc17_sector_leaves[rc17_audit_k], rc17_node_proof)
    rc17_audit_parents = drg_parents(0, rc17_audit_k)
    rc17_parent_vals = [rc17_sealed_nodes[p] for p in rc17_audit_parents]
    rc17_decoded_raw = xor32(
        sloth256_decode(rc17_sealed_nodes[rc17_audit_k], 4),
        seal_mask(rc17_node_id, 0, rc17_audit_k, rc17_parent_vals),
    )
    assert rc17_decoded_raw == rc17_raw_sector[rc17_audit_k * 32 : (rc17_audit_k + 1) * 32]
    # Wrong node_id (stealing another Archive's sealed node) MUST fail verification!
    rc17_thief_id = sha256(b"rc17-thief-archive")
    rc17_stolen_decoded = xor32(
        sloth256_decode(rc17_sealed_nodes[rc17_audit_k], 4),
        seal_mask(rc17_thief_id, 0, rc17_audit_k, rc17_parent_vals),
    )
    assert rc17_stolen_decoded != rc17_decoded_raw

    # Worst-case Mainnet ML-DSA-44 0x76 Sealed ArchiveAuditProof size budget (`<= 16 KiB`!)
    # 32 MiB Sector = 2^20 nodes (depth 20), 65,536 sealed sectors (depth 16), 4 KiB chunk (depth 6), 4 parents
    worst_seal_proof_tuple = [
        65_535,
        (1 << 20) - 1,
        bytes([0xAA]) * 32,
        [bytes([0xBB]) * 32] * 16,
        bytes([0xCC]) * 32,
        [bytes([0xDD]) * 32] * 20,
        [[bytes([0xEE]) * 32, [bytes([0x11]) * 32] * 20] for _ in range(4)],
    ]
    worst_0x76_tuple = [
        U64_MAX,
        rc17_node_id,
        bytes([0x22]) * 32,
        32,
        1,
        63,
        bytes([0x33]) * 4096,
        [bytes([0x44]) * 32] * 6,
        worst_seal_proof_tuple,
        [2, bytes([0x55]) * 2420],
    ]
    worst_0x76_frame_bytes = 1 + len(enc_cbor(worst_0x76_tuple))
    decode_strict_cbor(enc_cbor(worst_0x76_tuple))
    assert worst_0x76_frame_bytes <= 16 * K, f"0x76 worst frame {worst_0x76_frame_bytes} > 16 KiB"

    leaf_0x07_cbor = enc_cbor([1, rc17_super_root])
    decode_strict_cbor(leaf_0x07_cbor)

    return {
        "spec_version": "v1.0.0-rc17",
        "cbor_vectors": {
            "rfc8949_map_key_order": {"input": map_sorted, "hex": enc_cbor(map_sorted).hex()},
            "wallet_leaf_0x31_u64_bitmap": {"tuple": bitmap_leaf, "hex": enc_cbor(bitmap_leaf).hex()},
            "wallet_leaf_0x31_u64_slot64": {"tuple": bitmap_leaf_slot64, "hex": enc_cbor(bitmap_leaf_slot64).hex()},
            "enum_23_1byte": {"tuple": enum_23, "hex": enc_cbor(enum_23).hex()},
            "enum_24_2byte": {"tuple": enum_24, "hex": enc_cbor(enum_24).hex()},
            "enum_0xf0_devnet_airdrop": {
                "hex_prefix": enc_cbor(enum_f0)[:6].hex(),
                "total_bytes": len(enc_cbor(enum_f0)),
            },
            "tx_0x10_first_spend_mldsa44": {
                "total_bytes": len(tx_0x10_first_mldsa_cbor),
                "sha256": sha256(tx_0x10_first_mldsa_cbor).hex(),
            },
            "tx_0x10_transfer_memo_none": {
                "total_bytes": len(tx_0x10_none_cbor),
                "sha256": sha256(tx_0x10_none_cbor).hex(),
            },
            "tx_0x10_transfer_memo_some_123456789": {
                "total_bytes": len(tx_0x10_some_cbor),
                "sha256": sha256(tx_0x10_some_cbor).hex(),
            },
            "tx_0x10_transfer_memo_max_u64": {
                "total_bytes": len(tx_0x10_max_cbor),
                "sha256": sha256(tx_0x10_max_cbor).hex(),
            },
            "tx_0x10_transfer_ed25519_compat": {
                "total_bytes": len(tx_0x10_ed25519_cbor),
                "sha256": sha256(tx_0x10_ed25519_cbor).hex(),
            },
        },
        "d12_merkle_vectors": {
            "empty_tree_root_sha256": EMPTY_TREE_ROOT.hex(),
            "leaf0_sha256": merkle_leaf(*m_entries[0]).hex(),
            "odd_3leaf_root_sha256": m_root.hex(),
        },
        "jmt_state_tree_vectors": {
            "empty_tree_root_sha256": EMPTY_TREE_ROOT.hex(),
            "jmt_1leaf_root_sha256": jmt_1leaf_root.hex(),
            "jmt_3leaf_root_sha256": jmt_3leaf_root.hex(),
            "jmt_4leaf_deep_root_sha256": jmt_4leaf_root.hex(),
            "all_6_and_24_permutations_invariant": True,
            "inclusion_leaf0_depth": len(jmt_inc_proof0[1]),
            "inclusion_leaf0_proof_cbor_hex": jmt_inc_proof0_cbor.hex(),
            "inclusion_deep_leaf2_depth": len(jmt_inc_proof_deep[1]),
            "non_existence_case1_empty_slot_key_hex": jmt_case1_key.hex(),
            "non_existence_case1_depth": len(jmt_case1_proof[1]),
            "non_existence_case1_proof_cbor_hex": jmt_case1_cbor.hex(),
            "non_existence_case2_compressed_leaf_key_hex": jmt_case2_key.hex(),
            "non_existence_case2_depth": len(jmt_case2_proof[1]),
            "non_existence_case2_proof_cbor_hex": jmt_case2_cbor.hex(),
            "forged_proofs_rejected": True,
        },
        "c02_genesis_state0_vector": {
            "state_tree_algorithm": "BINARY_SMT_JMT_256_MSB_V1",
            "genesis_hash": genesis_hash.hex(),
            "genesis_goals_merkle_root": genesis_goals_root.hex(),
            "roster_merkle_root_0": roster_root_0.hex(),
            "stubs_merkle_root_0": stubs_root_0.hex(),
            "goals_merkle_root_0": goals_root_0.hex(),
            "gas_merkle_root_0": gas_root_0.hex(),
            "genesis_state_hash": genesis_state_hash.hex(),
            "genesis_seed_fields": 4,
            "roster_0x01_leaf_fields": 10,
            "roster_0x02_leaf_fields": 4,
            "roster_0x05_removed": True,
            "tx_header_slots": 9,
            "wallet_0x31_slots": 4,
            "gas_singleton_0x30_fields": len(gas_singleton_0),
            "zero_ip_on_chain": True,
        },
        "a2_bond_seats_and_0x11_vectors": {
            "node_register_spec_slots": 9,
            "bench_attestation_removed_from_chain": True,
            "tx_0x11_node_bond_register_bytes": len(tx_0x11_reg_cbor),
            "tx_0x11_node_bond_register_sha256": sha256(tx_0x11_reg_cbor).hex(),
            "tx_0x11_node_bond_topup_bytes": len(tx_0x11_topup_cbor),
            "tx_0x11_node_bond_topup_sha256": sha256(tx_0x11_topup_cbor).hex(),
            "lmr_node_reg_v1_digest": lmr_node_reg_digest.hex(),
            "lmr_bls_pop_v1_digest": lmr_bls_pop_digest.hex(),
            "lmr_peer_hello_v1_digest": lmr_peer_hello_digest.hex(),
            "peer_hello_0x40_mldsa44_frame_bytes": peer_hello_0x40_frame_bytes,
            "vrf_top_4_expected_order": vrf_expected_4,
            "all_120_permutations_verified": True,
            "phase6_4seat_defer_no_join": {"final_roster": a2_guard_defer_roster, "deferred": a2_guard_defer},
            "phase6_4seat_swap_1_join_2_drops": {"final_roster": a2_guard_swap_roster, "deferred": a2_guard_swap_defer},
        },
        "d04_block_propose_budget": {
            "block_header_limit_bytes": max_block_header_bytes,
            "block_body_limit_bytes": max_block_body_bytes,
            "block_finalized_limit_bytes": 4 * M,
            "round0_max_body_bytes": 8 * M - 16 * K,
            "repropose_reserve_bytes": 16 * K,
            "round_u32max_5sig_mldsa44_delta_bytes": d04_delta,
            "total_limit_bytes": 8 * M,
        },
        "d09_rounding_vectors": {
            "cross_route_cap_bps": 10000,
            "cross_route_fixed_point_scale": str(CROSS_ROUTE_SCALE),
            "cross_route_100000000003_7000_6000": {
                "pool": "100000000003",
                "weights_bps": [7000, 6000],
                "claims": [str(x) for x in d09_shares],
                "winner": str(d09_win),
            },
            "single_route_anti_theft_4800_4800": {
                "pool": "100000000000",
                "weights_bps": [4800, 4800],
                "claims": [str(x) for x in d09_anti_theft_shares],
                "winner": str(d09_anti_theft_win),
            },
            "mode2_unsolved_parent_grandchild": {
                "pool": str(100 * Q),
                "payouts": {k: str(v) for k, v in m2_unsolved_parent_pay.items()},
                "winner": str(m2_unsolved_parent_win),
            },
            "mode2_partial_leaf_no_windfall": {
                "pool": str(15 * Q),
                "payouts": {k: str(v) for k, v in m2_partial_leaf_pay.items()},
                "winner": str(m2_partial_leaf_win),
            },
            "mode2_subtree_cap_anti_inflation": {
                "pool": str(100 * Q),
                "payouts": {k: str(v) for k, v in m2_subtree_cap_pay.items()},
                "winner": str(m2_subtree_cap_win),
            },
            "zero_weight_skip_6000000001": {
                "pool": "6000000001",
                "weights_bps": [0, 5000, 5000],
                "payouts": [str(x) for x in d09_zero],
            },
        },
        "d11_fee_controller_vectors": {
            "effective_capacity_4node_m3": cap_4node_m3,
            "effective_capacity_10node_m3": cap_10node_m3,
            "effective_capacity_4node_m5": cap_4node_m5,
            "channel_a": {k: str(v) for k, v in ch_a.items()},
            "channel_b": ch_b,
        },
        "rc6_resource_limit_vectors": {
            "wall_clock_sec_by_cu": {
                "1": calc_wall_clock_timeout_sec(1),
                "48": calc_wall_clock_timeout_sec(48),
                "60": calc_wall_clock_timeout_sec(60),
                "180": calc_wall_clock_timeout_sec(180),
                "300": calc_wall_clock_timeout_sec(300),
            },
            "commit_grace_ms_by_elapsed": {
                "10000": calc_commit_grace_ms(10_000),
                "60000": calc_commit_grace_ms(60_000),
                "300000": calc_commit_grace_ms(300_000),
                "900000": calc_commit_grace_ms(900_000),
            },
            "reject_kind_6_split_30000000003": {
                "total_comp": str(30 * Q + 3),
                "proposer_share": str(r6_prop),
                "burned_comp": str(r6_burn),
                "checker_share": str(r6_chk),
            },
        },
        "n05_nested_wire_budgets": {
            "header_bytes": 16 * K,
            "max_top_level_decls": 128,
            "outcome_limit_bytes": 32 * K,
            "max_axioms": 16,
            "max_axiom_name_bytes": 128,
            "reject_0x81_frame_bytes_by_signers": reject_sizes_by_signers,
            "reject_0x81_limit_bytes": 64 * K,
            "pass_0x80_envelope_bytes_by_signers": pass_envelope_by_signers,
            "pass_0x80_limit_bytes": 256 * K,
            "tx_envelope_0x22_worst_bytes": env_0x22_worst_bytes,
            "tx_envelope_limit_bytes": 128 * K,
            "reveal_0x53_worst_bytes": reveal_0x53_worst_bytes,
            "reveal_0x53_limit_bytes": 64 * K,
            "want_proposal_0x65_worst_bytes": want_prop_0x65_frame_bytes,
            "want_proposal_0x65_limit_bytes": 1 * K,
            "double_sign_report_0x66_worst_bytes": ds_report_0x66_frame_bytes,
            "double_sign_report_0x66_limit_bytes": 16 * K,
            "review_cert_0x56_7sig_mldsa44_bytes": review_cert_0x56_7_bytes,
            "review_cert_0x56_limit_bytes": 32 * K,
            "peer_hello_0x40_mldsa44_bytes": peer_hello_0x40_frame_bytes,
            "peer_hello_0x40_limit_bytes": 8 * K,
            "six_merkle_siblings_raw_bytes": 6 * 32,
            "six_merkle_siblings_cbor_bytes": six_siblings_cbor_bytes,
        },
        "wave5_state_and_e01_vectors": {
            "c01_route_id_r1": rid_r1.hex(),
            "c01_route_id_r2": rid_r2.hex(),
            "e01_claim_id_zero_B": cid_b.hex(),
            "e01_claim_id_zero_C": cid_c.hex(),
            "e01_odd_pool_11_payouts": {k: str(v) for k, v in sorted(e01_odd_pay.items())},
            "e01_2level_tree_payouts": {k: str(v) for k, v in sorted(e01_tree_pay.items())},
            "e01_2level_tree_winner": str(e01_tree_win),
            "c10_due_le_h_first_release_block": c10_released[0],
        },
        "b_group_reward_routing_vectors": {
            "min_earned_bond_floor_lemma": str(MIN_EARNED_BOND_FLOOR_LEMMA),
            "default_bond_cap_lemma": str(DEFAULT_BOND_CAP_LEMMA),
            "default_bond_ratio_bps": DEFAULT_BOND_RATIO_BPS,
            "default_bucket_width": DEFAULT_BUCKET_WIDTH,
            "odd_3_lemma_split": {"to_bond": str(odd_bond), "to_queue": str(odd_queue)},
            "partial_cap_24_plus_6_qed": {"to_bond": str(edge_bond), "to_queue": str(edge_queue)},
            "calibration_4arch_full_bond_block": b_full_blk,
            "calibration_4arch_first_mature_block": 1500,
            "calibration_4arch_first_bucket_lemma": str(b_buckets[1500]),
            "calibration_4arch_transition_bucket_1680_lemma": str(b_buckets[1680]),
            "calibration_4arch_full_speed_bucket_1740_lemma": str(b_buckets[1740]),
            "leaf_0x33_key_bytes": len(key_0x33_old),
            "leaf_0x33_entry_cbor_bytes": len(leaf_0x33_cbor),
            "leaf_0x33_sha256": jmt_leaf_hash(sha256(key_0x33_old), sha256(val_0x33_old)).hex(),
            "lip_raise_25_to_100_zero_migration": {
                "n0_bond_kept": str(lip_bonds_up["n0"]),
                "next_6qed_split": {"to_bond": str(up_tb), "to_queue": str(up_tq)},
            },
            "lip_lower_100_to_50_at_5760": {
                "n0_new_bond": str(lip_bonds_down["n0"]),
                "n0_refund_mature_block": lip_refunds_down["n0"][0],
                "n0_refund_excess": str(lip_refunds_down["n0"][1]),
                "below_25_qed_floor_rejected": True,
            },
        },
        "simplify_bundle_vectors": {
            "tx_header_slots": 9,
            "node_leave_0x31_empty_hex": node_leave_0x31.hex(),
            "node_heartbeat_0x32_3field_bytes": len(node_hb_0x32),
            "flexible_commit_deposits_by_window": flex_commit_deposits,
            "phase5b_same_block_sub_order": ["0=direct", "1=route", "2=commit"],
            "fixed_archive_da_per_node_by_count": fixed_archive_da,
        },
        "wave6_final_audit_vectors": {
            "a01_boundary_routing": {
                "r0": {"to_bond": str(a01_r0[0]), "to_queue": str(a01_r0[1])},
                "r1": {"to_bond": str(a01_r1[0]), "to_queue": str(a01_r1[1])},
                "r3": {"to_bond": str(a01_r3[0]), "to_queue": str(a01_r3[1])},
                "room_1_lemma_r10": {"to_bond": str(a01_room1[0]), "to_queue": str(a01_room1[1])},
            },
            "a02_closure_and_decls_derivation": {
                "direct_close_cbor_hex": a02_direct_cbor.hex(),
                "direct_close_event_id": a02_direct_close_id.hex(),
                "direct_plan_id_epoch0": a02_direct_plan_e0.hex(),
                "direct_plan_id_epoch1": a02_direct_plan_e1.hex(),
                "route_close_cbor_hex": a02_route_cbor.hex(),
                "route_close_event_id": a02_route_close_id.hex(),
                "route_plan_id_epoch0": a02_route_plan_e0.hex(),
                "exported_decls_empty_cbor_hex": a02_decls_empty_cbor.hex(),
                "exported_decls_empty_hash": a02_decls_empty_hash.hex(),
                "exported_decls_2_cbor_hex": a02_decls_2_cbor.hex(),
                "exported_decls_2_hash": a02_decls_2_hash.hex(),
            },
            "a03_phase5a_goal_recheck_order": [[d, gid] for d, gid in a03_sorted],
            "a04_unified_unlock_and_101_split": {
                "phase5a_closed11_da2_delay10": a04_phase5a_unlock,
                "late_da_closed1_da4_delay10": a04_late_da_unlock,
                "small_pool_delay0": a04_small_unlock,
                "missing_da_returns_null": a04_pending_da_unlock,
                "root_101_lemma_25pct_comp_vs_winner": {"comp": str(a04_101_comp), "winner": str(a04_101_win)},
            },
            "b05_option_a_single_net_cap_migration": {
                "100_to_50_to_100": {"final_bond": str(b05_noop_bond), "migrated_excess": str(b05_noop_excess)},
                "100_to_50_to_70": {"final_bond": str(b05_net_bond), "migrated_excess": str(b05_net_excess)},
            },
            "c03_archivable_list_5tuple_cbor_bytes": c03_sizes,
            "c05_leaf_0x33_cbor_bytes_by_amount": c05_leaf_sizes,
            "c05_bucket_maturity_delay_range": [min(c05_delays), max(c05_delays)],
        },
        "delta_economic_ratchet_vectors": {
            "ema_1epoch_alpha_1_8": {
                "surge_10x_epoch_end": str(ema_surge_10x),
                "calm_floor_clamped": str(ema_calm_floor),
                "cool_one_epoch": str(ema_cool_step),
            },
            "goal_commit_curve_a_deposits": {
                "escrow_10k_ema_0_001": commit_curve_a_10k,
                "escrow_180k_ema_0_001": commit_curve_a_180k,
                "escrow_1m_ema_0_001": commit_curve_a_1m,
                "escrow_10k_ema_0_01": commit_curve_a_10k_ema10x,
            },
            "proof_challenge_compute_bonds": chal_bonds,
            "proof_challenge_odd_dismissed_split": {
                "bond": str(42 * Q + 1),
                "reviewers_pool": str(odd_chal_rev),
                "burn": str(odd_chal_burn),
            },
            "ratchet_thresholds_by_ema": ratchet_thresholds,
        },
        "rc9_consensus_slimming_vectors": {
            "protocol_tags_total": 39,
            "signature_domains_total": 17,
            "crypto_agility_algorithms": {"1": "ED25519_COMPAT", "2": "ML_DSA_44_FIPS204_DEFAULT"},
            "w10_mldsa44_wallet_id": w10_id.hex(),
            "node5_mldsa44_node_id": node5_id.hex(),
            "pubkey_cache_saving_bytes_per_tx": len(tx_0x10_first_mldsa_cbor) - len(tx_0x10_none_cbor),
            "review_panel_v1": {"size": 5, "quorum": 4},
            "dynamic_instant_and_flagship_payout_gate": rc10_gate_matrix,
            "unified_u64_window_64_final": {"base_seq": w_base, "bitmap": w_bm},
            "want_proposal_0x65_cbor_hex": want_prop_0x65_cbor.hex(),
            "want_proposal_0x65_frame_bytes": want_prop_0x65_frame_bytes,
            "double_sign_report_0x66_frame_bytes": ds_report_0x66_frame_bytes,
            "double_sign_report_0x66_sha256": sha256(ds_report_0x66_cbor).hex(),
            "lmr_whistleblower_v1_digest": lmr_whistleblower_digest.hex(),
            "challenge_0x02_false_reject_bytes": len(rc9_tx_0x02_cbor),
            "challenge_0x02_false_reject_sha256": sha256(rc9_tx_0x02_cbor).hex(),
            "challenge_0x02_33blob_hdr_bytes": len(rc10_tx_0x02_33blob_hdr_cbor),
            "challenge_0x02_33blob_env_bytes": rc10_tx_0x02_33blob_env_bytes,
            "stub_leaf_0x11_slots": 12,
            "stub_leaf_0x11_cbor_bytes": len(rc10_leaf_0x11_cbor),
            "reject_leaf_0x15_slots": 4,
            "reject_leaf_0x15_cbor_bytes": len(rc10_leaf_0x15_cbor),
            "lmr_case_v1_nonce0": rc9_case_id_n0.hex(),
            "lmr_case_v1_nonce1": rc9_case_id_n1.hex(),
            "dispute_case_0x24_leaf_slots": 13,
            "dispute_case_0x24_cbor_bytes": len(enc_cbor(rc9_leaf_0x24_13)),
            "archive_da_capped_sampling_option_c": {
                "default_sample_k": 16,
                "lip_range": [1, 1024],
                "seed_tag": "LMR_SEL_ARCH_REWARD_V1",
                "m4_k16_fast_path_count": len(arch_rec_4_k16),
                "m20_k16_sampled_count": len(arch_rec_20_k16),
                "m20_k16_perm_invariant": arch_rec_20_k16 == arch_rec_20_k16_rev,
                "m20_k16_top3_node_ids_hex": [x.hex() for x in arch_rec_20_k16[:3]],
                "m20_k1_lottery_matches_top1": arch_rec_20_k1 == [arch_rec_20_k16[0]],
                "m20_k32_lip_fast_path_count": len(arch_rec_20_k32),
                "m20_k16_odd_pool_1qed_plus_7_payouts": [str(x) for x in arch_pay_20_k16],
            },
            "blind_lip_feature_gate_v2": {
                "lockin_threshold_bps": 8000,
                "advisory_alert_threshold_bps": 2500,
                "grace_epochs": 3,
                "state_0x04_states": {"2": "LOCKED_IN", "3": "ACTIVE"},
                "tally_3of5_60pct_writes_zero_leaves": lip_3of5_no_lock == {},
                "tally_4of5_80pct_activate_epoch": lip_4of5_lock[42][1],
                "tally_existing_idempotent_skip": lip_already_in_0x04 == {},
                "leaf_0x04_locked_cbor_hex": lip_0x04_locked_cbor.hex(),
                "leaf_0x04_active_cbor_hex": lip_0x04_active_cbor.hex(),
            },
            "audit1_remediation_vectors": {
                "a1_max_archive_audits_per_block": 256,
                "a3_0x82_full_ml_dsa44_bytes_by_w": a3_0x82_bytes_by_w,
                "a3_0x64_max_frame_bytes": a3_0x64_max_bytes,
                "l3_post_phase1_fee_example_lemma": l3_post_phase1_fee,
                "j6_leaf_0x25_slots": 10,
                "j6_leaf_0x25_cbor_bytes": len(j6_leaf_0x25_10_cbor),
                "wall_clock_lip_slack_bps_default": 2_000,
                "wall_clock_300cu_by_slack_bps": {
                    "1000": calc_wall_clock_timeout_sec(300, slack_bps=1_000),
                    "2000": calc_wall_clock_timeout_sec(300, slack_bps=2_000),
                    "5000": calc_wall_clock_timeout_sec(300, slack_bps=5_000),
                },
            },
        },
        "h10_l01_canonical_source_vectors": {
            "legacy_combined": {
                "raw": raw_src,
                "canonical": canon_src,
                "canonical_sha256": sha256(canon_src.encode("utf-8")).hex(),
                "idempotent": True,
            },
            "lean436_edge_cases": lex_results,
            "invalid_reject_cases": [c["name"] for c in invalid_lex_cases],
        },
        "invalid_cbor_reject_vectors": invalid_cbor,
        "rc12_dual_profile_harness_vectors": {
            "export_profiles": {"0": "PROP_ONLY", "1": "SLIM_ROUTE_C"},
            "mainnet_v1_default_export_profile": 0,
            "prop_only_public_exports_range": [1, 128],
            "max_toplevel_decls": 128,
            "max_stub_raw_bytes": 65536,
            "empty_stub_iface_v3_cbor_hex": empty_iface_v3_cbor.hex(),
            "empty_stub_iface_v3_sha256": sha256(empty_iface_v3_cbor).hex(),
            "empty_stub_iface_raw_v3_cbor_hex": empty_iface_raw_v3_cbor.hex(),
            "empty_stub_iface_raw_v3_sha256": sha256(empty_iface_raw_v3_cbor).hex(),
        },
        "rc13_s2d_global_wan_vectors": {
            "topic_tx_id_sha256": topic_tx_id.hex(),
            "topic_blk_id_sha256": topic_blk_id.hex(),
            "gossip_tx_max_message_bytes": 262_144 + 1_024,
            "gossip_blk_max_message_bytes": 32_768 + 1_024,
            "gossip_subscription_capacity_min": 2_048,
            "max_block_announce_gossip_bytes": 32 * K,
            "max_inline_block_body_bytes": 2 * K,
            "max_block_shard_push_frame_bytes": 320 * K,
            "max_block_shard_sync_req_bytes": 1 * K,
            "announce_0x82_fields": 8,
            "lmr_block_announce_v1_digest": lmr_block_announce_digest.hex(),
            "announce_0x82_large_20shards_bytes_by_w": s2d_0x82_large_bytes_by_w,
            "announce_0x82_inline_2kib_bytes_by_w": s2d_0x82_inline2k_bytes_by_w,
            "push_0x79_256k_with_w5_announce_bytes": push_0x79_with_ann_bytes,
            "push_0x79_256k_bare_bytes": push_0x79_bare_bytes,
            "sync_0x7a_have_frame_bytes": 1 + len(sync_0x7a_have_cbor),
            "sync_0x7a_have_cbor_hex": sync_0x7a_have_cbor.hex(),
            "sync_0x7a_want_frame_bytes": 1 + len(sync_0x7a_want_cbor),
            "sync_0x7a_want_cbor_hex": sync_0x7a_want_cbor.hex(),
            "fec_schedule_by_body_len": s2d_fec_schedule,
            "rs_gf256_cauchy_poly_hex": "0x11d",
            "rs_full_4177408b_body_sha256": rs_full_body_hash.hex(),
            "rs_full_4177408b_data_shard0_sha256": rs_shard_hashes[0].hex(),
            "rs_full_4177408b_parity_shards_sha256": [h.hex() for h in rs_shard_hashes[16:20]],
            "rs_full_4177408b_4erasure_recovered_exact": True,
        },
        "rc14_block_header_body_vectors": {
            "block_header_fields": 16,
            "block_body_fields": 9,
            "block_outer_fields": 3,
            "max_block_header_bytes": max_block_header_bytes,
            "max_block_body_bytes": max_block_body_bytes,
            "empty_block_body_cbor_hex": empty_block_body_cbor.hex(),
            "empty_block_body_sha256": sha256(empty_block_body_cbor).hex(),
            "header_typical_cbor_bytes": len(header_typical_cbor),
            "header_typical_sha256": header_typical_hash.hex(),
            "header_worst_cbor_bytes": len(header_worst_cbor),
            "header_worst_cbor_hex": header_worst_cbor.hex(),
            "header_worst_sha256": header_worst_hash.hex(),
            "header_inline_sha256": header_inline_hash.hex(),
            "lmr_block_propose_v1_digest": lmr_block_propose_digest.hex(),
            "lmr_prevote_v1_digest": lmr_prevote_digest.hex(),
            "lmr_precommit_v1_digest": lmr_precommit_digest.hex(),
            "finality_cert_ml_dsa44_bytes_by_w": finality_cert_bytes_by_w,
            "block_full_ml_dsa44_bytes_by_w": block_full_bytes_by_w,
            "snapshot_lookback_31_headers_q4_mldsa44_bytes": len(lookback_31_q4_cbor),
            "snapshot_lookback_31_headers_w5_mldsa44_bytes": len(lookback_31_w5_cbor),
        },
        "rc17_archive_sector_seal_vectors": {
            "sloth_prime_hex": f"{SLOTH_P:064x}",
            "mainnet_seal_sector_chunks": 8192,
            "mainnet_seal_sloth_rounds": 20,
            "mainnet_seal_grace_blocks": 10,
            "max_0x76_frame_bytes": 16 * K,
            "worst_0x76_mldsa44_sealed_frame_bytes": worst_0x76_frame_bytes,
            "leaf_0x07_slots": 2,
            "leaf_0x07_sample_cbor_hex": leaf_0x07_cbor.hex(),
            "heartbeat_0x32_slots": 4,
            "audit_0x76_slots": 10,
            "seal_audit_proof_slots": 7,
            "sloth256_r4_outputs_hex": sloth_r4_hex,
            "sloth256_r20_sample_hex": sloth_r20_sample.hex(),
            "drg_parents_s0_k1": drg_parents(0, 1),
            "drg_parents_s0_k7": drg_parents(0, 7),
            "drg_parents_s0_k173": rc17_audit_parents,
            "drg_parents_s0_k100000": drg_parents(0, 100000),
            "sample_2chunk_sector0_root_hex": rc17_sector_root.hex(),
            "sample_2chunk_super_root_hex": rc17_super_root.hex(),
            "sample_2chunk_node173_sealed_hex": rc17_sealed_nodes[rc17_audit_k].hex(),
            "stolen_node_id_rejected": True,
        },
    }


def main() -> None:
    out_path = Path(__file__).parent / "golden_vectors.json"
    computed = build_vectors()
    if "--generate" in sys.argv:
        out_path.write_text(json.dumps(computed, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Generated {out_path} ({out_path.stat().st_size:,} bytes)")
        return
    loaded = json.loads(out_path.read_text(encoding="utf-8"))
    assert loaded == computed, "Golden vectors mismatch!"
    assert loaded["spec_version"] == "v1.0.0-rc17"
    assert loaded["cbor_vectors"]["wallet_leaf_0x31_u64_bitmap"]["hex"] == "84000002f6"
    assert loaded["cbor_vectors"]["wallet_leaf_0x31_u64_slot64"]["hex"] == "8400001b8000000000000000f6"
    assert loaded["cbor_vectors"]["enum_0xf0_devnet_airdrop"]["total_bytes"] == 38
    assert loaded["cbor_vectors"]["tx_0x10_first_spend_mldsa44"]["total_bytes"] - loaded["cbor_vectors"]["tx_0x10_transfer_memo_none"]["total_bytes"] == 1316
    assert loaded["c02_genesis_state0_vector"]["genesis_seed_fields"] == 4
    assert loaded["c02_genesis_state0_vector"]["roster_0x01_leaf_fields"] == 10
    assert loaded["c02_genesis_state0_vector"]["roster_0x02_leaf_fields"] == 4
    assert loaded["c02_genesis_state0_vector"]["roster_0x05_removed"] is True
    assert loaded["c02_genesis_state0_vector"]["tx_header_slots"] == 9
    assert loaded["c02_genesis_state0_vector"]["wallet_0x31_slots"] == 4
    assert loaded["c02_genesis_state0_vector"]["gas_singleton_0x30_fields"] == 10
    assert loaded["c02_genesis_state0_vector"]["zero_ip_on_chain"] is True
    assert loaded["a2_bond_seats_and_0x11_vectors"]["all_120_permutations_verified"] is True
    assert loaded["a2_bond_seats_and_0x11_vectors"]["phase6_4seat_defer_no_join"]["deferred"] == ["N1"]
    assert loaded["a2_bond_seats_and_0x11_vectors"]["phase6_4seat_swap_1_join_2_drops"]["final_roster"] == ["N2", "N3", "N4", "N5"]
    assert loaded["d11_fee_controller_vectors"]["channel_a"]["idle_floor_clamp_0_001_qed"] == "1000000"
    assert loaded["d11_fee_controller_vectors"]["channel_a"]["decay_from_0_002_qed_idle"] == "1900000"
    assert loaded["d11_fee_controller_vectors"]["channel_b"]["u_2048_fee_lemma"] == 4000000
    assert loaded["d11_fee_controller_vectors"]["channel_b"]["option_a_ed25519_1024_bytes_256k"] == 10000
    assert loaded["d11_fee_controller_vectors"]["channel_b"]["option_a_mldsa_first_spend_1000_bytes_3880k_u_eff"] == 1895
    assert loaded["d11_fee_controller_vectors"]["channel_b"]["option_a_mldsa_first_spend_1000_bytes_3880k_mult"] == 18505
    assert loaded["d11_fee_controller_vectors"]["channel_b"]["option_a_mldsa_first_spend_1000_bytes_3880k_fee_lemma"] == 3701000
    assert loaded["d11_fee_controller_vectors"]["channel_b"]["option_a_full_4mib_block_body_bytes_4177408_mult"] == 19921
    assert loaded["jmt_state_tree_vectors"]["empty_tree_root_sha256"] == EMPTY_TREE_ROOT.hex()
    assert loaded["jmt_state_tree_vectors"]["all_6_and_24_permutations_invariant"] is True
    assert loaded["jmt_state_tree_vectors"]["inclusion_deep_leaf2_depth"] == 7
    assert loaded["jmt_state_tree_vectors"]["forged_proofs_rejected"] is True
    assert loaded["c02_genesis_state0_vector"]["state_tree_algorithm"] == "BINARY_SMT_JMT_256_MSB_V1"
    assert loaded["delta_economic_ratchet_vectors"]["ema_1epoch_alpha_1_8"]["surge_10x_epoch_end"] == "2125000"
    assert loaded["delta_economic_ratchet_vectors"]["goal_commit_curve_a_deposits"]["escrow_180k_ema_0_001"]["360"] == str(720 * Q)
    assert loaded["delta_economic_ratchet_vectors"]["proof_challenge_compute_bonds"]["ema_0_01_cu300"] == str(42 * Q)
    assert loaded["delta_economic_ratchet_vectors"]["ratchet_thresholds_by_ema"]["ema_0_01"]["decompose_sincerity"] == str(50 * Q)
    assert loaded["d12_merkle_vectors"]["empty_tree_root_sha256"] == EMPTY_TREE_ROOT.hex()
    assert loaded["d09_rounding_vectors"]["cross_route_100000000003_7000_6000"]["claims"] == [
        "53846153848",
        "46153846155",
    ]
    assert loaded["d09_rounding_vectors"]["cross_route_100000000003_7000_6000"]["winner"] == "0"
    assert loaded["d09_rounding_vectors"]["single_route_anti_theft_4800_4800"]["claims"] == [
        "48000000000",
        "48000000000",
    ]
    assert loaded["d09_rounding_vectors"]["single_route_anti_theft_4800_4800"]["winner"] == "4000000000"
    assert loaded["d09_rounding_vectors"]["mode2_unsolved_parent_grandchild"]["payouts"] == {"Q1a": str(30 * Q)}
    assert loaded["d09_rounding_vectors"]["mode2_unsolved_parent_grandchild"]["winner"] == str(70 * Q)
    assert loaded["d09_rounding_vectors"]["mode2_partial_leaf_no_windfall"]["payouts"] == {"L": "3750000000"}
    assert loaded["d09_rounding_vectors"]["mode2_partial_leaf_no_windfall"]["winner"] == "11250000000"
    assert loaded["d09_rounding_vectors"]["mode2_subtree_cap_anti_inflation"]["payouts"] == {
        "Q1a": str(25 * Q),
        "Q1c": str(25 * Q),
    }
    assert loaded["d09_rounding_vectors"]["mode2_subtree_cap_anti_inflation"]["winner"] == str(50 * Q)
    assert loaded["d09_rounding_vectors"]["zero_weight_skip_6000000001"]["payouts"] == [
        "0",
        "3000000001",
        "3000000000",
    ]
    assert loaded["n05_nested_wire_budgets"]["reject_0x81_frame_bytes_by_signers"]["9"] <= 64 * K
    assert loaded["n05_nested_wire_budgets"]["pass_0x80_envelope_bytes_by_signers"]["9"] <= 256 * K
    assert loaded["n05_nested_wire_budgets"]["double_sign_report_0x66_worst_bytes"] <= 16 * K
    assert loaded["n05_nested_wire_budgets"]["review_cert_0x56_7sig_mldsa44_bytes"] <= 32 * K
    assert loaded["n05_nested_wire_budgets"]["peer_hello_0x40_mldsa44_bytes"] <= 8 * K
    assert loaded["d04_block_propose_budget"]["round_u32max_5sig_mldsa44_delta_bytes"] <= 16 * K
    assert loaded["d11_fee_controller_vectors"]["channel_b"]["u_2048_cap_2x"] == 20000
    assert loaded["rc6_resource_limit_vectors"]["reject_kind_6_split_30000000003"]["checker_share"] == "0"
    assert loaded["wave5_state_and_e01_vectors"]["c10_due_le_h_first_release_block"] == 1541
    assert loaded["b_group_reward_routing_vectors"]["default_bond_cap_lemma"] == str(25 * Q)
    assert loaded["b_group_reward_routing_vectors"]["calibration_4arch_full_bond_block"] == 200
    assert loaded["b_group_reward_routing_vectors"]["calibration_4arch_first_mature_block"] == 1500
    assert loaded["b_group_reward_routing_vectors"]["calibration_4arch_first_bucket_lemma"] == "7500000000"
    assert loaded["b_group_reward_routing_vectors"]["calibration_4arch_transition_bucket_1680_lemma"] == "12500000000"
    assert loaded["b_group_reward_routing_vectors"]["calibration_4arch_full_speed_bucket_1740_lemma"] == "15000000000"
    assert loaded["b_group_reward_routing_vectors"]["leaf_0x33_key_bytes"] == 73
    assert loaded["b_group_reward_routing_vectors"]["leaf_0x33_entry_cbor_bytes"] == 87
    assert loaded["b_group_reward_routing_vectors"]["lip_raise_25_to_100_zero_migration"]["n0_bond_kept"] == str(25 * Q)
    assert loaded["b_group_reward_routing_vectors"]["lip_lower_100_to_50_at_5760"]["n0_refund_mature_block"] == 7200
    assert loaded["simplify_bundle_vectors"]["tx_header_slots"] == 9
    assert loaded["simplify_bundle_vectors"]["node_leave_0x31_empty_hex"] == "82183180"
    assert loaded["simplify_bundle_vectors"]["flexible_commit_deposits_by_window"]["60"] == str(30 * Q)
    assert loaded["simplify_bundle_vectors"]["fixed_archive_da_per_node_by_count"]["2"] == str(Q // 2)
    assert loaded["wave6_final_audit_vectors"]["a01_boundary_routing"]["r1"] == {"to_bond": "0", "to_queue": "1"}
    assert loaded["wave6_final_audit_vectors"]["a03_phase5a_goal_recheck_order"] == [[2, "A1"], [1, "A"], [1, "B"], [0, "P"]]
    assert loaded["wave6_final_audit_vectors"]["a04_unified_unlock_and_101_split"]["phase5a_closed11_da2_delay10"] == 21
    assert loaded["wave6_final_audit_vectors"]["c03_archivable_list_5tuple_cbor_bytes"] == {
        "min_1b": 72,
        "normal_4096b": 74,
        "max_256kib": 76,
    }
    assert loaded["wave6_final_audit_vectors"]["c05_leaf_0x33_cbor_bytes_by_amount"] == {
        "1": 79,
        "24": 80,
        "256": 81,
        "65536": 83,
        "4294967296": 87,
    }
    assert loaded["rc9_consensus_slimming_vectors"]["protocol_tags_total"] == 39
    assert loaded["rc9_consensus_slimming_vectors"]["signature_domains_total"] == 17
    assert loaded["rc9_consensus_slimming_vectors"]["pubkey_cache_saving_bytes_per_tx"] == 1316
    assert loaded["rc9_consensus_slimming_vectors"]["review_panel_v1"] == {"size": 5, "quorum": 4}
    assert loaded["rc9_consensus_slimming_vectors"]["dynamic_instant_and_flagship_payout_gate"]["bond25_25qed_no_da_blocked_2x_margin"] is False
    assert loaded["rc9_consensus_slimming_vectors"]["dynamic_instant_and_flagship_payout_gate"]["bond25_99qed_no_da_blocked_anti_arb"] is False
    assert loaded["rc9_consensus_slimming_vectors"]["dynamic_instant_and_flagship_payout_gate"]["bond100_50qed_no_da_instant"] is True
    assert loaded["rc9_consensus_slimming_vectors"]["dynamic_instant_and_flagship_payout_gate"]["medium_500qed_da_0rev_genesis4"] is True
    assert loaded["rc9_consensus_slimming_vectors"]["dynamic_instant_and_flagship_payout_gate"]["flagship_10000qed_da_4rev_blocked"] is False
    assert loaded["rc9_consensus_slimming_vectors"]["dynamic_instant_and_flagship_payout_gate"]["flagship_10000qed_da_5rev_unlocked"] is True
    assert loaded["rc9_consensus_slimming_vectors"]["stub_leaf_0x11_slots"] == 12
    assert loaded["rc9_consensus_slimming_vectors"]["reject_leaf_0x15_slots"] == 4
    assert loaded["rc9_consensus_slimming_vectors"]["challenge_0x02_33blob_env_bytes"] <= 128 * K
    assert loaded["a2_bond_seats_and_0x11_vectors"]["node_register_spec_slots"] == 9
    assert loaded["rc9_consensus_slimming_vectors"]["unified_u64_window_64_final"] == {"base_seq": 65, "bitmap": 0}
    assert loaded["rc9_consensus_slimming_vectors"]["dispute_case_0x24_leaf_slots"] == 13
    assert loaded["rc9_consensus_slimming_vectors"]["archive_da_capped_sampling_option_c"]["default_sample_k"] == 16
    assert loaded["rc9_consensus_slimming_vectors"]["archive_da_capped_sampling_option_c"]["m20_k16_sampled_count"] == 16
    assert loaded["rc9_consensus_slimming_vectors"]["archive_da_capped_sampling_option_c"]["m20_k16_perm_invariant"] is True
    assert loaded["rc9_consensus_slimming_vectors"]["archive_da_capped_sampling_option_c"]["m20_k1_lottery_matches_top1"] is True
    assert loaded["rc9_consensus_slimming_vectors"]["archive_da_capped_sampling_option_c"]["m20_k32_lip_fast_path_count"] == 20
    assert loaded["rc9_consensus_slimming_vectors"]["blind_lip_feature_gate_v2"]["lockin_threshold_bps"] == 8000
    assert loaded["rc9_consensus_slimming_vectors"]["blind_lip_feature_gate_v2"]["tally_3of5_60pct_writes_zero_leaves"] is True
    assert loaded["rc9_consensus_slimming_vectors"]["blind_lip_feature_gate_v2"]["tally_4of5_80pct_activate_epoch"] == 14
    assert loaded["rc9_consensus_slimming_vectors"]["blind_lip_feature_gate_v2"]["leaf_0x04_locked_cbor_hex"] == "82020e"
    assert loaded["rc9_consensus_slimming_vectors"]["blind_lip_feature_gate_v2"]["leaf_0x04_active_cbor_hex"] == "82030e"
    assert loaded["rc9_consensus_slimming_vectors"]["audit1_remediation_vectors"]["a1_max_archive_audits_per_block"] == 256
    assert loaded["rc9_consensus_slimming_vectors"]["audit1_remediation_vectors"]["a3_0x82_full_ml_dsa44_bytes_by_w"]["5"] == 4_190_229
    assert loaded["rc9_consensus_slimming_vectors"]["audit1_remediation_vectors"]["a3_0x82_full_ml_dsa44_bytes_by_w"]["7"] == 4_195_149
    assert loaded["rc9_consensus_slimming_vectors"]["audit1_remediation_vectors"]["a3_0x64_max_frame_bytes"] == 16_400
    assert loaded["rc9_consensus_slimming_vectors"]["audit1_remediation_vectors"]["j6_leaf_0x25_slots"] == 10
    assert loaded["rc12_dual_profile_harness_vectors"]["mainnet_v1_default_export_profile"] == 0
    assert loaded["rc12_dual_profile_harness_vectors"]["export_profiles"] == {"0": "PROP_ONLY", "1": "SLIM_ROUTE_C"}
    assert loaded["rc12_dual_profile_harness_vectors"]["max_toplevel_decls"] == 128
    assert loaded["rc12_dual_profile_harness_vectors"]["max_stub_raw_bytes"] == 65536
    assert loaded["rc12_dual_profile_harness_vectors"]["empty_stub_iface_v3_sha256"] == sha256(enc_cbor(["LMR_STUB_IFACE_V3", [], [], [], [], []])).hex()
    assert loaded["h10_l01_canonical_source_vectors"]["lean436_edge_cases"]["unicode_angle_char_quote"]["canonical"] == 'module\n@[expose] public def p : Char × Nat := ⟨\'"\', 1⟩\n'
    s2d_v = loaded["rc13_s2d_global_wan_vectors"]
    assert s2d_v["gossip_tx_max_message_bytes"] == 263_168
    assert s2d_v["gossip_blk_max_message_bytes"] == 33_792
    assert s2d_v["gossip_subscription_capacity_min"] == 2_048
    assert s2d_v["announce_0x82_fields"] == 8
    assert s2d_v["announce_0x82_large_20shards_bytes_by_w"]["5"] <= 32 * K
    assert s2d_v["announce_0x82_large_20shards_bytes_by_w"]["10"] <= 32 * K
    assert s2d_v["announce_0x82_inline_2kib_bytes_by_w"]["10"] <= 32 * K
    assert s2d_v["push_0x79_256k_with_w5_announce_bytes"] <= 320 * K
    assert s2d_v["sync_0x7a_have_frame_bytes"] <= 1 * K
    assert s2d_v["sync_0x7a_want_frame_bytes"] <= 1 * K
    assert s2d_v["rs_full_4177408b_4erasure_recovered_exact"] is True
    assert len(s2d_v["rs_full_4177408b_parity_shards_sha256"]) == 4
    rc14_v = loaded["rc14_block_header_body_vectors"]
    assert rc14_v["block_header_fields"] == 16
    assert rc14_v["block_body_fields"] == 9
    assert rc14_v["block_outer_fields"] == 3
    assert rc14_v["max_block_header_bytes"] == 512
    assert rc14_v["max_block_body_bytes"] == 4_177_408
    assert rc14_v["header_worst_cbor_bytes"] == 457
    assert rc14_v["block_full_ml_dsa44_bytes_by_w"]["5"] <= 4 * M
    assert rc14_v["block_full_ml_dsa44_bytes_by_w"]["7"] > 4 * M
    assert rc14_v["snapshot_lookback_31_headers_q4_mldsa44_bytes"] < 350 * K
    rc17_v = loaded["rc17_archive_sector_seal_vectors"]
    assert rc17_v["mainnet_seal_sector_chunks"] == 8192
    assert rc17_v["mainnet_seal_sloth_rounds"] == 20
    assert rc17_v["max_0x76_frame_bytes"] == 16 * K
    assert rc17_v["worst_0x76_mldsa44_sealed_frame_bytes"] <= 16 * K
    assert rc17_v["stolen_node_id_rejected"] is True
    print("ALL v1.0.0-rc17 (SECTOR DRG+SLOTH POREP + BLOCK_HEADER/BODY SPLIT + S2D GLOBAL WAN + DUAL EXPORT_PROFILE + JMT + PQ CRYPTO-AGILITY + SCHEME A2) GOLDEN VECTORS VERIFIED 100% PASS!")


if __name__ == "__main__":
    main()

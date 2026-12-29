#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""
CryptoValid Open Core — MONITOR / AUDITOR of a ledger over time (append-only, non-equivocation).

Status: EXPERIMENTAL. Outside the maintained core of cryptovalid-opencore (README, "Core and experimental
modules"): kept, installed and tested, no new scope is added here.

What Sigstore's rekor-monitor and immudb's auditor do, for a cryptovalid ledger, stdlib-only: the monitor keeps
the LAST tree head it saw (state file) and, at every run, proves that the ledger only GREW from that head
(RFC 6962/9162 consistency proof). What it catches — and the verifier of a single snapshot cannot:

  * truncation  — the ledger got shorter (tail cut, then possibly re-appended);
  * rewrite     — same size or larger, but the old root is not a prefix of the new tree (an old entry changed);
  * fork        — two different ledgers presented under the same identity across runs;
  * silence     — the head is unchanged for longer than `max_silence_h` (declared, not an error by itself).

Plus the snapshot checks of verifier.verify_ledger (hash chain, self_hash recompute, timestamps monotonic).
State is written ONLY after a green run (a red run never advances the baseline). The state carries the STH
signed by the log key when a keyfile is given, so a third party can audit the monitor's own history.
"""
from __future__ import annotations
import sys as _sys_0203
if __name__ == "__main__":   # 0.20.3: run as a command, never write the bytecode cache: CPython 3.9 and 3.11 write
    _sys_0203.dont_write_bytecode = True   # a .pyc with one raw write; cut by a file size limit, every later run died (13/10/2026)
    _L0210 = type(__loader__)   # 0.21.0: a .pyc already cut (CPython 3.9/3.11 installed one) is compiled from the source
    if _L0210.__name__ == "SourceFileLoader":   # instead of failing every later run (EOFError: marshal data too short)
        def _get_code_0210(self, fullname, _get_code=_L0210.get_code):
            try:
                return _get_code(self, fullname)
            except (EOFError, ValueError):
                path = self.get_filename(fullname)
                return self.source_to_code(self.get_data(path), path)
        _L0210.get_code = _get_code_0210
import json
import re
import os
import sys
from datetime import datetime, timezone
from typing import Dict, List, Optional
try:   # SPEC §30: one nesting bound for every JSON text, on every Python
    from verifier import json_loads_bounded as json_loads
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import json_loads_bounded as json_loads

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cryptovalid_merkle as M  # noqa: E402
import verifier as V  # noqa: E402
from cryptovalid_tip import parse_instant  # noqa: E402


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _load_state(path: str) -> Optional[Dict]:
    if not os.path.exists(path):
        return None
    return json_loads(read_text_regular(path))   # SPEC §5 step 0: opened once without blocking


def find_matches(ledger_path: str, patterns: List[str], since_index: int = 0) -> Dict:
    """Identity / subject search over the ledger, the way rekor-monitor searches a log for identities (its README,
    downloaded 2026-09-19: "monitor to search for identities within a log", subjects as regular expressions): every
    pattern is a Python regex matched (search) against the CANONICAL bytes of each entry — the same bytes the Merkle
    leaf commits to — so a match names a leaf that an inclusion receipt (cryptovalid_receipt) can prove. Returns
    {patterns, scanned, matches: [{index, self_hash, pattern, snippet}], new_matches (index >= since_index)}."""
    regs = []
    for pat in patterns:
        try:
            regs.append((pat, re.compile(pat)))
        except re.error as e:
            raise ValueError(f"bad pattern {pat!r}: {e}") from None
    matches = []
    with os.fdopen(V.open_regular(ledger_path), encoding="utf-8") as f:   # SPEC §5 step 0: opened once without blocking
        idx = -1
        for line in f:
            if not line.strip():
                continue
            idx += 1
            entry = json_loads(line)
            canon = M.canonical(entry).decode("utf-8")
            for pat, rg in regs:
                m = rg.search(canon)
                if m:
                    a, b = max(0, m.start() - 40), min(len(canon), m.end() + 40)
                    matches.append({"index": idx, "self_hash": entry.get("self_hash"), "pattern": pat, "snippet": canon[a:b]})
    return {"patterns": patterns, "scanned": idx + 1, "matches": matches,
            "new_matches": [m for m in matches if m["index"] >= since_index]}


def run(ledger_path: str, state_path: str, keyfile: Optional[str] = None, max_silence_h: Optional[float] = None,
        trusted_pubkey_hex: Optional[str] = None, sth_path: Optional[str] = None, match: Optional[List[str]] = None,
        pq_backend=None, trusted_pq_pubkey_b64: Optional[str] = None) -> Dict:
    """One monitor run. Returns a verdict dict with `ok`, `alerts`, `tree_size`, `root_sha256`.
    Three modes, stated plainly (council 14/09, rounds 2-3):
      * WRITER (keyfile): the saved head is verified on load against the log key; a state without a signed
        head is an alert; a green run writes a NEW signed head.
      * AUDITOR (trusted_pubkey_hex, no keyfile): verifies the saved signed head against the trusted key and
        NEVER writes an unsigned state — the baseline advances only with a signed head for the current tree
        given via `sth_path` (published by the writer), verified here. Without it the baseline stays where it
        was (reported, not an alert).
      * NONE (no key): the state is trusted blindly — declared limit.
    `pq_backend` (writer) signs the saved head with ML-DSA-65 too (SPEC §36 rule 6), and `trusted_pq_pubkey_b64` requires that
    signature in the heads that are read; the first run of a writer that gains an ML-DSA-65 key reads a head without it."""
    alerts: List[str] = []
    stato_auth = ("auditor without a private key: the state cannot be signed (declared limit)" if (trusted_pubkey_hex and not keyfile)
                  else "signed with the log key" if keyfile else "not authenticated (no key: declared limit)")
    import cryptovalid_receipt as R
    snap = V.verify_ledger(ledger_path)
    if snap.get("verdict") != "PASS":   # 0.20.0 review: hash+link alone let a ledger without idx / with an unknown key through
        errs = ([str(x.get("error")) for x in snap.get("parse_errors") or [] if isinstance(x, dict)]
                + [f"idx {json.dumps(x.get('idx'))}: {x.get('reason')}" for x in snap.get("schema_failures") or [] if isinstance(x, dict)]
                + [f"idx {json.dumps(x.get('idx'))}: {x.get('reason')}" for x in snap.get("hash_failures") or [] if isinstance(x, dict)])[:3]
        alerts.append(f"snapshot: verifier verdict {snap.get('verdict')} (chain/hash/idx/schema failures)" + (": " + "; ".join(errs) if errs else ""))
    if snap.get("ts_monotonic") is False:
        alerts.append("snapshot: timestamps not monotonic")
    leaves = M.leaves_from_ledger(ledger_path)
    n2, root2 = len(leaves), M.mth(leaves).hex()
    prev = _load_state(state_path)
    consistency: Dict = {"checked": False}
    if prev:
        pk_trusted = trusted_pubkey_hex
        if keyfile and not pk_trusted:
            _, pk_trusted = R._load_sk(keyfile)
        if pk_trusted:
            sth = prev.get("sth")
            if not sth:
                # Writer: poteva firmare e non l'ha fatto. Auditor: non scrive MAI uno stato non firmato (round 3),
                # quindi uno stato senza STH sotto una chiave fidata può venire solo da altri → alert in entrambi i casi.
                alerts.append("STATE UNSIGNED: baseline without a signed tree head under a trusted log key")
                stato_auth = "state without a signed STH"
            else:
                v = R.verify_sth(sth, pk_trusted, trusted_pq_pubkey_b64)
                if not v.get("ok"):
                    alerts.append(f"STATE TAMPERED: saved tree head signature invalid ({v.get('why')})")
                    stato_auth = "the state's STH is NOT valid"
                elif int(sth["tree_size"]) != int(prev["tree_size"]) or sth["root_sha256"] != prev["root_sha256"]:
                    alerts.append("STATE TAMPERED: top-level size/root differ from the signed tree head")
                    stato_auth = "state inconsistent with the signed STH"
                else:
                    stato_auth = "the state's STH verified under the trusted key"
        n1, root1 = int(prev["tree_size"]), prev["root_sha256"]
        if n2 < n1:
            alerts.append(f"TRUNCATION: tree size {n1} → {n2}")
            consistency = {"checked": True, "ok": False, "why": "shrank"}
        elif n2 == n1:
            ok = root1 == root2
            consistency = {"checked": True, "ok": ok, "why": "same size, roots " + ("equal" if ok else "DIFFERENT (rewrite)")}
            if not ok:
                alerts.append("REWRITE: same size but a different root")
        elif n1 == 0:
            consistency = {"checked": False, "why": "old tree empty: nothing to prove (same verdict as the receipt verifiers)"}
        else:
            proof = M.consistency_proof(n1, leaves)
            ok = M.verify_consistency(n1, n2, proof, bytes.fromhex(root1), bytes.fromhex(root2))
            consistency = {"checked": True, "ok": ok, "sizes": [n1, n2], "path_len": len(proof),
                           "why": "append-only growth proven" if ok else "consistency proof FAILED (fork or rewrite of old entries)"}
            if not ok:
                alerts.append(f"FORK/REWRITE: tree {n1}→{n2} is not append-only")
        if prev.get("log_pubkey_hex") and keyfile:
            _, pk = R._load_sk(keyfile)
            if pk != prev["log_pubkey_hex"]:
                alerts.append("LOG KEY CHANGED between runs (state signed by a different key)")
        if max_silence_h is not None and n2 == n1:
            try:
                age_h = (datetime.now(timezone.utc).timestamp() - parse_instant(prev.get("ts"))[0]) / 3600
                if age_h > max_silence_h:
                    alerts.append(f"SILENCE: no new entries for {age_h:.1f} h (> {max_silence_h} h)")
            except ValueError as e:   # SPEC §17 rule 8: the silence asked for was not looked at, and nothing said so
                alerts.append(f"SILENCE not checked: the ts of the saved state is not readable ({e})")
    ok = not alerts
    identity = None
    if match:                              # searched AFTER the append-only checks: a match is only meaningful on a green tree
        identity = find_matches(ledger_path, match, since_index=int(prev["tree_size"]) if prev else 0)
    verdict = {"kind": "cryptovalid_monitor/1", "ts": _now(), "ledger": os.path.abspath(ledger_path), "identity": identity,
               "ok": ok, "alerts": alerts, "tree_size": n2, "root_sha256": root2,
               "previous": ({"tree_size": prev["tree_size"], "root_sha256": prev["root_sha256"], "ts": prev.get("ts")} if prev else None),
               "consistency": consistency, "stato_baseline": stato_auth,
               "snapshot": {k: snap.get(k) for k in ("verdict", "entries_count", "hash_recompute_passed", "link_passed", "ts_monotonic")},
               "scope": ("proves append-only growth relative to the LAST GREEN state of THIS monitor; a first run has no "
                         "baseline. DECLARED LIMITS (council 14/09): (1) blind window — an entry appended AND "
                         "rewritten/removed between two runs, beyond the old size, is invisible to the consistency proof: "
                         "receipts at write time or a shorter interval close it; (2) the state file is the baseline — "
                         "deleting it, or replaying an OLDER signed state, resets/regresses the baseline without an alert: "
                         "keep the state where the ledger writer cannot write (separate host, WORM, or an external "
                         "anchor of each signed head); (3) without a key the state is trusted blindly")}
    verdict["state_written"] = None      # a red run never advances the baseline
    if ok:
        state = {"kind": "cryptovalid_monitor_state/1", "tree_size": n2, "root_sha256": root2, "ts": verdict["ts"],
                 "ledger": verdict["ledger"]}
        scrivi = True
        if keyfile:
            sth = R.signed_tree_head(leaves, keyfile, pq_backend)
            state.update({"sth": sth, "log_pubkey_hex": sth["log_pubkey_hex"]})
        elif trusted_pubkey_hex:
            # AUDITOR: never degrade the baseline to an unsigned one (round 3: it did). Advance only with a
            # signed head for THIS tree, published by the writer and verified here.
            sth_ext = None
            if sth_path and os.path.exists(sth_path):
                try:
                    doc = json_loads(read_text_regular(sth_path))   # SPEC §5 step 0: opened once without blocking
                    # accetta sia {"sth": {...}} (stato del writer) sia lo STH nudo; tutto il resto è «non valido»
                    sth_ext = doc.get("sth", doc) if isinstance(doc, dict) else None
                    if not isinstance(sth_ext, dict):
                        sth_ext = None
                except (ValueError, OSError):
                    sth_ext = None
            if sth_ext and R.verify_sth(sth_ext, trusted_pubkey_hex, trusted_pq_pubkey_b64).get("ok") and int(sth_ext["tree_size"]) == n2 and sth_ext["root_sha256"] == root2:
                state.update({"sth": sth_ext, "log_pubkey_hex": trusted_pubkey_hex})
            elif prev and prev.get("sth") and int(prev["tree_size"]) == n2 and prev["root_sha256"] == root2:
                state.update({"sth": prev["sth"], "log_pubkey_hex": prev.get("log_pubkey_hex")})   # unchanged tree: keep the signed head
            else:
                scrivi = False
                verdict["baseline_non_avanzata"] = ("auditor: no signed STH for the current tree (pass the --sth-file "
                                                    "the writer published); the baseline stays the previous one")
        if scrivi:
            write_output(state_path, json.dumps(state, indent=1))   # 0.20.3: whole (temporary + fsync + rename), or exit 74
            verdict["state_written"] = state_path
    return verdict


try:   # 0.20.3: the one writer of every command (verifier.py): an outcome is written whole, or exit 74
    from verifier import Parser, emit, read_text_regular, receipt_cli, write_output
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import Parser, emit, read_text_regular, receipt_cli, write_output


@receipt_cli
def main(argv: Optional[List[str]] = None) -> int:
    p = Parser(prog="cryptovalid_monitor", description="append-only / non-equivocation monitor for a cryptovalid ledger")
    p.add_argument("ledger"); p.add_argument("state", help="state file (last green tree head)")
    p.add_argument("--keyfile", help="log key: sign the state's tree head"); p.add_argument("--max-silence-h", type=float)
    p.add_argument("--trusted-pubkey", help="verify the saved tree head against this log key (auditor without the private key)")
    p.add_argument("--sth-file", help="auditor: signed tree head for the current tree, published by the writer")
    p.add_argument("--match", action="append", default=[], metavar="REGEX",
                   help="identity/subject search over the canonical entries (repeatable); new matches = entries appended since the last green state")
    p.add_argument("--pq-key", help="ML-DSA-65 key file (signer.py keygen --pq): the state's tree head is signed with both keys (needs --keyfile)")
    p.add_argument("--trusted-pq-pubkey", help="ML-DSA-65 log key (base64) the tree heads read must also be signed with")
    a = p.parse_args(argv)
    if a.pq_key and not a.keyfile:
        p.error("--pq-key needs --keyfile (both keys sign the tree head, SPEC §36)")
    if a.trusted_pq_pubkey and not (a.trusted_pubkey or a.keyfile):
        p.error("--trusted-pq-pubkey needs --trusted-pubkey or --keyfile (hybrid = both keys pinned)")
    try:
        import signer
        v = run(a.ledger, a.state, a.keyfile, a.max_silence_h, a.trusted_pubkey, a.sth_file, a.match or None,
                signer.pq_backend_from_args(a.pq_key), a.trusted_pq_pubkey)
    except (ValueError, OSError) as e:   # OSError: SPEC §5 step 0, a path that is not a regular file
        emit(json.dumps({"ok": False, "error": V.os_error_text(e)})); return 2
    emit(json.dumps(v, indent=1))
    return 0 if v["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

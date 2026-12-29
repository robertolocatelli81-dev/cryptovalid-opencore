#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Signed chain tip — pushes the tail limit of a snapshot hash chain (15/09/2026, Roberto: «allunga il limite
della coda»).

A bare hash chain cannot see that its LAST entries were deleted (a shorter prefix is a valid chain), nor a
re-chained suffix written by someone with write access. The tip is a tiny signed statement, written by the
writer after EVERY append in O(1): {entries, tip_sha256 = last self_hash, ts}, Ed25519 over the canonical JSON.
A verifier holding the tip (sidecar `<ledger>.tip.json`, or a copy kept elsewhere) and the TRUSTED log key
turns three invisible attacks into named failures:
  * tail_truncated   — the file has fewer entries than the tip commits to;
  * tail_rewritten   — same count, different last self_hash (re-chained suffix);
  * unsealed_tail    — more entries than the tip: appended after the last signed head (stale tip, or an append by
                       someone without the key).
What it still does NOT prove: an attacker WITH the log key can truncate and re-sign (key custody is the limit —
HSM/KMS, and copies of the tip outside the writer's reach: the monitor state, receipts, an external anchor);
ROLLBACK: truncating the file and restoring an OLDER genuine tip passes (the tip proves "a signed state", not
"the latest") — `--tip-not-before <ts>` refuses tips older than a moment the relying party knows about, and the
monitor/receipts see it systematically;
deleting the tip file itself is visible only when the verifier REQUIRES a tip (`--require-tip`), or when a copy
exists elsewhere; without the TRUSTED log key the tip is not checked at all (the key inside it proves nothing);
in a segmented archive (cryptovalid_ingest) each segment is its own chain with its own tip and ledger_id — the
cross-segment continuity is the STH chain (`.sth.json`, `verify_archive`), not the tip. Rust and Swift verifiers do not check the tip (declared, spec/CONFORMANCE.md).

Byte-identical payload in every language (Python is the oracle of the bytes):
    {"entries":N,"kind":"cryptovalid_tip/1","ledger_id":"<hex>","tip_sha256":"<hex>","ts":"<iso>"}
`ledger_id` = self_hash of entry 0 (the chain's identity; council 15/09: without it a log key shared by two
ledgers lets the pair file+tip of B be substituted for A). The verifier checks it against the file
(`tip_of_another_ledger`) and, out of band, against `--expect-ledger-id` (`ledger_id_mismatch`).
"""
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
import calendar
import base64
import json
import os
import re
import sys
from datetime import datetime, timezone
from typing import Dict, Optional, Tuple
try:   # SPEC §30: one nesting bound for every JSON text, on every Python
    from verifier import json_loads_bounded as json_loads
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import json_loads_bounded as json_loads

KIND = "cryptovalid_tip/1"
# SPEC v0.14 §22 rule 2: the tip is a CLOSED object, these members and no other (the five signed ones, the key and
# signature of the Ed25519 layer, the two of the post-quantum layer); a member outside the list is tip_invalid naming it
TIP_MEMBERS = frozenset({"kind", "entries", "ledger_id", "tip_sha256", "ts", "log_pubkey_hex", "signature_hex",
                         "signature_pq_hex", "log_pq_pubkey_b64"})
GENESIS = "0" * 64
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX128 = re.compile(r"[0-9a-f]{128}")     # Ed25519 signature: lowercase, no whitespace (bytes.fromhex took "ab cd")
_HEX6618 = re.compile(r"[0-9a-f]{6618}")   # ML-DSA-65 signature (3309 bytes)
PQ_CTX_TIP = b""    # FIPS 204 pure ML-DSA with the EMPTY context (0.13.0: the JDK and AWS KMS RAW cannot use one; see signer.py)
PQ_PK_LEN = 1952


def _b64_strict(v, n: int):
    """Strict standard base64 of exactly n bytes, or None."""
    if not isinstance(v, str) or len(v) != ((n + 2) // 3) * 4:
        return None
    try:
        raw = base64.b64decode(v, validate=True)
    except Exception:  # noqa: BLE001
        return None
    return raw if len(raw) == n and base64.b64encode(raw).decode() == v else None


def tip_path_for(ledger_path: str) -> str:
    return ledger_path + ".tip.json"


def tip_payload(entries: int, ledger_id: str, tip_sha256: str, ts: str) -> bytes:
    return json.dumps({"entries": entries, "kind": KIND, "ledger_id": ledger_id, "tip_sha256": tip_sha256, "ts": ts},
                      sort_keys=True, separators=(",", ":")).encode()


def _ed():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    return Ed25519PrivateKey, Ed25519PublicKey, serialization


def _load_sk(keyfile):
    """keyfile: path of the hex seed, or an already loaded (sk, pk_hex) pair (writers load the key ONCE —
    council 15/09: re-reading and re-deriving it at every flush is I/O and CPU in the hot path)."""
    if isinstance(keyfile, tuple):
        return keyfile
    Ed25519PrivateKey, _, ser = _ed()
    sk = Ed25519PrivateKey.from_private_bytes(read_seed(keyfile))   # SPEC §5 step 0
    return sk, sk.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()


def load_key(keyfile: str):
    """(sk, pk_hex) to pass to write_tip/sign_tip repeatedly without touching the disk again."""
    return _load_sk(keyfile)


# [0-9] and not \d: in Python `\d` matches every Unicode decimal digit (Arabic-Indic, fullwidth…) and int() converts
# them, while Go (RE2) and JS mean ASCII — measured divergence, review round 3
_TS_FIELDS = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})")


def parse_instant(ts: str) -> Tuple[int, int]:
    """The ONE timestamp profile of the three checkers, validated by HAND and identically in Python, Go and JS
    (review of 15/09/2026: the format rule was shared but the VALUE went to three library parsers
    that disagreed on 2026-02-30, hour 24, year 0000, a comma fraction, a 10-digit fraction, offset +24:00, and
    Python < 3.11 on fraction length). Profile: `YYYY-MM-DDThh:mm:ss[.f{1,9}](Z|±hh:mm)`, year 0001-9999, real
    calendar day (leap years), hour 0-23, minute/second 0-59 (no leap second), offset hour 0-23, minute 0-59.
    Returns the instant as the integer pair (epoch seconds, nanoseconds) — compared as a pair in the three
    checkers, so the fraction precision (µs / ms / ns of the three standard libraries) never orders two instants
    differently at a `--tip-not-before` boundary (review round 3). Raises ValueError for anything else."""
    if not isinstance(ts, str):
        raise ValueError("timestamp is not a string")
    m = _TS_FIELDS.fullmatch(ts)
    if not m:
        raise ValueError("timestamp outside the profile YYYY-MM-DDThh:mm:ss[.fraction](Z|±hh:mm)")
    y, mo, d, h, mi, sec = (int(m.group(i)) for i in range(1, 7))
    frac, off = m.group(7), m.group(8)
    if not (1 <= y <= 9999 and 1 <= mo <= 12 and 0 <= h <= 23 and 0 <= mi <= 59 and 0 <= sec <= 59):
        raise ValueError("timestamp field out of range")
    leap = (y % 4 == 0 and y % 100 != 0) or y % 400 == 0
    dim = [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1]
    if not 1 <= d <= dim:
        raise ValueError("timestamp day does not exist in that month")
    off_sec = 0
    if off != "Z":
        oh, om = int(off[1:3]), int(off[4:6])
        if oh > 23 or om > 59:
            raise ValueError("timestamp offset out of range")
        off_sec = (oh * 3600 + om * 60) * (-1 if off[0] == "-" else 1)
    nanos = int((frac or "0").ljust(9, "0")[:9])
    return (calendar.timegm((y, mo, d, h, mi, sec)) - off_sec, nanos)


def chain_tip(ledger_path: str) -> Dict:
    """(entries, ledger_id = first self_hash, last self_hash) read from the file — no verification here."""
    try:   # SPEC §5 step 0: a regular file, opened once without blocking
        from verifier import open_regular
    except ImportError:   # python3 -m opencore.<module> from the parent directory
        from opencore.verifier import open_regular
    n, first, last = 0, GENESIS, GENESIS
    with os.fdopen(open_regular(ledger_path), "rb") as f:
        for line in f:
            if not line.strip():
                continue
            n += 1
            try:
                obj = json_loads(line)
                h = obj["self_hash"]
            except (ValueError, KeyError, TypeError):
                raise ValueError(f"line {n}: not a JSON object with a self_hash — cannot compute the tip of a broken file")
            if not isinstance(h, str) or not _HEX64.fullmatch(h):
                raise ValueError(f"line {n}: self_hash is not 64 hex characters")
            last = h
            if n == 1:
                first = last
    return {"entries": n, "ledger_id": first, "tip_sha256": last}


def _no_mldsa():
    """what says that ML-DSA is not available here: no `cryptography`, or one without the algorithm (47.0.0)"""
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        return ImportError, UnsupportedAlgorithm
    except ImportError:
        return ImportError


def load_pq_key(keyfile):
    """(ml-dsa-65 private key, public raw base64) from a `signer.py keygen --pq` file, or an already loaded pair."""
    if isinstance(keyfile, tuple):
        return keyfile
    from cryptography.hazmat.primitives.asymmetric import mldsa
    sk = read_pq_key(keyfile)   # SPEC §5 step 0
    if not isinstance(sk, mldsa.MLDSA65PrivateKey):
        raise ValueError("not an ML-DSA-65 private key")
    return sk, base64.b64encode(sk.public_key().public_bytes_raw()).decode()


def write_tip(out: str, keyfile: str, entries: int, ledger_id: str, tip_sha256: str, ts: Optional[str] = None,
              pq_keyfile=None, pq_backend=None) -> Dict:
    """O(1): sign the given tail state and write `out` atomically (fsync). Writers that already know their
    tail (cryptovalid_ingest, Go AppendSigned) use this under their own lock. With `pq_keyfile` the SAME payload
    bytes are also signed with ML-DSA-65 (FIPS 204): `signature_pq_hex` + `log_pq_pubkey_b64` (hybrid tip)."""
    sk, pk = _load_sk(keyfile)
    ts = ts or datetime.now(timezone.utc).isoformat(timespec="seconds")
    payload = tip_payload(entries, ledger_id, tip_sha256, ts)
    sig = sk.sign(payload)
    tip = {"kind": KIND, "entries": entries, "ledger_id": ledger_id, "tip_sha256": tip_sha256, "ts": ts,
           "log_pubkey_hex": pk, "signature_hex": sig.hex()}
    if pq_backend is None and pq_keyfile is not None:
        from signer import FilePQBackend
        pq_backend = FilePQBackend(pq_keyfile)
    if pq_backend is not None:                                      # file key or AWS KMS ML_DSA_65 (cryptovalid_kms)
        pq_sig = pq_backend.sign(payload)                            # pure ML-DSA, empty context
        try:                                                         # self-verify against the DECLARED key (council 16/09 r4:
            from cryptography.hazmat.primitives.asymmetric import mldsa   # a KMS alias re-pointed between GetPublicKey and Sign
            mldsa.MLDSA65PublicKey.from_public_bytes(base64.b64decode(pq_backend.public_key_b64)).verify(pq_sig, payload)
        except _no_mldsa():
            raise RuntimeError("hybrid tip signing needs cryptography >= 48 (ML-DSA) to self-verify the post-quantum signature")
        tip["signature_pq_hex"] = pq_sig.hex()
        tip["log_pq_pubkey_b64"] = pq_backend.public_key_b64
    write_output(out, json.dumps(tip, separators=(",", ":"), sort_keys=True))   # 0.20.3: random O_EXCL temporary, fsync, rename
    return tip


def sign_tip(ledger_path: str, keyfile: str, tip_path: Optional[str] = None, ts: Optional[str] = None, pq_keyfile=None,
             pq_backend=None) -> Dict:
    """Write `<ledger>.tip.json` (atomic replace) for the CURRENT file (reads it: O(n)). Call after every append."""
    t = chain_tip(ledger_path)
    return write_tip(tip_path or tip_path_for(ledger_path), keyfile, t["entries"], t["ledger_id"], t["tip_sha256"], ts, pq_keyfile, pq_backend)


def verify_tip_signature(tip: Dict, trusted_pubkey_hex: Optional[str], trusted_pq_pubkey_b64: Optional[str] = None) -> Dict:
    """Signature against the TRUSTED key (the key inside the tip is informative only). With `trusted_pq_pubkey_b64`
    the tip MUST also carry a valid ML-DSA-65 signature by that key (`pq_protected: True`); without it a
    post-quantum signature that may be present is NOT checked (`pq_protected: None`, declared)."""
    _, Ed25519PublicKey, _ = _ed()
    if not isinstance(tip, dict) or tip.get("kind") != KIND:
        return {"ok": False, "why": "not a cryptovalid_tip/1 document", "pq_protected": False}
    unknown = sorted(k for k in tip if k not in TIP_MEMBERS)   # SPEC §22 rule 2: until 0.27.0 ignored, PASS
    if unknown:
        return {"ok": False, "why": "unknown_member:" + ",".join(unknown)[:120], "pq_protected": False}
    for k in ("entries", "ledger_id", "tip_sha256", "ts", "signature_hex"):
        if k not in tip:
            return {"ok": False, "why": f"tip missing field {k}", "pq_protected": False}
    # strict types AND formats, the same in Python, Go and JS (council R3: Python validated only `str`, Go hex64
    # + a plain timestamp — a signed tip with ts="garbage" was ok here and tip_invalid there)
    if isinstance(tip["entries"], bool) or not isinstance(tip["entries"], int) or tip["entries"] < 0:
        return {"ok": False, "why": "tip entries must be a non-negative integer", "pq_protected": False}
    if not all(isinstance(tip[k], str) for k in ("ledger_id", "tip_sha256", "ts", "signature_hex")) \
            or not isinstance(tip.get("log_pubkey_hex", ""), (str, type(None))):   # SPEC §22 rule 2, row 8
        return {"ok": False, "why": "tip fields must be strings", "pq_protected": False}
    if not (_HEX64.fullmatch(tip["ledger_id"]) and _HEX64.fullmatch(tip["tip_sha256"])):
        return {"ok": False, "why": "ledger_id / tip_sha256 must be 64 lowercase hex characters", "pq_protected": False}
    if not _HEX128.fullmatch(tip["signature_hex"]):
        return {"ok": False, "why": "signature_hex must be 128 lowercase hex characters", "pq_protected": False}
    # optional hybrid fields: when PRESENT they must be well-formed, whoever checks them (council 15/09: an integer
    # here was tip_unreadable in Go, ok in Python, pq false in JS — three verdicts on one file)
    if "signature_pq_hex" in tip or "log_pq_pubkey_b64" in tip:
        spq, kpq = tip.get("signature_pq_hex"), tip.get("log_pq_pubkey_b64")
        if not (isinstance(spq, str) and _HEX6618.fullmatch(spq)):
            return {"ok": False, "why": "signature_pq_hex must be 6618 lowercase hex characters (ML-DSA-65)", "pq_protected": False}
        if not (isinstance(kpq, str) and _b64_strict(kpq, PQ_PK_LEN) is not None):
            return {"ok": False, "why": "log_pq_pubkey_b64 must be strict base64 of a 1952-byte ML-DSA-65 public key", "pq_protected": False}
    try:
        parse_instant(tip["ts"])          # format AND value, by hand, identical in the three checkers
    except ValueError:   # SPEC §22 rule 2, row 13: one text in the four verifiers
        return {"ok": False, "why": "ts outside the profile YYYY-MM-DDThh:mm:ss[.fraction](Z|±hh:mm)", "pq_protected": False}
    # The key INSIDE the tip is informative only: verifying against it proves nothing (anyone can sign a tip
    # with a key of their own and put it there). Without the trusted log key there is NO verification —
    # ok=False, never a "PASS but untrusted" an automation would read as 0 (council 15/09).
    if not trusted_pubkey_hex:
        return {"ok": False, "why": "tip_untrusted: no trusted log key given (pass --trusted-pubkey); the key inside "
                                    "the tip cannot be trusted", "trusted": False, "pq_protected": False}
    if not _HEX64.fullmatch(trusted_pubkey_hex):   # the VERIFIER's argument, validated like every other hex field
        return {"ok": False, "why": "bad_trusted_key: --trusted-pubkey must be 64 lowercase hex characters", "trusted": False, "pq_protected": False}
    if tip.get("log_pubkey_hex") not in (None, "", trusted_pubkey_hex):   # "" = absent, as in Go/JS (a string: row 8)
        return {"ok": False, "why": "tip log key differs from the trusted log key", "pq_protected": False}
    payload = tip_payload(int(tip["entries"]), tip["ledger_id"], tip["tip_sha256"], tip["ts"])
    try:   # 0.21.0: a key or an R of small order, a key of mixed order or not decodable, named (ed25519_order)
        import ed25519_order as _edo
    except ImportError:   # python3 -m opencore.<module> from the parent directory
        from opencore import ed25519_order as _edo
    why = _edo.strict_problem(bytes.fromhex(trusted_pubkey_hex), bytes.fromhex(tip["signature_hex"]))
    if why is not None:   # SPEC §22 rule 2, row 15: the words of JS, Go and Java
        return {"ok": False, "why": f"tip signature invalid ({why})", "pq_protected": False}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(trusted_pubkey_hex)).verify(bytes.fromhex(tip["signature_hex"]), payload)
    except Exception:  # noqa: BLE001 — any failure is one verdict
        return {"ok": False, "why": "tip signature invalid", "pq_protected": False}
    pq: Optional[bool] = None
    if trusted_pq_pubkey_b64:
        sig_pq = tip.get("signature_pq_hex")
        if not isinstance(sig_pq, str) or not sig_pq:
            return {"ok": False, "why": "pq_missing: a trusted ML-DSA-65 key was given but the tip carries no post-quantum signature", "trusted": True, "pq_protected": False}
        if tip.get("log_pq_pubkey_b64") not in (None, "", trusted_pq_pubkey_b64):
            return {"ok": False, "why": "tip post-quantum key differs from the trusted one", "trusted": True, "pq_protected": False}
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa
            raw_pk = _b64_strict(trusted_pq_pubkey_b64, PQ_PK_LEN)
            if raw_pk is None:
                return {"ok": False, "why": "bad_trusted_pq_key: --trusted-pq-pubkey must be strict base64 of 1952 bytes", "trusted": True, "pq_protected": False}
            mldsa.MLDSA65PublicKey.from_public_bytes(raw_pk).verify(bytes.fromhex(sig_pq), payload)   # empty context
            pq = True
        except _no_mldsa():
            return {"ok": False, "why": "pq_unverifiable: ML-DSA-65 needs cryptography >= 48 (a required post-quantum layer cannot be checked here)", "trusted": True, "pq_protected": None}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "why": f"tip post-quantum signature invalid: {type(e).__name__}", "trusted": True, "pq_protected": False}
    elif tip.get("signature_pq_hex"):
        pq = None      # present, not checked: no trusted post-quantum key given (declared)
    else:
        pq = False
    return {"ok": True, "why": "signature verified against the trusted log key" + (" (+ ML-DSA-65)" if pq else ""), "trusted": True, "pq_protected": pq}


def check_tip(entries_count: int, last_self_hash: str, tip: Dict, trusted_pubkey_hex: Optional[str],
              not_before: Optional[str] = None, first_self_hash: Optional[str] = None,
              expect_ledger_id: Optional[str] = None, trusted_pq_pubkey_b64: Optional[str] = None) -> Dict:
    """Compare the verified file (count + last self_hash) with the signed tip. Returns {ok, error?, ...,
    pq_protected: True (ML-DSA-65 verified against the trusted PQ key) / False (absent or unchecked) / None
    (the tip carries one but this host cannot verify it: unverifiable, not verified)}.

    ROLLBACK (declared limit): a tip proves the file matches SOME state the log key signed, not the LATEST —
    truncating the file and restoring an OLDER genuine tip passes. `not_before` (an instant of the same profile
    as `ts`; instants are compared as the integer pair (seconds, nanoseconds), never as strings, so two tips in
    the same second ARE distinguishable by their fraction) lets a relying party who knows a later tip existed
    refuse older ones (`tip_rolled_back`); the monitor state / receipts / an external anchor are the systematic
    answer. SPEC v0.9 §17: `expect_ledger_id` is 64 lowercase hex or None (anything else, "" included, is a ValueError),
    and a `not_before` of "" is a given value (`bad_not_before`), never "not given"."""
    check_ledger_id_arg(expect_ledger_id)
    sig = verify_tip_signature(tip, trusted_pubkey_hex, trusted_pq_pubkey_b64)
    if not sig["ok"]:
        return {"ok": False, "error": (sig["why"] if sig["why"].startswith("tip_untrusted") else "tip_invalid: " + sig["why"]),
                "trusted": False, "pq_protected": sig.get("pq_protected", False)}
    n = int(tip["entries"])
    # identity: the tip must be THIS chain's (first self_hash) — and, out of band, the chain the relying party
    # expects (a whole pair file+tip of another ledger signed by the same key is caught only by expect_ledger_id)
    if expect_ledger_id is not None and tip["ledger_id"] != expect_ledger_id:
        return {"ok": False, "error": "ledger_id_mismatch: the tip belongs to a different ledger than the one you expect",
                "signature": sig["why"], "pq_protected": False}
    if first_self_hash is not None and entries_count > 0 and tip["ledger_id"] != first_self_hash:
        return {"ok": False, "error": "tip_of_another_ledger: the tip's ledger_id is not this file's first self_hash",
                "signature": sig["why"], "pq_protected": False}
    if not_before is not None:
        try:
            nb = parse_instant(not_before)   # same profile as the tip's ts, in the three checkers (review: py/js took a date-only)
        except ValueError:
            # the VERIFIER's argument is wrong, not the tip: never blame the file (independent review)
            return {"ok": False, "error": "bad_not_before: --tip-not-before must be YYYY-MM-DDThh:mm:ss[.f](Z|±hh:mm)",
                    "signature": sig["why"], "pq_protected": False}
        if parse_instant(tip["ts"]) < nb:
            return {"ok": False, "error": f"tip_rolled_back: the tip is dated {tip['ts']}, before the required {not_before}",
                    "signature": sig["why"], "pq_protected": False}
    if entries_count < n:
        return {"ok": False, "error": f"tail_truncated: file has {entries_count} entries, the signed tip commits to {n}",
                "signature": sig["why"], "pq_protected": False}
    if entries_count > n:
        return {"ok": False, "error": f"unsealed_tail: file has {entries_count} entries, the signed tip commits to {n} "
                                      "(appended after the last signed head)",
                "signature": sig["why"], "pq_protected": False}
    if last_self_hash != tip["tip_sha256"]:
        return {"ok": False, "error": "tail_rewritten: same entry count but the last self_hash differs from the signed tip",
                "signature": sig["why"], "pq_protected": False}
    return {"ok": True, "entries": n, "ledger_id": tip["ledger_id"], "tip_sha256": tip["tip_sha256"], "ts": tip["ts"],
            "signature": sig["why"], "trusted": sig["trusted"], "pq_protected": sig.get("pq_protected", False),
            "pq_note": sig.get("pq_note", "")}


def load_tip(path: str) -> Dict:
    """The tip is a SIGNED document: it is parsed with the same strict acceptance profile as the entries (no
    duplicate keys, no floats, bounded integers, depth/surrogate pre-scan) — one rule in Python, JS, Go and Java
    (council 16/09 r5: Java was strict, Python and Go were lax)."""
    from verifier import MAX_JSON_TOKENS, _loads_strict, read_regular
    # SPEC §22 rule 2, rows 1-3: one text for each in the four verifiers (a ValueError carrying it)
    try:   # SPEC §5 step 0: a regular file, opened once without blocking (a FIFO given as --tip blocked here until 0.26.0)
        raw = read_regular(path)
    except OSError:
        raise ValueError(TIP_UNREADABLE_FILE) from None
    if sum(raw.count(c) for c in (b"{", b"[", b",", b":")) > MAX_JSON_TOKENS:   # SPEC §22 rule 9, before it is parsed
        raise ValueError(TIP_UNREADABLE_JSON)
    try:
        doc = _loads_strict(raw.decode("utf-8").strip(" \t\r\n"))
    except (ValueError, RecursionError):   # UnicodeDecodeError is a ValueError
        raise ValueError(TIP_UNREADABLE_JSON) from None
    if not isinstance(doc, dict):
        raise ValueError(TIP_UNREADABLE_OBJECT)
    return doc


TIP_UNREADABLE_FILE = "tip_unreadable: the tip file cannot be read"
TIP_UNREADABLE_JSON = "tip_unreadable: not a JSON text of the profile of SPEC §3"
TIP_UNREADABLE_OBJECT = "tip_unreadable: not a JSON object"


try:   # 0.20.3: the one writer of every command (verifier.py): an outcome is written whole, or exit 74
    from verifier import STRICT_PQ_HELP, _tip_pq_layer, pq_exit, os_error_text, check_ledger_id_arg, emit, _Once, Parser, receipt_cli, write_output, read_seed, read_pq_key
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import STRICT_PQ_HELP, _tip_pq_layer, pq_exit, os_error_text, check_ledger_id_arg, emit, _Once, Parser, receipt_cli, write_output, read_seed, read_pq_key


@receipt_cli
def main(argv=None) -> int:
    p = Parser(prog="cryptovalid_tip.py", description="signed chain tip: sign after each append")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign", help="write <ledger>.tip.json for the current file")
    s.add_argument("ledger"); s.add_argument("keyfile"); s.add_argument("--out")
    s.add_argument("--pq-key", help="ML-DSA-65 key file (signer.py keygen --pq): HYBRID tip, signed with both keys")
    s.add_argument("--pq-kms", help="AWS KMS key id/ARN/alias with KeySpec ML_DSA_65: the post-quantum tip signature is made IN KMS")
    s.add_argument("--pq-kms-region", help="AWS region of --pq-kms")
    s.add_argument("--pq-kms-profile", help="AWS credentials profile for --pq-kms")
    c = sub.add_parser("check", help="compare a ledger with a tip (chain itself is NOT verified here: use verifier.py --tip)")
    c.add_argument("ledger"); c.add_argument("--tip", action=_Once); c.add_argument("--trusted-pubkey", action=_Once)
    c.add_argument("--not-before", action=_Once); c.add_argument("--expect-ledger-id", action=_Once)
    c.add_argument("--trusted-pq-pubkey", action=_Once, help="ML-DSA-65 log key (base64) the tip must ALSO be signed with (FAIL if missing/invalid)")
    c.add_argument("--strict-pq", action="store_true", help=STRICT_PQ_HELP)
    a = p.parse_args(argv)
    if a.cmd == "sign":
        from signer import pq_backend_from_args
        emit(json.dumps(sign_tip(a.ledger, a.keyfile, a.out, pq_backend=pq_backend_from_args(a.pq_key, a.pq_kms, a.pq_kms_region, a.pq_kms_profile)), indent=1))
        return 0
    for flag in ("tip", "trusted_pq_pubkey"):   # one grammar with verifier.py: "" is not "not given" (until 0.25.1 an empty
        v = getattr(a, flag)                     # --trusted-pq-pubkey dropped the post-quantum check: ok, exit 0; --not-before ""
        if v is not None and (v == "" or v.startswith("-")):   # is bad_not_before, exit 1, §17 rule 2)
            p.error(f"--{flag.replace('_', '-')} needs a value (got {v!r})")
    try:
        check_ledger_id_arg(a.expect_ledger_id)   # SPEC v0.9 §17: "" or a value that can match no ledger is a usage error
    except ValueError:
        p.error(f"--expect-ledger-id needs 64 lowercase hex characters, the self_hash of entry 0 (got {a.expect_ledger_id!r})")
    if not a.trusted_pubkey:
        emit(json.dumps({"ok": False, "error": "tip_untrusted: --trusted-pubkey is required (the key inside the tip "
                                                "proves nothing); exit 2"}, indent=1))
        return 2
    try:
        t = chain_tip(a.ledger)
        tip = load_tip(a.tip or tip_path_for(a.ledger))
    except (OSError, ValueError) as e:      # a missing/malformed file is a JSON error, never a traceback
        err = os_error_text(e) if os_error_text(e).startswith("tip_unreadable:") else f"tip_unreadable: {type(e).__name__}: {os_error_text(e)[:160]}"
        emit(json.dumps({"ok": False, "error": err}, indent=1))
        return 1
    r = check_tip(t["entries"], t["tip_sha256"], tip, a.trusted_pubkey, a.not_before,
                  first_self_hash=t["ledger_id"], expect_ledger_id=a.expect_ledger_id,
                  trusted_pq_pubkey_b64=a.trusted_pq_pubkey)
    r["note"] = "the CHAIN is not verified by this command (fields are read as written): use verifier.py --trusted-pubkey"
    r["pq_outcome"] = _tip_pq_layer(tip, r, bool(a.trusted_pq_pubkey)) or "none"   # SPEC §37
    emit(json.dumps(r, indent=1))
    return pq_exit(0 if (r["ok"] and r.get("trusted")) else 1, r["pq_outcome"], a.strict_pq)


if __name__ == "__main__":
    sys.exit(main())

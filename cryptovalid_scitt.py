#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""cryptovalid-opencore — SCITT Signed Statements and Transparent Statements (RFC 9943, 0.14.0, 2026-09-19).

Status: EXPERIMENTAL. Outside the maintained core of cryptovalid-opencore (README, "Core and experimental
modules"): kept, installed and tested, no new scope is added here.

RFC 9943 (IETF SCITT architecture, Proposed Standard, June 2026 — copy downloaded 2026-09-19):
  * a Signed Statement is a COSE_Sign1 (tag 18) whose protected header MUST carry the CWT Claims parameter (label 15)
    with iss (1) and sub (2); alg (1), content type (3) and kid (4, MUST be present without x5t/x5chain) — §6, Fig. 3/5;
  * a Receipt is a COSE_Sign1 too, with the same CWT Claims requirement and the RFC 9942 proof in its unprotected
    header (vds 395 in the protected header, vdp 396 unprotected) — §6, "A Receipt is a Signed Statement … See RFC 9942";
  * a Transparent Statement is the Signed Statement with `receipts` (label 394) = [+ bstr .cbor Receipt] in its
    unprotected header — Fig. 7/8.
Here the Transparency Service (TS) is a cryptovalid ledger: registering a Signed Statement appends an entry whose data
binds the statement's SHA-256 (`data.scitt.statement_sha256`), and the Receipt proves that entry's inclusion under the
ledger's signed tree head. A relying party verifies, offline: the Issuer's signature, that the leaf named by the
receipt binds THIS statement, and the RFC 6962 inclusion path up to the root the TS key signed.

Honest scope: EdDSA (Ed25519) only; the COSE structures are measured against an independent implementation (pycose)
in the tests; there is no public SCITT Transparency Service here, and CCF's receipt profile (pyscitt) is a different
VDS — this is the RFC 9942 `RFC9162_SHA256` profile. Registration policies (RFC 9943 §4.1) are the deployment's.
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
import hashlib
import json
import os
import sys
import time
from typing import Dict, List, Optional, Tuple
try:   # 0.33.0: an Ed25519 key or R of small or mixed order is refused before the library's equation (SPEC §35)
    import ed25519_order as _edo
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore import ed25519_order as _edo
try:   # SPEC §30: one nesting bound for every JSON text, on every Python
    from verifier import json_loads_bounded as json_loads
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import json_loads_bounded as json_loads

import cryptovalid_merkle as M
import cryptovalid_receipt as R

TAG_COSE_SIGN1 = b"\xd2"
ALG_EDDSA = -8
L_ALG, L_CTY, L_KID, L_CWT = 1, 3, 4, 15
CWT_ISS, CWT_SUB, CWT_IAT = 1, 2, 6
L_RECEIPTS, L_VDS, L_VDP = 394, 395, 396
L_COUNTERSIGNATURE = 11          # RFC 9338 §3.1: version 2 countersignature(s), unprotected
L_PQ_KID = R.L_PQ_KID            # SPEC §36 rule 5
VDS_RFC9162_SHA256, VDP_INCLUSION = 1, -1
L_LEAF = "cryptovalid.leaf"      # unprotected, private label: the canonical entry bytes the receipt's leaf commits to
MAX_ISS = 8192                   # RFC 9943: "The iss Claim value's length MUST be between 1 and 8192 characters"


class ScittError(ValueError):
    pass


def _sig1(protected: bytes, payload: bytes, external_aad: bytes = b"") -> bytes:
    return R.cbor_encode(["Signature1", protected, external_aad, payload])


def _countersign_structure(body_protected: bytes, sign_protected: bytes, payload: bytes, signature: bytes) -> bytes:
    """RFC 9338 §3.3 for a COSE_Sign1: other_fields holds its signature, so the context is "CounterSignatureV2"."""
    return R.cbor_encode(["CounterSignatureV2", body_protected, sign_protected, b"", payload, [signature]])


def _ed():
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    return Ed25519PrivateKey, Ed25519PublicKey, ser, InvalidSignature


def statement_id(cose: bytes) -> str:
    """The identity a receipt binds: SHA-256 over the SIGNED parts of the COSE_Sign1 — protected header bytes, payload
    (or the empty string when detached) and signature — each length-prefixed. Independent of the unprotected header
    (RFC 9943 §6.3: it is emptied before a statement enters a Statement Sequence, and receipts are added there) and of
    the encoder that produced the outer array, so a Transparent Statement of one TS registers at another (§6.3)."""
    pb, _, _, pl, sig = parse_cose_sign1(cose)
    h = hashlib.sha256()
    for part in (pb, pl or b"", sig):
        h.update(len(part).to_bytes(8, "big")); h.update(part)
    return h.hexdigest()


def _load_sk(keyfile: str):
    Ed, _, ser, _ = _ed()
    sk = Ed.from_private_bytes(read_seed(keyfile))   # SPEC §5 step 0
    return sk, sk.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


def _check_claims(iss: str, sub: str) -> None:
    if not isinstance(iss, str) or not (1 <= len(iss) <= MAX_ISS):
        raise ScittError("iss must be a string of 1..8192 characters (RFC 9943 §6)")
    if not isinstance(sub, str) or not sub:
        raise ScittError("sub must be a non-empty string")


# ── Signed Statement ─────────────────────────────────────────────────────────────────────────────────────────────
def _holds_key(data: bytes, sk) -> bool:
    _, _, ser, _ = _ed()
    raw = sk.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
    return raw in data or raw.hex().encode() in data.lower()


def signed_statement(payload: bytes, content_type: str, iss: str, sub: str, keyfile: str, detached: bool = False,
                     iat: Optional[int] = None, pq_backend=None) -> bytes:
    """COSE_Sign1 (tag 18): protected {alg EdDSA, content type, kid = Ed25519 public key, CWT {iss, sub, iat}};
    payload attached, or detached (nil) when the Statement is stored elsewhere (RFC 9943 Fig. 4). With `pq_backend`
    (signer.pq_backend_from_args) an ML-DSA-65 countersignature is added and its key named in the protected header (SPEC §36)."""
    _check_claims(iss, sub)
    if not isinstance(payload, (bytes, bytearray)):
        raise ScittError("payload must be bytes")
    if not isinstance(content_type, str) or not content_type or "\n" in content_type:
        raise ScittError("content_type must be a media type string")
    sk, pk = _load_sk(keyfile)
    if not detached and _holds_key(bytes(payload), sk):
        raise ScittError("the statement holds the key it is to be signed with (SPEC §32 rule 6)")
    claims = {CWT_ISS: iss, CWT_SUB: sub}
    if iat is not None:
        claims[CWT_IAT] = int(iat)
    header, unprotected = {L_ALG: ALG_EDDSA, L_CTY: content_type, L_KID: pk, L_CWT: claims}, {}
    if pq_backend is not None:
        header[L_PQ_KID] = pq_kid = R.cose_pq_kid(pq_backend.public_key_b64)
    protected = R.cbor_encode(header)
    sig = sk.sign(_sig1(protected, bytes(payload)))
    if pq_backend is not None:
        sp = R.cbor_encode({L_ALG: R.COSE_ALG_MLDSA65, L_KID: pq_kid})
        unprotected[L_COUNTERSIGNATURE] = [sp, {}, R._signer().pq_sign(pq_backend, _countersign_structure(protected, sp, bytes(payload), sig))]
    return TAG_COSE_SIGN1 + R.cbor_encode([protected, unprotected, None if detached else bytes(payload), sig])


def parse_cose_sign1(cose: bytes, understood: frozenset = R.COSE_CRIT_STATEMENT) -> Tuple[bytes, Dict, Dict, Optional[bytes], bytes]:
    """→ (protected bytes, protected map, unprotected map, payload | None, signature); structural checks, and `crit`
    (RFC 9052 §3.1) against `understood`, the labels the caller processes."""
    if not isinstance(cose, (bytes, bytearray)) or cose[:1] != TAG_COSE_SIGN1:
        raise ScittError("not a tagged COSE_Sign1 (tag 18)")
    arr = R.cbor_decode(bytes(cose[1:]))
    if not (isinstance(arr, list) and len(arr) == 4 and isinstance(arr[0], bytes) and isinstance(arr[1], dict)
            and (arr[2] is None or isinstance(arr[2], bytes)) and isinstance(arr[3], bytes)):
        raise ScittError("COSE_Sign1 must be [bstr protected, map unprotected, bstr / nil payload, bstr signature]")
    ph = R.cbor_decode(arr[0])
    if not isinstance(ph, dict):
        raise ScittError("protected header must be a map")
    crit = R.cose_crit_problem(ph, arr[1], understood)
    if crit:
        raise ScittError(crit)
    return arr[0], ph, arr[1], arr[2], arr[3]


def _check_countersignature(pbytes: bytes, ph: Dict, uh: Dict, payload: bytes, sig: bytes, pin: Optional[str]) -> Tuple[Optional[str], str]:
    """SPEC §36 rule 5: (why the statement is refused or None, SPEC §37 outcome) of the Issuer's ML-DSA-65 countersignature.
    Countersignatures by other keys are nobody's claim here (RFC 9338: anyone may add one) and are passed over."""
    declared = ph.get(L_PQ_KID)
    if L_PQ_KID in ph and not (isinstance(declared, bytes) and len(declared) == 32):
        return "pq_layer_malformed: cryptovalid.pq-kid is not a 32-byte thumbprint", "failed"
    cs = uh.get(L_COUNTERSIGNATURE)
    if isinstance(cs, list) and cs and isinstance(cs[0], bytes):   # one COSE_Countersignature, or an array of them
        cs = [cs]
    pq = []
    for c in cs if isinstance(cs, list) else []:
        if not (isinstance(c, list) and len(c) == 3 and isinstance(c[0], bytes) and isinstance(c[1], dict) and isinstance(c[2], bytes)):
            return "pq_layer_malformed: label 11 is not a COSE_Countersignature (RFC 9338)", "failed"
        sp = R.cbor_decode(c[0]) if c[0] else {}
        if isinstance(sp, dict) and sp.get(L_ALG) == R.COSE_ALG_MLDSA65:
            if R.cose_crit_problem(sp, c[1], frozenset({L_ALG, L_KID})):
                return "pq_layer_malformed: crit of the countersignature", "failed"
            pq.append((sp.get(L_KID), c[0], c[2]))
    if pin is None:
        return None, "not_checked" if declared is not None or pq else "none"
    kid = R.cose_pq_kid(pin)
    if declared is not None and declared != kid:
        return "pq_signer_mismatch: the statement names another ML-DSA-65 key", "failed"
    mine = [(sp, s) for k, sp, s in pq if k == kid]
    if not mine:
        return "pq_missing: no ML-DSA-65 countersignature by the trusted Issuer key", "failed"
    for sp, s in mine:
        why = R._signer().pq_problem(pin, _countersign_structure(pbytes, sp, payload, sig), s)
        if why is not None:
            return why, "not_checked" if why == "pq_unverifiable" else "failed"
    return None, "protected"


def verify_signed_statement(cose: bytes, issuer_pubkey_hex: str, payload: Optional[bytes] = None,
                            issuer_pq_pubkey_b64: Optional[str] = None) -> Dict:
    """Fail-closed: the Issuer key is the relying party's (kid inside the message is never trusted by itself); the
    protected header must carry alg EdDSA and CWT iss/sub; a detached payload must be supplied. `issuer_pq_pubkey_b64`: the
    Issuer's ML-DSA-65 key, whose countersignature is then required (SPEC §36 rule 5); `pq_outcome` is the one of §37."""
    if issuer_pq_pubkey_b64 is not None:
        R._pq_raw(issuer_pq_pubkey_b64)
    out = {"ok": False, "why": None, "iss": None, "sub": None, "content_type": None, "payload_sha256": None,
           "pq_outcome": "failed" if issuer_pq_pubkey_b64 else "none"}
    _, EdPub, _, InvalidSignature = _ed()
    try:
        pbytes, ph, uh, pl, sig = parse_cose_sign1(cose)
        if ph.get(L_ALG) != ALG_EDDSA:
            out["why"] = "alg is not EdDSA"; return out
        cwt = ph.get(L_CWT)
        if not isinstance(cwt, dict) or not isinstance(cwt.get(CWT_ISS), str) or not isinstance(cwt.get(CWT_SUB), str):
            out["why"] = "protected header lacks CWT Claims (15) with iss (1) and sub (2) — RFC 9943 §6"; return out
        _check_claims(cwt[CWT_ISS], cwt[CWT_SUB])
        if ph.get(L_KID) is None and 33 not in ph and 34 not in ph:
            out["why"] = "kid (4) must be present when x5t/x5chain are absent — RFC 9943 §6"; return out
        pk = bytes.fromhex(issuer_pubkey_hex)   # kid is an opaque identifier (COSE): the trusted key decides, not the kid
        if pl is None:
            if payload is None:
                out["why"] = "detached payload: pass the Statement bytes"; return out
            pl = bytes(payload)
        elif payload is not None and bytes(payload) != pl:
            out["why"] = "the attached payload differs from the given Statement"; return out
        why = _edo.strict_problem(pk, sig)   # 0.33.0, SPEC §35: before the library's equation
        if why is not None:
            raise ValueError(f"signature_invalid ({why})")
        EdPub.from_public_bytes(pk).verify(sig, _sig1(pbytes, pl))
        why, out["pq_outcome"] = _check_countersignature(pbytes, ph, uh, pl, sig, issuer_pq_pubkey_b64)
        if why is not None:
            out["why"] = why; return out
        out.update(ok=True, why="Issuer signature valid; CWT iss/sub present", iss=cwt[CWT_ISS], sub=cwt[CWT_SUB],
                   content_type=ph.get(L_CTY), payload_sha256=hashlib.sha256(pl).hexdigest())
        return out
    except Exception as e:  # noqa: BLE001 — fail-closed on any hostile input (IndexError/AttributeError from CBOR included)
        out["why"] = f"invalid: {e if isinstance(e, (ScittError, ValueError)) else type(e).__name__}"; return out


# ── Transparency Service: registration, receipts, transparent statements ─────────────────────────────────────────
def register(cose: bytes, ledger_path: str, issuer_pubkey_hex: str, payload: Optional[bytes] = None,
             issuer_pq_pubkey_b64: Optional[str] = None) -> Dict:
    """Register a Signed Statement: verify it (a TS MUST NOT register what it cannot validate — §4), then append to
    the ledger an entry whose data binds the statement: {"scitt": {"statement_sha256", "iss", "sub", "content_type"}}.
    The ledger is the hash-chained JSONL of this repository (idx, ts, data, prev_hash, self_hash). Returns the index."""
    v = verify_signed_statement(cose, issuer_pubkey_hex, payload, issuer_pq_pubkey_b64)
    if not v["ok"]:
        raise ScittError(f"registration refused: {v['why']}")
    sid = statement_id(cose)
    with file_lock(ledger_path + ".lock"):   # the read-append is atomic across processes (flock / Windows byte lock)
        entries = []
        if os.path.exists(ledger_path):
            with os.fdopen(open_regular(ledger_path), encoding="utf-8") as f:   # SPEC §5 step 0: the ledger appended to
                entries = [json_loads(l) for l in f if l.strip()]
        prev = entries[-1]["self_hash"] if entries else "0" * 64
        e = {"idx": len(entries), "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
             "data": {"scitt": {"statement_sha256": sid, "iss": v["iss"], "sub": v["sub"],
                                "content_type": v["content_type"], "payload_sha256": v["payload_sha256"]}},
             "prev_hash": prev}
        e["self_hash"] = hashlib.sha256(json.dumps(e, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        append_line(ledger_path, (json.dumps(e) + "\n").encode("utf-8"))   # 0.20.3: the whole line or nothing (truncated back)
    return {"index": e["idx"], "self_hash": e["self_hash"], "statement_sha256": sid}


def receipt(ledger_path: str, index: int, ts_keyfile: str, ts_iss: str, ts_sub: Optional[str] = None, detached: bool = True) -> bytes:
    """An RFC 9943 Receipt for entry `index`: COSE_Sign1 with protected {alg, vds=1 (RFC9162_SHA256), kid = TS key,
    CWT {iss = the TS, sub}} — the CWT Claims RFC 9943 requires in a Receipt — payload = signed tree root, unprotected
    {vdp: {-1: [bstr .cbor [tree-size, leaf-index, path]]}, "cryptovalid.leaf": canonical entry bytes}; the root payload
    is detached by default (RFC 9942 §4.4 SHOULD) — a verifier recomputes it — or attached with detached=False."""
    return receipts(ledger_path, index, ts_keyfile, ts_iss, ts_sub, detached)[0]


def receipts(ledger_path: str, index: int, ts_keyfile: str, ts_iss: str, ts_sub: Optional[str] = None, detached: bool = True,
             pq_backend=None) -> List[bytes]:
    """The EdDSA Receipt of `receipt`; with `pq_backend` it names the ML-DSA-65 key of the TS and a second Receipt, signed
    with that key (alg -49, RFC 9964), follows it (SPEC §36 rule 5)."""
    _check_claims(ts_iss, ts_sub or ts_iss)
    leaves = M.leaves_from_ledger(ledger_path)
    if not (0 <= index < len(leaves)):
        raise ScittError(f"index {index} outside the ledger ({len(leaves)} entries)")
    sk, pk = _load_sk(ts_keyfile)
    root = M.mth(leaves)
    path = M.inclusion_proof(index, leaves)
    common = {L_VDS: VDS_RFC9162_SHA256, L_CWT: {CWT_ISS: ts_iss, CWT_SUB: ts_sub or ts_iss}}
    header = {**common, L_ALG: ALG_EDDSA, L_KID: pk}
    if pq_backend is not None:
        header[L_PQ_KID] = R.cose_pq_kid(pq_backend.public_key_b64)
    protected = R.cbor_encode(header)
    signed = [(protected, sk.sign(_sig1(protected, root)))]
    if pq_backend is not None:
        protected = R.cbor_encode({**common, L_ALG: R.COSE_ALG_MLDSA65, L_KID: header[L_PQ_KID]})
        signed.append((protected, R._signer().pq_sign(pq_backend, _sig1(protected, root))))
    unprotected = {L_VDP: {VDP_INCLUSION: [R.cbor_encode([len(leaves), index, list(path)])]}, L_LEAF: leaves[index]}
    # RFC 9942 §4.4: the payload (the root) SHOULD be detached — the verifier recomputes it from the leaf and the path
    return [TAG_COSE_SIGN1 + R.cbor_encode([p, unprotected, None if detached else root, s]) for p, s in signed]


def _root_from_inclusion(m: int, n: int, leaf: bytes, proof: List[bytes]) -> Optional[bytes]:
    """RFC 9162 §2.1.3.2 walked to the root (None when the path cannot be walked)."""
    if m >= n or m < 0:
        return None
    fn, sn, r = m, n - 1, leaf
    for p in proof:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            r = M.node_hash(p, r)
            while not (fn & 1) and fn != 0:
                fn >>= 1; sn >>= 1
            fn >>= 1; sn >>= 1
        else:
            r = M.node_hash(r, p)
            fn >>= 1; sn >>= 1
    return r if sn == 0 else None


def transparent_statement(cose: bytes, receipts: List[bytes]) -> bytes:
    """The Signed Statement with `receipts` (394) = [+ bstr .cbor Receipt] in its unprotected header; protected
    header, payload and signature are copied byte for byte (a Transparent Statement is the same COSE_Sign1)."""
    if not receipts:
        raise ScittError("at least one receipt (RFC 9943 Fig. 7: [+ bstr])")
    pbytes, _, uh, pl, sig = parse_cose_sign1(cose)
    for r in receipts:
        parse_cose_sign1(r, R.COSE_CRIT_SCITT_RECEIPT)       # each must itself be a COSE_Sign1
    uh = dict(uh); uh[L_RECEIPTS] = list(uh.get(L_RECEIPTS, [])) + [bytes(r) for r in receipts]
    return TAG_COSE_SIGN1 + R.cbor_encode([pbytes, uh, pl, sig])


def verify_transparent_statement(cose: bytes, issuer_pubkey_hex: str, ts_pubkey_hex: str, payload: Optional[bytes] = None,
                                 expected_ts_iss: Optional[str] = None, issuer_pq_pubkey_b64: Optional[str] = None,
                                 ts_pq_pubkey_b64: Optional[str] = None) -> Dict:
    """Relying-party check, offline and fail-closed: (1) the Issuer signature and CWT claims of the Signed Statement;
    (2) at least one Receipt whose TS signature verifies with the TRUSTED TS key, whose CWT iss is the expected TS,
    whose leaf (the canonical ledger entry, given unsigned in the receipt) binds THIS statement's SHA-256, and whose
    RFC 6962 inclusion path rebuilds the root the TS signed. A receipt naming another statement, another root or
    another key does not count. `issuer_pq_pubkey_b64` and `ts_pq_pubkey_b64` (SPEC §36 rule 5) require the Issuer's
    ML-DSA-65 countersignature, and an ML-DSA-65 Receipt of the TS beside the EdDSA one."""
    if ts_pq_pubkey_b64 is not None:
        R._pq_raw(ts_pq_pubkey_b64)
    st = verify_signed_statement(cose, issuer_pubkey_hex, payload, issuer_pq_pubkey_b64)
    ts_layer = "failed" if ts_pq_pubkey_b64 else "none"
    out = {"ok": False, "why": None, "statement": st, "receipts": [], "pq_outcome": verifier_pq_outcome([st["pq_outcome"], ts_layer])}
    if not st["ok"]:
        out["why"] = f"signed statement: {st['why']}"; return out
    try:
        _, _, uh, _, _ = parse_cose_sign1(cose)
        want = statement_id(cose)        # the signed parts only: unprotected header and encoder do not matter
    except Exception as e:  # noqa: BLE001
        out["why"] = f"invalid: {e if isinstance(e, ScittError) else type(e).__name__}"; return out
    recs = uh.get(L_RECEIPTS)
    if not isinstance(recs, list) or not recs or not all(isinstance(r, bytes) for r in recs):
        out["why"] = "no receipts (label 394) in the unprotected header"; return out
    _, EdPub, _, InvalidSignature = _ed()
    good = good_pq = 0
    ts_layer = "none"
    for i, rb in enumerate(recs):
        res = {"index": i, "ok": False, "why": None}
        out["receipts"].append(res)
        try:
            rp, rph, ruh, rpl, rsig = parse_cose_sign1(rb, R.COSE_CRIT_SCITT_RECEIPT)
            pq = rph.get(L_ALG) == R.COSE_ALG_MLDSA65
            if not (pq or rph.get(L_ALG) == ALG_EDDSA) or rph.get(L_VDS) != VDS_RFC9162_SHA256:
                res["why"] = "unsupported alg/vds"; continue
            if pq or L_PQ_KID in rph:
                ts_layer = "not_checked"
            if pq and ts_pq_pubkey_b64 is None:
                res["why"] = "an ML-DSA-65 receipt, and no ML-DSA-65 key of the TS is trusted: not checked"; continue
            cwt = rph.get(L_CWT)
            if not isinstance(cwt, dict) or not isinstance(cwt.get(CWT_ISS), str) or not isinstance(cwt.get(CWT_SUB), str):
                res["why"] = "receipt lacks CWT Claims iss/sub (RFC 9943 §6)"; continue
            if expected_ts_iss is not None and cwt[CWT_ISS] != expected_ts_iss:
                res["why"] = f"receipt iss {cwt[CWT_ISS]!r} is not the expected TS"; continue
            tpk = bytes.fromhex(ts_pubkey_hex)
            if rph.get(L_KID) != (R.cose_pq_kid(ts_pq_pubkey_b64) if pq else tpk):
                res["why"] = "receipt kid differs from the trusted TS key"; continue
            leaf_canon = ruh.get(L_LEAF)
            if not isinstance(leaf_canon, bytes):
                res["why"] = "receipt carries no canonical leaf (cryptovalid.leaf)"; continue
            entry = json_loads(leaf_canon.decode("utf-8"))
            if not (isinstance(entry, dict) and isinstance(entry.get("data"), dict) and isinstance(entry["data"].get("scitt"), dict)):
                res["why"] = "the receipt's leaf is not a SCITT registration entry"; continue
            if entry["data"]["scitt"].get("statement_sha256") != want:
                res["why"] = "the receipt's leaf binds another statement"; continue
            vdp = ruh.get(L_VDP)
            proofs = vdp.get(VDP_INCLUSION) if isinstance(vdp, dict) else None
            if not isinstance(proofs, list) or not proofs or not isinstance(proofs[0], bytes):
                res["why"] = "no inclusion proof (vdp -1)"; continue
            dec = R.cbor_decode(proofs[0])
            if not (isinstance(dec, list) and len(dec) == 3):
                res["why"] = "malformed inclusion proof"; continue
            n, idx, path = dec
            # RFC 9942: tree-size and leaf-index are uint — a CBOR true/false is not (audit V1 #8, 30/09/2026)
            if not (type(n) is int and type(idx) is int and n >= 0 and idx >= 0 and isinstance(path, list) and all(isinstance(h, bytes) and len(h) == 32 for h in path)):
                res["why"] = "malformed inclusion proof"; continue
            if idx != entry.get("idx"):
                res["why"] = "leaf index differs from the entry's idx"; continue
            # the root: recomputed from the leaf and the (unsigned) path — RFC 9942 §5.2.1 — then the TS signature is
            # checked over THAT root; an attached payload must equal it
            recomputed = _root_from_inclusion(idx, n, M.leaf_hash(leaf_canon), path)
            if recomputed is None:
                res["why"] = "inclusion path does not rebuild a root"; continue
            if rpl is not None and rpl != recomputed:
                res["why"] = "inclusion path does not rebuild the signed root"; continue
            if pq:
                R._pq_verify(ts_pq_pubkey_b64, rsig, _sig1(rp, recomputed))
            else:
                why = _edo.strict_problem(tpk, rsig)   # 0.33.0, SPEC §35: before the library's equation
                if why is not None:
                    raise ValueError(f"signature_invalid ({why})")
                EdPub.from_public_bytes(tpk).verify(rsig, _sig1(rp, recomputed))
            res.update(ok=True, why="TS signature valid over the root rebuilt from the leaf and the path; the leaf binds this statement",
                       tree_size=n, leaf_index=idx, ts_iss=cwt[CWT_ISS], signed_root=recomputed.hex(), payload_detached=rpl is None)
            if pq:
                res["alg"] = "ML-DSA-65"; good_pq += 1
            else:
                good += 1
        except Exception as e:  # noqa: BLE001 — every hostile receipt is a refused receipt, never a crash
            res["why"] = f"invalid: {e if isinstance(e, (ScittError, ValueError)) else type(e).__name__}"
    out["ok"] = good > 0 and (good_pq > 0 or ts_pq_pubkey_b64 is None)
    out["why"] = f"{good + good_pq} of {len(recs)} receipt(s) valid" if out["ok"] else (
        "pq_missing: no valid ML-DSA-65 receipt of the trusted TS" if good else "no valid receipt")
    if ts_pq_pubkey_b64 is not None:
        ts_layer = "protected" if good_pq else "failed"
    layers = [st["pq_outcome"], ts_layer]
    out["pq_outcome"] = verifier_pq_outcome(layers)
    if out["pq_outcome"] == "protected" and "none" in layers:   # the Issuer's layer, or the TS's, and not the other
        out["pq_outcome"] = "partial"
    return out


def _read_bytes(path: str) -> bytes:
    return read_input(path)   # SPEC §5 step 0: a regular file or a pipe, bounded


try:   # 0.20.3: the one writer of every command (verifier.py): an outcome is written whole, or exit 74
    from verifier import os_error_text, nonempty, append_line, emit, file_lock, open_regular, OutputNotWritten, Parser, read_input, read_regular, receipt_cli, refuse_directory, write_output, read_seed, STRICT_PQ_HELP, pq_exit, pq_outcome as verifier_pq_outcome
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import STRICT_PQ_HELP, pq_exit, pq_outcome as verifier_pq_outcome, os_error_text, nonempty, append_line, emit, file_lock, open_regular, OutputNotWritten, Parser, read_input, read_regular, receipt_cli, refuse_directory, write_output, read_seed


@receipt_cli
def main(argv=None) -> int:
    ap = Parser(description="SCITT (RFC 9943) signed / transparent statements over a cryptovalid ledger")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign"); s.add_argument("statement"); s.add_argument("--cty", required=True); s.add_argument("--iss", required=True)
    s.add_argument("--sub", required=True); s.add_argument("--key", required=True); s.add_argument("--out", required=True); s.add_argument("--detached", action="store_true")
    r = sub.add_parser("register"); r.add_argument("signed"); r.add_argument("--ledger", required=True); r.add_argument("--issuer-pubkey", required=True)
    r.add_argument("--ts-key", required=True); r.add_argument("--ts-iss", required=True); r.add_argument("--out", required=True, help="transparent statement")
    r.add_argument("--statement", type=nonempty, help="the Statement bytes when the payload is detached")
    v = sub.add_parser("verify"); v.add_argument("transparent"); v.add_argument("--issuer-pubkey", required=True); v.add_argument("--ts-pubkey", required=True)
    v.add_argument("--ts-iss"); v.add_argument("--statement", type=nonempty)
    s.add_argument("--pq-key", help="the Issuer's ML-DSA-65 key file (signer.py keygen --pq): a countersignature is added (SPEC §36)")
    s.add_argument("--pq-kms", help="AWS KMS key id/ARN/alias with KeySpec ML_DSA_65, instead of --pq-key")
    r.add_argument("--ts-pq-key", help="the TS's ML-DSA-65 key file: a second receipt is added (SPEC §36)")
    r.add_argument("--ts-pq-kms", help="AWS KMS key id/ARN/alias with KeySpec ML_DSA_65, instead of --ts-pq-key")
    for c in (r, v):
        c.add_argument("--issuer-pq-pubkey", help="the Issuer's ML-DSA-65 key (base64): its countersignature is required")
    v.add_argument("--ts-pq-pubkey", help="the TS's ML-DSA-65 key (base64): an ML-DSA-65 receipt is required beside the EdDSA one")
    v.add_argument("--strict-pq", action="store_true", help=STRICT_PQ_HELP)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "sign":
            refuse_directory(a.out, a.key)
            pl = _read_bytes(a.statement)
            cose = signed_statement(pl, a.cty, a.iss, a.sub, a.key, detached=a.detached,
                                    pq_backend=R._signer().pq_backend_from_args(a.pq_key, a.pq_kms))
            write_output(a.out, cose)   # 0.20.3: whole at --out, or exit 74
            emit(json.dumps({"stato": "OK", "bytes": len(cose), "sha256": hashlib.sha256(cose).hexdigest()})); return 0
        if a.cmd == "register":
            refuse_directory(a.out, a.ts_key)   # 0.20.3: before the ledger line, never after it
            cose = _read_bytes(a.signed)
            pl = _read_bytes(a.statement) if a.statement else None  # classe-ok: C34 type=nonempty refuses the empty value at parse time
            pq = R._signer().pq_backend_from_args(a.ts_pq_key, a.ts_pq_kms)   # an unusable key stops before the ledger line
            reg = register(cose, a.ledger, a.issuer_pubkey, pl, a.issuer_pq_pubkey)
            ts = transparent_statement(cose, receipts(a.ledger, reg["index"], a.ts_key, a.ts_iss, pq_backend=pq))
            try:   # 0.20.3: whole at --out, or exit 74 — and the line says the statement IS in the ledger
                write_output(a.out, ts)
            except OutputNotWritten as e:
                raise OutputNotWritten(f"{e}; the statement is registered in the ledger (index {reg['index']}): only the "
                                       "transparent statement was not written") from None
            emit(json.dumps({"stato": "OK", **reg, "transparent_bytes": len(ts)})); return 0
        ts = read_regular(a.transparent)   # SPEC §5 step 0: opened once without blocking
        pl = read_regular(a.statement) if a.statement else None  # classe-ok: C34 type=nonempty refuses the empty value at parse time
        res = verify_transparent_statement(ts, a.issuer_pubkey, a.ts_pubkey, pl, a.ts_iss, a.issuer_pq_pubkey, a.ts_pq_pubkey)
        emit(json.dumps(res, ensure_ascii=False)); return pq_exit(0 if res["ok"] else 1, res["pq_outcome"], a.strict_pq)
    except OutputNotWritten:
        raise
    except (ScittError, OSError, ValueError) as e:
        emit(json.dumps({"stato": "ERRORE", "motivo": os_error_text(e)}, ensure_ascii=False)); return 2


if __name__ == "__main__":
    sys.exit(main())

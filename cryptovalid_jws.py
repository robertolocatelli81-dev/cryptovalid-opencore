#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""
CryptoValid Open Core — JWS (RFC 7515) container for a ledger record, EdDSA (RFC 8037), optional `x5c`.

Status: EXPERIMENTAL. Outside the maintained core of cryptovalid-opencore (README, "Core and experimental
modules"): kept, installed and tested, no new scope is added here.

Why (2026-09-13): Implementing Regulation (EU) 2025/2531 names JAdES (ETSI TS 119 182-1) among the signature
formats for qualified electronic ledgers and requires the `x5c` header (RFC 7515 §4.1.6) to be present. This
module produces and verifies the JWS COMPACT SERIALISATION of a record's canonical form with `alg: EdDSA`,
`kid` = the Ed25519 public key (hex) and, when the caller supplies a certificate chain, `x5c` (base64 DER).

Honest scope: this is the JWS/JOSE container with the JAdES-relevant header, NOT a full JAdES signature
(no JAdES `sigT`/`x5t#o`/`srCms` profile, no qualified certificate issued here). The qualified certificate
and the CA validation are the user's and the QTSP's; the toolkit only puts them in the right place.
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
import base64
import hashlib
import re
import json
import os
import sys
from typing import Dict, List, Optional
try:   # SPEC §30: one nesting bound for every JSON text, on every Python
    from verifier import json_loads_bounded as json_loads
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import json_loads_bounded as json_loads

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cryptovalid_merkle as M  # noqa: E402


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


_B64U = re.compile(r"[A-Za-z0-9_-]*")


def _b64u_dec(s: str) -> bytes:
    """Strict BASE64URL of RFC 7515 §2: URL alphabet, no '=' padding, canonical (re-encoding gives back the input).
    audit V1 #10 (30/09/2026): '==' and the standard alphabet '+' '/' were accepted, a second encoding of one signature."""
    if not isinstance(s, str) or not _B64U.fullmatch(s) or len(s) % 4 == 1:
        raise ValueError("not strict base64url (RFC 7515)")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if _b64u(raw) != s:
        raise ValueError("non-canonical base64url (RFC 7515)")
    return raw


def _ed():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    return Ed25519PrivateKey, Ed25519PublicKey, serialization


PQ_ALG = "ML-DSA-65"                # RFC 9964 §3, the JOSE name
H_PQ_KID = "cryptovalid_pq_kid"     # SPEC §36 rule 7: in the EdDSA header, the thumbprint of the ML-DSA-65 key beside it


def _signer():
    try:
        import signer
    except ImportError:   # python3 -m opencore.<module> from the parent directory
        from opencore import signer
    return signer


def pq_kid(public_key_b64: str) -> str:
    """JWK Thumbprint (RFC 7638, SHA-256) of the AKP key of ML-DSA-65: alg, kty and pub (RFC 9964 §6)."""
    raw = _signer()._b64_strict(public_key_b64, _signer().PQ_PK_LEN)
    if raw is None:
        raise ValueError("a post-quantum key is the strict base64 of a 1952-byte ML-DSA-65 public key")
    jwk = json.dumps({"alg": PQ_ALG, "kty": "AKP", "pub": _b64u(raw)}, sort_keys=True, separators=(",", ":"))
    return _b64u(hashlib.sha256(jwk.encode("ascii")).digest())


def sign_entry(entry: Dict, keyfile: str, x5c: Optional[List[str]] = None, pq_backend=None) -> str:
    """JWS compact of the record's CANONICAL form (same bytes the ledger hashes). x5c: list of base64 DER
    certificates (leaf first), passed through untouched — a qualified certificate makes it JAdES-relevant. With `pq_backend`
    (signer.pq_backend_from_args) the general JSON serialization with two signatures, EdDSA and ML-DSA-65 (SPEC §36 rule 7)."""
    Ed25519PrivateKey, _, ser = _ed()
    sk = Ed25519PrivateKey.from_private_bytes(read_seed(keyfile))   # SPEC §5 step 0
    pk = sk.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()
    header = {"alg": "EdDSA", "typ": "JOSE", "kid": pk, "cty": "application/cryptovalid-record+json"}
    if x5c is not None:
        if not isinstance(x5c, list) or not x5c or not all(isinstance(c, str) for c in x5c):
            raise ValueError("x5c: a list, not empty, of base64 DER certificates")
        for c in x5c:
            if private_key_shape(c.encode("utf-8")):   # SPEC §32 rule 6: the header is public
                raise ValueError("x5c: a private key where a certificate goes")
            base64.b64decode(c, validate=True)     # must be standard base64 (RFC 7515 §4.1.6), not base64url
        header["x5c"] = x5c
    if pq_backend is not None:
        header[H_PQ_KID] = pq_kid(pq_backend.public_key_b64)
    h = _b64u(json.dumps(header, sort_keys=True, separators=(",", ":")).encode())
    p = _b64u(M.canonical(entry))
    sig = sk.sign(f"{h}.{p}".encode("ascii"))
    if pq_backend is None:
        return f"{h}.{p}.{_b64u(sig)}"
    h2 = _b64u(json.dumps({"alg": PQ_ALG, "typ": "JOSE+JSON", "kid": header[H_PQ_KID], "cty": header["cty"]}, sort_keys=True, separators=(",", ":")).encode())
    sig2 = _signer().pq_sign(pq_backend, f"{h2}.{p}".encode("ascii"))
    return json.dumps({"payload": p, "signatures": [{"protected": h, "signature": _b64u(sig)}, {"protected": h2, "signature": _b64u(sig2)}]},
                      separators=(",", ":"))


class _DuplicateKey(ValueError):
    pass


def _no_duplicate_keys(pairs):
    seen = {}
    for k, v in pairs:
        if k in seen:   # the name comes from anyone: ascii, or a lone surrogate stops the receipt (exit 74)
            raise _DuplicateKey(repr(k).encode("ascii", "backslashreplace").decode("ascii")[:80])
        seen[k] = v
    return seen


SUPPORTED_CRIT: frozenset = frozenset()   # JOSE extensions this verifier understands when listed in "crit": none


def _header(h: str) -> tuple:
    """(protected header, None) or (None, the refusal), before any signature is checked."""
    # RFC 7515 §10.12 (read at rfc-editor.org on 2026-11-20): "JWS parsers MUST either reject JWSs with duplicate
    # Header Parameter names" or keep the lexically last; rejected here (SPEC v0.13 §21 rule 2)
    try:
        header = json_loads(_b64u_dec(h), object_pairs_hook=_no_duplicate_keys)
    except _DuplicateKey as e:
        return None, {"ok": False, "why": f"header_duplicate_key: {e}"[:160]}
    if not isinstance(header, dict):
        return None, {"ok": False, "why": "header_not_an_object"}
    # RFC 7515 §4.1.11 + Appendix E: a critical extension that is not understood makes the JWS invalid; an empty,
    # non-list, non-string or duplicated "crit" breaks the producer rules (recipients MAY reject: we do). No
    # critical extension is supported here (fleet audit 04/11/2026: crit=["zz-ext"] was accepted). These refusals
    # come before the signature check, so they say nothing about the signature (no `signature_valid`, like `alg`).
    if "crit" in header:
        crit = header["crit"]
        if (not isinstance(crit, list) or not crit or not all(isinstance(n, str) for n in crit)
                or len(set(crit)) != len(crit)):
            return None, {"ok": False, "why": "crit_malformed"}
        unsupported = [n for n in crit if n not in SUPPORTED_CRIT]
        if unsupported:
            # the names come from anyone, before the signature: ascii, or a lone surrogate stops the receipt (exit 74)
            return None, {"ok": False, "why": "crit_unsupported:"
                          + ",".join(unsupported)[:120].encode("ascii", "backslashreplace").decode("ascii")}
    return header, None


def _split_general(jws: str) -> tuple:
    """RFC 7515 §7.2.1: (the EdDSA signature as a compact JWS, (protected, payload, signature) of the ML-DSA-65 one or None,
    names not understood), or ValueError. One signature of each algorithm at most; members not understood are ignored, as
    the RFC says, and named; an unprotected `header` is not a form this module reads."""
    doc = json_loads(jws, object_pairs_hook=_no_duplicate_keys)
    if not isinstance(doc, dict) or not isinstance(doc.get("payload"), str) or not isinstance(doc.get("signatures"), list) or not doc["signatures"]:
        raise ValueError("jws_json_malformed: payload and signatures are required (RFC 7515 7.2.1)")
    ignored, by_alg = sorted(set(doc) - {"payload", "signatures"}), {}
    for s in doc["signatures"]:
        if not isinstance(s, dict) or not isinstance(s.get("protected"), str) or not isinstance(s.get("signature"), str) or "header" in s:
            raise ValueError("jws_json_malformed: each signature has protected and signature, and no unprotected header")
        header, refusal = _header(s["protected"])
        if refusal:
            raise ValueError(refusal["why"])
        alg = header.get("alg")
        ignored += sorted("signatures." + k for k in set(s) - {"protected", "signature"})
        if alg not in ("EdDSA", PQ_ALG):
            ignored.append(f"signature with alg {alg!r}")
        elif alg in by_alg:
            raise ValueError(f"jws_json_malformed: two {alg} signatures")
        else:
            by_alg[alg] = (header, s["protected"], s["signature"])
    if "EdDSA" not in by_alg:
        raise ValueError("no EdDSA signature")
    ed = by_alg["EdDSA"]
    return f"{ed[1]}.{doc['payload']}.{ed[2]}", by_alg.get(PQ_ALG), [ascii(x)[1:-1][:120] for x in ignored]


def verify(jws: str, trusted_pubkey_hex: Optional[str] = None, trusted_pq_pubkey_b64: Optional[str] = None) -> Dict:
    """Compact, or the general JSON serialization `sign_entry` writes with an ML-DSA-65 key. `trusted_pq_pubkey_b64` makes the
    ML-DSA-65 signature required; `pq_outcome` is the one of SPEC §37. The EdDSA signature: `_verify_compact`."""
    want = pq_kid(trusted_pq_pubkey_b64) if trusted_pq_pubkey_b64 is not None else None
    pq, ignored = None, []
    if isinstance(jws, str) and jws.lstrip()[:1] == "{":
        try:
            jws, pq, ignored = _split_general(jws)
        except (ValueError, RecursionError) as e:
            why = str(e) if type(e) is ValueError else f"jws_json_malformed: {type(e).__name__}"
            return {"ok": False, "why": why[:200], "pq_outcome": "failed" if want else "none"}
    r = dict(_verify_compact(jws, trusted_pubkey_hex))
    if ignored:
        r["ignored"] = ignored
    declared = r.get("header", {}).get(H_PQ_KID)
    why = None
    if want is None:
        r["pq_outcome"] = "not_checked" if pq is not None or declared is not None else "none"
        return r
    if pq is None:
        why = "pq_missing"
    elif pq[0].get("kid") != want or (declared is not None and declared != want):
        why = "pq_signer_mismatch"
    else:
        try:
            why = _signer().pq_problem(trusted_pq_pubkey_b64, f"{pq[1]}.{jws.split('.')[1]}".encode("ascii"), _b64u_dec(pq[2]))
        except (ValueError, IndexError):
            why = "malformed_pq_field"
    r["pq_outcome"] = "protected" if why is None else "not_checked" if why == "pq_unverifiable" else "failed"
    if why is not None and r["ok"]:
        r.update(ok=False, why=f"ML-DSA-65 signature: {why}")
    return r


def _verify_compact(jws: str, trusted_pubkey_hex: Optional[str] = None) -> Dict:
    """Verifies the EdDSA signature; the key must be the TRUSTED one given by the relying party (`kid` in the
    header is informative). Returns the decoded record and the header (x5c passed back for CA validation)."""
    _, Ed25519PublicKey, _ = _ed()
    try:
        h, p, s = jws.split(".")
        header, refusal = _header(h)
        if refusal:
            return refusal
        if header.get("alg") != "EdDSA":
            return {"ok": False, "why": f"alg not supported: {header.get('alg')!r}"}
        kid = header.get("kid")
        pk = trusted_pubkey_hex or kid
        if trusted_pubkey_hex and kid != trusted_pubkey_hex:
            return {"ok": False, "why": "kid differs from the trusted key"}
        why = _edo.strict_problem(bytes.fromhex(pk), _b64u_dec(s))   # 0.33.0, SPEC §35: before the library's equation
        if why is not None:
            return {"ok": False, "signature_valid": False, "why": f"signature_invalid ({why})"}
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk)).verify(_b64u_dec(s), f"{h}.{p}".encode("ascii"))
        try:   # the payload is a ledger record: SPEC §3, a key twice in one object is refused (until 0.27.0 the last won)
            payload = json_loads(_b64u_dec(p), object_pairs_hook=_no_duplicate_keys)
        except _DuplicateKey as e:
            return {"ok": False, "signature_valid": True, "why": f"payload_duplicate_key: {e}"[:160]}
        return {"ok": bool(trusted_pubkey_hex), "signature_valid": True, "header": header, "record": payload,
                "x5c_present": "x5c" in header,
                "why": ("signature valid under the trusted key" if trusted_pubkey_hex else
                        "signature valid, but the key was taken from the header: NOT trusted (pass trusted_pubkey_hex)")}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "signature_valid": False, "why": f"{type(e).__name__}"}


try:   # 0.33.0: an Ed25519 key or R of small or mixed order is refused before the library's equation (SPEC §35)
    import ed25519_order as _edo
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore import ed25519_order as _edo


try:   # 0.20.3: the one writer of every command (verifier.py): an outcome is written whole, or exit 74
    from verifier import STRICT_PQ_HELP, pq_exit, emit, Parser, private_key_shape, read_input_text, read_text_regular, receipt_cli, read_seed
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import STRICT_PQ_HELP, pq_exit, emit, Parser, private_key_shape, read_input_text, read_text_regular, receipt_cli, read_seed


@receipt_cli
def main(argv: Optional[List[str]] = None) -> int:
    p = Parser(prog="cryptovalid_jws", description="JWS (EdDSA, optional x5c) for a ledger record")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("sign"); a.add_argument("ledger"); a.add_argument("index", type=int); a.add_argument("keyfile"); a.add_argument("--x5c", nargs="+")
    v = sub.add_parser("verify"); v.add_argument("jws_file"); v.add_argument("trusted_pubkey_hex")
    a.add_argument("--pq-key", help="ML-DSA-65 key file (signer.py keygen --pq): the general JSON serialization with two signatures (SPEC §36)")
    a.add_argument("--pq-kms", help="AWS KMS key id/ARN/alias with KeySpec ML_DSA_65, instead of --pq-key")
    v.add_argument("--trusted-pq-pubkey", help="ML-DSA-65 key (base64) whose signature is required too")
    v.add_argument("--strict-pq", action="store_true", help=STRICT_PQ_HELP)
    args = p.parse_args(argv)
    if args.cmd == "sign":
        import io
        entries = [json_loads(l) for l in io.StringIO(read_input_text(args.ledger)) if l.strip()]   # SPEC §5 step 0
        emit(sign_entry(entries[args.index], args.keyfile, args.x5c,
                        _signer().pq_backend_from_args(args.pq_key, args.pq_kms))); return 0
    if args.trusted_pq_pubkey is not None:
        try:
            pq_kid(args.trusted_pq_pubkey)
        except ValueError as e:
            p.error(f"--trusted-pq-pubkey: {e}")
    r = verify(read_text_regular(args.jws_file).strip(), args.trusted_pubkey_hex, args.trusted_pq_pubkey)   # SPEC §5 step 0: never waits
    emit(json.dumps(r, indent=1, ensure_ascii=False)); return pq_exit(0 if r["ok"] else 1, r["pq_outcome"], args.strict_pq)


if __name__ == "__main__":
    raise SystemExit(main())

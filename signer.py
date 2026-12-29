#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
CryptoValid Open Core — Ed25519 signing layer for the evidence format.

SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Roberto Locatelli

Makes each hash-chained ledger entry cryptographically ATTRIBUTABLE and INDEPENDENTLY
VERIFIABLE: the signature commits to the entry's `self_hash`, so a third party checks
*who* sealed *what* — with nothing but this file and a public key. This is the enterprise
edge that closed, cloud GRC evidence tools (which say "trust our database") do not give
you: signed, self-hosted, offline-verifiable evidence.

Design (honest, minimal):
  - The CORE hash verifier stays STDLIB-ONLY. Signatures are an OPTIONAL layer that needs
    the `cryptography` package. Absence of signatures never weakens the hash chain.
  - The signature covers `self_hash` (which already commits to {idx, ts, data, prev_hash}).
    `signature` and `signer` are attestation fields excluded from the content hash — so a
    signed ledger still passes the stdlib hash verification unchanged.

Usage:
  python3 signer.py keygen  signer.key
  python3 signer.py sign    ledger.jsonl  ledger.signed.jsonl  signer.key
  python3 signer.py verify  ledger.signed.jsonl  [--pubkey <hex>]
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
import base64, binascii, re
import hashlib
import json
import os
import sys
from typing import Dict, List, Optional
try:   # SPEC §30: one nesting bound for every JSON text, on every Python
    from verifier import json_loads_bounded as json_loads
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import json_loads_bounded as json_loads


# attestation fields excluded from the content hash: classical (signature/signer) and, since 0.12.0, the
# post-quantum companion (signature_pq/signer_pq, ML-DSA-65 FIPS 204 over the same self_hash bytes); since 0.20.2 the
# RFC 3161 tsa_token (a token over self_hash cannot be inside the bytes self_hash is computed from; SPEC §3)
ATTEST = ("self_hash", "signature", "signer", "signature_pq", "signer_pq", "tsa_token", "signature_composite",
          "signer_composite")   # the last two: the composite layer of SPEC v0.18 §34
# ML-DSA-65 (FIPS 204) profile of the hybrid layer — pure ML-DSA (NOT HashML-DSA) with the EMPTY context string.
# 0.12.0 used a domain context ("cryptovalid/entry/1"); 0.13.0 dropped it after checking the ecosystem for real
# (16/09/2026): the JDK's built-in ML-DSA provider (24 → 27) has NO API to set a context (JEP 497 non-goal), so a
# plain `verify(pk, msg, sig)` there cannot check a context-signed signature (AWS KMS could have signed one via
# EXTERNAL_MU; the JDK verifier was the real constraint — council 16/09). Entries and tips are separated by message
# FORMAT instead (64 hex chars vs a JSON object): disjoint byte sets, verified by re-deriving the message, declared.
# CONSEQUENCE (MUST): the ML-DSA key is DEDICATED to this profile — with no context, any other application signing
# a 64-hex string with the same key would produce a valid entry signature (the Ed25519 layer has the same property).
# message = the UTF-8 bytes of the 64-char lowercase-hex `self_hash` string (the same bytes Ed25519 signs);
# signature 3309 bytes (hedged signing MAY differ per call), public key 1952 bytes (pkEncode), both base64 standard
# alphabet with padding, decoded STRICTLY (no whitespace, no stray characters, canonical length).
PQ_CTX_ENTRY = b""     # kept as a named constant: the profile's context is EMPTY, on purpose
PQ_SIG_LEN, PQ_PK_LEN = 3309, 1952
COMPOSITE_PK_LEN, COMPOSITE_SIG_MAX = 1952 + 97, 3309 + 104   # SPEC §34: RFC 10073 §4.1; ECDSA P-384 DER is at most 104 bytes
_HEX64 = re.compile(r"[0-9a-f]{64}")


def _edo():
    """ed25519_order (0.21.0), from the source tree or the installed package."""
    try:
        import ed25519_order
    except ImportError:   # python3 -m opencore.<module> from the parent directory
        from opencore import ed25519_order
    return ed25519_order


def _b64_strict(s, n: int):
    """Strict standard base64 of exactly n bytes, or None (Python's lenient decoder took spaces and '!')."""
    if not isinstance(s, str) or len(s) != ((n + 2) // 3) * 4:
        return None
    try:
        raw = base64.b64decode(s, validate=True)
    except (ValueError, binascii.Error):
        return None
    return raw if len(raw) == n and base64.b64encode(raw).decode() == s else None


_ENTRY_KEYS = frozenset({"idx", "ts", "data", "prev_hash", "self_hash", "signature", "signer", "tsa_token", "signature_pq",
                         "signer_pq", "signature_composite", "signer_composite"})   # SPEC §2.1, as verifier.ENTRY_KEYS (signer.py also runs vendored alone)


def _content_self_hash_ok(entry: Dict) -> bool:
    """Ricomputa self_hash dal CONTENUTO (esclude self_hash/signature/signer) e lo confronta.
    Così la verifica di firma cattura anche la manomissione del contenuto: contenuto→self_hash→firma."""
    sh = entry.get("self_hash")
    if not sh:
        return False
    body = {k: v for k, v in entry.items() if k not in ATTEST}
    payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    return sh in (hashlib.sha256(payload).hexdigest(), hashlib.sha3_256(payload).hexdigest())


def _mldsa():
    """ML-DSA-65 (FIPS 204) from `cryptography` >= 48; None when not available (verdicts then say 'not verified')."""
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        return None
    try:
        mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(32))      # 47.0.0 has the module and not the algorithm
    except UnsupportedAlgorithm:
        return None
    return mldsa


def _ed():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey, Ed25519PublicKey)
        return Ed25519PrivateKey, Ed25519PublicKey, serialization
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("the signature layer requires 'cryptography' (pip install cryptography); "
                           "the core hash verifier stays stdlib-only") from e


def keygen(path: str) -> Dict:
    """Genera una chiave Ed25519 e la salva (seed hex, chmod 600). Ritorna la pubblica (hex). 0.20.3: never over an
    existing path (FileExistsError, as O_EXCL): a key is replaced only by moving or deleting it by hand."""
    Ed25519PrivateKey, _, ser = _ed()
    sk = Ed25519PrivateKey.generate()
    seed = sk.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
    from verifier import write_new   # 0.20.3: the seed is whole at `path` or not there, and never over an existing file
    write_new(path, seed.hex(), mode=0o600)
    pk = sk.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    return {"keyfile": path, "public_key_hex": pk.hex()}


def keygen_pq(path: str) -> Dict:
    """ML-DSA-65 keypair (FIPS 204): private key as PKCS#8 DER base64 in `path` (chmod 600), public raw base64
    returned — the post-quantum half of a HYBRID signature. NIST IR 8547 (final, October 2026, §4.1.1 Table 2): EdDSA
    (Ed25519) deprecated after 2030 and disallowed after 2035: a ledger kept for the 10-year retention windows crosses
    that line."""
    m = _mldsa()
    if m is None:
        raise RuntimeError("ML-DSA-65 needs cryptography >= 48")
    from cryptography.hazmat.primitives import serialization as ser
    sk = m.MLDSA65PrivateKey.generate()
    der = sk.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    from verifier import write_new   # 0.20.3: never over an existing file (as O_EXCL), and never cut
    write_new(path, base64.b64encode(der).decode(), mode=0o600)
    return {"keyfile": path, "alg": "ml-dsa-65", "public_key_b64": base64.b64encode(sk.public_key().public_bytes_raw()).decode()}


class FilePQBackend:
    """ML-DSA-65 private key on disk (keygen_pq): `.sign(msg)` (pure ML-DSA, empty context) + `.public_key_b64`."""
    name = "file"

    def __init__(self, path: str):
        self._sk, self.public_key_b64 = load_pq_key(path)

    def sign(self, message: bytes) -> bytes:
        return self._sk.sign(message)

    def describe(self) -> Dict:
        return {"pq_backend": "file", "key_in_process_memory": True}


def pq_backend_from_args(pq_keyfile: Optional[str] = None, pq_kms: Optional[str] = None, pq_kms_region: Optional[str] = None,
                         pq_kms_profile: Optional[str] = None):
    """The post-quantum signer for a CLI/API call: a key file, or an AWS KMS ML_DSA_65 key (`cryptovalid_kms`)."""
    if pq_keyfile and pq_kms:
        raise ValueError("give --pq-key OR --pq-kms, not both")
    if pq_kms:
        from cryptovalid_kms import AwsKmsMlDsaBackend
        return AwsKmsMlDsaBackend(pq_kms, region=pq_kms_region, profile=pq_kms_profile)
    return FilePQBackend(pq_keyfile) if pq_keyfile else None


def pq_sign(backend, message: bytes) -> bytes:
    """ML-DSA-65 over `message` by a `.sign` + `.public_key_b64` backend, verified here under the key the backend declares
    (a KMS alias re-pointed between the two calls signs with another key) before anyone writes it (SPEC §36 rule 1)."""
    sig = backend.sign(message)
    why = pq_problem(backend.public_key_b64, message, sig)
    if why == "pq_unverifiable":
        raise RuntimeError("hybrid signing needs cryptography >= 48 (ML-DSA) to self-verify the post-quantum signature")
    if why is not None:
        raise RuntimeError(f"the post-quantum signature does not verify under the key its backend declares ({why})")
    return sig


def pq_problem(public_key_b64, message: bytes, sig) -> Optional[str]:
    """None when `sig` (bytes) is a pure ML-DSA-65 signature, empty context, of `message` under the key; else
    `malformed_pq_field`, `pq_unverifiable` (no ML-DSA in this `cryptography`) or `bad_pq_signature`."""
    raw = _b64_strict(public_key_b64, PQ_PK_LEN)
    if raw is None or not isinstance(sig, bytes) or len(sig) != PQ_SIG_LEN:
        return "malformed_pq_field"
    m = _mldsa()
    if m is None:
        return "pq_unverifiable"
    try:
        m.MLDSA65PublicKey.from_public_bytes(raw).verify(sig, message)
    except Exception:  # noqa: BLE001
        return "bad_pq_signature"
    return None


def load_pq_key(path: str):
    """(private_key, public_key_b64) from a keygen_pq file."""
    m = _mldsa()
    if m is None:
        raise RuntimeError("ML-DSA-65 needs cryptography >= 48")
    sk = _verifier().read_pq_key(path)
    if not isinstance(sk, m.MLDSA65PrivateKey):
        raise ValueError("not an ML-DSA-65 private key")
    return sk, base64.b64encode(sk.public_key().public_bytes_raw()).decode()


def _composite():
    """cryptovalid_composite (SPEC §29, §34), or None when signer.py runs vendored alone."""
    try:
        import cryptovalid_composite
    except ImportError:
        try:
            from opencore import cryptovalid_composite
        except ImportError:
            return None
    return cryptovalid_composite


def _b64_strict_upto(s, lo: int, hi: int):
    """Strict standard base64 of lo..hi bytes, or None."""
    if not isinstance(s, str) or len(s) % 4 or not 0 < len(s) <= ((hi + 2) // 3) * 4:
        return None
    try:
        raw = base64.b64decode(s, validate=True)
    except (ValueError, binascii.Error):
        return None
    return raw if lo <= len(raw) <= hi and base64.b64encode(raw).decode() == s else None


def keygen_composite(path: str) -> Dict:
    """A composite private key of id-MLDSA65-ECDSA-P384-SHA512 (SPEC §34, RFC 10073 §4.2), base64 in `path`, chmod 600,
    never over an existing file; the composite public key (§4.1) returned in base64."""
    cc = _composite()
    if cc is None:
        raise RuntimeError("the composite layer needs cryptovalid_composite.py")
    sk = cc.generate_p384()
    from verifier import write_new
    write_new(path, base64.b64encode(sk).decode(), mode=0o600)
    return {"keyfile": path, "alg": cc.SIGN_ALG, "public_key_b64": base64.b64encode(cc.public_key_p384(sk)).decode()}


def load_composite_key(path: str):
    """(private key bytes, public key b64) from a keygen_composite file; another content is KeyNotUsable (a ValueError:
    SPEC §32 rule 4, one line, the content never echoed)."""
    cc = _composite()
    if cc is None:
        raise RuntimeError("the composite layer needs cryptovalid_composite.py")
    v = _verifier()
    sk = _b64_strict(v.read_key_text(path), cc.COMPOSITE_SK_LEN)   # SPEC §5 step 0: bounded, as every key file
    try:
        pk = cc.public_key_p384(sk) if sk is not None else None
    except ValueError:                                              # the ECDSA half is not the ECPrivateKey of §34 rule 4
        pk = None
    if pk is None:
        raise v.KeyNotUsable("the key file does not hold a composite private key (signer.py keygen --composite: base64 of "
                             f"{cc.COMPOSITE_SK_LEN} bytes, SPEC §34 rule 4)")
    return sk, base64.b64encode(pk).decode()


def _verifier():
    try:
        import verifier
    except ImportError:   # python3 -m opencore.<module> from the parent directory
        from opencore import verifier
    return verifier


def _read_input_text(path: str) -> str:
    """SPEC §5 step 0 (v0.12): the ledger to sign, a regular file or a pipe read bounded in size and in idle time
    (verifier.read_input): a FIFO with no writer is an OSError after 10 s, a device is refused"""
    return _verifier().read_input_text(path)


class _InlineFileBackend:
    """Fallback legacy quando cryptovalid_kms non è distribuito accanto a signer.py."""

    def __init__(self, keyfile: str):
        Ed25519PrivateKey, _, _ = _ed()
        self._sk = Ed25519PrivateKey.from_private_bytes(_verifier().read_seed(keyfile))

    def public_key_hex(self) -> str:
        from cryptography.hazmat.primitives import serialization as ser
        return self._sk.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()

    def sign(self, message: bytes) -> bytes:
        return self._sk.sign(message)


def _pubkey_hex(seed_hex: str) -> str:
    Ed25519PrivateKey, _, ser = _ed()
    sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
    return sk.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()


def sign_ledger(in_path: str, out_path: str, keyfile: Optional[str] = None,
                backend=None, pq_keyfile: Optional[str] = None, pq_backend=None,
                composite_keyfile: Optional[str] = None) -> Dict:
    """Firma ogni entry di un ledger hash-chained: aggiunge `signature` (Ed25519 sul self_hash) +
    `signer` (pubblica hex). Il file resta verificabile come hash-chain E ora come firmato.

    `backend` (cryptovalid_kms.SignerBackend) delega la firma a un HSM/KMS dove la chiave
    privata NON entra in questo processo; `keyfile` resta il percorso legacy (seed su file).
    Ogni firma è AUTO-VERIFICATA post-firma contro la pubblica dichiarata (controllo
    positivo nel percorso di produzione: una rotazione chiave a metà ledger fallisce
    subito, non alla verifica del terzo)."""
    if backend is None:
        if not keyfile:
            raise ValueError("a keyfile or a KMS/HSM backend (cryptovalid_kms) is needed")
        try:
            from cryptovalid_kms import FileKeyBackend
            backend = FileKeyBackend(keyfile)
        except ImportError:      # signer.py vendored da solo: percorso legacy inline
            backend = _InlineFileBackend(keyfile)
    pk_hex = backend.public_key_hex()
    _, Ed25519PublicKey, _ = _ed()
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk_hex))
    # post-quantum signer: a key file (FilePQBackend) or a KMS backend (AwsKmsMlDsaBackend: the ML-DSA key never
    # leaves the HSM, same custody model as the Ed25519 `backend`); the public key is read from the backend
    if pq_backend is not None and pq_keyfile:
        raise ValueError("give pq_backend OR pq_keyfile, not both")
    pq_signer = pq_backend if pq_backend is not None else (FilePQBackend(pq_keyfile) if pq_keyfile else None)
    pq_pk_b64 = pq_signer.public_key_b64 if pq_signer is not None else None
    pq_pub = None
    if pq_signer is not None:
        m = _mldsa()
        if m is None:
            raise RuntimeError("hybrid signing needs cryptography >= 48 (ML-DSA) to self-verify the post-quantum signatures")
        pq_pub = m.MLDSA65PublicKey.from_public_bytes(base64.b64decode(pq_pk_b64))
    c_sk = c_pk_b64 = None
    if composite_keyfile:           # SPEC §34: the composite layer, its own key, never the hybrid's (rule 3)
        c_sk, c_pk_b64 = load_composite_key(composite_keyfile)
        if pq_pk_b64 is not None and base64.b64decode(c_pk_b64)[:PQ_PK_LEN] == base64.b64decode(pq_pk_b64):
            raise ValueError("composite_key_reuse: the ML-DSA-65 half of the composite key is the hybrid's signer_pq (SPEC §34 rule 3)")
    out: List[Dict] = []
    import io
    with io.StringIO(_read_input_text(in_path)) as f:   # SPEC §5 step 0: a regular file or a pipe, bounded
        for n, ln in enumerate(f, 1):
            if not ln.strip():
                continue
            # SPEC v0.13 §21 rule 8: what is signed is the self_hash of an ENTRY, recomputed here. The tree heads and
            # the HEAD of cryptovalid_ingest are signed over the same kind of message (the hex of a SHA-256): until
            # 0.27.0 this function signed the self_hash as written, so a "ledger" whose self_hash values were the hashes
            # of a tree head and a HEAD made of the signer a signer of an archive it never sealed (measured)
            e = _load_line(ln)
            if isinstance(e, _Undecodable) or not isinstance(e, dict):
                raise ValueError(f"refusing to sign line {n}: not a JSON object with distinct keys")
            unknown = sorted(k for k in e if k not in _ENTRY_KEYS)
            if unknown:
                raise ValueError(f"refusing to sign line {n}: member(s) outside the entry schema (SPEC §2.1): "
                                 + ", ".join(map(repr, unknown))[:120])
            missing = [k for k in ("data", "idx", "prev_hash", "ts") if k not in e]   # SPEC v0.17 §2.1, code-point order
            if missing:
                raise ValueError(f"refusing to sign line {n}: core field(s) missing (SPEC §2.1): " + ", ".join(missing))
            bad = _verifier().bad_types(e)
            if bad:
                raise ValueError(f"refusing to sign line {n}: core field(s) of the wrong type (SPEC §2.1): " + ", ".join(bad))
            sh = e.get("self_hash")
            if not sh:
                raise ValueError("entry without self_hash: sign a ledger that is already hash-chained")
            if not (isinstance(sh, str) and _content_self_hash_ok(e)):
                raise ValueError(f"refusing to sign line {n}: its self_hash is not the hash of its content (SPEC §3)")
            sig = backend.sign(sh.encode())
            pub.verify(sig, sh.encode())   # fail-fast se il backend firma con altra chiave
            e["signature"] = base64.b64encode(sig).decode()
            e["signer"] = pk_hex
            if pq_signer is not None:   # HYBRID: the same bytes signed by ML-DSA-65 too (empty context); both must verify
                pq_sig = pq_signer.sign(sh.encode())
                pq_pub.verify(pq_sig, sh.encode())   # fail-fast: the backend signed with the declared key, empty context
                e["signature_pq"] = base64.b64encode(pq_sig).decode()
                e["signer_pq"] = pq_pk_b64
            else:                   # re-signing WITHOUT a PQ key strips stale PQ fields: never mix keys silently
                e.pop("signature_pq", None); e.pop("signer_pq", None)
            if c_sk is not None:    # sign_p384 verifies each value before returning it
                e["signature_composite"] = base64.b64encode(_composite().sign_p384(c_sk, sh.encode())).decode()
                e["signer_composite"] = c_pk_b64
            else:                   # the same rule for the composite layer
                e.pop("signature_composite", None); e.pop("signer_composite", None)
            out.append(e)
    from verifier import write_output   # 0.20.3: the signed ledger is whole at out_path, or the file there is left intact
    write_output(out_path, "".join(json.dumps(e) + "\n" for e in out))
    return {"signed": len(out), "signer": pk_hex, "out": out_path, "signer_pq": pq_pk_b64,
            "scheme": ("hybrid ed25519+ml-dsa-65" if pq_signer is not None else "ed25519")
                      + (" + composite id-MLDSA65-ECDSA-P384-SHA512" if c_sk is not None else ""),
            **({"signer_composite": c_pk_b64} if c_sk is not None else {}),
            **({"pq_backend": pq_signer.describe()} if pq_signer is not None and hasattr(pq_signer, "describe") else {})}


def verify_ledger_signatures(entries: List[Dict], expected_pubkey_hex: Optional[str] = None,
                             expected_pq_pubkey_b64: Optional[str] = None, require_pq: bool = False,
                             expected_composite_pubkey_b64: Optional[str] = None, require_composite: bool = False) -> Dict:
    """Verifica INDIPENDENTE delle firme: per ogni entry, la firma valida su self_hash con la pubblica
    EMBEDDED (`signer`), e — se dato — che coincida con `expected_pubkey_hex`. Fail-closed.

    Post-quantum layer (council 15/09, five minds — no self-declared protection, no fail-open on stripping):
    `pq_protected` is **True** only when EVERY entry carries a valid ML-DSA-65 signature by the EXPECTED key
    (`expected_pq_pubkey_b64` given and matched) AND its Ed25519 signature is valid too; **None** when the
    layer is present but not PINNED (no expected key: verified against the embedded key only, which anyone can
    put there) or not verifiable on this host; **False** when absent, invalid, foreign or partial. Giving the
    expected key (or `require_pq`) REQUIRES the layer: a stripped or partial ledger is then `pq_missing` and
    `ok` is False at library level, not only in the CLI. `pq_status` names the state."""
    _, Ed25519PublicKey, _ = _ed()
    m = _mldsa()
    # council 16/09 round 2: the LIBRARY contract must be as strict as the CLI and the tip — a required layer that is
    # not pinned or not verifiable is never `ok`; a PQ key is meaningless without the Ed25519 key it sits on top of
    if require_pq and not expected_pq_pubkey_b64:
        raise ValueError("require_pq needs expected_pq_pubkey_b64: a post-quantum layer verified against the key inside the ledger is self-declared")
    if expected_pq_pubkey_b64 and not expected_pubkey_hex:
        raise ValueError("expected_pq_pubkey_b64 needs expected_pubkey_hex: hybrid means BOTH keys are pinned (with only the PQ key, a re-signed Ed25519 layer by a foreign key would still verify)")
    if expected_pq_pubkey_b64 and _b64_strict(expected_pq_pubkey_b64, PQ_PK_LEN) is None:
        raise ValueError("bad_expected_pq_key: expected_pq_pubkey_b64 must be strict base64 of a 1952-byte ML-DSA-65 public key")
    require = bool(require_pq or expected_pq_pubkey_b64)
    # SPEC v0.18 §34: the composite layer. Pinned or required: every entry carries it, by the pinned key. Present on any
    # entry: every entry carries it (rule 2). A required layer needs the pin, as require_pq does.
    if require_composite and not expected_composite_pubkey_b64:
        raise ValueError("require_composite needs expected_composite_pubkey_b64: a composite layer verified against the key inside the ledger is self-declared")
    if expected_composite_pubkey_b64 is not None and _b64_strict(expected_composite_pubkey_b64, COMPOSITE_PK_LEN) is None:
        raise ValueError("bad_expected_composite_key: expected_composite_pubkey_b64 must be strict base64 of a 2049-byte composite public key")
    c_pinned = bool(require_composite or expected_composite_pubkey_b64)
    c_any = any(isinstance(e, dict) and ("signature_composite" in e or "signer_composite" in e) for e in entries)
    cc = _composite()
    c_ok, c_failures, c_signers, c_unverifiable = 0, [], set(), 0
    verified, failures, signers = 0, [], set()
    pq_ok, pq_failures, pq_signers, pq_present = 0, [], set(), 0
    key_cache: Dict[bytes, Optional[str]] = {}   # 0.21.0: ed25519_order.key_problem once per distinct key
    for i, e in enumerate(entries):
        if isinstance(e, _Undecodable):
            failures.append({"idx": i, "reason": e.reason})               # audit V1 #4 (30/09/2026): never a traceback
            continue
        if not isinstance(e, dict):
            failures.append({"idx": i, "reason": "not_a_json_object"})    # [], 1, "x", null — named, like the verifiers
            continue
        # SPEC §34 rule 2: the composite layer on every entry, also on one that a step below refuses (as Go, JS, Java, Rust)
        c_why = _composite_problem(e, e.get("self_hash"), expected_composite_pubkey_b64, c_pinned or c_any, cc)
        if c_why == "ok":
            c_ok += 1
            c_signers.add(e["signer_composite"])
        elif c_why == "composite_unverifiable" and not c_pinned:
            c_unverifiable += 1      # present, not verifiable here, not asked for: reported, as the PQ layer is
        elif c_why is not None:
            c_failures.append({"idx": i, "reason": c_why})
        # SPEC §2.1: the entry is a closed object, here as in verifier.py (`unknown_field:<keys>`). A tree head, a HEAD or
        # a pack manifest that the key's holder signed is signed over the same kind of message as an entry: written as a
        # line with its hash as `self_hash`, it verified here as a signed entry under the pinned key (measured on
        # 0.27.0, 2026-11-20; verifier.py refused the same file). SPEC v0.13 §21 rule 8
        unknown = sorted(k for k in e if k not in _ENTRY_KEYS)
        if unknown:
            failures.append({"idx": i, "reason": "unknown_field:" + ",".join(unknown)[:120]})
            continue
        missing = sorted(k for k in ("idx", "ts", "data", "prev_hash", "self_hash") if k not in e)   # SPEC v0.17 §2.1
        if missing:
            failures.append({"idx": i, "reason": "missing_field:" + ",".join(missing)})
            continue
        bad = _verifier().bad_types(e)   # SPEC v0.17 §2.1
        if bad:
            failures.append({"idx": i, "reason": "bad_type:" + ",".join(bad)})
            continue
        sig, signer, sh = e.get("signature"), e.get("signer"), e.get("self_hash")
        if not (sig and signer and sh):
            failures.append({"idx": i, "reason": "missing signature/signer/self_hash"})
            continue
        if not _content_self_hash_ok(e):
            failures.append({"idx": i, "reason": "content_hash_mismatch"})   # contenuto manomesso
            continue
        if expected_pubkey_hex and signer != expected_pubkey_hex:
            failures.append({"idx": i, "reason": "signer_mismatch"})
            continue
        raw_sig = _b64_strict(sig, 64) if isinstance(sig, str) else None
        if raw_sig is None or not (isinstance(signer, str) and _HEX64.fullmatch(signer)):
            failures.append({"idx": i, "reason": "malformed_signature_field"})   # strict, like the PQ fields and the tip
            continue
        why = _edo().strict_problem(bytes.fromhex(signer), raw_sig, key_cache)   # 0.21.0: small/mixed order, named
        if why is None:
            try:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer)).verify(raw_sig, sh.encode())
            except Exception:  # noqa: BLE001
                why = "bad_signature"
        if why is None:
            verified += 1
            signers.add(signer)
        else:
            failures.append({"idx": i, "reason": why})
        pq_sig, pq_signer = e.get("signature_pq"), e.get("signer_pq")
        if "signature_pq" not in e and "signer_pq" not in e:   # 0.35.0: null or "" is a broken layer, as in Go and Java
            if require:
                pq_failures.append({"idx": i, "reason": "pq_missing"})      # stripped: the required layer is gone
            continue
        pq_present += 1
        if not (isinstance(pq_sig, str) and isinstance(pq_signer, str) and pq_sig and pq_signer):
            pq_failures.append({"idx": i, "reason": "missing signature_pq/signer_pq"}); continue
        if expected_pq_pubkey_b64 and pq_signer != expected_pq_pubkey_b64:
            pq_failures.append({"idx": i, "reason": "pq_signer_mismatch"}); continue
        raw_sig, raw_pk = _b64_strict(pq_sig, PQ_SIG_LEN), _b64_strict(pq_signer, PQ_PK_LEN)
        if raw_sig is None or raw_pk is None:
            pq_failures.append({"idx": i, "reason": "malformed_pq_field"}); continue   # same refusal as Go's decoder
        if m is None:
            if require:       # required and NOT verifiable here: a failure, like the tip's pq_unverifiable
                pq_failures.append({"idx": i, "reason": "pq_unverifiable"})
            continue          # present, not verifiable, not required: reported as None below
        try:
            m.MLDSA65PublicKey.from_public_bytes(raw_pk).verify(raw_sig, sh.encode())   # pure ML-DSA, empty context
            pq_ok += 1
            pq_signers.add(pq_signer)
        except Exception:  # noqa: BLE001
            pq_failures.append({"idx": i, "reason": "bad_pq_signature"})
    if pq_failures:
        reasons = {f["reason"] for f in pq_failures}
        pq_protected = None if reasons == {"pq_unverifiable"} else False
        pq_status = "unverifiable" if reasons == {"pq_unverifiable"} else ("missing" if reasons == {"pq_missing"} else "invalid")
        pq_note = {"unverifiable": "post-quantum layer required but ML-DSA-65 cannot be verified here (cryptography >= 48 not available): not a pass",
                   "missing": "post-quantum layer required but absent on some entries (stripped or never signed)",
                   "invalid": "post-quantum layer invalid, foreign or malformed on some entries"}[pq_status]
    elif pq_present == 0:
        pq_protected, pq_status = False, "absent"
        pq_note = "no post-quantum signatures (Ed25519 only: not quantum-resistant; NIST IR 8547 final, October 2026: EdDSA deprecated after 2030, disallowed after 2035)"
    elif m is None:
        pq_protected, pq_status = None, "unverifiable"
        pq_note = "ML-DSA-65 signatures present but NOT verified (cryptography >= 48 not available)"
    elif pq_ok != len(entries) or not entries:
        pq_protected, pq_status = False, "partial"
        pq_note = "post-quantum signatures on some entries only: not a protected ledger"
    elif failures:
        pq_protected, pq_status = False, "classical_broken"
        pq_note = "ML-DSA-65 signatures valid but an Ed25519 signature is not: hybrid means BOTH hold"
    elif not expected_pq_pubkey_b64:
        pq_protected, pq_status = None, "unpinned"
        pq_note = "ML-DSA-65 signatures verified against the EMBEDDED key only (anyone can add their own): pass --pq-pubkey to pin"
    else:
        pq_protected, pq_status = True, "protected"
        pq_note = "hybrid: every entry carries a valid ML-DSA-65 (FIPS 204) signature by the expected key, besides Ed25519"
    # a PRESENT post-quantum signature that is invalid / from another key, or a REQUIRED one that is missing, is a
    # broken attestation: FAIL even though Ed25519 still verifies (hybrid = both must hold)
    if c_failures:
        c_status = "invalid"
    elif not c_any and not c_pinned:
        c_status = "absent"
    elif c_unverifiable:
        c_status = "unverifiable"
    else:
        c_status = "pinned" if expected_composite_pubkey_b64 else "unpinned"
    # SPEC v0.24 §37: the outcome of the two post-quantum layers of an entry
    layer_status = pq_status
    if pq_status == "absent":
        if any(isinstance(e, dict) and ("signature_pq" in e or "signer_pq" in e) for e in entries):
            layer_status = "unverifiable"   # carried by an entry refused before its ML-DSA check
        elif require:
            layer_status = "missing"
    pq_layer = {"absent": None, "protected": "protected", "unpinned": "not_checked", "unverifiable": "not_checked",
                "partial": "not_checked"}.get(layer_status, "failed")
    c_layer = {"absent": None, "pinned": "protected", "unpinned": "not_checked", "unverifiable": "not_checked"}.get(c_status, "failed")
    if c_failures and all(f["reason"] == "composite_unverifiable" for f in c_failures):
        c_layer = "not_checked"
    return {"ok": bool(not failures and verified == len(entries) and entries and not pq_failures and not c_failures),
            "composite_status": c_status, "composite_verified": c_ok, "composite_failures": c_failures,
            "composite_signers": sorted(c_signers),
            "verified": verified, "total": len(entries), "failures": failures,
            "signers": sorted(signers),
            "pq_protected": pq_protected, "pq_status": pq_status, "pq_verified": pq_ok, "pq_failures": pq_failures,
            "pq_signers": sorted(pq_signers), "pq_note": pq_note,
            "pq_outcome": _verifier().pq_outcome([pq_layer, c_layer]),
            # fleet audit 04/11/2026 (C1-M7): without --pubkey any key passes (SPEC §5 step 5: "the key is the
            # caller's to pin"); the receipt now says so, like pq_status "unpinned" does for the post-quantum layer
            "classical_status": "pinned" if expected_pubkey_hex else "unpinned",
            "classical_note": ("Ed25519 signatures checked against the expected key" if expected_pubkey_hex else
                               "Ed25519 signatures verified against the EMBEDDED key only (any key passes): "
                               "pass --pubkey to pin the signer")}


def _composite_problem(e: Dict, sh, pin: Optional[str], required: bool, cc) -> Optional[str]:
    """SPEC v0.18 §34 for one entry: None (layer absent, not required), "ok", or the reason of the failure."""
    if "signature_composite" not in e and "signer_composite" not in e:
        return "composite_missing" if required else None
    sig, pk = e.get("signature_composite"), e.get("signer_composite")
    if not (isinstance(sig, str) and isinstance(pk, str)):
        return "composite_partial"                           # one field without the other, or not strings (null too)
    if pin is not None and pk != pin:
        return "composite_signer_mismatch"
    raw_pk, raw_sig = _b64_strict(pk, COMPOSITE_PK_LEN), _b64_strict_upto(sig, PQ_SIG_LEN + 1, COMPOSITE_SIG_MAX)
    if raw_pk is None or raw_sig is None:
        return "malformed_composite_field"
    spq = e.get("signer_pq")
    if isinstance(spq, str) and _b64_strict(spq, PQ_PK_LEN) == raw_pk[:PQ_PK_LEN]:
        return "composite_key_reuse"                         # rule 3: one key, two constructions
    if cc is None:
        return "composite_unverifiable"
    r = cc.verify(cc.SIGN_ALG, raw_pk, (sh if isinstance(sh, str) else "").encode("utf-8", "surrogatepass"), raw_sig)   # not a string: no message, never valid
    if r["ok"]:
        return "ok"
    return "composite_unverifiable" if r["stage"] == "BACKEND_MISSING" else "bad_composite_signature:" + r["stage"]


class _Undecodable:
    """A ledger line that is not JSON (`json_decode`), or holds a key twice in one object (`duplicate_key`): kept in
    place so the failure keeps its index."""

    def __init__(self, reason: str = "json_decode"):
        self.reason = reason


def _no_duplicate_keys(pairs):
    seen = {}
    for k, v in pairs:
        if k in seen:
            raise _DuplicateKey(k)
        seen[k] = v
    return seen


class _DuplicateKey(ValueError):
    pass


def _not_in_the_format(x):
    raise ValueError("SPEC §3: no floats, no NaN or Infinity")   # as verifier.py and the four verifiers: the line is not an entry


def _load_line(ln):
    # SPEC §3: "duplicate object keys — a strict parser MUST reject them"; SPEC v0.13 §21 rule 2: until 0.27.0 this
    # reader kept the last of two equal keys and verified the signature over it (verifier.py refused the same line)
    v = _verifier()
    try:
        if v.has_lone_surrogate(ln):      # SPEC §3, as verifier.py: neither this nor an integer beyond 2^53-1 is in the format
            return _Undecodable()
        return json_loads(ln, object_pairs_hook=_no_duplicate_keys, parse_float=_not_in_the_format, parse_constant=_not_in_the_format,
                          parse_int=v._bounded_int)
    except _DuplicateKey:
        return _Undecodable("duplicate_key")
    except (ValueError, RecursionError):
        return _Undecodable()


def verify_file(path: str, pubkey_hex: Optional[str] = None, pq_pubkey_b64: Optional[str] = None,
                require_pq: bool = False, composite_pubkey_b64: Optional[str] = None,
                require_composite: bool = False) -> Dict:
    try:   # SPEC §5 step 0: a regular file, opened once without blocking (a FIFO blocked here until 0.26.0)
        from verifier import ledger_too_complex, read_regular
    except ImportError:   # python3 -m opencore.<module> from the parent directory
        from opencore.verifier import ledger_too_complex, read_regular
    data = read_regular(path)
    if ledger_too_complex(data):   # SPEC §22 rule 9: one named failure, no line parsed (every line was, without a bound)
        entries = [_Undecodable("input_too_large")]
    else:
        import io
        with io.TextIOWrapper(io.BytesIO(data), encoding="utf-8") as f:
            entries = [_load_line(ln) for ln in f if ln.strip()]
    return verify_ledger_signatures(entries, pubkey_hex, pq_pubkey_b64, require_pq=require_pq,
                                    expected_composite_pubkey_b64=composite_pubkey_b64, require_composite=require_composite)


def _emit(text: str, code: int) -> int:
    """Print the JSON result; 74 (EX_IOERR) instead of `code` when it is not written whole (0.20.3, as verifier.py)."""
    from verifier import receipt_not_written, write_stdout
    why = write_stdout(text)
    return code if why is None else receipt_not_written(why)


def main(argv: Optional[List[str]] = None) -> int:
    from verifier import receipt_cli
    return receipt_cli(_main)(argv)


def _main(argv: Optional[List[str]] = None) -> int:
    from verifier import Parser
    argv = sys.argv[1:] if argv is None else argv
    p = Parser(prog="cryptovalid-signer")
    sub = p.add_subparsers(dest="cmd")
    kg = sub.add_parser("keygen"); kg.add_argument("keyfile")
    kg.add_argument("--pq", action="store_true", help="also generate the ML-DSA-65 (FIPS 204) key in <keyfile>.pq for HYBRID signatures")
    kg.add_argument("--composite", action="store_true", help="also generate a composite id-MLDSA65-ECDSA-P384-SHA512 key (RFC 10073) in <keyfile>.composite (SPEC §34)")
    sg = sub.add_parser("sign"); sg.add_argument("ledger"); sg.add_argument("out")
    sg.add_argument("keyfile", nargs="?"); sg.add_argument(
        "--backend", help="KMS/HSM backend URI (vedi cryptovalid_kms), es. pkcs11:module=...;token=...;key=...")
    sg.add_argument("--pq-key", help="ML-DSA-65 key file (keygen --pq): sign every entry with Ed25519 AND ML-DSA-65")
    sg.add_argument("--pq-kms", help="AWS KMS key id/ARN/alias with KeySpec ML_DSA_65: the post-quantum signature is made IN KMS (the key never leaves the HSM)")
    sg.add_argument("--pq-kms-region", help="AWS region of --pq-kms")
    sg.add_argument("--pq-kms-profile", help="AWS credentials profile for --pq-kms (default: the SDK chain)")
    sg.add_argument("--composite-key", help="composite key file (keygen --composite): every entry also gets the composite layer of SPEC §34")
    vf = sub.add_parser("verify"); vf.add_argument("ledger"); vf.add_argument("--pubkey")
    vf.add_argument("--pq-pubkey", help="expected ML-DSA-65 public key (base64) of the post-quantum signatures")
    vf.add_argument("--require-pq", action="store_true", help="exit 1 unless every entry carries a VALID ML-DSA-65 signature by --pq-pubkey (which it needs)")
    vf.add_argument("--composite-pubkey", help="expected composite public key (base64, 2049 bytes) of the composite layer (SPEC §34)")
    vf.add_argument("--require-composite", action="store_true", help="exit 1 unless every entry carries a VALID composite signature by --composite-pubkey (which it needs)")
    vf.add_argument("--strict-pq", action="store_true", help=_verifier().STRICT_PQ_HELP)
    a = p.parse_args(argv)
    if a.cmd == "keygen":
        # 0.20.3: a key is never replaced — refused before anything is written, exit 2 (the code of a usage refusal)
        targets = [a.keyfile] + ([a.keyfile + ".pq"] if a.pq else []) + ([a.keyfile + ".composite"] if a.composite else [])
        there = [t for t in targets if os.path.lexists(t)]
        if there:
            from verifier import say
            say(f"keygen: {there[0]} already exists: a key is never replaced (move or delete it first); nothing written\n")
            return 2
        try:
            out = keygen(a.keyfile)
        except FileExistsError:   # created by someone else between the check and the link
            from verifier import say
            say(f"keygen: {a.keyfile} already exists: a key is never replaced (move or delete it first); nothing written\n")
            return 2
        if a.pq:
            out["pq"] = keygen_pq(a.keyfile + ".pq")
        if a.composite:
            out["composite"] = keygen_composite(a.keyfile + ".composite")
        return _emit(json.dumps(out, indent=1), 0)
    if a.cmd == "sign":
        be = None
        if getattr(a, "backend", None):
            if a.keyfile:
                from verifier import say
                say("warning: both a keyfile and --backend given; --backend is used, the keyfile is ignored\n")
            from cryptovalid_kms import backend_from_uri
            be = backend_from_uri(a.backend)
        elif not a.keyfile:
            p.error("sign needs a keyfile or --backend <uri>")
        try:
            r = sign_ledger(a.ledger, a.out, a.keyfile, backend=be,
                            pq_backend=pq_backend_from_args(a.pq_key, a.pq_kms, a.pq_kms_region, a.pq_kms_profile),
                            composite_keyfile=a.composite_key)
        except OSError as e:   # a key file or the ledger absent, a directory, over the bound: named with its path, exit 1
            v = _verifier()
            if isinstance(e, (v.OutputNotWritten, v.ReceiptNotWritten)) or (
                    e.filename is None and not isinstance(e, (v.InputNotRegular, v.InputTooLarge, v.InputIdle))):
                raise   # not an input file: an output not written (receipt_cli's exit 74), a signing backend out of reach
            return _emit(json.dumps({"ok": False, "error": f"unreadable: {type(e).__name__}: {v.os_reason(e)}"
                                     + (f": {v.redact(str(e.filename))}" if e.filename is not None else "")}, indent=1), 1)
        return _emit(json.dumps(r, indent=1), 0)
    if a.cmd == "verify":
        if a.composite_pubkey == "":
            p.error("verify: --composite-pubkey needs a value (an empty key pins nothing)")
        if a.composite_pubkey and _b64_strict(a.composite_pubkey, COMPOSITE_PK_LEN) is None:
            p.error("verify: --composite-pubkey must be the strict base64 of a 2049-byte composite public key")
        if a.require_composite and not a.composite_pubkey:
            p.error("verify: --require-composite needs --composite-pubkey (a layer verified against the key INSIDE the ledger is self-declared)")
        if a.pubkey == "" or a.pq_pubkey == "":     # an unset variable: the pin asked for would vanish (usage, as JS and Java)
            p.error("verify: --pubkey and --pq-pubkey need a value (an empty key pins nothing)")
        if a.require_pq and not a.pq_pubkey:
            p.error("verify: --require-pq needs --pq-pubkey (a post-quantum layer verified against the key INSIDE the ledger is self-declared)")
        if a.pq_pubkey and _b64_strict(a.pq_pubkey, PQ_PK_LEN) is None:
            p.error("verify: --pq-pubkey must be the strict base64 of a 1952-byte ML-DSA-65 public key")
        if a.pq_pubkey and not a.pubkey:
            p.error("verify: --pq-pubkey needs --pubkey (hybrid = both keys pinned; the same rule as the tip's --trusted-pq-pubkey)")
        try:
            r = verify_file(a.ledger, a.pubkey, a.pq_pubkey, require_pq=a.require_pq,
                            composite_pubkey_b64=a.composite_pubkey, require_composite=a.require_composite)
        except OSError as e:   # absent, a FIFO, a device, over the bound: named, exit 1 (until 0.26.0 a traceback or a wait)
            return _emit(json.dumps({"ok": False, "error": f"unreadable: {type(e).__name__}: {os.strerror(e.errno) if isinstance(e.errno, int) else e}"}, indent=1), 1)
        code = 0 if (r["ok"] and (r["pq_protected"] is True or not a.pq_pubkey)) else 1
        return _emit(json.dumps(r, indent=1), _verifier().pq_exit(code, r["pq_outcome"], a.strict_pq))
    p.print_help(); return 2


if __name__ == "__main__":
    raise SystemExit(main())

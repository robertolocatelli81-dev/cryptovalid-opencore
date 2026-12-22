# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""Verification of composite ML-DSA signatures of RFC 10073 (Proposed Standard, November 2026), SPEC §29.

Status: core since 0.31.0 (SPEC v0.18 §34: the composite layer of a ledger entry); experimental until then.

Four algorithms: the ML-DSA-65 ones whose traditional half the COSE verifiers of this repository already check,
id-MLDSA65-Ed25519-SHA512, id-MLDSA65-ECDSA-P256-SHA512, id-MLDSA65-ECDSA-P384-SHA512, and since 0.32.0
id-MLDSA87-ECDSA-P384-SHA512 (RFC 10073 §6). Verify is §3.3:
M' = Prefix || Label || len(ctx) || ctx || SHA512(M); ML-DSA over M' with the Label as its context, the traditional
signature over M'; valid if and only if both are. Keys and signatures are closed (§4, §4.1, §4.3): exact lengths, an
uncompressed point on the algorithm's curve, an ECDSA signature in DER and nothing else.

Since SPEC v0.18 (§34) it also signs, for one algorithm: `id-MLDSA65-ECDSA-P384-SHA512` (`sign_p384`), the composite layer
of a ledger entry. The hybrid signature of this format (SPEC §15: Ed25519 and ML-DSA-65 with the
empty context, two fields, over the message itself) is not a composite one, and the keys of one are not used for the
other: `verify` takes the composite public key as one value and never reads a ledger entry's `signer`/`signer_pq`.

Usage:
    import cryptovalid_composite as CC
    CC.verify("id-MLDSA65-Ed25519-SHA512", public_key, message, signature, ctx=b"")
    → {"ok": bool, "stage": None | str, "why": str, "alg": name, "oid": dotted OID}

Backend: ML-DSA, Ed25519 and ECDSA come from `cryptography` (the `[sign]` extra, >= 48 for ML-DSA). Without it the
signature was not evaluated: stage BACKEND_MISSING, `ok: false`.
"""
from __future__ import annotations

import hashlib
from typing import Dict, Optional
try:   # 0.33.0: an Ed25519 key or R of small or mixed order is refused before the library's equation (SPEC §35)
    import ed25519_order as _edo
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore import ed25519_order as _edo

PREFIX = b"CompositeAlgorithmSignatures2025"       # RFC 10073 §2.2
MLDSA65_PK, MLDSA65_SIG = 1952, 3309                # RFC 10073 §4, Table 1
MLDSA87_PK, MLDSA87_SIG = 2592, 4627
# name → (OID, Label, traditional algorithm, its curve and hash): RFC 10073 §6
ALGORITHMS = {
    "id-MLDSA65-Ed25519-SHA512": ("1.3.6.1.5.5.7.6.48", b"COMPSIG-MLDSA65-Ed25519-SHA512", "ed25519"),
    "id-MLDSA65-ECDSA-P256-SHA512": ("1.3.6.1.5.5.7.6.45", b"COMPSIG-MLDSA65-ECDSA-P256-SHA512", "p256"),
    "id-MLDSA65-ECDSA-P384-SHA512": ("1.3.6.1.5.5.7.6.46", b"COMPSIG-MLDSA65-ECDSA-P384-SHA512", "p384"),
    "id-MLDSA87-ECDSA-P384-SHA512": ("1.3.6.1.5.5.7.6.49", b"COMPSIG-MLDSA87-ECDSA-P384-SHA512", "p384"),
}
_BY_OID = {v[0]: k for k, v in ALGORITHMS.items()}
_TRAD_PK = {"ed25519": 32, "p256": 65, "p384": 97}   # §4: raw Ed25519 key; uncompressed X9.62 point
BACKEND_MISSING_WHY = "cryptography is not installed here (pip install 'cryptovalid-opencore[sign]'): not evaluated"
NO_ML_DSA_WHY = "this cryptography has no ML-DSA (cryptography >= 48 needed): not evaluated"


def sizes(name: str):
    """(public key, signature) bytes of the ML-DSA half of an algorithm of ALGORITHMS."""
    return (MLDSA87_PK, MLDSA87_SIG) if name.startswith("id-MLDSA87-") else (MLDSA65_PK, MLDSA65_SIG)


def m_prime(label: bytes, message: bytes, ctx: bytes = b"") -> bytes:
    """RFC 10073 §2.1, §3.3 step 3 (PH = SHA512 for the algorithms here)."""
    return PREFIX + label + bytes([len(ctx)]) + ctx + hashlib.sha512(message).digest()


def _refuse(stage: str, why: str, name: Optional[str]) -> Dict:
    return {"ok": False, "stage": stage, "why": why, "alg": name, "oid": ALGORITHMS[name][0] if name else None}


def verify(alg: str, public_key: bytes, message: bytes, signature: bytes, ctx: bytes = b"") -> Dict:
    """Composite-ML-DSA<alg>.Verify(pk, M, s, ctx) of RFC 10073 §3.3; `alg` is a name of ALGORITHMS or its OID."""
    name = (alg if alg in ALGORITHMS else _BY_OID.get(alg)) if isinstance(alg, str) else None
    if name is None:
        return _refuse("UNSUPPORTED_ALG", f"{alg!r} is not one of {sorted(ALGORITHMS)} (nor their OIDs)", None)
    if not all(isinstance(x, (bytes, bytearray)) for x in (public_key, message, signature, ctx)):
        return _refuse("MALFORMED_INPUT", "public key, message, signature and ctx are byte strings", name)
    if len(ctx) > 255:
        return _refuse("CTX_TOO_LONG", f"ctx of {len(ctx)} bytes: at most 255 (§3.3 step 1)", name)
    _, label, trad = ALGORITHMS[name]
    ml_pk, ml_sig = sizes(name)
    ml = "ML-DSA-87" if ml_pk == MLDSA87_PK else "ML-DSA-65"
    pk, sig = bytes(public_key), bytes(signature)
    if len(pk) != ml_pk + _TRAD_PK[trad]:     # an ECDSA point that is not 0x04 || x || y: from_encoded_point refuses
        return _refuse("MALFORMED_KEY", f"the key must be {ml_pk} bytes of {ml} then the {trad} key of "
                                        f"{_TRAD_PK[trad]} bytes (§4, §4.1); it is {len(pk)} bytes", name)
    if len(sig) <= ml_sig:
        return _refuse("MALFORMED_SIGNATURE", f"the signature must be {ml_sig} bytes of {ml} then the {trad} "
                                              f"signature (§4.3); it is {len(sig)} bytes", name)
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, mldsa
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    except ImportError as e:
        return _refuse("BACKEND_MISSING", BACKEND_MISSING_WHY + f" ({e})"[:120], name)
    tsig = sig[ml_sig:]
    try:
        mpk = (mldsa.MLDSA87PublicKey if ml_pk == MLDSA87_PK else mldsa.MLDSA65PublicKey).from_public_bytes(pk[:ml_pk])
        if trad == "ed25519":
            if len(tsig) != 64:
                raise ValueError(f"an Ed25519 signature is 64 bytes, not {len(tsig)}")
            tpk = Ed25519PublicKey.from_public_bytes(pk[ml_pk:])
        else:
            curve = ec.SECP256R1() if trad == "p256" else ec.SECP384R1()
            tpk = ec.EllipticCurvePublicKey.from_encoded_point(curve, pk[ml_pk:])
            decode_dss_signature(tsig)          # DER only (§4): BER, a superfluous zero, trailing bytes raise ValueError
    except UnsupportedAlgorithm as e:
        return _refuse("BACKEND_MISSING", NO_ML_DSA_WHY + f" ({e})"[:120], name)
    except ValueError as e:
        return _refuse("MALFORMED_KEY_OR_SIGNATURE", f"{e}"[:200], name)
    mp = m_prime(label, bytes(message), bytes(ctx))
    try:
        mpk.verify(sig[:ml_sig], mp, label)
    except InvalidSignature:
        return _refuse("MLDSA_SIGNATURE_INVALID", f"the {ml} component does not verify over M' (§3.3 step 4)", name)
    try:
        if trad == "ed25519":
            why = _edo.strict_problem(pk[ml_pk:], tsig)   # 0.33.0, SPEC §35: before the library's equation
            if why is not None:
                return _refuse("TRADITIONAL_SIGNATURE_INVALID", f"the ed25519 key or R is refused ({why})", name)
            tpk.verify(tsig, mp)
        else:
            tpk.verify(tsig, mp, ec.ECDSA(hashes.SHA256() if trad == "p256" else hashes.SHA384()))
    except InvalidSignature:
        return _refuse("TRADITIONAL_SIGNATURE_INVALID", f"the {trad} component does not verify over M' (§3.3 step 4)", name)
    return {"ok": True, "stage": None, "why": "both component signatures valid over M' (RFC 10073 §3.3)",
            "alg": name, "oid": ALGORITHMS[name][0]}


# ── Signing, id-MLDSA65-ECDSA-P384-SHA512 only (SPEC §34) ─────────────────────────────────────────────────────────
SIGN_ALG = "id-MLDSA65-ECDSA-P384-SHA512"
# RFC 10073 §4.2 + Appendix B: ECPrivateKey (RFC 5915) in DER, version 1, the 48-byte scalar, parameters [0] = the OID of
# secp384r1 (1.3.132.0.34), no publicKey. With those members the DER has one layout: compared byte for byte, not parsed.
_P384_SK_HEAD = bytes.fromhex("303e020101" "0430")
_P384_SK_TAIL = bytes.fromhex("a007" "06052b81040022")
P384_SK_LEN = len(_P384_SK_HEAD) + 48 + len(_P384_SK_TAIL)          # 64
COMPOSITE_SK_LEN = 32 + P384_SK_LEN                                  # 96


def _backend():
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, mldsa
    except ImportError as e:
        raise RuntimeError(BACKEND_MISSING_WHY + f" ({e})"[:120]) from None
    try:
        mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(32))      # 47.0.0 has the module and not the algorithm
    except UnsupportedAlgorithm as e:
        raise RuntimeError(NO_ML_DSA_WHY + f" ({e})"[:120]) from None
    return hashes, ec, mldsa


def _keys_p384(sk: bytes):
    """(ML-DSA-65 private key, P-384 private key) from the §4.2 serialisation; anything else is ValueError."""
    if not isinstance(sk, (bytes, bytearray)) or len(sk) != COMPOSITE_SK_LEN:
        raise ValueError(f"a composite private key of {SIGN_ALG} is {COMPOSITE_SK_LEN} bytes "
                         f"(32-byte ML-DSA seed, then ECPrivateKey without publicKey, RFC 10073 §4.2)")
    sk = bytes(sk)
    ecsk = sk[32:]
    if ecsk[:len(_P384_SK_HEAD)] != _P384_SK_HEAD or ecsk[-len(_P384_SK_TAIL):] != _P384_SK_TAIL:
        raise ValueError("the ECDSA half is not ECPrivateKey (RFC 5915) for secp384r1 in DER without publicKey")
    hashes, ec, mldsa = _backend()
    d = int.from_bytes(ecsk[len(_P384_SK_HEAD):len(_P384_SK_HEAD) + 48], "big")
    return mldsa.MLDSA65PrivateKey.from_seed_bytes(sk[:32]), ec.derive_private_key(d, ec.SECP384R1())  # d ∉ [1, n-1]: ValueError


def private_key_bytes_p384(seed: bytes, ec_private_key) -> bytes:
    """RFC 10073 §4.2: seed || ECPrivateKey(secp384r1, no publicKey)."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("the ML-DSA seed is 32 bytes")
    if ec_private_key.curve.name != "secp384r1":
        raise ValueError(f"the ECDSA key must be on secp384r1, not {ec_private_key.curve.name}")
    d = ec_private_key.private_numbers().private_value.to_bytes(48, "big")
    return bytes(seed) + _P384_SK_HEAD + d + _P384_SK_TAIL


def generate_p384() -> bytes:
    """A new composite private key (§3.1: fresh key material for each component, never reused)."""
    hashes, ec, mldsa = _backend()
    import os
    return private_key_bytes_p384(os.urandom(32), ec.generate_private_key(ec.SECP384R1()))


def public_key_p384(sk: bytes) -> bytes:
    """RFC 10073 §4.1: the 1952 bytes of ML-DSA-65, then the uncompressed P-384 point."""
    from cryptography.hazmat.primitives import serialization as S
    m, e = _keys_p384(sk)
    return m.public_key().public_bytes_raw() + e.public_key().public_bytes(S.Encoding.X962, S.PublicFormat.UncompressedPoint)


def sign_p384(sk: bytes, message: bytes, ctx: bytes = b"") -> bytes:
    """Composite-ML-DSA<id-MLDSA65-ECDSA-P384-SHA512>.Sign of RFC 10073 §3.2; the value is verified with `verify`
    before it is returned (an error, never an unverified signature)."""
    if not isinstance(message, (bytes, bytearray)) or not isinstance(ctx, (bytes, bytearray)):
        raise ValueError("message and ctx are byte strings")
    if len(ctx) > 255:
        raise ValueError(f"ctx of {len(ctx)} bytes: at most 255 (§3.2 step 1)")
    hashes, ec, mldsa = _backend()
    m, e = _keys_p384(sk)
    label = ALGORITHMS[SIGN_ALG][1]
    mp = m_prime(label, bytes(message), bytes(ctx))
    sig = m.sign(mp, label) + e.sign(mp, ec.ECDSA(hashes.SHA384()))
    r = verify(SIGN_ALG, public_key_p384(sk), bytes(message), sig, bytes(ctx))
    if not r["ok"]:
        raise ValueError(f"the signature just made does not verify: {r['stage']}")
    return sig

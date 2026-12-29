#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""0.33.0 (22/12/2026), SPEC §35 — every Ed25519 verification refuses a key or an R of small order and a key of mixed order.

Measured on 0.32.0 (22/12/2026): with a trusted key of small order (01||0^31, the neutral point) the signature
01||0^63 verified on ANY message in cryptovalid_jws, cryptovalid_scitt (statement and receipt), cryptovalid_cose_receipts,
cryptovalid_dsse, cryptovalid_checkpoint (log signature and cosignature/v1), cryptovalid_aps, cryptovalid_cedulon (_cose,
_extract, _webauthn_ok) and the Ed25519 half of cryptovalid_composite; with a key of order 8 anyone signs anything by
choosing R; a key of mixed order and an R of small order verified too. cryptovalid_acta refused the first two only.

The tests here, on every message they draw:
- a CLOSED list of the functions of this tree that call a `.verify(` method, or `cryptography`'s X.509 methods
  `.verify_directly_issued_by(` and `.is_signature_valid(`, each with the probe that holds it or the reason it has none
  (a new verification without a probe here fails `test_every_verification_is_listed`). The two X.509 functions of
  cryptovalid_tsa are held by rule 6 of the common core, not by a probe here: a certificate whose key it refuses is
  never given to openssl nor read as a CRL's issuer (SPEC v0.21 §11 steps 7 and 8, test_tsa_key_refused_20261223.py);
- the positive control of every probe: the true key's signature passes, the same signature with one bit changed fails;
- the four forgeries (key 01||0^31 with signature 01||0^63; a key of order 8 with an R chosen for the message; a key of
  mixed order a*B + T8 signed by who knows a; a sound key with R the neutral point) refused at every probe;
- the words of each refusal, as the table of SPEC §35 rule 2 gives them (`test_refusal_names_the_reason`).
The forgeries are built from RFC 8032 5.1 arithmetic (ed25519_order); `cryptography` (OpenSSL) accepts all four, which
`test_openssl_accepts_the_forgeries` asserts so that a refusal here is the check's and not the library's."""
import ast
import base64
import hashlib
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
import shutil
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ed25519_order as E  # noqa: E402

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization as S
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False
try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
    mldsa.MLDSA65PrivateKey.generate()
    HAVE_MLDSA = True
except Exception:  # noqa: BLE001 — no module, or 47.0.0 with the module and not the algorithm
    HAVE_MLDSA = False

# ── forgeries (RFC 8032 5.1 arithmetic, public values only) ──────────────────────────────────────────────────────
B = E.decode((4 * pow(5, E.p - 2, E.p) % E.p).to_bytes(32, "little"))
ID = bytes([1]) + bytes(31)


def _t8():
    y = 2
    while True:
        P = E.decode(y.to_bytes(32, "little"))
        y += 1
        if P is not None:
            T = E.scalar_mul(E.L, P)
            if not E.is_neutral(E.scalar_mul(4, T)):
                return T


T8 = _t8()   # a point of order 8


def _k(R, A, m):
    return int.from_bytes(hashlib.sha512(R + A + m).digest(), "little") % E.L


class Forged:
    """A signing key whose `sign` forges what OpenSSL's cofactorless equation accepts for the kind's public key."""
    KINDS = ("identity", "order8", "mixed", "r_identity")

    def __init__(self, kind, a):
        self.kind, self.a = kind, a
        self.raw = {"identity": ID, "order8": E.encode(T8),
                    "mixed": E.encode(E.add(E.scalar_mul(a, B), T8)),
                    "r_identity": E.encode(E.scalar_mul(a, B))}[kind]

    def public_key(self):
        return Ed25519PublicKey.from_public_bytes(self.raw)

    def sign(self, m):
        m, A = bytes(m), self.raw
        if self.kind == "identity":
            return ID + bytes(32)
        if self.kind == "order8":            # R = s*B + U, U torsion, until U + k*T8 is neutral
            for s in range(1, 10000):
                for j in range(8):
                    U = E.scalar_mul(j, T8)
                    R = E.encode(E.add(E.scalar_mul(s, B), U))
                    if E.is_neutral(E.add(U, E.scalar_mul(_k(R, A, m), T8))):
                        return R + s.to_bytes(32, "little")
        if self.kind == "mixed":             # A = a*B + T8: R = r*B until k*T8 is neutral
            for r in range(1, 10000):
                R = E.encode(E.scalar_mul(r, B))
                k = _k(R, A, m)
                if E.is_neutral(E.scalar_mul(k, T8)):
                    return R + ((r + k * self.a) % E.L).to_bytes(32, "little")
        if self.kind == "r_identity":        # a sound key, R the neutral point, S = k*a
            return ID + (_k(ID, A, m) * self.a % E.L).to_bytes(32, "little")
        raise AssertionError(self.kind)


class True_:
    def __init__(self, *_):
        self.sk = Ed25519PrivateKey.generate()
        self.raw = self.sk.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)

    def public_key(self):
        return self.sk.public_key()

    def sign(self, m):
        return self.sk.sign(bytes(m))


class Altered(True_):
    def sign(self, m):
        s = self.sk.sign(bytes(m))
        return bytes([s[0] ^ 1]) + s[1:]


def _inject(key):
    """The module's signing functions load a seed file: they get `key` instead."""
    return mock.patch.multiple(Ed25519PrivateKey, from_private_bytes=classmethod(lambda cls, b: key),
                               generate=classmethod(lambda cls: key))


def _b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _pem(raw):
    return Ed25519PublicKey.from_public_bytes(raw).public_bytes(S.Encoding.PEM, S.PublicFormat.SubjectPublicKeyInfo)


# ── one probe per verification: True when the function accepts what `k` signed over a message made from `m` ─────
def p_jws(k, m, tmp):
    import cryptovalid_jws as J
    h = _b64u(json.dumps({"alg": "EdDSA", "kid": k.raw.hex()}).encode())
    p = _b64u(json.dumps({"m": m}).encode())
    return J.verify(f"{h}.{p}.{_b64u(k.sign(f'{h}.{p}'.encode()))}", k.raw.hex())["ok"] is True


def _statement(k, m):
    import cryptovalid_receipt as R
    import cryptovalid_scitt as SC
    prot = R.cbor_encode({1: -8, 3: "text/plain", 4: k.raw, 15: {1: "iss.example", 2: "sub"}})
    return SC.TAG_COSE_SIGN1 + R.cbor_encode([prot, {}, m.encode(), k.sign(SC._sig1(prot, m.encode()))])


def p_scitt_statement(k, m, tmp):
    import cryptovalid_scitt as SC
    return SC.verify_signed_statement(_statement(k, m), k.raw.hex())["ok"] is True


def p_scitt_receipt(k, m, tmp):
    """The Issuer is a true key; the Transparency Service key is `k` (its receipt signature is the one under test)."""
    import cryptovalid_scitt as SC
    issuer = True_()
    st = _statement(issuer, m)
    led = os.path.join(tmp, "scitt.jsonl")
    if os.path.exists(led):
        os.remove(led)
    reg = SC.register(st, led, issuer.raw.hex())
    with mock.patch.object(SC, "_load_sk", lambda keyfile: (k, k.raw)):
        rc = SC.receipt(led, reg["index"], "unused", "ts.example")
    out = SC.verify_transparent_statement(SC.transparent_statement(st, [rc]), issuer.raw.hex(), k.raw.hex())
    return out["ok"] is True


def p_cose_receipts(k, m, tmp):
    import cryptovalid_cose_receipts as CR
    return CR.verify_statement(_statement(k, m), k.raw.hex())["ok"] is True


def p_dsse(k, m, tmp):
    import cryptovalid_dsse as D
    e = json.dumps({"payloadType": "application/x", "payload": base64.b64encode(m.encode()).decode(),
                    "signatures": [{"keyid": "", "sig": base64.b64encode(k.sign(D.pae("application/x", m.encode()))).decode()}]})
    return bool(D.verify_envelope(e, [_pem(k.raw)]).get("verified_keys"))


def p_checkpoint_log(k, m, tmp):
    import cryptovalid_checkpoint as C
    text = C.checkpoint_text("example.org/log", 1, hashlib.sha256(m.encode()).digest())
    note = (text + "\n" + C._sig_line("log", C.key_id("log", C.TYPE_ED25519, k.raw), k.sign(text.encode()))).encode()
    return C.verify_note(note, [C.vkey("log", C.TYPE_ED25519, k.raw)])["verified"] == [{"name": "log", "type": 1}]


def p_checkpoint_cosignature(k, m, tmp):
    """The log signs with a true key; the witness key `k` adds the cosignature/v1 under test."""
    import cryptovalid_checkpoint as C
    log = True_()
    text = C.checkpoint_text("example.org/log", 1, hashlib.sha256(m.encode()).digest())
    ts = 1767225600
    cos = struct.pack(">Q", ts) + k.sign(f"cosignature/v1\ntime {ts}\n".encode() + text.encode())
    note = (text + "\n" + C._sig_line("log", C.key_id("log", C.TYPE_ED25519, log.raw), log.sign(text.encode()))
            + C._sig_line("w", C.key_id("w", C.TYPE_COSIG_V1, k.raw), cos)).encode()
    r = C.verify_note(note, [C.vkey("log", C.TYPE_ED25519, log.raw), C.vkey("w", C.TYPE_COSIG_V1, k.raw)])
    return {"name": "w", "type": 4, "timestamp": ts} in r["verified"]


def p_aps(k, m, tmp):
    import cryptovalid_aps as A
    from cryptovalid_acta import jcs
    rec = {"record_type": "accountability_record", "sig_alg": "Ed25519", "decision": "allow", "executed": True,
           "action_ref": hashlib.sha256(m.encode()).hexdigest(), "action_digest": {"sha256": "b" * 64},
           "agent_did": "did:x", "signer_did": "did:y", "spec_version": "0.1", "delegation_ref": "d",
           "principal_ref": "p", "issued_at": "2026-12-22T00:00:00Z"}
    rec["sig"] = k.sign(jcs(rec)).hex()
    r = A.verify_accountability_record(rec, k.raw.hex())
    assert r["layer"] != "schema", r   # the probe reaches the signature
    return r["ok"] is True


def p_acta(k, m, tmp):
    import cryptovalid_acta as A
    kid = A.issuer_kid(k.raw)
    p = A.decision_payload(m, "allow", kid, issued_at="2026-12-22T00:00:00.000Z")
    with _inject(k):
        rc = A.sign_receipt(p, "00" * 32)
    return A.verify_receipt(rc, {kid: k.raw})["outcome"] == "valid"


def p_cedulon_cose(k, m, tmp):
    import cryptovalid_cedulon as CE
    import cryptovalid_receipt as R
    der = Ed25519PublicKey.from_public_bytes(k.raw).public_bytes(S.Encoding.DER, S.PublicFormat.SubjectPublicKeyInfo)
    prot = R.cbor_encode({1: CE.ALG_ED25519, 3: CE.CT_RECORD, 4: hashlib.sha256(der).digest()[:8]})
    pl = R.cbor_encode({"m": m})
    o = R.cbor_encode([prot, {}, pl, k.sign(R.cbor_encode(["Signature1", prot, b"", pl]))])
    try:
        CE._cose(o, _pem(k.raw), CE.CT_RECORD, "h", "s")
        return True
    except CE.CedulonError:
        return False


def p_cedulon_extract(k, m, tmp):
    import cryptovalid_cedulon as CE
    body = {"deciderId": m, "channelId": "c", "windowStartMs": 0, "windowEndMs": 10, "effects": []}
    try:
        CE._extract(body, base64.b64encode(k.sign(CE.jcs(body))).decode(), _pem(k.raw))
        return True
    except CE.CedulonError:
        return False


def p_cedulon_webauthn(k, m, tmp):
    import cryptovalid_cedulon as CE
    import cryptovalid_receipt as R
    ad = hashlib.sha256(b"rp.example").digest() + b"\x01" + bytes(4)
    cdj = json.dumps({"type": "webauthn.get", "origin": "https://rp.example", "challenge": m}).encode()
    sig = {"authenticatorData": _b64u(ad), "clientDataJSON": _b64u(cdj), "rpId": "rp.example",
           "signature": _b64u(k.sign(ad + hashlib.sha256(cdj).digest()))}
    cred = {"publicKey": _b64u(R.cbor_encode({1: 1, 3: -8, -1: 6, -2: k.raw}))}
    return CE._webauthn_ok(sig, cred, ["rp.example"], ["https://rp.example"]) is True


def p_composite(k, m, tmp):
    import cryptovalid_composite as CC
    alg = "id-MLDSA65-Ed25519-SHA512"
    label = CC.ALGORITHMS[alg][1]
    ml = mldsa.MLDSA65PrivateKey.generate()
    mp = CC.m_prime(label, m.encode(), b"")
    pk = ml.public_key().public_bytes_raw() + k.raw
    return CC.verify(alg, pk, m.encode(), ml.sign(mp, label) + k.sign(mp))["ok"] is True


def p_receipt_sth(k, m, tmp):
    import cryptovalid_receipt as R
    with _inject(k):
        sth = R.signed_tree_head([m.encode(), b"b"], os.path.join(tmp, "seed.hex"))
    return R.verify_sth(sth, k.raw.hex())["ok"] is True


def p_receipt_cose(k, m, tmp):
    import cryptovalid_receipt as R
    led = os.path.join(tmp, "r.jsonl")
    with open(led, "w", encoding="utf-8", newline="") as f:
        prev = "0" * 64
        for i in range(2):
            e = {"idx": i, "ts": "2026-12-22T00:00:00Z", "data": {"m": m}, "prev_hash": prev}
            e["self_hash"] = prev = hashlib.sha256(json.dumps(e, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            f.write(json.dumps(e) + "\n")
    seed = os.path.join(tmp, "seed.hex")
    with _inject(k):
        cose = R.to_cose(R.inclusion_receipt(led, 1, seed), seed)
    import cryptovalid_merkle as M
    leaf = M.leaf_hash(M.leaves_from_ledger(led)[1]).hex()
    return R.verify_cose(cose, k.raw.hex(), leaf_hash_hex=leaf)["ok"] is True


def p_tip(k, m, tmp):
    import cryptovalid_tip as T
    with _inject(k):
        tip = T.write_tip(os.path.join(tmp, "t.json"), os.path.join(tmp, "seed.hex"), 1,
                          hashlib.sha256(m.encode()).hexdigest(), "c" * 64, "2026-12-22T00:00:00+00:00")
    return T.verify_tip_signature(tip, k.raw.hex())["ok"] is True


class _Seen:
    """While a probe runs, what `module.name` answers or raises (the last element of the list it gives)."""
    def __init__(self, module, name):
        self.module, self.name, self.out = module, name, []

    def __enter__(self):
        import importlib
        mod = importlib.import_module(self.module)
        f = getattr(mod, self.name)

        def seen(*a, **k):
            try:
                r = f(*a, **k)
            except Exception as e:
                self.out.append(e)
                raise
            self.out.append(r)
            return r
        self.patch = mock.patch.object(mod, self.name, seen)
        self.patch.start()
        return self.out

    def __exit__(self, *_):
        self.patch.stop()


WHY = {"identity": "small_order_key", "order8": "small_order_key", "mixed": "mixed_order_key", "r_identity": "small_order_r"}
# SPEC §35 rule 2, the rows whose refusal carries the reason: probe -> (module, function, the answer for that reason).
# cose_receipts, dsse and the passkey assertion answer as for a broken signature; acta has its own test below.
REFUSALS = {
    "jws": ("cryptovalid_jws", "_verify_compact",
            lambda a, w: a == {"ok": False, "signature_valid": False, "why": f"signature_invalid ({w})"}),
    "scitt_statement": ("cryptovalid_scitt", "verify_signed_statement",
                        lambda a, w: a["ok"] is False and a["why"] == f"invalid: signature_invalid ({w})"),
    "scitt_receipt": ("cryptovalid_scitt", "verify_transparent_statement",
                      lambda a, w: a["ok"] is False
                      and [(r["ok"], r["why"]) for r in a["receipts"]] == [(False, f"invalid: signature_invalid ({w})")]),
    "checkpoint_log": ("cryptovalid_checkpoint", "verify_note",
                       lambda a, w: (a["stato"], a["verified"], a["motivo"])
                       == ("NON_VALIDA", [], f"signature from known key log does not verify ({w})")),
    "checkpoint_cosignature": ("cryptovalid_checkpoint", "verify_note",
                               lambda a, w: (a["stato"], a["verified"], a["motivo"])
                               == ("NON_VALIDA", [], f"signature from known key w does not verify ({w})")),
    "aps": ("cryptovalid_aps", "verify_accountability_record",
            lambda a, w: a == {"ok": False, "layer": "signature", "why": f"Ed25519 key or R refused ({w})"}),
    "cedulon_cose": ("cryptovalid_cedulon", "_cose",
                     lambda a, w: isinstance(a, ValueError) and str(a) == f"s: Ed25519 key or R refused ({w})"),
    "cedulon_extract": ("cryptovalid_cedulon", "_extract",
                        lambda a, w: isinstance(a, ValueError)
                        and str(a) == f"effect-binding: extract-key-mismatch: Ed25519 key or R refused ({w})"),
    "composite": ("cryptovalid_composite", "verify",
                  lambda a, w: (a["ok"], a["stage"], a["why"])
                  == (False, "TRADITIONAL_SIGNATURE_INVALID", f"the ed25519 key or R is refused ({w})")),
}

PROBES = {
    "jws": p_jws, "scitt_statement": p_scitt_statement, "scitt_receipt": p_scitt_receipt,
    "cose_receipts": p_cose_receipts, "dsse": p_dsse, "checkpoint_log": p_checkpoint_log,
    "checkpoint_cosignature": p_checkpoint_cosignature, "aps": p_aps, "acta": p_acta, "cedulon_cose": p_cedulon_cose,
    "cedulon_extract": p_cedulon_extract, "cedulon_webauthn": p_cedulon_webauthn, "composite": p_composite,
    "receipt_sth": p_receipt_sth, "receipt_cose": p_receipt_cose, "tip": p_tip,
}

# Every function of this tree whose body calls a `.verify(` method: the probes that hold it, or why it needs none.
POINTS = {
    "cryptovalid_jws._verify_compact": ["jws"],
    "cryptovalid_scitt.verify_signed_statement": ["scitt_statement"],
    "cryptovalid_scitt.verify_transparent_statement": ["scitt_receipt"],
    "cryptovalid_cose_receipts._verify_sig": ["cose_receipts"],
    "cryptovalid_dsse._verify_one": ["dsse"],
    "cryptovalid_checkpoint.verify_note": ["checkpoint_log", "checkpoint_cosignature"],
    "cryptovalid_aps.verify_accountability_record": ["aps"],
    "cryptovalid_acta._verify_signature": ["acta"],
    "cryptovalid_cedulon._cose": ["cedulon_cose"],
    "cryptovalid_cedulon._extract": ["cedulon_extract"],
    "cryptovalid_cedulon._webauthn_ok": ["cedulon_webauthn"],
    "cryptovalid_composite.verify": ["composite"],
    "cryptovalid_receipt._verify_sth_ed": ["receipt_sth"],
    "cryptovalid_receipt.check": ["receipt_cose"],   # inside _verify_cose, after the order check
    "cryptovalid_tip.verify_tip_signature": ["tip"],
    # held by other tests since 0.21.0 / 0.22.0
    "signer.verify_ledger_signatures": "SPEC §5 step 5; test_signature_profile_20261014 (vectors ed25519_class_*)",
    "cryptovalid_ingest._check_signature": "SPEC v0.5; test_pack_states_20261019 / test_ingest (small-order tree heads)",
    "evidence_pack._manifest_signature_element": "SPEC §10; test_pack_states_20261019 (small-order manifest key)",
    # not a relying party: the signer checks its own fresh signature with its own key
    "signer.sign_ledger": "self-check of the signature just made, with the signing key",
    "cryptovalid_kms._main_cmd": "self-check of the backend's signature with the backend's key",
    "cryptovalid_tip.write_tip": "self-check of the signature just made, with the signing key",
    # not Ed25519
    "cryptovalid_beacon.check_pulses": "RSA PKCS#1 v1.5 (NIST beacon)",
    "cryptovalid_checkpoint._verify_rfc6962": "ECDSA P-256 (static CT)",
    "cryptovalid_lotl.verify_list_signature": "XMLDSig ECDSA or RSA only",
    "cryptovalid_qeas.verify_pack_archive": "a remote backend's verify, no signature equation here",
    # X.509: rule 6 of the common core (SPEC v0.21 §11 steps 7 and 8), tested by test_tsa_key_refused_20261223.py
    "cryptovalid_tsa._signed_the_signer": "X.509, rule 6: only under a pinned certificate whose key the core does not "
                                          "refuse (_key_refused, in _signed_by_pin); the `.verify(` of the SHA-1 legacy "
                                          "path is RSA, DSA or ECDSA only",
    "cryptovalid_tsa._signed_by_pin": "X.509, rule 6: a CRL is read only under a pinned certificate whose key the core "
                                      "does not refuse (_key_refused)",
    "cryptovalid_vaara_receipt.verify_signature": "HS256, ES256, RS256, ML-DSA-65 only",
    "signer.pq_problem": "ML-DSA-65 only (SPEC §36)",
    "signer._composite_problem": "id-MLDSA65-ECDSA-P384-SHA512 only (cc.SIGN_ALG)",
}


VERIFY_METHODS = ("verify", "verify_directly_issued_by", "is_signature_valid")   # the last two: cryptography's X.509


def _verifying_functions():
    files = subprocess.run(["git", "-C", HERE, "ls-files", "*.py"], capture_output=True, text=True, encoding="utf-8",
                           check=True).stdout.split()
    found = set()
    for f in files:
        if os.path.basename(f).startswith("test_") or ("/" in f and not f.startswith("cryptovalid/")):
            continue
        with open(os.path.join(HERE, f), encoding="utf-8") as fh:
            src = fh.read()
        for n in ast.walk(ast.parse(src)):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                inner = [c for c in ast.walk(n) if c is not n and isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef))]
                calls = [c for c in ast.walk(n) if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)
                         and c.func.attr in VERIFY_METHODS and not any(c in set(ast.walk(i)) for i in inner)]
                if calls:
                    found.add(f"{f[:-3].replace('/', '.')}.{n.name}")
    return found


class TestClosedList(unittest.TestCase):
    @unittest.skipUnless(shutil.which("git") and os.path.exists(os.path.join(HERE, ".git")),
                         "not a git checkout (sdist): the list is checked in CI")
    def test_every_verification_is_listed(self):
        self.assertEqual(sorted(_verifying_functions()), sorted(POINTS))

    def test_every_probe_holds_a_listed_point(self):
        used = [p for v in POINTS.values() if isinstance(v, list) for p in v]
        self.assertEqual(sorted(used), sorted(PROBES))


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class TestEveryPoint(unittest.TestCase):
    ROUNDS = int(os.environ.get("CV_ED25519_ROUNDS", "2"))

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        with open(os.path.join(self.tmp, "seed.hex"), "w", encoding="ascii", newline="") as f:
            f.write("11" * 32)
        self.rng = random.Random(os.environ.get("CV_ED25519_SEED"))

    def _probes(self):
        for name, f in PROBES.items():
            if name == "composite" and not HAVE_MLDSA:
                continue   # cryptography without ML-DSA: composite.verify answers BACKEND_MISSING, tested elsewhere
            yield name, f

    def _msg(self):
        return "".join(self.rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(self.rng.randint(1, 40)))

    def test_openssl_accepts_the_forgeries(self):
        for kind in Forged.KINDS:
            k = Forged(kind, self.rng.randrange(1, E.L))
            for _ in range(self.ROUNDS):
                m = self._msg().encode()
                try:
                    Ed25519PublicKey.from_public_bytes(k.raw).verify(k.sign(m), m)
                except InvalidSignature:
                    self.fail(f"{kind}: the library refuses the forgery, the probes would prove nothing")
                self.assertIsNotNone(E.strict_problem(k.raw, k.sign(m)), kind)

    def test_positive_control(self):
        for name, f in self._probes():
            with self.subTest(point=name):
                m = self._msg()
                self.assertTrue(f(True_(), m, self.tmp), "a true key's signature must pass")
                self.assertFalse(f(Altered(), m, self.tmp), "a signature with one bit changed must fail")

    def test_forgeries_refused_everywhere(self):
        for name, f in self._probes():
            for kind in Forged.KINDS:
                for _ in range(self.ROUNDS):
                    k, m = Forged(kind, self.rng.randrange(1, E.L)), self._msg()
                    with self.subTest(point=name, kind=kind, m=m):
                        self.assertFalse(f(k, m, self.tmp))

    def test_refusal_names_the_reason(self):
        """SPEC §35 rule 2: where the table gives the words of a refusal, the answer is those words with the reason."""
        self.assertEqual(sorted(set(REFUSALS) - set(PROBES)), [])
        for name, (module, function, says) in REFUSALS.items():
            if name == "composite" and not HAVE_MLDSA:
                continue
            for kind in Forged.KINDS:
                k, m = Forged(kind, self.rng.randrange(1, E.L)), self._msg()
                with self.subTest(point=name, kind=kind, m=m):
                    with _Seen(module, function) as seen:
                        self.assertFalse(PROBES[name](k, m, self.tmp))
                    self.assertTrue(seen and says(seen[-1], WHY[kind]), seen[-1:])

    def test_acta_names_the_key_before_the_signature(self):
        """cryptovalid_acta reads the relying party's key material first: a key it refuses makes the receipt undecidable
        (key_material_invalid, until 0.32.0 for keys of small order only, now also for keys of mixed order); an R of
        small order under a sound key is a signature that fails."""
        import cryptovalid_acta as A
        for kind in Forged.KINDS:
            k = Forged(kind, self.rng.randrange(1, E.L))
            kid = A.issuer_kid(k.raw)
            with _inject(k):
                rc = A.sign_receipt(A.decision_payload(self._msg(), "allow", kid, issued_at="2026-12-22T00:00:00.000Z"), "00" * 32)
            r = A.verify_receipt(rc, {kid: k.raw})
            want = ("invalid", "signature_invalid") if kind == "r_identity" else ("undecidable", "key_material_invalid")
            self.assertEqual((r["outcome"], r["code"]), want, kind)
            if kind == "r_identity":
                self.assertEqual(r["why"], "Ed25519 key or R refused (small_order_r)")
            else:   # the key material's refusal says which of the two it is
                self.assertIn("mixed order" if kind == "mixed" else "small order", r["why"], kind)
        k = True_()   # a key that RFC 8032 5.1.3 does not decode (y = p + 1) is key material refused too, as until 0.32.0
        kid = A.issuer_kid(k.raw)
        with _inject(k):
            rc = A.sign_receipt(A.decision_payload(self._msg(), "allow", kid, issued_at="2026-12-22T00:00:00.000Z"), "00" * 32)
        r = A.verify_receipt(rc, {kid: (E.p + 1).to_bytes(32, "little")})
        self.assertEqual((r["outcome"], r["code"]), ("undecidable", "key_material_invalid"))
        self.assertIn("canonical", r["why"])


if __name__ == "__main__":
    unittest.main()

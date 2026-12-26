#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""cryptovalid_vaara_receipt on receipts built HERE (fresh ES256 / RS256 / HS256 / ML-DSA-65 keys)."""
import base64
import hashlib
import hmac
import os
import sys
import unittest
from datetime import datetime
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cryptovalid_vaara_receipt as V  # noqa: E402
from cryptovalid_acta import jcs  # noqa: E402

try:   # the `sign` extra; without it the cases that need it are skipped with this reason, never an import error
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False
if os.environ.get("CV_REQUIRE_CRYPTO") == "1" and not HAVE_CRYPTO:   # the job with cryptography must not pass on skips
    raise SystemExit("CV_REQUIRE_CRYPTO=1 but `cryptography` is missing: the cases that need it would be skipped")
NEEDS_CRYPTO = unittest.skipUnless(HAVE_CRYPTO, "needs `cryptography` (the `sign` extra)")

PRED = {"version": 1, "alg": "HS256", "issuerAsserted": {"nonce": "n-att", "iss": "i"}, "signature": "00"}
RESULT = {"deleted": True, "path": "/a"}


def keys():
    es, rs, ml = ec.generate_private_key(ec.SECP256R1()), rsa.generate_private_key(65537, 3072), mldsa.MLDSA65PrivateKey.generate()
    pem = lambda k: k.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)  # noqa: E731
    def sign(alg, data):
        if alg == "ES256":
            r, s = decode_dss_signature(es.sign(data, ec.ECDSA(hashes.SHA256())))
            return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()
        if alg == "RS256":
            return rs.sign(data, padding.PKCS1v15(), hashes.SHA256()).hex()
        if alg == "HS256":
            return hmac.new(b"secret-32-bytes-secret-32-bytes!", data, hashlib.sha256).hexdigest()
        return ml.sign(data).hex()
    verify = {"ES256": pem(es), "RS256": pem(rs), "HS256": b"secret-32-bytes-secret-32-bytes!",
              "ML-DSA-65": ml.public_key().public_bytes_raw()}
    return sign, verify


def execution(sign, alg="ES256", status="executed", commitment="value", **kw):
    od = {"completedAt": "2026-05-29T10:00:00Z", "status": status}
    if commitment:
        proj = jcs(RESULT).decode() if commitment == "value" else jcs({"digest": V.sha256_jcs(RESULT)}).decode()
        od["resultCommitment"] = {"projection": proj, "projectionDigest": "sha256:" + hashlib.sha256(proj.encode()).hexdigest()}
    r = {"version": 1, "alg": alg, "backLink": {"attestationDigest": V.sha256_jcs(PRED), "attestationNonce": "n-att"},
         "outcomeDerived": od, "receiptAsserted": {"iss": "i", "sub": "s", "nonce": "n-r", "alg": alg}}
    r.update(kw)
    r["signature"] = sign(alg, V.signed_payload(r))
    return r


@NEEDS_CRYPTO
class TestVaaraReceipt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sign, cls.key = keys()
        cls.sign = staticmethod(sign)

    def v(self, r, alg=None, **kw):
        return V.verify_receipt(r, self.key[alg or r["alg"]], alg=alg or r["alg"], **kw)

    def test_every_alg_and_both_commitments(self):
        for alg in V.ALGS:
            for c in ("value", "digest"):
                with self.subTest(alg=alg, c=c):
                    r = self.v(execution(self.sign, alg, commitment=c), predecessor=PRED, runtime_result=RESULT)
                    self.assertTrue(r["ok"], r)
                    self.assertEqual((r["signature_ok"], r["back_link_ok"], r["result_commitment_ok"]), (True, True, True))
        r = self.v(execution(self.sign, status="refused", commitment=None), predecessor=PRED)
        self.assertTrue(r["ok"]); self.assertIsNone(r["result_commitment_ok"])
        r = self.v(execution(self.sign))                                       # nothing given: not checked, never True
        self.assertIsNone(r["back_link_ok"]); self.assertIsNone(r["result_commitment_ok"])

    def test_signature_binds_the_signed_members(self):
        r = execution(self.sign)
        for bent in ({**r, "outcomeDerived": {**r["outcomeDerived"], "status": "refused"}},
                     {**r, "receiptAsserted": {**r["receiptAsserted"], "sub": "other"}},
                     {**r, "backLink": {**r["backLink"], "attestationNonce": "x"}}):
            self.assertFalse(self.v(bent)["signature_ok"])
        self.assertTrue(self.v({**r, "timestampAnchors": []})["signature_ok"])          # anchors are outside the payload
        self.assertFalse(self.v({**r, "signature": r["signature"].upper()})["signature_ok"])
        es = execution(self.sign); sig = es["signature"]
        padded = sig[:64] + "00" + sig[64:]                              # same r and s, a zero byte before s: 65 bytes
        self.assertFalse(self.v({**es, "signature": padded})["signature_ok"])
        self.assertFalse(V.verify_signature("ES256", self.key["RS256"], V.signed_payload(es), sig))   # no exception
        self.assertFalse(V.verify_signature("RS256", self.key["ES256"], V.signed_payload(es), sig))
        self.assertFalse(V.verify_receipt(execution(self.sign, "ES256"), self.key["RS256"], alg="RS256")["signature_ok"])
        self.assertFalse(V.verify_receipt(execution(self.sign, "HS256"), b"other secret", alg="HS256")["signature_ok"])

    def test_refusals(self):
        self.assertFalse(self.v(execution(self.sign), predecessor={**PRED, "signature": "01"})["back_link_ok"])
        self.assertFalse(self.v(execution(self.sign), predecessor={**PRED, "issuerAsserted": {"nonce": "other", "iss": "i"}})["back_link_ok"])
        self.assertFalse(self.v(execution(self.sign), runtime_result={"deleted": False, "path": "/a"})["result_commitment_ok"])
        r = execution(self.sign); r["outcomeDerived"]["resultCommitment"]["projectionDigest"] = "sha256:" + "0" * 64
        r["signature"] = self.sign("ES256", V.signed_payload(r))
        self.assertIs(self.v(r)["result_commitment_ok"], False)
        r = execution(self.sign); r["outcomeDerived"]["resultCommitment"]["projection"] = RESULT     # not a string
        r["signature"] = self.sign("ES256", V.signed_payload(r))
        self.assertIs(self.v(r, runtime_result=RESULT)["result_commitment_ok"], False)
        def resigned(**kw):
            x = execution(self.sign); x.update(kw); x["signature"] = self.sign("ES256", V.signed_payload(x)); return x
        for bad_version in (2, True, "1"):
            with self.subTest(version=bad_version):
                r = self.v(resigned(version=bad_version)); self.assertFalse(r["ok"]); self.assertIn("version", r["why"])
        r = self.v(resigned(alg="EdDSA"), alg="ES256"); self.assertFalse(r["ok"]); self.assertIn("alg", r["why"])
        r = self.v(resigned(backLink={"attestationDigest": V.sha256_jcs(PRED), "attestationNonce": "other"}), predecessor=PRED)
        self.assertIs(r["back_link_ok"], False)
        x = execution(self.sign); del x["backLink"]
        self.assertIn("signed members missing", self.v(x)["why"])
        bad = {"version": 2, "alg": "ES256"}
        for x in (bad, {**execution(self.sign), "alg": "EdDSA"}, {**execution(self.sign), "version": True}, [1], None,
                  execution(self.sign, status="done"), execution(self.sign, status="refused"),
                  {k: v for k, v in execution(self.sign).items() if k != "backLink"},
                  {**execution(self.sign), "issuerAsserted": {}}):
            with self.subTest(x=str(x)[:50]):
                self.assertFalse(self.v(x, alg="ES256")["ok"])

    def test_decision_evidence_and_anchors(self):
        ev = {"rail": "x402", "amount": "10"}
        r = {"version": 1, "alg": "ES256", "backLink": {"attestationDigest": V.sha256_jcs(PRED), "attestationNonce": "n-att"},
             "decisionDerived": {"decision": "allow", "evidenceRef": {"canonicalization": "JCS", "digest": V.sha256_jcs(ev), "ref": "r", "schema": "s"}},
             "issuerAsserted": {"iss": "i", "nonce": "n"}}
        r["signature"] = self.sign("ES256", V.signed_payload(r))
        self.assertTrue(self.v(r, evidence=ev)["evidence_ok"])
        self.assertFalse(self.v(r, evidence={**ev, "amount": "11"})["evidence_ok"])
        for lab in ("jcs-rfc8785", "jcs-json-v1"):
            r2 = {**r, "decisionDerived": {**r["decisionDerived"], "evidenceRef": {**r["decisionDerived"]["evidenceRef"], "canonicalization": lab}}}
            r2["signature"] = self.sign("ES256", V.signed_payload(r2))
            self.assertTrue(self.v(r2, evidence=ev)["ok"])
        r3 = {**r, "decisionDerived": {**r["decisionDerived"], "evidenceRef": {**r["decisionDerived"]["evidenceRef"], "canonicalization": "c14n"}}}
        r3["signature"] = self.sign("ES256", V.signed_payload(r3))
        self.assertFalse(self.v(r3)["ok"])
        good = "sha256:" + hashlib.sha256(V.signed_payload(r)).hexdigest()
        self.assertTrue(self.v({**r, "timestampAnchors": [{"method": "rfc3161", "anchoredDigest": good, "token": "t"}]})["anchors_ok"])
        self.assertFalse(self.v({**r, "timestampAnchors": [{"method": "rfc3161", "anchoredDigest": "sha256:" + "0" * 64}]})["ok"])
        self.assertFalse(V.receipt_kind({**r, "outcomeDerived": {}}))                  # both kinds at once: not a receipt



@NEEDS_CRYPTO
class TestAlgorithmBinding(unittest.TestCase):
    """2026-10-04: the receipt chose how the relying party's key was used (alg confusion) — with the ES256 public PEM
    (bytes, the form every test here passes) as the HS256 secret, anyone could forge a receipt. Red on the old code."""
    def setUp(self):
        from cryptography.hazmat.primitives import hashes, serialization as ser
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        self.sk = ec.generate_private_key(ec.SECP256R1())
        self.pem = self.sk.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)
        self.pred = {"issuerAsserted": {"nonce": "n1"}, "x": 1}
        self.r = {"version": 1, "alg": "ES256", "backLink": {"attestationDigest": V.sha256_jcs(self.pred), "attestationNonce": "n1"},
                  "outcomeDerived": {"status": "refused", "completedAt": "2026-10-04T08:00:00Z"}, "receiptAsserted": {"iss": "i"}}
        rr, ss = decode_dss_signature(self.sk.sign(V.signed_payload(self.r), ec.ECDSA(hashes.SHA256())))
        self.r["signature"] = (rr.to_bytes(32, "big") + ss.to_bytes(32, "big")).hex()

    def test_positive_control(self):
        self.assertTrue(V.verify_receipt(self.r, self.pem, predecessor=self.pred, alg="ES256")["ok"])
        with self.assertRaises(TypeError):
            V.verify_receipt(self.r, self.pem, predecessor=self.pred)          # the expected alg is not optional

    def test_hs256_with_the_public_pem_as_secret_is_refused(self):
        import hashlib, hmac
        forged = dict(self.r, alg="HS256")
        forged["signature"] = hmac.new(self.pem, V.signed_payload(forged), hashlib.sha256).hexdigest()
        for key in (self.pem, self.pem.decode(), bytearray(self.pem)):
            out = V.verify_receipt(forged, key, predecessor=self.pred, alg="ES256")
            self.assertFalse(out["signature_ok"], out)
            self.assertFalse(out["ok"], out)
        with self.assertRaises(ValueError):
            V.load_key("HS256", self.pem)

    def test_hs256_keyed_with_any_public_key_form_is_refused(self):
        # the residue of the PEM guard alone: a raw ML-DSA-65 key or a DER SPKI used as the HMAC secret
        import hashlib, hmac
        from cryptography.hazmat.primitives.asymmetric import mldsa
        raw = mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes_raw()
        der = self.sk.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
        for key, expected in ((raw, "ML-DSA-65"), (der, "ES256")):
            forged = dict(self.r, alg="HS256")
            forged["signature"] = hmac.new(key, V.signed_payload(forged), hashlib.sha256).hexdigest()
            out = V.verify_receipt(forged, key, predecessor=self.pred, alg=expected)
            self.assertFalse(out["ok"], out); self.assertIn("not the expected", out["why"])
        out = V.verify_receipt(self.r, self.pem, predecessor=self.pred, alg="none")
        self.assertFalse(out["ok"]); self.assertIn("not one of", out["why"])

    def test_expected_alg_binds_the_key(self):
        out = V.verify_receipt(self.r, self.pem, predecessor=self.pred, alg="RS256")
        self.assertFalse(out["ok"]); self.assertIn("not the expected", out["why"])

    def test_version_is_the_integer_one(self):
        for v in (1.0, True, "1"):
            out = V.verify_receipt(dict(self.r, version=v), self.pem, predecessor=self.pred, alg="ES256")
            self.assertFalse(out["ok"], v); self.assertIn("version", out["why"])


# the 2048-bit prime of RFC 3526 §3: 2^2048 - 2^1984 - 1 + 2^64 * (floor(2^1918 pi) + 124476)
RFC3526_2048 = int("""FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1 29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
    EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245 E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED EE386BFB 5A899FA5
    AE9F2411 7C4B1FE6 49286651 ECE45B3D C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F 83655D23 DCA3AD96 1C62F356 208552BB
    9ED52907 7096966D 670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
    DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510 15728E5A 8AACAA68 FFFFFFFF FFFFFFFF""".replace(" ", "").replace("\n", ""), 16)


@NEEDS_CRYPTO
class RsaKey(unittest.TestCase):
    """rule 6 of the common core for the RS256 key of the relying party: under a prime modulus anyone who reads the key
    signs, and on 0.33.1 such a receipt was `ok` (measured on 2026-12-25)"""

    @staticmethod
    def forms(n, e):
        raw = lambda x: base64.urlsafe_b64encode(x.to_bytes((x.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()  # noqa: E731
        yield {"kty": "RSA", "n": raw(n), "e": raw(e)}
        try:
            yield rsa.RSAPublicNumbers(e, n).public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)
        except ValueError:      # e = 1: `cryptography` writes no such key
            pass

    @staticmethod
    def signer(n, d):
        """RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017 §8.2.1) by hand: `cryptography` does not load these private keys"""
        def sign(alg, data):
            t = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(data).digest()
            k = (n.bit_length() + 7) // 8
            em = b"\0\1" + b"\xff" * (k - len(t) - 3) + b"\0" + t
            return pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big").hex()
        return sign

    def test_the_key(self):
        def numbers(bits):
            k = rsa.generate_private_key(65537, bits).private_numbers()
            return k.public_numbers.n, 65537, k.d
        good, short, p = numbers(3072), numbers(1024), RFC3526_2048
        for name, (n, e, d), ok, why in (("RSA-3072", good, True, "verified"), ("RSA-1024", short, False, "weak_key"), ("e = 1", (good[0], 1, 1), False, "exponent"),
                                    ("a prime modulus", (p, 65537, pow(65537, -1, p - 1)), False, "modulus_not_composite")):
            receipt = execution(self.signer(n, d), "RS256")
            for key in self.forms(n, e):
                with self.subTest(name, form=type(key).__name__):
                    r = V.verify_receipt(receipt, key, alg="RS256")
                    self.assertEqual((r["ok"], r["signature_ok"]), (ok, ok), r)
                    self.assertIn(why, r["why"])
                    self.assertIs(V.verify_signature("RS256", key, V.signed_payload(receipt), receipt["signature"]), ok)

    def test_the_day_of_the_check(self):
        """RSA-2048 is admitted until 2028-12-31 (rule 6), RSA-3072 after it too"""
        for bits, day, ok in ((2048, 2028, True), (2048, 2029, False), (3072, 2029, True)):
            k = rsa.generate_private_key(65537, bits).private_numbers()
            n = k.public_numbers.n
            with mock.patch.object(V, "datetime", mock.Mock(now=lambda tz, y=day: datetime(y, 1, 1, tzinfo=tz))):
                for key in self.forms(n, 65537):
                    r = V.verify_receipt(execution(self.signer(n, k.d), "RS256"), key, alg="RS256")
                    self.assertIs(r["ok"], ok, (bits, day, r))

    def test_a_key_that_is_not_rsa(self):
        pem = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)
        r = V.verify_receipt(execution(self.signer(RFC3526_2048, 3), "RS256"), pem, alg="RS256")
        self.assertFalse(r["ok"])
        self.assertIn("RS256 needs an RSA key", r["why"])


if __name__ == "__main__":
    unittest.main()

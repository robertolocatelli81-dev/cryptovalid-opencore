#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""0.33.1: the work an input forces in the Ed25519 key checks of SPEC §35 has a bound.
- `ed25519_order.key_problem` and `strict_problem` keep the core's answer for each key of 32 octets: under one trusted
  key the check of the key (a scalar multiplication by L, about 1.6 ms on Python 3.11) runs once, not once for each
  signature of the input. Up to 0.33.0 it ran for each: 5000 receipts of one chain took 16.0 s in
  cryptovalid_acta.verify_chain (10000 checks), 5000 records 9.0 s in cryptovalid_cedulon.verify_ledger, 5000 receipts
  8.8 s in cryptovalid_scitt.verify_transparent_statement (measured on 2026-12-25).
- `cryptovalid_dsse.verify_envelope` refuses an envelope of more than MAX_SIGNATURES signatures (SPEC v0.22 §25 rule 1):
  each is checked with every key, and 20000 copies of one signature took 33.5 s under one key on 0.33.0.
Positive control: on 3e238a6 (v0.33.0) every test of `KeyOnce` and `DsseBound.test_over_the_bound` is red (the key
is checked once per item, the envelope is read to its end); `Same` is green there (its bound test skipped: nothing is kept) and here."""
import base64
import json
import os
import sys
import tempfile
import shutil
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
import cvo_nucleo.ed25519_order as C  # noqa: E402
import ed25519_order as E  # noqa: E402
try:
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False
if os.environ.get("CV_REQUIRE_CRYPTO") == "1" and not HAVE_CRYPTO:
    raise SystemExit("CV_REQUIRE_CRYPTO=1 but `cryptography` is missing: the cases that need it would be skipped")
N = 40


class Counted:
    """counts the core's key_problem; where this tree re-exports the core's function itself (0.33.0), that name too"""
    def __enter__(self):
        self.n, orig = 0, C.key_problem
        getattr(E, "_KEYS", {}).clear()

        def f(pub):
            self.n += 1
            return orig(pub)
        self.p = [mock.patch.object(C, "key_problem", f)]
        if E.key_problem is orig:
            self.p.append(mock.patch.object(E, "key_problem", f))
        for x in self.p:
            x.start()
        return self

    def __exit__(self, *a):
        for x in self.p:
            x.stop()


@unittest.skipUnless(HAVE_CRYPTO, "needs cryptography")
class KeyOnce(unittest.TestCase):
    def test_acta_chain(self):
        import test_cryptovalid_acta as TA
        A, rs, prev = TA.A, [], None
        for i in range(N):
            p = A.decision_payload("Read", "allow", TA.KID, "2026-09-20T09:00:00.%03dZ" % i, TA.POLICY_DIGEST, "s%d" % i,
                                   previous=prev)
            prev = A.sign_receipt(p, TA.SEED)
            rs.append(prev)
        with Counted() as c:
            self.assertTrue(A.verify_chain(rs, {TA.KID: TA.PUB_HEX})["ok"])
        self.assertEqual(c.n, 1)

    def test_cedulon_ledger(self):
        import test_cedulon as TC
        led = TC.Ledger()
        led.kinds = ["allow", "deny"] * (N // 2)
        txt = led.render()
        with Counted() as c:
            self.assertEqual(TC.V.verify_ledger(*txt, TC._pem(led.rk), TC._pem(led.xk), TC._pem(led.ck))["result"], "VALID")
        self.assertEqual(c.n, 3)   # the record key, the extract key and the checkpoint key

    def test_scitt_receipts(self):
        import signer
        import cryptovalid_scitt as SC
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        ik, tk, led = (os.path.join(d, n) for n in ("i.key", "t.key", "l.jsonl"))
        ipk, tpk = signer.keygen(ik)["public_key_hex"], signer.keygen(tk)["public_key_hex"]
        ss = SC.signed_statement(b"payload", "text/plain", "i", "s", ik)
        good = SC.receipt(led, SC.register(ss, led, ipk)["index"], tk, "ts")
        bad = good[:-1] + bytes([good[-1] ^ 1])   # the last octet of the signature changed: each receipt is checked
        with Counted() as c:
            self.assertFalse(SC.verify_transparent_statement(SC.transparent_statement(ss, [bad] * N), ipk, tpk)["ok"])
            self.assertTrue(SC.verify_transparent_statement(SC.transparent_statement(ss, [bad] * N + [good]), ipk, tpk)["ok"])
        self.assertEqual(c.n, 2)   # the issuer key and the TS key

    def test_dsse_signatures(self):
        import cryptovalid_dsse as D
        sk = Ed25519PrivateKey.generate()
        pem = sk.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)
        payload, pt = b'{"_type":"x"}', "application/vnd.in-toto+json"
        other = Ed25519PrivateKey.generate().sign(D.pae(pt, payload))
        env = {"payload": base64.b64encode(payload).decode(), "payloadType": pt,
               "signatures": [{"sig": base64.b64encode(other).decode()}] * N}
        with Counted() as c:
            self.assertEqual(D.verify_envelope(json.dumps(env).encode(), [pem])["code"], "signature")
        self.assertEqual(c.n, 1)


@unittest.skipUnless(HAVE_CRYPTO, "needs cryptography")
class DsseBound(unittest.TestCase):
    def env(self, n):
        import cryptovalid_dsse as D
        sk = Ed25519PrivateKey.generate()
        pem = sk.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)
        payload = json.dumps({"_type": D.STATEMENT_TYPE, "subject": [{"digest": {"sha256": "00" * 32}}],
                              "predicateType": "x"}).encode()
        pt = "application/vnd.in-toto+json"
        good = sk.sign(D.pae(pt, payload))
        sigs = [{"sig": base64.b64encode(bytes(64)).decode()}] * (n - 1) + [{"sig": base64.b64encode(good).decode()}]
        return D, json.dumps({"payload": base64.b64encode(payload).decode(), "payloadType": pt, "signatures": sigs}), pem

    def test_at_the_bound(self):
        D, env, pem = self.env(getattr(__import__("cryptovalid_dsse"), "MAX_SIGNATURES", 100))
        self.assertEqual(D.verify_envelope(env, [pem])["code"], "ok")

    def test_over_the_bound(self):
        D, env, pem = self.env(101)
        r = D.verify_envelope(env, [pem])
        self.assertEqual(r["code"], "envelope", r)
        self.assertIn("more than 100 signatures (101)", r["detail"])


class Same(unittest.TestCase):
    """the kept answers are the core's, for every key and signature tried, before and after the cache is emptied"""
    def test_same_answers(self):
        keys = [bytes(32), b"\x01" + bytes(31), bytearray(b"\x01" + bytes(31)), b"\xec" + b"\xff" * 30 + b"\x7f", 5, None,
                b"", b"x" * 33, [1] * 32, "00" * 32] + [os.urandom(32) for _ in range(20)]
        if HAVE_CRYPTO:
            keys += [Ed25519PrivateKey.generate().public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
                     for _ in range(5)]
        sigs = [bytes(64), os.urandom(64), b"", b"\x01" + bytes(63), bytearray(64), None]
        for _ in range(2):
            for k in keys:
                for s in sigs:
                    self.assertEqual(E.strict_problem(k, s), C.strict_problem(k, s), (k, s))
                    self.assertEqual(E.strict_problem(k, s, {}), C.strict_problem(k, s, {}), (k, s))

                def ans(f):
                    try:
                        return f(k)
                    except Exception as e:  # noqa: BLE001 - the same exception type from both
                        return type(e)
                self.assertEqual(ans(E.key_problem), ans(C.key_problem), k)

    def test_kept_answers_emptied_between_two_steps(self):
        """another thread that empties the kept answers between the lookup and the read of the core's strict_problem:
        the answer is the core's, not a KeyError (seen with two threads, one giving new keys; red before the correction)"""
        if not hasattr(E, "KEYS_KEPT"):
            self.skipTest("0.33.0 keeps nothing")

        class Emptied(dict):   # what the first thread sees when the second one empties the dict after its lookup
            def __contains__(self, k):
                found = dict.__contains__(self, k)
                self.clear()
                return found
        k, s = b"\x01" + bytes(31), bytes(64)
        for key in (k, bytearray(k)):
            with mock.patch.object(E, "_KEYS", Emptied()):
                for _ in range(3):
                    self.assertEqual(E.strict_problem(key, s), C.strict_problem(key, s))
                    self.assertEqual(E.key_problem(key), C.key_problem(key))

    def test_bound_of_kept_keys(self):
        if not hasattr(E, "KEYS_KEPT"):
            self.skipTest("0.33.0 keeps nothing")
        self.assertEqual(E.KEYS_KEPT, 4096)   # the number the CHANGELOG of 0.33.1 gives
        with mock.patch.object(E, "KEYS_KEPT", 3):
            E._KEYS.clear()
            for _ in range(10):
                E.key_problem(os.urandom(32))
                self.assertLessEqual(len(E._KEYS), 3)
        E._KEYS.clear()   # a key of another length is never kept: its answer needs no work, and it could be large
        for k in (b"x" * 33, bytearray(b"x" * 1000), b"x" * 31):
            E.key_problem(k)
            E.strict_problem(k, bytes(64))
        self.assertEqual(E._KEYS, {})


if __name__ == "__main__":
    unittest.main()

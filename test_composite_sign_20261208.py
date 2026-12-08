# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""Signing of id-MLDSA65-ECDSA-P384-SHA512 (SPEC v0.18 §34, RFC 10073 §3.2, §4.2): the key of Appendix E is read and
written back byte for byte, its public key is the vector's, signatures verify; any other private key is refused."""
import base64
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cryptovalid_composite as CC  # noqa: E402
import test_composite_mldsa_20261123 as T  # noqa: E402

try:
    from cryptography.hazmat.primitives import serialization as S
    HAVE = True
except ImportError:                                     # the job without the optional dependency
    HAVE = False
if os.environ.get("CV_REQUIRE_CRYPTO") == "1" and not HAVE:   # the job with cryptography must not pass on skips
    raise SystemExit("CV_REQUIRE_CRYPTO=1 but `cryptography` is missing: the cases that need it would be skipped")


def vector():
    d = T.rfc_vectors()["rfc10073.txt"]
    v = [x for x in d["tests"] if x["tcId"] == CC.SIGN_ALG]
    assert len(v) == 1, len(v)
    b = base64.b64decode
    return b(v[0]["sk"]), b(v[0]["pk"]), b(d["m"]), b(d["ctx"])


@unittest.skipUnless(HAVE, "cryptography is not installed")
class Sign(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sk, cls.pk, cls.m, cls.ctx = vector()

    def test_the_key_of_appendix_e(self):
        self.assertEqual(len(self.sk), CC.COMPOSITE_SK_LEN)
        self.assertEqual(CC.public_key_p384(self.sk), self.pk)
        _, e = CC._keys_p384(self.sk)
        self.assertEqual(CC.private_key_bytes_p384(self.sk[:32], e), self.sk)

    def test_signatures_verify_with_and_without_ctx(self):
        for ctx in (b"", self.ctx, b"\x00" * 255):
            s = CC.sign_p384(self.sk, self.m, ctx)
            self.assertTrue(CC.verify(CC.SIGN_ALG, self.pk, self.m, s, ctx)["ok"])
            self.assertFalse(CC.verify(CC.SIGN_ALG, self.pk, self.m + b"x", s, ctx)["ok"])
            self.assertFalse(CC.verify(CC.SIGN_ALG, self.pk, self.m, s, ctx + b"x")["ok"])
        with self.assertRaises(ValueError):
            CC.sign_p384(self.sk, self.m, b"\x00" * 256)

    def test_a_new_key_is_fresh_and_works(self):
        a, b = CC.generate_p384(), CC.generate_p384()
        self.assertNotEqual(a[:32], b[:32])
        self.assertNotEqual(a[32:], b[32:])
        self.assertTrue(CC.verify(CC.SIGN_ALG, CC.public_key_p384(a), b"m", CC.sign_p384(a, b"m"))["ok"])

    def test_any_other_private_key_is_refused(self):
        sk = self.sk
        bad = {
            "empty": b"", "short": sk[:-1], "long": sk + b"\x00", "str": sk.hex(),
            "with publicKey": sk[:32] + CC._keys_p384(sk)[1].private_bytes(   # RFC 5915 with publicKey, as pyca writes it
                S.Encoding.DER, S.PrivateFormat.TraditionalOpenSSL, S.NoEncryption()),
            "P-256 OID": sk[:-7] + bytes.fromhex("06082a8648ce3d030107")[:7],
            "d = 0": sk[:39] + b"\x00" * 48 + sk[-9:],
            "d = n": sk[:39] + bytes.fromhex(
                "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973")
            + sk[-9:],
        }
        for name, k in bad.items():
            with self.subTest(name), self.assertRaises(ValueError):
                CC.sign_p384(k, b"m")
        rnd = random.Random(20261208)                    # every single byte of the ECDSA half's framing, changed
        frame = list(range(32, 39)) + list(range(87, 96))
        for i in frame:
            k = bytearray(sk)
            k[i] = (k[i] + 1 + rnd.randrange(255)) % 256
            with self.subTest(byte=i), self.assertRaises(ValueError):
                CC.sign_p384(bytes(k), b"m")


@unittest.skipIf(HAVE, "cryptography is installed")
class WithoutBackend(unittest.TestCase):
    def test_no_signature_without_cryptography(self):
        with self.assertRaises(RuntimeError):
            CC.sign_p384(b"\x00" * CC.COMPOSITE_SK_LEN, b"m")


if __name__ == "__main__":
    unittest.main()

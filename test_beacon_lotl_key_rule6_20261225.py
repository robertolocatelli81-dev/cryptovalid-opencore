#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""0.33.1, SPEC v0.22 §19 rule 3 step 4 and §22 rule 6: the pinned beacon certificate and the signing certificate of a
trusted list are judged by rule 6 of omega-nucleo-comune (`path_key_problem`, the copy in cvo_nucleo/) on the day of
the check (`at` of verify_list_signature; the UTC day of now for check_pulses).
Up to 0.33.0 both took an RSA key whose modulus is a prime (2^3217 - 1: anyone computes d = e^-1 mod (n - 1)) and a
list or pulse signed with that d (measured on 2026-12-25). Positive control: on 3e238a6 (v0.33.0) the tests
`test_prime_modulus_refused`, `test_e3_refused`, `test_rsa2048_from_2029` of both classes and `test_day_is_utc` are red; the controls
(an RSA-2048 key today, RSA-3072 in 2029) are green there and here."""
import copy
import hashlib
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False
if os.environ.get("CV_REQUIRE_CRYPTO") == "1" and not HAVE_CRYPTO:
    raise SystemExit("CV_REQUIRE_CRYPTO=1 but `cryptography` is missing: the cases that need it would be skipped")

N, E = 2 ** 3217 - 1, 65537   # a prime: anyone has the private exponent
INFO = {"sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
        "sha512": bytes.fromhex("3051300d060960864801650304020305000440")}


class PrimeKey:
    """the private side of (N, E) that anyone computes, PKCS#1 v1.5 by hand (cryptography does not load it)"""
    d = pow(E, -1, N - 1)

    def public_key(self):
        return rsa.RSAPublicNumbers(E, N).public_key()

    def sign(self, m, _pad, h):
        t = INFO[h.name] + hashlib.new(h.name, m).digest()
        k = (N.bit_length() + 7) // 8
        em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
        return pow(int.from_bytes(em, "big"), self.d, N).to_bytes(k, "big")


def cert(pub, nb, na, cn):
    """a certificate for `pub`; its own signature is by another key (neither reader checks it: the pin is the trust)"""
    other = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    return (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(pub).serial_number(7)
            .not_valid_before(nb).not_valid_after(na).sign(other, hashes.SHA256()))


class _Day2029(datetime):
    @classmethod
    def now(cls, tz=None):
        return datetime(2029, 1, 1, 0, 0, 1, tzinfo=timezone.utc)


class _Day2026(datetime):   # "today" is a fixed day: the test does not change its answer on 2029-01-01
    @classmethod
    def now(cls, tz=None):
        return datetime(2026, 12, 25, 12, tzinfo=timezone.utc)


@unittest.skipUnless(HAVE_CRYPTO, "needs cryptography")
class Beacon(unittest.TestCase):
    def run_with(self, key):
        import test_beacon_20261116 as TB
        o = TB.OwnBeacon.__new__(TB.OwnBeacon)
        o.key = key
        c = cert(key.public_key(), datetime(2026, 1, 1, tzinfo=timezone.utc), datetime(2027, 12, 31, tzinfo=timezone.utc),
                 "test beacon")
        o.der, o.pem = c.public_bytes(serialization.Encoding.DER), c.public_bytes(serialization.Encoding.PEM)
        o.cid = hashlib.sha512(o.der).hexdigest()
        with mock.patch.object(TB, "_OWN", o):
            q, p, _ = TB.resigned_pair()
        beacon = {"source": "nist-beacon/2.0", "chain_index": p["chainIndex"], "pulse_index": p["pulseIndex"],
                  "output_value": p["outputValue"]}
        return TB.B, beacon, p, q, o.pem

    def assert_refused(self, key, why, day2029=False):
        B, beacon, p, q, pem = self.run_with(key)
        with mock.patch.object(B, "datetime", _Day2029 if day2029 else _Day2026):
            with self.assertRaises(B.Invalid) as cm:
                B.check_pulses(beacon, p, q, [pem])
        self.assertEqual(cm.exception.reason, "certificate_key_not_supported")
        self.assertIn(why, str(cm.exception))

    def assert_accepted(self, key, day2029=False):
        B, beacon, p, q, pem = self.run_with(key)
        with mock.patch.object(B, "datetime", _Day2029 if day2029 else _Day2026):
            self.assertEqual(B.check_pulses(beacon, p, q, [pem])["pulse_index"], p["pulseIndex"])
        p2 = copy.deepcopy(p)   # the bench can fail: one changed hex digit of the signature
        p2["signatureValue"] = ("0" if p2["signatureValue"][0] != "0" else "1") + p2["signatureValue"][1:]
        with self.assertRaises(B.Invalid):
            B.check_pulses(beacon, p2, q, [pem])

    def test_prime_modulus_refused(self):
        self.assert_refused(PrimeKey(), "modulus_not_composite")

    def test_e3_refused(self):
        self.assert_refused(rsa.generate_private_key(3, 2048), "its key is not admitted")

    def test_rsa2048_from_2029(self):
        k = rsa.generate_private_key(65537, 2048)
        self.assert_accepted(k)
        self.assert_refused(k, "its key is not admitted", day2029=True)

    def test_rsa3072_in_2029(self):
        self.assert_accepted(rsa.generate_private_key(65537, 3072), day2029=True)

    def test_day_is_utc(self):
        """one second into 2029 in UTC on a machine at UTC-1, whose local day is still 2028-12-31: refused"""
        class Local(datetime):
            @classmethod
            def now(cls, tz=None):
                t = datetime(2029, 1, 1, 0, 0, 1, tzinfo=timezone.utc)
                return t.astimezone(tz) if tz is not None else t.astimezone(timezone(timedelta(hours=-1))).replace(tzinfo=None)
        B, beacon, p, q, pem = self.run_with(rsa.generate_private_key(65537, 2048))
        with mock.patch.object(B, "datetime", Local):
            with self.assertRaises(B.Invalid) as cm:
                B.check_pulses(beacon, p, q, [pem])
        self.assertEqual(cm.exception.reason, "certificate_key_not_supported")
        self.assertIn("its key is not admitted", str(cm.exception))


@unittest.skipUnless(HAVE_CRYPTO, "needs cryptography")
class Lotl(unittest.TestCase):
    XML = (b'<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#"><SchemeInformation><TSLSequenceNumber>1'
           b'</TSLSequenceNumber></SchemeInformation></TrustServiceStatusList>')
    NOW = datetime(2026, 12, 25, 12, tzinfo=timezone.utc)
    LATER = datetime(2029, 1, 1, 0, 0, 1, tzinfo=timezone.utc)

    def signed(self, key):
        import test_lotl as TL
        c = cert(key.public_key(), self.NOW - timedelta(days=1), self.LATER + timedelta(days=30), "list signer")
        der = c.public_bytes(serialization.Encoding.DER)
        return TL.L, TL.sign_list(self.XML, key, der, alg="rsa-sha256"), {hashlib.sha256(der).hexdigest()}

    def assert_refused(self, key, why, at=NOW):
        L, xml, fp = self.signed(key)
        with self.assertRaises(ValueError) as cm:
            L.verify_list_signature(xml, fp, at=at)
        self.assertTrue(str(cm.exception).startswith("xmldsig_key_refused: "), str(cm.exception))
        self.assertIn(why, str(cm.exception))

    def assert_accepted(self, key, at=NOW):
        L, xml, fp = self.signed(key)
        self.assertEqual(L.verify_list_signature(xml, fp, at=at)["sequence_number"], 1)
        i = xml.index(b"<ds:SignatureValue>") + 20   # the bench can fail: one changed character of the signature
        bad = xml[:i] + (b"A" if xml[i:i + 1] != b"A" else b"B") + xml[i + 1:]
        with self.assertRaises(ValueError):
            L.verify_list_signature(bad, fp, at=at)

    def test_prime_modulus_refused(self):
        self.assert_refused(PrimeKey(), "modulus_not_composite")

    def test_e3_refused(self):
        self.assert_refused(rsa.generate_private_key(3, 2048), "its key is not admitted")

    def test_rsa2048_from_2029(self):
        k = rsa.generate_private_key(65537, 2048)
        self.assert_accepted(k)
        self.assert_accepted(k, at=self.LATER - timedelta(seconds=2))   # 2028-12-31 in UTC
        self.assert_refused(k, "its key is not admitted", at=self.LATER)

    def test_day_is_utc(self):
        """at 2029-01-01T00:00:01Z given as 2028-12-31 23:00:01 at UTC-1 is the 2029 day: refused"""
        k = rsa.generate_private_key(65537, 2048)
        self.assert_refused(k, "its key is not admitted", at=self.LATER.astimezone(timezone(timedelta(hours=-1))))

    def test_rsa3072_in_2029(self):
        self.assert_accepted(rsa.generate_private_key(65537, 3072), at=self.LATER)


if __name__ == "__main__":
    unittest.main()

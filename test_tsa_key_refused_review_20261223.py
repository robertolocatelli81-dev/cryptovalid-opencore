#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""0.33.0, SPEC v0.21 §11 step 7, two points of the rule no other test held (review of 2026-12-23):
- the day of the check is the day in UTC, not the local day (rule 6 changes on 2029-01-01);
- `sha1_signature_legacy` reads the certificates openssl was given: a pinned certificate refused by rule 6 that shares
  the name of the true root, signed with SHA-1, does not make the flag true (until the review the flag read the pins
  as given, and such a certificate, off the path, made it true).
Positive control: with `_check_day` on the local day, or `sha1_signature_legacy` on the pins as given, a test is red."""
import datetime
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
import cryptovalid_tsa as T  # noqa: E402
import test_tsa_key_refused_20261223 as H  # noqa: E402  the builders of the tests of rule 6


class Day(unittest.TestCase):
    def test_the_day_is_utc(self):
        real = datetime.datetime

        class Clock(real):   # 2028-12-31 23:30 UTC; 2029-01-01 00:30 on a clock one hour ahead
            @classmethod
            def now(cls, tz=None):
                utc = real(2028, 12, 31, 23, 30, tzinfo=datetime.timezone.utc)
                return utc if tz is not None else (utc + datetime.timedelta(hours=1)).replace(tzinfo=None)
        with mock.patch("datetime.datetime", Clock):
            self.assertEqual(T._check_day(), "2028-12-31")


@unittest.skipUnless(H.HAVE_CRYPTO and shutil.which("openssl"), "needs openssl and cryptography")
class Sha1Flag(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from cryptography.hazmat.primitives.asymmetric import ec
        cls.td = tempfile.mkdtemp()
        rk = ec.generate_private_key(ec.SECP256R1())
        rp = rk.public_key()
        cls.root = H.cert("root", rp, "root", rk, rp, True)
        tk = ec.generate_private_key(ec.SECP256R1())
        cls.tok = H.ts_token(os.path.join(cls.td, "t"), H.cert("tsa", tk.public_key(), "root", rk, rp, False), tk)
        # named "root" too, issued by another CA, RSA-1024 (weak_key), signed with SHA-1 (by openssl: cryptography signs
        # no SHA-1): off the path openssl builds
        j = lambda n: os.path.join(cls.td, n)  # noqa: E731
        with open(j("req.cnf"), "w", encoding="utf-8", newline="") as f:   # openssl req on Windows has no default file
            f.write("[ req ]\ndistinguished_name = dn\nprompt = no\n[ dn ]\nCN = x\n")
        H._run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", j("o.key"), "-subj", "/CN=other CA",
               "-config", j("req.cnf"), "-days", "2", "-out", j("o.pem"))
        H._run("openssl", "req", "-new", "-newkey", "rsa:1024", "-nodes", "-keyout", j("w.key"), "-subj", "/CN=root",
               "-config", j("req.cnf"), "-out", j("w.csr"))
        H._run("openssl", "x509", "-req", "-in", j("w.csr"), "-CA", j("o.pem"), "-CAkey", j("o.key"), "-set_serial", "7",
               "-days", "2", "-sha1", "-out", j("w.pem"))
        cls.twin = H._der(j("w.pem"))
        assert T._cert_sig_names(cls.twin)[0] is True, "the twin is not signed with SHA-1: the test proves nothing"

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def test_a_refused_twin_does_not_set_the_flag(self):
        alone = T.verify_token(self.tok, H.DIGEST, "sha256", tsa_certs=[H._pem(self.root)])
        self.assertEqual((alone["status"], alone["sha1_signature_legacy"]), ("verified", False), alone)
        both = T.verify_token(self.tok, H.DIGEST, "sha256", tsa_certs=[H._pem(self.root) + H._pem(self.twin)])
        self.assertEqual((both["status"], both["sha1_signature_legacy"]), ("verified", False), both)
        # the control: the walk by names on the pins as given reaches the twin
        signer = next(d for d in T._token_certificates(self.tok) if d != self.root)
        self.assertIs(T.sha1_signature_legacy(signer, H._pem(self.root) + H._pem(self.twin), self.tok), True)


if __name__ == "__main__":
    unittest.main()

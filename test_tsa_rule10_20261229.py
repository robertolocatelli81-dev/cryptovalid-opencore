#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SPEC v0.24 §11 step 7: what a good signature and a good path do not say of a time-stamp token, rule 10 of the common core
(omega-nucleo-comune, README): the form of genTime, a critical extension that is not known, the certificates the token
names. Tokens signed here with the key of a test TSA by `openssl dgst`, in both forms of `sid`; every fault alone and with
each of the others. The bench is that of omega-evidence's tests/test_tsa_rule10_20261229.py, by the same author."""
import base64
import hashlib
import itertools
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cryptovalid_tsa as A  # noqa: E402
from verifier import CheckNotRun  # noqa: E402

EXE = shutil.which("openssl")
DIGEST = hashlib.sha256(b"an evidence pack manifest").digest()
tlv = A._tlv_bytes
SHA256 = tlv(0x30, bytes.fromhex("0609608648016503040201"))
CNF = ("[ req ]\ndistinguished_name = dn\n[ dn ]\n[ ca ]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\n"
       "subjectKeyIdentifier = hash\n[ tsa ]\nextendedKeyUsage = critical,timeStamping\nsubjectKeyIdentifier = hash\n")


def oid(hexed):
    return tlv(0x06, bytes.fromhex(hexed))


def extension(kind, critical=b"\x01\x01\xff"):
    return tlv(0xA1, tlv(0x30, oid(kind) + critical + tlv(0x04, b"\x05\x00")))


@unittest.skipUnless(EXE, "openssl not on PATH")
class Rule10(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.d, True)
        with open(cls.p("c.cnf"), "w", encoding="ascii", newline="\n") as f:
            f.write(CNF)
        cls.der = {}
        for name, cn, kind, by, key in (("root", "root", "ca", None, "root"), ("sub", "sub", "ca", "root", "sub"),
                                        ("twin", "sub", "ca", "root", "sub"), ("tsa", "tsa", "tsa", "sub", "tsa"),
                                        ("root2", "root2", "ca", None, "root2"), ("cross", "root", "ca", "root2", "root"),
                                        ("stranger", "stranger", "ca", "root2", "stranger")):
            if not os.path.exists(cls.p(key + ".key")):
                cls.run_("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", cls.p(key + ".key"))
            cls.run_("req", "-new", "-key", cls.p(key + ".key"), "-subj", "/CN=" + cn, "-config", cls.p("c.cnf"), "-out", cls.p("r.csr"))
            signer = ["-CA", cls.p(by + ".crt"), "-CAkey", cls.p(by + ".key")] if by else ["-signkey", cls.p(key + ".key")]
            cls.run_("x509", "-req", "-in", cls.p("r.csr"), *signer, "-set_serial", str(10 + len(cls.der)), "-days", "2", "-sha256",
                     "-extfile", cls.p("c.cnf"), "-extensions", kind, "-out", cls.p(name + ".crt"))
            with open(cls.p(name + ".crt"), "rb") as f:
                cls.der[name] = base64.b64decode(b"".join(f.read().split(b"-----")[2].split()))
        cls.now = time.strftime("%Y%m%d%H%M%SZ", time.gmtime()).encode()   # after the certificates: they are valid at it

    @classmethod
    def p(cls, name):
        return os.path.join(cls.d, name)

    @staticmethod
    def run_(*a, **k):
        return subprocess.run([EXE, *a], check=True, capture_output=True, timeout=60, **k).stdout

    def token(self, when=None, ext=b"", names=("tsa",), certs=("tsa", "sub"), key_id=False):
        tst = tlv(0x30, b"\x02\x01\x01" + oid("2a0304") + tlv(0x30, SHA256 + tlv(0x04, DIGEST)) + b"\x02\x01\x07"
                  + tlv(0x18, self.now if when is None else when) + ext)
        ids = b"".join(tlv(0x30, tlv(0x04, hashlib.sha256(self.der[n]).digest())) for n in names)
        attrs = b"".join(sorted(tlv(0x30, oid(k) + tlv(0x31, v)) for k, v in (
            ("2a864886f70d010903", oid("2a864886f70d0109100104")), ("2a864886f70d010904", tlv(0x04, hashlib.sha256(tst).digest())),
            ("2a864886f70d010910022f", tlv(0x30, tlv(0x30, ids))))))
        signature = self.run_("dgst", "-sha256", "-sign", self.p("tsa.key"), input=tlv(0x31, attrs))
        tbs = A._der_items(A._der_items(A._der_one(self.der["tsa"], "c", 0x30), "c")[0][1], "tbs")
        sid = (b"\x02\x01\x03" + tlv(0x80, hashlib.sha1(A._der_items(tbs[6][1], "spki")[1][1][1:]).digest()) if key_id else   # nosec B324 - RFC 5280 4.2.1.2 (1)
               b"\x02\x01\x01" + tlv(0x30, tlv(0x30, tbs[3][1]) + tlv(0x02, tbs[1][1])))
        signer = tlv(0x30, sid + SHA256 + tlv(0xA0, attrs) + tlv(0x30, oid("2a8648ce3d040302")) + tlv(0x04, signature))
        sd = tlv(0x30, b"\x02\x01\x03" + tlv(0x31, SHA256) + tlv(0x30, oid("2a864886f70d0109100104") + tlv(0xA0, tlv(0x04, tst)))
                 + tlv(0xA0, b"".join(self.der[c] for c in certs)) + tlv(0x31, signer))
        return tlv(0x30, b"\x30\x03\x02\x01\x00" + tlv(0x30, oid("2a864886f70d010702") + tlv(0xA0, sd)))

    def ask(self, anchors=("root",), **token):
        """(verified, the details) for the two forms of sid: one answer, or the test fails"""
        with open(self.p("roots.pem"), "wb") as f:
            f.write(b"".join(A._pem(self.der[a]) for a in anchors))
        got = [self.verify(self.token(key_id=k, **token)) for k in (False, True)]
        self.assertEqual(got[0]["status"], got[1]["status"], got)
        for r in got:
            self.assertIn(r["reason"], (None,) if r["status"] == "verified" else
                          ("malformed", "tstinfo_unknown_element", "not_issued_by_pinned_tsa"), r)
        return got[0]["status"] == "verified", [r["detail"] for r in got]

    def verify(self, reply):
        return A.verify_token(reply, DIGEST, "sha256", [self.p("roots.pem")])

    QC = "2b06010505070103"   # qcStatements, ETSI EN 319 422 9.1

    def test_good_tokens(self):
        for token in ({}, {"when": self.now[:-1] + b".5Z"}, {"ext": extension("2a0305", b"")}, {"ext": extension(self.QC, b"")},
                      {"ext": extension("2a0305", b"\x01\x01\x00")}, {"ext": extension(self.QC, b"\x01\x01\x00")}):
            with self.subTest(sorted(token)):
                self.assertIs(self.ask(**token)[0], True)

    def test_an_extension_out_of_form_or_critical(self):
        for kind in ("2a0305", self.QC):
            for critical in (b"\x01\x01\xff", b"\x01\x01\x01", b"\x01\x00", b"\x01\x02\xff\xff", b"\x02\x01\xff",
                             b"\x01\x01\x00" * 2):
                with self.subTest(kind=kind, critical=critical):
                    self.assertIs(self.ask(ext=extension(kind, critical))[0], False)
        for member in (b"\x01\x01\x01", b"\x01\x00", b"\x02\x00", b"\x02\x02\x00\x01", b"\x02\x02\xff\xff"):   # ordering, nonce
            with self.subTest(member):
                self.assertIs(self.ask(ext=member)[0], False)
        self.assertIs(self.ask(ext=b"\x01\x01\xff\x02\x02\x00\x80")[0], True)

    def test_each_form_of_the_time(self):
        n = self.now
        for when in (n[:-3] + b"Z", n[:-5] + b"Z", n[:-1], n[:-1] + b"+0000", n[:-1] + b"+0100", n[:-1] + b",5Z", n[:-1] + b".Z",
                     n[:-1] + b".50Z", n[:4] + b"1301000000Z", n[:8] + b"240000Z", n[:-3] + b"60Z", n[:-1] + b"z", n + b" ", b"", b"now"):
            with self.subTest(when):
                self.assertIs(self.ask(when=when)[0], False)

    def test_the_certificates_named(self):
        both = ("tsa", "sub", "twin")
        for names, certs, anchors, want in (
                (("sub",), ("tsa", "sub"), ("root",), True), (("sub", "root"), ("tsa", "sub"), ("root",), True),
                (("root", "sub"), ("tsa", "sub", "root"), ("root",), True), (("sub",), both, ("root",), True),
                (("twin",), both, ("root",), True), (("sub", "twin"), both, ("root",), False),
                (("sub", "cross"), ("tsa", "sub", "cross"), ("root", "root2"), True),
                (("sub", "cross"), ("tsa", "sub", "cross"), ("root",), False),
                (("stranger",), ("tsa", "sub", "stranger"), ("root",), False), (("root",), ("tsa", "sub"), ("root",), False),
                (("sub", "stranger"), ("tsa", "sub"), ("root",), False),
                (("sub", "stranger"), ("tsa", "sub", "stranger"), ("root", "root2"), False)):
            for order in itertools.permutations(certs):   # openssl's answer can depend on it
                with self.subTest(names, certs=order, anchors=anchors):
                    self.assertIs(self.ask(names=("tsa",) + names, certs=order, anchors=anchors)[0], want)

    def test_each_fault_and_every_pair(self):
        faults = {"genTime": {"when": self.now[:-3] + b"Z"}, "critical extension": {"ext": extension("2a0305")},
                  "names": {"names": ("tsa", "sub", "stranger")}}
        for n in (1, 2, 3):
            for some in itertools.combinations(faults, n):
                with self.subTest(some):
                    ok, why = self.ask(**{k: v for f in some for k, v in faults[f].items()})
                    self.assertIs(ok, False)
                    if some == ("critical extension",):
                        self.assertEqual(set(why), {"critical extension 1.2.3.5 not understood"})

    def test_a_pin_with_openssl_trust_settings_stays_a_refusal(self):
        """a TRUSTED CERTIFICATE block that rejects time-stamping refuses the token: the core, asked after openssl, takes no
        file with such a block"""
        reply = self.token()
        with open(self.p("roots.pem"), "wb") as f:
            f.write(A._pem(self.der["root2"]) + self.run_("x509", "-in", self.p("root.crt"), "-trustout", "-addreject", "timeStamping"))
        self.assertIs(self.verify(reply)["status"] == "verified", False)
        with open(self.p("roots.pem"), "wb") as f:   # the control: the same certificate without the setting
            f.write(A._pem(self.der["root2"]) + A._pem(self.der["root"]))
        self.assertIs(self.verify(reply)["status"] == "verified", True)

    def test_a_core_without_an_answer_is_a_check_not_run(self):
        """for a token refused so far the core is asked: no answer from it is not a refusal"""
        with open(self.p("roots.pem"), "wb") as f:
            f.write(A._pem(self.der["root2"]))
        self.assertIs(self.verify(self.token())["status"] == "verified", False)
        with mock.patch.object(A._core, "token_check", return_value=lambda *a: ("not_established", "not_run")):
            with self.assertRaises(CheckNotRun):
                self.verify(self.token())


if __name__ == "__main__":
    unittest.main()

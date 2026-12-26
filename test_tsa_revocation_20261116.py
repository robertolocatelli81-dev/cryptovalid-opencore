#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SPEC v0.10 §11 step 8 (16/11/2026): the TSA certificate's revocation, checked against CRLs the caller pins.

Reported by Athena's review of 16/11/2026 (bench/payment_window, measure M6): `cryptovalid_tsa.verify_token` answered
`verified` for a token issued after its TSA certificate was revoked for key compromise; `openssl ts -verify -crl_check`
with the CRL refused it. Here a CA, a TSA and its CRL are made with openssl on this machine (`openssl ca -revoke`,
`openssl ca -gencrl`), the tokens with `openssl ts -reply`.

Positive control: without `crls` (the code of 0.25.1) the token issued after the revocation is `verified`
(`test_positive_control_without_crls`); with them it is refused. The rule: keyCompromise, cACompromise, aACompromise
make every token of the certificate invalid, and so does a revocation without a reason code (RFC 3161 §4 item 1) or with a
reason outside RFC 3161's list; unspecified, affiliationChanged, superseded and cessationOfOperation leave valid a token
whose genTime is before the revocation date; certificateHold and removeFromCRL decide nothing. A CRL with an extension
this check does not process (a delta CRL, an issuing distribution point: RFC 5280 §5.2, §6.3.3) is not used."""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
import cryptovalid_tsa as T  # noqa: E402
import evidence_pack as EP  # noqa: E402
from test_platforms_20261124 import cnf_path  # noqa: E402

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False
if os.environ.get("CV_REQUIRE_CRYPTO") == "1" and not HAVE_CRYPTO:
    raise RuntimeError("CV_REQUIRE_CRYPTO=1 and cryptography is not importable")
NEEDS = unittest.skipUnless(HAVE_CRYPTO and shutil.which("openssl"), "needs openssl and cryptography")
DIGEST = hashlib.sha256(b"a payment ledger head").digest()


def _run(*cmd, cwd=None):
    subprocess.run(cmd, check=True, capture_output=True, cwd=cwd)


class Lab:
    """a CA with an index (openssl ca), a TSA certificate it issued, tokens and CRLs, all made by openssl"""
    key_ids = "subjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid\n"   # OpenSSL 4.1 no longer adds them by itself

    def __init__(self, td, name="lab"):
        self.d = os.path.join(td, name)
        os.makedirs(self.d)
        j = self.j
        c = lambda n: cnf_path(j(n))   # noqa: E731
        with open(j("ca.cnf"), "w", encoding="utf-8", newline="") as f:
            f.write(f"[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndatabase = {c('index.txt')}\n"
                    f"crlnumber = {c('crlnumber')}\ncertificate = {c('ca.crt')}\nprivate_key = {c('ca.key')}\n"
                    "default_md = sha256\ndefault_crl_days = 1\n[ v3_tsa ]\nextendedKeyUsage = critical,timeStamping\n"
                    "basicConstraints = CA:FALSE\n" + self.key_ids)
        with open(j("tsa.cnf"), "w", encoding="utf-8", newline="") as f:
            f.write(f"[ tsa ]\ndefault_tsa = t1\n[ t1 ]\nserial = {c('serial')}\ncrypto_device = builtin\n"
                    f"signer_cert = {c('tsa.crt')}\ncerts = {c('ca.crt')}\nsigner_key = {c('tsa.key')}\n"
                    "signer_digest = sha256\ndefault_policy = 1.2.3.4.1\ndigests = sha256\naccuracy = secs:1\n"
                    "ordering = yes\ntsa_name = no\ness_cert_id_chain = no\ness_cert_id_alg = sha256\n")
        open(j("index.txt"), "w", encoding="utf-8", newline="").close()
        for n in ("crlnumber", "serial"):
            with open(j(n), "w", encoding="utf-8", newline="") as f:
                f.write("01\n")
        _run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
             "-keyout", j("ca.key"), "-out", j("ca.crt"), "-subj", f"/CN={name}-ca", "-days", "2")
        _run("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", j("tsa.key"),
             "-out", j("tsa.csr"), "-subj", f"/CN={name}-tsa")
        _run("openssl", "x509", "-req", "-in", j("tsa.csr"), "-CA", j("ca.crt"), "-CAkey", j("ca.key"), "-CAcreateserial",
             "-out", j("tsa.crt"), "-days", "2", "-extfile", j("ca.cnf"), "-extensions", "v3_tsa")

    def j(self, n):
        return os.path.join(self.d, n)

    statement = False   # SPEC v0.10 §11: True = the token re-signed with the qualified statement (Regulation (EU) 2025/1929)

    def token(self, digest=None):
        _run("openssl", "ts", "-query", "-digest", (digest or DIGEST).hex(), "-sha256", "-cert", "-out", self.j("q.tsq"))
        _run("openssl", "ts", "-reply", "-queryfile", self.j("q.tsq"), "-config", self.j("tsa.cnf"), "-section", "t1",
             "-out", self.j("r.tsr"))
        with open(self.j("r.tsr"), "rb") as f:
            tok = f.read()
        if self.statement:
            from test_tsa_qualified_statement_20261117 import resign_with_extensions, statement_ext
            tok = resign_with_extensions(tok, [statement_ext()], self.j("tsa.crt"), self.j("tsa.key"), self.j("ca.crt"), self.d)
        return tok

    def revoke(self, reason=None):
        _run("openssl", "ca", "-config", self.j("ca.cnf"), "-revoke", self.j("tsa.crt"),
             *(["-crl_reason", reason] if reason else []))

    def crl(self, der=False):
        _run("openssl", "ca", "-config", self.j("ca.cnf"), "-gencrl", "-out", self.j("crl.pem"))
        if der:
            _run("openssl", "crl", "-in", self.j("crl.pem"), "-outform", "DER", "-out", self.j("crl.der"))
            return self.j("crl.der")
        return self.j("crl.pem")

    def openssl_crl_check(self, tok):
        p = self.j("t.tsr")
        with open(p, "wb") as f:
            f.write(tok)
        with open(self.j("ca.crt"), "rb") as f, open(self.j("crl.pem"), "rb") as g, open(self.j("ca+crl.pem"), "wb") as h:
            h.write(f.read() + g.read())   # openssl ts has no -CRLfile: the CRL goes into the CAfile
        r = subprocess.run(["openssl", "ts", "-verify", "-in", p, "-digest", DIGEST.hex(), "-CAfile", self.j("ca+crl.pem"),
                            "-untrusted", self.j("tsa.crt"), "-crl_check"], capture_output=True)
        return r.returncode == 0


def tick():
    time.sleep(1.2)   # a CRL's revocation date has one-second resolution, a token's genTime too


class LabWithoutAuthorityKeyId(Lab):
    key_ids = "subjectKeyIdentifier = hash\nauthorityKeyIdentifier = none\n"   # the certificate names its issuer, not its key


def resign(tok, lab, td):      # the same token with its signer named by subjectKeyIdentifier (the other branch of step 7)
    from test_tsa_qualified_statement_20261117 import resign_with_extensions
    return resign_with_extensions(tok, [], lab.j("tsa.crt"), lab.j("tsa.key"), lab.j("ca.crt"), td, True)


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class PinsOfOneName(unittest.TestCase):
    """0.32.0: the order of the pinned certificates decides nothing, also when two CAs have one name and the TSA
    certificate does not say whose key signed it (until 0.31.0 openssl tried the first one only)"""

    def test_every_order_gives_one_verdict(self):
        from itertools import permutations
        with tempfile.TemporaryDirectory() as td:
            for cls in (Lab, LabWithoutAuthorityKeyId):
                labs = [cls(tempfile.mkdtemp(dir=td), "one-name") for _ in range(3)]
                tok = labs[0].token()
                by_key_id = resign(tok, labs[0], td)
                for t in (tok, by_key_id):
                    for pins in permutations(labs):
                        v = T.verify_token(t, DIGEST, "sha256", [x.j("ca.crt") for x in pins])
                        self.assertEqual((v["status"], v["reason"]), ("verified", None), (cls.__name__, [labs.index(x) for x in pins], v))
                    for pins in permutations(labs[1:]):      # the CA that signed is not among them
                        v = T.verify_token(t, DIGEST, "sha256", [x.j("ca.crt") for x in pins])
                        self.assertEqual((v["status"], v["reason"]), ("invalid", "not_issued_by_pinned_tsa"), (cls.__name__, v))

    def test_names_at_two_levels_and_a_pin_named_as_a_certificate_of_the_token(self):
        """the TSA certificate under an intermediate under a root, no authorityKeyIdentifier anywhere, the intermediate in
        the token: two roots and two intermediates of one name each, pinned in every order; then a pinned certificate
        with the intermediate's name and another key, which openssl takes before the one of the token"""
        from itertools import permutations

        def root(td):
            d = tempfile.mkdtemp(dir=td)
            _run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout",
                 os.path.join(d, "r.key"), "-out", os.path.join(d, "r.crt"), "-subj", "/CN=one-root", "-days", "2",
                 "-addext", "basicConstraints=critical,CA:TRUE")
            return d

        def under(lab, r):      # the lab's CA, with its name and key, as a certificate the root issued
            with open(lab.j("i.ext"), "w", encoding="utf-8", newline="") as f:
                f.write("basicConstraints=critical,CA:TRUE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=none\n")
            _run("openssl", "x509", "-in", lab.j("ca.crt"), "-CA", os.path.join(r, "r.crt"), "-CAkey", os.path.join(r, "r.key"),
                 "-set_serial", "77", "-days", "2", "-out", lab.j("i.crt"), "-extfile", lab.j("i.ext"))
            os.replace(lab.j("i.crt"), lab.j("ca.crt"))
        with tempfile.TemporaryDirectory() as td:
            a, x = (LabWithoutAuthorityKeyId(tempfile.mkdtemp(dir=td), "one-name") for _ in range(2))
            ra, rx = root(td), root(td)
            self_issued_x = x.j("x.crt")
            shutil.copy(x.j("ca.crt"), self_issued_x)
            under(a, ra)
            under(x, rx)
            tok = a.token()                                           # carries a's intermediate
            roots, inter = [os.path.join(r, "r.crt") for r in (ra, rx)], [a.j("ca.crt"), x.j("ca.crt")]
            by_key_id = resign(tok, a, td)
            for t in (tok, by_key_id):
                for pins, want in ((roots + inter, "verified"), (roots, "verified"), ([roots[0], self_issued_x], "verified"),
                                   ([roots[0], x.j("ca.crt")], "verified"), (roots + [x.j("ca.crt")], "verified"),
                                   ([roots[1], x.j("ca.crt"), self_issued_x], "invalid")):      # no chain to a pinned certificate
                    seen = set()
                    for order in permutations(pins):
                        v = T.verify_token(t, DIGEST, "sha256", list(order))
                        seen.add((v["status"], v["reason"], v["detail"] if len(pins) == 3 and want == "invalid" else None))
                    self.assertEqual({s[:2] for s in seen}, {(want, None if want == "verified" else "not_issued_by_pinned_tsa")}, pins)
                    self.assertEqual(len(seen), 1, seen)      # and one detail: the one of the pins as given

    def test_a_certificate_the_pins_reject_stays_rejected(self):
        """a TRUSTED CERTIFICATE block with -addreject, or a block openssl cannot load, beside two certificates: no pin is
        tried alone. Positive control, measured on 668484d: verified"""
        with tempfile.TemporaryDirectory() as td:
            a, x = (Lab(tempfile.mkdtemp(dir=td), n) for n in ("one", "other"))
            _run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout",
                 a.j("r.key"), "-out", a.j("r.crt"), "-subj", "/CN=root", "-days", "2", "-addext", "basicConstraints=critical,CA:TRUE")
            with open(a.j("i.ext"), "w", encoding="utf-8", newline="") as f:
                f.write("basicConstraints=critical,CA:TRUE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=none\n")
            _run("openssl", "x509", "-in", a.j("ca.crt"), "-CA", a.j("r.crt"), "-CAkey", a.j("r.key"), "-set_serial", "77",
                 "-days", "2", "-out", a.j("i.crt"), "-extfile", a.j("i.ext"))
            os.replace(a.j("i.crt"), a.j("ca.crt"))                  # the CA of the TSA is an intermediate, in the token
            _run("openssl", "x509", "-in", a.j("ca.crt"), "-addreject", "anyExtendedKeyUsage", "-trustout", "-out", a.j("no.crt"))
            pem = []
            for p in (a.j("r.crt"), x.j("ca.crt"), a.j("no.crt")):
                with open(p, "rb") as f:
                    pem.append(f.read())
            root, other, no = pem
            broken = b"-----BEGIN X509 CRL-----\n!!!!\n-----END X509 CRL-----\n"
            tok = a.token()
            for t in (tok, resign(tok, a, td)):
                for pins, want in ((root + other, "verified"), (no + root + other, "invalid"), (root + other + no, "invalid"),
                                   (root + other + broken, "invalid"),
                                   # shaped as a certificate and not one for openssl; a BEGIN line openssl does not see.
                                   # Measured on 0.31.0: invalid; on 9499978: verified
                                   (root + other + b"-----BEGIN CERTIFICATE-----\nMAcwADAAAwEA\n-----END CERTIFICATE-----\n", "invalid"),
                                   (b"# " + root + other, "invalid")):
                    self.assertEqual(T.verify_token(t, DIGEST, "sha256", [pins])["status"], want)

    def test_openssl_1_1_1_or_libressl_gives_no_verdict(self):
        """`ts -verify` of an openssl that does not know an option: no verdict (README: OpenSSL 3 is needed). Until 0.31.0
        `invalid` with LibreSSL, and with OpenSSL 1.1.1w a verdict of its own chain building"""
        from unittest import mock
        from verifier import CheckNotRun
        real = subprocess.run
        with tempfile.TemporaryDirectory() as td:
            a = Lab(td, "one")
            tok = a.token()
            self.assertEqual(T.verify_token(tok, DIGEST, "sha256", [a.j("ca.crt")])["status"], "verified")     # control
            for err in (b"ts: Unrecognized flag propquery\n", b"unknown option '-propquery'\n"):
                def old(argv, **k):
                    if "-propquery" in argv:
                        return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=err)
                    return real(argv, **k)
                with mock.patch.object(subprocess, "run", old), self.assertRaises(CheckNotRun):
                    T.verify_token(tok, DIGEST, "sha256", [a.j("ca.crt")])

    def test_the_signer_certificate_only_among_the_pins(self):
        """the token carries a certificate with the CA's name that is no CA, and not the signer certificate; pinned: the
        TSA certificate, the CA, and another CA of that name. Each pin alone needs the signer certificate beside it"""
        from itertools import permutations
        import test_tsa_signer_key_id_20261116 as K
        with tempfile.TemporaryDirectory() as td:
            a, x = (LabWithoutAuthorityKeyId(tempfile.mkdtemp(dir=td), "one-name") for _ in range(2))
            shutil.copy(a.j("ca.crt"), a.j("good.crt"))
            _run("openssl", "req", "-x509", "-new", "-key", a.j("ca.key"), "-subj", "/CN=one-name-ca", "-days", "2",
                 "-out", a.j("ca.crt"), "-addext", "basicConstraints=critical,CA:FALSE")
            with open(a.j("tsa.crt"), "rb") as f:
                signer = T._first_pem_der(f.read())
            tree = K.tree(T._token_of(a.token()))
            certs = next(n for n in tree[1][1][1][0][1] if n[0] == 0xA0)
            certs[1][:] = [c for c in certs[1] if K.enc(c) != signer]
            tok = K.enc(tree)
            self.assertEqual(len(T._token_certificates(tok)), 1)
            v = T.verify_token(tok, DIGEST, "sha256", [a.j("tsa.crt")])      # the leaf does not end the chain (step 7)
            self.assertEqual((v["status"], v["reason"]), ("invalid", "not_issued_by_pinned_tsa"), v)
            for pins in permutations([a.j("tsa.crt"), x.j("ca.crt"), a.j("good.crt")]):
                v = T.verify_token(tok, DIGEST, "sha256", list(pins))
                self.assertEqual((v["status"], v["reason"]), ("verified", None), (pins, v))


@NEEDS
class Revocation(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.td)

    def check(self, lab, tok, crls=None):
        return T.verify_token(tok, DIGEST, "sha256", [lab.j("ca.crt")], crls)

    def test_positive_control_without_crls(self):
        lab = Lab(self.td)
        lab.revoke("keyCompromise")
        tick()
        tok = lab.token()
        crl = lab.crl()
        v = self.check(lab, tok)
        self.assertEqual(v["status"], "verified")           # the defect Athena measured: revocation not seen
        self.assertNotIn("revocation", v)                    # and the outcome is the one of 0.25.1
        self.assertFalse(lab.openssl_crl_check(tok))         # openssl with the CRL refuses it
        v = self.check(lab, tok, [crl])
        self.assertEqual((v["status"], v["reason"], v["counts_as_timestamp"]), ("invalid", "tsa_certificate_revoked", False))

    def test_defect_of_0_25_1_through_public_behaviour(self):
        """the real positive control (coordinator, after NEMESIS: not a TypeError): the public answer for a token issued
        after a keyCompromise revocation, with the CRL the caller has, must not be "verified". On 0.25.1 verify_token
        takes no CRL, so the caller can only ask without it, and gets "verified": this test FAILS there by assertion"""
        import inspect
        lab = Lab(self.td)
        lab.revoke("keyCompromise")
        tick()
        tok = lab.token()
        crl = lab.crl()
        kw = {"crls": [crl]} if "crls" in inspect.signature(T.verify_token).parameters else {}
        v = T.verify_token(tok, DIGEST, "sha256", [lab.j("ca.crt")], **kw)
        self.assertNotEqual(v["status"], "verified", "a token signed after its key was revoked is reported as verified")
        self.assertFalse(lab.openssl_crl_check(tok))

    def test_fractional_gen_time_is_equivalent_here(self):
        """NEMESIS t13 (the fraction of genTime ignored in the comparison with the revocation date): equivalent, shown
        three ways. (1) RFC 5280 §5.1.2.4/§4.1.2.5: a CRL's times have whole seconds, so for a whole-second revocation
        date r and a genTime g, g < r iff floor(g) < r. (2) Exhaustive on fractions: below. (3) A token with a fractional
        genTime (openssl clock_precision_digits = 3) against a revocation in the same second: same answer either way"""
        from datetime import datetime, timedelta, timezone
        r = datetime(2026, 11, 16, 13, 0, 0, tzinfo=timezone.utc)
        for sec in (-2, -1, 0, 1):
            for us in range(0, 1000000, 999):
                g = r + timedelta(seconds=sec, microseconds=us)
                self.assertEqual(g < r, g.replace(microsecond=0) < r, g)
        lab = Lab(self.td)
        with open(lab.j("tsa.cnf"), "a", encoding="utf-8", newline="") as f:
            f.write("clock_precision_digits = 3\n")
        tok = lab.token()
        v = self.check(lab, tok)
        self.assertEqual(v["status"], "verified")
        self.assertRegex(v["tst_info"]["gen_time"], r"\.[0-9]{1,3}Z$|:[0-9]{2}Z$")

    def test_not_revoked(self):
        lab = Lab(self.td)
        tok = lab.token()
        for crl in (lab.crl(), lab.crl(der=True)):
            v = self.check(lab, tok, [crl])
            self.assertEqual((v["status"], v["revocation"]["status"]), ("verified", "not_revoked"), v)
        self.assertTrue(lab.openssl_crl_check(tok))

    def test_compromise_reasons_invalidate_every_token(self):
        for reason in ("keyCompromise", "CACompromise", None):   # None: no reason code, RFC 3161 §4 item 1
            lab = Lab(self.td, str(reason))
            before = lab.token()
            tick()
            lab.revoke(reason)
            tick()
            after = lab.token()
            crl = lab.crl()
            for tok in (before, after):
                v = self.check(lab, tok, [crl])
                self.assertEqual((v["status"], v["reason"]), ("invalid", "tsa_certificate_revoked"), (reason, v))
                self.assertEqual(v["revocation"]["status"], "revoked")

    def test_other_reasons_keep_earlier_tokens(self):
        for reason in ("superseded", "cessationOfOperation", "affiliationChanged", "unspecified"):
            lab = Lab(self.td, str(reason))
            before = lab.token()
            tick()
            lab.revoke(reason)
            tick()
            after = lab.token()
            crl = lab.crl()
            v = self.check(lab, before, [crl])
            self.assertEqual((v["status"], v["revocation"]["status"]), ("verified", "revoked_after_gen_time"), (reason, v))
            v = self.check(lab, after, [crl])
            self.assertEqual((v["status"], v["reason"]), ("invalid", "tsa_certificate_revoked"), (reason, v))

    def test_certificate_hold_is_unknown(self):
        lab = Lab(self.td)
        tok = lab.token()
        tick()
        lab.revoke("certificateHold")
        v = self.check(lab, tok, [lab.crl()])
        self.assertEqual((v["status"], v["reason"], v["revocation"]["status"]), ("invalid", "tsa_revocation_unknown", "unknown"))

    def _crl(self, lab, *, issuer_key=None, ext=None, reason=None, when=None, last=None, entry_ext=None):
        """a CRL of the lab's CA built with cryptography (openssl ca cannot write these reasons and extensions)"""
        import datetime
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        with open(lab.j("ca.crt"), "rb") as f:
            ca = x509.load_pem_x509_certificate(f.read())
        with open(issuer_key or lab.j("ca.key"), "rb") as f:
            key = serialization.load_pem_private_key(f.read(), None)
        with open(lab.j("tsa.crt"), "rb") as f:
            tsa = x509.load_pem_x509_certificate(f.read())
        now = datetime.datetime.now(datetime.timezone.utc)
        b = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(last or now)
             .next_update(now + datetime.timedelta(days=1)))
        if ext is not None:
            b = b.add_extension(ext, critical=True)
        if when is not None:
            e = x509.RevokedCertificateBuilder().serial_number(tsa.serial_number).revocation_date(when)
            if reason is not None:
                e = e.add_extension(x509.CRLReason(reason), critical=False)
            if entry_ext is not None:
                e = e.add_extension(entry_ext, critical=True)
            b = b.add_revoked_certificate(e.build())
        return b.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    def test_reasons_outside_rfc3161_and_aa_compromise(self):
        import datetime
        from cryptography import x509
        lab = Lab(self.td)
        tok = lab.token()
        past = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)   # revoked AFTER the token
        for reason in (x509.ReasonFlags.aa_compromise, x509.ReasonFlags.privilege_withdrawn):
            v = self.check(lab, tok, [self._crl(lab, reason=reason, when=past)])
            self.assertEqual((v["status"], v["reason"], v["revocation"]["status"]),
                             ("invalid", "tsa_certificate_revoked", "revoked"), reason)
        v = self.check(lab, tok, [self._crl(lab, reason=x509.ReasonFlags.superseded, when=past)])
        self.assertEqual((v["status"], v["revocation"]["status"]), ("verified", "revoked_after_gen_time"))

    def test_revocation_date_equal_to_gen_time(self):
        import datetime
        from cryptography import x509
        lab = Lab(self.td)
        tok = lab.token()
        gt = T.verify_token(tok, DIGEST, "sha256", [lab.j("ca.crt")])["tst_info"]["gen_time"]
        at = datetime.datetime.strptime(gt[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
        self.assertNotIn(".", gt)                                    # openssl ts with accuracy secs:1 writes whole seconds
        v = self.check(lab, tok, [self._crl(lab, reason=x509.ReasonFlags.superseded, when=at)])
        self.assertEqual((v["status"], v["reason"]), ("invalid", "tsa_certificate_revoked"))   # "at or after it"
        v = self.check(lab, tok, [self._crl(lab, reason=x509.ReasonFlags.superseded, when=at + datetime.timedelta(seconds=1))])
        self.assertEqual((v["status"], v["revocation"]["status"]), ("verified", "revoked_after_gen_time"))

    def test_crl_scope_not_processed_is_unknown(self):
        from cryptography import x509
        lab = Lab(self.td)
        tok = lab.token()
        v = self.check(lab, tok, [self._crl(lab)])
        self.assertEqual((v["status"], v["revocation"]["status"]), ("verified", "not_revoked"))   # control
        for ext in (x509.DeltaCRLIndicator(1),
                    x509.IssuingDistributionPoint(None, None, False, True, None, False, False),
                    x509.IssuingDistributionPoint(None, None, False, False,
                                                  frozenset({x509.ReasonFlags.superseded}), False, False)):
            v = self.check(lab, tok, [self._crl(lab, ext=ext)])
            self.assertEqual((v["status"], v["reason"]), ("invalid", "tsa_revocation_unknown"), ext)

    def test_latest_this_update_and_issuer_name_with_its_own_key(self):
        import datetime
        lab, other = Lab(self.td, "a"), Lab(self.td, "b")
        tok = lab.token()
        old = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        v = self.check(lab, tok, [self._crl(lab, last=old), self._crl(lab)])
        self.assertEqual(v["revocation"]["status"], "not_revoked")
        self.assertNotEqual(v["revocation"]["crl_this_update"], "2026-01-01T00:00:00Z")   # the latest is reported
        v = self.check(lab, tok, [self._crl(lab, last=old)])           # every pinned CRL issued before genTime
        self.assertEqual((v["status"], v["reason"], v["revocation"]["status"]),
                         ("invalid", "tsa_revocation_unknown", "unknown"))
        forged = self._crl(lab, issuer_key=other.j("ca.key"))           # issuer name of lab's CA, signed by other's CA
        v = T.verify_token(tok, DIGEST, "sha256", [lab.j("ca.crt"), other.j("ca.crt")], [forged])
        self.assertEqual((v["status"], v["reason"]), ("invalid", "tsa_revocation_unknown"))

    def test_the_crl_of_another_pinned_ca_of_the_same_name_does_not_answer(self):
        for cls in (Lab, LabWithoutAuthorityKeyId):
            a, b = (cls(tempfile.mkdtemp(dir=self.td), "one-name") for _ in range(2))
            tok, other = a.token(), b.crl()
            tick()
            a.revoke("keyCompromise")
            for pins in ([a, b], [b, a]):
                certs = [x.j("ca.crt") for x in pins]
                v = T.verify_token(tok, DIGEST, "sha256", certs, [other])
                self.assertEqual((v["status"], v["reason"]), ("invalid", "tsa_revocation_unknown"), cls.__name__)
                with open(other, "rb") as f, open(a.crl(), "rb") as g:
                    v = T.verify_token(tok, DIGEST, "sha256", certs, [f.read(), g.read()])
                self.assertEqual((v["status"], v["reason"]), ("invalid", "tsa_certificate_revoked"), cls.__name__)

    def test_the_crl_of_a_ca_that_signed_with_sha1_still_applies(self):
        """cryptography's verify_directly_issued_by refuses SHA-1; step 7 takes such a certificate (sha1_signature_legacy).
        A DSA CA: since 0.33.0 its key is `weak_key` (rule 6 of the common core), the token refused before the CRL"""
        import warnings
        caught = warnings.catch_warnings()
        caught.__enter__()
        self.addCleanup(caught.__exit__, None, None, None)
        warnings.filterwarnings("ignore", "DSA is deprecated")      # cryptography 51
        _run("openssl", "dsaparam", "-out", os.path.join(self.td, "dsa.pem"), "2048")
        for alg in (["ec", "-pkeyopt", "ec_paramgen_curve:P-256"], ["rsa:3072"], ["dsa:" + os.path.join(self.td, "dsa.pem")]):
            a, b = (Lab(tempfile.mkdtemp(dir=self.td), "one-name") for _ in range(2))
            _run("openssl", "req", "-x509", "-newkey", *alg, "-nodes", "-keyout", a.j("ca.key"), "-out", a.j("ca.crt"),
                 "-subj", "/CN=one-name-ca", "-days", "2")
            _run("openssl", "x509", "-req", "-in", a.j("tsa.csr"), "-CA", a.j("ca.crt"), "-CAkey", a.j("ca.key"), "-sha1",
                 "-set_serial", "7", "-out", a.j("tsa.crt"), "-days", "2", "-extfile", a.j("ca.cnf"), "-extensions", "v3_tsa")
            tok, pins = a.token(), [b.j("ca.crt"), a.j("ca.crt")]
            if alg[0].startswith("dsa"):      # cryptography 51 says it will remove DSA: without it the CRL cannot apply
                from cryptography import x509
                with open(a.j("ca.crt"), "rb") as f:
                    try:
                        x509.load_pem_x509_certificate(f.read()).public_key()
                    except Exception:
                        continue
            tick()
            v = T.verify_token(tok, DIGEST, "sha256", pins, [a.crl()])
            if alg[0].startswith("dsa"):   # 0.33.0 (SPEC v0.21 §11 step 7): DSA is not in the sizes of rule 6, weak_key
                self.assertEqual((v["status"], v["reason"], v["detail"], v["sha1_signature_legacy"]),
                                 ("invalid", "not_issued_by_pinned_tsa", T.WEAK_NOTE % T._check_day(), None), v)
                continue
            self.assertEqual((v["status"], v["sha1_signature_legacy"], v["revocation"]["status"]),
                             ("verified", True, "not_revoked"), (alg[0], v))
            v = T.verify_token(tok, DIGEST, "sha256", pins, [b.crl()])
            self.assertEqual((v["status"], v["reason"]), ("invalid", "tsa_revocation_unknown"), alg[0])
            a.revoke("keyCompromise")
            v = T.verify_token(tok, DIGEST, "sha256", pins, [a.crl()])
            self.assertEqual((v["status"], v["reason"]), ("invalid", "tsa_certificate_revoked"), alg[0])

    def test_pinned_certificates_of_the_name_with_keys_of_other_kinds(self):
        """beside the CA, pinned certificates with its name and a key that cannot have signed (X25519, Ed25519, RSA,
        P-521): the CRL of the CA still applies, whatever signed the TSA certificate, and nothing is raised"""
        import datetime
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519
        name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "one-name-ca")])
        now, by, others = datetime.datetime.now(datetime.timezone.utc), ec.generate_private_key(ec.SECP256R1()), []
        for n, key in enumerate((x25519.X25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate(),
                                 rsa.generate_private_key(65537, 3072),
                                 ec.generate_private_key(ec.SECP521R1()))):
            c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                 .serial_number(1000 + n).not_valid_before(now - datetime.timedelta(days=1))
                 .not_valid_after(now + datetime.timedelta(days=2))
                 .add_extension(x509.BasicConstraints(True, None), True).sign(by, hashes.SHA256()))
            others.append(os.path.join(self.td, f"other{n}.pem"))
            with open(others[-1], "wb") as f:
                f.write(c.public_bytes(serialization.Encoding.PEM))
        for alg, md in ((["ec", "-pkeyopt", "ec_paramgen_curve:P-256"], "-sha1"), (["rsa:3072"], "-sha1"),
                        (["ed25519"], None), (["rsa:3072"], "-sha256"), (["rsa:3072"], "-sha512-256")):
            a = Lab(tempfile.mkdtemp(dir=self.td), "one-name")
            _run("openssl", "req", "-x509", "-newkey", *alg, "-nodes", "-keyout", a.j("ca.key"), "-out", a.j("ca.crt"),
                 "-subj", "/CN=one-name-ca", "-days", "2")
            _run("openssl", "x509", "-req", "-in", a.j("tsa.csr"), "-CA", a.j("ca.crt"), "-CAkey", a.j("ca.key"),
                 *([md] if md else []), "-set_serial", "7", "-out", a.j("tsa.crt"), "-days", "2", "-extfile", a.j("ca.cnf"),
                 "-extensions", "v3_tsa")
            tok, crl = a.token(), a.crl()
            for pins in (others + [a.j("ca.crt")], [a.j("ca.crt")] + others):
                v = T.verify_token(tok, DIGEST, "sha256", pins, [crl])
                if md == "-sha512-256":   # a digest cryptography does not name: refused at step 7 (OpenSSL 3.0) or unknown here
                    self.assertIn(v["reason"], ("not_issued_by_pinned_tsa", "tsa_revocation_unknown"), v)
                else:
                    self.assertEqual((v["status"], v["revocation"]["status"]), ("verified", "not_revoked"), (alg[0], md, v))

    def test_crl_path_that_is_a_fifo(self):
        """a pinned CRL path that is a FIFO is a ValueError at once, never a read that blocks (stat before open)"""
        from test_platforms_20261124 import fifo as make_fifo   # Windows: a named pipe
        fifo = make_fifo(self, os.path.join(self.td, "crl.fifo"))
        code = ("import sys; sys.path.insert(0, %r); import cryptovalid_tsa as T\n"
                "try:\n    T._load_crls([%r])\nexcept ValueError as e:\n    print('ValueError', e)" % (ROOT, fifo))
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertIn("is not a regular file", r.stdout, r.stderr)

    def test_remove_from_crl_is_unknown(self):
        lab = Lab(self.td)
        tok = lab.token()
        tick()
        lab.revoke("removeFromCRL")
        v = self.check(lab, tok, [lab.crl()])
        self.assertEqual((v["status"], v["reason"], v["revocation"]["status"]), ("invalid", "tsa_revocation_unknown", "unknown"))

    def test_revocation_unknown(self):
        lab, other = Lab(self.td, "a"), Lab(self.td, "b")
        tok = lab.token()
        v = self.check(lab, tok, [other.crl()])                      # a CRL of another CA
        self.assertEqual((v["status"], v["reason"]), ("invalid", "tsa_revocation_unknown"))
        crl = lab.crl(der=True)
        with open(crl, "rb") as f:
            b = bytearray(f.read())
        b[-3] ^= 0x01                                                # its signature broken
        v = self.check(lab, tok, [bytes(b)])
        self.assertEqual((v["status"], v["reason"]), ("invalid", "tsa_revocation_unknown"))
        with open(lab.crl(), "rb") as f:
            good = f.read()                                          # the CRL before the revocation, kept as bytes
        lab.revoke("superseded")
        tick()
        later = lab.token()
        v = self.check(lab, later, [good, lab.crl()])                # two CRLs that disagree
        self.assertEqual((v["status"], v["reason"]), ("invalid", "tsa_revocation_unknown"))
        v = T.verify_token(tok, DIGEST, "sha256", [lab.j("ca.crt"), other.j("ca.crt")], [other.crl()])
        self.assertEqual((v["status"], v["reason"]), ("invalid", "tsa_revocation_unknown"))      # the other CA pinned too: still not the issuer

    def test_signer_not_readable_here(self):
        """the token's certificates field in BER (a certificate with a length in long form), which openssl reads and the
        DER reader of this module does not: the signer certificate is not found for step 8, so revocation is unknown,
        never assumed absent. The CMS signature does not cover the certificates field; until 0.32.0 the token verified,
        since 0.33.0 rule 6 of the common core does not read it and step 7 refuses it."""
        lab = Lab(self.td)
        tok = T._token_of(lab.token())

        def tlv(tag, v, extra=0):
            n = len(v)
            k = (n.bit_length() + 7) // 8 + extra
            ln = bytes([n]) if n < 0x80 and not extra else bytes([0x80 | k]) + n.to_bytes(k, "big")
            return bytes([tag]) + ln + v
        ci = T._der_items(T._der_one(tok, "ci", 0x30), "ci")
        sd = T._der_items(T._der_one(ci[1][1], "sd", 0x30), "sd")
        items = []
        for tag, val in sd:
            if tag == 0xA0:
                val = b"".join(tlv(t, v, extra=1) for t, v in T._der_items(val, "certs"))
            items.append(tlv(tag, val))
        ber = tlv(0x30, tlv(ci[0][0], ci[0][1]) + tlv(0xA0, tlv(0x30, b"".join(items))))
        self.assertEqual(T._token_certificates(ber), [])                   # not read here
        # 0.33.0 (SPEC v0.21 §11 step 7): nor by rule 6 of the common core (token_with_admitted_certificates reads the
        # token as DER), so the token is refused at step 7, with the TSA certificate pinned too: never `not_revoked`.
        # Until 0.32.0 `verified`, and with the CRL `tsa_revocation_unknown` (the TSA certificate pinned: `not_revoked`)
        for pins in ([lab.j("ca.crt")], [lab.j("ca.crt"), lab.j("tsa.crt")]):
            for crls in (None, [lab.crl()]):
                v = T.verify_token(ber, DIGEST, "sha256", pins, crls)
                self.assertEqual((v["status"], v["reason"], v["detail"]), ("invalid", "not_issued_by_pinned_tsa",
                                 "a certificate given (of the token or pinned) is refused by rule 6 of the common core: "
                                 "not_read"), (pins, crls))
        self.assertEqual(self.check(lab, tok, [lab.crl()])["revocation"]["status"], "not_revoked")   # control: as DER

    def test_caller_errors(self):
        lab = Lab(self.td)
        tok = lab.token()
        with open(lab.j("ca.crt"), "rb") as f:
            cert = f.read()
        with open(lab.crl(), "rb") as f:
            crl_bytes = f.read()
        for bad in ([], [b""], [cert], [b"not a crl"], lab.crl(), crl_bytes, {lab.crl()}, [lab.j("absent")], [self.td], [1]):
            with self.assertRaises(ValueError, msg=repr(bad)[:40]):
                self.check(lab, tok, bad)
        with open(lab.crl(), "rb") as f:
            pem = f.read()
        with self.assertRaises(ValueError):
            self.check(lab, tok, [pem + pem])                        # two blocks in one item
        with self.assertRaises(ValueError):
            T.verify_token(tok, DIGEST, "sha256", None, [lab.crl()])   # a CRL needs pinned certificates

    def test_steps_before_are_unchanged(self):
        lab = Lab(self.td)
        tok = lab.token()
        crl = lab.crl()
        v = T.verify_token(tok, hashlib.sha256(b"other").digest(), "sha256", [lab.j("ca.crt")], [crl])
        self.assertEqual((v["status"], v["reason"]), ("invalid", "imprint_mismatch"))
        other = Lab(self.td, "other")
        v = T.verify_token(tok, DIGEST, "sha256", [other.j("ca.crt")], [other.crl()])
        self.assertEqual((v["status"], v["reason"]), ("invalid", "not_issued_by_pinned_tsa"))
        self.assertNotIn("revocation", v)

    def test_pack_with_crls(self):
        import contextlib
        import io
        lab = Lab(self.td)
        pack = os.path.join(self.td, "pack")
        with contextlib.redirect_stdout(io.StringIO()):
            EP.build_pack([os.path.join(ROOT, "examples", "sample_ledger.jsonl")], pack, subject="revocation")
        with open(os.path.join(pack, "MANIFEST.json"), encoding="utf-8") as f:
            m = json.load(f)
        tok = lab.token(bytes.fromhex(m["manifest_digest_sha256"]))
        m["rfc3161_timestamp"] = {"anchored": True, "tsa": "local", "tsr_b64": base64.b64encode(tok).decode()}
        with open(os.path.join(pack, "MANIFEST.json"), "w", encoding="utf-8", newline="") as f:
            json.dump(m, f)
        pins = [lab.j("ca.crt")]
        r0 = EP.verify_pack(pack, tsa_certs=pins)
        self.assertNotIn("revocation", r0["rfc3161"]["tsa_check"])                 # without CRLs: as in 0.25.1
        r = EP.verify_pack(pack, tsa_certs=pins, tsa_crls=[lab.crl()])
        self.assertEqual((r["valid"], r["states"]["time_anchor"]["state"], r["rfc3161"]["tsa_check"]["revocation"]["status"]),
                         (True, "verified", "not_revoked"))
        tick()
        lab.revoke("keyCompromise")
        r = EP.verify_pack(pack, tsa_certs=pins, tsa_crls=[lab.crl()])
        self.assertEqual((r["valid"], r["states"]["time_anchor"]["state"], r["states"]["time_anchor"]["reasons"]),
                         (False, "contradicted", ["token_invalid"]))
        with self.assertRaises(ValueError):
            EP.verify_pack(pack, tsa_crls=[lab.crl()])


if __name__ == "__main__":
    unittest.main()

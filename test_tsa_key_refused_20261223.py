#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""0.33.0, SPEC v0.21 §11 steps 7 and 8: a certificate whose key is one anyone signs under (rule 6 of omega-nucleo-comune
0.9.1 since 0.33.1, the copy in cvo_nucleo/) is never given to openssl, and a CRL is never read under one.

Under the Ed25519 key 01||0^31 the signature 01||0^63 verifies on every message, under the Ed448 key (1, 0) the signature
R = (1, 0), S = 0 does, and under an RSA modulus n that is a prime anyone computes d = e^-1 mod (n - 1). Until this
version a pinned root, an intermediate the token carries, and the issuer of a CRL with such a key were taken
(`openssl ts -verify`, `verify_directly_issued_by`, `is_signature_valid`; OpenSSL 3.0.22, cryptography 50.0.1).

The rule (SPEC v0.21 §11 step 7): openssl is given first only the certificates whose key the core admits, of the token
and of the pins; when that check is refused and something was left out, the reasons decide, as a closed list:
`weak_key` (a key outside the list of sizes on the day of the check) leads to the check on the files as given, and a
token that passes only there is refused with WEAK_NOTE (ETSI EN 319 102-1 V1.4.1 5.2.8.4.1, INDETERMINATE /
CRYPTO_CONSTRAINTS_FAILURE_NO_POE); any other reason (`eddsa_point`, `rsa_key`, `not_read`, the pins' "not a file of
certificates alone", one a later core adds) is the answer. A certificate refused off the path changes nothing.

Positive control: on cce8606 (the core 0.8.0, not called by cryptovalid_tsa) the forged chains are `verified` and the
forged CRL is read as the CA's (`not_revoked`); the chains off the path are `verified` there and here, and fail on the
proposal that checked every certificate given before the check; the paths through a key of `weak_key` (class WeakKeys)
are `verified` on the first wording of 0.33.0, which ran the second run and kept its outcome."""
import base64
import datetime
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
import cryptovalid_tsa as T  # noqa: E402
from test_platforms_20261124 import cnf_path  # noqa: E402

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False
if os.environ.get("CV_REQUIRE_CRYPTO") == "1" and not HAVE_CRYPTO:
    raise RuntimeError("CV_REQUIRE_CRYPTO=1 and cryptography is not importable")
NEEDS = unittest.skipUnless(HAVE_CRYPTO and shutil.which("openssl"), "needs openssl and cryptography")
DIGEST = hashlib.sha256(b"a payment ledger head").digest()
ID_KEY, ID_SIG = bytes([1]) + bytes(31), bytes([1]) + bytes(63)   # the neutral point; R the neutral point, S = 0
POINTS = {"ED25519": (ID_KEY, ID_SIG),
          "ED448": ((1 << 455).to_bytes(57, "little"), (1 << 455).to_bytes(57, "little") + bytes(57))}
REFUSED = ("invalid", "not_issued_by_pinned_tsa")
TODAY = lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")  # noqa: E731
NOTE = "a certificate given (of the token or pinned) is refused by rule 6 of the common core: "


def _run(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True).stdout


def _der(path):
    with open(path, "rb") as f:
        return base64.b64decode(b"".join(x for x in f.read().splitlines() if not x.startswith(b"-")))


def _pem(der):
    return b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"


def _status(r):
    return r["status"], r.get("reason")


def _tlv(tag, v):
    n = len(v)
    return bytes([tag]) + (bytes([n]) if n < 0x80 else bytes([0x80 | (n.bit_length() + 7) // 8])
                           + n.to_bytes((n.bit_length() + 7) // 8, "big")) + v


def _items(v):
    """the elements (tag, value) of a DER value"""
    out, i = [], 0
    while i < len(v):
        k = v[i + 1] & 0x7F if v[i + 1] & 0x80 else 0
        n = int.from_bytes(v[i + 2:i + 2 + k], "big") if k else v[i + 1]
        out.append((v[i], v[i + 2 + k:i + 2 + k + n]))
        i += 2 + k + n
    return out


def _join(items):
    return b"".join(_tlv(t, v) for t, v in items)


def _signed_data(resp):
    """(status, the SignedData's elements) of a TimeStampResp"""
    top = _items(_items(resp)[0][1])
    ci = _items(top[1][1])
    return top[0], _items(_items(ci[1][1])[0][1])


def _resp(status, sd):
    oid = _tlv(0x06, bytes.fromhex("2a864886f70d010702"))   # id-signedData
    return _tlv(0x30, _tlv(*status) + _tlv(0x30, oid + _tlv(0xA0, _tlv(0x30, _join(sd)))))


def with_certs(resp, ders):
    """`resp` with `ders` added to its token's certificates (a field under no signature: RFC 5652 5.1)"""
    status, sd = _signed_data(resp)
    i = next(k for k, (t, _) in enumerate(sd) if t == 0xA0)
    sd[i] = (0xA0, sd[i][1] + b"".join(ders))
    return _resp(status, sd)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def cert(cn, pub, issuer_cn, issuer_key, issuer_pub, ca, serial=None):
    """a certificate; `issuer_key` None: "signed" 01||0^63 by one without a key, the signature anyone makes under the
    Ed25519 key 01||0^31"""
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(issuer_cn)).public_key(pub)
         .serial_number(serial or x509.random_serial_number())   # never one issuer and serial for two certificates
         .not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=2))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=not ca, content_commitment=False, key_encipherment=False,
                                      data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                                      encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_pub), critical=False))
    if not ca:
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
    if issuer_key is None:
        return b.sign(ed25519.Ed25519PrivateKey.generate(), None).public_bytes(serialization.Encoding.DER)[:-64] + ID_SIG
    algo = None if isinstance(issuer_key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    return b.sign(issuer_key, algo).public_bytes(serialization.Encoding.DER)


def ts_token(d, leaf_der, key, extra=()):
    """a real TimeStampResp of `key`, naming `leaf_der` as its signer, with `extra` in its certificates"""
    os.makedirs(d, exist_ok=True)
    j = lambda n: os.path.join(d, n)  # noqa: E731
    with open(j("leaf.pem"), "wb") as f:
        f.write(_pem(leaf_der))
    with open(j("leaf.key"), "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(j("extra.pem"), "wb") as f:
        f.write(b"".join(_pem(x) for x in extra))
    with open(j("ts.cnf"), "w", encoding="utf-8", newline="") as f:
        f.write(f"[ tsa ]\ndefault_tsa = t1\n[ t1 ]\nserial = {cnf_path(j('serial'))}\ncrypto_device = builtin\n"
                f"signer_cert = {cnf_path(j('leaf.pem'))}\n"   # classe-ok: C50 cnf_path escapes the backslash
                f"signer_key = {cnf_path(j('leaf.key'))}\n"   # classe-ok: C50 cnf_path escapes the backslash
                + (f"certs = {cnf_path(j('extra.pem'))}\n" if extra else "")   # classe-ok: C50 cnf_path escapes the backslash
                + "signer_digest = sha256\ndefault_policy = 1.2.3.4.1\ndigests = sha256\naccuracy = secs:1\n"
                "ess_cert_id_alg = sha256\n")
    with open(j("serial"), "w", encoding="utf-8", newline="") as f:
        f.write("01\n")
    _run("openssl", "ts", "-query", "-digest", DIGEST.hex(), "-sha256", "-cert", "-out", j("q.tsq"))
    _run("openssl", "ts", "-reply", "-queryfile", j("q.tsq"), "-config", j("ts.cnf"), "-section", "t1", "-out", j("r.tsr"))
    with open(j("r.tsr"), "rb") as f:
        return f.read()


@NEEDS
class Places(unittest.TestCase):
    """the key 01||0^31 at each place of the path: the pinned root, an intermediate the token carries, the TSA
    certificate itself; and the certificates refused off the path, which change nothing"""

    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.mkdtemp()
        j = lambda n: os.path.join(cls.td, n)  # noqa: E731
        cls.root_k = ec.generate_private_key(ec.SECP256R1())
        rp = cls.root_k.public_key()
        cls.root = cert("root", rp, "root", cls.root_k, rp, True)
        cls.tsa_k = ec.generate_private_key(ec.SECP256R1())
        cls.leaf = cert("tsa", cls.tsa_k.public_key(), "root", cls.root_k, rp, False)
        cls.tok = ts_token(j("real"), cls.leaf, cls.tsa_k)
        idk = ed25519.Ed25519PublicKey.from_public_bytes(ID_KEY)
        cls.forged_root = cert("forged root", idk, "forged root", None, idk, True)
        forged_leaf = cert("tsa", cls.tsa_k.public_key(), "forged root", None, idk, False)
        cls.tok_root = ts_token(j("root"), forged_leaf, cls.tsa_k)
        cls.inter = cert("inter", idk, "root", cls.root_k, rp, True)   # issued by the true root to a key of small order
        cls.tok_inter = ts_token(j("inter"), cert("tsa", cls.tsa_k.public_key(), "inter", None, idk, False), cls.tsa_k,
                                 [cls.inter])
        cls.weak_k = rsa.generate_private_key(65537, 1024)   # weak_key: RSA under 1900 bits after 2019-10-01
        cls.weak = cert("weak root", cls.weak_k.public_key(), "weak root", cls.weak_k, cls.weak_k.public_key(), True)
        cls.tok_weak = ts_token(j("weak"), cert("tsa", cls.tsa_k.public_key(), "weak root", cls.weak_k,
                                                cls.weak_k.public_key(), False), cls.tsa_k)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _openssl_takes(self, tsr, pins):
        """the control of a forgery: `openssl ts -verify` alone over the files as given"""
        p = os.path.join(self.td, "c")
        os.makedirs(p, exist_ok=True)
        with open(os.path.join(p, "r.tsr"), "wb") as f:
            f.write(tsr)
        with open(os.path.join(p, "pins.pem"), "wb") as f:
            f.write(b"".join(_pem(x) for x in pins))
        r = subprocess.run(["openssl", "ts", "-verify", "-digest", DIGEST.hex(), "-in", os.path.join(p, "r.tsr"),
                            "-CAfile", os.path.join(p, "pins.pem"), "-partial_chain"], capture_output=True)
        return r.returncode == 0 and b"Verification: OK" in r.stdout

    def test_the_real_chain_is_verified(self):
        self.assertEqual(_status(T.verify_token(self.tok, DIGEST, "sha256", [_pem(self.root)])), ("verified", None))

    def test_a_pinned_root_of_small_order(self):
        self.assertTrue(self._openssl_takes(self.tok_root, [self.forged_root]))
        der = bytearray(self.tok_root)   # the control of the control: one bit of the forged leaf's signature changed
        i = der.index(ID_SIG)
        der[i + 1] ^= 1
        self.assertFalse(self._openssl_takes(bytes(der), [self.forged_root]))
        r = T.verify_token(self.tok_root, DIGEST, "sha256", [_pem(self.forged_root)])
        self.assertEqual((_status(r), r["detail"]), (REFUSED, NOTE + "eddsa_point"), r)

    def test_an_intermediate_of_small_order_in_the_token(self):
        self.assertTrue(self._openssl_takes(self.tok_inter, [self.root]))
        r = T.verify_token(self.tok_inter, DIGEST, "sha256", [_pem(self.root)])
        self.assertEqual((_status(r), r["detail"]), (REFUSED, NOTE + "eddsa_point"), r)
        r = T.verify_token(self.tok_inter, DIGEST, "sha256", [_pem(self.root) + _pem(self.inter)])   # pinned, too
        self.assertEqual((_status(r), r["detail"]), (REFUSED, NOTE + "eddsa_point"), r)

    def test_the_tsa_certificate_of_small_order(self):
        """the TSA certificate issued by the true root to the key 01||0^31, and the token "signed" 01||0^63 by one without
        a key. The SignerInfo is Ed25519 with signed attributes: OpenSSL 3.0.22 refuses this one at step 6 (and its
        `cms -sign` makes none, "invalid digest"), before rule 6 is asked; an openssl that verifies it reaches rule 6,
        which leaves the certificate out of the token. The log says which"""
        idk = ed25519.Ed25519PublicKey.from_public_bytes(ID_KEY)
        leaf = cert("tsa", idk, "root", self.root_k, self.root_k.public_key(), False,
                    x509.load_der_x509_certificate(self.leaf).serial_number)   # the sid names it
        status, sd = _signed_data(self.tok)
        si = _items(_items(sd[-1][1])[0][1])
        si[3] = (0xA0, si[3][1].replace(hashlib.sha256(self.leaf).digest(), hashlib.sha256(leaf).digest()))
        si[4], si[5] = (0x30, _tlv(0x06, bytes.fromhex("2b6570"))), (0x04, ID_SIG)   # id-Ed25519; R neutral, S = 0
        sd[-1] = (0x31, _tlv(0x30, _join(si)))
        sd[3] = (0xA0, _tlv(0x30, _items(leaf)[0][1]))
        forged = _resp(status, sd)
        kept, _pins, left, _of_pins = T._admitted(T.parse_token(forged)["token_der"], _pem(self.root), "2026-12-23")
        self.assertEqual((left, T._token_certificates(kept)), (["eddsa_point"], []))
        r = T.verify_token(forged, DIGEST, "sha256", [_pem(self.root)])
        self.assertIn(_status(r), (("invalid", "signature_invalid"), REFUSED), r)
        if _status(r) == REFUSED:
            self.assertEqual(r["detail"], NOTE + "eddsa_point", r)
        print("\n  openssl takes the TSA certificate of small order alone: %s; verify_token: %s"
              % ("yes" if self._openssl_takes(forged, [self.root]) else "no", _status(r)), file=sys.stderr)

    def test_off_the_path_changes_nothing(self):
        """a root of small order pinned beside the true one, and the same certificate added to the token (a field under
        no signature): the path openssl builds does not hold it, the token stays verified. Measured: on the proposal
        that checked every certificate given before the check, `invalid` both"""
        for tsr, pins in ((self.tok, _pem(self.root) + _pem(self.forged_root)),
                          (self.tok, _pem(self.forged_root) + _pem(self.root)),
                          (with_certs(self.tok, [self.forged_root, self.inter]), _pem(self.root))):
            with self.subTest(pins=pins[-40:], certs=len(T._token_certificates(T.parse_token(tsr)["token_der"]))):
                r = T.verify_token(tsr, DIGEST, "sha256", [pins])
                self.assertEqual(_status(r), ("verified", None), r)

    def test_a_weak_key_takes_the_second_run(self):
        """a root of RSA-1024 pinned: nothing is kept, the check on the files as given passes, so the token was
        established only through a key of `weak_key`, refused with WEAK_NOTE on the day of the check; beside a key of
        small order (off the path) the reasons left out are not all `weak_key`, and that is the answer (rule 6 of the
        core 0.9.0 and 0.9.1)"""
        self.assertTrue(self._openssl_takes(self.tok_weak, [self.weak]))
        calls = []
        real = T._chain
        with mock.patch.object(T, "_chain", lambda *a: calls.append(a[2]) or real(*a)):
            r = T.verify_token(self.tok_weak, DIGEST, "sha256", [_pem(self.weak)])
        self.assertEqual((_status(r), r["detail"], r["sha1_signature_legacy"], calls),
                         (REFUSED, T.WEAK_NOTE % TODAY(), None, [_pem(self.weak)]), r)   # nothing kept: the files given
        r = T.verify_token(self.tok_weak, DIGEST, "sha256", [_pem(self.weak) + _pem(self.forged_root)])
        self.assertEqual((_status(r), r["detail"]), (REFUSED, NOTE + "eddsa_point"), r)

    def test_only_weak_key_leads_to_the_second_run(self):
        """the closed list: with the core's answer replaced, every reason but `weak_key` is the answer, one a later core
        may add too; `weak_key` runs the check again on the files as given"""
        self.assertEqual(T.SECOND_RUN, ("weak_key",))
        pins = _pem(self.root)
        for reason in ("weak_key", "eddsa_point", "rsa_key", "not_read", "not a file of certificates alone",
                       "a_reason_of_a_later_core"):
            with mock.patch.object(T._nucleo, "admitted_certificates", lambda pem, at, reason=reason: (b"", [reason])):
                r = T.verify_token(self.tok, DIGEST, "sha256", [pins])
            self.assertEqual((_status(r), r["detail"]),
                             (REFUSED, T.WEAK_NOTE % TODAY() if reason == "weak_key" else NOTE + reason), (reason, r))
        with mock.patch.object(T._nucleo, "token_with_admitted_certificates", lambda reply, at: None):
            r = T.verify_token(self.tok, DIGEST, "sha256", [pins])   # a token the core does not read
        self.assertEqual((_status(r), r["detail"]), (REFUSED, NOTE + "not_read"), r)

    def test_the_day_is_the_day_of_the_check(self):
        """rule 6 judges the keys on the day of the check, never on the token's genTime (the TSA's word)"""
        days = []
        real = T._nucleo.admitted_certificates
        with mock.patch.object(T._nucleo, "admitted_certificates", lambda pem, at: days.append(at) or real(pem, at=at)):
            T.verify_token(self.tok, DIGEST, "sha256", [_pem(self.root)])
            with mock.patch.object(T, "_check_day", lambda: "2031-01-01"):   # a day that is not the token's genTime
                T.verify_token(self.tok, DIGEST, "sha256", [_pem(self.root)])
        self.assertEqual(days, [TODAY(), "2031-01-01"])


@NEEDS
class WeakKeys(unittest.TestCase):
    """SPEC v0.21 §11 step 7, `weak_key` (rule 6 of omega-nucleo-comune 0.9.0 and 0.9.1, decided on 2026-12-21: refused in every
    work): a path through a key outside the list of sizes on the day of the check is refused with WEAK_NOTE, at each
    place of the path; a weak key off the path changes nothing; the RSA-3072 twin passes on every day"""

    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.mkdtemp()
        cls.p256 = ec.generate_private_key(ec.SECP256R1())   # the TSA key, where the leaf is not the place tested
        cls.rsa1024 = rsa.generate_private_key(65537, 1024)
        cls.rsa2048 = rsa.generate_private_key(65537, 2048)
        cls.rsa3072 = rsa.generate_private_key(65537, 3072)
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def chain(self, root_k, leaf_k=None, inter_k=None):
        """(a TimeStampResp, the root's DER): root -> [inter, carried by the token] -> TSA certificate of `leaf_k`"""
        type(self).n += 1
        leaf_k = leaf_k or self.p256
        rp = root_k.public_key()
        root = cert("root %d" % self.n, rp, "root %d" % self.n, root_k, rp, True)
        up_cn, up_k, extra = "root %d" % self.n, root_k, []
        if inter_k is not None:
            extra = [cert("inter %d" % self.n, inter_k.public_key(), up_cn, root_k, rp, True)]
            up_cn, up_k = "inter %d" % self.n, inter_k
        leaf = cert("tsa", leaf_k.public_key(), up_cn, up_k, up_k.public_key(), False)
        return ts_token(os.path.join(self.td, "t%d" % self.n), leaf, leaf_k, extra), root

    def assertWeak(self, tsr, root, day=None):
        self.assertTrue(Places._openssl_takes(self, tsr, [root]))   # the control: openssl alone takes the path
        r = T.verify_token(tsr, DIGEST, "sha256", [_pem(root)])
        self.assertEqual((_status(r), r["detail"], r["counts_as_timestamp"], r["sha1_signature_legacy"]),
                         (REFUSED, T.WEAK_NOTE % (day or TODAY()), False, None), r)

    def test_rsa_1024_at_each_place(self):
        for place, kw in (("leaf", dict(leaf_k=self.rsa1024)), ("intermediate", dict(inter_k=self.rsa1024)),
                          ("root", {})):
            with self.subTest(place=place):
                self.assertWeak(*self.chain(self.rsa1024 if place == "root" else self.p256, **kw))

    def test_secp256k1_dsa_and_a_small_exponent(self):
        for name, key in (("secp256k1", ec.generate_private_key(ec.SECP256K1())),
                          ("DSA-2048", dsa.generate_private_key(2048)),
                          ("RSA-2048, e = 3", rsa.generate_private_key(3, 2048))):
            with self.subTest(key=name):
                self.assertWeak(*self.chain(key))

    def test_rsa_2048_until_2029(self):
        """RSA of 1900 to 2999 bits is admitted before 2029-01-01 (the core's KEY_SIZES): the day of the check decides"""
        tsr, root = self.chain(self.rsa2048)   # the days set here: on the real day of the check this would expire too
        with mock.patch.object(T, "_check_day", lambda: "2028-12-31"):
            self.assertEqual(_status(T.verify_token(tsr, DIGEST, "sha256", [_pem(root)])), ("verified", None))
        with mock.patch.object(T, "_check_day", lambda: "2029-01-01"):
            self.assertWeak(tsr, root, "2029-01-01")

    def test_the_rsa_3072_twin_passes(self):
        tsr, root = self.chain(self.rsa3072, inter_k=self.rsa3072)
        for day in (TODAY(), "2029-01-01", "2040-01-01"):
            with self.subTest(day=day), mock.patch.object(T, "_check_day", lambda day=day: day):
                self.assertEqual(_status(T.verify_token(tsr, DIGEST, "sha256", [_pem(root)])), ("verified", None))

    def test_a_weak_key_off_the_path_changes_nothing(self):
        tsr, root = self.chain(self.p256)
        weak = cert("weak", self.rsa1024.public_key(), "weak", self.rsa1024, self.rsa1024.public_key(), True)
        for tok, pins in ((tsr, _pem(root) + _pem(weak)), (tsr, _pem(weak) + _pem(root)),
                          (with_certs(tsr, [weak]), _pem(root))):
            with self.subTest(pins=len(pins)):
                self.assertEqual(_status(T.verify_token(tok, DIGEST, "sha256", [pins])), ("verified", None))

    def test_the_refusal_of_the_first_check_stands(self):
        """a weak root pinned that is not the token's: the check on the files as given is refused too, and the outcome
        is not WEAK_NOTE"""
        tsr, _root = self.chain(self.p256)
        weak = cert("weak", self.rsa1024.public_key(), "weak", self.rsa1024, self.rsa1024.public_key(), True)
        r = T.verify_token(tsr, DIGEST, "sha256", [_pem(weak)])
        self.assertEqual((_status(r), r["detail"]), (REFUSED, "rule 6 of the common core left out every pinned certificate"), r)

    def test_sha1_legacy_beside_weak_key(self):
        """rule 6 judges the key, SPEC §11 step 7 "SHA-1, legacy verification" the algorithm of the signature: signed
        with SHA-1 under an admitted key, verified and reported; under RSA-1024, refused whatever the signature"""
        for bits, weak in ((1024, True), (3072, False)):   # cryptography signs no certificate with SHA-1: openssl does
            with self.subTest(bits=bits):
                tsr, root = self.sha1_chain(bits)
                if weak:
                    self.assertWeak(tsr, root)
                else:
                    r = T.verify_token(tsr, DIGEST, "sha256", [_pem(root)])
                    self.assertEqual((_status(r), r["sha1_signature_legacy"]), (("verified", None), True), r)

    def sha1_chain(self, bits):
        """an RSA root of `bits` and the TSA certificate (P-256) it issued, both signed with SHA-1 by openssl"""
        d = os.path.join(self.td, "sha1-%d" % bits)
        os.makedirs(d)
        j = lambda n: os.path.join(d, n)  # noqa: E731
        with open(j("ext.cnf"), "w", encoding="utf-8", newline="") as f:
            f.write("[ ca ]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n"
                    "subjectKeyIdentifier = hash\n[ tsa ]\nbasicConstraints = critical,CA:FALSE\n"
                    "keyUsage = critical,digitalSignature\nextendedKeyUsage = critical,timeStamping\n"
                    "subjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid\n[ req ]\ndistinguished_name = dn\n[ dn ]\n")
        _run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:%d" % bits, "-out", j("ca.key"))
        _run("openssl", "req", "-new", "-x509", "-sha1", "-config", j("ext.cnf"), "-extensions", "ca", "-key", j("ca.key"),
             "-subj", "/CN=sha1 root %d" % bits, "-days", "2", "-out", j("ca.crt"))
        _run("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-config", j("ext.cnf"),
             "-keyout", j("tsa.key"), "-out", j("tsa.csr"), "-subj", "/CN=tsa")
        _run("openssl", "x509", "-req", "-sha1", "-in", j("tsa.csr"), "-CA", j("ca.crt"), "-CAkey", j("ca.key"),
             "-set_serial", "9", "-days", "2", "-extfile", j("ext.cnf"), "-extensions", "tsa", "-out", j("tsa.crt"))
        with open(j("tsa.key"), "rb") as f:
            key = serialization.load_pem_private_key(f.read(), None)
        return ts_token(j("t"), _der(j("tsa.crt")), key), _der(j("ca.crt"))


class Lab:
    """an EdDSA CA and a TSA certificate it issued, made by openssl; then the same CA with its key set to a point of small
    order, and the TSA certificate with the signature anyone makes under that point"""

    def __init__(self, td, alg):
        self.d = os.path.join(td, alg)
        os.makedirs(self.d)
        j = self.j
        with open(j("ext.cnf"), "w", encoding="utf-8", newline="") as f:
            f.write("[ ca ]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n"
                    "[ tsa ]\nbasicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature\n"
                    "extendedKeyUsage = critical,timeStamping\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid\n"
                    "[ req ]\ndistinguished_name = dn\n[ dn ]\n")
        _run("openssl", "genpkey", "-algorithm", alg, "-out", j("ca.key"))
        _run("openssl", "req", "-new", "-x509", "-config", j("ext.cnf"), "-extensions", "ca", "-key", j("ca.key"),
             "-subj", "/CN=pinned " + alg, "-days", "2", "-out", j("ca.crt"))
        _run("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-config", j("ext.cnf"),
             "-keyout", j("tsa.key"), "-out", j("tsa.csr"), "-subj", "/CN=tsa")
        _run("openssl", "x509", "-req", "-in", j("tsa.csr"), "-CA", j("ca.crt"), "-CAkey", j("ca.key"), "-set_serial", "7",
             "-days", "2", "-extfile", j("ext.cnf"), "-extensions", "tsa", "-out", j("tsa.crt"))
        point, sig = POINTS[alg]
        ca, leaf = _der(j("ca.crt")), _der(j("tsa.crt"))
        raw = _run("openssl", "pkey", "-in", j("ca.key"), "-pubout", "-outform", "DER")[-len(point):]
        assert ca.count(raw) == 1
        self.real_ca, self.forged_ca = _pem(ca), _pem(ca.replace(raw, point)[:-len(sig)] + sig)
        with open(j("forged.crt"), "wb") as f:
            f.write(_pem(leaf[:-len(sig)] + sig))
        self.sig = sig

    def j(self, n):
        return os.path.join(self.d, n)

    def token(self, cert):
        """a real token of the TSA's key, naming `cert` (tsa.crt or forged.crt) as its signer"""
        with open(self.j("ts.cnf"), "w", encoding="utf-8", newline="") as f:
            f.write(f"[ tsa ]\ndefault_tsa = t1\n[ t1 ]\nserial = {cnf_path(self.j('serial'))}\ncrypto_device = builtin\n"
                    f"signer_cert = {cnf_path(self.j(cert))}\n"   # classe-ok: C50 cnf_path escapes the backslash
                    f"signer_key = {cnf_path(self.j('tsa.key'))}\n"   # classe-ok: C50 cnf_path escapes the backslash
                    "signer_digest = sha256\ndefault_policy = 1.2.3.4.1\ndigests = sha256\naccuracy = secs:1\n"
                    "ess_cert_id_alg = sha256\n")
        with open(self.j("serial"), "w", encoding="utf-8", newline="") as f:
            f.write("01\n")
        _run("openssl", "ts", "-query", "-digest", DIGEST.hex(), "-sha256", "-cert", "-out", self.j("q.tsq"))
        _run("openssl", "ts", "-reply", "-queryfile", self.j("q.tsq"), "-config", self.j("ts.cnf"), "-section", "t1",
             "-out", self.j("r.tsr"))
        with open(self.j("r.tsr"), "rb") as f:
            return f.read()


def _int(x):
    return _tlv(0x02, x.to_bytes(x.bit_length() // 8 + 1, "big"))


M3217 = 2 ** 3217 - 1   # a prime (Mersenne)


def _rsa_signature(tbs, n, d):
    """sha256WithRSAEncryption of `tbs` with the exponent d mod n (RFC 8017 9.2, EMSA-PKCS1-v1_5), as a BIT STRING"""
    k = (n.bit_length() + 7) // 8
    info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(tbs).digest()
    em = b"\x00\x01" + b"\xff" * (k - 3 - len(info)) + b"\x00" + info
    return _tlv(0x03, b"\x00" + pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big"))


class RsaLab(Lab):
    """an RSA CA of 3072 bits and a TSA certificate it issued, made by openssl; then the same CA with its modulus set to a
    prime, and the TSA certificate signed sha256WithRSAEncryption with the exponent anyone computes from it"""

    def __init__(self, td):
        self.d = os.path.join(td, "RSA")
        os.makedirs(self.d)
        j = self.j
        with open(j("ext.cnf"), "w", encoding="utf-8", newline="") as f:
            f.write("[ ca ]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n"
                    "[ tsa ]\nbasicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature\n"
                    "extendedKeyUsage = critical,timeStamping\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid\n"
                    "[ req ]\ndistinguished_name = dn\n[ dn ]\n")
        _run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", j("ca.key"))
        _run("openssl", "req", "-new", "-x509", "-config", j("ext.cnf"), "-extensions", "ca", "-key", j("ca.key"),
             "-subj", "/CN=pinned RSA", "-days", "2", "-out", j("ca.crt"))
        _run("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-config", j("ext.cnf"),
             "-keyout", j("tsa.key"), "-out", j("tsa.csr"), "-subj", "/CN=tsa")
        _run("openssl", "x509", "-req", "-in", j("tsa.csr"), "-CA", j("ca.crt"), "-CAkey", j("ca.key"), "-set_serial", "7",
             "-days", "2", "-extfile", j("ext.cnf"), "-extensions", "tsa", "-out", j("tsa.crt"))
        ca, leaf = _der(j("ca.crt")), _der(j("tsa.crt"))
        self.real_ca = _pem(ca)
        n, e = M3217, 65537
        self.d_anyone = pow(e, -1, n - 1)
        c = _items(_items(ca)[0][1])
        tbs = _items(c[0][1])
        spki = _items(tbs[6][1])
        tbs[6] = (0x30, _tlv(*spki[0]) + _tlv(0x03, b"\x00" + _tlv(0x30, _int(n) + _int(e))))
        self.forged_ca = _pem(_tlv(0x30, _tlv(0x30, _join(tbs)) + _join(c[1:])))
        tbs = _tlv(*_items(_items(leaf)[0][1])[0])
        alg = _tlv(0x30, _tlv(0x06, bytes.fromhex("2a864886f70d01010b")) + b"\x05\x00")
        with open(j("forged.crt"), "wb") as f:
            f.write(_pem(_tlv(0x30, tbs + alg + _rsa_signature(tbs, n, self.d_anyone))))


@NEEDS
class RsaKey(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.mkdtemp()
        cls.lab = RsaLab(cls.td)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def test_the_real_chain_is_verified(self):
        r = T.verify_token(self.lab.token("tsa.crt"), DIGEST, tsa_certs=[self.lab.real_ca])
        self.assertEqual(r["status"], "verified", r)

    def test_openssl_alone_takes_the_forged_chain(self):
        """the control of the forgery: `openssl verify` passes it; with one bit of the signature changed it does not"""
        lab = self.lab
        with open(lab.j("f.pem"), "wb") as f:
            f.write(lab.forged_ca)
        p = subprocess.run(["openssl", "verify", "-CAfile", lab.j("f.pem"), lab.j("forged.crt")], capture_output=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        der = _der(lab.j("forged.crt"))
        with open(lab.j("bad.crt"), "wb") as f:
            f.write(_pem(der[:-1] + bytes([der[-1] ^ 1])))
        p = subprocess.run(["openssl", "verify", "-CAfile", lab.j("f.pem"), lab.j("bad.crt")], capture_output=True)
        self.assertNotEqual(p.returncode, 0)

    def test_a_pinned_ca_of_prime_modulus_is_refused(self):
        lab = self.lab
        r = T.verify_token(lab.token("forged.crt"), DIGEST, tsa_certs=[lab.forged_ca])
        self.assertEqual((_status(r), r.get("detail")), (REFUSED, NOTE + "rsa_key"), r)
        r = T.verify_token(lab.token("forged.crt"), DIGEST, tsa_certs=[lab.real_ca])   # the forged signature alone
        self.assertEqual(r["status"], "invalid", r)

    def test_a_crl_read_under_a_pinned_ca_of_prime_modulus(self):
        lab = self.lab
        with open(lab.j("forged.crt"), "rb") as f:
            leaf = f.read()
        ca = x509.load_pem_x509_certificate(lab.real_ca)
        when = datetime.datetime(2030, 1, 1)
        crl = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(when)
               .next_update(when + datetime.timedelta(days=9))
               .sign(rsa.generate_private_key(65537, 3072), hashes.SHA256()).public_bytes(serialization.Encoding.DER))
        parts = _items(_items(crl)[0][1])
        tbs = _tlv(*parts[0])
        forged = x509.load_der_x509_crl(_tlv(0x30, tbs + _tlv(*parts[1]) + _rsa_signature(tbs, M3217, lab.d_anyone)))
        fca = x509.load_pem_x509_certificate(lab.forged_ca)
        self.assertTrue(forged.is_signature_valid(fca.public_key()))   # the control: the forged CRL verifies under the key
        signer = hashlib.sha256(x509.load_pem_x509_certificate(leaf).public_bytes(serialization.Encoding.DER)).hexdigest()
        why, rev = T._revocation(lab.token("forged.crt"), signer, lab.forged_ca + leaf, [forged], "2026-12-22T00:00:00Z")
        self.assertEqual((why, rev["status"]), ("tsa_revocation_unknown", "unknown"), rev)


@NEEDS
class EddsaPoint(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.mkdtemp()
        cls.labs = {alg: Lab(cls.td, alg) for alg in POINTS}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def test_the_real_chain_is_verified(self):
        for alg, lab in self.labs.items():
            r = T.verify_token(lab.token("tsa.crt"), DIGEST, tsa_certs=[lab.real_ca])
            self.assertEqual(r["status"], "verified", (alg, r))

    def test_a_pinned_ca_of_small_order_is_refused(self):
        for alg, lab in self.labs.items():
            r = T.verify_token(lab.token("forged.crt"), DIGEST, tsa_certs=[lab.forged_ca])
            self.assertEqual((_status(r), r.get("detail")), (REFUSED, NOTE + "eddsa_point"), (alg, r))
            r = T.verify_token(lab.token("forged.crt"), DIGEST, tsa_certs=[lab.real_ca])   # the forged signature alone
            self.assertEqual(r["status"], "invalid", (alg, r))

    def test_the_forged_ca_in_the_other_forms_openssl_reads(self):
        """openssl reads a block labelled X509 CERTIFICATE or TRUSTED CERTIFICATE, and a certificate whose outer length is
        not in its shortest form: each is refused, and two real certificates still pass"""
        for alg, lab in self.labs.items():
            other = next(x for a, x in self.labs.items() if a != alg).real_ca
            der = base64.b64decode(b"".join(x for x in lab.forged_ca.splitlines() if not x.startswith(b"-")))
            self.assertIn(der[1], (0x81, 0x82))
            forms = {"X509 CERTIFICATE": other + lab.forged_ca.replace(b" CERTIFICATE-----", b" X509 CERTIFICATE-----"),
                     "TRUSTED CERTIFICATE": other + lab.forged_ca.replace(b" CERTIFICATE-----", b" TRUSTED CERTIFICATE-----"),
                     "a longer length": _pem(bytes([0x30, der[1] + 1, 0]) + der[2:])}
            for name, pins in forms.items():
                with open(lab.j("form.pem"), "wb") as f:
                    f.write(pins)
                if name != "a longer length":   # the control: openssl alone takes the forged certificate under this file
                    p = subprocess.run(["openssl", "verify", "-CAfile", lab.j("form.pem"), lab.j("forged.crt")],
                                       capture_output=True)
                    self.assertEqual(p.returncode, 0, (alg, name, p.stderr))
                r = T.verify_token(lab.token("forged.crt"), DIGEST, tsa_certs=[pins])
                self.assertEqual(_status(r), REFUSED, (alg, name, r))
            r = T.verify_token(lab.token("tsa.crt"), DIGEST, tsa_certs=[other + lab.real_ca])   # two real certificates pass
            self.assertEqual(r["status"], "verified", (alg, r))

    def test_a_crl_read_under_a_pinned_ca_of_small_order(self):
        from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
        for alg, lab in self.labs.items():
            with open(lab.j("forged.crt"), "rb") as f:
                leaf = f.read()
            ca = x509.load_pem_x509_certificate(lab.real_ca)
            when = datetime.datetime(2030, 1, 1)
            crl = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(when)
                   .next_update(when + datetime.timedelta(days=9))
                   .sign((ed25519.Ed25519PrivateKey if alg == "ED25519" else Ed448PrivateKey).generate(), None)
                   .public_bytes(serialization.Encoding.DER))
            forged = x509.load_der_x509_crl(crl[:-len(lab.sig)] + lab.sig)   # "not revoked", by one without the key
            self.assertTrue(forged.is_signature_valid(x509.load_pem_x509_certificate(lab.forged_ca).public_key()))
            signer = hashlib.sha256(x509.load_pem_x509_certificate(leaf).public_bytes(serialization.Encoding.DER)).hexdigest()
            why, rev = T._revocation(lab.token("forged.crt"), signer, lab.forged_ca + leaf, [forged],
                                     "2026-12-22T00:00:00Z")
            self.assertEqual((why, rev["status"]), ("tsa_revocation_unknown", "unknown"), (alg, rev))


if __name__ == "__main__":
    unittest.main()

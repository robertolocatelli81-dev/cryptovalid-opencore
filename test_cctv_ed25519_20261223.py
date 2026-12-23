#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""0.33.0, SPEC §35 rule 1: the 914 Ed25519 edge cases of C2SP/CCTV, and the keys outside RFC 8032 5.1.3 at every probe.

spec/vectors/cctv-ed25519/ed25519vectors.json is ed25519/ed25519vectors.json of C2SP/CCTV at commit b88c4b2
(BSD-3-Clause, LICENSE beside it), checked against SHA256SUMS before any case is used. The file gives flags and no
verdict; the two rules asserted here are written before the cases are read:
- RFC 8032 5.1.3 and 5.1.7: a case flagged non_canonical_A or non_canonical_R is refused;
- SPEC §35 rule 1: low_order_A, low_order_R, low_order_component_A and low_order_residue are refused too, and every
  other case is accepted.
Through the core (ed25519_order.strict_problem, then the library), cryptovalid_cose_receipts._verify_sig and
cryptovalid_acta._verify_signature, the three that take a message as given. Every other Ed25519 verification calls
strict_problem on the same key and signature before the library (test_ed25519_order_points_20261222.py, closed list),
and strict_problem does not read the message: class EveryProbe gives each of its 16 probes three keys outside RFC 8032
5.1.3 (y = p, y = p + 1, x = 0 with the sign bit) with a signature the library accepts for them.

Positive control: OpenSSL alone (cryptography's verify) breaks RFC 8032 on 36 cases and the rule of §35 on 207; on
v0.32.0 (03f3ff3) _verify_sig and cryptovalid_acta answered as OpenSSL alone, and the probes accepted 108 of the 144
forgeries of class EveryProbe (measured on 2026-12-23, cryptography 51.0.1, OpenSSL 3.0.22)."""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
DIR = os.path.join(HERE, "spec", "vectors", "cctv-ed25519")
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False
if os.environ.get("CV_REQUIRE_CRYPTO") == "1" and not HAVE_CRYPTO:
    raise RuntimeError("CV_REQUIRE_CRYPTO=1 and cryptography is not importable")
RFC = {"non_canonical_A", "non_canonical_R"}
RULE = RFC | {"low_order_A", "low_order_R", "low_order_component_A", "low_order_residue"}


def _sums():
    with open(os.path.join(DIR, "SHA256SUMS"), encoding="utf-8") as f:
        return dict(reversed(line.split()) for line in f if line.strip())


class Files(unittest.TestCase):
    def test_sha256sums(self):
        sums = _sums()
        self.assertEqual(sorted(sums), ["./LICENSE", "./ed25519vectors.json"])
        for name, want in sums.items():
            with open(os.path.join(DIR, name), "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), want, name)
        self.assertEqual(sums["./ed25519vectors.json"],
                         "b38e84caf3e7e89170ff520292dbeae421b0a794c27408ce5ce973018fe3d7f9")   # CCTV b88c4b2


def _lib(pk, m, s):
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(s, m)
        return True
    except Exception:  # noqa: BLE001 — a key that does not load, or InvalidSignature
        return False


@unittest.skipUnless(HAVE_CRYPTO, "needs cryptography")
class Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        Files("test_sha256sums").test_sha256sums()   # never a case of a file that is not the one recorded
        with open(os.path.join(DIR, "ed25519vectors.json"), encoding="utf-8") as f:
            cls.v = [(bytes.fromhex(c["key"]), c["msg"].encode("utf-8"), bytes.fromhex(c["sig"]), set(c["flags"] or ()))
                     for c in json.load(f)]

    def off(self, verify):
        """(cases against RFC 8032, cases against the rule of §35)"""
        rfc = sum(1 for pk, m, s, fl in self.v if fl & RFC and verify(pk, m, s))
        rule = sum(1 for pk, m, s, fl in self.v if verify(pk, m, s) != (not fl & RULE))
        return rfc, rule

    def test_count(self):
        self.assertEqual(len(self.v), 914)

    def test_openssl_alone_is_the_control(self):
        self.assertEqual(self.off(_lib), (36, 207))

    def test_the_core(self):
        import ed25519_order as E
        self.assertEqual(self.off(lambda pk, m, s: E.strict_problem(pk, s) is None and _lib(pk, m, s)), (0, 0))

    def test_cose_receipts_verify_sig(self):
        import cryptovalid_cose_receipts as CR

        def v(pk, m, s):
            try:
                k = Ed25519PublicKey.from_public_bytes(pk)
            except ValueError:
                return False
            return CR._verify_sig(CR.ALG_EDDSA, k, m, s)
        self.assertEqual(self.off(v), (0, 0))

    def test_acta(self):
        import cryptovalid_acta as AC
        self.assertEqual(self.off(lambda pk, m, s: AC._verify_signature("EdDSA", pk.hex(), "k", s.hex(), m)[0] == "pass"),
                         (0, 0))


@unittest.skipUnless(HAVE_CRYPTO, "needs cryptography")
class EveryProbe(unittest.TestCase):
    """the 16 probes of test_ed25519_order_points with keys RFC 8032 5.1.3 does not decode and OpenSSL does"""

    @classmethod
    def setUpClass(cls):
        import test_ed25519_order_points_20261222 as P
        cls.P, E = P, P.E
        cls.P4 = E.decode(bytes(32))   # y = 0, x even: of order 4; the key y = p is this point written y + p

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        with open(os.path.join(self.tmp, "seed.hex"), "w", encoding="ascii", newline="") as f:
            f.write("11" * 32)

    def key(self, kind):
        P, E, P4 = self.P, self.P.E, self.P4

        class K:
            raw = {"y_eq_p": bytes.fromhex("ed" + "ff" * 30 + "7f"), "y_eq_p_plus_1": (E.p + 1).to_bytes(32, "little"),
                   "x_zero_sign": bytes([1]) + bytes(30) + bytes([0x80])}[kind]

            def public_key(self):
                return Ed25519PublicKey.from_public_bytes(self.raw)

            def sign(self, m):
                m = bytes(m)
                if kind != "y_eq_p":       # OpenSSL reads the neutral point: R neutral, S = 0
                    return P.ID + bytes(32)
                for s in range(1, 10000):  # OpenSSL reads P4: R = s*B + U until U + k*P4 is neutral
                    for j in range(4):
                        U = E.scalar_mul(j, P4)
                        R = E.encode(E.add(E.scalar_mul(s, P.B), U))
                        if E.is_neutral(E.add(U, E.scalar_mul(P._k(R, self.raw, m), P4))):
                            return R + s.to_bytes(32, "little")
                raise AssertionError("no forgery found")
        return K()

    def test_refused_at_every_probe(self):
        for kind in ("y_eq_p", "y_eq_p_plus_1", "x_zero_sign"):
            k = self.key(kind)
            self.assertTrue(_lib(k.raw, b"m", k.sign(b"m")), f"{kind}: the library refuses it, the probes prove nothing")
            self.assertEqual(self.P.E.strict_problem(k.raw, k.sign(b"m")), "key_not_decodable", kind)
            for name, f in self.P.PROBES.items():
                if name == "composite" and not self.P.HAVE_MLDSA:
                    continue
                for m in ("a", "message two", "3"):
                    with self.subTest(kind=kind, point=name, m=m):
                        self.assertFalse(f(k, m, self.tmp))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""0.33.0, SPEC v0.20 §35: the Ed25519 vectors of draft-mih-scitt-agent-action-capsule-07, a third party's, through the
Ed25519 verifications of this repository.

spec/vectors/aac-cll-ed25519/cll-ed25519-vectors.json is vectors/cross-language/cll-ed25519-vectors.json of
action-state-group/agent-action-capsule at commit 58be735 (BSD-3-Clause, LICENSE and NOTICE beside it), checked against
SHA256SUMS before any case is used: 54 raw (key, message, signature) triples of RFC 8032 §5.1.7 "strict" and 14 COSE_Sign1
statements whose kid is the key. Each verification here answers as the file says on every case but one, `mixed-order A`,
which the file calls valid and SPEC §35 refuses (a key of mixed order: a declared divergence, asserted here by name).

Positive control: OpenSSL alone (cryptography's Ed25519 verify) differs from the file on 13 raw cases (identity R and
the keys of small order), so the bench can fail; on v0.32.0 (03f3ff3) `cryptovalid_cose_receipts._verify_sig` and
`cryptovalid_acta._verify_signature` differ on the same 13, and `verify_statement` accepts the 12 COSE statements under
a key of small order (measured on 2026-12-23)."""
import hashlib
import json
import os
import sys
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
DIR = os.path.join(HERE, "spec", "vectors", "aac-cll-ed25519")
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False
if os.environ.get("CV_REQUIRE_CRYPTO") == "1" and not HAVE_CRYPTO:
    raise RuntimeError("CV_REQUIRE_CRYPTO=1 and cryptography is not importable")
DIVERGENT = {"mixed-order A"}        # SPEC §35: a key of mixed order is refused; the capsule's strict profile accepts it
DIVERGENT_COSE = {"mixed-order kid"}


def _sums():
    with open(os.path.join(DIR, "SHA256SUMS"), encoding="utf-8") as f:
        return dict(reversed(line.split()) for line in f if line.strip())


class Files(unittest.TestCase):
    def test_sha256sums(self):
        sums = _sums()
        self.assertEqual(sorted(sums), ["./LICENSE", "./NOTICE", "./cll-ed25519-vectors.json"])
        for name, want in sums.items():
            with open(os.path.join(DIR, name), "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), want, name)
        self.assertEqual(sums["./cll-ed25519-vectors.json"],
                         "2394c8ab93291f3945166624181ba5be34df3d89c80768b8b5f15604692503f3")   # commit 58be735


def _cases():
    Files("test_sha256sums").test_sha256sums()   # never a case of a file that is not the one recorded
    with open(os.path.join(DIR, "cll-ed25519-vectors.json"), encoding="utf-8") as f:
        return json.load(f)


@unittest.skipUnless(HAVE_CRYPTO, "needs cryptography")
class Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = _cases()
        cls.raw = [tuple(bytes.fromhex(c[k]) for k in ("public_key_hex", "message_hex", "signature_hex")) + (c,)
                   for c in cls.d["ed25519_cases"]]

    def differs(self, verify):
        return sorted(c["name"] for pk, m, s, c in self.raw if verify(pk, m, s) != c["valid"])

    def test_counts(self):
        self.assertEqual((len(self.raw), len(self.d["cose_cases"])), (54, 14))

    def test_openssl_alone_is_the_control(self):
        def raw(pk, m, s):
            try:
                Ed25519PublicKey.from_public_bytes(pk).verify(s, m)
                return True
            except Exception:  # noqa: BLE001
                return False
        bad = self.differs(raw)
        self.assertEqual(len(bad), 13, bad)
        self.assertIn("identity R", bad)
        self.assertNotIn("mixed-order A", bad)

    def test_cose_receipts_verify_sig(self):
        import cryptovalid_cose_receipts as CR

        def v(pk, m, s):
            try:
                k = Ed25519PublicKey.from_public_bytes(pk)
            except ValueError:
                return False
            return CR._verify_sig(CR.ALG_EDDSA, k, m, s)
        self.assertEqual(self.differs(v), sorted(DIVERGENT))

    def test_acta(self):
        import cryptovalid_acta as AC
        self.assertEqual(self.differs(lambda pk, m, s: AC._verify_signature("EdDSA", pk.hex(), "k", s.hex(), m)[0] == "pass"),
                         sorted(DIVERGENT))

    def test_the_core(self):
        import ed25519_order as N

        def v(pk, m, s):
            if N.strict_problem(pk, s) is not None:
                return False
            try:
                Ed25519PublicKey.from_public_bytes(pk).verify(s, m)
                return True
            except Exception:  # noqa: BLE001
                return False
        self.assertEqual(self.differs(v), sorted(DIVERGENT))

    def test_cose_statements(self):
        import cryptovalid_cose_receipts as CR
        for c in self.d["cose_cases"]:
            b = bytes.fromhex(c["cose_hex"])
            (_tag, (prot, _u, _p, _s)), _end = CR._cbor_read(b, 0, False)
            kid = CR._cbor_read(prot, 0, False)[0][4]
            for profile in ("rfc9942", "rfc9943"):
                with self.subTest(case=c["name"], profile=profile):
                    r = CR.verify_statement(b, kid.hex(), profile=profile)
                    want = c["valid"] and c["name"] not in DIVERGENT_COSE
                    self.assertEqual(r["ok"], want, r)
                    if not want:
                        self.assertEqual(r["stage"], "BAD_STATEMENT_SIGNATURE", r)
            if c["name"] == "honest":   # the control of the honest case: one bit of its signature changed
                bb = bytearray(b)
                bb[-1] ^= 1
                self.assertFalse(CR.verify_statement(bytes(bb), kid.hex())["ok"])


if __name__ == "__main__":
    unittest.main()

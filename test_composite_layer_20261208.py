# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""The composite layer of a ledger entry (SPEC v0.18 §34) in signer.py: signed, verified, and every other shape refused
with its reason; verifier.py counts it and does not change its verdict."""
import base64
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import signer  # noqa: E402
import verifier  # noqa: E402

try:
    import cryptography.hazmat.primitives.asymmetric.mldsa  # noqa: F401
    HAVE = True
except ImportError:
    HAVE = False
if os.environ.get("CV_REQUIRE_CRYPTO") == "1" and not HAVE:   # the job with cryptography must not pass on skips
    raise SystemExit("CV_REQUIRE_CRYPTO=1 but `cryptography` is missing: the cases that need it would be skipped")


def ledger(n=3):
    prev, out = "0" * 64, []
    for i in range(n):
        e = {"idx": i, "ts": "t", "data": {"n": i}, "prev_hash": prev}
        e["self_hash"] = hashlib.sha256(json.dumps(e, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        prev = e["self_hash"]
        out.append(e)
    return out


@unittest.skipUnless(HAVE, "cryptography (with ML-DSA) is not installed")
class Layer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix="cv_composite_")
        cls.key = os.path.join(cls.d, "k")
        kg = signer.keygen(cls.key)
        cls.ed = kg["public_key_hex"]
        cls.cpk = signer.keygen_composite(cls.key + ".composite")["public_key_b64"]
        cls.cpk2 = signer.keygen_composite(cls.key + ".other")["public_key_b64"]
        cls.pq = signer.keygen_pq(cls.key + ".pq")["public_key_b64"]
        src = os.path.join(cls.d, "l.jsonl")
        with open(src, "w", encoding="utf-8", newline="") as f:
            f.write("".join(json.dumps(e) + "\n" for e in ledger()))
        out = os.path.join(cls.d, "s.jsonl")
        signer.sign_ledger(src, out, cls.key, pq_keyfile=cls.key + ".pq", composite_keyfile=cls.key + ".composite")
        with open(out, encoding="utf-8") as f:
            cls.signed = [json.loads(x) for x in f]
        other = os.path.join(cls.d, "o.jsonl")
        signer.sign_ledger(src, other, cls.key, composite_keyfile=cls.key + ".other")
        with open(other, encoding="utf-8") as f:
            cls.foreign = [json.loads(x) for x in f]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d)

    def v(self, entries, pin=None, require=False):
        return signer.verify_ledger_signatures(entries, self.ed, expected_composite_pubkey_b64=pin, require_composite=require)

    def copy(self):
        return json.loads(json.dumps(self.signed))

    def test_valid_pinned_and_unpinned(self):
        self.assertEqual((self.v(self.signed, self.cpk)["ok"], self.v(self.signed, self.cpk)["composite_status"]), (True, "pinned"))
        self.assertEqual((self.v(self.signed)["ok"], self.v(self.signed)["composite_status"]), (True, "unpinned"))
        self.assertEqual(self.v(self.signed, self.cpk)["composite_verified"], 3)

    def test_no_layer_is_absent_unless_asked(self):
        plain = [{k: v for k, v in e.items() if not k.endswith("_composite")} for e in self.signed]
        self.assertEqual((self.v(plain)["ok"], self.v(plain)["composite_status"]), (True, "absent"))
        r = self.v(plain, self.cpk, require=True)
        self.assertFalse(r["ok"])
        self.assertEqual({f["reason"] for f in r["composite_failures"]}, {"composite_missing"})

    def test_every_other_shape_is_refused_with_its_reason(self):
        sig = self.signed[1]["signature_composite"]
        raw = bytearray(base64.b64decode(sig))
        raw[100] ^= 1
        ml_bit = base64.b64encode(bytes(raw)).decode()
        raw = bytearray(base64.b64decode(sig))
        raw[-1] ^= 1
        ec_bit = base64.b64encode(bytes(raw)).decode()
        cases = {
            "ML-DSA bit": ({"signature_composite": ml_bit}, "bad_composite_signature:MLDSA_SIGNATURE_INVALID"),
            "ECDSA bit": ({"signature_composite": ec_bit}, "bad_composite_signature:"),
            "signature alone": ({"signer_composite": None}, "composite_partial"),
            "key alone": ({"signature_composite": None}, "composite_partial"),
            "number": ({"signature_composite": 1}, "composite_partial"),
            "base64 without padding": ({"signature_composite": sig.rstrip("=") if sig.endswith("=") else sig[:-1]}, "malformed_composite_field"),
            "base64url": ({"signer_composite": self.cpk.replace("+", "-").replace("/", "_")}, None),
            "space": ({"signature_composite": " " + sig}, "malformed_composite_field"),
            "other entry's signature": ({"signature_composite": self.signed[0]["signature_composite"]}, "bad_composite_signature:"),
            "short key": ({"signer_composite": base64.b64encode(base64.b64decode(self.cpk)[:-1]).decode()}, "malformed_composite_field"),
            "key of another holder": ({"signer_composite": self.cpk2}, "bad_composite_signature:"),
        }
        for name, (change, reason) in cases.items():
            with self.subTest(name):
                es = self.copy()
                for k, val in change.items():
                    if val is None:
                        es[1].pop(k)
                    else:
                        es[1][k] = val
                r = self.v(es)
                self.assertFalse(r["ok"], name)
                got = [f["reason"] for f in r["composite_failures"]]
                self.assertEqual(len(got), 1, got)
                if reason is not None:
                    self.assertTrue(got[0].startswith(reason), got)

    def test_layer_on_some_entries_only(self):
        es = self.copy()
        es[2].pop("signature_composite")
        es[2].pop("signer_composite")
        r = self.v(es)
        self.assertFalse(r["ok"])
        self.assertEqual(r["composite_failures"], [{"idx": 2, "reason": "composite_missing"}])

    def test_a_foreign_key_passes_unpinned_and_fails_pinned(self):
        self.assertTrue(self.v(self.foreign)["ok"])
        r = self.v(self.foreign, self.cpk)
        self.assertFalse(r["ok"])
        self.assertEqual({f["reason"] for f in r["composite_failures"]}, {"composite_signer_mismatch"})

    def test_key_reuse_is_refused_when_signing_and_verifying(self):
        es = self.copy()
        es[0]["signer_pq"] = base64.b64encode(base64.b64decode(es[0]["signer_composite"])[:1952]).decode()
        r = self.v(es)
        self.assertIn({"idx": 0, "reason": "composite_key_reuse"}, r["composite_failures"])
        cc = signer._composite()
        with open(self.key + ".composite", encoding="utf-8") as f:
            sk = base64.b64decode(f.read())
        from cryptography.hazmat.primitives import serialization as S
        from cryptography.hazmat.primitives.asymmetric import mldsa
        reused = os.path.join(self.d, "reuse.pq")        # an ML-DSA key file holding the composite's own ML-DSA seed
        with open(reused, "w", encoding="utf-8", newline="") as f:
            f.write(base64.b64encode(mldsa.MLDSA65PrivateKey.from_seed_bytes(sk[:32]).private_bytes(
                S.Encoding.DER, S.PrivateFormat.PKCS8, S.NoEncryption())).decode())
        self.assertIsNotNone(cc)
        with self.assertRaisesRegex(ValueError, "composite_key_reuse"):
            signer.sign_ledger(os.path.join(self.d, "l.jsonl"), os.path.join(self.d, "x.jsonl"), self.key,
                               pq_keyfile=reused, composite_keyfile=self.key + ".composite")
        self.assertFalse(os.path.exists(os.path.join(self.d, "x.jsonl")))

    def test_bad_pins_are_usage_errors(self):
        for pin in ("", "x", self.cpk[:-4]):
            with self.subTest(pin=pin), self.assertRaises(ValueError):
                self.v(self.signed, pin)
        with self.assertRaises(ValueError):
            self.v(self.signed, None, require=True)

    def test_a_bad_key_file_is_refused_and_not_echoed(self):
        bad = os.path.join(self.d, "bad.composite")
        with open(bad, "w", encoding="utf-8", newline="") as f:
            f.write("c2VjcmV0LXNlY3JldA==")
        with self.assertRaises(ValueError) as cm:
            signer.load_composite_key(bad)
        self.assertNotIn("c2VjcmV0", str(cm.exception))

    def test_the_hash_layer_ignores_the_two_fields(self):
        p = os.path.join(self.d, "s.jsonl")
        r = verifier.verify_ledger(p) if hasattr(verifier, "verify_ledger") else None
        self.assertIsNotNone(r)
        self.assertEqual(r["verdict"], "PASS")
        self.assertEqual(r.get("signatures_not_checked"), 3)


VEC = os.path.join(HERE, "spec", "vectors", "composite")


class Vectors(unittest.TestCase):
    """spec/vectors/composite: signer.py gives the vectors' reasons (when it can verify); verifier.py the chain verdict
    and the count of entries that carry the layer, in signatures_not_checked."""

    def files(self):
        out = sorted(f for f in os.listdir(VEC) if f.endswith(".expected.json"))
        self.assertGreaterEqual(len(out), 19)
        for f in out:
            with open(os.path.join(VEC, f), encoding="utf-8") as fh:
                yield json.load(fh)

    @unittest.skipUnless(HAVE, "cryptography (with ML-DSA) is not installed")
    def test_signer_py(self):
        for v in self.files():
            with self.subTest(v["input"]):
                r = signer.verify_file(os.path.join(VEC, v["input"]), composite_pubkey_b64=v["pin"],
                                       require_composite=v["require"])
                self.assertEqual([{"idx": x["idx"], "reason": x["reason"]} for x in r["composite_failures"]],
                                 v["composite"]["failures"])
                self.assertEqual(r["composite_status"], v["composite"]["status"])

    def test_verifier_py(self):
        for v in self.files():
            with self.subTest(v["input"]):
                r = verifier.verify_ledger(os.path.join(VEC, v["input"]))
                self.assertEqual(r["verdict"], v["count_only"]["chain_verdict"])
                with open(os.path.join(VEC, v["input"]), encoding="utf-8") as fh:
                    signed = sum(1 for x in fh if x.strip())       # every entry carries the Ed25519 layer
                self.assertEqual(r.get("signatures_not_checked"), signed)


if __name__ == "__main__":
    unittest.main()

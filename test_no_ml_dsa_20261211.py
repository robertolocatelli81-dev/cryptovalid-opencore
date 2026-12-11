# SPDX-License-Identifier: AGPL-3.0-or-later
"""A `cryptography` that has the `mldsa` module and not the algorithm (the Linux wheel of 47.0.0, measured): every
ML-DSA call raises UnsupportedAlgorithm. The answer is the one of a `cryptography` without the module — not checked
here — never an exception. Positive control, measured on c78e5a8: every test here fails."""
import base64
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
try:
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric import mldsa
    try:
        mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(32))
        HAVE_MLDSA = True
    except UnsupportedAlgorithm:
        HAVE_MLDSA = False
except ImportError:
    HAVE_MLDSA = False


def no_ml_dsa():
    """the classes of cryptography 47.0.0 on OpenSSL: there, and refusing"""
    ps = []
    for n in ("44", "65"):
        for kind, calls in (("PrivateKey", ("generate", "from_seed_bytes")), ("PublicKey", ("from_public_bytes",))):
            c = mock.MagicMock()
            for x in calls:
                getattr(c, x).side_effect = UnsupportedAlgorithm(f"ML-DSA-{n} is not supported by this backend.")
            ps.append((f"MLDSA{n}{kind}", c))
    return mock.patch.multiple(mldsa, **dict(ps))


@unittest.skipUnless(HAVE_MLDSA, "needs cryptography with ML-DSA to make the inputs")
class NoMlDsa(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.j = lambda n: os.path.join(self.d, n)

    def test_signer(self):
        import signer
        import verifier
        signer.keygen(self.j("k"))
        pq = signer.keygen_pq(self.j("k.pq"))["public_key_b64"]
        e = {"idx": 0, "ts": "2026-12-11T00:00:00Z", "data": {"a": 1}, "prev_hash": "0" * 64}
        e["self_hash"] = verifier.hashlib.sha256(json.dumps(e, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        with open(self.j("l"), "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(e) + "\n")
        signer.sign_ledger(self.j("l"), self.j("s"), self.j("k"), pq_keyfile=self.j("k.pq"))
        with open(self.j("s"), encoding="utf-8") as f:
            es = [json.loads(x) for x in f]
        ed = es[0]["signer"]
        with mock.patch.object(signer, "_mldsa", return_value=None):
            want = [signer.verify_ledger_signatures(es), signer.verify_ledger_signatures(es, ed, expected_pq_pubkey_b64=pq)]
        self.assertEqual([(w["ok"], w["pq_status"]) for w in want], [(True, "unverifiable"), (False, "unverifiable")])
        with no_ml_dsa():
            self.assertEqual([signer.verify_ledger_signatures(es),
                              signer.verify_ledger_signatures(es, ed, expected_pq_pubkey_b64=pq)], want)
            with self.assertRaisesRegex(RuntimeError, "cryptography >= 48"):
                signer.keygen_pq(self.j("n"))
        self.assertFalse(os.path.exists(self.j("n")))

    def test_tip(self):
        import cryptovalid_tip as T
        import signer
        ed = signer.keygen(self.j("k"))["public_key_hex"]
        pq = signer.keygen_pq(self.j("k.pq"))["public_key_b64"]
        tip = T.write_tip(self.j("t"), self.j("k"), 1, "ab" * 32, "cd" * 32, pq_keyfile=self.j("k.pq"))
        tip = tip if "signature_pq_hex" in tip else json.load(open(self.j("t"), encoding="utf-8"))
        self.assertIs(T.verify_tip_signature(tip, ed, pq)["pq_protected"], True)
        kms = signer.FilePQBackend(self.j("k.pq"))     # a signer outside this process, as AWS KMS is
        with no_ml_dsa():
            r = T.verify_tip_signature(tip, ed, pq)
            self.assertEqual((r["ok"], r["pq_protected"], r["why"][:16]), (False, None, "pq_unverifiable:"), r)
            with self.assertRaisesRegex(RuntimeError, "cryptography >= 48"):
                T.write_tip(self.j("t2"), self.j("k"), 1, "ab" * 32, "cd" * 32, pq_backend=kms)
        self.assertFalse(os.path.exists(self.j("t2")))

    def test_composite(self):
        import cryptovalid_composite as CC
        sk = CC.generate_p384()
        pk, sig = CC.public_key_p384(sk), CC.sign_p384(sk, b"m", b"c")
        self.assertTrue(CC.verify(CC.SIGN_ALG, pk, b"m", sig, b"c")["ok"])
        with no_ml_dsa():
            r = CC.verify(CC.SIGN_ALG, pk, b"m", sig, b"c")
            self.assertEqual((r["ok"], r["stage"]), (False, "BACKEND_MISSING"), r)
            for f in (CC.generate_p384, lambda: CC.public_key_p384(sk), lambda: CC.sign_p384(sk, b"m")):
                with self.assertRaisesRegex(RuntimeError, "cryptography >= 48"):
                    f()

    def test_checkpoint(self):
        import cryptovalid_checkpoint as C
        seed = bytes(range(32))
        text = "example.com/log\n1\n" + base64.b64encode(bytes(32)).decode() + "\n"
        note = C.cosign_v1_mldsa44(C.sign_note(text, "example.com/log", seed), "w", seed, 5)
        v = C.vkey("w", C.TYPE_MLDSA44, C.mldsa44_pubkey_from_seed(seed))
        self.assertEqual(C.verify_note(note, [v])["stato"], "OK")
        with no_ml_dsa():
            self.assertEqual(C.verify_note(note, [v])["stato"], "NON_VERIFICATA")
            with self.assertRaises(C.NoteError):
                C.mldsa44_pubkey_from_seed(seed)

    def test_vaara(self):
        import cryptovalid_vaara_receipt as V
        sk = mldsa.MLDSA65PrivateKey.generate()
        pk = sk.public_key().public_bytes_raw()
        r = {"version": 1, "alg": "ML-DSA-65", "decisionDerived": {}, "issuerAsserted": {"nonce": "n"},
             "backLink": {"attestationDigest": "sha256:" + "0" * 64, "attestationNonce": "n"}}
        r["signature"] = sk.sign(V.signed_payload(r)).hex()
        self.assertIs(V.verify_receipt(r, pk, alg="ML-DSA-65")["signature_ok"], True)
        with no_ml_dsa():
            got = V.verify_receipt(r, pk, alg="ML-DSA-65")
        self.assertEqual((got["ok"], got["signature_ok"], got["why"][:16]), (False, None, "backend_missing:"), got)


if __name__ == "__main__":
    unittest.main()

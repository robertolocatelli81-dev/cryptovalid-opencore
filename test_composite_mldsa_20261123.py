#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""cryptovalid_composite: verification of composite ML-DSA signatures of RFC 10073 (SPEC §29).

Vectors: RFC 10073 Appendix E, extracted at run time from spec/vectors/rfc10073/rfc10073.txt (the RFC's text kept in
full, IETF TLP 5.0 §3.c.i), whose SHA-256 is checked first: a missing file or another hash is a FAILURE, not a skip.
With CV_COMPOSITE_VECTORS=<testvectors.json of lamps-wg/draft-composite-sigs> the two copies are also compared. The
other tests sign with a helper of this file written from §3.2 (not a product function) and attack every input:
lengths, curves, point and DER encodings, labels, ctx, the hybrid's own bytes.

Positive control, measured: on a156b15 (no cryptovalid_composite) every test here errors at the import."""
import base64
import hashlib
import json
import os
import random
import re
import sys
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
import cryptovalid_composite as CC  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: F401
    HAVE = True
except ImportError:
    HAVE = False
NEEDS = unittest.skipUnless(HAVE, "needs `cryptography` with ML-DSA (the `sign` extra)")
MSG = b"The quick brown fox jumps over the lazy dog."


RFC_DIR = os.path.join(ROOT, "spec", "vectors", "rfc10073")


def rfc_text():
    """the bytes of rfc10073.txt, after the pin of SHA256SUMS (AssertionError when missing or different)"""
    with open(os.path.join(RFC_DIR, "SHA256SUMS"), encoding="ascii") as f:
        want, name = f.read().split()
    assert name == "./rfc10073.txt", name
    with open(os.path.join(RFC_DIR, "rfc10073.txt"), "rb") as f:
        data = f.read()
    got = hashlib.sha256(data).hexdigest()
    assert got == want, f"rfc10073.txt has SHA-256 {got}, the pin is {want}"
    return data


def appendix_e(data: bytes):
    """the JSON of Appendix E, its wrapped lines joined"""
    t = data.decode("utf-8-sig")
    t = t[t.index("Appendix E.  Test Vectors", t.index("Appendix E.  Test Vectors") + 30):]
    t = t[t.index("\n   {") + 1:]
    return json.JSONDecoder().raw_decode(re.sub(r"\n\s*", "", t).strip())[0]


def rfc_vectors():
    out = {"rfc10073.txt": appendix_e(rfc_text())}
    js = os.environ.get("CV_COMPOSITE_VECTORS")
    if js:
        with open(js, encoding="utf-8") as f:
            out["testvectors.json"] = json.load(f)
    return out


class Signer:
    """§3.2 for every algorithm of the module (test helper)"""
    def __init__(self, name):
        from cryptography.hazmat.primitives import serialization as ser
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa
        self.name, (_, self.label, self.trad) = name, CC.ALGORITHMS[name]
        self.m = (mldsa.MLDSA87PrivateKey if "MLDSA87" in name else mldsa.MLDSA65PrivateKey).generate()
        self.t = ed25519.Ed25519PrivateKey.generate() if self.trad == "ed25519" else ec.generate_private_key(
            ec.SECP256R1() if self.trad == "p256" else ec.SECP384R1())
        tp = self.t.public_key()
        traw = tp.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw) if self.trad == "ed25519" else \
            tp.public_bytes(ser.Encoding.X962, ser.PublicFormat.UncompressedPoint)
        self.pk = self.m.public_key().public_bytes_raw() + traw

    def sign(self, msg, ctx=b"", mp=None, mctx=None):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        mp = CC.m_prime(self.label, msg, ctx) if mp is None else mp
        ml = self.m.sign(mp, self.label if mctx is None else mctx)
        if self.trad == "ed25519":
            return ml + self.t.sign(mp)
        return ml + self.t.sign(mp, ec.ECDSA(hashes.SHA256() if self.trad == "p256" else hashes.SHA384()))


class Pin(unittest.TestCase):
    """runs without `cryptography` too: the RFC's text and its vectors must be here"""
    def test_the_vectors_are_extracted(self):
        names = {t["tcId"] for t in appendix_e(rfc_text())["tests"]}
        self.assertLessEqual(set(CC.ALGORITHMS), names)

    def test_the_pin_fails_closed(self):
        """control: a byte changed in the text, or the file absent, makes rfc_text() fail"""
        global RFC_DIR
        import shutil
        import tempfile
        saved = RFC_DIR
        with tempfile.TemporaryDirectory() as td:
            shutil.copy(os.path.join(saved, "SHA256SUMS"), td)
            try:
                RFC_DIR = td
                self.assertRaises(OSError, rfc_text)
                with open(os.path.join(saved, "rfc10073.txt"), "rb") as f:
                    data = bytearray(f.read())
                data[len(data) // 2] ^= 1
                with open(os.path.join(td, "rfc10073.txt"), "wb") as f:
                    f.write(data)
                self.assertRaises(AssertionError, rfc_text)
            finally:
                RFC_DIR = saved
        self.assertEqual(len(rfc_text()), os.path.getsize(os.path.join(RFC_DIR, "rfc10073.txt")))


@NEEDS
class Vectors(unittest.TestCase):
    def test_an_altered_vector_is_refused(self):
        d = appendix_e(rfc_text())
        m = base64.b64decode(d["m"])
        for t in d["tests"]:
            if t["tcId"] in CC.ALGORITHMS:
                pk, s = base64.b64decode(t["pk"]), bytearray(base64.b64decode(t["s"]))
                for k in (0, CC.sizes(t["tcId"])[1] - 1, CC.sizes(t["tcId"])[1] + 5, len(s) - 1):
                    b = bytearray(s)
                    b[k] ^= 0x01
                    self.assertFalse(CC.verify(t["tcId"], pk, m, bytes(b))["ok"], (t["tcId"], k))
                pk2 = bytearray(pk)
                pk2[7] ^= 0x01
                self.assertFalse(CC.verify(t["tcId"], bytes(pk2), m, bytes(s))["ok"])

    def test_appendix_e(self):
        sets = rfc_vectors()
        for src, d in sets.items():
            m, ctx = base64.b64decode(d["m"]), base64.b64decode(d["ctx"])
            self.assertEqual(m, MSG)
            seen = 0
            for t in d["tests"]:
                if t["tcId"] not in CC.ALGORITHMS:
                    continue
                seen += 1
                pk, s, sc = (base64.b64decode(t[k]) for k in ("pk", "s", "sWithContext"))
                self.assertTrue(CC.verify(t["tcId"], pk, m, s)["ok"], (src, t["tcId"]))
                self.assertTrue(CC.verify(CC.ALGORITHMS[t["tcId"]][0], pk, m, sc, ctx)["ok"], (src, t["tcId"]))
                self.assertFalse(CC.verify(t["tcId"], pk, m, sc)["ok"])                 # the other ctx
                self.assertFalse(CC.verify(t["tcId"], pk, m, s, ctx)["ok"])
                flipped = bytearray(s)
                flipped[random.Random(seen).randrange(len(s))] ^= 1
                self.assertFalse(CC.verify(t["tcId"], pk, m, bytes(flipped))["ok"])
                for other in CC.ALGORITHMS:
                    if other != t["tcId"]:
                        self.assertFalse(CC.verify(other, pk, m, s)["ok"], (t["tcId"], other))
                if CC.ALGORITHMS[t["tcId"]][2] != "ed25519":                            # BER: long-form length
                    der = s[CC.sizes(t["tcId"])[1]:]
                    ber = der[:1] + b"\x81" + der[1:] if der[1] < 0x80 else None
                    if ber:
                        out = CC.verify(t["tcId"], pk, m, s[:CC.sizes(t["tcId"])[1]] + ber)
                        self.assertEqual(out["stage"], "MALFORMED_KEY_OR_SIGNATURE", out)
            self.assertEqual(seen, 4, src)
        if len(sets) == 2:
            pick = lambda d: {t["tcId"]: t for t in d["tests"] if t["tcId"] in CC.ALGORITHMS}  # noqa: E731
            self.assertEqual(pick(sets["rfc10073.txt"]), pick(sets["testvectors.json"]))


@NEEDS
class Generated(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = {n: Signer(n) for n in CC.ALGORITHMS}

    def test_valid_with_name_and_oid_and_every_ctx_length(self):
        for n, sg in self.s.items():
            for ctx in (b"", b"x", bytes(range(255))):
                sig = sg.sign(MSG, ctx)
                for alg in (n, CC.ALGORITHMS[n][0]):
                    out = CC.verify(alg, sg.pk, MSG, sig, ctx)
                    self.assertEqual((out["ok"], out["alg"], out["oid"]), (True, n, CC.ALGORITHMS[n][0]), out)
                self.assertEqual(CC.verify(n, bytearray(sg.pk), bytearray(MSG), bytearray(sig), bytearray(ctx))["ok"], True)

    def test_each_component_fails_alone(self):
        for n, sg in self.s.items():
            good = sg.sign(MSG)
            other = Signer(n).sign(MSG)
            mixed_ml = other[:CC.sizes(n)[1]] + good[CC.sizes(n)[1]:]
            mixed_tr = good[:CC.sizes(n)[1]] + other[CC.sizes(n)[1]:]
            self.assertEqual(CC.verify(n, sg.pk, MSG, mixed_ml)["stage"], "MLDSA_SIGNATURE_INVALID")
            self.assertEqual(CC.verify(n, sg.pk, MSG, mixed_tr)["stage"], "TRADITIONAL_SIGNATURE_INVALID")
            self.assertEqual(CC.verify(n, sg.pk, MSG + b"!", good)["stage"], "MLDSA_SIGNATURE_INVALID")

    def test_the_hybrids_bytes_are_not_a_composite(self):
        """SPEC §15: two signatures over the message itself, ML-DSA with the empty context, are refused"""
        for n, sg in self.s.items():
            for mp, mctx in ((MSG, b""), (CC.m_prime(sg.label, MSG), b""), (MSG, sg.label)):
                self.assertFalse(CC.verify(n, sg.pk, MSG, sg.sign(MSG, mp=mp, mctx=mctx))["ok"], (n, mctx))
            wrong_label = sg.sign(MSG, mp=CC.m_prime(b"COMPSIG-MLDSA44-Ed25519-SHA512", MSG))
            self.assertFalse(CC.verify(n, sg.pk, MSG, wrong_label)["ok"])

    def test_closed_inputs(self):
        rng = random.Random(20261123)
        for n, sg in self.s.items():
            sig = sg.sign(MSG)
            trad, tpk = sg.trad, sg.pk[CC.sizes(n)[0]:]
            bad_keys = [sg.pk[:-1], sg.pk + b"\x00", sg.pk[:CC.sizes(n)[0]], b"", sg.pk[1:]]
            if trad != "ed25519":
                bad_keys += [sg.pk[:CC.sizes(n)[0]] + bytes([2 + (tpk[-1] & 1)]) + tpk[1:1 + (len(tpk) - 1) // 2],   # compressed
                             sg.pk[:CC.sizes(n)[0]] + b"\x04" + bytes(len(tpk) - 1),                              # not on curve
                             sg.pk[:CC.sizes(n)[0]] + bytes([6 + (tpk[-1] & 1)]) + tpk[1:]]                         # X9.62 hybrid form
            for k in bad_keys:
                self.assertFalse(CC.verify(n, k, MSG, sig)["ok"], (n, len(k)))
                self.assertIn(CC.verify(n, k, MSG, sig)["stage"], ("MALFORMED_KEY", "MALFORMED_KEY_OR_SIGNATURE"))
            for s in (sig[:CC.sizes(n)[1]], sig[:-1], sig + b"\x00", b"", sig[:100]):
                out = CC.verify(n, sg.pk, MSG, s)
                self.assertFalse(out["ok"])
                self.assertIn(out["stage"], ("MALFORMED_SIGNATURE", "MALFORMED_KEY_OR_SIGNATURE"), out)
            self.assertEqual(CC.verify(n, sg.pk, MSG, sig, bytes(256))["stage"], "CTX_TOO_LONG")
            for _ in range(60):
                b = bytearray(sig)
                b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
                self.assertFalse(CC.verify(n, sg.pk, MSG, bytes(b))["ok"])
        for alg in ("id-MLDSA87-ECDSA-P521-SHA512", "id-MLDSA87-Ed25519-SHA512", "1.3.6.1.5.5.7.6.54", "id-MLDSA44-Ed25519-SHA512", "1.3.6.1.5.5.7.6.39", "ID-MLDSA65-ED25519-SHA512", "", None, ["x"], 48):
            self.assertEqual(CC.verify(alg, b"", MSG, b"")["stage"], "UNSUPPORTED_ALG")
        sg = self.s["id-MLDSA65-Ed25519-SHA512"]
        for bad in (("x", sg.pk, MSG, sg.sign(MSG)), (None, sg.pk, MSG, sg.sign(MSG))):
            self.assertEqual(CC.verify("id-MLDSA65-Ed25519-SHA512", bad[1], bad[0], bad[3])["stage"], "MALFORMED_INPUT")
        self.assertEqual(CC.verify("id-MLDSA65-Ed25519-SHA512", sg.pk, MSG, sg.sign(MSG), "ctx")["stage"], "MALFORMED_INPUT")

    def test_ecdsa_der_only(self):
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        for n in (x for x, v in CC.ALGORITHMS.items() if v[2] != "ed25519"):
            sg = self.s[n]
            sig = sg.sign(MSG)
            der = sig[CC.sizes(n)[1]:]
            r, s = decode_dss_signature(der)
            size = 32 if "P256" in n else 48
            raw = r.to_bytes(size, "big") + s.to_bytes(size, "big")          # COSE's r || s is not RFC 10073's form
            padded = b"\x30" + bytes([der[1] + 1]) + der[2:] + b"\x00"         # trailing byte inside the SEQUENCE
            ri = r.to_bytes((r.bit_length() + 7) // 8, "big")
            if ri[0] < 0x80:                                                   # r with a superfluous leading zero
                body = b"\x02" + bytes([len(ri) + 1]) + b"\x00" + ri + der[4 + der[3]:]
                nonmin = b"\x30" + bytes([len(body)]) + body
            else:
                nonmin = b"\x30" + bytes([der[1] + 1]) + b"\x02" + bytes([der[3] + 1]) + b"\x00" + der[4:]
            for t in (raw, der + b"\x00", padded, der[:1] + b"\x81" + der[1:], nonmin):
                out = CC.verify(n, sg.pk, MSG, sig[:CC.sizes(n)[1]] + t)
                self.assertEqual(out["stage"], "MALFORMED_KEY_OR_SIGNATURE", (n, t.hex()[:12], out))
            self.assertTrue(CC.verify(n, sg.pk, MSG, sig)["ok"])

    def test_m_prime(self):
        """RFC 10073 Appendix D: the two M' of id-MLDSA65-ECDSA-P256-SHA512 for M = 00..09, without and with a ctx"""
        head = ("436f6d706f73697465416c676f726974686d5369676e61747572657332303235"
                "434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132")
        ph = ("0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f"
              "202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533")
        label, m = CC.ALGORITHMS["id-MLDSA65-ECDSA-P256-SHA512"][1], bytes(range(10))
        self.assertEqual(CC.m_prime(label, m).hex(), head + "00" + ph)
        self.assertEqual(CC.m_prime(label, m, bytes.fromhex("0813061205162623")).hex(), head + "080813061205162623" + ph)


class Review(unittest.TestCase):
    """review of 7d87346: what no test held"""

    def test_oids_and_labels_are_those_of_section_6(self):
        """read from the RFC's text, not from the module"""
        t = rfc_text().decode("utf-8")
        for name, (oid, label, _) in CC.ALGORITHMS.items():
            m = re.search(r"\n   %s\n      OID:  ([0-9.]+)\n\n      Label:  (\S+)\n" % re.escape(name), t)
            self.assertIsNotNone(m, name)
            self.assertEqual((m.group(1), m.group(2).encode()), (oid, label), name)
        self.assertEqual({v[0] for v in CC.ALGORITHMS.values()},
                         {"1.3.6.1.5.5.7.6.45", "1.3.6.1.5.5.7.6.46", "1.3.6.1.5.5.7.6.48", "1.3.6.1.5.5.7.6.49"})

    def test_without_cryptography_nothing_is_valid(self):
        blocked = {m: None for m in ("cryptography", "cryptography.exceptions", "cryptography.hazmat.primitives",
                                     "cryptography.hazmat.primitives.asymmetric",
                                     "cryptography.hazmat.primitives.asymmetric.ed25519",
                                     "cryptography.hazmat.primitives.asymmetric.utils")}
        e = appendix_e(rfc_text())
        m = base64.b64decode(e["m"])
        seen = 0
        for t in e["tests"]:
            if t["tcId"] not in CC.ALGORITHMS:
                continue
            seen += 1
            with mock.patch.dict(sys.modules, blocked):
                out = CC.verify(t["tcId"], base64.b64decode(t["pk"]), m, base64.b64decode(t["s"]))
            self.assertEqual((out["ok"], out["stage"]), (False, "BACKEND_MISSING"), t["tcId"])
            self.assertIn("not evaluated", out["why"])
        self.assertEqual(seen, 4)

    @NEEDS
    def test_the_stage_of_a_key_or_signature_of_another_length(self):
        for n in CC.ALGORITHMS:
            sg = Signer(n)
            sig = sg.sign(MSG)
            self.assertEqual(CC.verify(n, sg.pk + b"\x00", MSG, sig)["stage"], "MALFORMED_KEY", n)
            self.assertEqual(CC.verify(n, sg.pk[:-1], MSG, sig)["stage"], "MALFORMED_KEY", n)
            self.assertEqual(CC.verify(n, sg.pk, MSG, sig[:CC.sizes(n)[1]])["stage"], "MALFORMED_SIGNATURE", n)
            self.assertEqual(CC.verify(n, sg.pk, MSG, sig[:CC.sizes(n)[1] + 1])["stage"], "MALFORMED_KEY_OR_SIGNATURE", n)


if __name__ == "__main__":
    unittest.main()

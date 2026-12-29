# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""SPEC v0.18 §34 across the verifiers of this repository, on spec/vectors/composite: Go, JS, Rust (verifiers/rust-composite) and
Java (with Bouncy Castle, CV_BCPROV_JAR) give signer.py's reasons; the Swift verifier keeps its verdict and counts the entries that carry the layer (composite_not_checked).
Each verifier runs when present here (node, a JDK, Go 1.27, cargo, CV_SWIFT_BIN), as in test_signature_profile_20261014."""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from test_signature_profile_20261014 import _binaries, _run  # noqa: E402

VEC = os.path.join(HERE, "spec", "vectors", "composite")


def vectors():
    out = []
    for f in sorted(os.listdir(VEC)):
        if f.endswith(".expected.json"):
            with open(os.path.join(VEC, f), encoding="utf-8") as fh:
                out.append(json.load(fh))
    assert len(out) >= 19, len(out)
    return out


class Cross(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.bins = _binaries(cls.tmp)
        if "java" in cls.bins and os.environ.get("CV_BCPROV_JAR"):
            argv, first = cls.bins["java"]
            cp = argv.index("-cp") + 1
            cls.bins["java-bc"] = (argv[:cp] + [argv[cp] + os.pathsep + os.environ["CV_BCPROV_JAR"]] + argv[cp + 1:], first)
        elif os.environ.get("CV_REQUIRE_BCPROV") == "1":
            raise RuntimeError("CV_REQUIRE_BCPROV=1 and no JDK or no CV_BCPROV_JAR")
        if os.environ.get("CV_REQUIRE_RUST") == "1":      # only when asked: cargo downloads the crates
            subprocess.run(["cargo", "build", "-q", "--release", "--locked", "--target-dir", cls.tmp, "--manifest-path",
                            os.path.join(HERE, "verifiers", "rust-composite", "Cargo.toml")], check=True, capture_output=True)
            cls.bins["rust"] = ([os.path.join(cls.tmp, "release", "cvverify-composite" + (".exe" if os.name == "nt" else ""))], False)
        cls.hostile = cls._hostile()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def test_go_gives_the_reasons_of_signer_py(self):
        self._reasons("go", "-")

    def test_js_gives_the_reasons_of_signer_py(self):
        self._reasons("js", "--")

    def test_rust_gives_the_reasons_of_signer_py(self):
        self._reasons("rust", "--")

    def test_java_gives_the_reasons_of_signer_py(self):
        self._reasons("java-bc", "-")

    def test_java_without_bouncy_castle_never_calls_it_verified(self):
        self._reasons("java", "-", supported=False)

    def _verifies(self, name):
        """a Go below 1.27 and a Node below 24.8 read the layer and cannot verify it: `unverifiable` on a valid ledger"""
        yes = (_run(self.bins[name][0] + [os.path.join(VEC, "valid.jsonl")])[1].get("composite") or {}).get("composite_status") != "unverifiable"
        self.assertTrue(yes or os.environ.get("CV_REQUIRE_COMPOSITE") != "1", f"{name} cannot verify the layer here")
        return yes

    def _reasons(self, name, dash, supported=True):
        if name not in self.bins:
            self.skipTest(f"no {name} verifier here")
        argv, first = self.bins[name]
        supported = supported and self._verifies(name)
        for v in vectors() + self.hostile:
            flags = ([dash + "composite-pubkey", v["pin"]] if v["pin"] else []) + ([dash + "require-composite"] if v["require"] else [])
            path = [os.path.join(VEC, v["input"])]
            rc, o = _run(argv + (flags + path if first else path + flags))
            c = o.get("composite") or {}
            # SPEC §37 rule 1, the composite layer alone; a ledger that also carries ML-DSA-65 fields is never `protected`
            # here, since no key for them is given
            reasons = [x["reason"] for x in v["composite"]["failures"]]
            layer = "failed" if reasons else {"absent": "none", "pinned": "protected"}.get(v["composite"]["status"], "not_checked")
            with open(path[0], encoding="utf-8") as f:
                text = f.read()
            other = '"signature_pq"' in text or '"signer_pq"' in text
            with self.subTest(v["input"], outcome=layer):
                got = o.get("pq_outcome") or "none"
                if supported and not other:
                    self.assertEqual(got, layer)
                else:
                    self.assertNotEqual(got, "protected")
                    self.assertTrue(got != "none" or layer == "none" or not supported)
            with self.subTest(v["input"]):
                have = sorted(c.get("composite_failures") or [])
                want = sorted(f"idx {x['idx']}: {x['reason']}" for x in v["composite"]["failures"])
                if not supported:      # a Go below 1.27, a Node below 24.8, no Bouncy Castle
                    self.assertEqual(c.get("composite_verified", 0), 0)
                    self.assertEqual([x for x in have if "unverifiable" not in x], [x for x in want if "bad_composite_signature" not in x])
                    self.assertEqual(o["verdict"], "FAIL" if v["pin"] or v["input"] == "key_reuse.jsonl" else o["verdict"])
                    continue
                self.assertEqual(have, want)
                self.assertEqual(c.get("composite_status", "absent"), v["composite"]["status"])
                if v["composite"]["status"] == "absent":       # a ledger without the layer keeps the receipt it had
                    self.assertNotIn("composite", o)
                if want:
                    self.assertEqual((rc, o["verdict"]), (1, "FAIL"))
                    if name != "rust":                         # the Rust receipt has no list of messages
                        self.assertIn("composite_failed: ", json.dumps(o))
                elif v["composite"].get("verdict") == "PASS":      # a verifier that refuses every ledger with the layer is seen
                    self.assertEqual((rc, o["verdict"]), (0, "PASS"))
                with open(path[0], encoding="utf-8") as f:
                    lines = sum(1 for _ in f)
                if "verified" in v["composite"] or (not want and v["composite"]["status"] in ("pinned", "unpinned")):
                    self.assertEqual(c.get("composite_verified"), v["composite"].get("verified", lines))
                self.assertEqual(bool(c.get("composite_signers")), bool(c.get("composite_verified")))
                if "signers" in v["composite"]:
                    self.assertEqual(sorted(c["composite_signers"]), v["composite"]["signers"])

    def test_a_pin_that_cannot_be_used_is_a_usage_error(self):
        """--require-composite without the key, a key that is not the strict base64 of 2049 bytes, the key given twice:
        exit 2 and no receipt in JS, Java and Rust; the Go verifier (0.31.0) answers some of them with a FAIL, never a PASS."""
        valid = os.path.join(VEC, "valid.jsonl")
        with open(valid, encoding="utf-8") as f:
            pin = json.loads(f.readline())["signer_composite"]
        for name, dash in (("go", "-"), ("js", "--"), ("rust", "--"), ("java-bc", "-"), ("java", "-")):
            if name not in self.bins:
                continue
            argv, first = self.bins[name]
            k, r = dash + "composite-pubkey", dash + "require-composite"
            for flags in ([r], [k, pin[:-4]], [k, pin + "="], [k, pin.replace("+", "-").replace("/", "_")], [k, " " + pin], [k, pin, k, pin], [k, pin, k, pin[:-4]], [k], [k, ""], [k, r]):
                p = subprocess.run(argv + (flags + [valid] if first else [valid] + flags), capture_output=True, text=True, encoding="utf-8", timeout=120)
                with self.subTest(name, flags=[x[:24] for x in flags]):
                    self.assertNotIn('"PASS"', p.stdout)
                    if name == "go":
                        self.assertIn(p.returncode, (1, 2))
                    else:
                        self.assertEqual((p.returncode, p.stdout), (2, ""))
            p = subprocess.run(argv + ([k, pin, r, valid] if first else [valid, k, pin, r]), capture_output=True, text=True, encoding="utf-8", timeout=120)   # control: the same flags, used right
            if name != "java" and self._verifies(name):
                self.assertEqual(p.returncode, 0, (name, p.stderr[-300:]))

    @classmethod
    def _hostile(cls):
        """One ledger, one changed entry per line: the key, the point, the DER of the ECDSA half, the base64 and the JSON
        types. Its expected reasons are signer.py's."""
        try:
            import signer
            from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
        except ImportError:
            if os.environ.get("CV_REQUIRE_CRYPTO") == "1":
                raise                                    # asked for: a suite without the hostile ledger is not this suite
            return []                                    # no cryptography here: the vectors alone
        with open(os.path.join(VEC, "valid.jsonl"), encoding="utf-8") as f:
            good = json.loads(f.readline())
        sig, pk = (base64.b64decode(good[k]) for k in ("signature_composite", "signer_composite"))
        pq, der, x, y = sig[:3309], sig[3309:], pk[1953:2001], pk[2001:]
        p = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1
        n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
        r, t = decode_dss_signature(der)
        ders = {der[:i] for i in range(len(der))} | {der[:i] + b"\x00" + der[i:] for i in range(len(der) + 1)}
        ders |= {der[:i] + bytes([der[i] ^ m]) + der[i + 1:] for i in range(len(der)) for m in (1, 0x80)}
        ders |= {encode_dss_signature(*v) for v in ((0, t), (r, 0), (n, t), (r, n), (r, n - t), (1, 1), (r, 2 ** 384 - 1), (2 ** 400, t), (r, t))}
        ders |= {bytes.fromhex(h) for h in ("3000", "3006020100020100", "3006020101020181", "30080201010201010500", "308106020101020101", "300402000200")}
        ints = [v.to_bytes(v.bit_length() // 8 + 1, "big") for v in (r, t)]         # a leading zero in excess, the lengths right
        tlv = lambda tag, v: bytes([tag, len(v)]) + v  # noqa: E731
        ders |= {tlv(0x30, tlv(2, a) + tlv(2, b)) for a, b in ((b"\x00" + ints[0], ints[1]), (ints[0], b"\x00" + ints[1]), (ints[0], b""), (b"\xff", ints[1]))}
        b = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
        low, root = next((v, w) for v in range(99) for w in [pow(v ** 3 - 3 * v + b, (p + 1) // 4, p)] if (w * w - v ** 3 + 3 * v - b) % p == 0)
        points = [b"\x04" + (low + p).to_bytes(48, "big") + root.to_bytes(48, "big"), b"\x04" + low.to_bytes(48, "big") + root.to_bytes(48, "big")] + [b"\x04" + x[:-1] + bytes([x[-1] ^ 1]) + y, b"\x04" + x + (p - int.from_bytes(y, "big")).to_bytes(48, "big"), b"\x04" + bytes(96),
                  b"\x04" + p.to_bytes(48, "big") + y, b"\x04" + b"\xff" * 96, b"\x04" + y + x] + [bytes([h]) + x + y for h in (0, 2, 3, 5, 6, 7)]
        b64 = lambda raw: base64.b64encode(raw).decode()  # noqa: E731
        S, K = good["signature_composite"], good["signer_composite"]
        changes = [{"signature_composite": b64(pq + d)} for d in sorted(ders)] + [{"signer_composite": b64(pk[:1952] + q)} for q in points]
        changes += [{"signature_composite": b64(v)} for v in (sig + b"\x00", pq + b"\x30" * 104, pq + b"\x30" * 105, bytes(3309) + der, b"\xff" * 3309 + der)]
        changes += [{"signer_composite": b64(v)} for v in (pk[:-1], pk + b"\x00", bytes(1952) + pk[1952:], pk[1952:] + pk[:1952])]
        changes += [{k: v} for k, good_v in (("signature_composite", S), ("signer_composite", K))
                    for v in (None, "", 0, [], {}, True, [good_v], good_v + "=", good_v + "\n", " " + good_v, good_v[:-1], good_v[:-4], "=" * 4, "=" * len(good_v),
                              good_v.rstrip("="), good_v[:9] + "-" + good_v[10:], good_v[:9] + "\u00e9" + good_v[10:], good_v[:9] + "=" + good_v[10:])]
        changes += [{"signer_pq": b64(pk[:1952])}, {"signer_pq": b64(pk[:1951])}, {"signer_pq": 1}, {}]
        # a self_hash that is not a string is no message (String(["ab"]) is "ab" in JavaScript); an entry that an earlier
        # step refuses (its Ed25519 signature, a field nobody defined) still has its composite layer verified
        changes += [{"self_hash": [good["self_hash"]]}, {"self_hash": 5}, {"self_hash": None}, {"signature": b64(bytes(64))}, {"x_unknown": 1}]
        padded = b64(sig + bytes((1 - len(sig)) % 3 or 3))                # the same bytes in a base64 that is not canonical
        i = padded.index("=") - 1
        changes.append({"signature_composite": padded[:i] + chr(ord(padded[i]) + 1) + padded[i + 1:]})
        entries = [{**good, **c} for c in changes]
        entries += [{k: v for k, v in good.items() if k != gone} for gone in ("signature_composite", "signer_composite")]
        # last, the lines that are not of the format (SPEC §3), no reason for them: not an object, a float, an integer beyond 2^53-1, a lone surrogate
        entries += [[], {"idx": 1.5}, {**good, "signature_composite": 2 ** 53}, {**good, "signer_composite": chr(0xD800)}]
        path = os.path.join(cls.tmp, "hostile.jsonl")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.writelines(json.dumps(e) + "\n" for e in entries)
        c = signer.verify_file(path)
        if not c["composite_verified"] and os.environ.get("CV_REQUIRE_COMPOSITE") != "1":
            return []                                    # a cryptography without ML-DSA
        why = c["composite_failures"]
        kinds = {x["reason"] for x in why}
        assert len(kinds) == 6 and c["composite_verified"] >= 5, (kinds, c["composite_verified"])     # each reason but the pin's and the absent layer's
        assert {"idx": len(changes) - 5, "reason": "bad_composite_signature:MLDSA_SIGNATURE_INVALID"} in why, "the self_hash in a list"
        assert not any(x["idx"] >= len(entries) - 4 for x in why), "the lines that are not entries"
        return [{"input": path, "pin": None, "require": False, "composite": {"failures": why, "status": "invalid", "verified": c["composite_verified"], "signers": c["composite_signers"]}}]

    def test_swift_counts_and_keeps_its_verdict(self):
        if "swift" not in self.bins:
            self.skipTest("no Swift verifier here")
        for v in vectors():
            with self.subTest(v["input"]):
                rc, o = _run(self.bins["swift"][0] + [os.path.join(VEC, v["input"])])
                self.assertEqual((o["verdict"], o.get("composite_not_checked")), ("PASS", v["count_only"]["carrying"] or None))

    def test_verifier_py_counts(self):
        for v in vectors():
            with self.subTest(v["input"]):
                rc, o = _run([sys.executable, os.path.join(HERE, "verifier.py"), os.path.join(VEC, v["input"])])
                self.assertEqual((rc, o["verdict"]), (0, v["count_only"]["chain_verdict"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)

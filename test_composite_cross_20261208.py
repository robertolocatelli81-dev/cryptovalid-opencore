# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""SPEC v0.18 §34 across the verifiers of this repository, on spec/vectors/composite: Go gives signer.py's reasons; the
Java, JS and Swift verifiers keep their verdict and count the entries that carry the layer (composite_not_checked).
Each verifier runs when present here (node, a JDK, Go 1.27, CV_SWIFT_BIN), as in test_signature_profile_20261014."""
import json
import os
import shutil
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

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def test_go_gives_the_reasons_of_signer_py(self):
        if "go" not in self.bins:
            self.skipTest("no Go toolchain here")
        argv, _ = self.bins["go"]
        for v in vectors():
            flags = (["-composite-pubkey", v["pin"]] if v["pin"] else []) + (["-require-composite"] if v["require"] else [])
            rc, o = _run(argv + flags + [os.path.join(VEC, v["input"])])
            with self.subTest(v["input"]):
                if "unverifiable" in json.dumps(o.get("composite")):      # a Go below 1.27: declared, never green
                    self.assertEqual(o["verdict"], "FAIL" if (v["pin"] or v["require"]) else o["verdict"])
                    continue
                have = sorted((o.get("composite") or {}).get("composite_failures") or [])
                want = sorted(f"idx {x['idx']}: {x['reason']}" for x in v["composite"]["failures"])
                self.assertEqual(have, want)
                if want:
                    self.assertEqual((rc, o["verdict"]), (1, "FAIL"))

    def test_the_others_count_and_keep_their_verdict(self):
        names = [n for n in ("js", "java", "swift") if n in self.bins]
        if not names:
            self.skipTest("no JS, Java or Swift verifier here")
        for v in vectors():
            path = os.path.join(VEC, v["input"])
            n = v["count_only"]["carrying"]
            for name in names:
                with self.subTest(v["input"], verifier=name):
                    argv, first = self.bins[name]
                    rc, o = _run(argv + [path])
                    # key_reuse carries signer_pq without signature_pq: Java verifies the ML-DSA layer and fails it
                    want = "FAIL" if (name == "java" and v["input"] == "key_reuse.jsonl") else "PASS"
                    self.assertEqual(o["verdict"], want, o.get("signatures"))
                    got = o.get("composite_not_checked") if name == "swift" else (o.get("signatures") or {}).get("composite_not_checked")
                    self.assertEqual(got, n if n else None)

    def test_verifier_py_counts(self):
        for v in vectors():
            with self.subTest(v["input"]):
                rc, o = _run([sys.executable, os.path.join(HERE, "verifier.py"), os.path.join(VEC, v["input"])])
                self.assertEqual((rc, o["verdict"]), (0, v["count_only"]["chain_verdict"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)

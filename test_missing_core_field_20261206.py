#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""SPEC v0.17 §2.1 (2026-12-06): every core field of §2 (`idx`, `ts`, `data`, `prev_hash`, `self_hash`) is present in every
entry; a missing one is a FAIL named `missing_field:<keys>` (keys in code-point order).

Measured on fc24a76 (2026-12-06): an entry without `ts` or without `data`, self_hash recomputed over what was left, was PASS
in verifier.py, in the JS, Go, Java and Rust verifiers and in `signer.py verify`; a changed entry was FAIL (positive control).
The tests below are generative: every non-empty subset of the five core fields removed from every position of chains in both
hash profiles, then unknown keys at every level, null values, wrong types, duplicates, escaped and reordered keys, CRLF — all
with the hashes recomputed, so that only the rule under test can see the defect."""
import itertools
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import verifier  # noqa: E402

VDIR = os.path.join(HERE, "spec", "vectors")
CORE = ("data", "idx", "prev_hash", "self_hash", "ts")   # code-point order, the order of the reason
ATTEST = ("self_hash", "signature", "signer", "signature_pq", "signer_pq", "tsa_token")


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()


def digest(algo, obj):
    return verifier.hash_with(algo, canon({k: v for k, v in obj.items() if k not in ATTEST}))


def chain(n, algo="sha256", drop=(), at=1, extra=None):
    """n entries; entry `at` without the fields `drop` and with `extra` top-level members; every hash recomputed over what
    is there (a removed self_hash stays removed, and the next entry links to the hash the removed one would have had)."""
    out, prev = [], "0" * 64
    for i in range(n):
        e = {"idx": i, "ts": "2026-12-06T08:00:%02dZ" % i, "data": {"n": i}, "prev_hash": prev}
        if i == at:
            e.update(extra or {})
            for k in drop:
                e.pop(k, None)
        h = digest(algo, e)
        if not (i == at and "self_hash" in drop):
            e["self_hash"] = h
        prev = h
        out.append(e)
    return out


def text(entries, eol="\n", ensure_ascii=True):
    return "".join(json.dumps(e, ensure_ascii=ensure_ascii) + eol for e in entries)


def run(t):
    fd, p = tempfile.mkstemp(suffix=".jsonl")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
            f.write(t)
        return verifier.verify_ledger(p)
    finally:
        os.remove(p)


def reasons(r):
    return [x["reason"] for x in r.get("schema_failures", [])]


# the conformance vectors: three entries, entry 1 without one core field (one vector per field) or with `ts` / `data` of
# another JSON type, every hash recomputed
VECTORS = {"missing_core_field_" + k: ([k], None, "missing_field:" + k) for k in CORE}
VECTORS["bad_type_ts"] = ([], {"ts": 1765008000}, "bad_type:ts")
VECTORS["bad_type_data"] = ([], {"data": ["n", 1]}, "bad_type:data")


def vector_text(name):
    drop, extra, _ = VECTORS[name]
    return text(chain(3, drop=drop, extra=extra))


def vector_expected(name, receipt):
    return {"input": name + ".jsonl", "normative": {
        "algorithm": receipt["algorithm_used"], "chain_integrity": receipt["chain_integrity"],
        "entries": receipt["entries_count"],
        "hash_failures_idx": sorted(x["idx"] for x in receipt["hash_failures"]),
        "link_failures_idx": sorted(x["idx"] for x in receipt["link_failures"]),
        "verdict": receipt["verdict"]}}


class TestVectors(unittest.TestCase):
    def test_vectors_are_the_bytes_this_file_builds_and_fail(self):
        for name in VECTORS:
            with self.subTest(name):
                with open(os.path.join(VDIR, name + ".jsonl"), encoding="utf-8", newline="") as f:
                    self.assertEqual(f.read(), vector_text(name))
                with open(os.path.join(VDIR, name + ".expected.json"), encoding="utf-8") as f:
                    exp = json.load(f)
                r = verifier.verify_ledger(os.path.join(VDIR, name + ".jsonl"))
                self.assertEqual(exp, vector_expected(name, r))
                self.assertEqual(exp["normative"]["verdict"], "FAIL")
                self.assertIn(VECTORS[name][2], reasons(r))

    def test_swift_copy_of_the_vectors_is_the_same(self):
        sdir = os.path.join(HERE, "verifiers", "swift", "Tests", "CryptoValidVerifyTests", "Vectors")
        for name in VECTORS:
            for ext in (".jsonl", ".expected.json"):
                with open(os.path.join(VDIR, name + ext), "rb") as a, open(os.path.join(sdir, name + ext), "rb") as b:
                    self.assertEqual(a.read(), b.read(), name + ext)


class TestEverySubset(unittest.TestCase):
    def test_every_subset_every_position_both_profiles(self):
        n = 0
        for algo in ("sha256", "sha3_256"):
            for size in (1, 3):
                for at in range(size):
                    for r_ in range(1, len(CORE) + 1):
                        for drop in itertools.combinations(CORE, r_):
                            r = run(text(chain(size, algo, drop, at)))
                            with self.subTest(algo=algo, size=size, at=at, drop=drop):
                                self.assertEqual(r["verdict"], "FAIL")
                                self.assertIn("missing_field:" + ",".join(drop), reasons(r))
                                self.assertEqual(r["failure_classes"]["format"]["missing_field"], 1)
                            n += 1
        self.assertEqual(n, 2 * 4 * 31)

    def test_complete_chains_still_pass(self):   # the rule must not reject too much
        for algo in ("sha256", "sha3_256"):
            for size in (1, 2, 5):
                r = run(text(chain(size, algo)))
                self.assertEqual(r["verdict"], "PASS", r)
                self.assertNotIn("failure_classes", r)

    def test_missing_in_every_entry_is_counted_per_entry(self):
        es = chain(4)
        for e in es:
            del e["ts"]
        prev = "0" * 64
        for e in es:
            e["prev_hash"] = prev; e["self_hash"] = digest("sha256", e); prev = e["self_hash"]
        r = run(text(es))
        self.assertEqual(r["verdict"], "FAIL")
        self.assertEqual(reasons(r), ["missing_field:ts"] * 4)
        self.assertEqual(r["failure_classes"]["format"]["missing_field"], 4)
        self.assertEqual(r["failure_classes"]["format"]["unknown_field"], 0)


class TestGenerative(unittest.TestCase):
    """Random cases (seeded) around the rule, every hash recomputed: what the rule must see and what it must leave alone."""
    SEED = 20261206

    def test_unknown_and_missing_together_are_both_named(self):
        rng = random.Random(self.SEED)
        for _ in range(200):
            drop = tuple(k for k in CORE if rng.random() < 0.4) or (rng.choice(CORE),)
            key = rng.choice(["TS", "Data", "x", "", "__proto__", "constructor", "clé", "\U0001F511", "ts ", "idx2"])
            r = run(text(chain(3, rng.choice(["sha256", "sha3_256"]), drop, 1, {key: rng.choice([1, None, "v", [], {}])})))
            with self.subTest(drop=drop, key=key):
                self.assertEqual(r["verdict"], "FAIL")
                self.assertIn("unknown_field:" + key, reasons(r))
                self.assertIn("missing_field:" + ",".join(drop), reasons(r))

    def test_keys_inside_data_at_any_depth_do_not_touch_the_rule(self):
        rng = random.Random(self.SEED + 1)
        for _ in range(100):
            es = chain(3)
            tgt = es[1]["data"]
            for _ in range(rng.randint(0, 3)):
                tgt[rng.choice(["ts", "idx", "z"])] = {}
                tgt = next(v for v in tgt.values() if isinstance(v, dict))
            tgt[rng.choice(["ts", "data", "self_hash", "x", ""])] = rng.choice([1, "v", None])
            prev = "0" * 64
            for e in es:
                e["prev_hash"] = prev; e["self_hash"] = digest("sha256", e); prev = e["self_hash"]
            self.assertEqual(run(text(es))["verdict"], "PASS")

    def test_present_with_null_or_another_type_is_not_missing(self):
        # present with another JSON type: bad_type (SPEC v0.17 §2.1), never missing_field
        for k in ("ts", "data"):
            for v in (None, 0, "", [], {}, True, "not a date"):
                r = run(text(chain(3, extra={k: v})))
                with self.subTest(k=k, v=v):
                    self.assertFalse([x for x in reasons(r) if x.startswith("missing_field:")], r)


    def test_wrong_type_idx_prev_self_still_fail(self):
        for k, v in (("idx", "1"), ("idx", None), ("prev_hash", None), ("prev_hash", 0)):
            r = run(text(chain(3, extra={k: v})))
            with self.subTest(k=k, v=v):
                self.assertEqual(r["verdict"], "FAIL")
                self.assertFalse([x for x in reasons(r) if x.startswith("missing_field:")])

    def test_duplicates_orders_escapes(self):
        es = chain(3, drop=("ts",))
        line = json.dumps(es[1])
        dup = line.replace('"idx": 1', '"idx": 1, "idx": 1', 1)                     # a duplicate does not stand in for a missing key
        self.assertEqual(run(text(es[:1]) + dup + "\n" + text(es[2:]))["verdict"], "FAIL")
        rng = random.Random(self.SEED + 2)
        for _ in range(30):                                                         # key order in the file never matters
            for drop in ((), ("data",), ("ts", "data")):
                es = chain(3, drop=drop)
                shuffled = []
                for e in es:
                    items = list(e.items()); rng.shuffle(items); shuffled.append(dict(items))
                r = run(text(shuffled))
                self.assertEqual(r["verdict"], "FAIL" if drop else "PASS")
                if drop:
                    self.assertIn("missing_field:" + ",".join(sorted(drop)), reasons(r))
        es = chain(3)
        esc = json.dumps(es[1]).replace('"ts":', '"\\u0074\\u0073":', 1)              # an escaped `ts` is `ts`: present
        self.assertEqual(run(text(es[:1]) + esc + "\n" + text(es[2:]))["verdict"], "PASS")

    def test_crlf_line_ends_are_whitespace(self):
        # jsonlines.org (read 2026-12-06): '\r\n' is supported because whitespace around the JSON value is ignored
        self.assertEqual(run(text(chain(3), eol="\r\n"))["verdict"], "PASS")
        r = run(text(chain(3, drop=("data",)), eol="\r\n"))
        self.assertEqual(r["verdict"], "FAIL"); self.assertIn("missing_field:data", reasons(r))


class TestTypes(unittest.TestCase):
    """SPEC v0.17 §2.1: a present `ts` is a string, a present `data` an object; another JSON type is `bad_type:<keys>`.
    The CONTENT of `ts` (ISO-8601) is not checked: §2 describes it, no rule of §5 makes it normative."""
    WRONG = {"ts": [None, 0, -1, True, False, [], ["2026-12-06T08:00:00Z"], {}, {"t": "x"}],
             "data": [None, 0, True, "", "x", [], [1, 2], ["n", 1]]}

    def test_every_wrong_type_every_position_both_profiles(self):
        n = 0
        for algo in ("sha256", "sha3_256"):
            for at in range(3):
                for k, vals in self.WRONG.items():
                    for v in vals:
                        r = run(text(chain(3, algo, at=at, extra={k: v})))
                        with self.subTest(algo=algo, at=at, k=k, v=v):
                            self.assertEqual(r["verdict"], "FAIL")
                            self.assertEqual(reasons(r), ["bad_type:" + k])
                            self.assertEqual(r["failure_classes"]["format"]["bad_type"], 1)
                        n += 1
        self.assertEqual(n, 2 * 3 * 17)

    def test_both_wrong_are_named_together_and_with_the_other_rules(self):
        r = run(text(chain(3, extra={"ts": 1, "data": "x", "zz": 1}, drop=("idx",))))
        self.assertEqual(r["verdict"], "FAIL")
        self.assertEqual(reasons(r), ["unknown_field:zz", "missing_field:idx", "bad_type:data,ts"])

    def test_right_types_pass_whatever_their_content(self):
        for extra in ({"ts": ""}, {"ts": "not a date"}, {"ts": "t"}, {"data": {}}, {"data": {"ts": 1, "data": []}}):
            with self.subTest(extra=extra):
                self.assertEqual(run(text(chain(3, extra=extra)))["verdict"], "PASS")


class TestSigner(unittest.TestCase):
    def setUp(self):
        try:
            import signer  # noqa: F401
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: F401
        except ImportError:
            self.skipTest("cryptography not installed")

    def test_signed_entry_without_a_core_field_fails_signature_verification(self):
        import base64
        import signer
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        k = Ed25519PrivateKey.generate()
        pk = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        for drop in (("ts",), ("data",), ("data", "ts")):
            es = chain(3, drop=drop)
            for e in es:
                e["signature"] = base64.b64encode(k.sign(e["self_hash"].encode())).decode(); e["signer"] = pk
            r = signer.verify_ledger_signatures(es, pk)
            with self.subTest(drop=drop):
                self.assertFalse(r["ok"])
                self.assertIn({"idx": 1, "reason": "missing_field:" + ",".join(drop)}, r["failures"])

    def test_signed_entry_with_a_wrong_type_fails_and_is_not_signed(self):
        import base64
        import signer
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        k = Ed25519PrivateKey.generate()
        pk = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        es = chain(3, extra={"data": [1]})
        for e in es:
            e["signature"] = base64.b64encode(k.sign(e["self_hash"].encode())).decode(); e["signer"] = pk
        r = signer.verify_ledger_signatures(es, pk)
        self.assertFalse(r["ok"])
        self.assertIn({"idx": 1, "reason": "bad_type:data"}, r["failures"])

    def test_sign_refuses_an_entry_without_a_core_field(self):
        import signer
        d = tempfile.mkdtemp(prefix="cv-missing-")
        try:
            led, out, key = (os.path.join(d, x) for x in ("l.jsonl", "o.jsonl", "k.seed"))
            signer.keygen(key)
            for drop, extra, why in ((("ts",), None, "core field(s) missing"), ((), {"ts": 1}, "of the wrong type")):
                with open(led, "w", encoding="utf-8", newline="") as f:
                    f.write(text(chain(3, drop=drop, extra=extra)))
                with self.assertRaises(ValueError) as cm:
                    signer.sign_ledger(led, out, key)
                self.assertIn(why, str(cm.exception))
                self.assertFalse(os.path.exists(out))
        finally:
            import shutil
            shutil.rmtree(d, ignore_errors=True)


class TestSignerEveryField(unittest.TestCase):
    """signer.py on every core field, not only `ts` and `data` (review of 93998b0: the lists of fields in sign and in
    verify could lose `idx`, `prev_hash`, `self_hash` or `data` with every test green)."""
    def setUp(self):
        try:
            import signer  # noqa: F401
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: F401
        except ImportError:
            self.skipTest("cryptography not installed")

    def test_verify_names_every_subset_once_and_does_not_count_the_entry(self):
        import base64
        import signer
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        k = Ed25519PrivateKey.generate()
        pk = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        for r_ in range(1, len(CORE) + 1):
            for drop in itertools.combinations(CORE, r_):
                es = chain(3, drop=drop)
                for e in es:   # a signature over the hash the entry has, or would have: only the rule can fail it
                    e["signature"] = base64.b64encode(k.sign(digest("sha256", e).encode())).decode(); e["signer"] = pk
                r = signer.verify_ledger_signatures(es, pk)
                with self.subTest(drop=drop):
                    self.assertFalse(r["ok"])
                    self.assertEqual(r["failures"], [{"idx": 1, "reason": "missing_field:" + ",".join(drop)}])
                    self.assertEqual(r["verified"], 2)   # the entry is not verified after its failure
        for extra, why in (({"ts": 1}, "bad_type:ts"), ({"data": [1]}, "bad_type:data"), ({"ts": None, "data": None}, "bad_type:data,ts")):
            es = chain(3, extra=extra)
            for e in es:
                e["signature"] = base64.b64encode(k.sign(e["self_hash"].encode())).decode(); e["signer"] = pk
            r = signer.verify_ledger_signatures(es, pk)
            with self.subTest(extra=extra):
                self.assertEqual(r["failures"], [{"idx": 1, "reason": why}])
                self.assertEqual(r["verified"], 2)

    def test_sign_refuses_every_subset_and_names_it_in_code_point_order(self):
        import shutil
        import signer
        d = tempfile.mkdtemp(prefix="cv-missing-sign-")
        try:
            led, out, key = (os.path.join(d, x) for x in ("l.jsonl", "o.jsonl", "k.seed"))
            signer.keygen(key)
            four = ("data", "idx", "prev_hash", "ts")   # an absent self_hash has its own refusal, as before
            for r_ in range(1, len(four) + 1):
                for drop in itertools.combinations(four, r_):
                    with open(led, "w", encoding="utf-8", newline="") as f:
                        f.write(text(chain(3, drop=drop)))
                    with self.subTest(drop=drop):
                        with self.assertRaises(ValueError) as cm:
                            signer.sign_ledger(led, out, key)
                        self.assertTrue(str(cm.exception).endswith("core field(s) missing (SPEC §2.1): " + ", ".join(drop)),
                                        str(cm.exception))
                        self.assertFalse(os.path.exists(out))
            for extra, names in (({"data": [1]}, "data"), ({"data": None, "ts": 5}, "data, ts")):
                with open(led, "w", encoding="utf-8", newline="") as f:
                    f.write(text(chain(3, extra=extra)))
                with self.subTest(extra=extra):
                    with self.assertRaises(ValueError) as cm:
                        signer.sign_ledger(led, out, key)
                    self.assertTrue(str(cm.exception).endswith("of the wrong type (SPEC §2.1): " + names), str(cm.exception))
                    self.assertFalse(os.path.exists(out))
        finally:
            shutil.rmtree(d, ignore_errors=True)


class TestIdxOfTheFailure(unittest.TestCase):
    def test_schema_failure_carries_the_idx_the_entry_declares(self):
        # entry at position 1 declares idx 7: the failure names 7 (as unknown_field does), not the position
        for drop, extra, why in ((("ts",), {"idx": 7}, "missing_field:ts"), ((), {"idx": 7, "data": [1]}, "bad_type:data")):
            r = run(text(chain(3, drop=drop, extra=extra)))
            with self.subTest(why=why):
                self.assertIn({"idx": 7, "reason": why}, r["schema_failures"])


class TestWriters(unittest.TestCase):
    """What this repository writes, it verifies: the Ingestor refuses data that is not a JSON object (review of 93998b0:
    it wrote the entry, and verify_archive then failed the archive with bad_type:data)."""
    def test_ingestor_refuses_data_that_is_not_an_object(self):
        import shutil
        import cryptovalid_ingest as I
        d = tempfile.mkdtemp(prefix="cv-missing-ingest-")
        try:
            w = I.Ingestor(d, fsync=False)
            for data in ([1], [], "x", "", None, 5, 0, True):
                with self.subTest(data=data), self.assertRaisesRegex(ValueError, "not a JSON object"):
                    w.append(data)
            w.append({})
            w.append({"a": [1, "x", None]})
            w.close()
            r = I.verify_archive(d)
            self.assertTrue(r["ok"], r)
        finally:
            shutil.rmtree(d, ignore_errors=True)


class TestOtherVerifiers(unittest.TestCase):
    """The JS verifier (Node is required by the CI of every cell that runs it) on every subset: the same verdict and reason."""
    def test_js_every_subset(self):
        import shutil
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        js = os.path.join(HERE, "verifiers", "js", "cvverify.mjs")
        d = tempfile.mkdtemp(prefix="cv-missing-js-")
        try:
            for r_ in range(1, len(CORE) + 1):
                for drop in itertools.combinations(CORE, r_):
                    p = os.path.join(d, "l.jsonl")
                    with open(p, "w", encoding="utf-8", newline="") as f:
                        f.write(text(chain(3, drop=drop)))
                    o = json.loads(subprocess.run([node, js, p], capture_output=True, text=True, encoding="utf-8", timeout=60).stdout)
                    with self.subTest(drop=drop):
                        self.assertEqual(o["verdict"], "FAIL")
                        self.assertIn("missing_field:" + ",".join(drop), [x["reason"] for x in o["schema_failures"]])
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)

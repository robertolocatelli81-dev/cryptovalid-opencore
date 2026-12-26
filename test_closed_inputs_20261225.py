#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""0.34.0, SPEC v0.23: §10 "Forms of the manifest", §16 rules 6 and 7, §17 rule 6, §30 (NaN, Infinity, -Infinity).
Up to 0.33.1 a pack with NaN or a value of any type in the members nothing read was valid, a witness with the name or the
key of the log counted, and so did one public key under two names; a misspelt member of an attestation was dropped."""
import base64
import copy
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
import cryptovalid_checkpoint as C  # noqa: E402
import cryptovalid_heterogeneous as H  # noqa: E402
import cryptovalid_pruning_probe as P  # noqa: E402
import cryptovalid_solana as S  # noqa: E402
import cryptovalid_witness as W  # noqa: E402
import eidas_ledger_check as E  # noqa: E402
import evidence_pack as EP  # noqa: E402
import signer  # noqa: E402
import verifier  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False
if os.environ.get("CV_REQUIRE_CRYPTO") == "1" and not HAVE_CRYPTO:
    raise SystemExit("CV_REQUIRE_CRYPTO=1 but `cryptography` is missing: the cases that need it would be skipped")

KEY = "ab" * 32
PQ = base64.b64encode(bytes(signer.PQ_PK_LEN)).decode()
NAN, INF, NINF = float("nan"), float("inf"), float("-inf")   # json.dumps writes NaN, Infinity, -Infinity
VALUES = [None, True, False, 0, 1, -1, 1.5, "", "x", "\ud800", [], [1], [None], ["x"], [KEY], [KEY.upper()], [KEY, 5], [int("1" * 64)], [PQ],
          [KEY[:-1]], [KEY + "a"], [PQ[:-4]], {}, {"a": 1}, NAN, INF, NINF, [NAN], {"a": [NINF]}, "PASS", "pass", "LINKED", "protected", KEY,
          "2026-12-25T10:00:00Z", "2026-02-30T10:00:00Z", "2026-12-25T24:00:00Z", "2026-12-25 10:00:00Z", "2026-12-25T1:02:03Z",
          "2026-12-25T10:00:00Z\n", "2026-12-25T10:00:00+00:00", "٢٠٢٦-12-25T10:00:00Z"]


def _text(v):
    return isinstance(v, str) and v != "\ud800"


def _bool(v):
    return v is True or v is False


# the table of SPEC §10, written from its text: member → (does the value have the form, may the member be absent)
TOP = {"subject": (_text, False), "honest_scope": (_text, False),
       "created_utc": (lambda v: v == "2026-12-25T10:00:00Z", False),
       "signer_pubkeys": (lambda v: v in ([], [KEY], [KEY.upper()]), False)}
LEDGER = {"hash_verdict": (lambda v: v in ("PASS", "LINKED"), False),
          "chain_integrity": (lambda v: v is None or _bool(v), False),
          "signatures_ok": (_bool, True), "signers": (lambda v: v in ([], [KEY], [KEY.upper()]), True),
          "pq_status": (lambda v: v == "protected", True), "pq_signers": (lambda v: v in ([], [PQ]), True)}


class Manifest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.d, True)
        cls.pack = os.path.join(cls.d, "p")
        EP.build_pack([os.path.join(ROOT, "examples", "sample_ledger.jsonl")], cls.pack, subject="s")
        cls.path = os.path.join(cls.pack, "MANIFEST.json")
        with open(cls.path, encoding="utf-8") as f:
            cls.man = json.load(f)

    def verify(self, man):
        """the pack with this manifest, its digest recomputed as anyone can"""
        man = copy.deepcopy(man)
        man["manifest_digest_sha256"] = hashlib.sha256(EP._canon(
            {k: v for k, v in man.items() if k not in ("manifest_digest_sha256", "rfc3161_timestamp")})).hexdigest()
        with open(self.path, "w", encoding="utf-8", newline="") as f:
            json.dump(man, f)
        return EP.verify_pack(self.pack)

    def expect(self, man, good, label, absent=False):
        r = self.verify(man)
        if good:
            self.assertTrue(r["valid"], (label, r.get("error")))
        else:
            self.assertEqual((r["valid"], r["admission"], r["refusal_class"], r["states"]), (False, "refused", "malformed", None), label)
            if absent:
                self.assertEqual(r["error"], f"manifest_missing_member: {label}")

    def test_every_member_every_value(self):
        self.expect(self.man, True, "the pack as built")
        accepted = 0
        for table, get, where in ((TOP, lambda m: m, ""), (LEDGER, lambda m: m["ledgers"][0], "ledgers[0].")):
            for member, (form, optional) in table.items():
                m = copy.deepcopy(self.man)
                get(m).pop(member, None)
                self.expect(m, optional, where + member, absent=not optional)
                for v in VALUES:
                    m = copy.deepcopy(self.man)
                    get(m)[member] = v
                    good = form(v)
                    accepted += good
                    self.expect(m, good, (where + member, v))
        self.assertGreater(accepted, 20)   # the bench reaches accepted values too

    def test_ledgers_is_there_and_a_list(self):
        for v in (None, {}, "x", 1, NAN):
            self.expect({**self.man, "ledgers": v}, False, v)
        self.expect({k: v for k, v in self.man.items() if k != "ledgers"}, False, "ledgers", absent=True)

    def test_pq_protected_is_a_boolean(self):
        for v in (1, 0, 1.0, "true", NAN):   # 1 == True in Python: 0.33.1 took it
            m = copy.deepcopy(self.man)
            m["ledgers"][0]["pq_protected"] = v
            self.expect(m, False, v)

    def test_every_status_the_builder_writes(self):
        for member, values in (("hash_verdict", ("PASS", "FAIL", "LINKED")),
                               ("pq_status", ("absent", "protected", "unpinned", "unverifiable", "partial", "classical_broken",
                                              "invalid", "missing"))):
            for v in values:
                m = copy.deepcopy(self.man)
                m["ledgers"][0][member] = v
                self.expect(m, True, v)
        import inspect
        import re
        written = set(re.findall(r'"pq_status": *"(\w+)"', inspect.getsource(signer)))
        written |= set(re.findall(r'pq_status = "(\w+)"', inspect.getsource(signer)))
        self.assertLessEqual(written, set(EP.PQ_STATUSES))

    def test_a_number_that_overflows_is_a_number(self):
        with open(self.path, "w", encoding="utf-8", newline="") as f:
            f.write(json.dumps(self.man).replace('"subject": "s"', '"subject": 1e999'))
        self.assertIn("manifest_bad_type: subject", EP.verify_pack(self.pack)["error"])


class Build(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.led = os.path.join(ROOT, "examples", "sample_ledger.jsonl")
        self.out = os.path.join(self.d, "p")

    def test_subject_refused_before_anything_is_written(self):
        for v in (None, 1, NAN, True, b"x", ["x"], {}, "a\ud800"):
            with self.assertRaises(EP.PackInputRefused, msg=repr(v)):
                EP.build_pack([self.led], self.out, subject=v)
            self.assertFalse(os.path.exists(self.out), repr(v))
        for v in ("", "è 😀"):
            out = os.path.join(self.d, "q" + str(len(v)))
            EP.build_pack([self.led], out, subject=v)
            self.assertTrue(EP.verify_pack(out)["valid"])

    def test_head_of_a_damaged_ledger(self):
        with open(self.led, encoding="utf-8") as f:
            lines = [json.loads(x) for x in f if x.strip()]
        for i, head in enumerate((5, NAN, ["x"], True, "\ud800")):
            led = os.path.join(self.d, f"l{i}.jsonl")
            with open(led, "w", encoding="utf-8", newline="") as f:
                f.write("".join(json.dumps(x) + "\n" for x in lines[:-1] + [{**lines[-1], "self_hash": head}]))
            EP.build_pack([led], self.out + str(i))
            with open(os.path.join(self.out + str(i), "MANIFEST.json"), encoding="utf-8") as f:
                man = json.load(f)
            self.assertIsNone(man["ledgers"][0]["head_self_hash"])
            self.assertEqual(man["ledgers"][0]["entries"], len(lines))
            r = EP.verify_pack(self.out + str(i))
            self.assertEqual((r["admission"], r["valid"]), ("admitted", False), head)   # tampered, not unreadable


class NotJson(unittest.TestCase):
    def test_the_one_reader(self):
        for c in ("NaN", "Infinity", "-Infinity"):
            for t in (c, f"[{c}]", f'{{"a": [{{"b": {c}}}]}}'):
                for enc in ("utf-8", "utf-16", "utf-32"):
                    with self.assertRaisesRegex(ValueError, "is not JSON"):
                        verifier.json_loads_bounded(t.encode(enc))
                with self.assertRaisesRegex(ValueError, "is not JSON"):
                    verifier.json_loads_bounded(t)
            self.assertEqual(verifier.json_loads_bounded(f'["{c}", -1.5e3, null]'), [c, -1500.0, None])


@unittest.skipUnless(HAVE_CRYPTO, "cryptography missing")
class Witnesses(unittest.TestCase):
    LOG = "log.example/a"

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.s = {n: bytes([i]) * 32 for i, n in enumerate(("log", "log2", "w1", "w2"), 1)}
        self.lv = C.vkey(self.LOG, C.TYPE_ED25519, C.pubkey_from_seed(self.s["log"]))
        self.note = C.sign_note(C.checkpoint_text(self.LOG, 1, bytes(32)), self.LOG, self.s["log"])

    def wit(self, name, seed):
        return C.vkey(name, C.TYPE_COSIG_V1, C.pubkey_from_seed(self.s[seed]))

    def cosigned(self, *who):
        n = self.note
        for name, seed in who:
            n = C.cosign_v1(n, name, self.s[seed], 1000)
        return n

    def test_relying_party(self):
        good = [("w1.example", "w1"), ("w2.example", "w2")]
        r = W.verify_witnessed(self.cosigned(*good), self.lv, [self.wit(*g) for g in good], 2)
        self.assertEqual((r["stato"], len(r["witnesses"])), ("OK", 2))
        for who, message in (((self.LOG, "log2"), "name of the log"), ((self.LOG, "log"), "name of the log"),
                             (("other.example", "log"), "does not witness itself"), (("again.example", "w1"), "two witness names")):
            note = self.cosigned(good[0], who)
            for ws in ([good[0], who], [who, good[0]]):
                with self.assertRaisesRegex(C.NoteError, message):
                    W.verify_witnessed(note, self.lv, [self.wit(*w) for w in ws], 1)
            r = W.verify_witnessed(note, self.lv, [self.wit(*good[0])], 1)   # the line in the note disturbs nobody
            self.assertEqual((r["stato"], r["witnesses"]), ("OK", ["w1.example"]))
        two = [self.wit("w1.example", "w1"), self.wit("w1.example", "w2"), self.wit("w1.example", "w1")]   # one name, two keys
        r = W.verify_witnessed(self.cosigned(good[0], ("w1.example", "w2")), self.lv, two, 1)
        self.assertEqual((r["stato"], r["witnesses"]), ("OK", ["w1.example"]))

    def test_the_expected_origin_is_a_name_of_the_log(self):
        key = "signer.example/k"
        lv = C.vkey(key, C.TYPE_ED25519, C.pubkey_from_seed(self.s["log"]))
        note = C.cosign_v1(C.sign_note(C.checkpoint_text(self.LOG, 1, bytes(32)), key, self.s["log"]), self.LOG, self.s["w1"], 1000)
        for name in (key, self.LOG):
            with self.assertRaisesRegex(C.NoteError, "name of the log"):
                W.verify_witnessed(note, lv, [self.wit(name, "w1")], 1, expected_origin=self.LOG)
            with self.assertRaisesRegex(C.NoteError, "name of the log"):   # before the round trip (port 9)
                W.submit_checkpoint("http://127.0.0.1:9/", note, [], [self.wit(name, "w1")], lv, expected_origin=self.LOG)

    def test_witness_side(self):
        state = os.path.join(self.d, "s")
        with self.assertRaisesRegex(C.NoteError, "name of the log"):
            W.witness_cosign(state, self.note, [self.lv], self.LOG, self.s["w1"])
        self.assertFalse(os.path.exists(state))
        with self.assertRaisesRegex(C.NoteError, "name of the log"):
            W.WitnessService(state, self.LOG, self.s["w1"], [self.lv])
        key = C.vkey("signer.example/k", C.TYPE_ED25519, C.pubkey_from_seed(self.s["log"]))
        for name in (self.LOG, "signer.example/k"):
            with self.assertRaisesRegex(C.NoteError, "name of the log"):
                W.WitnessService(state, name, self.s["w1"], [], {self.LOG: key})
        note = C.sign_note(C.checkpoint_text(self.LOG, 1, bytes(32)), "signer.example/k", self.s["log"])
        with self.assertRaisesRegex(C.NoteError, "name of the log"):   # the origin of the checkpoint, not the key's name
            W.witness_cosign(state, note, [key], self.LOG, self.s["w1"], expected_origin=self.LOG)
        self.assertFalse(os.path.exists(state))
        W.WitnessService(state, "w1.example", self.s["w1"], [self.lv], {"b.example": key})


class ClosedArguments(unittest.TestCase):
    def test_deployment(self):
        led = os.path.join(ROOT, "examples", "sample_ledger.jsonl")
        for bad in ({"qtsp_timestamp": True}, {"provider_is_qtsp": True, "": 1}, ["qtsp_timestamps"], "x", [], 0):
            for f in (E.assess, lambda p, d: E.practice_statement(p, "x", d)):
                with self.assertRaisesRegex(ValueError, "deployment"):
                    f(led, bad)
        for good in (None, {}, {"qtsp_timestamps": True, "provider_is_qtsp": True}):
            E.assess(led, good)
            self.assertIn("Statement", E.practice_statement(led, "x", good))

    def test_attestation(self):
        seen = []
        with mock.patch.object(S, "verify_solana_anchor", side_effect=lambda *a, **k: seen.append(k) or {"ok": True}):
            trust = {"solana": {"min_witnesses": 1}}   # the caller's: SPEC §17 rule 7
            good = {"domain": "solana", "signature": "s", "expected_signer": "a", "rpcs": ["r"], "timeout": 1, "min_witnesses": 1}
            self.assertTrue(H.verify_heterogeneous_anchor("0" * 64, [good], 1, trust=trust)["ok"])
            self.assertEqual(seen[0]["expected_signer"], "a")
            for name in ("expectedSigner", "expected_signer ", "signer", ""):
                r = H.verify_heterogeneous_anchor("0" * 64, [{"domain": "solana", "signature": "s", name: "a"}], 1, trust=trust)
                self.assertFalse(r["ok"], name)
                self.assertIn("a member outside signature", r["per_domain"][0]["note"])
        r = H.verify_heterogeneous_anchor("0" * 64, [{"domain": "rfc3161", "token_der": b"", "tsa_cert": ["x"]}], 1)
        self.assertIn("a member outside token_der", r["per_domain"][0]["note"])

    def test_one_endpoint_given_twice_is_one_witness(self):
        digest = "a" * 64
        fetched = {"rpc": "u", "reachable": True, "genesis": S.MAINNET_GENESIS, "tx": {"meta": {"err": None}}}
        with mock.patch.object(S, "_fetch_one", side_effect=lambda rpc, *a: {**fetched, "rpc": rpc}), \
                mock.patch.object(S, "_extract_memo_digests", return_value={digest}), \
                mock.patch.object(S, "_tx_signer", return_value="k"):
            self.assertTrue(S.verify_solana_anchor("s", digest, rpcs=("u", "v"), min_witnesses=2)["ok"])
            self.assertFalse(S.verify_solana_anchor("s", digest, rpcs=("u", "u"), min_witnesses=2)["ok"])
        with mock.patch.object(P, "_rpc", return_value={"result": {"slot": 1}}):
            self.assertEqual([P.probe_retention("s", rpcs=x)["verdict"] for x in (("u", "v"), ("u", "u"))],
                             ["retained", "single-witness"])


class Command(unittest.TestCase):
    def test_a_refused_pack_is_one_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            pack = os.path.join(d, "p")
            EP.build_pack([os.path.join(ROOT, "examples", "sample_ledger.jsonl")], pack)
            path = os.path.join(pack, "MANIFEST.json")
            with open(path, encoding="utf-8") as f:
                man = json.load(f)
            man["subject"] = NAN
            with open(path, "w", encoding="utf-8", newline="") as f:
                json.dump(man, f)
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = EP.main(["verify", pack])
            r = json.loads(out.getvalue())
            self.assertEqual((code, r["valid"], r["refusal_class"], r["error"], err.getvalue()),
                             (1, False, "malformed", "manifest_not_json: ValueError", ""))


if __name__ == "__main__":
    unittest.main()

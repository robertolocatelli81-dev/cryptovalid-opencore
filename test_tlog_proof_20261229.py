#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SPEC §38, C2SP tlog-proof (c2sp.org/tlog-proof@v1, C2SP commit 09f3e519, 2026-11-11).

The expected answers come from the specification; `TestOracle` asks the same questions to filippo.io/torchwood VerifyProof
(verifiers/tile_oracle). CV_REQUIRE_GO_ORACLE=1 makes a missing Go an error."""
import base64
import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import cryptovalid_checkpoint as C
import cryptovalid_merkle as M
import cryptovalid_witness as W

HERE = os.path.dirname(os.path.abspath(__file__))
HAVE_ED = C._ed()[0] is not None
HAVE_PQ = C._mldsa() is not None
ORIGIN = "example.com/log"
SEED = {n: bytes([i + 1]) * 32 for i, n in enumerate((ORIGIN, "w1.example", "w2.example", "other.example/log"))}
HEADER = "c2sp.org/tlog-proof@v1\n"


def b64(b):
    return base64.b64encode(b).decode("ascii")


def log_key(name=ORIGIN):
    return C.vkey(name, C.TYPE_ED25519, C.pubkey_from_seed(SEED[name]))


def wit_key(name):
    return C.vkey(name, C.TYPE_COSIG_V1, C.pubkey_from_seed(SEED[name]))


def entries(n):
    return [b"entry %d" % i for i in range(n)]


def note(leaves, witnesses=(), origin=ORIGIN, extensions=None):
    n = C.sign_note(C.checkpoint_text(origin, len(leaves), M.mth(leaves), extensions), origin, SEED[origin])
    for i, w in enumerate(witnesses):
        n = C.cosign_v1(n, w, SEED[w], 1_798_000_000 + i)
    return n


def proof(leaves, i, signed=None, extra=None, path=None, index=None):
    path = M.inclusion_proof(i, leaves) if path is None else path
    head = HEADER + ("" if extra is None else f"extra {b64(extra)}\n") + f"index {i if index is None else index}\n"
    return (head + "".join(b64(h) + "\n" for h in path) + "\n").encode("ascii") + (signed or note(leaves))


def ask(p, leaf, **kw):
    return C.verify_tlog_proof(p, M.leaf_hash(leaf), kw.pop("log", [log_key()]), **kw)


@unittest.skipUnless(HAVE_ED, "signatures need cryptography")
class TestReading(unittest.TestCase):
    def refused(self, r, why, stato="NON_VALIDA"):
        self.assertEqual(r["stato"], stato, r)
        self.assertIn(why, r["motivo"])
        self.assertIsNone(r["root_sha256"], r)

    def test_every_leaf_of_every_small_tree(self):
        for n in range(1, 18):
            leaves = entries(n)
            signed = note(leaves)
            for i in range(n):
                r = ask(proof(leaves, i, signed), leaves[i])
                self.assertEqual((r["stato"], r["index"], r["tree_size"], r["root_sha256"], r["pq_outcome"]),
                                 ("OK", i, n, M.mth(leaves).hex(), "none"))
                self.refused(ask(proof(leaves, i, signed), b"another entry"), "inclusion_proof_invalid")
                if n > 1:
                    self.refused(ask(proof(leaves, i, signed, index=(i + 1) % n), leaves[i]), "inclusion_proof_invalid")

    def test_a_proof_of_the_wrong_length(self):
        leaves = entries(6)
        path = M.inclusion_proof(2, leaves)
        for p in (path[:-1], path + [bytes(32)], [], path[::-1]):
            self.refused(ask(proof(leaves, 2, path=p), leaves[2]), "inclusion_proof_invalid")

    def test_an_index_outside_the_tree(self):
        leaves = entries(3)
        for i in (3, 4, 2 ** 63 - 1):
            self.refused(ask(proof(leaves, 0, index=i), leaves[0]), "index_outside_tree")

    def test_the_form_is_closed(self):
        leaves = entries(4)
        good = proof(leaves, 1, extra=b"abcd").decode("utf-8")
        self.assertEqual(ask(good.encode("utf-8"), leaves[1])["stato"], "OK")
        first = b64(M.inclusion_proof(1, leaves)[0])
        loose = first[:-2] + chr(ord(first[-2]) + 1) + "="   # the unused bits of the last character are not zero
        self.assertEqual(base64.b64decode(loose), base64.b64decode(first))
        extra = f"extra {b64(b'abcd')}\n"
        for old, new in ((HEADER, ""), (HEADER, "c2sp.org/tlog-proof@v2\n"), (HEADER, " " + HEADER), (HEADER, HEADER + "\n"),
                         (HEADER, HEADER.replace("\n", "\r\n")), (HEADER, "\ufeff" + HEADER), (extra, extra + extra), (extra, "extra\n"),
                         (extra, "extra YWJjZB==\n"), (extra, "extra YWJjZA\n"), (extra, "Extra YWJj\n"), (extra, "note x\n"),
                         (extra, "extra  YWJj\n"), (extra, "extra \u00e0\n"), ("index 1\n", ""), ("index 1\n", "index 01\n"),
                         ("index 1\n", "index +1\n"), ("index 1\n", "index -1\n"), ("index 1\n", "index 1 \n"),
                         ("index 1\n", "index \u0661\n"), ("index 1\n", "index 1\nindex 1\n"), ("index 1\n", f"index {2 ** 63}\n"),
                         ("index 1\n", "index 1_0\n"), ("index 1\n", "index\n"), (extra + "index 1\n", "index 1\n" + extra),
                         (first, loose), (first, first[:-1]), (first, first + "=="), (first, b64(bytes(31))), (first, b64(bytes(33))),
                         (first, first + "\r"), (first, first + " "), (first, "not base64")):
            with self.subTest(old=old, new=new):
                bad = good.replace(old, new, 1)
                self.assertNotEqual(bad, good)
                self.refused(ask(bad.encode("utf-8"), leaves[1]), "malformed")
        for bad in (b"", b"\n", b"\n\n", HEADER.encode(), HEADER.encode() + b"index 0", HEADER.encode() + b"index 0\n",
                    note(leaves), good.split("\n\n")[0].encode("utf-8")):
            self.refused(ask(bad, leaves[1]), "malformed")

    def test_canonical_base64_in_notes_and_keys(self):
        """signed-note, tlog-checkpoint: decoders MUST reject non-canonical encodings; 0.34.0 read the four"""
        def loose(s):   # the same octets, the unused bits of the last character not zero
            self.assertTrue(s.endswith("="))
            i = len(s.rstrip("=")) - 1
            out = s[:i] + ALPHABET[ALPHABET.index(s[i]) + 1] + s[i + 1:]
            self.assertEqual(base64.b64decode(out), base64.b64decode(s))
            return out
        ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        leaves = entries(3)
        text = C.checkpoint_text(ORIGIN, 3, M.mth(leaves))
        root = text.split("\n")[2]
        with self.assertRaises(C.NoteError):
            C.parse_checkpoint(text.replace(root, loose(root)))
        signed = C.cosign_v1(note(leaves), "w1.example", SEED["w1.example"], 1_798_000_000).decode("utf-8")
        w1 = wit_key("w1.example")
        self.assertEqual(C.verify_note(signed.encode("utf-8"), [w1])["stato"], "OK")
        last = signed.rstrip("\n").split(" ")[-1]           # 4 + 72 bytes: two characters of padding
        self.assertEqual(C.verify_note(signed.replace(last, loose(last)).encode("utf-8"), [w1])["stato"], "NON_VALIDA")
        name, kid, mat = w1.split("+", 2)
        self.assertEqual(len(base64.b64decode(mat)) % 3, 0)   # 33 bytes: an Ed25519 key has no unused bit
        with self.assertRaises(ValueError):
            C.b64decode_strict(loose(b64(b"1234")))

    def test_every_byte_cut_or_changed(self):
        leaves = entries(3)
        good = proof(leaves, 1, extra=b"x")
        self.assertEqual(ask(good, leaves[1])["stato"], "OK")
        a, z = good.index(b"extra ") + 6, good.index(b"\nindex")
        for i in range(len(good)):
            self.assertNotEqual(ask(good[:i], leaves[1])["stato"], "OK", i)
            if not a <= i < z:   # the extra data is signed by nobody, and the receipt says so
                self.assertNotEqual(ask(good[:i] + bytes([good[i] ^ 1]) + good[i + 1:], leaves[1])["stato"], "OK", i)

    def test_the_extra_data_is_reported_as_not_authenticated(self):
        leaves = entries(2)
        for extra in (None, b"", b"purl"):
            r = ask(proof(leaves, 0, extra=extra), leaves[0])
            self.assertEqual((r["stato"], r["extra_b64"], r["extra_authenticated"]),
                             ("OK", None if extra is None else b64(extra), False))

    def test_the_log_and_its_origin(self):
        leaves = entries(3)
        p = proof(leaves, 0)
        self.refused(ask(p, leaves[0], log=[log_key("other.example/log")]), "no signature from a known key")
        self.refused(ask(p, leaves[0], origin="elsewhere.example"), "is not the expected")
        both = [log_key(), log_key("other.example/log")]
        self.assertEqual(ask(p, leaves[0], log=both, origin=ORIGIN)["stato"], "OK")
        self.refused(ask(proof(leaves, 0, note(leaves, origin="other.example/log")), leaves[0], log=both, origin=ORIGIN),
                     "is not the expected")
        with self.assertRaises(C.NoteError):
            ask(p, leaves[0], log=both)
        self.refused(ask(proof(leaves, 0, C.sign_note("not a checkpoint\n", ORIGIN, SEED[ORIGIN])), leaves[0]), "checkpoint text")

    def test_witnesses(self):
        leaves = entries(5)
        w1, w2 = wit_key("w1.example"), wit_key("w2.example")
        none, one, two = (proof(leaves, 4, note(leaves, w)) for w in ((), ("w1.example",), ("w1.example", "w2.example")))
        r = ask(two, leaves[4])
        self.assertEqual((r["stato"], r["witnesses"]), ("OK", []))
        r = ask(two, leaves[4], witness_vkeys=[w1, w2])
        self.assertEqual((r["stato"], r["witnesses"]), ("OK", ["w1.example", "w2.example"]))
        self.refused(ask(one, leaves[4], witness_vkeys=[w1, w2]), "2 required")
        self.assertEqual(ask(one, leaves[4], witness_vkeys=[w1, w2], min_witnesses=1)["witnesses"], ["w1.example"])
        self.refused(ask(none, leaves[4], witness_vkeys=[w1]), "1 required")
        # the witnesses are right and the proof is not, and the reverse: one defect is enough
        self.refused(ask(two, leaves[3], witness_vkeys=[w1, w2]), "inclusion_proof_invalid")
        self.refused(ask(two, leaves[4], witness_vkeys=[w1, w2], origin="elsewhere.example"), "is not the expected")

    def test_the_callers_own_mistakes_raise(self):
        leaves = entries(1)
        p, w1 = proof(leaves, 0), wit_key("w1.example")
        for kw in ({"min_witnesses": 1}, {"witness_vkeys": [w1], "min_witnesses": 0}, {"witness_vkeys": [w1], "min_witnesses": True},
                   {"witness_vkeys": [w1], "min_witnesses": -1}, {"witness_vkeys": [w1], "min_witnesses": "1"},
                   {"witness_vkeys": [log_key()]}, {"log": []}, {"log": [w1]}):
            with self.subTest(kw=str(kw)[:60]), self.assertRaises(C.NoteError):
                ask(p, leaves[0], **kw)
        for h in (b"", bytes(31), "0" * 64, None):
            with self.assertRaises(C.NoteError):
                C.verify_tlog_proof(p, h, [log_key()])

    @unittest.skipUnless(HAVE_PQ, "ML-DSA-44 needs cryptography >= 48")
    def test_the_post_quantum_outcome(self):
        leaves = entries(3)
        seed = bytes([9]) * 32
        pq = C.vkey(ORIGIN, C.TYPE_MLDSA44, C.mldsa44_pubkey_from_seed(seed))
        signed = C.cosign_v1_mldsa44(note(leaves), ORIGIN, seed, 1_798_000_000)
        p = proof(leaves, 1, signed)
        self.assertEqual(ask(p, leaves[1])["pq_outcome"], "not_checked")
        self.assertEqual(ask(p, leaves[1], log=[log_key(), pq])["pq_outcome"], "protected")
        self.assertEqual(ask(proof(leaves, 1), leaves[1], log=[log_key(), pq])["pq_outcome"], "none")
        r = ask(proof(leaves, 1, signed[:-9] + (b"AAAA" if signed[-9:-5] != b"AAAA" else b"BBBB") + signed[-5:]), leaves[1],
                log=[log_key(), pq])
        self.assertEqual((r["stato"], r["pq_outcome"]), ("NON_VALIDA", "failed"))
        # an extension line that only the ML-DSA-44 signature accompanies is signed by nobody (SPEC §16 rule 5)
        ext = C.cosign_v1_mldsa44(note(leaves, extensions=["ext"]), ORIGIN, seed, 1_798_000_000)
        self.refused(ask(proof(leaves, 1, ext), leaves[1], log=[pq]), "extension lines")
        # with the Ed25519 signature too the proof holds, and the extension line is under Ed25519 alone: `partial`
        r = ask(proof(leaves, 1, ext), leaves[1], log=[log_key(), pq])
        self.assertEqual((r["stato"], r["pq_outcome"]), ("OK", "partial"))


@unittest.skipUnless(HAVE_ED, "signatures need cryptography")
class TestCommand(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.leaves = entries(4)
        self.leaf = self.write("leaf", self.leaves[2])
        self.p = self.write("a.tlog-proof", proof(self.leaves, 2, note(self.leaves, ("w1.example",))))

    def write(self, name, data):
        path = os.path.join(self.d, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def run_(self, *args):
        r = subprocess.run([sys.executable, os.path.join(HERE, "verify_evidence.py"), "tlog-proof", *args], capture_output=True,
                           text=True, encoding="utf-8", timeout=120)
        self.assertNotIn("Traceback", r.stderr)
        return r.returncode, r.stdout, r.stderr

    def test_the_command(self):
        h, w = M.leaf_hash(self.leaves[2]).hex(), wit_key("w1.example")
        for args in (["--leaf", self.leaf], ["--leaf-hash", h], ["--leaf", self.leaf, "--witness-vkey", w],
                     ["--leaf", self.leaf, "--witness-vkey", w, "--min-witnesses", "1"], ["--leaf", self.leaf, "--origin", ORIGIN]):
            rc, out, _ = self.run_(self.p, "--vkey", log_key(), *args)
            self.assertEqual((rc, json.loads(out)["stato"]), (0, "OK"), args)
        self.assertEqual(self.run_(self.p, "--vkey", log_key(), "--leaf", self.p)[0], 1)
        self.assertEqual(self.run_(self.p, "--vkey", log_key(), "--leaf", self.leaf, "--strict-pq")[0], 3)
        self.assertEqual(self.run_(self.p, "--vkey", log_key(), "--leaf", self.p, "--strict-pq")[0], 1)

    def test_usage(self):
        k = ["--vkey", log_key()]
        for args in ([*k], ["--leaf", self.leaf], [*k, "--leaf", self.leaf, "--leaf-hash", "0" * 64], [*k, "--leaf-hash", "0" * 63],
                     [*k, "--leaf-hash", "A" * 64], [*k, "--leaf", self.leaf, "--min-witnesses", "0"],
                     [*k, "--leaf", self.leaf, "--min-witnesses", "1"], [*k, "--leaf", os.path.join(self.d, "no")], [*k, "--leaf", self.d],
                     ["--vkey", "x+1+2", "--leaf", self.leaf], [*k, "--leaf", self.leaf, "--witness-vkey", log_key()]):
            self.assertEqual(self.run_(self.p, *args)[0], 2, args)
        self.assertEqual(self.run_(self.d, *k, "--leaf", self.leaf)[0], 2)

    def test_the_module_answers_the_same(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc = C.main(["tlog-proof", self.p, "--vkey", log_key(), "--leaf", self.leaf])
        self.assertEqual((rc, out.getvalue()), self.run_(self.p, "--vkey", log_key(), "--leaf", self.leaf)[:2])


class TestFactlog(unittest.TestCase):
    """files that another program wrote: hupe1980/factlog at 06512dc (MIT or Apache-2.0), spec/vectors/factlog/README.md"""
    DIR = os.path.join(HERE, "spec", "vectors", "factlog")

    def setUp(self):
        self.b = {}
        with open(os.path.join(self.DIR, "SHA256SUMS"), encoding="utf-8") as f:
            sums = dict(reversed(line.split()) for line in f)
        self.assertEqual({"./" + n for n in os.listdir(self.DIR)} - {"./README.md", "./SHA256SUMS"}, set(sums))
        for name, want in sums.items():
            with open(os.path.join(self.DIR, name), "rb") as f:
                self.b[name[2:]] = f.read()
            self.assertEqual(hashlib.sha256(self.b[name[2:]]).hexdigest(), want, name)
        self.pq, self.ed = self.b["checkpoint.vkeys"].decode("ascii").split()   # the ML-DSA-44 key first
        self.leaves = [bytes.fromhex(x.split()[2]) for x in self.b["intact.leaves"].decode("utf-8").splitlines() if " leaf " in x]
        self.assertEqual(len(self.leaves), 6)

    def test_the_reader(self):
        p = C.parse_tlog_proof(self.b["record-3.tlog-proof"])
        self.assertEqual((p["index"], len(p["proof"]), len(p["extra"]), p["proof"][0]), (2, 3, 256, self.leaves[3]))

    @unittest.skipUnless(HAVE_ED, "signatures need cryptography")
    def test_the_proof_holds_for_its_record_only(self):
        proof, root = self.b["record-3.tlog-proof"], self.b["intact.leaves"].decode("utf-8").split()[-1]
        r = C.verify_tlog_proof(proof, self.leaves[2], [self.ed])
        self.assertEqual((r["stato"], r["tree_size"], r["root_sha256"], r["pq_outcome"]), ("OK", 6, root, "not_checked"))
        for i, leaf in enumerate(self.leaves):
            self.assertEqual(C.verify_tlog_proof(proof, leaf, [self.ed])["stato"], "OK" if i == 2 else "NON_VALIDA", i)
        path = os.path.join(self.DIR, "record-3.tlog-proof")
        for strict, want in (([], 0), (["--strict-pq"], 3)):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                code = C.main(["tlog-proof", path, "--leaf-hash", self.leaves[2].hex(), "--vkey", self.ed] + strict)
            self.assertEqual(code, want)
            self.assertIn("warning: post-quantum layer not checked", err.getvalue())

    @unittest.skipUnless(HAVE_ED and HAVE_PQ, "ML-DSA needs cryptography >= 48")
    def test_every_signature_of_the_three_files(self):
        proof = self.b["record-3.tlog-proof"]
        for keys in ([self.pq], [self.ed, self.pq]):
            r = C.verify_tlog_proof(proof, self.leaves[2], keys)
            self.assertEqual((r["stato"], r["pq_outcome"]), ("OK", "protected"))
        lines = set()
        for name, keyfile, types in (("checkpoint.cosigned", "cosigner.vkey", [1, 6, 6]), ("checkpoint.witnessed", "witness.vkeys", [1, 6, 6, 4])):
            note_, wits = self.b[name], self.b[keyfile].decode("ascii").split()
            r = C.verify_note(note_, [self.ed, self.pq] + wits)
            self.assertEqual((r["stato"], [v["type"] for v in r["verified"]], r["ignored"], r["pq_outcome"]), ("OK", types, 0, "protected"))
            w = W.verify_witnessed(note_, [self.ed, self.pq], wits, len(wits))
            self.assertEqual((w["stato"], len(w["witnesses"])), ("OK", len(wits)))
            text, sigs = C.split_note(note_)
            lines |= set(sigs)
            for i in range(len(sigs)):                 # each signature is one that is looked at: its last bit changed is refused
                bad = [(n, raw[:-1] + bytes([raw[-1] ^ 1]) if k == i else raw) for k, (n, raw) in enumerate(sigs)]
                data = text + "\n" + "".join(f"\u2014 {n} {b64(raw)}\n" for n, raw in bad)
                self.assertEqual(C.verify_note(data.encode("utf-8"), [self.ed, self.pq] + wits)["stato"], "NON_VALIDA", (name, i))
        lines |= set(C.split_note(C.parse_tlog_proof(proof)["checkpoint"])[1])
        self.assertEqual(sorted(len(raw) > 2000 for _n, raw in lines), [False, False, True, True, True])   # 2 Ed25519, 3 ML-DSA-44


@unittest.skipUnless(HAVE_ED, "signatures need cryptography")
class TestOracle(unittest.TestCase):
    """filippo.io/torchwood VerifyProof on the same files"""

    @classmethod
    def setUpClass(cls):
        if shutil.which("go") is None:
            if os.environ.get("CV_REQUIRE_GO_ORACLE") == "1":
                raise AssertionError("CV_REQUIRE_GO_ORACLE=1 but no Go toolchain on PATH")
            raise unittest.SkipTest("no Go toolchain")
        cls.tmp = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.tmp, ignore_errors=True)
        cls.bin = os.path.join(cls.tmp, "oracle.exe")
        r = subprocess.run(["go", "build", "-o", cls.bin, "."], cwd=os.path.join(HERE, "verifiers", "tile_oracle"),
                           capture_output=True, text=True, encoding="utf-8", timeout=600)
        if r.returncode != 0:
            raise AssertionError("tile_oracle build failed: " + r.stderr[-800:])

    def oracle(self, p, leaf, witness=None):
        path = os.path.join(self.tmp, "p")
        with open(path, "wb") as fh:
            fh.write(p)
        r = subprocess.run([self.bin, "tlog-proof", path, M.leaf_hash(leaf).hex(), ORIGIN, log_key()] + ([witness] if witness else []),
                           capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertIn(r.returncode, (0, 1), r.stdout + r.stderr)
        return r.returncode == 0

    def test_the_same_answers(self):
        w = wit_key("w1.example")
        yes = no = 0
        for n in (1, 2, 3, 7, 8, 13):
            leaves = entries(n)
            signed, cosigned = note(leaves), note(leaves, ("w1.example",))
            for i in {0, n // 2, n - 1}:
                path = M.inclusion_proof(i, leaves)
                cases = [(proof(leaves, i, signed), None), (proof(leaves, i, signed, extra=b"e"), None), (proof(leaves, i, signed, extra=b""), None),   # an `extra` line without data: read by both
                         (proof(leaves, i, cosigned), w),
                         (proof(leaves, i, signed), w), (proof(leaves, i, signed, index=i + 1), None), (proof(leaves, i, signed, index=n), None),
                         (proof(leaves, i, signed, path=path + [bytes(32)]), None), (proof(leaves, i, signed, path=path[1:]), None),
                         (proof(leaves, i, signed).replace(b"@v1", b"@v2"), None),
                         (proof(leaves, i, signed.replace(b"\n%d\n" % n, b"\n%d\n" % (n + 1))), None)]
                for p, wit in cases:
                    mine = ask(p, leaves[i], witness_vkeys=[wit] if wit else None)["stato"] == "OK"
                    self.assertEqual(mine, self.oracle(p, leaves[i], wit), (n, i, p[:60], wit))
                    yes, no = yes + mine, no + (not mine)
        self.assertGreater(yes, 30)
        self.assertGreater(no, 60)


if __name__ == "__main__":
    unittest.main()

# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""The composite layer of SPEC v0.18 §34, the cases the review of 2026-12-08 found without a test (mutants of signer.py
and cryptovalid_composite.py that the suite did not kill) and the three it corrected: a `null` field is a field present
(`composite_partial`, as in Go); a key file that holds no composite key is refused in one line (SPEC §32 rule 4); an
output never replaces a composite key file (SPEC §32 rule 3)."""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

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


def write(path, text):
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def cli(*args, cwd):
    p = subprocess.run([sys.executable, os.path.join(HERE, "signer.py")] + list(args), cwd=cwd, capture_output=True,
                       text=True, encoding="utf-8", errors="backslashreplace", timeout=300)
    return p.returncode, p.stdout, p.stderr


@unittest.skipUnless(HAVE, "cryptography (with ML-DSA) is not installed")
class Closed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix="cv_composite_closed_")
        cls.key = os.path.join(cls.d, "k")
        cls.ed = signer.keygen(cls.key)["public_key_hex"]
        cls.cpk = signer.keygen_composite(cls.key + ".composite")["public_key_b64"]
        cls.src = os.path.join(cls.d, "l.jsonl")
        write(cls.src, "".join(json.dumps(e) + "\n" for e in ledger()))
        cls.out = os.path.join(cls.d, "s.jsonl")
        while True:                        # a signature whose base64 ends in padding (two lengths in three)
            if os.path.exists(cls.out):
                os.remove(cls.out)
            cls.receipt = signer.sign_ledger(cls.src, cls.out, cls.key, composite_keyfile=cls.key + ".composite")
            cls.signed = [json.loads(x) for x in read(cls.out).splitlines()]
            if cls.signed[1]["signature_composite"].endswith("="):
                break
        cls.plain = [{k: v for k, v in e.items() if not k.endswith("_composite")} for e in cls.signed]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d, True)

    def v(self, entries, pin=None, require=False):
        return signer.verify_ledger_signatures(entries, self.ed, expected_composite_pubkey_b64=pin, require_composite=require)

    def reasons(self, r):
        return [(f["idx"], f["reason"]) for f in r["composite_failures"]]

    def copy(self, src=None):
        return json.loads(json.dumps(self.signed if src is None else src))

    # ── the reasons, where signer.py and the Go verifier differed or no test looked ──────────────────────────────
    def test_null_is_a_field_present(self):
        for change in ({"signature_composite": None, "signer_composite": None}, {"signature_composite": None},
                       {"signer_composite": None}):
            with self.subTest(change):
                es = self.copy()
                es[1].update(change)
                r = self.v(es)
                self.assertFalse(r["ok"])
                self.assertEqual(self.reasons(r), [(1, "composite_partial")])
        es = self.copy(self.plain)                       # one null field in a ledger without the layer opens the layer
        es[1]["signature_composite"] = None
        self.assertEqual(self.reasons(self.v(es)), [(0, "composite_missing"), (1, "composite_partial"), (2, "composite_missing")])

    def test_one_field_on_one_entry_opens_the_layer(self):
        for k in ("signature_composite", "signer_composite"):
            with self.subTest(k):
                es = self.copy(self.plain)
                es[1][k] = self.signed[1][k]
                r = self.v(es)
                self.assertFalse(r["ok"])
                self.assertEqual(self.reasons(r), [(0, "composite_missing"), (1, "composite_partial"), (2, "composite_missing")])
                self.assertEqual(r["composite_status"], "invalid")

    def test_a_pin_alone_requires_the_layer(self):
        r = self.v(self.plain, self.cpk)
        self.assertFalse(r["ok"])
        self.assertEqual(self.reasons(r), [(i, "composite_missing") for i in range(3)])
        self.assertEqual((self.v(self.plain)["ok"], self.v(self.plain)["composite_status"]), (True, "absent"))

    def test_base64_is_canonical_and_the_lengths_are_closed(self):
        sig = self.signed[1]["signature_composite"]
        raw = base64.b64decode(sig)
        i = len(sig.rstrip("=")) - 1
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        tail = sig[:i] + alphabet[alphabet.index(sig[i]) ^ 1] + sig[i + 1:]      # the same bytes, other trailing bits
        self.assertEqual(base64.b64decode(tail), raw)
        b = lambda x: base64.b64encode(x).decode()                              # noqa: E731
        cases = {"trailing bits": tail, "ML-DSA half alone": b(raw[:3309]), "one byte past the longest DER": b(raw[:3309] + b"\x30" * 105),
                 "line feed": sig[:76] + "\n" + sig[76:], "base64url": sig.replace("+", "-").replace("/", "_")}
        for name, val in cases.items():
            with self.subTest(name):
                es = self.copy()
                es[1]["signature_composite"] = val
                self.assertEqual(self.reasons(self.v(es)), [(1, "malformed_composite_field")])
        es = self.copy()                                  # 104 bytes that are not DER: read, and refused by verification
        es[1]["signature_composite"] = b(raw[:3309] + b"\x30" * 104)
        self.assertEqual(self.reasons(self.v(es)), [(1, "bad_composite_signature:MALFORMED_KEY_OR_SIGNATURE")])

    def test_a_zero_r_is_a_signature_that_does_not_verify(self):
        raw = base64.b64decode(self.signed[1]["signature_composite"])
        der = raw[3309:]
        s = der[4 + der[3]:]                                                    # INTEGER s, as it is
        zero_r = bytes([0x30, 3 + len(s), 2, 1, 0]) + s
        es = self.copy()
        es[1]["signature_composite"] = base64.b64encode(raw[:3309] + zero_r).decode()
        self.assertEqual(self.reasons(self.v(es)), [(1, "bad_composite_signature:TRADITIONAL_SIGNATURE_INVALID")])

    # ── a layer that cannot be verified here ─────────────────────────────────────────────────────────────────────
    def test_unverifiable_is_reported_unpinned_and_fails_pinned(self):
        cc = signer._composite()
        missing = {"ok": False, "stage": "BACKEND_MISSING", "why": "x", "alg": cc.SIGN_ALG, "oid": None}
        for name, patch in (("no cryptovalid_composite", mock.patch.object(signer, "_composite", return_value=None)),
                            ("no ML-DSA backend", mock.patch.object(cc, "verify", return_value=missing))):
            with self.subTest(name), patch:
                r = self.v(self.signed)
                self.assertEqual((r["ok"], r["composite_status"], r["composite_verified"], r["composite_failures"]),
                                 (True, "unverifiable", 0, []))
                r = self.v(self.signed, self.cpk)
                self.assertFalse(r["ok"])
                self.assertEqual(self.reasons(r), [(i, "composite_unverifiable") for i in range(3)])
                es = self.copy()                          # what needs no backend is still refused
                es[1]["signer_composite"] = es[1]["signer_composite"][:-4]
                self.assertEqual(self.reasons(self.v(es)), [(1, "malformed_composite_field")])

    # ── signing ──────────────────────────────────────────────────────────────────────────────────────────────────
    def test_the_receipt_of_signing_and_of_verifying(self):
        self.assertEqual(self.receipt["signer_composite"], self.cpk)
        self.assertEqual(self.receipt["scheme"], "ed25519 + composite id-MLDSA65-ECDSA-P384-SHA512")
        r = self.v(self.signed, self.cpk)
        self.assertEqual((r["composite_signers"], r["composite_verified"], r["composite_status"]), ([self.cpk], 3, "pinned"))
        self.assertEqual(self.v(self.signed)["composite_status"], "unpinned")
        plain = os.path.join(self.d, "plain.jsonl")
        self.assertNotIn("signer_composite", signer.sign_ledger(self.src, plain, self.key))

    def test_signing_again_without_the_key_strips_the_layer(self):
        again = os.path.join(self.d, "again.jsonl")
        signer.sign_ledger(self.out, again, self.key)
        for line in read(again).splitlines():
            e = json.loads(line)
            self.assertNotIn("signature_composite", e)
            self.assertNotIn("signer_composite", e)
            self.assertIn("signature", e)

    def test_a_signature_that_does_not_verify_is_not_returned(self):
        cc = signer._composite()
        with open(self.key + ".composite", encoding="utf-8") as f:
            sk = base64.b64decode(f.read())
        with mock.patch.object(cc, "verify", return_value={"ok": False, "stage": "MLDSA_SIGNATURE_INVALID"}):
            with self.assertRaisesRegex(ValueError, "does not verify"):
                cc.sign_p384(sk, b"m")
        for bad in ("A" * cc.COMPOSITE_SK_LEN, None):
            with self.subTest(key=bad), self.assertRaises(ValueError):
                cc.sign_p384(bad, b"m")
        with self.assertRaises(ValueError):
            cc.sign_p384(sk, "m")
        from cryptography.hazmat.primitives.asymmetric import ec
        with self.assertRaises(ValueError):
            cc.private_key_bytes_p384(b"\x00" * 31, ec.generate_private_key(ec.SECP384R1()))
        with self.assertRaises(ValueError):
            cc.private_key_bytes_p384(b"\x00" * 32, ec.generate_private_key(ec.SECP256R1()))

    # ── the key file (SPEC §32) ──────────────────────────────────────────────────────────────────────────────────
    def test_the_key_file_is_private(self):
        from test_platforms_20261124 import assert_private     # Windows: the access list (a mode there is one bit)
        assert_private(self, self.key + ".composite", 0o600)

    def test_the_key_file_is_never_replaced(self):
        before = read(self.key + ".composite")
        with self.assertRaises(FileExistsError):
            signer.keygen_composite(self.key + ".composite")
        self.assertEqual(read(self.key + ".composite"), before)

    def test_an_output_never_replaces_a_composite_key(self):
        d = tempfile.mkdtemp(dir=self.d)
        shutil.copy(self.key, os.path.join(d, "k"))
        shutil.copy(self.src, os.path.join(d, "l.jsonl"))
        write(os.path.join(d, "kept"), read(self.key + ".composite"))           # a composite key under another name
        rc, out, err = cli("sign", "l.jsonl", "kept", "k", cwd=d)
        self.assertEqual(rc, 74, err)
        self.assertEqual(read(os.path.join(d, "kept")), read(self.key + ".composite"))
        self.assertNotIn("Traceback", err)

    def test_a_file_that_holds_no_composite_key_is_refused_in_one_line(self):
        d = tempfile.mkdtemp(dir=self.d)
        for f in ("k", "k.composite", "l.jsonl"):
            shutil.copy(os.path.join(self.d, f), os.path.join(d, f))
        raw = base64.b64decode(read(self.key + ".composite"))
        secret = base64.b64encode(raw[:32] + raw[32:86] + bytes([raw[86] ^ 1]) + raw[87:-1] + b"\x23").decode()
        write(os.path.join(d, "curve"), secret)                                   # the framing of another curve
        write(os.path.join(d, "text"), "c2VjcmV0LXNlY3JldA==")
        for name in ("k", "l.jsonl", "curve", "text"):
            with self.subTest(name):
                rc, out, err = cli("sign", "l.jsonl", "o_" + name, "k", "--composite-key", name, cwd=d)
                self.assertEqual(rc, 2, err)
                self.assertNotIn("Traceback", err)
                self.assertEqual(len(err.strip().splitlines()), 1, err)
                self.assertNotIn(secret[:20], err + out)
                self.assertNotIn("c2VjcmV0", err + out)
                self.assertFalse(os.path.exists(os.path.join(d, "o_" + name)))
        with self.assertRaises(ValueError):                                       # the library: KeyNotUsable is a ValueError
            signer.load_composite_key(os.path.join(d, "curve"))

    # ── the command line ─────────────────────────────────────────────────────────────────────────────────────────
    def test_command_line(self):
        d = tempfile.mkdtemp(dir=self.d)
        shutil.copy(self.src, os.path.join(d, "l.jsonl"))
        rc, out, err = cli("keygen", "k", "--composite", cwd=d)
        self.assertEqual(rc, 0, err)
        kg = json.loads(out)
        pin = kg["composite"]["public_key_b64"]
        self.assertEqual(len(base64.b64decode(pin)), 2049)
        key_text = read(os.path.join(d, "k.composite"))
        self.assertNotIn(key_text[:24], out + err)
        os.remove(os.path.join(d, "k"))                   # only the composite key is there: still never replaced
        rc, out, err = cli("keygen", "k", "--composite", cwd=d)
        self.assertEqual(rc, 2, out)
        self.assertEqual(read(os.path.join(d, "k.composite")), key_text)
        self.assertFalse(os.path.exists(os.path.join(d, "k")))
        shutil.copy(self.key, os.path.join(d, "k"))
        rc, out, err = cli("sign", "l.jsonl", "s.jsonl", "k", "--composite-key", "k.composite", cwd=d)
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["signer_composite"], pin)
        self.assertNotIn(key_text[:24], out + err + read(os.path.join(d, "s.jsonl")))
        for e in (json.loads(x) for x in read(os.path.join(d, "s.jsonl")).splitlines()):
            self.assertEqual(e["signer_composite"], pin)
        rc, out, err = cli("sign", "l.jsonl", "p.jsonl", "k", cwd=d)
        self.assertEqual(rc, 0, err)
        runs = {   # arguments after `verify <ledger>`: exit code, composite_status
            ("s.jsonl",): (0, "unpinned"),
            ("s.jsonl", "--composite-pubkey", pin): (0, "pinned"),
            ("s.jsonl", "--composite-pubkey", pin, "--require-composite"): (0, "pinned"),
            ("s.jsonl", "--composite-pubkey", self.cpk): (1, "invalid"),
            ("s.jsonl", "--composite-pubkey", self.cpk, "--require-composite"): (1, "invalid"),
            ("p.jsonl",): (0, "absent"),
            ("p.jsonl", "--composite-pubkey", pin): (1, "invalid"),
            ("p.jsonl", "--composite-pubkey", pin, "--require-composite"): (1, "invalid"),
        }
        for args, (code, status) in runs.items():
            with self.subTest(args=args[:1] + args[1::2]):
                rc, out, err = cli("verify", *args, cwd=d)
                self.assertEqual((rc, json.loads(out)["composite_status"]), (code, status), err)
        for args in (("--require-composite",), ("--composite-pubkey", ""), ("--composite-pubkey", "", "--require-composite")):
            with self.subTest(usage=args):
                rc, out, err = cli("verify", "s.jsonl", *args, cwd=d)
                self.assertEqual((rc, out), (2, ""), err)

    def test_verifier_py_counts_an_entry_with_the_composite_fields_only(self):
        es = [{k: v for k, v in e.items() if k not in ("signature", "signer")} for e in self.signed]
        p = os.path.join(self.d, "composite_only.jsonl")
        write(p, "".join(json.dumps(e) + "\n" for e in es))
        r = verifier.verify_ledger(p)
        self.assertEqual((r["verdict"], r.get("signatures_not_checked")), ("PASS", 3))
        self.assertFalse(self.v(es)["ok"])                # signer.py: the Ed25519 layer is missing, a FAIL
        import evidence_pack                              # a pack: the two fields open the signature layer (§5 step 5)
        pack = os.path.join(self.d, "pack_composite_only")
        evidence_pack.build_pack([p], pack)
        r = evidence_pack.verify_pack(pack)
        self.assertEqual([(x["hash_pass"], x["sig_pass"]) for x in r["ledgers"]], [(True, False)])
        for k in ("signature_composite", "signer_composite"):      # one of the two is enough
            one = [{kk: v for kk, v in e.items() if kk != k} for e in es]
            p1 = os.path.join(self.d, "only_" + k + ".jsonl")
            write(p1, "".join(json.dumps(e) + "\n" for e in one))
            pack = os.path.join(self.d, "pack_without_" + k)
            evidence_pack.build_pack([p1], pack)
            self.assertEqual([x["sig_pass"] for x in evidence_pack.verify_pack(pack)["ledgers"]], [False], k)
            self.assertEqual(verifier.verify_ledger(p1).get("signatures_not_checked"), 3, k)


class Shape(unittest.TestCase):
    """SPEC §32 rule 2: the form of a composite key file, read without `cryptography` (private_key_shape is stdlib)."""

    def test_a_composite_key_has_the_form_of_a_private_key(self):
        raw = bytes(range(32)) + bytes.fromhex("303e0201010430") + bytes(range(100, 148)) + bytes.fromhex("a00706052b81040022")
        self.assertEqual(len(raw), 96)
        text = base64.b64encode(raw)
        self.assertEqual(verifier.private_key_shape(text), verifier.COMPOSITE_KEY)
        self.assertEqual(verifier.private_key_shape(b" " + text + b"\r\n"), verifier.COMPOSITE_KEY)
        b = base64.b64encode
        for name, other in (("95 bytes", raw[:-1]), ("97 bytes", raw + b"\x00"), ("another tag at byte 32", raw[:32] + b"\x31" + raw[33:]),
                            ("another curve", raw[:-1] + b"\x23"), ("96 other bytes", bytes(96)), ("the raw bytes", None)):
            with self.subTest(name):
                self.assertIsNone(verifier.private_key_shape(b(other) if other is not None else raw))

    @unittest.skipUnless(HAVE, "cryptography (with ML-DSA) is not installed")
    def test_the_key_of_keygen_has_that_form(self):
        d = tempfile.mkdtemp(prefix="cv_composite_shape_")
        try:
            signer.keygen_composite(os.path.join(d, "k.composite"))
            self.assertEqual(verifier.private_key_file(os.path.join(d, "k.composite")), verifier.COMPOSITE_KEY)
        finally:
            shutil.rmtree(d, True)


class CliErrors(unittest.TestCase):
    """A pinned key that is not a key is a usage error (exit 2, one line); a key file or ledger that cannot be read is
    named with its path in the JSON result, exit 1, never a traceback; another OSError is not called unreadable."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="cv_cli_")
        with open(os.path.join(self.d, "l.jsonl"), "w", encoding="utf-8", newline="") as f:
            f.write(json.dumps({"idx": 0, "ts": "t", "data": {}, "prev_hash": "0" * 64, "self_hash": "x"}) + "\n")

    def tearDown(self):
        shutil.rmtree(self.d, True)

    def test_a_bad_pinned_key_is_a_usage_error(self):
        short = base64.b64encode(b"k" * 32).decode()   # canonical base64, not the length of the key
        for flags in (["--composite-pubkey", "xyz"], ["--pubkey", "00", "--pq-pubkey", "zz"], ["--pq-pubkey", "zz"],
                      ["--composite-pubkey", short], ["--pubkey", "00", "--pq-pubkey", short],
                      ["--pubkey", "00", "--pq-pubkey", base64.b64encode(b"k" * 2049).decode()],
                      ["--composite-pubkey", base64.b64encode(b"k" * 1952).decode()]):
            with self.subTest(flags=flags):
                rc, out, err = cli("verify", "l.jsonl", *flags, cwd=self.d)
                self.assertEqual(rc, 2, err)
                self.assertNotIn("Traceback", out + err)
                self.assertIn(flags[-2] + " must be", err)

    @unittest.skipUnless(HAVE, "cryptography (with ML-DSA) is not installed")
    def test_an_unreadable_key_file_is_named_not_a_traceback(self):
        cli("keygen", "k", cwd=self.d)
        for extra in (["assente.key"], ["k", "--pq-key", "assente"], ["k", "--composite-key", "assente"],
                      ["k", "--composite-key", "."]):
            with self.subTest(extra=extra):
                rc, out, err = cli("sign", "l.jsonl", "o.jsonl", *extra, cwd=self.d)
                self.assertEqual(rc, 1, err)
                self.assertNotIn("Traceback", out + err)
                self.assertTrue(json.loads(out)["error"].startswith("unreadable: "))
                self.assertIs(json.loads(out)["ok"], False)
                self.assertFalse(os.path.exists(os.path.join(self.d, "o.jsonl")))

    @unittest.skipUnless(HAVE, "cryptography (with ML-DSA) is not installed")
    def test_the_file_that_cannot_be_read_is_the_one_named(self):
        """four input paths: the error says which (the reason alone, "No such file or directory", did not)"""
        cli("keygen", "k", "--pq", "--composite", cwd=self.d)
        for args, path in ((["assente.jsonl", "o.jsonl", "k"], "assente.jsonl"), (["l.jsonl", "o.jsonl", "senza.key"], "senza.key"),
                           (["l.jsonl", "o.jsonl", "k", "--pq-key", "sub/pq"], "sub/pq"),
                           (["l.jsonl", "o.jsonl", "k", "--composite-key", "sub/c"], "sub/c"),
                           (["l.jsonl", "o.jsonl", "k", "--composite-key", "."], ".")):
            with self.subTest(args=args):
                rc, out, err = cli("sign", *args, cwd=self.d)
                self.assertEqual((rc, err), (1, ""))
                self.assertEqual(json.loads(out)["error"].split(": ")[0], "unreadable")
                self.assertIn(path, json.loads(out)["error"].split(": ", 2)[2])
        rc, out, err = cli("sign", "ab" * 40, "o.jsonl", "k", cwd=self.d)   # SPEC §32 rule 5: a long run is not repeated
        self.assertEqual(rc, 2, err)     # 0.35.1: an error of use, as it has the form of a key
        self.assertNotIn("abab", out + err)

    @unittest.skipUnless(HAVE, "cryptography (with ML-DSA) is not installed")
    def test_an_option_whose_value_is_two_dashes_is_not_read_as_absent(self):
        """CPython before 3.13 drops the value "--": a pin vanished (PASS, exit 0), a key was left out of the signing"""
        cli("keygen", "k", "--pq", "--composite", cwd=self.d)
        write(os.path.join(self.d, "l.jsonl"), "".join(json.dumps(e) + "\n" for e in ledger()))
        self.assertEqual(cli("sign", "l.jsonl", "s.jsonl", "k", "--pq-key", "k.pq", "--composite-key", "k.composite", cwd=self.d)[0], 0)
        self.assertEqual(cli("verify", "s.jsonl", cwd=self.d)[0], 0)
        for opt in ("--pubkey", "--pq-pubkey", "--composite-pubkey"):
            with self.subTest(opt=opt):
                rc, out, err = cli("verify", "s.jsonl", opt + "=--", cwd=self.d)
                self.assertIn(rc, (1, 2), err)          # 2 where the value is refused, 1 where "--" is a key that does not match
                self.assertNotIn("Traceback", out + err)
                self.assertNotIn('"ok": true', out)
        for opt in ("--pq-key", "--composite-key"):
            with self.subTest(opt=opt):
                rc, out, err = cli("sign", "s.jsonl", "o.jsonl", "k", opt + "=--", cwd=self.d)
                self.assertIn(rc, (1, 2), err)          # 2 refused, 1 where "--" is the path of a file that is not there
                self.assertNotIn("Traceback", out + err)
                self.assertFalse(os.path.exists(os.path.join(self.d, "o.jsonl")))

    def test_an_empty_value_stays_a_value_where_it_is_the_documented_one(self):
        p = verifier.Parser(prog="x")
        p.add_argument("--note", default="")
        p.add_argument("--key")
        p.add_argument("path")
        self.assertEqual(p.parse_args(["--note", "", "f"]).note, "")
        self.assertEqual(p.parse_args(["--note=", "--key=k", "f"]).key, "k")
        self.assertEqual(p.parse_args(["--", "--key"]).path, "--key")
        p.add_argument("--many", nargs="*")
        self.assertEqual(p.parse_args(["f", "--many"]).many, [])     # no value is a value where the option takes any number
        self.assertEqual(p.parse_args(["--", "--"]).path, "--")
        p.add_argument("out")
        for argv, name in ((["--key=--", "f", "o"], "key"), (["f", "--", "--"], "out")):
            with self.subTest(argv=argv), mock.patch.object(verifier, "say"):
                try:    # CPython 3.13 and later keep the value; before, it was dropped and is now refused: never a list
                    self.assertEqual(getattr(p.parse_args(argv), name), "--")
                except SystemExit as e:
                    self.assertEqual(e.code, 2)

    def test_an_error_that_is_not_an_input_file_is_not_called_unreadable(self):
        """a signing backend out of reach (URLError, ConnectionRefusedError: OSError too) keeps its own error, and an
        output that is not written keeps exit 74 (receipt_cli)"""
        for exc in (ConnectionRefusedError(111, "Connection refused"), OSError("no reason"), BrokenPipeError(32, "Broken pipe")):
            with self.subTest(exc=exc), mock.patch.object(signer, "sign_ledger", side_effect=exc), \
                    mock.patch.object(signer, "_emit") as emit:
                with self.assertRaises(type(exc)):
                    signer._main(["sign", "l.jsonl", "o.jsonl", "k"])
                emit.assert_not_called()
        for exc in (verifier.OutputNotWritten("o: Permission denied"), verifier.ReceiptNotWritten("stdout is closed"),
                    verifier.OutputNotWritten(13, "Permission denied", "o"), verifier.ReceiptNotWritten(32, "Broken pipe", "x")):
            with self.subTest(exc=exc), mock.patch.object(signer, "sign_ledger", side_effect=exc), \
                    mock.patch.object(verifier, "say"):
                self.assertEqual(signer.main(["sign", "l.jsonl", "o.jsonl", "k"]), 74)
        for exc in (verifier.InputNotRegular("x: not a regular file"), verifier.InputTooLarge("x: too large"),
                    verifier.InputIdle("x: idle"), FileNotFoundError(2, "No such file or directory", "x")):
            with self.subTest(exc=exc), mock.patch.object(signer, "sign_ledger", side_effect=exc), \
                    mock.patch.object(signer, "_emit", return_value=1) as emit:
                self.assertEqual(signer._main(["sign", "l.jsonl", "o.jsonl", "k"]), 1)
                self.assertTrue(json.loads(emit.call_args[0][0])["error"].startswith("unreadable: " + type(exc).__name__ + ": "))
                self.assertEqual(emit.call_args[0][1], 1)


class VectorsKeys(unittest.TestCase):
    """make_vectors.py writes test private keys in a temporary folder: gone when it ends, however it ends. Run on a
    copy of the output folder: the committed vectors are not rewritten."""

    def setUp(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "cv_composite_make_vectors", os.path.join(HERE, "spec", "vectors", "composite", "make_vectors.py"))
        self.mv = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mv)
        self.d = tempfile.mkdtemp(prefix="cv_mv_")
        self.tmp, self.out = os.path.join(self.d, "tmp"), os.path.join(self.d, "out")
        os.mkdir(self.tmp); os.mkdir(self.out)

    def tearDown(self):
        shutil.rmtree(self.d, True)

    @unittest.skipUnless(HAVE, "cryptography (with ML-DSA) is not installed")
    def test_no_key_is_left_after_a_run(self):
        with mock.patch.object(self.mv, "HERE", self.out), mock.patch.object(tempfile, "tempdir", self.tmp):
            self.mv.main()
        self.assertEqual(os.listdir(self.tmp), [])
        self.assertEqual(len([n for n in os.listdir(self.out) if n.endswith(".jsonl")]), 19)

    def test_no_key_is_left_after_a_failure(self):
        def boom(d):
            write(os.path.join(d, "k"), "00" * 32)
            raise RuntimeError("stop")
        with mock.patch.object(self.mv, "write", boom), mock.patch.object(tempfile, "tempdir", self.tmp):
            with self.assertRaises(RuntimeError):
                self.mv.main()
        self.assertEqual(os.listdir(self.tmp), [])


if __name__ == "__main__":
    unittest.main()

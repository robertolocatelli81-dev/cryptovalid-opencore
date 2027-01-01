#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""SPEC §32 rule 5 (0.35.1): a private key typed in the place of a file's name, of an option's value or of a subcommand ends the
command with exit 2, before it writes a file, and does not come out, whole or in a piece of 20 characters, on stdout or on stderr; an
outcome is never changed. The keys are invented here."""
import ast
import base64
import contextlib
import glob
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import verifier   # noqa: E402

try:
    import cryptography   # noqa: F401
    HAVE = True
except ImportError:
    HAVE = bool(os.environ.get("CV_REQUIRE_CRYPTO"))     # required: the tests run and say what is missing

LEDGER = os.path.join(HERE, "examples", "sample_ledger.jsonl")


def b64(tag, n):
    return base64.b64encode((hashlib.sha512(tag).digest() * 3)[:n]).decode()


def pem(body, width, label="PRIVATE KEY"):
    return f"-----BEGIN {label}-----\n" + "\n".join(body[i:i + width] for i in range(0, len(body), width)) + f"\n-----END {label}-----"


HEX = hashlib.sha256(b"an invented seed").hexdigest()
SLASHED = base64.b64encode(b"\xff\xef" + hashlib.sha512(b"d").digest()[:30]).decode()   # "/" is its first character
KEYS = {"one line": pem(b64(b"a", 48), 64), "short last line": pem(b64(b"b", 121), 64, "EC PRIVATE KEY"), "lines of 32": pem(b64(b"c", 48), 32),
        "lines of 16": pem(b64(b"e", 48), 16), "crlf": pem(b64(b"b", 121), 64).replace("\n", "\r\n"),
        "only the body": "\n".join(re.findall(".{1,32}", b64(b"c", 48))), "hex": HEX, "HEX": HEX.upper(), "base64": SLASHED,
        "slash first": "/" + base64.b64encode(hashlib.sha256(b"s2").digest()).decode().replace("/", "x")[1:],
        "groups": " ".join(HEX[i:i + 8] for i in range(0, 64, 8)), "pairs": ":".join(HEX[i:i + 2] for i in range(0, 64, 2)),
        "openssl text": "priv:\n    " + ":".join(HEX[i:i + 2] for i in range(0, 30, 2)) + ":\n    " + ":".join(HEX[i:i + 2] for i in range(30, 64, 2)),
        "jwk": json.dumps({"kty": "OKP", "crv": "Ed25519", "d": base64.urlsafe_b64encode(hashlib.sha256(b"j").digest()).decode().rstrip("=")})}


def flat(text):
    return re.sub(r"\\+[nrt]|\s|:", "", text)


def pieces(key, n=20):
    body = flat(json.loads(key)["d"] if key.startswith("{") else re.sub("-----[^-]+-----|priv", "", key))
    return [body[i:i + n] for i in range(len(body) - n + 1)]


class CommandLine(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = t.name

    def cli(self, script, *argv):
        r = subprocess.run([sys.executable, os.path.join(HERE, script), *argv], capture_output=True, cwd=self.d, stdin=subprocess.DEVNULL, timeout=120)
        return r.returncode, (r.stdout + b"\n" + r.stderr).decode("utf-8", "replace")

    def clean(self, key, out, msg):
        out = flat(out)
        self.assertEqual([p for p in pieces(key) if p in out], [], msg)

    def test_a_key_in_the_place_of_an_argument(self):
        for name, k in KEYS.items():
            for argv in (["verifier.py", k], ["verifier.py", LEDGER, k], ["verifier.py", k, "--out", "r.json"], ["verifier.py", LEDGER, "--tip", k],
                         ["verifier.py", LEDGER, "--algo=" + k], ["verifier.py", LEDGER, "--quiet=" + k], ["verifier.py", LEDGER, "--expect-ledger-id", k],
                         ["verifier.py", *k.split()], ["verifier.py", LEDGER, *k.split()],     # $(cat key.pem) without its quotes
                         ["cryptovalid_acta.py", "verify", k], ["signer.py", k], ["cryptovalid_kms.py", k], ["cryptovalid_kms.py", "pubkey", "--backend", k],
                         ["cryptovalid_jws.py", "verify", k, k], ["cryptovalid_worm.py", "get", k, k], ["cryptovalid_monitor.py", "--match", k, "x", "x"],
                         ["verify_evidence.py", "ledger", k], ["evidence_pack.py", "verify", k],
                         ["fundcert_crosssource.py", LEDGER, k, LEDGER, k], ["fundcert_crosssource.py", k, "csv", LEDGER, "csv"]):
                if name == "only the body" and not any(k in a for a in argv):
                    continue     # SPEC §32 rule 5 declares it: lines without BEGIN, each an argument of its own, are not recognised
                with self.subTest(key=name, script=argv[0], n=len(argv)):
                    rc, out = self.cli(*argv)
                    self.assertNotIn("Traceback", out)
                    self.clean(k, out, name)
                    runs = argv[0].startswith("fundcert") or not re.search(r"\s", k) and "--backend" in argv or k == HEX and "--expect-ledger-id" in argv
                    self.assertEqual(rc, 1 if runs else 2, out)     # those three read the value: refused, or of another ledger
                    self.assertEqual(os.listdir(self.d), [])      # no receipt, no file

    @unittest.skipUnless(HAVE, "cryptography is not installed: no key file is made")
    def test_a_key_as_the_name_of_an_output(self):
        self.assertEqual(self.cli("signer.py", "keygen", "k")[0], 0)
        for argv in (["cryptovalid_tip.py", "sign", LEDGER, "k", "--out"], ["signer.py", "sign", LEDGER], ["signer.py", "keygen"]):
            last = ["k"] if argv[:2] == ["signer.py", "sign"] else []
            rc, out = self.cli(*argv, HEX, *last)
            self.assertEqual(rc, 2, out)
            self.assertFalse(os.path.exists(os.path.join(self.d, HEX)))     # the key is no name of a file either
            self.clean(HEX, out, argv[:2])
            rc, out = self.cli(*argv, "./" + HEX, *last)     # asked for with its folder: written, and said
            self.assertEqual(rc, 0, out)
            self.assertNotEqual(self.cli("verifier.py", HEX)[0], 2)      # there: a name like another
            os.unlink(os.path.join(self.d, HEX))

    def test_a_key_after_the_name_of_a_file(self):
        """one argument, `FOLDER/name.json KEY`: the folder exists, and the whole was taken for a path"""
        for name in ("one line", "short last line", "crlf", "hex", "base64", "groups", "pairs", "jwk"):
            for gap in (" ", "\n", "\u00a0", ",", ":", ";"):
                arg = os.path.join(self.d, "name.json") + gap + KEYS[name]
                for argv in (("verifier.py", arg), ("cryptovalid_acta.py", "verify", arg), ("evidence_pack.py", "verify", arg)):
                    with self.subTest(key=name, command=argv[0]):
                        rc, out = self.cli(*argv)
                        self.assertEqual(rc, 2, out[:300])
                        self.clean(KEYS[name], out, argv[0])

    def test_a_name_with_spaces_in_a_folder_that_is_there(self):
        """a new file: the names of its folder, long and in letters of both cases, are no key"""
        folder = os.path.join(self.d, "Ledgers Of The Company", "AcmeCorporation", "AuditYear2026", "SecondQuarter")
        os.makedirs(folder)
        for name in ("My Report.json", "Report, v2 (1).json", "Report " + HEX + ".json"):
            with self.subTest(name=name):
                out = os.path.join(folder, name)
                rc, said = self.cli("verifier.py", LEDGER, "--out", out)
                self.assertEqual((rc, os.path.exists(out)), (0, True), said)

    @unittest.skipUnless(HAVE, "cryptography is not installed: no key file is made")
    def test_an_outcome_is_never_changed(self):
        """A digest and a seed have one form: cutting the argument out of the outcome took `tip_sha256` out of a signed tip"""
        self.assertEqual(self.cli("signer.py", "keygen", "k")[0], 0)
        with open(LEDGER, encoding="utf-8") as f:
            last = json.loads(f.readlines()[-1])["self_hash"]
        rc, out = self.cli("cryptovalid_tip.py", "sign", LEDGER, "k", "--out", "./" + last)
        with open(os.path.join(self.d, last), encoding="utf-8") as f:
            self.assertEqual((rc, json.loads(out)), (0, json.load(f)))
        os.unlink(os.path.join(self.d, last))     # no file of that name here: --match takes it as public
        rc, out = self.cli("cryptovalid_monitor.py", LEDGER, "state", "--match", last, "--match", "onboard")
        self.assertEqual((rc, json.loads(out)["identity"]["patterns"]), (0, [last, "onboard"]))

    @unittest.skipUnless(HAVE, "cryptography is not installed: no key file is made")
    def test_a_pinned_key_id_stays(self):
        """`cryptovalid_acta verify --key KID=PUBLIC` names the key id in its outcome; the id of a JWK (RFC 7638) is 43 base64 digits"""
        kid = "9pTIRIanaPRNDHhaVT4F1X3nPh9nNg-BLwgUxd3fscM"
        self.assertEqual(self.cli("signer.py", "keygen", "k")[0], 0)
        with open(os.path.join(self.d, "a.json"), "w", encoding="utf-8", newline="\n") as f:
            f.write("{}")
        rc, out = self.cli("cryptovalid_acta.py", "verify", "a.json", "--key", kid + "=" + HEX, "--key", kid + "=" + HEX)
        self.assertIn(kid, out)     # "this kid is already supplied"
        self.assertNotIn("private key", out)

    def test_json_given_as_an_argument_is_no_key(self):
        """a fingerprint in --deployment; the hashes of `cryptovalid_witness cosign --proof` are in test_cryptovalid_witness"""
        rc, out = self.cli("eidas_ledger_check.py", LEDGER, "--deployment", json.dumps({"qualified_certificates": [HEX]}))
        self.assertNotIn("private key", out)
        self.assertIn(rc, (0, 1), out)
        rc, out = self.cli("eidas_ledger_check.py", LEDGER, "--deployment", HEX)
        self.assertEqual(rc, 2, out)

    def test_the_selector_of_a_backend_is_no_key(self):
        import cryptovalid_kms
        key_id = "alias/Evidence-Signing-Key-Of-The-Main-Account-2026"
        backend = mock.Mock(**{"public_key_hex.return_value": HEX, "describe.return_value": {"key_id": key_id}})
        with mock.patch.object(cryptovalid_kms, "backend_from_uri", lambda uri: backend), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cryptovalid_kms.main(["pubkey", "--backend", "awskms:key_id=" + key_id]), 0)
        self.assertEqual(json.loads(out.getvalue()), {"public_key_hex": HEX, "key_id": key_id})

    @unittest.skipUnless(shutil.which("java") or os.environ.get("CV_REQUIRE_JAVA"), "no Java here")
    def test_the_tip_of_the_java_verifier(self):
        source = os.path.join(HERE, "verifiers", "java", "CvVerify.java")
        absent = "/data/ledgers/of/two/thousand/twentysix/acme/main"
        after = os.path.join(self.d, "name.json") + " "
        for k in (HEX, SLASHED, KEYS["pairs"], KEYS["jwk"], KEYS["only the body"], after + HEX, after + KEYS["groups"], after + "," + HEX, absent):
            r = subprocess.run(["java", source, LEDGER, "-tip", k], capture_output=True, cwd=self.d, stdin=subprocess.DEVNULL, timeout=120)
            path = json.loads(r.stdout)["tip"]["tip_path"]
            self.assertEqual(path, absent if k == absent else verifier.NOT_REPEATED)
            self.clean("" if k == absent else k.replace(after, "").lstrip(","), r.stderr.decode("utf-8", "replace"), k)

    def test_what_is_no_key_stays(self):
        folder = os.path.join(self.d, "a folder")
        os.mkdir(folder)
        for path in ("absent.jsonl", "n" * 60 + ".jsonl", "/no/such/folder/" + "ledger_of_the_main_account_2026" * 2 + ".jsonl", "/data/ledgers/of/two/thousand/twentysix/acme/main",
                     os.path.join(folder, "m" * 50), os.path.join(folder, HEX[:32] + "-" + HEX[32:]), "./" + "k" * 50 + ".jsonl", "signed_tip_of_the_ledger_of_the_main_account_2026", "/no/such/folder/" + HEX):
            rc, out = self.cli("verifier.py", path)
            self.assertEqual((rc, json.loads(out)["path"]), (1, path))
        with open(LEDGER, encoding="utf-8") as f:
            first = json.loads(f.readline())["self_hash"]     # a value declared public, as the outcome repeats it
        for option in (["--expect-ledger-id", first], ["--expect-ledger-id=" + first]):
            rc, out = self.cli("verifier.py", LEDGER, *option)
            self.assertEqual(rc, 0, out)
            self.assertNotIn("not repeated", out)


class Hide(unittest.TestCase):
    def run_with(self, argv, text):
        return verifier.receipt_cli(lambda argv=None: verifier.hide(text))(argv)

    def test_a_windows_pipe_is_not_looked_at(self):
        """looking at it takes one of its instances: the ledger, or the receipt, then finds no server"""
        pipe, hexa = "\\\\.\\pipe\\ledger", hashlib.sha256(b"pipe").hexdigest()
        with mock.patch.object(verifier, "_is_windows_pipe", lambda p: p.startswith(pipe[:9])), mock.patch.object(verifier.os.path, "lexists") as look:
            self.assertEqual(self.run_with([pipe], "x"), "x")
            self.assertEqual(self.run_with([pipe[:9] + hexa], hexa), hexa)      # a name like another, as in a folder
            for arg in (pipe + " " + hexa, pipe[:9] + " " + hexa, pipe + "," + hexa):      # a key after the name
                self.assertNotIn(hexa[:20], self.run_with([arg], hexa), arg)
        look.assert_not_called()

    def clean(self, key, out, msg):
        out = flat(out)
        self.assertEqual([p for p in pieces(key) if p in out], [], msg)

    def test_every_cut_of_every_way_to_write_it(self):
        for name, k in KEYS.items():
            for text in (k, repr(k), json.dumps(k), "a: " + repr(k) + "; b"):
                for cut in range(0, len(text) + 1, 3):
                    self.clean(k, self.run_with([k], text[:cut]), (name, cut))
        self.assertEqual(self.run_with([HEX], f"a: {HEX}; {HEX[:19]}, {HEX[5:25]}."), "a: {0}; {1}, {0}.".format(verifier.NOT_REPEATED, HEX[:19]))
        self.assertEqual(self.run_with(["x"], HEX), HEX)      # positive control: hidden only because it is an argument
        self.assertEqual(verifier.hide(HEX), HEX)             # and only while that command runs
        self.assertEqual((verifier._ARGV, verifier._DECLARED), ([], []))

    def test_words_are_no_key(self):
        for arg in ("Compliance evidence of the third quarter of 2026 for the main ledger", "2026-12-31T21:00:00+01:00",
                    "arn:aws:kms:eu-central-1:000000000000:key/8f1c2d3e-0000-4000-8000-000000000000", "IT DE ES FR", "f" * 42,
                    "abandon " * 23 + "art", "evidence-of-the-third-quarter 2026-final-version"):   # words of one length: lines of no key
            self.assertEqual(self.run_with([arg], arg), arg)
        start = time.monotonic()
        self.run_with(["-----BEGIN " + "\\" * (1 << 15)], "x")      # 5 s here, and the square of its length, when each "\\" started a search
        self.assertLess(time.monotonic() - start, 2)

    def test_every_argument_is_sorted(self):
        """A new option is in _PUBLIC (its value may have the form of a key and stays) or here (such a value ends the command)"""
        other = set("""--age-days --algo --alpha --as-of --batch --cache --certificate --checkpoint --clock-skew --clock-tolerance --composite-key
            --cose --cose-pq --currency-table --decision --deployment --disclosure --entries-encoding --entry --entry-file --entry-json --ext --format
            --host --issued-at --issued-at-base --jwks --key --keyfile --leaf --ledger --lotl-ms --max-age --max-nodes --max-silence-h --max-window
            --min-domains --min-witnesses --mldsa44-key --ms --n --not-before --out --pack --permutations --policy-dir --policy-ext --port --pq-key
            --pq-sign-key --previous --profile --profiles --proof --pulse --seed --sign-key --state --statement --sth-file --t --tip --tip-not-before
            --ts-key --ts-pq-key --tsa-cert --tsa-crl --tsa-trusted-list --x5c attestation_json attestations_json cmd command dir directory file files
            index jws_file keyfile ledger ledger_path ledgers note old_sth_json out out_dir pack_dir path phases_json policy_dir proof receipt_json
            repo_root retention_json signed state statement store transactions_json transparent""".split())
        found = set()
        for path in glob.glob(os.path.join(HERE, "*.py")):
            if os.path.basename(path).startswith("test_"):
                continue
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for call in ast.walk(tree):
                if isinstance(call, ast.Call) and getattr(call.func, "attr", "") == "add_argument" and not any(
                        k.arg == "action" and getattr(k.value, "value", getattr(k.value, "id", "")) in ("store_true", "VersionAction") for k in call.keywords):
                    found.update(a.value for a in call.args[:1] if isinstance(a, ast.Constant))
        self.assertGreater(len(found), 100)
        self.assertEqual((found - other - verifier._PUBLIC, other - found, other & verifier._PUBLIC), (set(), set(), set()))


if __name__ == "__main__":
    unittest.main()

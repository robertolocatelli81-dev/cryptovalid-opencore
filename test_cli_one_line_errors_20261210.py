# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""0.32.0: a command that cannot use its input ends in one line on stderr and exit 1, never in a traceback. Until 0.31.0
438 of 2604 command lines (27 scripts, 17 of them with a traceback; up to 12 forms of file for each argument) ended in one."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import verifier as V  # noqa: E402

BAD = "@"          # replaced by each hostile file
COMMANDS = [["cryptovalid_checkpoint.py", "sign", BAD, BAD, "--origin", "o"], ["cryptovalid_heterogeneous.py", "ab" * 32, BAD],
            ["cryptovalid_jws.py", "verify", BAD, BAD], ["cryptovalid_merkle.py", "sth", BAD], ["cryptovalid_monitor.py", BAD],
            ["cryptovalid_reanchor.py", BAD], ["cryptovalid_receipt.py", "sth", BAD, BAD], ["cryptovalid_tip.py", "sign", BAD, BAD],
            ["cryptovalid_tsa.py", BAD], ["dora_incident.py", "attest", BAD], ["dora_incident.py", "verify", BAD],
            ["eidas_ledger_check.py", BAD], ["evidence_pack.py", "build", "out", BAD], ["signer.py", "sign", BAD, "out", BAD],
            ["signer.py", "verify", BAD], ["signer.py", "sign", BAD, "out", "--backend", BAD], ["tx_evidence.py", "attest", BAD],
            ["tx_evidence.py", "verify", BAD], ["verifier.py", BAD]]


class OneLine(unittest.TestCase):
    def test_every_command_on_files_it_cannot_use(self):
        with tempfile.TemporaryDirectory() as d:
            for name, data in (("bin", b"\xff\xfe\x00\x80" * 9), ("arr", b"[]\n"), ("obj", b"{}\n"), ("deep", b"[" * 100000), ("text", b"hello\n")):
                with open(os.path.join(d, name), "wb") as f:
                    f.write(data)
            for bad in ("bin", "arr", "obj", "deep", "text", "absent", "."):
                for c in COMMANDS:
                    with self.subTest(c[:2], bad=bad):
                        p = subprocess.run([sys.executable, "-B", os.path.join(HERE, c[0])] + [bad if a == BAD else a for a in c[1:]], cwd=d,
                                           stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", timeout=120)
                        self.assertNotIn("Traceback", p.stderr + p.stdout)
                        if p.stderr.startswith("error: "):
                            self.assertEqual((p.returncode, p.stdout), (1, ""))
                            self.assertRegex(p.stderr, r"\Aerror: \w+: [^\n]* \(\w+\.py:\d+\)\n\Z")

    def line(self, e):
        out = []

        @V.receipt_cli
        def main():
            raise e
        with mock.patch.object(V, "say", out.append):
            self.assertEqual(main(), 1)
        return "".join(out)

    def test_the_line(self):
        at = r" \(test_cli_one_line_errors_20261210\.py:\d+\)\n\Z"
        self.assertRegex(self.line(ValueError("no\n\x1b[31m\x85red")), re.escape("error: ValueError: no\\n\\x1b[31m\\x85red") + at)
        self.assertRegex(self.line(KeyError("k")), r"\Aerror: KeyError: 'k'" + at)
        secret = "0f" * 32
        self.assertNotIn(secret, self.line(ValueError("seed " + secret)))
        self.assertLess(len(self.line(ValueError("word " * 1000))), 600)
        # an OSError is written as POSIX writes it, whatever text the system gave (Windows: "The system cannot find...")
        self.assertIn("FileNotFoundError: [Errno 2] No such file or directory: 'x' ", self.line(FileNotFoundError(2, "The system cannot find the file specified", "x")))

    def test_the_place_is_the_last_line_of_this_package(self):
        out = []

        @V.receipt_cli
        def main():
            json.loads("{")                # raised inside json/decoder.py: the line named is this one, not the library's

        with mock.patch.object(V, "say", out.append):
            self.assertEqual(main(), 1)
        self.assertRegex("".join(out), r"\Aerror: JSONDecodeError: [^\n]* \(test_cli_one_line_errors_20261210\.py:\d+\)\n\Z")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Class C34 (NEMESIS 2026-12-06): an option tested for truth (`f(a.x) if a.x else None`) read an empty value as
"option absent": `--pq-key ""` cosigned without the ML-DSA line, `--lotl-ms ""` dropped the member-state
restriction, `--statement ""` verified without the detached payload; behind a function parameter, `signer.py sign --pq-key ""`
signed without the ML-DSA line and `evidence_pack.py build --sign-key ""` built an unsigned pack. Every option that
takes a free string now refuses "" at parse time (exit 2, with the reason), before any file is read or written."""
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REASON = "an empty value is not accepted"
CASES = [
    ("cryptovalid_acta.py", ["sign", "--policy-dir", ""]),
    ("cryptovalid_acta.py", ["verify", "--policy-dir", ""]),
    ("cryptovalid_report.py", ["--lotl-ms", ""]),
    ("cryptovalid_scitt.py", ["register", "x", "--ledger", "l", "--issuer-pubkey", "k", "--statement", ""]),
    ("cryptovalid_scitt.py", ["verify", "--statement", ""]),
    ("cryptovalid_witness.py", ["cosign", "n", "--state", "s", "--log-vkey", "v", "--name", "a", "--key", "k",
                                "--pq-key", ""]),
    ("cryptovalid_witness.py", ["cosign", "n", "--state", "s", "--log-vkey", "v", "--name", "a", "--key", "k",
                                "--proof", ""]),
    ("cryptovalid_witness.py", ["serve", "--pq-key", ""]),
    ("eidas_ledger_check.py", ["--deployment", ""]),
    # the same class behind a function parameter (`if pq_keyfile`, `if sign_key`, `if tsa_url`): closed for every
    # option by verifier.Parser.add_argument, not one by one
    ("signer.py", ["sign", "l", "o", "k", "--pq-key", ""]),
    ("signer.py", ["sign", "l", "o", "k", "--pq-kms", ""]),
    ("signer.py", ["sign", "l", "o", "--backend", ""]),
    ("cryptovalid_tip.py", ["sign", "l", "k", "--pq-key", ""]),
    ("evidence_pack.py", ["build", "o", "l", "--sign-key", ""]),
    ("evidence_pack.py", ["build", "o", "l", "--tsa", ""]),
    ("cryptovalid_receipt.py", ["inclusion", "l", "1", "k", "--tsa", ""]),
    ("cryptovalid_receipt.py", ["inclusion", "l", "1", "k", "--cose", ""]),
    ("cryptovalid_receipt.py", ["verify", "r", "p", "--entry-json", ""]),
    ("cryptovalid_monitor.py", ["l", "s", "--trusted-pubkey", ""]),
    ("cryptovalid_monitor.py", ["l", "s", "--keyfile", ""]),
    ("cryptovalid_monitor.py", ["l", "s", "--sth-file", ""]),
    ("cryptovalid_acta.py", ["sign", "--previous", ""]),
    ("cryptovalid_acta.py", ["verify", "--jwks", ""]),
    ("cryptovalid_ingest.py", ["verify", "d", "--lotl-ms", ""]),
    ("cryptovalid_witness.py", ["serve", "--pq-key="]),          # the --opt= spelling
]


class EmptyOptions(unittest.TestCase):
    def test_empty_value_refused_with_reason(self):
        for script, args in CASES:
            with self.subTest(script=script, args=args), tempfile.TemporaryDirectory() as d:
                p = subprocess.run([sys.executable, os.path.join(HERE, script), *args], cwd=d, capture_output=True,
                                   text=True, encoding="utf-8", errors="replace", timeout=120,
                                   env={**os.environ, "HOME": d})
                self.assertEqual(p.returncode, 2, p.stderr[-400:])
                self.assertIn(REASON, p.stderr)
                self.assertEqual(os.listdir(d), [])     # nothing read or written: refused while parsing

    def test_parser_closes_every_free_string_option(self):
        # by construction: store and append options without a type, in the parser and in its subparsers
        sys.path.insert(0, HERE)
        import contextlib
        import io
        from verifier import Parser
        p = Parser(prog="t"); p.add_argument("--a"); p.add_argument("--b", action="append", default=[])
        p.add_argument("--documented-empty", default=""); p.add_argument("--n", type=int); p.add_argument("--flag", action="store_true")
        p.add_argument("--own", type=str); p.add_argument("--c", choices=("x", "")); p.add_argument("positional")
        q = p.add_subparsers(dest="cmd").add_parser("sub"); q.add_argument("--s")
        for argv in (["x", "--a", ""], ["x", "--a="], ["x", "--b", "x", "--b", ""], ["x", "sub", "--s", ""]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as c, contextlib.redirect_stderr(io.StringIO()) as err:
                p.parse_args(argv)
            self.assertEqual(c.exception.code, 2)
            self.assertIn(REASON, err.getvalue())
        a = p.parse_args(["", "--a", " ", "--b", "x", "--documented-empty", "", "--own", "", "--c", "", "--flag"])
        self.assertEqual((a.a, a.b, a.documented_empty, a.own, a.c, a.flag, a.positional), (" ", ["x"], "", "", "", True, ""))
        self.assertEqual(p.parse_args(["x"]).documented_empty, "")     # a default "" is not parsed through the type

    def test_non_empty_value_still_parses(self):
        # positive side: the type returns the value unchanged
        sys.path.insert(0, HERE)
        from verifier import nonempty
        self.assertEqual(nonempty("ES,IT"), "ES,IT")


if __name__ == "__main__":
    unittest.main()

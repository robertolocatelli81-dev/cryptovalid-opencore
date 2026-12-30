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

    def test_int_options_have_one_grammar(self):
        # int() takes more than digits: "1_0" was 10; the rule holds in the parser, a group and a subparser
        sys.path.insert(0, HERE)
        import contextlib
        import io
        from verifier import Parser
        p = Parser(prog="t"); p.add_argument("--n", type=int, default=7); p.add_argument_group("g").add_argument("--g", type=int)
        q = p.add_subparsers(dest="cmd").add_parser("sub"); q.add_argument("index", type=int); q.add_argument("--s", type=int)
        for bad in ("1_0", " 1", "1 ", "+1", "\u0661", "\uff11", "1\n", "", "-", "--1", "1.0", "0x1", "9" * 19):
            for argv in (["--n=" + bad], ["--g=" + bad], ["sub", "1", "--s=" + bad], ["sub", bad]):
                with self.subTest(argv=argv), self.assertRaises(SystemExit) as c, contextlib.redirect_stderr(io.StringIO()):
                    p.parse_args(argv)
                self.assertEqual(c.exception.code, 2)
        a = p.parse_args(["--n=-3", "--g", "0", "sub", "12", "--s", "9" * 18])
        self.assertEqual((a.n, a.g, a.index, a.s), (-3, 0, 12, 10 ** 18 - 1))
        self.assertEqual(p.parse_args([]).n, 7)

    def test_float_options_have_one_grammar(self):
        # the pair of the integers: float() takes "1_0", " 1", "+1" and the digits of other scripts too
        sys.path.insert(0, HERE)
        import contextlib
        import io
        from verifier import Parser
        p = Parser(prog="t"); p.add_argument("--f", type=float, default=2.0)
        q = p.add_subparsers(dest="cmd").add_parser("sub"); q.add_argument("--s", type=float)
        for bad in ("1_0", " 1", "1 ", "+1", "\u0661", "\uff11.5", "1\n", "", "-", "--1", "0x1", "1e", ".", "e5", "nan", "inf",
                    "-inf", "Infinity", "1e999"):
            for argv in (["--f=" + bad], ["sub", "--s=" + bad]):
                with self.subTest(argv=argv), self.assertRaises(SystemExit) as c, contextlib.redirect_stderr(io.StringIO()):
                    p.parse_args(argv)
                self.assertEqual(c.exception.code, 2)
        a = p.parse_args(["--f=-1.5e-3", "sub", "--s", ".5"])
        self.assertEqual((a.f, a.s), (-0.0015, 0.5))
        self.assertEqual((p.parse_args(["--f", "7"]).f, p.parse_args(["--f", "1."]).f, p.parse_args([]).f), (7.0, 1.0, 2.0))

    def test_an_integer_of_json_is_ascii(self):
        # without the _json module in C (PyPy), up to Python 3.11, the scanner gives {"a": 1\uff16} to parse_int as "1\uff16"
        sys.path.insert(0, HERE)
        import verifier as V
        for bad in ("1\uff16", "\u0661\u0662", "-\u0663"):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "not ASCII"):
                V._bounded_int(bad)
        self.assertEqual((V._bounded_int("16"), V._bounded_int("-3")), (16, -3))
        import subprocess
        code = ("import sys; sys.modules['_json'] = None\n"
                "sys.path.insert(0, sys.argv[1]); import verifier as V\n"
                "try: print(V._loads_strict('{\"a\": 1\\uff16}'))\n"
                "except ValueError: print('refused')\n"
                "print(V._loads_strict('{\"a\": 16}'))\n")
        out = subprocess.run([sys.executable, "-c", code, HERE], capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(out.stdout.splitlines(), ["refused", "{'a': 16}"], out.stderr[-300:])

    def test_a_fraction_and_an_escape_of_json_are_ascii(self):
        # the same scanner gives 1.5\uff16 to parse_float, and reads the four characters after a backslash-u with int(x, 16)
        sys.path.insert(0, HERE)
        import verifier as V
        bad = ['{"a": 1.5\uff16}', '{"a": 1e\uff16}', '"\\u+041"', '{"\\u 041": 1}', '"\\u0_41"', '"\\u\uff10\uff10\uff14\uff11"',
               '"\\u-041"', '["\\\\\\u00\uff14\uff11"]', '"\\u004"', '"\\ud83d\\u+e00"']
        kept = [('{"b": "\\u0041\\\\u+041", "c": "\\\\\\\\u 041"}', {"b": "A\\u+041", "c": "\\\\u 041"}), ('["\\ud83d\\uDE00"]', ["\U0001f600"])]
        for text in bad[:2]:
            with self.subTest(text=ascii(text)), self.assertRaisesRegex(ValueError, "not ASCII"):
                V._portable_float(text[6:-1])
        self.assertEqual(V.json_loads_bounded('{"a": 1.5, "b": -2e3}'), {"a": 1.5, "b": -2000.0})
        for text in bad[2:]:
            with self.subTest(text=ascii(text)), self.assertRaisesRegex(ValueError, "four hexadecimal"):
                V._escapes_are_hex(text)
        import subprocess
        code = ("import sys\n"
                "if sys.argv[2] == 'without': sys.modules['_json'] = None\n"
                "sys.path.insert(0, sys.argv[1]); import json.scanner, verifier as V\n"
                "assert (json.scanner.c_make_scanner is None) == (sys.argv[2] == 'without')\n"
                "bad, kept = %r, %r\n"
                "n = 0\n"
                "for f in (V.json_loads_bounded, V._loads_strict):\n"
                "    for text in bad:\n"
                "        try: f(text)\n"
                "        except ValueError: n += 1\n"
                "    for text, value in kept:\n"
                "        assert f(text) == value, ascii(text)\n"
                "print(n)\n" % (bad, kept))
        for reader in ("with", "without"):
            out = subprocess.run([sys.executable, "-c", code, HERE, reader], capture_output=True, text=True, encoding="utf-8", timeout=60)
            self.assertEqual((reader, out.stdout.strip()), (reader, str(2 * len(bad))), out.stderr[-300:])

    def test_non_empty_value_still_parses(self):
        # positive side: the type returns the value unchanged
        sys.path.insert(0, HERE)
        from verifier import nonempty
        self.assertEqual(nonempty("ES,IT"), "ES,IT")


if __name__ == "__main__":
    unittest.main()

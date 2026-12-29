#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SPEC v0.23 §17 rule 9 (2026-12-26): what a command is asked for is done, or refused. Every option of every command, found by
walking its parser and not from a list, is given an empty value, `--opt=--` (which argparse of Python 3.9 to 3.11 drops) and a
prefix of its name; an option that takes a list is given none, and one that takes a value is given twice. Until 0.33.1 `cryptovalid_ingest verify --lotl --lotl-ms`
lifted the restriction to the member states, a limit of NaN was never passed, and `--pref` was `--prefix`. With them, the
instants read alike by every Python and the time of a saved state that cannot be read."""
import argparse
import contextlib
import glob
import http.client
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cryptovalid_checkpoint as C  # noqa: E402
import cryptovalid_ingest as I  # noqa: E402
import cryptovalid_jws as J  # noqa: E402
import cryptovalid_lotl as L  # noqa: E402
import cryptovalid_merkle as M  # noqa: E402
import cryptovalid_monitor as MON  # noqa: E402
import cryptovalid_pruning_probe as P  # noqa: E402
import cryptovalid_reanchor as RE  # noqa: E402
import cryptovalid_report as REP  # noqa: E402
import cryptovalid_witness as W  # noqa: E402
import dora_incident as D  # noqa: E402
import refresh_regulatory as R  # noqa: E402
import verifier as V  # noqa: E402

LEDGER = os.path.join(HERE, "examples", "sample_ledger.jsonl")
# "" is the documented value of these four (their default); the command itself refuses it in the others, below
DOCUMENTED = {("cryptovalid_witness serve", "--prefix"), ("dora_incident attest", "--incident-id"),
              ("dora_incident attest", "--as-of"), ("tx_evidence attest", "--as-of")}
BY_THE_COMMAND = {("cryptovalid_ingest verify", "--pubkey"), ("cryptovalid_ingest verify", "--pq-pubkey"), ("verify_evidence", "--profile")} | {
    ("cryptovalid_tip check", x) for x in ("--tip", "--trusted-pubkey", "--not-before", "--expect-ledger-id", "--trusted-pq-pubkey")} | {
    ("verifier", x) for x in ("--tip", "--trusted-pubkey", "--trusted-pq-pubkey", "--tip-not-before", "--expect-ledger-id")}


class _Stop(Exception):
    pass


def _walk(name, parser, out):
    out[name] = parser
    for a in parser._actions:
        if isinstance(a, argparse._SubParsersAction):
            for k, sub in a.choices.items():
                _walk(f"{name} {k}", sub, out)


def parsers():
    """{command: parser} of every module of the folder that builds one"""
    out = {}
    for path in sorted(glob.glob(os.path.join(HERE, "*.py"))):
        name = os.path.basename(path)[:-3]
        with open(path, encoding="utf-8") as f:
            if name.startswith("test_") or "Parser(" not in f.read():
                continue
        module, got = importlib.import_module(name), []

        def stop(self, *a, _got=got, **k):
            _got.append(self)
            raise _Stop
        for argv in ([], ["x"]):
            with mock.patch.object(argparse.ArgumentParser, "parse_args", stop), contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.suppress(_Stop, SystemExit):
                getattr(module.main, "__wrapped__", module.main)(argv)
            if got:
                break
        assert got, f"{name}: no parser seen"
        _walk(name, got[0], out)
    return out


def main(module, *argv):
    """(exit code, stdout, stderr) of the command"""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = module.main(list(argv))
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


class EveryOption(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parsers = parsers()

    def test_the_walk_sees_the_commands(self):
        self.assertGreaterEqual(len(self.parsers), 71)
        self.assertIn("cryptovalid_receipt inclusion", self.parsers)
        self.assertGreaterEqual(sum(len(p._option_string_actions) for p in self.parsers.values()), 170)

    def test_no_option_by_its_prefix(self):
        self.assertEqual([n for n, p in self.parsers.items() if p.allow_abbrev], [])

    def test_an_empty_value_and_a_lost_one(self):
        seen = set()
        for name, p in self.parsers.items():
            for a in p._actions:
                if not a.option_strings or a.nargs == 0:
                    continue
                for value in ("", "--"):
                    with self.subTest(command=name, option=a.option_strings[-1], value=value):
                        try:
                            with contextlib.redirect_stderr(io.StringIO()):
                                got = p._get_values(a, [value])
                        except (SystemExit, argparse.ArgumentError):
                            continue
                        self.assertTrue(got or value == "", got)   # "--" is a value or a refusal, never nothing
                        if value == "":
                            seen.add((name, a.option_strings[-1]))
        self.assertEqual(seen, DOCUMENTED | BY_THE_COMMAND)

    def test_a_value_option_is_given_once(self):
        """argparse keeps the last value: `signer verify --pubkey B --pubkey A` checked A alone, exit 0"""
        kinds = {}
        for name, p in self.parsers.items():
            for a in p._actions:
                if a.option_strings and a.nargs != 0:
                    kinds.setdefault(type(a).__name__, []).append((name, a.option_strings[-1]))
        self.assertEqual(sorted(kinds), ["_AppendAction", "_Once"], {k: v[:3] for k, v in kinds.items()})
        self.assertEqual((len(kinds["_Once"]), len(kinds["_AppendAction"])), (181, 25))
        p = V.Parser(prog="t")
        p.add_argument("--key")
        p.add_argument("--limit", type=float, default=2.0)     # a default is not a first value
        p.add_argument("--list", nargs="+")
        p.add_argument("--more", action="append")
        sub = p.add_subparsers(dest="cmd").add_parser("go")
        sub.add_argument("--key")
        for argv in (["--key", "a", "--key", "b"], ["--key=a", "--key=a"], ["--limit", "1", "--limit", "1"], ["--list", "a", "--list", "b"],
                     ["go", "--key", "a", "--key", "b"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as e, contextlib.redirect_stderr(io.StringIO()) as err:
                p.parse_args(argv)
            self.assertEqual(e.exception.code, 2)
            self.assertIn("given twice", err.getvalue())
        for _ in range(2):      # the same parser used again starts again; the two `--key` are two options
            a = p.parse_args(["--key", "a", "--limit", "1", "--list", "a", "b", "--more", "x", "--more", "y", "go", "--key", "b"])
            self.assertEqual((a.key, a.limit, a.list, a.more), ("b", 1.0, ["a", "b"], ["x", "y"]))
        self.assertEqual(p.parse_args([]).limit, 2.0)
        plain = argparse.ArgumentParser(prog="t")     # not a Parser: there the value itself is asked
        plain.add_argument("--key", action=V._Once)
        with self.assertRaises(SystemExit) as e, contextlib.redirect_stderr(io.StringIO()):
            plain.parse_args(["--key", "a", "--key", "b"])
        self.assertEqual((e.exception.code, plain.parse_args(["--key", "a"]).key), (2, "a"))
        for module, argv in ((RE, ["r.json", "--age-days", "1", "--age-days", "90"]), (MON, [LEDGER, "s.json", "--max-silence-h", "1e9", "--max-silence-h", "1"]),
                             (L, ["AAAA", "--ms", "IT", "--ms", "DE"])):
            rc, _, err = main(module, *argv)
            self.assertEqual(rc, 2, argv)
            self.assertIn("given twice", err)
        if importlib.util.find_spec("cryptography") is None:
            self.skipTest("the signatures need cryptography")
        import signer
        with tempfile.TemporaryDirectory() as d:
            signed, keys = os.path.join(d, "s.jsonl"), []
            for k in ("a", "b"):
                keys.append(signer.keygen(os.path.join(d, k))["public_key_hex"])
            signer.sign_ledger(LEDGER, signed, os.path.join(d, "a"))
            run = lambda *o: main(signer, "verify", signed, *o)[0]       # noqa: E731
            self.assertEqual([run("--pubkey", keys[0]), run("--pubkey", keys[1])], [0, 1])
            self.assertEqual([run("--pubkey", keys[1], "--pubkey", keys[0]), run("--pubkey", keys[0], "--pubkey", keys[0])], [2, 2])

    def test_the_ones_the_command_refuses(self):
        first = {"cryptovalid_ingest verify": ["cryptovalid_ingest.py", "verify", HERE], "verifier": ["verifier.py", LEDGER],
                 "verify_evidence": ["verify_evidence.py", "ledger", LEDGER],
                 "cryptovalid_tip check": ["cryptovalid_tip.py", "check", LEDGER, "--trusted-pubkey", "ab" * 32]}
        for name, option in sorted(BY_THE_COMMAND):
            argv = first[name][:3] if option == "--trusted-pubkey" else first[name]
            r = subprocess.run([sys.executable, os.path.join(HERE, argv[0]), *argv[1:], option, ""], capture_output=True, text=True,
                               encoding="utf-8", timeout=120)
            with self.subTest(command=name, option=option):
                self.assertEqual(r.returncode, 1 if option == "--not-before" else 2, r.stdout[-300:] + r.stderr[-300:])

    def test_the_parser_itself(self):
        p = V.Parser(prog="t")
        p.add_argument("--list", nargs="+")
        p.add_argument("--many", nargs="*")
        p.add_argument("--pair", nargs=2)
        p.add_argument("--limit", type=float)
        p.add_argument("--flag", action="store_true")
        p.add_argument("rest", nargs="*")
        for argv in (["--list"], ["--list="], ["--limit", "nan"], ["--limit=-inf"], ["--limit", "1e999"], ["--lim", "1"], ["--fl"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as e, contextlib.redirect_stderr(io.StringIO()):
                p.parse_args(argv)
            self.assertEqual(e.exception.code, 2)
        for option in ("--list", "--many"):
            with contextlib.redirect_stderr(io.StringIO()):
                try:
                    lost = getattr(p.parse_args([option + "=--"]), option[2:])      # Python 3.12.15 and later: the value "--"
                except SystemExit:
                    lost = ["--"]                                                   # before: dropped by argparse, refused here
            self.assertEqual(lost, ["--"])
        self.assertEqual(p.parse_args(["--many"]).many, [])   # any number of values, none included
        a = p.parse_args(["--limit", "-1.5", "--flag", "--list", "a", "b"])
        self.assertEqual((a.limit, a.flag, a.list, a.rest), (-1.5, True, ["a", "b"], []))


class WhatWasLeftOut(unittest.TestCase):
    def test_the_member_states(self):
        asked = []
        with mock.patch.object(L, "load_qualified_status", lambda ms, *a, **k: (asked.append(ms), (set(), [], {}))[1]):
            for flag in (["--ms"], ["--ms="]):
                self.assertEqual(main(L, "AAAA", *flag)[0], 2, flag)
            self.assertEqual(asked, [])
            main(L, "AAAA", "--ms=--")
            for bad in (" ", "I", "ITA", "1T", chr(0xcb) + "S", "IT,DE"):
                rc, _, err = main(L, "AAAA", "--ms", "IT", bad)
                self.assertEqual((rc, "two ASCII letters" in err), (2, True), bad)
            self.assertEqual(asked, [])              # nothing was fetched
            self.assertEqual(main(L, "AAAA", "--ms", "IT", "DE")[0], 1)
            self.assertEqual(asked, [["IT", "DE"]])
        for module, argv in ((I, ["verify", HERE]), (REP, [HERE])):
            for flag in (["--lotl", "--lotl-ms"], ["--lotl", "--lotl-ms="]):
                self.assertEqual(main(module, *argv, *flag)[0], 2, flag)
            for bad in (" ", "I", "ITA", "1T", chr(0xcb) + "S"):
                rc, _, err = main(module, *argv, "--lotl", "--lotl-ms", bad)
                self.assertEqual((rc, "argument --lotl-ms: " in err), (2, True), bad)
            rc, _, err = main(module, *argv, "--lotl-ms", "IT")
            self.assertEqual(rc, 2)
            self.assertIn("--lotl-ms needs --lotl", err)
            with tempfile.TemporaryDirectory() as d:       # with --lotl it is taken: an empty folder is judged, exit 1
                self.assertEqual(main(module, *[d if x == HERE else x for x in argv], "--lotl", "--lotl-ms", "IT")[0], 1)
        for given in ("ES,IT", "ES, IT", " ES ,IT "):      # the report takes one value, the codes between commas
            with mock.patch.object(REP, "generate_report", return_value={"valid": True}) as made:
                self.assertEqual(main(REP, HERE, "--lotl", "--lotl-ms", given)[0], 0, given)
            self.assertEqual(made.call_args.kwargs["lotl_ms"], ["ES", "IT"], given)
        for bad in ("ES,", ",IT", "ES,,IT", "ES;IT", "ES IT"):
            self.assertEqual(main(REP, HERE, "--lotl", "--lotl-ms", bad)[0], 2, bad)

    def test_the_member_states_in_the_library(self):
        with mock.patch.object(L, "_get", side_effect=AssertionError("the network")):
            for empty in ([], (), set(), iter(())):
                with self.assertRaisesRegex(ValueError, "at least one member-state code"):
                    L.load_qualified_status(empty)
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(ValueError, "lotl_member_states"):
                I.verify_archive(d, lotl_check=True, lotl_member_states=[])
        self.assertIsNone(I._member_states(None))
        self.assertEqual(I._member_states(("it", "ES")), ["ES", "IT"])

    def test_the_certificates_of_a_jws(self):
        self.assertEqual(main(J, "sign", LEDGER, "0", "nokey", "--x5c")[0], 2)
        if importlib.util.find_spec("cryptography") is None:
            self.skipTest("signing needs cryptography")
        with tempfile.TemporaryDirectory() as d:
            key = os.path.join(d, "k")
            with open(key, "w", encoding="utf-8", newline="") as f:
                f.write("11" * 32)
            with self.assertRaisesRegex(ValueError, "x5c"):
                J.sign_entry({}, key, [])

    def test_a_limit_that_is_never_passed(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.json")
            with open(p, "w", encoding="utf-8", newline="") as f:
                f.write('{"witnesses_with_tx": 3}')
            self.assertEqual([main(RE, p, "--age-days", x)[0] for x in ("1", "90", "nan", "inf")], [0, 1, 2, 2])
            with open(p, "w", encoding="utf-8", newline="") as f:      # no witness left: a threshold under 1 called it healthy
                f.write('{"witnesses_with_tx": 0}')
            self.assertEqual([main(RE, p, "--age-days", "1", "--min-witnesses", x)[0] for x in ("1", "0", "-1")], [1, 2, 2])
            state = os.path.join(d, "s.json")
            self.assertEqual([main(MON, LEDGER, state, "--max-silence-h", x)[0] for x in ("1", "nan", "inf")], [0, 2, 2])

    def test_the_time_of_the_saved_state(self):
        """no new entry since the last run: the silence asked for is measured, or the monitor is not green"""
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "s.json")
            self.assertEqual(main(MON, LEDGER, state)[0], 0)
            with open(state, encoding="utf-8") as f:
                saved = json.load(f)
            old, unread = "no new entries for", "SILENCE not checked"
            half_an_hour_ago, ninety_minutes_ago = (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - s)) for s in (1800, 5400))
            for ts, want in ((saved["ts"], None), (half_an_hour_ago, None), (ninety_minutes_ago, old), ("2020-01-01T00:00:00+00:00", old), ("2020-01-01T01:00:00Z", old),
                             ("2020-W01-1", unread), ("2020-01-01T00:00:00", unread), ("20200101T000000Z", unread),
                             ("2020-01-01T00:00:00,5+00:00", unread), ("x", unread), (None, unread), (1, unread)):
                with open(state, "w", encoding="utf-8", newline="") as f:
                    json.dump({**saved, "ts": ts}, f)
                rc, out, _ = main(MON, LEDGER, state, "--max-silence-h", "1")
                with self.subTest(ts=ts):
                    self.assertEqual(rc, 2 if want else 0)
                    self.assertIn(want or '"alerts": []', out)

    def test_an_answer_that_is_not_http(self):
        for broken in (http.client.BadStatusLine("x"), http.client.IncompleteRead(b"x")):
            with mock.patch("cryptovalid_net.open_url", side_effect=broken):
                status, body = W.add_checkpoint("http://127.0.0.1:1", b"n", 0, [])
            self.assertEqual((status, body[:12]), (0, b"no response:"))


class Instants(unittest.TestCase):
    def test_dora(self):
        t = D._parse
        self.assertEqual(t("2026-01-01T10:00:00Z"), t(" 2026-01-01 11:00:00.000+01:00 "))
        self.assertEqual(t("2026-01-01"), t("2026-01-01T00:00:00.000000"))     # without a zone: UTC, as before
        for bad in ("2026-W01-1", "20260101T100000Z", "2026-01-01T10:00:00,5Z", "2026-01-01T10:00:00+01", "2026-01-01T24:00:00Z",
                    "2026-01-01T10:00:00.1Z", "2026-01-01T10:00:00.1234567Z", "2026-02-30", "Z2026-01-01", "2026-01-01Z", "",
                    "\u0662026-01-01", "2026-01-01x10:00:00Z", "2026-01-01T10:00:00Z\nx"):
            with self.subTest(ts=bad), self.assertRaises(ValueError):
                t(bad)

    def test_the_date_of_a_regulatory_profile(self):
        now = R.datetime(2026, 1, 11, tzinfo=R.timezone.utc)
        self.assertEqual(R._days_since("2026-01-01", now), 10)
        for bad in ("20260101", "2026-W01-4", "2026-1-1", "2026-01-01\n", ""):
            with self.subTest(date=bad), self.assertRaisesRegex(ValueError, "not YYYY-MM-DD"):
                R._days_since(bad, now)

    @unittest.skipUnless(hasattr(time, "tzset"), "Windows: the zone of a process is not set from TZ")
    def test_the_age_of_an_anchor_is_in_utc(self):
        """time.mktime read a UTC instant in the zone of the machine"""
        at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 86400))
        kept = {"witnesses_with_tx": 2, "verdict": "retained", "strict_2of_ok": True}
        try:
            with mock.patch.dict(os.environ, {"TZ": "UTC-12"}), mock.patch.object(P, "probe_retention", return_value=kept):
                time.tzset()
                self.assertEqual(P.probe_decay([{"signature": "s", "anchored_utc": at}])["anchors"][0]["age_days"], 1.0)
        finally:
            time.tzset()


@unittest.skipUnless(os.path.isdir("/proc/self/fd"), "counts the descriptors in /proc")
class ADescriptorOfAFolder(unittest.TestCase):
    def test_it_is_closed(self):
        """os.fdopen raises on a folder and leaves the descriptor open"""
        with tempfile.TemporaryDirectory() as d:
            tile = os.path.join(d, "t")
            with open(tile, "wb"):
                pass
            before = len(os.listdir("/proc/self/fd"))
            with self.assertRaises(C.NoteError):
                C.read_note_file(d)
            real = os.open     # the folder takes the place of the tile after it was looked at
            with mock.patch.object(M.os, "open", lambda p, *a, **k: real(d if p == tile else p, *a, **k)), \
                    self.assertRaises(M.TileError):
                M._read_file(tile)
            self.assertEqual(len(os.listdir("/proc/self/fd")), before)


if __name__ == "__main__":
    unittest.main()

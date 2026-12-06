#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""cryptovalid_anomaly.py (EXPERIMENTAL, 2026-12-06): the heat kernel is right, a planted ring is found, a ledger without
one gives no flag, the ledger is only read, and the command's options are closed.

The ledgers come from OMEGA's benchmark generator (chain/ledger_anomaly.py self_test, 2026-08-01, same author), copied
below unchanged in its shape: 40 actors, 30 resources with Zipf popularity, 400 entries; seeds 2026..2035 for the ledgers,
0..9 for the shuffles (the first 10 of the 40 measured in the module's docstring)."""
import hashlib
import json
import math
import os
import random
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
for _k in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "VECLIB_MAXIMUM_THREADS"):
    os.environ.setdefault(_k, "1")   # before numpy is imported: small matrices, one thread (as the command does)
sys.path.insert(0, HERE)
import cryptovalid_anomaly as CA  # noqa: E402

try:
    import numpy as np
except ImportError:   # the extra `anomaly`
    np = None
NEED_NUMPY = unittest.skipIf(np is None, "numpy not installed (extra `anomaly`)")
K = 5   # ring actors 0..4


def _sha(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def omega_ledger(seed, eps, pool, n_act=40, n_res=30, n_ent=400, k=K):
    rng = np.random.default_rng(seed)
    zipf = 1.0 / np.arange(1, n_res + 1); zipf /= zipf.sum()
    out = []
    for i in range(n_ent):
        a = int(rng.integers(0, n_act))
        r = pool[int(rng.integers(0, len(pool)))] if (a < k and rng.random() < eps) else int(rng.choice(n_res, p=zipf))
        out.append({"idx": i, "data": {"agent": a, "resource": r}})
    return out


def flagged(entries, seed):
    return {json.loads(x["actor"]) for x in CA.assess(entries, "agent", "resource", seed=seed)["flagged"]}


@NEED_NUMPY
class TestHeatKernel(unittest.TestCase):
    def test_two_nodes_closed_form(self):
        # one actor, one resource, w entries: L = [[w,-w],[-w,w]], diag exp(-tL) = (1 + exp(-2wt)) / 2
        for w in (1, 3):
            for t in (0.5, 1.0, 2.0):
                got = CA.return_scores(np, np.array([0] * w), np.array([0] * w), 1, 1, t)[0]
                self.assertAlmostEqual(got, (1 + math.exp(-2 * w * t)) / 2, places=12)

    def test_against_a_taylor_series_computed_apart(self):
        rnd = random.Random(7)
        na, nr = 4, 5
        a = [rnd.randrange(na) for _ in range(30)]; r = [rnd.randrange(nr) for _ in range(30)]
        n = na + nr
        A = [[0.0] * n for _ in range(n)]
        for x, y in zip(a, r):
            A[x][na + y] += 1; A[na + y][x] += 1
        M = [[(-sum(A[i]) if i == j else A[i][j]) * 0.5 / 16 for j in range(n)] for i in range(n)]   # -L t, t=0.5, /2^4
        E = [[float(i == j) for j in range(n)] for i in range(n)]; term = [row[:] for row in E]
        for k in range(1, 30):
            term = [[sum(term[i][m] * M[m][j] for m in range(n)) / k for j in range(n)] for i in range(n)]
            E = [[E[i][j] + term[i][j] for j in range(n)] for i in range(n)]
        for _ in range(4):
            E = [[sum(E[i][m] * E[m][j] for m in range(n)) for j in range(n)] for i in range(n)]
        got = CA.return_scores(np, np.array(a), np.array(r), na, nr, 0.5)
        for i in range(na):
            self.assertAlmostEqual(got[i], E[i][i], places=9)


@NEED_NUMPY
class TestControls(unittest.TestCase):
    def test_no_ring_no_flag(self):
        for s in range(10):
            self.assertEqual(flagged(omega_ledger(2026 + s, 0.0, [0, 1, 2]), s), set(), s)

    def test_planted_ring_on_its_own_resources_is_found(self):
        found = 0
        for s in range(10):
            f = flagged(omega_ledger(2026 + s, 0.9, ["r1", "r2", "r3"]), s)
            self.assertTrue(f & set(range(K)), s)                  # positive control: the ring is seen in every ledger
            self.assertLessEqual(len(f - set(range(K))), 1, (s, f))
            found += len(f & set(range(K)))
        self.assertGreaterEqual(found, 40)                         # of 50 ring actors (186/200 over 40 ledgers)

    def test_alpha_is_the_bound_and_p_counts_the_observed(self):
        """mutation review: an actor is flagged iff its family p-value <= alpha, and p = (1 + #shuffles at least as
        extreme) / (shuffles + 1), so a ring actor beyond every shuffle has p = 1 / 1000 with 999 shuffles"""
        es = omega_ledger(2026, 0.9, ["r1", "r2", "r3"])
        wide = CA.assess(es, "agent", "resource", seed=0, alpha=0.5)["flagged"]
        ps = sorted({x["p_family"] for x in wide})
        self.assertEqual(ps[0], 0.001)
        self.assertGreaterEqual(len(ps), 2, wide)
        for cut in ps:
            got = {x["actor"] for x in CA.assess(es, "agent", "resource", seed=0, alpha=cut)["flagged"]}
            self.assertEqual(got, {x["actor"] for x in wide if x["p_family"] <= cut}, cut)
            self.assertTrue(all(x["p_family"] <= cut for x in CA.assess(es, "agent", "resource", seed=0, alpha=cut)["flagged"]))

    def test_what_is_said_not_to_be_seen(self):
        # the docstring's third measure: a ring hidden in the most popular resources is not flagged
        hit = sum(len(flagged(omega_ledger(2026 + s, 0.9, [0, 1, 2]), s) & set(range(K))) for s in range(10))
        self.assertEqual(hit, 0)


@NEED_NUMPY
class TestDecisionRule(unittest.TestCase):
    """The decision of assess() apart from the score (review of 93998b0: `>=` could become `>`, |z| could become z, the
    guard on an actor no shuffle moves could go, and the bounds could move by one, with every test green)."""
    TWO = [{"data": {"a": a, "r": r}} for a, r in ((0, 0), (0, 1), (1, 0), (1, 1), (2, 0), (2, 1))]   # 3 actors, 2 resources

    def _with_scores(self, obs, null, **kw):
        """assess() over TWO with the scores given: obs for the ledger, null(i) for the i-th shuffle."""
        from unittest import mock
        calls = []

        def fake(np_, a_idx, r_idx, n_act, n_res, t):
            calls.append(1)
            return np.array(obs if len(calls) == 1 else null(len(calls) - 2), dtype=float)
        with mock.patch.object(CA, "return_scores", fake), np.errstate(all="raise"):
            return CA.assess(self.TWO, "a", "r", **kw)

    def test_a_shuffle_equal_to_the_ledger_counts_against_it(self):
        # a third of the shuffles give the ledger's own scores: p is about 1/3, never 1/1000 (`>=`, not `>`)
        obs = [0.9, 0.5, 0.5]
        r = self._with_scores(obs, lambda i: obs if i % 3 == 0 else [0.5, 0.5 + 0.01 * (i % 2), 0.5])
        self.assertEqual(r["flagged"], [])
        tiny = [{"data": {"a": 0, "r": 0}}, {"data": {"a": 0, "r": 0}}, {"data": {"a": 1, "r": 1}}]   # the real score
        self.assertEqual(CA.assess(tiny, "a", "r")["flagged"], [])

    def test_an_actor_below_chance_is_flagged_too(self):
        r = self._with_scores([0.1, 0.5, 0.5], lambda i: [0.5 + 0.01 * (i % 3 - 1), 0.5 + 0.01 * (i % 2), 0.5 - 0.01 * (i % 2)])
        self.assertEqual([(x["actor"], x["direction"], x["p_family"]) for x in r["flagged"]],
                         [("0", "more spread than chance", 0.001)])
        r = self._with_scores([0.9, 0.5, 0.5], lambda i: [0.5 + 0.01 * (i % 3 - 1), 0.5 + 0.01 * (i % 2), 0.5 - 0.01 * (i % 2)])
        self.assertEqual([(x["actor"], x["direction"]) for x in r["flagged"]], [("0", "more concentrated than chance")])

    def test_an_actor_no_shuffle_moves_is_not_tested(self):
        # actor 2 has the same score in the ledger and in every shuffle: z = 0, no division by zero (errstate raises)
        r = self._with_scores([0.5, 0.5, 0.7], lambda i: [0.5 + 0.01 * (i % 3 - 1), 0.5 + 0.01 * (i % 2), 0.7])
        self.assertEqual(r["flagged"], [])

    def test_bounds_are_inclusive(self):
        for n in (CA.MIN_PERMUTATIONS, CA.MAX_PERMUTATIONS):
            self.assertEqual(self._with_scores([0.5, 0.5, 0.5], lambda i: [0.5, 0.5, 0.5], permutations=n)["flagged"], [])
        self.assertEqual(self._with_scores([0.5, 0.5, 0.5], lambda i: [0.5, 0.5, 0.5], max_nodes=5)["actors"], 3)
        with self.assertRaises(ValueError):
            self._with_scores([0.5, 0.5, 0.5], lambda i: [0.5, 0.5, 0.5], max_nodes=4)


class TestReportShape(unittest.TestCase):
    def test_one_actor_or_one_resource_is_nothing_to_compare(self):
        for es in ([{"data": {"a": 0, "r": 0}}, {"data": {"a": 0, "r": 1}}], [{"data": {"a": 0, "r": 0}}, {"data": {"a": 1, "r": 0}}]):
            r = CA.assess(es, "a", "r")
            self.assertIn("note", r)
            self.assertEqual(r["flagged"], [])

    def test_lists_of_idx_are_cut(self):
        r = CA.assess([{"data": {}}] * 12 + [{"data": {"a": 0, "r": 0}}], "a", "r")
        self.assertEqual((r["entries_without_keys"], r["entries_without_keys_idx"]), (12, list(range(10))))

    @NEED_NUMPY
    def test_entries_idx_of_a_flagged_actor_are_the_first_twenty(self):
        from unittest import mock
        es = [{"data": {"a": 0, "r": i % 2}} for i in range(25)] + [{"data": {"a": 1, "r": 0}}, {"data": {"a": 2, "r": 1}}]
        calls = []

        def fake(np_, a_idx, r_idx, n_act, n_res, t):
            calls.append(1)
            return np.array([0.9, 0.5, 0.5] if len(calls) == 1 else [0.5 + 0.01 * (len(calls) % 3 - 1), 0.5 + 0.01 * (len(calls) % 2), 0.5])
        with mock.patch.object(CA, "return_scores", fake):
            f = CA.assess(es, "a", "r")["flagged"]
        self.assertEqual([(x["actor"], x["entries_idx"]) for x in f], [("0", list(range(20)))])

    def test_a_line_is_cut_at_line_feeds_only(self):
        # U+2028, U+0085 and the other characters str.splitlines() cuts at are legal inside a JSON string
        d = tempfile.mkdtemp(prefix="cv-anomaly-")
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        p = os.path.join(d, "l.jsonl")
        with open(p, "wb") as f:
            for sep in ("\u2028", "\u2029", "\x85", "\x1c", "\x0c"):
                f.write(('{"data":{"a":"x%sy","r":1}}' % sep).encode("utf-8") + b"\r\n")
        _, entries, bad = CA.read_entries(p)
        self.assertEqual((len(entries), bad), (3, [3, 4]))   # U+001C and U+000C raw in a string are not JSON: named, not entries
        self.assertEqual([e["data"]["a"] for e in entries], ["x\u2028y", "x\u2029y", "x\x85y"])


class TestReadOnlyAndClosed(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="cv-anomaly-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.d, ignore_errors=True))

    def _cli(self, *args):
        env = dict(os.environ, HOME=self.d)
        return subprocess.run([sys.executable, os.path.join(HERE, "cryptovalid_anomaly.py"), *args], capture_output=True,
                              text=True, encoding="utf-8", timeout=600, env=env)

    def test_options_out_of_range_are_refused(self):
        for kw in ({"alpha": 0}, {"alpha": 1}, {"permutations": 98}, {"permutations": 10 ** 6}, {"t": 0},
                   {"t": float("inf")}, {"t": float("nan")}):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                CA.assess([], "a", "r", **kw)

    def test_entries_without_the_keys_are_counted_not_dropped_silently(self):
        es = [{"data": {"agent": 1, "resource": 2}}, {"data": {"agent": 1}}, {"data": "x"}, {"nodata": 1}, [], None]
        r = CA.assess(es, "agent", "resource")
        self.assertEqual((r["entries_used"], r["entries_without_keys"], r["entries_without_keys_idx"]), (1, 5, [1, 2, 3, 4, 5]))
        self.assertIn("note", r)

    def test_labels_keep_json_types_apart(self):
        a, _, _, _ = CA.edges([{"data": {"a": 1, "r": 0}}, {"data": {"a": "1", "r": 0}}, {"data": {"a": True, "r": 0}}], "a", "r")
        self.assertEqual(len(set(a)), 3)

    def test_too_many_nodes_is_refused_by_name(self):
        es = [{"data": {"a": i, "r": i}} for i in range(300)]
        with self.assertRaises(ValueError) as cm:
            CA.assess(es, "a", "r")
        self.assertIn("too_many_nodes", str(cm.exception))

    @NEED_NUMPY
    def test_cli_reads_and_never_writes(self):
        p = os.path.join(self.d, "l.jsonl")
        with open(p, "w", encoding="utf-8", newline="") as f:
            f.write("".join(json.dumps(e) + "\n" for e in omega_ledger(2026, 0.9, ["r1", "r2", "r3"])) + "[1]\n")
        before = (os.stat(p).st_mtime_ns, _sha(p), sorted(os.listdir(self.d)))
        r = self._cli(p, "--actor-key", "agent", "--resource-key", "resource", "--permutations", "199")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual(out["ledger_sha256"], before[1])
        self.assertEqual(out["lines_not_objects"], [400])
        self.assertTrue({json.loads(x["actor"]) for x in out["flagged"]} & set(range(K)))
        self.assertEqual(before, (os.stat(p).st_mtime_ns, _sha(p),
                                  sorted(os.listdir(self.d))))

    def test_cli_usage_errors(self):
        p = os.path.join(self.d, "l.jsonl")
        with open(p, "w", encoding="utf-8", newline="") as f:
            f.write("{}\n")
        for args in ([p], [p, "--actor-key", "a"], [p, "--actor-key", "a", "--resource-key", "r", "--alpha", "2"],
                     [p, "--actor-key", "a", "--resource-key", "r", "--unknown"]):
            with self.subTest(args=args):
                self.assertEqual(self._cli(*args).returncode, 2)
        r = self._cli(os.path.join(self.d, "absent.jsonl"), "--actor-key", "a", "--resource-key", "r")
        self.assertEqual(r.returncode, 2)
        self.assertIn("unreadable", r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)

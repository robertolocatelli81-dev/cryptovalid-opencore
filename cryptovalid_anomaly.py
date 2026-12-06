# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""Behavioural anomalies on the actor-resource graph of a ledger (2026-12-06).

Status: EXPERIMENTAL (README, "Core and experimental modules"). An aid to investigation, never a verdict on the ledger:
the chain is `verifier.py`'s (a ledger whose chain fails is not made better or worse here), and a flagged actor is a
candidate to look at, not a finding of fraud.

Read-only: the ledger is read once, through `verifier.read_input` (SPEC §5 step 0); nothing is written beside it.

What it does. Each entry whose `data` carries both `<actor_key>` and `<resource_key>` is an edge actor-resource (weight =
number of entries); the score of an actor is the return probability of the continuous-time random walk on the graph's
Laplacian, the diagonal of exp(-tL) at the actor's node (heat kernel). An actor whose entries concentrate on resources that
few others use (a ring sharing its own pool) returns more often than chance; an actor spread over popular resources less.
The null is the same ledger with the resources shuffled across its entries (each actor keeps its number of entries, each
resource its number of uses): for every actor the score is standardised against its own null (z), and the family-wise
p-value of an actor is the share of shuffles whose largest |z| over all actors reaches the actor's |z| (max-T,
Westfall-Young). An actor is flagged when that p-value is at most `alpha`: under the null, the chance that any actor of
the ledger is flagged is at most `alpha`.

Origin: the heat-kernel score is OMEGA's `chain/ledger_anomaly.py` (same author, 2026-08-01), brought here under this
repository's licence: diag(exp(-tL)) computed by the eigendecomposition of L (numpy) instead of `scipy.linalg.expm`;
the null by shuffling, with max-T, replaces OMEGA's "top 5 %" (which flags 5 % of any ledger, a normal one included).

Measured on 2026-12-06 with the defaults (alpha 0.01, 999 shuffles, t 1), on ledgers from OMEGA's own benchmark generator
(40 actors, 30 resources with Zipf popularity, 400 entries; written on 2026-08-01 for OMEGA's benchmark, not for this
module), 40 ledgers (generator seeds 2026..2065, shuffle seeds 0..39):
  - without collusion: 0 actors flagged in 40 ledgers;
  - a ring of 5 actors putting 90 % of their entries on 3 resources nobody else uses: at least one ring actor flagged in
    40 of 40 ledgers, 186 of the 200 ring actors flagged, 2 actors outside the ring flagged;
  - the same ring on the three MOST popular resources (OMEGA's benchmark case): 0 of the 200 ring actors flagged, 1
    actor outside the ring flagged. Collusion hidden in what everybody uses is not seen by this score.
test_anomaly_20261206.py repeats the first 10 seeds. Not measured: real ledgers of operations (none with an actor and a
resource field whose licence allows the use was at hand on that date).

Needs numpy (the extra `anomaly`); without it the command exits 74 with the reason and no outcome, as for a check that
cannot run here.

    python3 cryptovalid_anomaly.py LEDGER --actor-key agent --resource-key resource [--alpha 0.01] [--permutations 999]
                                   [--seed 0] [--t 1.0] [--max-nodes 500]
"""
from __future__ import annotations

import hashlib
import json
from typing import Dict, List, Optional

try:   # 0.20.3: the one writer of every command (verifier.py)
    import verifier
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore import verifier

MAX_NODES = 500          # actors + resources: one eigendecomposition per shuffle, O(n^3); a larger ledger is cut in windows
MIN_PERMUTATIONS, MAX_PERMUTATIONS = 99, 100000


def _np():
    try:
        import numpy
    except ImportError:
        raise verifier.CheckNotRun("the anomaly analysis needs numpy (pip install 'cryptovalid-opencore[anomaly]')") from None
    return numpy


def _label(v) -> str:
    """Any JSON value as a label: its canonical JSON (1 and "1" are two actors, as they are two values)."""
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def edges(entries: List[Dict], actor_key: str, resource_key: str):
    """(actor labels, resource labels, idx of the entries used, idx of the entries without the two keys)."""
    acts, ress, used, skipped = [], [], [], []
    for i, e in enumerate(entries):
        d = e.get("data") if isinstance(e, dict) else None
        if isinstance(d, dict) and actor_key in d and resource_key in d:
            acts.append(_label(d[actor_key])); ress.append(_label(d[resource_key])); used.append(i)
        else:
            skipped.append(i)
    return acts, ress, used, skipped


def return_scores(np, a_idx, r_idx, n_act: int, n_res: int, t: float):
    """diag(exp(-tL)) at the actor nodes of the bipartite graph whose edges are the pairs (a_idx[k], r_idx[k])."""
    n = n_act + n_res
    A = np.zeros((n, n))
    np.add.at(A, (a_idx, n_act + r_idx), 1.0)
    A = A + A.T
    w, V = np.linalg.eigh(np.diag(A.sum(1)) - A)
    return (V[:n_act] ** 2) @ np.exp(-w * t)


def assess(entries: List[Dict], actor_key: str, resource_key: str, *, alpha: float = 0.01, permutations: int = 999,
           seed: int = 0, t: float = 1.0, max_nodes: int = MAX_NODES) -> Dict:
    """The report (a dict). Raises ValueError for an option out of range or a graph larger than max_nodes, and
    verifier.CheckNotRun without numpy."""
    if not (0 < alpha < 1):
        raise ValueError("alpha must be in (0, 1)")
    if not (MIN_PERMUTATIONS <= permutations <= MAX_PERMUTATIONS):
        raise ValueError(f"permutations must be in [{MIN_PERMUTATIONS}, {MAX_PERMUTATIONS}]")
    if not (t > 0 and t < float("inf")):
        raise ValueError("t must be a positive finite number")
    acts, ress, used, skipped = edges(entries, actor_key, resource_key)
    actors, resources = sorted(set(acts)), sorted(set(ress))
    report = {"entries": len(entries), "entries_used": len(used), "entries_without_keys": len(skipped),
              "entries_without_keys_idx": skipped[:10], "actors": len(actors), "resources": len(resources),
              "method": {"score": "heat-kernel return probability diag(exp(-tL)), t=%g" % t,
                         "null": "resources shuffled across the used entries, %d shuffles, seed %d" % (permutations, seed),
                         "decision": "max-T family-wise p-value <= alpha = %g" % alpha},
              "flagged": []}
    if len(actors) + len(resources) > max_nodes:
        raise ValueError(f"too_many_nodes: {len(actors)} actors + {len(resources)} resources > {max_nodes}; "
                         "analyse the ledger in windows")
    if len(actors) < 2 or len(resources) < 2:
        report["note"] = "fewer than two actors or two resources: nothing to compare"
        return report
    np = _np()
    ai = {a: k for k, a in enumerate(actors)}
    ri = {r: k for k, r in enumerate(resources)}
    a_idx = np.array([ai[a] for a in acts]); r_idx = np.array([ri[r] for r in ress])
    obs = return_scores(np, a_idx, r_idx, len(actors), len(resources), t)
    rng = np.random.default_rng(seed)
    null = np.array([return_scores(np, a_idx, rng.permutation(r_idx), len(actors), len(resources), t)
                     for _ in range(permutations)])
    mu, sd = null.mean(0), null.std(0)
    flat = sd <= 1e-12 * np.maximum(1.0, np.abs(mu))   # an actor whose score no shuffle moves: nothing to test
    sd = np.where(flat, 1.0, sd)
    z = np.where(flat, 0.0, (obs - mu) / sd)
    zmax = np.abs(np.where(flat, 0.0, (null - mu) / sd)).max(1)
    p = (1 + (zmax[None, :] >= np.abs(z)[:, None]).sum(1)) / (permutations + 1)
    for k in np.argsort(-np.abs(z)):
        if p[k] > alpha:
            break
        who = actors[int(k)]
        report["flagged"].append({"actor": who, "z": round(float(z[k]), 3), "p_family": round(float(p[k]), 6),
                                  "direction": "more concentrated than chance" if z[k] > 0 else "more spread than chance",
                                  "entries_idx": [used[j] for j, a in enumerate(acts) if a == who][:20]})
    return report


def read_entries(path: str):
    """The entries of the ledger at `path` (read once, bounded: verifier.read_input) and the lines that are not objects."""
    data = verifier.read_input(path)
    entries, bad = [], []
    for n, line in enumerate(data.decode("utf-8", "surrogateescape").split("\n")):
        if not line.strip(" \t\r"):
            continue
        try:
            o = verifier._loads_strict(line)
        except (ValueError, RecursionError):
            o = None
        if isinstance(o, dict):
            entries.append(o)
        else:
            bad.append(n)
    return data, entries, bad


try:   # 0.20.3: the one writer of every command (verifier.py): an outcome is written whole, or exit 74
    from verifier import Parser, emit, receipt_cli
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import Parser, emit, receipt_cli

_ONE_THREAD = ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "VECLIB_MAXIMUM_THREADS")


@receipt_cli
def main(argv: Optional[List[str]] = None) -> int:
    import os
    for k in _ONE_THREAD:   # matrices of a few hundred nodes: BLAS threads cost more than they give (measured on
        os.environ.setdefault(k, "1")   # 2026-12-06: 5.5 cores busy); read when numpy is first imported, below
    p = Parser(prog="cryptovalid_anomaly", description="EXPERIMENTAL: actors whose use of resources departs from "
               "chance (heat kernel on the actor-resource graph, shuffle null, max-T). Read-only; not a verdict.")
    p.add_argument("ledger")
    p.add_argument("--actor-key", required=True, help="member of `data` naming the actor")
    p.add_argument("--resource-key", required=True, help="member of `data` naming the resource")
    p.add_argument("--alpha", type=float, default=0.01)
    p.add_argument("--permutations", type=int, default=999)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--t", type=float, default=1.0)
    p.add_argument("--max-nodes", type=int, default=MAX_NODES)
    a = p.parse_args(argv)
    try:
        data, entries, bad = read_entries(a.ledger)
    except (OSError, ValueError) as e:
        emit(json.dumps({"tool": "cryptovalid_anomaly (experimental)", "ledger": a.ledger,
                         "error": f"unreadable: {type(e).__name__}"}, indent=1))
        return 2
    try:   # without numpy verifier.CheckNotRun goes up to receipt_cli: the reason on stderr, exit 74, no outcome
        r = assess(entries, a.actor_key, a.resource_key, alpha=a.alpha, permutations=a.permutations, seed=a.seed,
                   t=a.t, max_nodes=a.max_nodes)
    except ValueError as e:
        p.error(str(e))
    out = {"tool": "cryptovalid_anomaly (experimental)", "ledger": a.ledger,
           "ledger_sha256": hashlib.sha256(data).hexdigest(), "lines_not_objects": bad[:10], **r,
           "scope": "candidates for investigation, not a verdict; the chain is verifier.py's"}
    emit(json.dumps(out, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

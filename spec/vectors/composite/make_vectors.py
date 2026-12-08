#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""Vectors of the composite layer of a ledger entry (SPEC v0.18 §34).

Every vector is a three-entry chain that passes steps 1-4 and whose Ed25519 layer verifies; entry 1 (or the place the
case names) is changed in its composite fields only. `composite` is what a verifier that performs the layer returns
(signer.py verify, Go): the verdict and the failing entries with signer.py's reasons, under `pin` / `require` when given.
`count_only` is what the others return (verifier.py, Java, JS, Rust, Swift): the chain verdict and how many entries
carry a composite field.

Not byte-reproducible: ML-DSA and ECDSA signatures are randomised, and the Ed25519 key is new at each run; running the
script again writes other bytes with the same verdicts. The composite key is the one of RFC 10073 Appendix E for
id-MLDSA65-ECDSA-P384-SHA512 (a published test key, read from ../rfc10073/rfc10073.txt); the foreign one is generated.

python3 make_vectors.py   (writes the .jsonl and .expected.json files next to it; needs cryptography >= 48)"""
import base64
import copy
import glob
import hashlib
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..", "..")
sys.path.insert(0, ROOT)
import cryptovalid_composite as CC  # noqa: E402
import signer  # noqa: E402
import test_composite_sign_20261208 as TS  # noqa: E402


def chain(n=3):
    prev, out = "0" * 64, []
    for i in range(n):
        e = {"idx": i, "ts": "t", "data": {"n": i}, "prev_hash": prev}
        e["self_hash"] = hashlib.sha256(json.dumps(e, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        prev = e["self_hash"]
        out.append(e)
    return out


def flip(b64, at):
    raw = bytearray(base64.b64decode(b64))
    raw[at] ^= 1
    return base64.b64encode(bytes(raw)).decode()


def main():
    d = tempfile.mkdtemp(prefix="cv_composite_vectors_")   # holds test private keys: removed however the run ends
    try:
        write(d)
    finally:
        shutil.rmtree(d, True)


def write(d):
    sk = TS.vector()[0]
    key = os.path.join(d, "k")
    signer.keygen(key)
    with open(key + ".composite", "w", encoding="utf-8", newline="") as f:
        f.write(base64.b64encode(sk).decode())
    signer.keygen_composite(key + ".foreign")
    src = os.path.join(d, "l.jsonl")
    with open(src, "w", encoding="utf-8", newline="") as f:
        f.write("".join(json.dumps(e) + "\n" for e in chain()))
    signed, foreign = os.path.join(d, "s.jsonl"), os.path.join(d, "f.jsonl")
    signer.sign_ledger(src, signed, key, composite_keyfile=key + ".composite")
    signer.sign_ledger(src, foreign, key, composite_keyfile=key + ".foreign")
    with open(signed, encoding="utf-8") as f, open(foreign, encoding="utf-8") as g:   # closed before the folder is removed
        base, other = [json.loads(x) for x in f], [json.loads(x) for x in g]
    pin = base64.b64encode(CC.public_key_p384(sk)).decode()
    s1 = base[1]["signature_composite"]

    def at1(**kv):
        def f(es):
            for k, v in kv.items():
                if v is None:
                    es[1].pop(k)
                else:
                    es[1][k] = v
        return f

    def none(es):
        for e in es:
            e.pop("signature_composite"); e.pop("signer_composite")

    def entry2_without(es):
        es[2].pop("signature_composite"); es[2].pop("signer_composite")

    def reuse(es):
        es[0]["signer_pq"] = base64.b64encode(base64.b64decode(es[0]["signer_composite"])[:1952]).decode()

    cases = {   # name: (change, pin, require, source)
        "valid": (None, None, False, base),
        "valid_pinned": (None, pin, True, base),
        "absent": (none, None, False, base),
        "absent_required": (none, pin, True, base),
        "mldsa_bit": (at1(signature_composite=flip(s1, 100)), None, False, base),
        "ecdsa_bit": (at1(signature_composite=flip(s1, len(base64.b64decode(s1)) - 1)), None, False, base),
        "signature_only": (at1(signer_composite=None), None, False, base),
        "key_only": (at1(signature_composite=None), None, False, base),
        "not_a_string": (at1(signature_composite=1), None, False, base),
        "base64_unpadded": (at1(signature_composite=s1.rstrip("=") if s1.endswith("=") else s1[:-1]), None, False, base),
        "base64url_key": (at1(signer_composite=pin.replace("+", "-").replace("/", "_")), None, False, base),
        "leading_space": (at1(signature_composite=" " + s1), None, False, base),
        "other_entry_signature": (at1(signature_composite=base[0]["signature_composite"]), None, False, base),
        "short_key": (at1(signer_composite=base64.b64encode(base64.b64decode(pin)[:-1]).decode()), None, False, base),
        "key_swapped": (at1(signer_composite=other[1]["signer_composite"]), None, False, base),
        "on_some_entries": (entry2_without, None, False, base),
        "key_reuse": (reuse, None, False, base),
        "foreign_unpinned": (None, None, False, other),
        "foreign_pinned": (None, pin, False, other),
    }
    for old in glob.glob(os.path.join(HERE, "*.jsonl")) + glob.glob(os.path.join(HERE, "*.expected.json")):
        os.remove(old)
    for name, (change, p, req, src_es) in cases.items():
        es = copy.deepcopy(src_es)
        if change:
            change(es)
        path = os.path.join(HERE, name + ".jsonl")
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write("".join(json.dumps(e) + "\n" for e in es))
        r = signer.verify_file(path, composite_pubkey_b64=p, require_composite=req)
        failures = [{"idx": x["idx"], "reason": x["reason"]} for x in r["composite_failures"]]
        assert r["failures"] == [] or name == "key_reuse", (name, r["failures"])
        exp = {"input": name + ".jsonl", "pin": p, "require": req,
               "composite": {"verdict": "FAIL" if failures else "PASS", "status": r["composite_status"], "failures": failures},
               "count_only": {"chain_verdict": "PASS",
                              "carrying": sum(1 for e in es if "signature_composite" in e or "signer_composite" in e)}}
        with open(os.path.join(HERE, name + ".expected.json"), "w", encoding="utf-8", newline="") as f:
            json.dump(exp, f, indent=1, sort_keys=True)
            f.write("\n")
        print(f"{name:24s} {exp['composite']['verdict']:4s} {[x['reason'] for x in failures]}")


if __name__ == "__main__":
    main()

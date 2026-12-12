#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""draft-ietf-scitt-receipts-mmr-profile-01 (2026-11-29): leaf_value (§4.3, Appendix A), the inclusion proof with its
optional ts-leaf-data (§5), verify_mmr_entry (§6.1: the entry-digest from the caller, never from the receipt) and the
bound of §6.1 step 2 (index height plus path length at most 62)."""
import hashlib
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cryptovalid_cose_receipts as C  # noqa: E402
import cryptovalid_receipt as R  # noqa: E402
import test_cose_receipts as TC  # noqa: E402
from test_mmr_receipts_20261123 import Log, add_leaf_hash, inclusion_proof_path  # noqa: E402


def H(b):
    return hashlib.sha256(b).digest()


class AppendixA(unittest.TestCase):
    def test_leaf_values_of_appendix_a(self):
        d = H(b"content-1")
        self.assertEqual(d.hex(), "1ef0ae7bbe4ce6c99ab744fe8c27582178d69c660538ef6a4b201cf5a944e17a")
        ts = bytes.fromhex("010102030405060708")
        for i, t, want in ((0, b"", "60221d6ea9c3744053e7d4d82925dfef8c95e2dc23b89a19000b83a020a34823"),
                           (7, b"", "3c3d7e81366a85002245413041b304e7fa4e9f4b2b1909bed538b85484848293"),
                           (0, ts, "a6e76b79ceb889049edbc78abd0b144c9b414759e7d36a6fca6bce9a0a6d7176"),
                           (7, ts, "ce6e7a53b94b5a566fc8c006a352b8a3afa69b97d56fd25f4486bd99de18714b")):
            self.assertEqual(C.mmr_leaf_value(i, t, d).hex(), want, (i, t))

    def test_leaf_value_refuses_what_is_not_its_input(self):
        d = H(b"x")
        for i, t, e in ((-1, b"", d), ((1 << 64) - 1, b"", d), (True, b"", d), (0, "ts", d), (0, b"", d[:31]),
                        (0, b"", d + b"\x00"), (0, None, d), (0, b"", None)):
            with self.assertRaises(ValueError, msg=(i, t, e)):
                C.mmr_leaf_value(i, t, e)


class Log01(Log):
    """a log whose leaves are -01 leaf values; every third leaf carries ts-leaf-data"""

    def __init__(self, alg=-8, leaves=39):
        super().__init__(alg, 0)
        self.entries, self.ts, self.leaf_index = [], {}, []
        for n in range(leaves):
            idx = len(self.db)
            entry = b"entry-%d" % n
            ts = bytes([1]) + n.to_bytes(8, "big") if n % 3 == 0 else b""
            self.entries.append(entry)
            self.leaf_index.append(idx)
            if ts:
                self.ts[idx] = ts
            add_leaf_hash(self.db, C.mmr_leaf_value(idx, ts, H(entry)))

    def receipt(self, n, ts=None, index=None, extra_path=None, encode=None):
        i = self.leaf_index[n]
        path = [self.db[j] for j in inclusion_proof_path(i, len(self.db) - 1)]
        peak = C.mmr_included_root(i, self.db[i], path)
        t = self.ts.get(i, b"") if ts is None else ts
        content = [i if index is None else index, path + (extra_path or [])] + ([t] if t else [])
        proof = R.cbor_encode(encode if encode is not None else content)
        pb = R.cbor_encode({1: self.alg, 395: 3})
        return b"\xd2" + R.cbor_encode([pb, {396: {-1: [proof]}}, None, self.sign(pb, peak)])


@TC.NEEDS_CRYPTO
class Entries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.log = Log01()

    def test_every_leaf_verifies_from_its_entry_digest(self):
        log = self.log
        for n, entry in enumerate(log.entries):
            out = C.verify_mmr_entry(log.receipt(n), H(entry), log.pem)
            self.assertTrue(out["ok"], (n, out))
            self.assertIs(out["index_bound"], True)
            self.assertEqual(out["leaf_index"], log.leaf_index[n])

    def test_wrong_digest_ts_or_index_refuse(self):
        log, n = self.log, 3        # a leaf with ts-leaf-data
        good = log.receipt(n)
        self.assertTrue(C.verify_mmr_entry(good, H(log.entries[n]), log.pem)["ok"])
        self.assertFalse(C.verify_mmr_entry(good, H(log.entries[n + 1]), log.pem)["ok"])
        self.assertFalse(C.verify_mmr_entry(log.receipt(n, ts=b"\x02other"), H(log.entries[n]), log.pem)["ok"])
        # ts-leaf-data dropped from the proof: the leaf value is that of empty ts-leaf-data, another value
        i = log.leaf_index[n]
        path = [log.db[j] for j in inclusion_proof_path(i, len(log.db) - 1)]
        self.assertFalse(C.verify_mmr_entry(log.receipt(n, encode=[i, path]), H(log.entries[n]), log.pem)["ok"])
        # the same digest at another leaf's index
        self.assertFalse(C.verify_mmr_entry(log.receipt(n, index=log.leaf_index[n + 1]), H(log.entries[n]), log.pem)["ok"])

    def test_ts_leaf_data_present_must_be_a_non_empty_bstr(self):
        log, n = self.log, 1        # a leaf without ts-leaf-data
        i = log.leaf_index[n]
        path = [log.db[j] for j in inclusion_proof_path(i, len(log.db) - 1)]
        for third in (b"", "", 0, 1, None, [], {}, [b"x"], True):
            out = C.verify_mmr_entry(log.receipt(n, encode=[i, path, third]), H(log.entries[n]), log.pem)
            self.assertEqual(out["stage"], "MALFORMED_PROOF", (third, out))
        for shape in ([i], [i, path, b"\x01", b"\x01"], [], {0: i}, [i, path, b"\x01", 0]):
            out = C.verify_mmr_entry(log.receipt(n, encode=shape), H(log.entries[n]), log.pem)
            self.assertEqual(out["stage"], "MALFORMED_PROOF", (shape, out))

    def test_height_plus_path_above_62_is_refused(self):
        log, n = self.log, 0
        i = log.leaf_index[n]
        path = [log.db[j] for j in inclusion_proof_path(i, len(log.db) - 1)]
        out = C.verify_mmr_entry(log.receipt(n, extra_path=[b"\x11" * 32] * (63 - len(path))), H(log.entries[n]), log.pem)
        self.assertEqual(out["stage"], "MALFORMED_PROOF")
        self.assertIn("step 2", out["why"])
        out = C.verify_mmr_entry(log.receipt(n, extra_path=[b"\x11" * 32] * (62 - len(path))), H(log.entries[n]), log.pem)
        self.assertEqual(out["stage"], "INCLUSION_ROOT_SIGNATURE_INVALID", out)   # within the bound: a path, wrong

    def test_entry_digest_and_vds(self):
        log = self.log
        for d in (b"", H(b"x")[:31], H(b"x") + b"\x00", "ab" * 32, None):
            self.assertEqual(C.verify_mmr_entry(log.receipt(0), d, log.pem)["stage"], "ENTRY_DIGEST_INVALID", d)
        self.assertEqual(C.verify_mmr_entry(b"\xd2\x80", H(b"x"), log.pem)["stage"], "VDS_NOT_MMR")

    def test_the_node_value_path_still_takes_a_proof_with_ts_leaf_data(self):
        log, n = self.log, 3
        i = log.leaf_index[n]
        out = C.verify_receipt(log.receipt(n), log.db[i], log.pem)
        self.assertTrue(out["ok"], out)
        self.assertIs(out["ts_leaf_data_ignored"], True)

    def test_one_receipt_proves_several_nodes_under_its_peak(self):
        """-01 §6: inclusion-proofs in increasing order of "the position of the node each proves"."""
        log, by_peak = self.log, {}
        for n in range(len(log.entries)):
            i = log.leaf_index[n]
            path = [log.db[j] for j in inclusion_proof_path(i, len(log.db) - 1)]
            by_peak.setdefault(C.mmr_included_root(i, log.db[i], path), []).append(
                (n, [i, path] + ([log.ts[i]] if i in log.ts else [])))
        peak, two = next((p, v[:2]) for p, v in by_peak.items() if len(v) >= 2)
        pb = R.cbor_encode({1: log.alg, 395: 3})

        def rc(contents):
            return b"\xd2" + R.cbor_encode([pb, {396: {-1: [R.cbor_encode(c) for c in contents]}}, None,
                                            log.sign(pb, peak)])
        both = rc([c for _, c in two])
        for n, c in two:
            out = C.verify_mmr_entry(both, H(log.entries[n]), log.pem)
            self.assertTrue(out["ok"], (n, out))
            self.assertEqual((out["leaf_index"], out["proofs_of_other_nodes"]), (c[0], 1))
            self.assertTrue(C.verify_receipt(both, log.db[c[0]], log.pem)["ok"])
        other = next(n for n in range(len(log.entries)) if n not in (two[0][0], two[1][0]))
        self.assertEqual(C.verify_mmr_entry(both, H(log.entries[other]), log.pem)["stage"],
                         "INCLUSION_ROOT_SIGNATURE_INVALID")
        n, c = two[0]
        self.assertEqual(C.verify_mmr_entry(rc([c, [c[0], c[1][:-1]] + c[2:]]), H(log.entries[n]), log.pem)["stage"],
                         "PROOFS_DISAGREE")

    def test_the_node_value_path_reads_the_third_element_too(self):
        log, n = self.log, 3
        i = log.leaf_index[n]
        path = [log.db[j] for j in inclusion_proof_path(i, len(log.db) - 1)]
        for third in (1, "x", [b"x"], True, b""):
            out = C.verify_receipt(log.receipt(n, encode=[i, path, third]), log.db[i], log.pem)
            self.assertEqual(out["stage"], "MALFORMED_PROOF", (third, out))
        pb = R.cbor_encode({1: log.alg, 395: 3})
        two = b"\xd2" + R.cbor_encode([pb, {396: {-1: [R.cbor_encode([i, path, log.ts[i]]), R.cbor_encode([i, path])]}},
                                        None, log.sign(pb, C.mmr_included_root(i, log.db[i], path))])
        out = C.verify_receipt(two, log.db[i], log.pem)
        self.assertTrue(out["ok"], out)
        self.assertIs(out["ts_leaf_data_ignored"], True)      # any proof that carries it, not every one

    def test_random_receipts_never_verify_another_entry(self):
        rnd, log = random.Random(1212), self.log
        for _ in range(200):
            n, m = rnd.randrange(len(log.entries)), rnd.randrange(len(log.entries))
            out = C.verify_mmr_entry(log.receipt(n), H(log.entries[m]), log.pem)
            self.assertEqual(out["ok"], n == m, (n, m, out))


if __name__ == "__main__":
    unittest.main()

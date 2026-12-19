#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""cryptovalid_cose_receipts, vds 2 (CCF_LEDGER_SHA256) after draft-ietf-scitt-receipts-ccf-profile-08 (2026-12-17):
"Leaf and interior node hashes in CCF_LEDGER_SHA256 are not domain separated by a prefix byte; instead,
second-preimage resistance between leaves (3 * HASH_SIZE bytes) and interior nodes (2 * HASH_SIZE bytes) depends on
Verifiers enforcing the length checks in Section 3.2 and Section 4.2 before hashing."

Each proof here has one hash one byte longer or shorter than 32 (internal-hash, data-hash, a path hash) and a log
signature over the root the hashes would rebuild, so only the length check refuses it: MALFORMED_PROOF. Measured on
2026-12-19: before these tests, turning any of the three `== 32` of _ccf_root into `>= 32` left every test green."""

import hashlib
import os
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
import cryptovalid_cose_receipts as C  # noqa: E402
import cryptovalid_receipt as R  # noqa: E402
import test_cose_receipts as TC  # noqa: E402

H = lambda b: hashlib.sha256(b).digest()  # noqa: E731
PH = {395: 2, 4: b"log-kid", 15: {1: "ccf.example", 2: "scitt.ccf.signature.v1"}}


def leaf_hash(leaf):
    return H(leaf[0] + H(leaf[1].encode()) + leaf[2])


@TC.NEEDS_CRYPTO
class Ccf08Lengths(unittest.TestCase):
    def setUp(self):
        self.lsk = TC._key(C.ALG_ES384)
        self.entry = H(TC._statement(TC._key(C.ALG_ES256), C.ALG_ES256))

    def stage(self, leaf, path):
        root = leaf_hash(leaf)
        for left, x in path:
            root = H(x + root) if left else H(root + x)
        rc = TC._cose(self.lsk, C.ALG_ES384, PH, {396: {-1: [R.cbor_encode({1: leaf, 2: path})]}}, root, True)
        return C.verify_receipt(rc, self.entry, TC._pem(self.lsk))["stage"]

    def test_control(self):
        self.assertIsNone(self.stage([H(b"tx"), "e", self.entry], [[False, H(b"sibling")]]))

    def test_internal_hash_length(self):
        for n in (31, 33):
            with self.subTest(n=n):
                self.assertEqual(self.stage([b"\x01" * n, "e", self.entry], []), "MALFORMED_PROOF")

    def test_data_hash_length(self):
        for extra in (self.entry[:31], self.entry + b"\x00"):
            with self.subTest(n=len(extra)):
                self.assertEqual(self.stage([H(b"tx"), "e", extra], []), "MALFORMED_PROOF")

    def test_path_hash_length(self):
        for n in (31, 33):
            with self.subTest(n=n):
                self.assertEqual(self.stage([H(b"tx"), "e", self.entry], [[False, b"\x02" * n]]), "MALFORMED_PROOF")
                self.assertEqual(self.stage([H(b"tx"), "e", self.entry], [[True, b"\x02" * n]]), "MALFORMED_PROOF")


if __name__ == "__main__":
    unittest.main()

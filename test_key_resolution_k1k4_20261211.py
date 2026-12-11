#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""0.32.0: a key that is not among those supplied, a refusal because the supplied keys are the whole trust list, and a
signature that does not verify are three different answers of cryptovalid_acta. The cases are K1 to K4 of the cold-build
resolutions of draft-krausz-verification-state (TKCollective/tanilo-ietf-id @9073b7d; §5.4.2 of -04, 2026-12-10, work in
progress). Scope: ACTA receipts, not the JWS receipts of the draft, and its tokens read from the fields of our report."""
import copy
import os
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cryptovalid_acta as A  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:
    Ed25519PrivateKey = None

WANT = {"K1": ("key_unresolved", None, False, "halt"), "K2": ("key_unresolved", "refused", False, "halt"),
        "K3": ("key_unresolved", "refused", False, "halt"), "K4": ("signature_invalid", None, True, "halt")}


def step1(r):
    """(resolution token, disposition, malformed, gate) of the draft's Table 3, from our report"""
    if r["checks"].get("signature") == "pass" and r["outcome"] == "valid":
        return "signature_verified", None, False, "continue"
    if r["checks"].get("signature") == "fail":
        return "signature_invalid", None, True, "halt"
    if r["key_status"] == "unknown_key":
        return "key_unresolved", "refused" if r["code"] == "issuer_not_trusted" else None, False, "halt"
    return "other: %s" % r["code"], None, None, "halt"


@unittest.skipIf(Ed25519PrivateKey is None, "the cryptography package is not installed")
class KeyResolution(unittest.TestCase):
    def setUp(self):
        sk = Ed25519PrivateKey.generate()
        self.pub = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        body = {"type": "protectmcp:decision", "issued_at": "2026-12-11T00:00:00Z", "issuer_id": "k1", "decision": "allow",
                "tool_name": "t"}
        self.receipt = {"payload": body, "signature": {"alg": "EdDSA", "kid": "k1", "sig": sk.sign(A.jcs(body)).hex()}}

    def cases(self):
        other, whole = {"k2": self.pub}, {"keys_are_complete": True}
        yield from (("K1", self.receipt, other, {}), ("K1", self.receipt, {}, {}), ("K2", self.receipt, other, whole),
                    ("K3", self.receipt, {}, whole))
        for i in range(65):                              # K4: every byte of the signature, then one signed byte of the payload
            r = copy.deepcopy(self.receipt)
            if i < 64:
                sig = bytearray.fromhex(r["signature"]["sig"])
                sig[i] ^= 1
                r["signature"]["sig"] = sig.hex()
            else:
                r["payload"]["tool_name"] = "u"
            for complete in (False, True):
                yield "K4", r, {"k1": self.pub}, {"keys_are_complete": complete}

    def wrong(self, verify):
        return [n for n, r, keys, kw in self.cases() if step1(verify(r, keys, **kw)) != WANT[n]]

    def test_k1_to_k4(self):
        self.assertEqual(step1(A.verify_receipt(self.receipt, {"k1": self.pub}))[0], "signature_verified")
        self.assertEqual(len(list(self.cases())), 134)
        self.assertEqual(self.wrong(A.verify_receipt), [])

    def test_these_cases_can_fail(self):
        def confuses(r, keys, **kw):                     # an unknown key taken for a signature that fails
            o = A.verify_receipt(r, keys, **kw)
            return {**o, "checks": {"signature": "fail"}} if o["key_status"] == "unknown_key" else o
        self.assertEqual(self.wrong(confuses), ["K1", "K1", "K2", "K3"])
        self.assertEqual(self.wrong(lambda r, keys, **kw: A.verify_receipt(r, keys)), ["K2", "K3"])   # completeness ignored


if __name__ == "__main__":
    unittest.main()

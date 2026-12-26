#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SPEC v0.19 §19 rule 16 (11/12/2026): a round of drand's chain quicknet as a beacon value of a payment entry.

Real data: round 12040883 of quicknet and round 38 of a drand chain with the same scheme, both from drand's own tests
(spec/vectors/beacon/drand/README.md), and the five vectors of RFC 9380 J.9.1. Everything else is derived by code: bad
encodings from the real signature, and rounds signed here with a key made for the test and put in the place of the
chain's, so that a change reaches the check behind the signature. No network.

Positive control: before 0.32.0 the source `drand-quicknet` is refused (source_not_supported) and every receipt test
here fails."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
import cryptovalid_beacon as B  # noqa: E402
import cryptovalid_drand as D  # noqa: E402
import test_beacon_20261116 as TB  # noqa: E402

VD = os.path.join(ROOT, "spec", "vectors", "beacon", "drand")
ROUND_FILE = os.path.join(VD, "round_12040883.json")
KEY_HEX = ("83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc2"
           "2b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a")
with open(ROUND_FILE, encoding="utf-8") as _f:
    REAL = json.load(_f)
SIG = bytes.fromhex(REAL["signature"])
T_REAL = "2024-10-14T17:13:33.000Z"   # 1692803367 + (12040883 - 1) * 3 = 1728926013 seconds since 1970


def value(doc):
    return {"source": "drand-quicknet", "round": doc["round"],
            "randomness": hashlib.sha256(bytes.fromhex(doc["signature"])).hexdigest()}


def served(doc):
    """the document of /<chain hash>/public/<round>: the same round with its randomness"""
    return {"round": doc["round"], "randomness": value(doc)["randomness"], "signature": doc["signature"]}


def b(doc):
    return json.dumps(doc).encode()


def ledger(values):
    p = TB.pulse(2030303)
    datas = TB.payment_datas(p)
    datas[1]["beacons"] = values
    return TB.chain(datas, TB.payment_ts(p))


def run(values, pulse, previous=None, certificate=None, **kw):
    return TB.outcome(B.verify_beacon_entry(ledger(values), 1, pulse, previous, certificate, **kw))


def g2_mul(k, q):
    """k * q in G2, by the point arithmetic of the pairing"""
    t = q
    for bit in bin(k)[3:]:
        t = D.miller_step(t, t, (0, 0))[0]
        if bit == "1":
            t = D.miller_step(t, q, (0, 0))[0]
    return t


def on_g2_curve(q):
    x, y = q
    c = D.f2_mul(D.f2_mul(x, x), x)
    return D.f2_mul(y, y) == ((c[0] + 4) % D.P, (c[1] + 4) % D.P)


def neg_g2(q):
    return q[0], (-q[1][0] % D.P, -q[1][1] % D.P)


def g2_hex(q):
    (a, i), (c, j) = q
    top = 1 << 383 | (1 << 381 if (j, c) > (-j % D.P, -c % D.P) else 0)
    return f"{i | top:096x}{a:096x}"


def g2_from_hex(h):
    """decompression of a G2 public key: the square root in Fp2 by norms"""
    def root(n):
        r = pow(n, (D.P + 1) // 4, D.P)
        return r if r * r % D.P == n % D.P else None
    i, a = int(h[:96], 16) & ((1 << 381) - 1), int(h[96:], 16)
    s = D.f2_mul(D.f2_mul((a, i), (a, i)), (a, i))
    s = (s[0] + 4) % D.P, (s[1] + 4) % D.P
    half = pow(2, -1, D.P)
    n = root(s[0] * s[0] + s[1] * s[1])
    c = root((s[0] + n) * half) or root((s[0] - n) * half)
    q = ((a, i), (c, s[1] * half * pow(c, -1, D.P) % D.P))
    return q if g2_hex(q) == h else neg_g2(q)


def compress(pt):
    x, y = pt
    return (x | 1 << 383 | (1 << 381 if y > D.P - y else 0)).to_bytes(48, "big")


SK = int.from_bytes(hashlib.sha256(b"cryptovalid test key, drand rounds").digest(), "big") % D.R
OWN_KEY = mock.patch.object(D, "PUBLIC_KEY", g2_mul(SK, D.G2))


def own_round(n, sk=SK):
    msg = hashlib.sha256(n.to_bytes(8, "big")).digest()
    return {"round": n, "signature": compress(D.mul(sk, D.hash_to_g1(msg))).hex()}


class Constants(unittest.TestCase):
    def test_chain_hash_covers_the_constants(self):
        """drand/drand v2.1.9 common/chain/info.go Hash: SHA-256 over period, genesis, key, group hash, beacon id"""
        def h(key=KEY_HEX, period=D.PERIOD, genesis=D.GENESIS):
            return hashlib.sha256(period.to_bytes(4, "big") + genesis.to_bytes(8, "big") + bytes.fromhex(key) + bytes.fromhex(
                "f477d5c89f21a17c863a7f937c6a6d15859414d2be09cd448d4279af331c5d3e") + b"quicknet").hexdigest()
        self.assertEqual(h(), D.CHAIN_HASH)
        self.assertNotEqual(h(period=4), D.CHAIN_HASH)
        self.assertNotEqual(h(genesis=D.GENESIS + 1), D.CHAIN_HASH)

    def test_the_key_and_the_generator(self):
        self.assertEqual(g2_hex(D.PUBLIC_KEY), KEY_HEX)
        self.assertEqual(g2_from_hex(KEY_HEX), D.PUBLIC_KEY)
        for q in (D.PUBLIC_KEY, D.G2):
            self.assertTrue(on_g2_curve(q))
            self.assertEqual(g2_mul(D.R - 1, q), neg_g2(q))   # order r

    def test_the_spec_names_the_same_constants(self):
        with open(os.path.join(ROOT, "SPEC_EVIDENCE_FORMAT.md"), encoding="utf-8") as f:
            spec = f.read()
        for c in (D.CHAIN_HASH, KEY_HEX, str(D.GENESIS), D.DST.decode()):
            self.assertIn(c, spec)

    def test_the_final_exponent(self):
        """the identity the last step of the pairing uses, with x = -X"""
        x, p = -D.X, D.P
        self.assertEqual((p ** 4 - p ** 2 + 1) % D.R, 0)
        self.assertEqual((x - 1) ** 2 * (x + p) * (x * x + p * p - 1) + 3, 3 * (p ** 4 - p ** 2 + 1) // D.R)
        self.assertNotEqual(D.R % 3, 0)


class HashToCurve(unittest.TestCase):
    def test_rfc9380_j_9_1(self):
        dst = b"QUUX-V01-CS02-with-BLS12381G1_XMD:SHA-256_SSWU_RO_"
        for msg, x, y in (
                ("", "052926add2207b76ca4fa57a8734416c8dc95e24501772c814278700eed6d1e4e8cf62d9c09db0fac349612b759e79a1",
                 "08ba738453bfed09cb546dbb0783dbb3a5f1f566ed67bb6be0e8c67e2e81a4cc68ee29813bb7994998f3eae0c9c6a265"),
                ("abc", "03567bc5ef9c690c2ab2ecdf6a96ef1c139cc0b2f284dca0a9a7943388a49a3aee664ba5379a7655d3c68900be2f6903",
                 "0b9c15f3fe6e5cf4211f346271d7b01c8f3b28be689c8429c85b67af215533311f0b8dfaaa154fa6b88176c229f2885d"),
                ("abcdef0123456789", "11e0b079dea29a68f0383ee94fed1b940995272407e3bb916bbf268c263ddd57a6a27200a784cbc248e84f357ce82d98",
                 "03a87ae2caf14e8ee52e51fa2ed8eefe80f02457004ba4d486d6aa1f517c0889501dc7413753f9599b099ebcbbd2d709"),
                ("q128_" + "q" * 128, "15f68eaa693b95ccb85215dc65fa81038d69629f70aeee0d0f677cf22285e7bf58d7cb86eefe8f2e9bc3f8cb84fac488",
                 "1807a1d50c29f430b8cafc4f8638dfeeadf51211e1602a5f184443076715f91bb90a48ba1e370edce6ae1062f5e6dd38"),
                ("a512_" + "a" * 512, "082aabae8b7dedb0e78aeb619ad3bfd9277a2f77ba7fad20ef6aabdc6c31d19ba5a6d12283553294c1825c4b3ca2dcfe",
                 "05b84ae5a942248eea39e1d91030458c40153f3b654ab7872d779ad1e942856a20c438e8d99bc8abfbf74729ce1f7ac8")):
            self.assertEqual(D.hash_to_g1(msg.encode(), dst), (int(x, 16), int(y, 16)), msg[:8])

    def test_the_exceptional_case_of_the_map(self):
        """RFC 9380 §6.6.2: u = 0 makes the denominator zero. The expected point, its cofactor cleared, is the one of
        py_arkworks_bls12381 0.5.0 (G1Point.map_from_fp_be), 11/12/2026"""
        self.assertEqual(D.mul(D.X + 1, D.map_to_curve(0)), (
            0x11a9a0372b8f332d5c30de9ad14e50372a73fa4c45d5f2fa5097f2d6fb93bcac592f2e1711ac43db0519870c7d0ea415,
            0x092c0f994164a0719f51c24ba3788de240ff926b55f58c445116e8bc6a47cd63392fd4e8e22bdf9feaa96ee773222133))


class Signature(unittest.TestCase):
    def test_the_real_round(self):
        self.assertIsNone(D.signature_problem(REAL["round"], SIG))
        for n in (REAL["round"] - 1, REAL["round"] + 1, 1):
            self.assertEqual(D.signature_problem(n, SIG), "not the chain key's signature of this round")

    def test_another_chain_of_the_same_scheme(self):
        """drand/drand-client's round 38 verifies with its own chain's key, not with quicknet's"""
        with open(os.path.join(VD, "other_chain_round_38.json"), encoding="utf-8") as f:
            o = json.load(f)
        sig = bytes.fromhex(o["signature"])
        self.assertEqual(hashlib.sha256(sig).hexdigest(), o["randomness"])
        self.assertEqual(D.signature_problem(38, sig), "not the chain key's signature of this round")
        with mock.patch.object(D, "PUBLIC_KEY", g2_from_hex(o["public_key"])):
            self.assertIsNone(D.signature_problem(38, sig))
            self.assertIsNotNone(D.signature_problem(55, sig))

    def test_every_single_bit(self):
        seen = set()
        for i in range(384):
            s = bytearray(SIG)
            s[i // 8] ^= 0x80 >> i % 8
            why = D.signature_problem(REAL["round"], bytes(s))
            self.assertIsNotNone(why, i)
            seen.add(why)
        self.assertEqual(seen, {"not a compressed point", "the point at infinity", "x is not below the field's prime",
                                "not a point of the curve", "not in the subgroup of order r",
                                "not the chain key's signature of this round"})

    def test_encodings(self):
        x = next(x for x in range(1, 99) if pow(x ** 3 + 4, (D.P - 1) // 2, D.P) == 1)   # x + P fits in 381 bits too
        top = 1 << 383
        for raw, why in (
                (b"", "not 48 bytes"), (SIG[:47], "not 48 bytes"), (SIG + b"\x00", "not 48 bytes"), (SIG * 2, "not 48 bytes"),
                (bytes(48), "not a compressed point"), (bytes([SIG[0] & 0x7F]) + SIG[1:], "not a compressed point"),
                (b"\xc0" + bytes(47), "the point at infinity"), (b"\xe0" + bytes(47), "the point at infinity"),
                (b"\xc0" + bytes(46) + b"\x01", "the point at infinity"),
                ((D.P | top).to_bytes(48, "big"), "x is not below the field's prime"),
                ((x + D.P | top).to_bytes(48, "big"), "x is not below the field's prime"),
                ((x | top).to_bytes(48, "big"), "not in the subgroup of order r"),
                (top.to_bytes(48, "big"), "not in the subgroup of order r"),            # (0, 2), a point of order 3
                ((1 | top).to_bytes(48, "big"), "not a point of the curve"),
                (bytes([SIG[0] ^ 0x20]) + SIG[1:], "not the chain key's signature of this round")):   # the point -S
            self.assertEqual(D.signature_problem(REAL["round"], raw), why, raw.hex())

    def test_a_signature_plus_a_point_of_small_order(self):
        """S + T, T of order 3: only the subgroup check says no (the draft's §5.3)"""
        s = D.add(D.decode_g1(SIG), (0, 2))
        self.assertEqual(D.signature_problem(REAL["round"], compress(s)), "not in the subgroup of order r")

    def test_the_group_law(self):
        g = D.decode_g1(SIG)
        self.assertIsNone(D.add(None, None))
        self.assertEqual((D.add(g, None), D.add(None, g)), (g, g))
        self.assertIsNone(D.add(g, (g[0], D.P - g[1])))
        self.assertEqual(D.add(D.mul(5, g), D.mul(7, g)), D.mul(12, g))

    def test_the_pairing_is_bilinear(self):
        g = D.decode_g1(SIG)
        minus = (g[0], D.P - g[1])
        self.assertTrue(D.pairings_cancel([(D.mul(6, g), D.G2), (minus, g2_mul(6, D.G2))]))
        self.assertFalse(D.pairings_cancel([(D.mul(6, g), D.G2), (minus, g2_mul(7, D.G2))]))
        self.assertFalse(D.pairings_cancel([(g, D.G2)]))                                  # not degenerate

    def test_own_key(self):
        with OWN_KEY:
            for n in (1, 2, 255, 256, 2 ** 32 - 1):
                self.assertIsNone(D.signature_problem(n, bytes.fromhex(own_round(n)["signature"])))
            self.assertIsNotNone(D.signature_problem(7, bytes.fromhex(own_round(7, SK + 1)["signature"])))


class RoundFile(unittest.TestCase):
    def refused(self, raw, detail):
        with self.assertRaises(B.Refused) as c:
            B.check_round(value(REAL), raw)
        self.assertEqual(c.exception.reason, "pulse_malformed", raw)
        self.assertIn(detail, c.exception.detail, raw)

    def test_both_served_forms(self):
        for doc in (REAL, served(REAL)):
            r = B.check_round(value(REAL), b(doc))
            self.assertEqual({k: v for k, v in r.items() if k != "_t"}, {
                "source": "drand-quicknet", "round": 12040883, "time_stamp": T_REAL, "period_ms": 3000,
                "randomness": value(REAL)["randomness"], "chain_hash": D.CHAIN_HASH})

    def test_closed_form(self):
        for base in (REAL, served(REAL)):
            for k in base:
                if k != "randomness":
                    self.refused(b({x: v for x, v in base.items() if x != k}), "missing")
                for w in (None, True, False, 1.5, 1.0, [], {}, "", "x", -1, 0, 2 ** 32, "12040883"):
                    self.refused(b(dict(base, **{k: w})), k if not isinstance(w, float) else "")
            for extra in ("zz", "previous_signature", "chain_hash", "Round"):
                self.refused(b(dict(base, **{extra: "00"})), "unknown")
            for k in ("randomness", "signature"):
                if k in base:
                    for w in (base[k].upper(), base[k][:-1], base[k] + "0", base[k] + "\n", " " + base[k], "0x" + base[k][2:],
                              base[k][:-1] + "g", base[k][:-1] + "１"):
                        self.refused(b(dict(base, **{k: w})), k)
        one = json.dumps(REAL)
        for raw in (b"", b"[]", b"null", b"1", b"{}", one.encode("utf-16"), b"\xef\xbb\xbf" + one.encode(), (one + one).encode(),
                    ('{"round": 1, ' + one[1:]).encode(), one.replace("12040883", "12040883.0").encode(),
                    one.replace("12040883", "1.2040883e7").encode(), one.replace("12040883", "NaN").encode()):
            self.refused(raw, "")

    def test_reading(self):
        for src, why in ((VD, "input_unreadable"), (os.path.join(VD, "none.json"), "input_unreadable"), (None, "input_unreadable"),
                         (b" " * (B.MAX_PULSE + 1), "input_too_large")):
            with self.assertRaises(B.Refused) as c:
                B.check_round(value(REAL), src)
            self.assertEqual(c.exception.reason, why)

    def test_steps_in_their_order(self):
        """each fault alone gives its code, two faults the code of the earlier step"""
        faults = [
            ("pulse_mismatch", lambda v, d: v.__setitem__("round", 12040884)),
            ("signature_invalid", lambda v, d: d.__setitem__("signature", "8" + d["signature"][1:])),
            ("output_value_mismatch", lambda v, d: d.__setitem__("randomness", "00" * 32)),
            ("beacon_value_mismatch", lambda v, d: v.__setitem__("randomness", "11" * 32))]
        for i, (why, f) in enumerate(faults):
            for _, g in faults[i:]:
                v, d = value(REAL), served(REAL)
                f(v, d)
                g(v, d)
                with self.assertRaises(B.Invalid) as c:
                    B.check_round(v, b(d))
                self.assertEqual(c.exception.reason, why)

    def test_time_of_a_round(self):
        with OWN_KEY:
            for n, t in ((1, "2023-08-23T15:09:27.000Z"), (2, "2023-08-23T15:09:30.000Z"), (2 ** 32 - 1, "2431-12-13T10:34:09.000Z")):
                d = own_round(n)
                self.assertTrue(B.check_round(value(d), b(d))["time_stamp"].startswith(t), n)


class Entry(unittest.TestCase):
    def test_closed_element(self):
        base = TB.payment_datas(TB.pulse(2030303))[1]
        v = value(REAL)
        nist = base["beacons"][0]
        for good in ([v], [nist, v], [v, nist], [v] + [dict(v, round=i) for i in range(1, 8)],
                     [dict(v, round=1)], [dict(v, round=2 ** 32 - 1)]):
            d = dict(base, beacons=good)
            self.assertIs(B.check_payment(d), d)
        bad = [[v, v], [v, dict(v, randomness="00" * 32)], [dict(v, zz=1)], [dict(v, chain_index=2)], [dict(v, chain_hash=D.CHAIN_HASH)],
               [dict(v, source="nist-beacon-2.0")], [dict(nist, source="drand-quicknet")], [dict(nist, **v)]]
        bad += [[{k: w for k, w in v.items() if k != x}] for x in v]
        bad += [[dict(v, round=w)] for w in (None, True, 0, -1, 1.0, 2 ** 32, "1", [], {})]
        bad += [[dict(v, randomness=w)] for w in (None, True, 0, "", v["randomness"].upper(), v["randomness"][1:],
                                                  v["randomness"] + "\n", REAL["signature"], [], {})]
        for w in bad:
            with self.assertRaises(B.Refused) as c:
                B.check_payment(dict(base, beacons=w))
            self.assertEqual(c.exception.reason, "payment_malformed", w)
        for s in ("drand", "quicknet", "drand-evmnet", "drand-quicknet ", "DRAND-QUICKNET", D.CHAIN_HASH):
            with self.assertRaises(B.Refused) as c:
                B.check_payment(dict(base, beacons=[dict(nist, source=s)]))
            self.assertEqual(c.exception.reason, "source_not_supported", s)

    def test_receipt(self):
        r = run([value(REAL)], b(REAL))
        self.assertEqual((r["status"], r["valid"], r["reason"]), ("verified", True, None), r)
        self.assertEqual(r["bounds"]["not_before"], T_REAL)
        self.assertIsNone(r["bounds"]["not_before_operator_promise"])
        self.assertIsNone(r["bounds"]["against_an_operator_breaking_its_promises"])
        self.assertNotIn("NIST", json.dumps(r["bounds"]))
        self.assertEqual(r["pulse"], r["pulses"][0])
        self.assertEqual([list(x)[0] for x in r["scope"]["proves"]], ["composed_after_pulse"])

    def test_each_fault_in_a_receipt(self):
        d = served(REAL)
        for doc, status, why in ((dict(d, zz=1), "refused", "pulse_malformed"), (dict(d, round=5), "invalid", "pulse_mismatch"),
                                 (dict(d, signature="c0" + "00" * 47), "invalid", "signature_invalid"),
                                 (dict(d, randomness="00" * 32), "invalid", "output_value_mismatch")):
            r = run([value(REAL)], b(doc))
            self.assertEqual((r["status"], r["reason"], r["valid"], r["bounds"]), (status, why, False, None))
        r = run([dict(value(REAL), randomness="00" * 32)], b(d))
        self.assertEqual((r["status"], r["reason"]), ("invalid", "beacon_value_mismatch"))

    def test_the_entry_hash_covers_the_value(self):
        led = ledger([value(REAL)]).replace(b'"round": 12040883', b'"round": 12040884')
        self.assertEqual(TB.outcome(B.verify_beacon_entry(led, 1, b(REAL)))["reason"], "ledger_invalid")

    def test_files_given_for_the_values(self):
        """a count or a kind of file that does not match the entry's values is the caller's error"""
        n = TB.beacon_of(TB.pulse(2030303))
        p, q = TB.raw(2030303), TB.raw(2030302)
        for values, args in (([value(REAL)], (b(REAL), q, TB.CERT)), ([value(REAL)], (b(REAL), q)), ([value(REAL)], (b(REAL), None, TB.CERT)),
                             ([value(REAL)], ([b(REAL)] * 2,)), ([value(REAL)], ([],)), ([n], (p,)), ([n], (p, q)), ([n], (p, None, TB.CERT)),
                             ([n, value(REAL)], ([p, b(REAL)],)), ([n, value(REAL)], ([p, b(REAL)], [q, q], TB.CERT))):
            with self.assertRaises(ValueError, msg=str(args)[:80]):
                run(values, *args)
        for args in ((p, [q, q], TB.CERT), ([], None, None), (p, q, None), (p, None, TB.CERT)):   # said before the ledger is read
            with self.assertRaises(ValueError):
                B.verify_beacon_entry(b"not a ledger", 1, *args)

    @TB.NEEDS_CRYPTO
    def test_two_sources(self):
        n, p, q = TB.beacon_of(TB.pulse(2030303)), TB.raw(2030303), TB.raw(2030302)
        for values, files in (([n, value(REAL)], [p, b(REAL)]), ([value(REAL), n], [b(REAL), p])):
            r = run(values, files, [q], TB.CERT)
            self.assertEqual((r["status"], r["bounds"]["not_before"]), ("verified", "2026-11-16T13:04:00.000Z"), r)   # the latest
            self.assertEqual({x["source"]: x["time_stamp"] for x in r["pulses"]},
                             {"nist-beacon-2.0": "2026-11-16T13:04:00.000Z", "drand-quicknet": T_REAL})
            self.assertIn("NIST", r["bounds"]["holds_against"])
            bad = [b(dict(REAL, signature="a" + REAL["signature"][1:])) if f == b(REAL) else f for f in files]
            self.assertEqual(run(values, bad, [q], TB.CERT)["reason"], "signature_invalid")       # each value is checked
            self.assertEqual(run(values, files, [TB.raw(2030301)], TB.CERT)["reason"], "pulse_mismatch")
        self.assertEqual(run([n, value(REAL)], [b(REAL), p], [q], TB.CERT)["reason"], "pulse_malformed")   # in the order of `beacons`
        with OWN_KEY:                                                                             # drand the latest
            late = own_round(2 ** 31)
            r = run([n, value(late)], [p, b(late)], [q], TB.CERT)
            self.assertEqual((r["status"], r["pulse"]["source"], r["bounds"]["not_before_operator_promise"]),
                             ("verified", "drand-quicknet", None), r)

    @TB.NEEDS_CRYPTO
    @TB.NEEDS_OPENSSL
    def test_window(self):
        from test_tsa_revocation_20261116 import Lab
        with tempfile.TemporaryDirectory() as td:
            lab = Lab(td)
            led = ledger([value(REAL)])
            pack = TB.make_pack(td, "pack", led, lab)
            kw = dict(pack_dir=pack, tsa_certs=[lab.j("ca.crt")])
            r = B.verify_beacon_entry(led, 1, b(REAL), max_window_s=TB.WIDE, **kw)
            self.assertEqual((r["status"], r["window"]["not_before"], r["window"]["not_before_operator_promise"]),
                             ("verified", T_REAL, None), r)
            self.assertEqual(TB.outcome(B.verify_beacon_entry(led, 1, b(REAL), max_window_s=60, **kw))["reason"], "window_too_wide")


class Command(unittest.TestCase):
    def cli(self, *args, pre=""):
        code = pre + "import sys; sys.argv = ['cryptovalid-verify'] + sys.argv[1:]; import verify_evidence; sys.exit(verify_evidence.main())"
        return subprocess.run([sys.executable, "-B", "-c", code, "beacon", *args], cwd=ROOT, capture_output=True, text=True,
                              encoding="utf-8")

    def test_command(self):
        with tempfile.TemporaryDirectory() as td:
            led = TB.write(td, "l.jsonl", ledger([value(REAL)]))
            bad = TB.write(td, "bad.json", b(dict(REAL, round=1)))
            # without `cryptography`: a drand value needs the standard library only
            for pre in ("", "import sys; sys.modules['cryptography'] = None\n"):
                r = self.cli(led, "--entry", "1", "--pulse", ROUND_FILE, pre=pre)
                self.assertEqual((r.returncode, r.stderr), (0, ""))
                self.assertEqual(json.loads(r.stdout)["bounds"]["not_before"], T_REAL)
            self.assertEqual(self.cli(led, "--entry", "1", "--pulse", bad).returncode, 1)
            self.assertEqual(self.cli(led, "--entry", "1", "--pulse", led).returncode, 2)
            for extra in (["--previous", ROUND_FILE], ["--certificate", TB.CERT], ["--previous", ROUND_FILE, "--certificate", TB.CERT],
                          ["--pulse", ROUND_FILE]):
                r = self.cli(led, "--entry", "1", "--pulse", ROUND_FILE, *extra)
                self.assertEqual((r.returncode, r.stdout), (2, ""), extra)


class VectorFiles(unittest.TestCase):
    def test_hashes_in_the_readme(self):
        with open(os.path.join(VD, "README.md"), encoding="utf-8") as f:
            readme = f.read()
        for name in ("round_12040883.json", "other_chain_round_38.json", "LICENSE.tlock", "LICENSE.drand-client"):
            with open(os.path.join(VD, name), "rb") as f:
                self.assertIn(f"{hashlib.sha256(f.read()).hexdigest()}  {name}", readme)


if __name__ == "__main__":
    unittest.main(verbosity=2)

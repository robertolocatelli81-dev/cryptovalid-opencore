# SPDX-License-Identifier: AGPL-3.0-or-later
"""SPEC v0.23 §17 rule 7 (2026-12-25): a trust parameter is the caller's. The same parameter inside the document under
verification can only make the check stricter; without the caller's, the point is declared not established. Until 0.33.1
an attestation of cryptovalid_heterogeneous chose its own threshold, endpoints and TSA certificate, a CLDMA attestation
switched off the bound of its own metric, and an SLH-DSA anchor was `valid` under the key it carried."""
import base64
import contextlib
import dataclasses
import io
import itertools
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cldma_confidential as CC  # noqa: E402
import committed_attestation as C  # noqa: E402
import cryptovalid_heterogeneous as H  # noqa: E402
import cryptovalid_slhdsa as L  # noqa: E402
import cryptovalid_solana as S  # noqa: E402
import cryptovalid_tsa as T  # noqa: E402
import verify_evidence as V  # noqa: E402

DIG = "a" * 64


@contextlib.contextmanager
def chain(asked=None):
    """every endpoint has the transaction, with the digest, paid for by the key "anyone" """
    def fetch(rpc, *a):
        if asked is not None:
            asked.append(rpc)
        return {"rpc": rpc, "reachable": True, "genesis": S.MAINNET_GENESIS, "tx": {"meta": {"err": None}}}
    with mock.patch.object(S, "_fetch_one", side_effect=fetch), \
            mock.patch.object(S, "_extract_memo_digests", return_value={DIG}), \
            mock.patch.object(S, "_tx_signer", return_value="anyone"):
        yield


def solana(att, **trust):
    with chain():
        r = H.verify_heterogeneous_anchor(DIG, [{"domain": "solana", "signature": "s", **att}], 1,
                                          trust={"solana": trust} if trust else None)
    return r, r["per_domain"][0]


class Heterogeneous(unittest.TestCase):
    def test_without_the_callers_threshold_nothing_is_established(self):
        for att in ({}, {"min_witnesses": 1}, {"min_witnesses": 2}, {"expected_signer": "anyone"}):
            for trust in ({}, {"expected_signer": "anyone"}):
                r, d = solana(att, **trust)
                self.assertFalse(r["ok"], att)
                self.assertEqual(r["not_established"], ["solana"])
                self.assertIn("not established: the caller gave no min_witnesses", d["note"])
        self.assertEqual(solana({}, min_witnesses=1)[0]["not_established"], [])

    def test_the_threshold_is_the_higher_of_the_two(self):
        """two endpoints answer: ok exactly when both thresholds are at most 2"""
        for mine, theirs in itertools.product((1, 2, 3), (None, 1, 2, 3)):
            r, _ = solana({} if theirs is None else {"min_witnesses": theirs}, min_witnesses=mine)
            self.assertIs(r["ok"], max(mine, theirs or 1) <= 2, (mine, theirs))

    def test_a_threshold_that_is_not_a_positive_integer(self):
        for bad in (0, -1, True, 1.0, "1", None, [1]):
            with self.assertRaisesRegex(ValueError, "min_witnesses of the caller"):
                solana({}, min_witnesses=bad)
            r, d = solana({"min_witnesses": bad}, min_witnesses=1)
            self.assertFalse(r["ok"], bad)
            self.assertIn("min_witnesses of the attestation", d["note"])

    def test_the_attestation_can_only_shorten_the_wait(self):
        """seconds for one endpoint: until 0.34.0 was prepared the attestation's value was used as it was"""
        for theirs, used in ((None, 20), (5, 5), (0.5, 0.5), (20, 20), (21, 20), (10 ** 400, 20), (float("inf"), 20)):
            seen = []
            with mock.patch.object(S, "_fetch_one", side_effect=lambda rpc, sig, t: seen.append(t) or {"rpc": rpc, "reachable": False}):
                H.verify_heterogeneous_anchor(DIG, [{"domain": "solana", "signature": "s", **({} if theirs is None else {"timeout": theirs})}],
                                              1, trust={"solana": {"min_witnesses": 1}})
            self.assertEqual(seen, [used] * len(S.DEFAULT_RPCS), theirs)
        for bad in (0, -1, float("nan"), True, "20", None, [20]):
            r, d = solana({"timeout": bad}, min_witnesses=1)
            self.assertFalse(r["ok"], bad)
            self.assertIn("error: timeout of the attestation", d["note"])

    def test_how_many_are_checked(self):
        """the number of attestations is the document's: over the bound of one domain they are "not checked", never ok, never silent"""
        n = H.MAX_PER_DOMAIN
        self.assertEqual(n, 8)     # the number SPEC §17 rule 7 and the changelog give
        trust, one = {"solana": {"min_witnesses": 1}}, {"domain": "solana", "signature": "s"}
        for domain in ("solana", "rfc3161"):
            # the last n are checked: nine renewals of which only the newest is still there; a good one followed by n bad ones
            for total, good, ok in ((n, None, False), (n, 0, True), (n + 1, n, True), (n + 1, 1, True), (n + 1, 0, False), (n + 3, None, False)):
                asked = []

                def native(att, digest, mine):
                    asked.append(att["i"])
                    return att["i"] == good, ""
                with mock.patch.dict(H.DOMAIN_VERIFIERS, {domain: native}):
                    r = H.verify_heterogeneous_anchor(DIG, [{"domain": domain, "i": i} for i in range(total)], 1)
                with self.subTest(domain=domain, total=total, good=good):
                    self.assertEqual(asked, list(range(total))[-n:])
                    self.assertIs(r["ok"], ok)
                    self.assertEqual(r["not_established"], [domain] if total > n and not ok else [])
                    self.assertEqual(len(r["per_domain"]), total)
                    self.assertEqual([d["note"].startswith("not checked: before the last 8 ") and not d["ok"] for d in r["per_domain"]],
                                     [i < total - n for i in range(total)])
        asked = []
        with chain(asked):     # one domain over its bound takes nothing from the other, and a caller's own verifier has none
            r = H.verify_heterogeneous_anchor("b" * 64, [one] * 50 + [{"domain": "rfc3161"}, 5, {}] + [one] * 50, 1, trust=trust)
        self.assertEqual(len(asked), n * len(S.DEFAULT_RPCS))
        self.assertIn("error:", r["per_domain"][50]["note"])
        for good, ok in ((0, True), (None, False)):
            r = H.verify_heterogeneous_anchor(DIG, [{"domain": "mine", "i": i} for i in range(n + 5)], 1,
                                              verifiers={"mine": lambda att, digest, good=good: att["i"] == good})
            self.assertEqual((r["ok"], r["not_established"]), (ok, []))

    def test_the_endpoints_are_the_callers(self):
        for trust, want in (({}, list(S.DEFAULT_RPCS)), ({"rpcs": ["https://mine.example"]}, ["https://mine.example"])):
            asked = []
            with chain(asked):
                r = H.verify_heterogeneous_anchor(DIG, [{"domain": "solana", "signature": "s", "rpcs": ["https://theirs.example"]}],
                                                  1, trust={"solana": {"min_witnesses": 1, **trust}})
            self.assertEqual(asked, want)
            self.assertIn("endpoints named by the attestation were not used", r["per_domain"][0]["note"])
        self.assertEqual(solana({}, min_witnesses=1)[1]["note"], "")

    def test_the_signer(self):
        for theirs, mine, ok, note in ((None, None, True, ""), ("anyone", None, True, "named by the attestation"),
                                       ("other", None, False, "named by the attestation"), (None, "anyone", True, ""),
                                       (None, "other", False, ""), ("anyone", "anyone", True, ""),
                                       ("anyone", "other", False, "another signer"), ("other", "anyone", False, "another signer")):
            r, d = solana({} if theirs is None else {"expected_signer": theirs},
                          min_witnesses=1, **({} if mine is None else {"expected_signer": mine}))
            self.assertIs(r["ok"], ok, (theirs, mine))
            self.assertEqual(bool(d["note"]), bool(note), (theirs, mine))
            self.assertIn(note, d["note"])

    def test_the_tsa_certificates_are_the_callers(self):
        att = {"domain": "rfc3161", "token_der": b"x", "tsa_certs": [b"theirs"]}
        got = []
        with mock.patch.object(T, "verify_token", side_effect=lambda t, d, a, pins: got.append(pins) or {
                "status": "verified" if b"mine" in pins else "invalid"}):
            with mock.patch.object(os.path, "exists", return_value=True):
                r = H.verify_heterogeneous_anchor(DIG, [att], 1)
            self.assertFalse(r["ok"])
            self.assertIn("certificates named by the attestation were not used", r["per_domain"][0]["note"])
            r = H.verify_heterogeneous_anchor(DIG, [att], 1, trust={"rfc3161": {"tsa_certs": [b"mine"]}})
            self.assertTrue(r["ok"])
            self.assertIn("not used", r["per_domain"][0]["note"])
            del att["tsa_certs"]
            self.assertEqual(H.verify_heterogeneous_anchor(DIG, [att], 1, trust={"rfc3161": {"tsa_certs": [b"mine"]}})
                             ["per_domain"][0]["note"], "")
            self.assertEqual(got, [["/etc/ssl/certs/ca-certificates.crt"], [b"mine"], [b"mine"]])
            with mock.patch.object(os.path, "exists", return_value=False):
                self.assertEqual(H.verify_heterogeneous_anchor(DIG, [att], 1)["not_established"], ["rfc3161"])

    def test_the_callers_own_verifier_beside_the_native_ones(self):
        seen = []
        both = dict(H.DOMAIN_VERIFIERS, mine=lambda *a: seen.append(a) or 1)
        atts = [{"domain": "solana", "signature": "s"}, {"domain": "mine"}]
        with chain():
            r = H.verify_heterogeneous_anchor(DIG, atts, 2, verifiers=both, trust={"solana": {"min_witnesses": 1}})
        self.assertIs(r["ok"], True)
        self.assertEqual(seen, [(atts[1], DIG)])

    def test_the_callers_own_arguments_are_closed(self):
        for bad in ([], "x", {"solana": 1}, {"bitcoin": {}}, {"solana": {"minWitnesses": 1}}, {"rfc3161": {"min_witnesses": 1}},
                    {"solana": {"rpcs": []}}, {"solana": {"expected_signer": ""}}, {"rfc3161": {"tsa_certs": []}},
                    {"rfc3161": {"tsa_certs": None}}, {"solana": {"expected_signer": 5}}, {"solana": {"expected_signer": None}},
                    {"solana": {"expected_signer": ["anyone"]}}, {"solana": {"rpcs": "https://mine.example"}},
                    {"solana": {"rpcs": ["https://mine.example", ""]}}, {"solana": {"rpcs": [5]}}, {"solana": {"rpcs": {"a": 1}}},
                    {"solana": {"rpcs": [b"https://mine.example"]}}, {"rfc3161": {"tsa_certs": "/tmp/ca.pem"}},
                    {"rfc3161": {"tsa_certs": b"mine"}}, {"rfc3161": {"tsa_certs": [5]}}, {"rfc3161": {"tsa_certs": [b""]}}):
            with self.assertRaisesRegex(ValueError, "^trust: "):
                H.verify_heterogeneous_anchor(DIG, [], 1, trust=bad)
        for good in ({"solana": {"rpcs": ("https://mine.example",)}}, {"rfc3161": {"tsa_certs": ["a.pem", b"b", pathlib.Path("c")]}}):
            self.assertFalse(H.verify_heterogeneous_anchor(DIG, [], 1, trust=good)["ok"])
        for bad in (0, -1, True, 1.0, "1", None):
            with self.assertRaisesRegex(ValueError, "min_domains"):
                H.verify_heterogeneous_anchor(DIG, [], bad)
        for bad in (None, 5, "x", {"domain": "solana"}):
            with self.assertRaisesRegex(ValueError, "^attestations: a list of objects$"):
                H.verify_heterogeneous_anchor(DIG, bad, 1)

    def test_command(self):
        def run(*args):
            out, err = io.StringIO(), io.StringIO()
            with chain(), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    code = H.main([DIG, path, *args])
                except SystemExit as e:
                    code = e.code
            return code, out.getvalue()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.json")
            with open(path, "w", encoding="utf-8", newline="") as f:
                json.dump([{"domain": "solana", "signature": "s", "min_witnesses": 1}], f)
            one = ("--min-domains", "1")
            code, out = run(*one)
            self.assertEqual((code, json.loads(out)["not_established"]), (1, ["solana"]))
            self.assertEqual(run(*one, "--min-witnesses", "2")[0], 0)
            self.assertEqual(run(*one, "--min-witnesses", "2", "--rpc", "https://a.example")[0], 1)
            self.assertEqual(run(*one, "--min-witnesses", "1", "--signer", "anyone")[0], 0)
            self.assertEqual(run(*one, "--min-witnesses", "1", "--signer", "other")[0], 1)
            for bad in ("null", "5", '"x"', '{"domain": "solana"}'):   # a file that is not a list: the reason, not a TypeError
                with open(path, "w", encoding="utf-8", newline="") as f:
                    f.write(bad)
                code, out = run(*one)
                self.assertEqual((code, json.loads(out)), (1, {"ok": False, "error": "attestations: a list of objects"}))
            for usage in (("--min-domains", "0"), (*one, "--min-witnesses", "0"), (*one, "--signer", "")):
                self.assertEqual(run(*usage), (2, ""), usage)

    VEC = os.path.join(HERE, "spec", "vectors", "rfc3161")

    def real(self, name, sha="17d8b17f0f81486e20a5643d8c64e7491bd438b3c563d1fa8bd8d90560d5b2fd"):
        with open(os.path.join(self.VEC, name), "rb") as f:
            return base64.b64encode(f.read()).decode(), sha

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl")
    def test_command_with_a_real_token(self):
        """a token of a public TSA, from the command, as the JSON of SPEC §17 rule 7 carries it"""
        def run(att, *args, sha=None):
            with open(path, "w", encoding="utf-8", newline="") as f:
                json.dump([{"domain": "rfc3161", **att}], f)
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                try:
                    code = H.main([sha or digest, path, "--min-domains", "1", *args])
                except SystemExit as e:
                    return e.code, None
            return code, json.loads(out.getvalue())["per_domain"][0]["note"]
        with open(os.path.join(self.VEC, "data.txt"), "rb") as f:
            data = base64.b64encode(f.read()).decode()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.json")
            for tsa, other in (("freetsa", "digicert"), ("digicert", "freetsa")):
                tok, digest = self.real(tsa + ".tsr")
                pin, wrong = (("--tsa-cert", os.path.join(self.VEC, x + ".signer.pem")) for x in (tsa, other))
                self.assertEqual(run({"token_der": tok}, *pin), (0, ""))
                self.assertEqual(run({"token_der": tok}, *wrong, *pin), (0, ""))
                self.assertEqual(run({"token_der": tok, "digest_data": data}, *pin), (0, ""))
                self.assertEqual(run({"token_der": tok, "digest_data": data[4:]}, *pin), (1, ""))
                self.assertEqual(run({"token_der": tok, "digest_data": ""}, *pin), (1, ""))   # no data is data, not "not given"
                self.assertEqual(run({"token_der": tok}, *wrong), (1, ""))
                self.assertEqual(run({"token_der": tok}, *pin, sha="0" * 64), (1, ""))
                self.assertEqual(run({"token_der": tok}, "--tsa-cert", path), (2, None))   # not a certificate: usage
                self.assertEqual(run({"token_der": tok}, "--tsa-cert", ""), (2, None))
            for name in ("token_der", "digest_data"):
                for bad in (tok[:-1] + "\n" + tok[-1], tok + "\n", tok + "====", tok.replace("/", "_"), "0x" + tok, "TQ", "TR==", "TQ==TQ==",
                            "\u0660", 1, None, True, [tok], {"b64": tok}):
                    code, note = run({"token_der": tok, "digest_data": data, name: bad}, *pin)
                    self.assertEqual(code, 1, (name, bad))
                    self.assertIn(f"error: {name}: n", note)

    def test_the_library_takes_the_bytes_too(self):
        got = []
        with mock.patch.object(T, "verify_token", side_effect=lambda t, *a: got.append(t) or {
                "status": "verified", "tst_info": {"hash_algorithm": "sha256"}}):
            for tok in (b"MIIx", "MIIx"):
                r = H.verify_heterogeneous_anchor(DIG, [{"domain": "rfc3161", "token_der": tok}], 1, trust={"rfc3161": {"tsa_certs": [b"mine"]}})
                self.assertTrue(r["ok"])
        self.assertEqual(got, [b"MIIx", b"0\x821"])


class Bound(unittest.TestCase):
    """num <= den: the caller's word, or what the verifier knows of the metric; the attestation only adds the check"""

    def test_every_combination(self):
        for metric, declared, mine in itertools.product(("PAR30", "WRITEOFF_RATIO", "OTHER"), (None, True, False), (None, True, False)):
            spec = dataclasses.replace(C.SPEC_PAR30, metric_id=metric, num_of=lambda r: 200, den_of=lambda r: 100, num_le_den=False)
            own = {"PAR30": True, "WRITEOFF_RATIO": False}.get(metric) if mine is None else mine
            want_ok, established = not (own or declared), own is not None or declared is True
            att, secret = CC.build_confidential([{}], "s", spec, "2026-12-25")
            att["num_le_den"] = declared
            r = CC.verify_total_opening(att, CC.open_totals(att, secret), mine)
            self.assertEqual((r["ok"], r["num_le_den_established"]), (want_ok, established), (metric, declared, mine))
            pub = C.attestation(C.commit_ledger([{}], "s", spec, "2026-12-25"))
            pub["num_le_den"] = declared
            r = C.verify_metric_consistency(pub, mine)
            self.assertEqual((r["ok"], r["num_le_den_established"]), (want_ok, established), (metric, declared, mine))

    def test_the_front_end_says_it(self):
        for metric, said in (("OTHER", True), ("WRITEOFF_RATIO", False)):
            spec = dataclasses.replace(C.SPEC_PAR30, metric_id=metric, num_of=lambda r: 200, den_of=lambda r: 100, num_le_den=False)
            with tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "a.json")
                with open(path, "w", encoding="utf-8", newline="") as f:
                    json.dump(C.attestation(C.commit_ledger([{}], "s", spec, "2026-12-25")), f)
                layer = [x for x in V.verify_cldma(path)["layers"] if x["id"] == "cldma.consistency"][0]
            self.assertEqual((layer["status"], "not established" in layer["detail"]), ("PASS", said))


class SlhDsa(unittest.TestCase):
    def test_the_key_of_the_anchor_is_not_a_pin(self):
        with open(os.path.join(HERE, "spec", "vectors", "slhdsa", "anchors_pq_scitt.json"), encoding="utf-8") as f:
            a = json.load(f)["anchors"][0]
        with mock.patch.object(L, "slh_verify", return_value=True):
            r = L.verify_anchor(a)
            self.assertEqual((r["valid"], r["code"]), (False, "not_pinned"))
            r = L.verify_anchor(a, pub=a["pub"])
            self.assertEqual((r["valid"], r["code"]), (True, "ok"))


if __name__ == "__main__":
    unittest.main()

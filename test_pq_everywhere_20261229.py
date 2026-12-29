# SPDX-License-Identifier: AGPL-3.0-or-later
"""SPEC v0.24 §36 (ML-DSA beside Ed25519 on every signature this package makes) and §37 (the post-quantum outcome).

Every refusal is asserted by its reason, every layer is taken off alone and together with others, and what 0.34.0 wrote is
verified as before."""
import base64, contextlib, copy, io, itertools, json, os, shutil, subprocess, sys, tempfile, unittest, unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cryptovalid_checkpoint as C
import cryptovalid_ingest as I
import cryptovalid_jws as J
import cryptovalid_receipt as R
import cryptovalid_scitt as SC
import cryptovalid_tip as T
import evidence_pack as EP
import signer
import verifier as V
import verify_evidence as VE

HAVE_PQ = signer._mldsa() is not None
if os.environ.get("CV_REQUIRE_CRYPTO") == "1" and not HAVE_PQ:
    raise SystemExit("CV_REQUIRE_CRYPTO=1 but `cryptography` has no ML-DSA: the cases that need it would be skipped")
NEEDS_PQ = unittest.skipUnless(HAVE_PQ, "needs `cryptography` >= 48 (ML-DSA)")
from test_evidence_pack import _make_ledger


def read(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write(path, doc):
    with open(path, "w", encoding="utf-8", newline="") as f:
        json.dump(doc, f)


def run(main, *argv):
    """(exit, stdout as JSON or None, stderr) of a command line"""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as e:
            code = e.code
    try:
        doc = json.loads(out.getvalue())
    except ValueError:
        doc = None
    return code, doc, err.getvalue()


class Keys(unittest.TestCase):
    """two key pairs of each kind, a plain ledger and one signed with both algorithms"""

    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp()
        cls.ed, cls.ed2, cls.pq, cls.pq2 = (os.path.join(cls.root, n) for n in ("ed", "ed2", "pq", "pq2"))
        cls.ed_pk, cls.ed2_pk = (signer.keygen(k)["public_key_hex"] for k in (cls.ed, cls.ed2))
        cls.pq_pk, cls.pq2_pk = (signer.keygen_pq(k)["public_key_b64"] for k in (cls.pq, cls.pq2))
        cls.plain, cls.edonly, cls.hybrid = (os.path.join(cls.root, n) for n in ("plain.jsonl", "ed.jsonl", "hybrid.jsonl"))
        _make_ledger(cls.plain)
        signer.sign_ledger(cls.plain, cls.edonly, cls.ed)
        signer.sign_ledger(cls.plain, cls.hybrid, cls.ed, pq_keyfile=cls.pq)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)


@NEEDS_PQ
class TestLedgerOutcome(Keys):
    def test_outcome_of_signer_verify(self):
        cases = [((self.hybrid, None, None), True, "not_checked"), ((self.hybrid, self.ed_pk, None), True, "not_checked"),
                 ((self.hybrid, self.ed_pk, self.pq_pk), True, "protected"), ((self.hybrid, self.ed_pk, self.pq2_pk), False, "failed"),
                 ((self.edonly, self.ed_pk, None), True, "none"), ((self.edonly, self.ed_pk, self.pq_pk), False, "failed")]
        for args, ok, outcome in cases:
            r = signer.verify_file(*args)
            self.assertEqual((r["ok"], r["pq_outcome"]), (ok, outcome), args)

    def test_layer_taken_off_one_entry_or_all(self):
        with open(self.hybrid, encoding="utf-8") as f:
            rows = [json.loads(x) for x in f]
        fields = ("signature_pq", "signer_pq")
        for lines in ((0,), (1,), (0, 1)):
            for names in (fields[:1], fields[1:], fields):
                es = copy.deepcopy(rows)
                for i in lines:
                    for n in names:
                        es[i].pop(n)
                p = os.path.join(self.d, "x.jsonl")
                with open(p, "w", encoding="utf-8", newline="") as f:
                    f.write("".join(json.dumps(e) + "\n" for e in es))
                pinned, free = signer.verify_file(p, self.ed_pk, self.pq_pk), signer.verify_file(p, self.ed_pk)
                self.assertEqual((pinned["ok"], pinned["pq_outcome"]), (False, "failed"), (lines, names))
                want = "failed" if len(names) == 1 else ("none" if len(lines) == 2 else "not_checked")
                self.assertEqual(free["pq_outcome"], want, (lines, names))

    def test_an_empty_or_null_layer_is_broken_not_absent(self):
        with open(self.hybrid, encoding="utf-8") as f:
            rows = [json.loads(x) for x in f]
        for v in (None, "", 0, False, []):
            es = copy.deepcopy(rows)
            for e in es:
                e["signature_pq"] = e["signer_pq"] = v
            p = os.path.join(self.d, "x.jsonl")
            with open(p, "w", encoding="utf-8", newline="") as f:
                f.write("".join(json.dumps(e) + "\n" for e in es))
            r = signer.verify_file(p, self.ed_pk)
            self.assertEqual((r["ok"], r["pq_outcome"]), (False, "failed"), repr(v))

    def test_exit_and_warning(self):
        base = ("verify", self.hybrid, "--pubkey", self.ed_pk)
        code, doc, err = run(signer.main, *base)
        self.assertEqual((code, doc["ok"], doc["pq_outcome"]), (0, True, "not_checked"))
        self.assertEqual(len(err.splitlines()), 1)
        self.assertTrue(err.startswith("warning: post-quantum layer not checked"), err)
        self.assertTrue(err.isascii())
        code, _, err = run(signer.main, *base, "--strict-pq")
        self.assertEqual((code, "exit 3" in err), (V.EXIT_PQ, True))
        self.assertEqual(V.EXIT_PQ, 3)
        code, doc, err = run(signer.main, *base, "--pq-pubkey", self.pq_pk, "--strict-pq")
        self.assertEqual((code, doc["pq_outcome"], err), (0, "protected", ""))
        code, doc, err = run(signer.main, "verify", self.edonly, "--pubkey", self.ed_pk)
        self.assertEqual((code, doc["pq_outcome"], err), (0, "none", ""))
        self.assertEqual(run(signer.main, "verify", self.edonly, "--pubkey", self.ed_pk, "--strict-pq")[0], 3)
        # a FAIL stays 1, whatever the option asks
        self.assertEqual(run(signer.main, "verify", self.hybrid, "--pubkey", self.ed2_pk, "--strict-pq")[0], 1)

    def test_verifier_receipt(self):
        self.assertNotIn("pq_outcome", V.verify_ledger(self.plain))   # rule 1: an unsigned ledger, the receipt of v0.23
        self.assertEqual(V.verify_ledger(self.edonly)["pq_outcome"], "none")
        self.assertEqual(V.verify_ledger(self.hybrid)["pq_outcome"], "not_checked")
        for led, code in ((self.plain, 3), (self.hybrid, 3)):
            self.assertEqual(run(V.main, led)[0], 0)
            self.assertEqual(run(V.main, led, "--strict-pq")[0], code)

    def test_tip_outcome(self):
        led = os.path.join(self.d, "l.jsonl"); shutil.copy(self.plain, led)
        T.sign_tip(led, self.ed, pq_keyfile=self.pq)
        tp = T.tip_path_for(led)
        def outcome(**k):
            r = V.verify_ledger(led, tip=tp, trusted_pubkey_hex=self.ed_pk, **k)
            return r["verdict"], r["pq_outcome"]
        self.assertEqual(outcome(), ("PASS", "not_checked"))
        self.assertEqual(outcome(trusted_pq_pubkey_b64=self.pq_pk), ("PASS", "protected"))
        self.assertEqual(outcome(trusted_pq_pubkey_b64=self.pq2_pk)[1], "failed")
        code, doc, _ = run(T.main, "check", led, "--trusted-pubkey", self.ed_pk, "--strict-pq")
        self.assertEqual((code, doc["pq_outcome"]), (3, "not_checked"))
        code, doc, _ = run(T.main, "check", led, "--trusted-pubkey", self.ed_pk, "--trusted-pq-pubkey", self.pq_pk, "--strict-pq")
        self.assertEqual((code, doc["pq_outcome"]), (0, "protected"))
        T.sign_tip(led, self.ed)          # the layer is off
        self.assertEqual(outcome(), ("PASS", "none"))
        self.assertEqual(outcome(trusted_pq_pubkey_b64=self.pq_pk), ("FAIL", "failed"))
        # two layers: an entry layer that this command cannot check keeps a protected tip from speaking for the whole
        led2 = os.path.join(self.d, "h.jsonl"); shutil.copy(self.hybrid, led2)
        T.sign_tip(led2, self.ed, pq_keyfile=self.pq)
        r = V.verify_ledger(led2, tip=T.tip_path_for(led2), trusted_pubkey_hex=self.ed_pk, trusted_pq_pubkey_b64=self.pq_pk)
        self.assertEqual((r["verdict"], r["pq_outcome"]), ("PASS", "not_checked"))


@NEEDS_PQ
class TestPack13(Keys):
    def build(self, ledgers=None, name="pack", pq=True, sign=True):
        p = os.path.join(self.d, name)
        EP.build_pack(ledgers or [self.plain], p, sign_key=self.ed if sign else None,
                      pq_signer=signer.FilePQBackend(self.pq) if pq else None)
        return p, os.path.join(p, "MANIFEST.json")

    def redigest(self, m):
        out = {"manifest_digest_sha256", "rfc3161_timestamp", "manifest_signature", "manifest_pq_signature"}
        m["manifest_digest_sha256"] = EP.hashlib.sha256(EP._canon({k: v for k, v in m.items() if k not in out})).hexdigest()

    def resign(self, m, ed=None, pq=None):
        """what an attacker who holds those keys can do: a consistent manifest signed again"""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.redigest(m)
        msg = EP.manifest_signed_message(m["pack_format"], m["manifest_digest_sha256"])
        if ed:
            with open(ed, encoding="utf-8") as f:
                m["manifest_signature"] = base64.b64encode(
                    Ed25519PrivateKey.from_private_bytes(bytes.fromhex(f.read().strip())).sign(msg)).decode()
        if pq:
            m["manifest_pq_signature"] = base64.b64encode(signer.FilePQBackend(pq).sign(msg)).decode()

    def test_without_a_pq_key_the_pack_is_of_format_1_2(self):
        p, mp = self.build(pq=False)
        m = read(mp)
        self.assertEqual(m["pack_format"], "cryptovalid-evidence-pack/1.2")
        self.assertEqual([k for k in m if "pq" in k], [])
        r = EP.verify_pack(p, manifest_signer_hex=self.ed_pk)
        self.assertEqual((r["valid"], r["pq_outcome"]), (True, "none"))

    def test_hybrid_pack(self):
        p, mp = self.build()
        m = read(mp)
        self.assertEqual((m["pack_format"], m["manifest_signer"], m["manifest_pq_signer"]),
                         ("cryptovalid-evidence-pack/1.3", self.ed_pk, self.pq_pk))
        pins = {"manifest_signer_hex": self.ed_pk, "manifest_pq_signer_b64": self.pq_pk}
        r = EP.verify_pack(p, **pins)
        self.assertEqual((r["valid"], r["pq_outcome"], r["states"]["producer_signature"]["state"]), (True, "protected", "verified"))
        r = EP.verify_pack(p, manifest_signer_hex=self.ed_pk)
        self.assertEqual((r["valid"], r["pq_outcome"], r["states"]["producer_signature"]["reasons"][-1]), (True, "not_checked", "self_asserted"))
        self.assertTrue(EP.verify_pack(p, require_signature_domain=True)["valid"])
        r = EP.verify_pack(p, manifest_signer_hex=self.ed_pk, manifest_pq_signer_b64=self.pq2_pk)
        self.assertEqual((r["valid"], r["pq_outcome"], r["states"]["producer_signature"]["reasons"][-1]), (False, "failed", "key_unresolved"))

    def test_every_member_taken_off_alone_and_in_pairs(self):
        p, mp = self.build()
        good = read(mp)
        names = ("manifest_signer", "manifest_signature", "manifest_pq_signer", "manifest_pq_signature")
        for n in range(1, 5):
            for off in itertools.combinations(names, n):
                m = {k: v for k, v in good.items() if k not in off}
                self.redigest(m)
                write(mp, m)
                r = EP.verify_pack(p)
                self.assertEqual((r["valid"], r["refusal_class"]), (False, "malformed"), off)
                self.assertIn("manifest_missing_member", r["error"])

    def test_downgrade_to_1_2_is_seen_by_the_ed25519_layer(self):
        p, mp = self.build()
        m = read(mp)
        del m["manifest_pq_signer"], m["manifest_pq_signature"]
        m["pack_format"] = EP.PACK_FORMAT
        out = {"manifest_digest_sha256", "rfc3161_timestamp", "manifest_signature", "manifest_signer"}
        m["manifest_digest_sha256"] = EP.hashlib.sha256(EP._canon({k: v for k, v in m.items() if k not in out})).hexdigest()
        write(mp, m)
        r = EP.verify_pack(p, manifest_signer_hex=self.ed_pk)
        self.assertEqual((r["valid"], r["manifest_ok"], r["states"]["producer_signature"]["reasons"][-1]), (False, True, "signature_invalid"))

    def test_who_breaks_ed25519_is_stopped_by_the_pinned_ml_dsa_key(self):
        """the case the layer exists for: the Ed25519 key is the attacker's, the ML-DSA key is not"""
        both = {"manifest_signer_hex": self.ed_pk, "manifest_pq_signer_b64": self.pq_pk}
        p, mp = self.build(pq=False)                             # signed again as 1.2, no layer
        r = EP.verify_pack(p, **both)
        self.assertEqual((r["valid"], r["pq_outcome"], r["states"]["producer_signature"]["reasons"][-1]), (False, "failed", "not_present"))
        p, mp = self.build(name="b")
        m = read(mp); m["subject"] = "forged"; self.resign(m, ed=self.ed); write(mp, m)       # the old ML-DSA signature
        r = EP.verify_pack(p, **both)
        self.assertEqual((r["valid"], r["pq_outcome"], r["states"]["producer_signature"]["reasons"][-1]), (False, "failed", "signature_invalid"))
        self.assertEqual(EP.verify_pack(p)["pq_outcome"], "failed")                          # and without any pin
        self.assertFalse(EP.verify_pack(p)["valid"])
        m["manifest_pq_signer"] = self.pq2_pk; self.resign(m, ed=self.ed, pq=self.pq2); write(mp, m)   # the attacker's own
        r = EP.verify_pack(p, **both)
        self.assertEqual((r["valid"], r["pq_outcome"], r["states"]["producer_signature"]["reasons"][-1]), (False, "failed", "key_unresolved"))
        m["manifest_pq_signer"] = self.pq_pk; m["subject"] = ""; self.resign(m, ed=self.ed, pq=self.pq); write(mp, m)   # control
        self.assertTrue(EP.verify_pack(p, **both)["valid"])

    def test_member_forms_are_closed(self):
        p, mp = self.build()
        good = read(mp)
        bad = {"manifest_signer": (None, 1, "", self.ed_pk.upper(), self.ed_pk[:-1]),
               "manifest_signature": (None, "", good["manifest_signature"][:-4], good["manifest_signature"] + "\n"),
               "manifest_pq_signer": (None, 1, [], "", self.pq_pk[:-4], self.pq_pk + "\n", " " + self.pq_pk),
               "manifest_pq_signature": (None, 1, {}, "", good["manifest_pq_signature"][:-4], good["manifest_pq_signature"] + "=")}
        for k, values in bad.items():
            for v in values:
                m = dict(good, **{k: v}); self.redigest(m); write(mp, m)
                r = EP.verify_pack(p)
                self.assertEqual((r["valid"], r["refusal_class"]), (False, "malformed"), (k, v))
        write(mp, dict(good, manifest_pq_extra="x"))
        self.assertEqual(EP.verify_pack(p)["refusal_class"], "unknown_member")
        m = read(self.build(name="old", pq=False)[1])
        for k in ("manifest_pq_signer", "manifest_pq_signature"):    # the new members do not exist in 1.2
            old = os.path.join(self.d, "old", "MANIFEST.json")
            write(old, dict(m, **{k: good[k]}))
            self.assertEqual(EP.verify_pack(os.path.dirname(old))["refusal_class"], "unknown_member")

    def test_the_layer_of_the_ledgers_speaks_for_the_ledgers_only(self):
        p, _ = self.build([self.hybrid, self.plain], pq=False)
        self.assertEqual(EP.verify_pack(p)["pq_outcome"], "not_checked")
        p, _ = self.build([self.hybrid], name="one", pq=False)
        pins = {"pq_pubkey_b64": self.pq_pk, "signer_pubkey_hex": self.ed_pk, "manifest_signer_hex": self.ed_pk}
        r = EP.verify_pack(p, **pins)
        self.assertEqual((r["valid"], r["pq_outcome"]), (True, "partial"))
        p, _ = self.build([self.hybrid], name="two")
        self.assertEqual(EP.verify_pack(p, manifest_signer_hex=self.ed_pk, manifest_pq_signer_b64=self.pq_pk)["pq_outcome"], "not_checked")
        r = EP.verify_pack(p, manifest_pq_signer_b64=self.pq_pk, **pins)
        self.assertEqual((r["valid"], r["pq_outcome"]), (True, "protected"))
        p, _ = self.build([self.edonly], name="three", pq=False)
        r = EP.verify_pack(p, **pins)
        self.assertEqual((r["valid"], r["pq_outcome"]), (False, "failed"))

    def test_usage(self):
        with self.assertRaisesRegex(ValueError, "needs sign_key"):
            EP.build_pack([self.plain], os.path.join(self.d, "x"), pq_signer=signer.FilePQBackend(self.pq))
        p, _ = self.build()
        for k, msg in (({"manifest_pq_signer_b64": self.pq_pk}, "needs manifest_signer_hex"), ({"manifest_pq_signer_b64": ""}, "empty"),
                       ({"manifest_signer_hex": self.ed_pk, "manifest_pq_signer_b64": "AAAA"}, "1952-byte")):
            with self.assertRaisesRegex(ValueError, msg):
                EP.verify_pack(p, **k)

    def test_the_builder_checks_its_own_signature(self):
        class Wrong:                                     # a KMS alias re-pointed between the two calls
            public_key_b64 = self.pq2_pk
            sign = staticmethod(signer.FilePQBackend(self.pq).sign)
        with self.assertRaisesRegex(RuntimeError, "does not verify under the key"):
            EP.build_pack([self.plain], os.path.join(self.d, "x"), sign_key=self.ed, pq_signer=Wrong)
        self.assertFalse(os.path.exists(os.path.join(self.d, "x", "MANIFEST.json")))

    def test_command_line(self):
        p = os.path.join(self.d, "cli")
        code, _, err = run(EP.main, "build", p, self.plain, "--pq-sign-key", self.pq)
        self.assertEqual((code, "need --sign-key" in err), (2, True), err)
        code, _, err = run(EP.main, "build", p, self.plain, "--sign-key", self.ed, "--pq-sign-key", self.pq)
        self.assertEqual(code, 0, err)
        code, doc, err = run(EP.main, "verify", p)
        self.assertEqual((code, doc["pq_outcome"], err.startswith("warning: post-quantum layer not checked")), (0, "not_checked", True))
        self.assertEqual(run(EP.main, "verify", p, "--strict-pq")[0], 3)
        pins = ("--manifest-signer", self.ed_pk, "--manifest-pq-signer", self.pq_pk)
        self.assertEqual(run(EP.main, "verify", p, *pins, "--strict-pq")[::2], (0, ""))
        self.assertEqual(run(EP.main, "verify", p, *pins[2:])[0], 2)
        self.assertEqual(run(EP.main, "verify", p, *pins[:3], "AAAA")[0], 2)
        self.assertEqual(run(EP.main, "verify", p, "--pq-pubkey", self.pq_pk)[0], 2)


class _Ed:                                     # the interface of cryptovalid_kms backends
    def __init__(self, path):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        with open(path, encoding="utf-8") as f:
            self._sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(f.read().strip()))

    def sign(self, message):
        return self._sk.sign(message)

    def public_key_hex(self):
        return self._sk.public_key().public_bytes_raw().hex()


@NEEDS_PQ
class TestArchive3(Keys):
    def archive(self, name="a", pq=True, seal=True, **k):
        d = os.path.join(self.d, name)
        ing = I.Ingestor(d, batch_size=1, fsync=False, backend=_Ed(self.ed),
                         pq_backend=signer.FilePQBackend(self.pq) if pq else None, **k)
        for n in range(2):
            ing.append({"n": n}); ing.seal()
        if not seal:
            ing.append({"n": 9})
        ing.close(seal=False)
        self.docs = {n: os.path.join(d, f) for n, f in
                     (("s0", "ledger-000000.jsonl.sth.json"), ("s1", "ledger-000001.jsonl.sth.json"), ("head", "ledger.head.json"))}
        return d

    def verify(self, d, **k):
        r = I.verify_archive(d, expected_pubkey_hex=self.ed_pk, **k)
        return r["ok"], r["pq_outcome"], [f["reason"] for f in r["failures"]]

    def both(self, d):
        return self.verify(d, expected_pq_pubkey_b64=self.pq_pk)

    def resign(self, docs, pq=None):
        """the attacker holds the Ed25519 key: every document linked and signed again, the ML-DSA-65 layer with `pq` or off"""
        prev = I.GENESIS_PREV
        for n in ("s0", "s1", "head"):
            doc = docs[n]
            doc["last_sth_sha256" if n == "head" else "prev_sth_sha256"] = prev
            for m in ("signature", "signer", "signature_pq", "signer_pq", "sig_domain"):
                doc.pop(m, None)
            dom = (I.HEAD_SIG_DOMAIN, I.HEAD_SIG_DOMAIN_3) if n == "head" else (I.STH_SIG_DOMAIN, I.STH_SIG_DOMAIN_3)
            I._sign_document(doc, _Ed(self.ed), pq, *dom)
            prev = I._sth_canonical_hash(doc)
            write(self.docs[n], doc)

    def test_hybrid_archive(self):
        d = self.archive()
        for p in self.docs.values():
            doc = read(p)
            self.assertEqual((doc["sig_domain"][-2:], doc["signer"], doc["signer_pq"]), ("/3", self.ed_pk, self.pq_pk))
        self.assertEqual(self.both(d), (True, "protected", []))
        self.assertEqual(self.verify(d), (True, "not_checked", []))
        self.assertEqual(self.verify(d, expected_pq_pubkey_b64=[self.pq2_pk, self.pq_pk]), (True, "protected", []))
        self.assertEqual(self.verify(d, expected_pq_pubkey_b64=self.pq2_pk)[:2], (False, "failed"))
        self.assertTrue(self.verify(d, require_signature_domain=True)[0])

    def test_without_a_pq_key_nothing_changes(self):
        d = self.archive(pq=False)
        self.assertEqual({read(p)["sig_domain"] for p in self.docs.values()}, {"cryptovalid-sth/2", "cryptovalid-head/2"})
        self.assertEqual(self.verify(d), (True, "none", []))
        self.assertEqual(self.both(d), (False, "failed", ["sth_pq_missing", "sth_pq_missing", "head_pq_missing"]))

    def test_an_archive_continued_with_a_pq_key(self):
        d = self.archive(pq=False)
        ing = I.Ingestor(d, batch_size=1, fsync=False, backend=_Ed(self.ed), pq_backend=signer.FilePQBackend(self.pq))
        ing.append({"n": 3}); ing.close()
        self.assertEqual(self.verify(d), (True, "not_checked", []))
        self.assertEqual(self.both(d), (False, "failed", ["sth_pq_missing", "sth_pq_missing"]))

    def test_unsealed_entries_are_outside_the_layer(self):
        self.assertEqual(self.both(self.archive(seal=False)), (True, "partial", []))

    def test_members_taken_off_alone_and_in_pairs(self):
        d = self.archive()
        names = ("signature", "signer", "signature_pq", "signer_pq", "sig_domain")
        for which in self.docs:
            good = read(self.docs[which])
            kind = "head" if which == "head" else "sth"
            for n in range(1, 6):
                for off in itertools.combinations(names, n):
                    write(self.docs[which], {k: v for k, v in good.items() if k not in off})
                    self.assertFalse(self.verify(d)[0], (which, off))
                    ok, outcome, why = self.both(d)
                    self.assertEqual((ok, outcome), (False, "failed"), (which, off))
                    want = "pq_missing" if "sig_domain" in off else (
                        "pq_layer_malformed" if set(off) & {"signature", "signature_pq", "signer_pq"} else None)
                    self.assertTrue(want is None or f"{kind}_{want}" in why, (which, off, why))
            write(self.docs[which], good)
        self.assertEqual(self.both(d), (True, "protected", []))

    def test_forms_are_closed(self):
        d = self.archive()
        for which, member in itertools.product(("s1", "head"), ("signature_pq", "signer_pq")):
            good = read(self.docs[which])
            for v in (None, 1, "", [], {}, good[member][:-4], good[member] + "\n"):
                write(self.docs[which], dict(good, **{member: v}))
                ok, outcome, why = self.verify(d)
                self.assertEqual((ok, outcome), (False, "failed"), (which, member, v))
                self.assertIn(("head" if which == "head" else "sth") + "_pq_layer_malformed", why)
            write(self.docs[which], good)
        d = self.archive("old", pq=False)          # the members of /3 are unknown in /2
        doc = read(self.docs["head"]); write(self.docs["head"], dict(doc, signature_pq=good["signature_pq"]))
        self.assertIn("head_unknown_member:signature_pq", self.verify(d)[2])

    def test_who_breaks_ed25519_is_stopped_by_the_pinned_ml_dsa_key(self):
        d = self.archive()
        good = {n: read(p) for n, p in self.docs.items()}
        self.resign(copy.deepcopy(good))                                            # as /2, the layer off
        self.assertEqual(self.verify(d), (True, "none", []))                       # only the Ed25519 key: the limit, declared
        self.assertEqual(self.both(d), (False, "failed", ["sth_pq_missing", "sth_pq_missing", "head_pq_missing"]))
        self.resign(copy.deepcopy(good), signer.FilePQBackend(self.pq2))            # the attacker's own ML-DSA key
        self.assertEqual(self.both(d), (False, "failed", ["sth_pq_signer_mismatch", "sth_pq_signer_mismatch", "head_pq_signer_mismatch"]))
        docs = copy.deepcopy(good)                                                  # the good key named, the old signature
        self.resign(docs, signer.FilePQBackend(self.pq))
        doc = docs["head"]; doc["updated_utc"] = "2026-01-01T00:00:00Z"
        doc["signature"] = base64.b64encode(_Ed(self.ed).sign(I._signed_message(doc, I.HEAD_SIG_DOMAIN_3))).decode()
        write(self.docs["head"], doc)
        self.assertEqual(self.both(d), (False, "failed", ["head_pq_signature_invalid"]))
        self.assertEqual(self.verify(d), (False, "failed", ["head_pq_signature_invalid"]))
        self.resign(copy.deepcopy(good), signer.FilePQBackend(self.pq))             # control
        self.assertEqual(self.both(d), (True, "protected", []))

    def test_a_tag_of_the_other_document(self):
        d = self.archive()
        doc = read(self.docs["head"]); doc["sig_domain"] = I.STH_SIG_DOMAIN_3; write(self.docs["head"], doc)
        self.assertIn("head_signature_domain_mismatch", self.verify(d)[2])

    def test_tip_and_usage(self):
        d = self.archive(seal=False, tip_keyfile=self.ed, tip_pq_backend=signer.FilePQBackend(self.pq))
        led = os.path.join(d, "ledger-000002.jsonl")
        r = V.verify_ledger(led, trusted_pubkey_hex=self.ed_pk, trusted_pq_pubkey_b64=self.pq_pk)
        self.assertEqual((r["verdict"], r["pq_outcome"]), ("PASS", "protected"))
        for k in ({"pq_backend": signer.FilePQBackend(self.pq)}, {"tip_pq_backend": signer.FilePQBackend(self.pq)}):
            with self.assertRaisesRegex(ValueError, "beside the Ed25519"):
                I.Ingestor(os.path.join(self.d, "u"), **k)
        for k, msg in (({}, "needs expected_pubkey_hex"), ({"expected_pubkey_hex": self.ed_pk}, "1952-byte")):
            for v in ([self.pq_pk] if not k else ["", [], "AAAA", [self.pq_pk, ""]]):
                with self.assertRaisesRegex(ValueError, msg):
                    I.verify_archive(d, expected_pq_pubkey_b64=v, **k)
        code, doc, err = run(I.main, "verify", d, "--pubkey", self.ed_pk, "--strict-pq")
        self.assertEqual((code, doc["pq_outcome"], "warning: post-quantum" in err), (3, "not_checked", True))
        self.assertEqual(run(I.main, "verify", d, "--pq-pubkey", self.pq_pk)[0], 2)
        self.assertEqual(run(I.main, "verify", self.archive("whole"), "--pubkey", self.ed_pk, "--pq-pubkey", self.pq_pk, "--strict-pq")[0], 0)


@NEEDS_PQ
class TestFrontEnd(Keys):
    def test_cryptovalid_verify(self):
        pack = os.path.join(self.d, "p")
        EP.build_pack([self.plain], pack, sign_key=self.ed, pq_signer=signer.FilePQBackend(self.pq))
        for cmd in ("pack", "auto"):
            code, doc, err = run(VE.main, cmd, pack)
            self.assertEqual((code, doc["pq_outcome"], err.startswith("warning: post-quantum")), (0, "not_checked", True))
            self.assertEqual(run(VE.main, cmd, pack, "--strict-pq")[0], 3)
        prof = os.path.join(self.d, "prof.json")
        def profile(**req):
            write(prof, {"profile_format": VE.PROFILE_FORMAT, "name": "t", "require": {"pack": req}})
            code, doc, _ = run(VE.main, "pack", pack, "--profile", prof, "--strict-pq")
            return code, doc and doc["pq_outcome"]
        self.assertEqual(profile(manifest_signer=self.ed_pk, manifest_pq_key=self.pq_pk), (0, "protected"))
        self.assertEqual(profile(manifest_signer=self.ed_pk), (3, "not_checked"))
        self.assertEqual(profile(manifest_signer=self.ed_pk, manifest_pq_key=self.pq2_pk), (1, "failed"))
        self.assertEqual(profile(manifest_pq_key=self.pq_pk), (2, None))
        code, doc, _ = run(VE.main, "ledger", self.plain)
        self.assertEqual((code, "pq_outcome" in doc), (0, False))
        self.assertEqual(run(VE.main, "ledger", self.hybrid)[1]["pq_outcome"], "not_checked")

    def test_checkpoint(self):
        seed = os.path.join(self.d, "m44"); note = os.path.join(self.d, "n")
        with open(seed, "w", encoding="utf-8", newline="") as f:
            f.write("11" * 32)
        os.chmod(seed, 0o600)
        name = "example.org/log"
        def vk(*k):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(C.main(["vkey", "--name", name, "--key", *k]), 0)
            return out.getvalue().strip()
        ed, pq = vk(self.ed), vk(seed, "--mldsa44")
        def sign(*k):
            code, _, err = run(C.main, "sign", self.plain, "--origin", name, "--key", self.ed, "--out", note, *k)
            self.assertEqual(code, 0, err)
            with open(note, "rb") as f:
                return f.read()
        def check(*vkeys, strict=True):
            a = [x for v in vkeys for x in ("--vkey", v)]
            code, doc, _ = run(C.main, "verify", note, *a, *(["--strict-pq"] if strict else []))
            return code, doc["stato"], doc["pq_outcome"]
        plain = sign()
        self.assertEqual(plain.count("\u2014".encode()), 1)
        self.assertEqual(check(ed), (3, "OK", "none"))
        self.assertEqual(check(ed, pq), (3, "OK", "none"))              # the line taken off: --strict-pq is what sees it
        both = sign("--mldsa44-key", seed)
        self.assertTrue(both.startswith(plain))
        self.assertEqual(both.count("\u2014".encode()), 2)
        self.assertEqual(check(ed, pq), (0, "OK", "protected"))
        self.assertEqual(check(ed), (3, "OK", "not_checked"))
        self.assertEqual(check(ed, strict=False), (0, "OK", "not_checked"))
        lines = both.decode().splitlines()                              # one bit of the ML-DSA-44 signature
        raw = bytearray(base64.b64decode(lines[-1].split(" ")[2])); raw[100] ^= 1
        with open(note, "wb") as f:
            f.write(("\n".join(lines[:-1] + [lines[-1].rsplit(" ", 1)[0] + " " + base64.b64encode(raw).decode()]) + "\n").encode())
        self.assertEqual(check(ed, pq), (1, "NON_VALIDA", "failed"))

    def test_extension_lines_are_not_under_the_ml_dsa_44_line(self):
        """ML-DSA-44 signs origin, size and root (tlog-cosignature). Who holds the Ed25519 key alone writes other extension
        lines and keeps the ML-DSA-44 line: the outcome is `partial`, and --strict-pq does not pass it (SPEC §37 rule 1)."""
        name, ed, pq, root = "example.org/log", bytes(range(32)), bytes(range(1, 33)), bytes(32)
        keys = [C.vkey(name, C.TYPE_ED25519, C.pubkey_from_seed(ed)), C.vkey(name, C.TYPE_MLDSA44, C.mldsa44_pubkey_from_seed(pq))]
        def hybrid(extensions):
            return C.cosign_v1_mldsa44(C.sign_note(C.checkpoint_text(name, 5, root, extensions), name, ed), name, pq, 1_800_000_000)
        def check(note_bytes):
            p = os.path.join(self.d, "ext")
            with open(p, "wb") as f:
                f.write(note_bytes)
            code, doc, _ = run(C.main, "verify", p, "--vkey", keys[0], "--vkey", keys[1], "--strict-pq")
            return code, doc["stato"], doc["pq_outcome"]
        plain, extended = hybrid(None), hybrid(["as the log wrote it"])
        self.assertEqual(check(plain), (0, "OK", "protected"))
        self.assertEqual(check(extended), (3, "OK", "partial"))
        pq_line = plain.split(b"\n")[-2] + b"\n"
        for forged in (["as the holder of the Ed25519 key wrote it"], ["one", "two"]):
            note_bytes = C.sign_note(C.checkpoint_text(name, 5, root, forged), name, ed) + pq_line
            self.assertEqual(check(note_bytes), (3, "OK", "partial"), forged)
            self.assertEqual(C.verify_note(note_bytes, keys)["pq_outcome"], "partial")
        # the control: the root rewritten in the same way is refused by the ML-DSA-44 line
        self.assertEqual(check(C.sign_note(C.checkpoint_text(name, 5, b"\x01" * 32), name, ed) + pq_line), (1, "NON_VALIDA", "failed"))

    def test_extension_lines_that_no_verified_signature_covers_are_said(self):
        """C2SP allows a note verified under the ML-DSA-44 key alone, and that line does not sign the extension lines: the
        verdict stays OK, `extensions_unsigned` is true, stderr says it, and the outcome is never `protected` (SPEC §16)."""
        name, ed, pq, root = "example.org/log", bytes(range(32)), bytes(range(1, 33)), bytes(32)
        ked = C.vkey(name, C.TYPE_ED25519, C.pubkey_from_seed(ed))
        kpq = C.vkey(name, C.TYPE_MLDSA44, C.mldsa44_pubkey_from_seed(pq))
        kw = C.vkey("w.example", C.TYPE_COSIG_V1, C.pubkey_from_seed(pq))
        def note(extensions):
            n = C.sign_note(C.checkpoint_text(name, 5, root, extensions), name, ed)
            return C.cosign_v1(C.cosign_v1_mldsa44(n, name, pq, 1_800_000_000), "w.example", pq, 1_800_000_000)
        p, os_dir = os.path.join(self.d, "unsigned"), os.path.join(self.d, "tiles-unsigned")
        os.mkdir(os_dir)
        plain, extended = note(None), note(["balance 100"])
        forged = extended.replace(b"balance 100", b"balance 999")
        for data, keys, want in ((extended, [kpq], (0, "OK", "partial", True)), (forged, [kpq], (0, "OK", "partial", True)),
                                 (plain, [kpq], (0, "OK", "protected", False)), (extended, [ked, kpq], (0, "OK", "partial", False)),
                                 (extended, [kw, kpq], (0, "OK", "partial", False)), (extended, [ked], (0, "OK", "not_checked", False)),
                                 (forged, [ked, kpq], (1, "NON_VALIDA", "not_checked", False))):
            with open(p, "wb") as f:
                f.write(data)
            argv = [x for k in keys for x in ("--vkey", k)]
            code, doc, err = run(C.main, "verify", p, *argv)
            self.assertEqual((code, doc["stato"], doc["pq_outcome"], doc["extensions_unsigned"]), want, keys)
            self.assertEqual("warning: extension lines not signed" in err, want[3], err)
            if want[3]:
                self.assertEqual(run(C.main, "verify", p, "--strict-pq", *argv)[0], 3)
                # `tiles` reads the same note: said there too, whatever the tiles are
                doc, err = run(C.main, "tiles", os_dir, "--checkpoint", p, "--profile", "tlog-tiles", *argv)[1:]
                self.assertIs(doc["checkpoint"]["extensions_unsigned"], True)
                self.assertIn("warning: extension lines not signed", err)

    def test_mcp(self):
        import cryptovalid_mcp as M
        d = os.path.join(self.d, "m")
        env = {"CRYPTOVALID_SIGNING_BACKEND": "file:" + self.ed, "CRYPTOVALID_PQ_KEY": self.pq}
        with unittest.mock.patch.dict(os.environ, env):
            w = M._ingestor(d); w.append({"a": 1}); w.close()
        args = {"directory": d, "expected_pubkey_hex": [self.ed_pk]}
        self.assertEqual(M.t_verify_archive(args)["result"]["pq_outcome"], "not_checked")
        r = M.t_verify_archive(dict(args, expected_pq_pubkey_b64=[self.pq_pk]))["result"]
        self.assertEqual((r["ok"], r["pq_outcome"]), (True, "protected"))


@NEEDS_PQ
class TestCoseAndJose(Keys):
    CTY = "application/json"

    def test_thumbprints_of_rfc_9964(self):
        """Appendix A of RFC 9964: the ML-DSA-65 key of the all-zero seed and its two thumbprints"""
        from cryptography.hazmat.primitives.asymmetric import mldsa
        pub = base64.b64encode(mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(32)).public_key().public_bytes_raw()).decode()
        self.assertEqual(J.pq_kid(pub), "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM")
        self.assertEqual(R.cose_pq_kid(pub).hex(), "b788acf242f1f1d6532926d816e76e1636874267f2a48c84c4e65789ab80cc02")

    # ── SCITT ──
    def statement(self, pq=True):
        return SC.signed_statement(b'{"a":1}', self.CTY, "https://issuer.example", "s", self.ed,
                                   pq_backend=signer.FilePQBackend(self.pq) if pq else None)

    def issuer(self, cose, pin=True):
        r = SC.verify_signed_statement(cose, self.ed_pk, issuer_pq_pubkey_b64=self.pq_pk if pin else None)
        return r["ok"], r["pq_outcome"], (r["why"] or "").split(":")[0]

    def edit(self, cose, fn):
        parts = R.cbor_decode(cose[1:])
        fn(parts)
        return SC.TAG_COSE_SIGN1 + R.cbor_encode(parts)

    def test_statement(self):
        plain, good = self.statement(False), self.statement()
        self.assertEqual(R.cbor_decode(plain[1:])[1], {})
        self.assertNotIn(SC.L_PQ_KID, R.cbor_decode(R.cbor_decode(plain[1:])[0]))
        self.assertEqual(self.issuer(plain, False)[:2], (True, "none"))
        self.assertEqual(self.issuer(plain), (False, "failed", "pq_missing"))
        self.assertEqual(self.issuer(good)[:2], (True, "protected"))
        self.assertEqual(self.issuer(good, False)[:2], (True, "not_checked"))
        r = SC.verify_signed_statement(good, self.ed_pk, issuer_pq_pubkey_b64=self.pq2_pk)
        self.assertEqual((r["ok"], r["pq_outcome"], r["why"].split(":")[0]), (False, "failed", "pq_signer_mismatch"))

    def test_statement_layer_taken_off_or_changed(self):
        good = self.statement()
        off = self.edit(good, lambda p: p[1].clear())                  # RFC 9943: a TS may empty the unprotected header
        self.assertEqual(self.issuer(off, False)[:2], (True, "not_checked"))
        self.assertEqual(self.issuer(off), (False, "failed", "pq_missing"))
        def flip(p):
            p[1][11][2] = p[1][11][2][:-1] + bytes([p[1][11][2][-1] ^ 1])
        self.assertEqual(self.issuer(self.edit(good, flip)), (False, "failed", "bad_pq_signature"))
        def two(p):
            p[1][11] = [[R.cbor_encode({1: -8, 4: b"witness"}), {}, bytes(64)], p[1][11]]
        self.assertEqual(self.issuer(self.edit(good, two))[:2], (True, "protected"))     # another's countersignature beside it
        def swap(p):                                                                     # from another statement of the same Issuer
            other = SC.signed_statement(b"x", self.CTY, "https://issuer.example", "s", self.ed, pq_backend=signer.FilePQBackend(self.pq))
            p[1][11] = R.cbor_decode(other[1:])[1][11]
        self.assertEqual(self.issuer(self.edit(good, swap)), (False, "failed", "bad_pq_signature"))
        for bad in (1, b"x", [], [b"x"], [b"x", {}], [b"", {}, 1], [b"\xff", {}, b""], {}, None, [1]):
            r = self.issuer(self.edit(good, lambda p: p[1].__setitem__(11, bad)))
            self.assertEqual(r[0], False, bad)
            self.assertEqual(r[1], "failed", bad)

    def test_the_declaration_is_signed_by_ed25519(self):
        def undeclare(p):
            h = R.cbor_decode(p[0]); h.pop(SC.L_PQ_KID); p[0] = R.cbor_encode(h); p[1].clear()
        self.assertFalse(self.issuer(self.edit(self.statement(), undeclare), False)[0])

    def ts(self, statement_pq, ts_pq):
        led = os.path.join(self.d, "ts.jsonl")
        cose = self.statement(statement_pq)
        reg = SC.register(cose, led, self.ed_pk, issuer_pq_pubkey_b64=self.pq_pk if statement_pq else None)
        rs = SC.receipts(led, reg["index"], self.ed2, "https://ts.example", pq_backend=signer.FilePQBackend(self.pq2) if ts_pq else None)
        return cose, rs

    def transparent(self, cose, rs, issuer=False, ts=False):
        r = SC.verify_transparent_statement(SC.transparent_statement(cose, rs) if rs else cose, self.ed_pk, self.ed2_pk,
                                            issuer_pq_pubkey_b64=self.pq_pk if issuer else None, ts_pq_pubkey_b64=self.pq2_pk if ts else None)
        return r["ok"], r["pq_outcome"]

    def test_transparent_statement(self):
        cose, rs = self.ts(True, True)
        self.assertEqual(len(rs), 2)
        self.assertEqual([R.cbor_decode(R.cbor_decode(x[1:])[0])[1] for x in rs], [-8, -49])
        self.assertEqual(self.transparent(cose, rs, True, True), (True, "protected"))
        self.assertEqual(self.transparent(cose, rs), (True, "not_checked"))
        self.assertEqual(self.transparent(cose, rs, True), (True, "not_checked"))
        self.assertEqual(self.transparent(cose, rs, False, True), (True, "not_checked"))
        # each layer taken off, alone and with the other
        self.assertEqual(self.transparent(cose, rs[:1], True, True), (False, "failed"))
        self.assertEqual(self.transparent(cose, rs[1:], True, True), (False, "protected"))   # the EdDSA receipt is required too
        self.assertEqual(self.transparent(cose, rs[:1]), (True, "not_checked"))        # the EdDSA receipt names the key
        bare = self.edit(cose, lambda p: p[1].clear())
        self.assertEqual(self.transparent(bare, rs, True, True)[0], False)
        self.assertEqual(self.transparent(bare, rs[:1], True, True), (False, "failed"))
        self.assertEqual(self.transparent(bare, rs, False, True), (True, "not_checked"))
        forged = self.edit(rs[1], lambda p: p.__setitem__(3, p[3][:-1] + bytes([p[3][-1] ^ 1])))
        self.assertEqual(self.transparent(cose, [rs[0], forged], True, True), (False, "failed"))
        self.assertEqual(self.transparent(cose, rs[:0], True, True), (False, "failed"))

    def test_transparent_statement_with_one_layer(self):
        cose, rs = self.ts(True, False)
        self.assertEqual(len(rs), 1)
        self.assertEqual(self.transparent(cose, rs, True), (True, "partial"))
        cose, rs = self.ts(False, True)
        self.assertEqual(self.transparent(cose, rs, False, True), (True, "partial"))
        cose, rs = self.ts(False, False)
        self.assertEqual(self.transparent(cose, rs), (True, "none"))
        self.assertEqual(self.transparent(cose, rs, False, True), (False, "failed"))

    def test_scitt_command_line(self):
        f = {n: os.path.join(self.d, n) for n in ("st", "signed", "led", "ts")}
        with open(f["st"], "wb") as h:
            h.write(b"{}")
        self.assertEqual(run(SC.main, "sign", f["st"], "--cty", self.CTY, "--iss", "i", "--sub", "s", "--key", self.ed, "--pq-key", self.pq,
                             "--out", f["signed"])[0], 0)
        self.assertEqual(run(SC.main, "register", f["signed"], "--ledger", f["led"], "--issuer-pubkey", self.ed_pk, "--issuer-pq-pubkey", self.pq2_pk,
                             "--ts-key", self.ed2, "--ts-iss", "t", "--out", f["ts"])[0], 2)
        self.assertFalse(os.path.exists(f["led"]))
        code, _, err = run(SC.main, "register", f["signed"], "--ledger", f["led"], "--issuer-pubkey", self.ed_pk, "--issuer-pq-pubkey", self.pq_pk,
                           "--ts-key", self.ed2, "--ts-pq-key", self.pq2, "--ts-pq-kms", "alias/x", "--ts-iss", "t", "--out", f["ts"])
        self.assertEqual((code, os.path.exists(f["led"])), (2, False), err)   # two keys for one signature
        self.assertEqual(run(SC.main, "register", f["signed"], "--ledger", f["led"], "--issuer-pubkey", self.ed_pk, "--issuer-pq-pubkey", self.pq_pk,
                             "--ts-key", self.ed2, "--ts-pq-key", self.pq2, "--ts-iss", "t", "--out", f["ts"])[0], 0)
        base = ("verify", f["ts"], "--issuer-pubkey", self.ed_pk, "--ts-pubkey", self.ed2_pk)
        code, doc, err = run(SC.main, *base)
        self.assertEqual((code, doc["pq_outcome"], err.startswith("warning: post-quantum")), (0, "not_checked", True))
        self.assertEqual(run(SC.main, *base, "--strict-pq")[0], 3)
        self.assertEqual(run(SC.main, *base, "--strict-pq", "--issuer-pq-pubkey", self.pq_pk, "--ts-pq-pubkey", self.pq2_pk)[0], 0)
        self.assertEqual(run(SC.main, *base, "--issuer-pq-pubkey", "AAAA")[0], 2)

    # ── cryptovalid_receipt ──
    def test_tree_head(self):
        leaves = R.M.leaves_from_ledger(self.plain)
        be = signer.FilePQBackend(self.pq)
        def v(h, pq=None):
            r = R.verify_sth(h, self.ed_pk, pq)
            return r["ok"], r["pq_outcome"]
        old, new = R.signed_tree_head(leaves, self.ed), R.signed_tree_head(leaves, self.ed, be)
        self.assertEqual((old["kind"], new["kind"]), ("cryptovalid_sth/1", "cryptovalid_sth/2"))
        self.assertEqual((v(old), v(old, self.pq_pk)), ((True, "none"), (False, "failed")))
        self.assertEqual((v(new), v(new, self.pq_pk), v(new, self.pq2_pk)), ((True, "not_checked"), (True, "protected"), (False, "failed")))
        for n in (1, 2, 3):
            for off in itertools.combinations(("log_pq_pubkey_b64", "signature_pq_hex", "signature_hex"), n):
                self.assertFalse(v({k: x for k, x in new.items() if k not in off})[0], off)
        down = dict({k: x for k, x in new.items() if "pq" not in k}, kind="cryptovalid_sth/1")
        self.assertFalse(v(down)[0])                                     # the Ed25519 signature is over the kind and the key
        flip = dict(new, signature_pq_hex=("0" if new["signature_pq_hex"][0] != "0" else "1") + new["signature_pq_hex"][1:])
        self.assertEqual(v(flip), (False, "failed"))
        for bad in (None, 1, "", new["signature_pq_hex"].upper(), new["signature_pq_hex"][:-2]):
            self.assertEqual(v(dict(new, signature_pq_hex=bad)), (False, "failed"))
        with self.assertRaises(ValueError):
            v(new, "AAAA")

    def test_receipts_json_and_cose(self):
        be = signer.FilePQBackend(self.pq)
        leaf = R.M.leaves_from_ledger(self.plain)[1]
        rc = R.inclusion_receipt(self.plain, 1, self.ed, pq_backend=be)
        def v(pq):
            r = R.verify_receipt(rc, self.ed_pk, leaf, trusted_pq_pubkey_b64=pq)
            return r["ok"], r["pq_outcome"]
        self.assertEqual((v(None), v(self.pq_pk), v(self.pq2_pk)), ((True, "not_checked"), (True, "protected"), (False, "failed")))
        ed, pq = R.to_cose(rc, self.ed, be), R.to_cose_pq(rc, be)
        lh = R.M.leaf_hash(leaf).hex()
        def c(x, pin, key=None):
            r = R.verify_cose(x, key or self.ed_pk, lh, trusted_pq_pubkey_b64=pin)
            return r["ok"], r["pq_outcome"]
        self.assertEqual((c(ed, None), c(ed, self.pq_pk)), ((True, "not_checked"), (False, "failed")))
        self.assertEqual((c(pq, None), c(pq, self.pq_pk), c(pq, self.pq2_pk)), ((False, "not_checked"), (True, "protected"), (False, "failed")))
        self.assertEqual(c(R.to_cose(rc, self.ed), None), (True, "none"))
        self.assertEqual(c(self.edit(pq, lambda p: p.__setitem__(3, bytes(3309))), self.pq_pk), (False, "failed"))
        # consistency: the detached root
        led = os.path.join(self.d, "grow.jsonl")
        ing = I.Ingestor(self.d, prefix="g", batch_size=1, fsync=False)
        ing.append({"a": 1}); led = ing._seg_path(0); old = R.signed_tree_head(R.M.leaves_from_ledger(led), self.ed)
        ing.append({"a": 2}); ing.append({"a": 3}); ing.close(seal=False)
        cr = R.consistency_receipt(old, led, self.ed, be)
        x = R.verify_cose(R.to_cose_pq(cr, be), None, trusted_root_1_hex=old["root_sha256"], trusted_pq_pubkey_b64=self.pq_pk)
        self.assertEqual((x["ok"], x["pq_outcome"], x["root_2"]), (True, "protected", cr["root_2"]))

    def test_receipt_command_line(self):
        f = {n: os.path.join(self.d, n) for n in ("r", "e", "c", "cpq")}
        self.assertEqual(run(R.main, "inclusion", self.plain, "0", self.ed, "--cose-pq", f["cpq"])[0], 2)
        code, doc, _ = run(R.main, "inclusion", self.plain, "0", self.ed, "--pq-key", self.pq, "--cose", f["c"], "--cose-pq", f["cpq"])
        self.assertEqual(code, 0)
        write(f["r"], doc)
        with open(self.plain, encoding="utf-8") as h:
            write(f["e"], json.loads(h.readline()))
        base = ("verify", f["r"], self.ed_pk, "--entry-json", f["e"])
        self.assertEqual(run(R.main, *base)[0], 0)
        self.assertEqual(run(R.main, *base, "--strict-pq")[0], 3)
        self.assertEqual(run(R.main, *base, "--strict-pq", "--trusted-pq-pubkey", self.pq_pk)[0], 0)
        self.assertEqual(run(R.main, *base, "--trusted-pq-pubkey", self.pq2_pk)[0], 1)
        self.assertEqual(run(R.main, *base, "--trusted-pq-pubkey", "AAAA")[0], 2)
        with open(f["cpq"], "rb") as h:
            r = R.verify_cose(h.read(), None, doc["leaf_sha256"], trusted_pq_pubkey_b64=self.pq_pk)
        self.assertEqual((r["ok"], r["pq_outcome"]), (True, "protected"))

    def test_monitor(self):
        import cryptovalid_monitor as MO
        st = os.path.join(self.d, "state.json")
        self.assertEqual(run(MO.main, self.plain, st, "--pq-key", self.pq)[0], 2)
        self.assertEqual(run(MO.main, self.plain, st, "--keyfile", self.ed, "--pq-key", self.pq)[0], 0)
        self.assertEqual(read(st)["sth"]["kind"], "cryptovalid_sth/2")
        audit = (self.plain, st, "--trusted-pubkey", self.ed_pk, "--trusted-pq-pubkey")
        self.assertEqual(run(MO.main, *audit, self.pq_pk)[0], 0)
        code, doc, _ = run(MO.main, *audit, self.pq2_pk)
        self.assertEqual((code, "pq_signer_mismatch" in doc["alerts"][0]), (2, True))

    # ── JWS and ACTA ──
    def test_jws(self):
        e = {"idx": 0, "data": {"a": 1}}
        self.assertEqual(J.sign_entry(e, self.ed).count("."), 2)
        good = J.sign_entry(e, self.ed, pq_backend=signer.FilePQBackend(self.pq))
        def v(doc, pq=None):
            r = J.verify(doc if isinstance(doc, str) else json.dumps(doc), self.ed_pk, pq)
            return r["ok"], r["pq_outcome"]
        self.assertEqual((v(good), v(good, self.pq_pk), v(good, self.pq2_pk)), ((True, "not_checked"), (True, "protected"), (False, "failed")))
        self.assertEqual(J.verify(good, self.ed_pk)["record"], e)
        d = json.loads(good); a, b = d["signatures"]
        header = json.loads(J._b64u_dec(b["protected"]))
        self.assertEqual((header["alg"], header["kid"]), ("ML-DSA-65", J.pq_kid(self.pq_pk)))
        self.assertEqual(v(dict(d, signatures=[b, a]), self.pq_pk), (True, "protected"))      # the order says nothing
        off = dict(d, signatures=[a])
        compact = f"{a['protected']}.{d['payload']}.{a['signature']}"
        for x in (off, compact):                                                          # the EdDSA header still names the key
            self.assertEqual((v(x), v(x, self.pq_pk)), ((True, "not_checked"), (False, "failed")))
        self.assertFalse(v(dict(d, signatures=[b]), self.pq_pk)[0])
        self.assertFalse(v(dict(d, signatures=[]))[0])
        other = json.loads(J.sign_entry({"idx": 1}, self.ed, pq_backend=signer.FilePQBackend(self.pq)))
        self.assertEqual(v(dict(d, signatures=[a, other["signatures"][1]]), self.pq_pk), (False, "failed"))
        self.assertEqual(v(dict(d, signatures=[a, a]))[0], False)
        self.assertEqual(v(dict(d, signatures=[dict(a, header={}), b]))[0], False)
        self.assertEqual(v(good[:-1] + ',"payload":"e30"}')[0], False)
        r = J.verify(json.dumps(dict(d, extra=1)), self.ed_pk, self.pq_pk)                 # RFC 7515 7.2.1: ignored, and named here
        self.assertEqual((r["ok"], r["ignored"]), (True, ["extra"]))
        f = os.path.join(self.d, "j")
        with open(f, "w", encoding="utf-8", newline="") as h:
            h.write(good)
        for args, code in (((), 0), (("--strict-pq",), 3), (("--strict-pq", "--trusted-pq-pubkey", self.pq_pk), 0),
                           (("--trusted-pq-pubkey", self.pq2_pk), 1), (("--trusted-pq-pubkey", "AAAA"), 2)):
            self.assertEqual(run(J.main, "verify", f, self.ed_pk, *args)[0], code, args)

    def test_acta(self):
        import cryptovalid_acta as A
        out = os.path.join(self.d, "r.json")
        code, doc, err = run(A.main, "sign", "--pq-key", self.pq, "--tool", "t", "--decision", "allow", "--out", out)
        self.assertEqual(code, 0, (doc, err))
        kid, rec = J.pq_kid(self.pq_pk), read(out)
        self.assertEqual((doc["kid"], rec["payload"]["issuer_id"], rec["signature"]["alg"]), (kid, kid, "ML-DSA-65"))
        self.assertEqual(A.verify_receipt(rec, {kid: self.pq_pk})["outcome"], "valid")
        self.assertEqual(A.verify_receipt(rec, {kid: self.pq2_pk})["outcome"], "invalid")
        rec["payload"]["decision"] = "deny"
        self.assertEqual(A.verify_receipt(rec, {kid: self.pq_pk})["outcome"], "invalid")
        self.assertEqual(run(A.main, "sign", "--tool", "t", "--decision", "allow", "--out", out)[0], 2)
        with self.assertRaisesRegex(ValueError, "issuer_id"):
            A.sign_receipt_pq({"issuer_id": "x"}, signer.FilePQBackend(self.pq))


@NEEDS_PQ
class TestSurvivorsOfTheMutants(Keys):
    """the refusals that a changed operator left unseen (2026-12-29)"""
    statement, edit, CTY = TestCoseAndJose.statement, TestCoseAndJose.edit, TestCoseAndJose.CTY

    def test_where_ml_dsa_cannot_be_checked_the_outcome_says_it(self):
        be = signer.FilePQBackend(self.pq)
        jws = J.sign_entry({"idx": 0}, self.ed, pq_backend=be)
        st, sth = self.statement(), R.signed_tree_head(R.M.leaves_from_ledger(self.plain), self.ed, be)
        ing = I.Ingestor(self.d, prefix="g", batch_size=1, fsync=False, backend=_Ed(self.ed), pq_backend=be)
        ing.append({"a": 1}); ing.close()
        checks = {"jws": lambda: J.verify(jws, self.ed_pk, self.pq_pk),
                  "statement": lambda: SC.verify_signed_statement(st, self.ed_pk, issuer_pq_pubkey_b64=self.pq_pk),
                  "tree head": lambda: R.verify_sth(sth, self.ed_pk, self.pq_pk),
                  "archive": lambda: I.verify_archive(self.d, prefix="g", expected_pubkey_hex=self.ed_pk, expected_pq_pubkey_b64=self.pq_pk)}
        for name, check in checks.items():
            r = check()
            self.assertEqual((r["ok"], r["pq_outcome"]), (True, "protected"), (name, r))
            with unittest.mock.patch.object(signer, "pq_problem", return_value="pq_unverifiable"):
                r = check()
            self.assertEqual((r["ok"], r["pq_outcome"]), (False, "not_checked"), (name, r))

    def test_jws_forms(self):
        d = json.loads(J.sign_entry({"idx": 0}, self.ed, pq_backend=signer.FilePQBackend(self.pq)))
        a, b = d["signatures"]
        def why(doc, pq=self.pq_pk):
            r = J.verify(doc if isinstance(doc, str) else json.dumps(doc), self.ed_pk, pq)
            self.assertEqual((r["ok"], r["pq_outcome"]), (False, "failed" if pq else "none"), doc)
            return r["why"].split(":")[0]
        def head(raw):
            return dict(a, protected=J._b64u(raw))
        for doc in (dict(d, payload=1), {"signatures": [a, b]}, {"payload": d["payload"]}, dict(d, signatures={}), dict(d, signatures=[1]),
                    dict(d, signatures=[dict(a, protected=1), b]), dict(d, signatures=[dict(a, signature=None), b])):
            self.assertEqual((why(doc), why(doc, None)), ("jws_json_malformed",) * 2)
        for raw, reason in ((b'{"alg":"EdDSA","alg":"EdDSA"}', "header_duplicate_key"), (b'[1]', "header_not_an_object"),
                            (b'{"alg":"EdDSA","crit":[]}', "crit_malformed"), (b'{"alg":"EdDSA","crit":["b","b"]}', "crit_malformed"),
                            (b'{"alg":"EdDSA","crit":{"b":1}}', "crit_malformed"), (b'{"alg":"EdDSA","crit":[1]}', "crit_malformed"),
                            (b'{"alg":"EdDSA","crit":["zz"]}', "crit_unsupported")):
            self.assertEqual((why(dict(d, signatures=[head(raw), b])), why(dict(d, signatures=[head(raw), b]), None)), (reason,) * 2)
            r = J.verify(f"{J._b64u(raw)}.{d['payload']}.{a['signature']}", self.ed_pk)
            self.assertEqual((r["ok"], r["why"].split(":")[0]), (False, reason))

    def test_the_declaration_of_a_statement_is_a_thumbprint(self):
        for bad in ("x" * 32, b"x" * 31, 1, None):
            def fn(p):
                h = R.cbor_decode(p[0]); h[SC.L_PQ_KID] = bad; p[0] = R.cbor_encode(h)
            why, outcome = SC._check_countersignature(b"", {SC.L_PQ_KID: bad}, {}, b"", b"", None)
            self.assertEqual((why.split(":")[0], outcome), ("pq_layer_malformed", "failed"))
            self.assertFalse(SC.verify_signed_statement(self.edit(self.statement(), fn), self.ed_pk)["ok"])

    def test_a_countersignature_with_a_critical_label(self):
        def crit(p):
            sp = R.cbor_decode(p[1][11][0]); sp[2] = [99]; p[1][11][0] = R.cbor_encode(sp)
        r = SC.verify_signed_statement(self.edit(self.statement(), crit), self.ed_pk)
        self.assertEqual((r["ok"], r["pq_outcome"], r["why"].split(":")[0]), (False, "failed", "pq_layer_malformed"))

    def test_a_receipt_refused_before_its_tree_head(self):
        for pin, outcome in ((None, "none"), (self.pq_pk, "failed")):
            r = R.verify_receipt({"kind": "x"}, self.ed_pk, b"", trusted_pq_pubkey_b64=pin)
            self.assertEqual((r["ok"], r["pq_outcome"]), (False, outcome))

    def test_the_bytes_that_are_signed(self):
        """written from SPEC §36 rules 2 and 6, not from the code: signer and verifier share the function that makes them"""
        for form, head in (("1.1", b""), ("1.2", b"cryptovalid-pack-manifest/2:"), ("1.3", b"cryptovalid-pack-manifest/3:")):
            self.assertEqual(EP.manifest_signed_message("cryptovalid-evidence-pack/" + form, "ab"), head + b"ab")
        sth = R.signed_tree_head(R.M.leaves_from_ledger(self.plain), self.ed, signer.FilePQBackend(self.pq))
        body = {k: v for k, v in sth.items() if k not in ("signature_hex", "signature_pq_hex", "log_pubkey_hex")}
        self.assertEqual(body["log_pq_pubkey_b64"], self.pq_pk)
        from cryptography.hazmat.primitives.asymmetric import mldsa
        mldsa.MLDSA65PublicKey.from_public_bytes(base64.b64decode(self.pq_pk)).verify(
            bytes.fromhex(sth["signature_pq_hex"]), json.dumps(body, sort_keys=True, separators=(",", ":")).encode())

    def test_an_ed25519_jws_has_no_layer_and_the_kid_is_read(self):
        be = signer.FilePQBackend(self.pq)
        self.assertEqual(J.verify(J.sign_entry({"idx": 0}, self.ed), self.ed_pk)["pq_outcome"], "none")
        d = json.loads(J.sign_entry({"idx": 0}, self.ed, pq_backend=be)); a, b = d["signatures"]
        h = json.loads(J._b64u_dec(b["protected"])); h["kid"] = J.pq_kid(self.pq2_pk)
        p = J._b64u(json.dumps(h).encode())
        other = {"protected": p, "signature": J._b64u(be.sign(f"{p}.{d['payload']}".encode()))}
        r = J.verify(json.dumps(dict(d, signatures=[a, other])), self.ed_pk, self.pq_pk)
        self.assertEqual((r["ok"], r["why"]), (False, "ML-DSA-65 signature: pq_signer_mismatch"))
        ed_only = J.sign_entry({"idx": 0}, self.ed).split(".")        # its header names no ML-DSA key; the second signature does
        r = J.verify(json.dumps(dict(d, signatures=[{"protected": ed_only[0], "signature": ed_only[2]}, b])), self.ed_pk, self.pq_pk)
        self.assertEqual((r["ok"], r["pq_outcome"]), (True, "protected"))

    def test_the_tip_layer(self):
        for doc in ({"signature_pq_hex": ""}, {"log_pq_pubkey_b64": None}):      # half a layer is carried, not absent
            self.assertEqual(V._tip_pq_layer(doc, {"ok": True}, False), "not_checked")
            self.assertEqual(V._tip_pq_layer(doc, {"error": "post-quantum: pq_unverifiable"}, True), "not_checked")
            self.assertEqual(V._tip_pq_layer(doc, {"error": "post-quantum: bad"}, True), "failed")
            self.assertEqual(V._tip_pq_layer(doc, {"error": "stale"}, True), "not_checked")
        self.assertEqual((V._tip_pq_layer({}, None, False), V._tip_pq_layer({}, None, True)), (None, "failed"))

    def test_an_entry_refused_before_its_ml_dsa_check(self):
        with open(self.hybrid, encoding="utf-8") as f:
            rows = [json.loads(x) for x in f]
        for off in ("signature_pq", "signer_pq"):
            es = [{k: v for k, v in e.items() if k not in (off, "signature")} for e in rows]
            r = signer.verify_ledger_signatures(es, self.ed_pk)
            self.assertEqual((r["ok"], r["pq_outcome"]), (False, "not_checked"), (off, r["pq_status"]))

    def test_a_pack_that_promises_a_layer_its_ledger_has_not(self):
        p = os.path.join(self.d, "p")
        EP.build_pack([self.edonly], p)
        m = read(os.path.join(p, "MANIFEST.json"))
        self.assertIsNot(m["ledgers"][0].get("pq_protected"), True)
        self.assertEqual(EP.verify_pack(p)["pq_outcome"], "none")
        m["ledgers"][0]["pq_protected"] = True
        TestPack13.redigest(self, m)
        write(os.path.join(p, "MANIFEST.json"), m)
        r = EP.verify_pack(p)
        self.assertEqual((r["valid"], r["pq_outcome"]), (False, "failed"), r)
        with unittest.mock.patch.object(signer, "verify_ledger_signatures", side_effect=RuntimeError("no cryptography")):
            self.assertEqual(EP.verify_pack(p)["pq_outcome"], "not_checked")

    def test_the_auditor_takes_the_head_the_writer_published(self):
        import cryptovalid_monitor as MO
        writer, mine = os.path.join(self.d, "w.json"), os.path.join(self.d, "a.json")
        self.assertEqual(run(MO.main, self.plain, writer, "--keyfile", self.ed, "--pq-key", self.pq)[0], 0)
        audit = (self.plain, mine, "--trusted-pubkey", self.ed_pk, "--trusted-pq-pubkey", self.pq_pk, "--sth-file")
        code, doc, _ = run(MO.main, *audit, writer)
        self.assertNotIn("baseline_non_avanzata", doc)
        self.assertEqual((code, read(mine)["sth"]["signature_pq_hex"]), (0, read(writer)["sth"]["signature_pq_hex"]))
        for field in ("tree_size", "root_sha256"):                    # signed by the writer, of another tree
            sth = R.signed_tree_head(R.M.leaves_from_ledger(self.plain)[:1], self.ed, signer.FilePQBackend(self.pq))
            other = os.path.join(self.d, "o.json"); write(other, sth)
            code, doc, _ = run(MO.main, self.plain, os.path.join(self.d, field), *audit[2:], other)
            self.assertIn("baseline_non_avanzata", doc)

    def test_what_is_not_a_receipt_and_a_composite_layer_without_ml_dsa(self):
        r = R.verify_cose(b"x", self.ed_pk, "00" * 32)
        self.assertEqual((r["ok"], r["pq_outcome"]), (False, "none"))
        with open(self.edonly, encoding="utf-8") as f:
            rows = [json.loads(x) for x in f]
        for why, outcome in (("composite_unverifiable", "not_checked"), ("composite_bad", "failed")):
            with unittest.mock.patch.object(signer, "_composite_problem", return_value=why):
                r = signer.verify_ledger_signatures(rows, self.ed_pk, expected_composite_pubkey_b64=base64.b64encode(bytes(2049)).decode())
            self.assertEqual((r["ok"], r["pq_outcome"]), (False, outcome), r["composite_failures"])

    def test_a_receipt_of_another_vds(self):
        cose, rs = TestCoseAndJose.ts(self, False, False)
        def vds(p):
            h = R.cbor_decode(p[0]); h[SC.L_VDS] = 9; p[0] = R.cbor_encode(h)
        r = SC.verify_transparent_statement(SC.transparent_statement(cose, [self.edit(rs[0], vds)]), self.ed_pk, self.ed2_pk)
        self.assertEqual((r["ok"], r["receipts"][0]["why"]), (False, "unsupported alg/vds"))

    def test_a_cose_receipt_of_another_log_or_order(self):
        rc = R.inclusion_receipt(self.plain, 1, self.ed)
        good, lh = R.to_cose(rc, self.ed), R.M.leaf_hash(R.M.leaves_from_ledger(self.plain)[1]).hex()
        self.assertTrue(R.verify_cose(good, self.ed_pk, lh)["ok"])
        for cose, key, why in ((good, self.ed2_pk, "kid differs"), (good, None, "kid differs"),
                               (self.edit(good, lambda p: p.__setitem__(3, bytes([1]) + bytes(63))), self.ed_pk, "signature invalid")):
            r = R.verify_cose(cose, key, lh)
            self.assertEqual((r["ok"], r["why"][:len(why)]), (False, why))
        def vds(p):
            h = R.cbor_decode(p[0]); h[R.LABEL_VDS] = 9; p[0] = R.cbor_encode(h)
        self.assertEqual(R.verify_cose(self.edit(good, vds), self.ed_pk, lh)["why"], "unsupported alg/vds")


@NEEDS_PQ
@unittest.skipUnless(shutil.which("go"), "needs go")
class TestGoTip(Keys):
    """SPEC §36 rule 8: `cvappend -pq-tipkey` signs the tip with the file `signer.py keygen --pq` writes"""

    def test_tip_written_by_go(self):
        exe = os.path.join(self.d, "cvappend.exe")
        b = subprocess.run(["go", "build", "-o", exe, "./cmd/cvappend"], cwd=os.path.join(HERE, "verifiers", "go"), capture_output=True,
                           text=True, encoding="utf-8")
        self.assertEqual(b.returncode, 0, b.stderr[-400:])
        led = os.path.join(self.d, "l.jsonl")
        r = subprocess.run([exe, "-tipkey", self.ed, "-pq-tipkey", self.pq, led], input='{"a": 1}', capture_output=True, text=True, encoding="utf-8")
        if "pq_unsupported" in r.stderr:   # a Go before 1.27: refused by name, nothing appended
            self.assertEqual((r.returncode, os.path.exists(led)), (2, False))
            return
        self.assertEqual(r.returncode, 0, r.stderr)
        for pin, code, outcome in ((self.pq_pk, 0, "protected"), (self.pq2_pk, 1, "failed")):
            got = run(V.main, led, "--trusted-pubkey", self.ed_pk, "--trusted-pq-pubkey", pin)
            self.assertEqual((got[0], got[1]["pq_outcome"]), (code, outcome))


if __name__ == "__main__":
    unittest.main()

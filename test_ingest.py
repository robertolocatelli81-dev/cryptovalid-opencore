#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""Ingestion tests — every bench carries a NEGATIVE control (tamper -> FAIL).
Throughput is MEASURED and printed; the assertion is only a conservative floor."""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
from test_platforms_20261124 import cnf_path  # noqa: E402
import cryptovalid_ingest as ing  # noqa: E402
import cryptovalid_merkle as merkle  # noqa: E402
import verifier  # noqa: E402

try:   # the library itself: `import signer` succeeds without it (signer imports cryptography lazily), so it is no proxy
    import cryptography  # noqa: F401
    import signer
    _HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    _HAVE_CRYPTO = False
if os.environ.get("CV_REQUIRE_CRYPTO") == "1" and not _HAVE_CRYPTO:   # the job with cryptography must not pass on skips
    raise SystemExit("CV_REQUIRE_CRYPTO=1 but `cryptography` is missing: the cases that need it would be skipped")
NEEDS_CRYPTO = unittest.skipUnless(_HAVE_CRYPTO, "needs `cryptography` (the `sign` extra)")


class TestIngestBasic(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_segments_pass_stdlib_verifier_and_sth_matches(self):
        w = ing.Ingestor(self.d, batch_size=64)
        for i in range(1000):
            w.append({"event": "log", "i": i})
        sth = w.seal()
        w.close(seal=False)
        seg = os.path.join(self.d, sth["segment"])
        self.assertEqual(verifier.verify_ledger(seg)["verdict"], "PASS")
        self.assertEqual(sth["tree_size"], 1000)
        self.assertEqual(merkle.mth(merkle.leaves_from_ledger(seg)).hex(),
                         sth["root_sha256"])
        r = ing.verify_archive(self.d)
        self.assertTrue(r["ok"])
        self.assertEqual(r["segments_verified"], 1)

    def test_rotation_and_sth_chain(self):
        w = ing.Ingestor(self.d, batch_size=32, rotate_entries=100)
        for i in range(250):
            w.append({"i": i})
        w.close()                                   # sigilla anche il parziale (50)
        r = ing.verify_archive(self.d)
        self.assertTrue(r["ok"])
        self.assertEqual(r["segments_verified"], 3)
        self.assertEqual(r["unsealed_segments"], 1)  # il nuovo segmento vuoto corrente
        # controllo negativo 1: manomissione di UNA entry in un segmento sigillato
        seg0 = os.path.join(self.d, "ledger-000000.jsonl")
        rows = open(seg0, encoding="utf-8").read().splitlines()
        rows[3] = rows[3].replace('"i": 3', '"i": 999').replace('"i":3', '"i":999')
        open(seg0, "w", encoding="utf-8", newline="").write("\n".join(rows) + "\n")
        r2 = ing.verify_archive(self.d)
        self.assertFalse(r2["ok"])
        self.assertIn("hash_chain_fail", [f["reason"] for f in r2["failures"]])

    def test_unreadable_sth_or_head_is_a_named_failure(self):
        # audit V1 #6 (30/09/2026): a HEAD or STH that is not JSON / not an object raised a traceback
        import shutil
        w = ing.Ingestor(self.d, batch_size=32, rotate_entries=50)
        for i in range(120):
            w.append({"i": i})
        w.close(seal=False)
        self.assertTrue(ing.verify_archive(self.d)["ok"])           # control: the intact archive passes
        for target, reason in (("ledger.head.json", "head_unreadable"), ("ledger-000000.jsonl.sth.json", "sth_unreadable")):
            for raw in (b"{x", b"[]", b"null", b"\xff"):
                d = tempfile.mkdtemp()
                shutil.rmtree(d)
                shutil.copytree(self.d, d)
                open(os.path.join(d, target), "wb").write(raw)
                r = ing.verify_archive(d)
                self.assertFalse(r["ok"], (target, raw))
                self.assertTrue(any(f["reason"].startswith(reason) for f in r["failures"]), (target, raw))
                if target == "ledger.head.json":   # the HEAD exists: "no_head_manifest" would be false (NEMESIS IN4)
                    self.assertFalse(any(w.startswith("no_head_manifest") for w in r.get("warnings", [])), raw)

    def test_tail_segment_removal_detected_by_head(self):
        # il buco trovato dalla review avversariale: senza HEAD la coda era invisibile
        w = ing.Ingestor(self.d, batch_size=32, rotate_entries=50)
        for i in range(200):
            w.append({"i": i})
        w.close(seal=False)                        # 4 segmenti sigillati + head
        os.remove(os.path.join(self.d, "ledger-000003.jsonl"))
        os.remove(os.path.join(self.d, "ledger-000003.jsonl.sth.json"))
        r = ing.verify_archive(self.d)
        self.assertFalse(r["ok"])
        self.assertIn("head_count_mismatch", [f["reason"] for f in r["failures"]])

    def test_unsigned_archive_ok_but_loud_warnings(self):
        w = ing.Ingestor(self.d, batch_size=32)
        for i in range(10):
            w.append({"i": i})
        w.close()
        r = ing.verify_archive(self.d)
        self.assertTrue(r["ok"])                   # integrità sì…
        self.assertEqual(r["signed_segments"], 0)  # …ma paternità NO, e lo dice
        self.assertTrue(any("unsigned_archive" in x for x in r["warnings"]))
        self.assertTrue(any("head_unsigned" in x for x in r["warnings"]))

    def test_blank_line_mid_file_does_not_truncate_valid_data(self):
        w = ing.Ingestor(self.d, batch_size=5)
        for i in range(10):
            w.append({"i": i})
        w.close(seal=False)
        seg = os.path.join(self.d, "ledger-000000.jsonl")
        rows = open(seg, encoding="utf-8").read().splitlines()
        rows.insert(5, "")                         # riga vuota in mezzo (verifier la salta)
        open(seg, "w", encoding="utf-8", newline="").write("\n".join(rows) + "\n")
        w2 = ing.Ingestor(self.d, batch_size=5)    # non deve troncare né rifiutare
        self.assertEqual(w2.recovered_bytes, 0)
        w2.append({"resumed": True})
        w2.close()
        self.assertTrue(ing.verify_archive(self.d)["ok"])

    def test_sth_chain_break_detected_on_segment_removal(self):
        w = ing.Ingestor(self.d, batch_size=32, rotate_entries=50)
        for i in range(150):
            w.append({"i": i})
        w.close(seal=False)
        # rimuovo in blocco il segmento di mezzo (file + sidecar): la catena STH deve rompersi
        os.remove(os.path.join(self.d, "ledger-000001.jsonl"))
        os.remove(os.path.join(self.d, "ledger-000001.jsonl.sth.json"))
        r = ing.verify_archive(self.d)
        self.assertFalse(r["ok"])
        self.assertIn("sth_chain_break", [f["reason"] for f in r["failures"]])

    def test_inclusion_proof_against_sealed_sth(self):
        w = ing.Ingestor(self.d, batch_size=64)
        for i in range(777):
            w.append({"i": i})
        sth = w.seal(); w.close(seal=False)
        leaves = merkle.leaves_from_ledger(os.path.join(self.d, sth["segment"]))
        proof = merkle.inclusion_proof(123, leaves)
        self.assertTrue(merkle.verify_inclusion(
            123, 777, leaves[123], proof, bytes.fromhex(sth["root_sha256"])))
        self.assertFalse(merkle.verify_inclusion(          # controllo negativo
            124, 777, leaves[123], proof, bytes.fromhex(sth["root_sha256"])))


class TestCrashRecovery(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_torn_tail_truncated_and_resumed(self):
        w = ing.Ingestor(self.d, batch_size=10)
        for i in range(20):
            w.append({"i": i})
        w.close(seal=False)
        seg = os.path.join(self.d, "ledger-000000.jsonl")
        with open(seg, "ab") as f:                 # crash simulato: riga strappata
            f.write(b'{"idx": 20, "ts": "2026-08-16T')
        w2 = ing.Ingestor(self.d, batch_size=10)
        self.assertGreater(w2.recovered_bytes, 0)
        for i in range(5):
            w2.append({"resumed": i})
        w2.close()
        r = ing.verify_archive(self.d)
        self.assertTrue(r["ok"])                    # 25 entry, catena integra
        rows = [json.loads(x) for x in open(seg, encoding="utf-8")]
        self.assertEqual(len(rows), 25)
        self.assertEqual([e["idx"] for e in rows], list(range(25)))

    def test_tampered_history_refuses_resume(self):
        w = ing.Ingestor(self.d, batch_size=5)
        for i in range(10):
            w.append({"i": i})
        w.close(seal=False)
        seg = os.path.join(self.d, "ledger-000000.jsonl")
        rows = open(seg, encoding="utf-8").read().splitlines()
        rows[4] = rows[4].replace('"i":4', '"i":666').replace('"i": 4', '"i": 666')
        open(seg, "w", encoding="utf-8", newline="").write("\n".join(rows) + "\n")
        with self.assertRaises(ValueError):         # fail-closed: non riprende su storia manomessa
            ing.Ingestor(self.d, batch_size=5)


    def test_resume_leaves_out_the_attestation_fields_of_spec_3(self):
        # 12/10/2026 (0.20.2): the resume check left out self_hash/signature/signer only, so a segment whose entries carry
        # signature_pq/signer_pq (hybrid, SPEC §3 since 0.12.0) or tsa_token (outside the hash since 0.20.2) was refused as
        # tampered, while the six verifiers PASS it. Measured on the 0.20.1 code: both refused.
        def segment_with(extra, tamper):
            d = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, d, True)
            w = ing.Ingestor(d, batch_size=5)
            for i in range(3):
                w.append({"i": i})
            w.close(seal=False)
            seg = os.path.join(d, "ledger-000000.jsonl")
            rows = [json.loads(x) for x in open(seg, encoding="utf-8")]
            rows[1].update(extra)
            if tamper:
                rows[1]["data"] = {"i": 666}
            open(seg, "w", encoding="utf-8", newline="").write("".join(json.dumps(r) + "\n" for r in rows))
            return d
        for extra in ({"signature_pq": "x", "signer_pq": "y"}, {"tsa_token": "AAAA"},
                      {"signature_composite": "x"}, {"signer_composite": "y"}):      # SPEC v0.18 §34
            d = segment_with(extra, tamper=False)
            w2 = ing.Ingestor(d, batch_size=5)       # resumes
            w2.append({"i": 3}); w2.close()
            self.assertTrue(ing.verify_archive(d)["ok"], extra)
            with self.assertRaises(ValueError):      # positive control: the content tampered next to the field
                ing.Ingestor(segment_with(extra, tamper=True), batch_size=5)


@NEEDS_CRYPTO
@unittest.skipUnless(_HAVE_CRYPTO, "requires 'cryptography'")
class TestSignedSth(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        from cryptovalid_kms import FileKeyBackend
        self.key = os.path.join(self.d, "signer.key")
        self.pub = signer.keygen(self.key)["public_key_hex"]
        self.be = FileKeyBackend(self.key)

    def test_signed_sth_verifies_and_tamper_fails(self):
        w = ing.Ingestor(self.d, batch_size=16, backend=self.be)
        for i in range(64):
            w.append({"i": i})
        sth = w.seal(); w.close(seal=False)
        self.assertEqual(sth["signer"], self.pub)
        self.assertTrue(ing.verify_archive(self.d, expected_pubkey_hex=self.pub)["ok"])
        # controllo negativo 1: pubblica attesa sbagliata
        r = ing.verify_archive(self.d, expected_pubkey_hex="00" * 32)
        self.assertFalse(r["ok"])
        # controllo negativo 2: firma manomessa nel sidecar
        sc = os.path.join(self.d, sth["segment"] + ".sth.json")
        doc = json.load(open(sc, encoding="utf-8"))
        # flip the first hex NIBBLE to a DIFFERENT digit: "A"+sig[1:] was a no-op whenever sig started
        # with "a" (hex is case-insensitive) -> the tamper vanished 1/16 of the runs (found 2026-09-13,
        # 1 failure in 10 full runs of the suite)
        first = doc["signature"][0].lower()
        doc["signature"] = ("0" if first != "0" else "1") + doc["signature"][1:]
        json.dump(doc, open(sc, "w", encoding="utf-8", newline=""))
        r2 = ing.verify_archive(self.d, expected_pubkey_hex=self.pub)
        self.assertFalse(r2["ok"])
        self.assertIn("sth_signature_invalid", [f["reason"] for f in r2["failures"]])

    def test_forged_tail_extension_detected_with_pinned_key(self):
        # attaccante: appende un segmento sigillato con la SUA chiave e riscrive
        # l'HEAD a modo suo — con la pubblica pinnata deve fallire
        w = ing.Ingestor(self.d, batch_size=16, backend=self.be)
        for i in range(100):
            w.append({"i": i})
        w.close()                                   # archivio genuino, head firmato
        atk_key = os.path.join(self.d, "attacker.key")
        signer.keygen(atk_key)
        from cryptovalid_kms import FileKeyBackend
        atk = ing.Ingestor(self.d, batch_size=16, backend=FileKeyBackend(atk_key))
        atk.append({"forged": True})
        atk.close()                                 # coda forgiata + head riscritto
        r = ing.verify_archive(self.d, expected_pubkey_hex=self.pub)
        self.assertFalse(r["ok"])
        reasons = [f["reason"] for f in r["failures"]]
        self.assertTrue(any(x in reasons for x in
                            ("sth_signer_mismatch", "head_signer_mismatch")))

    def test_key_rotation_trusted_set(self):
        # rotazione (es. file→HSM): la storia firmata dalla chiave VECCHIA resta
        # valida se e SOLO se quella chiave è nel set fidato passato alla verifica
        w = ing.Ingestor(self.d, batch_size=16, backend=self.be)
        for i in range(40):
            w.append({"i": i})
        w.close()                                    # segmento firmato dalla chiave A
        from cryptovalid_kms import FileKeyBackend
        new_key = os.path.join(self.d, "new.key")
        new_pub = signer.keygen(new_key)["public_key_hex"]
        w2 = ing.Ingestor(self.d, batch_size=16, backend=FileKeyBackend(new_key))
        w2.append({"rotated": True})
        w2.close()                                   # coda firmata dalla chiave B
        ok = ing.verify_archive(self.d, expected_pubkey_hex=[new_pub, self.pub])
        self.assertTrue(ok["ok"])
        self.assertEqual(sorted(ok["signers"]), sorted({self.pub, new_pub}))
        # negativo: set con la SOLA chiave nuova → storia orfana, DEVE fallire
        r = ing.verify_archive(self.d, expected_pubkey_hex=new_pub)
        self.assertFalse(r["ok"])
        self.assertIn("sth_signer_mismatch", [f["reason"] for f in r["failures"]])

    def test_signed_head_verified_and_reported(self):
        w = ing.Ingestor(self.d, batch_size=16, backend=self.be)
        for i in range(30):
            w.append({"i": i})
        w.close()
        r = ing.verify_archive(self.d, expected_pubkey_hex=self.pub)
        self.assertTrue(r["ok"])
        self.assertTrue(r["head_present"] and r["head_signed"])
        self.assertEqual(r["signers"], [self.pub])
        self.assertFalse(any("unsigned" in x for x in r["warnings"]))


import subprocess
_OPENSSL = shutil.which("openssl")


@unittest.skipUnless(_OPENSSL, "openssl absent: no local TSA, and no token counts without openssl (SPEC §11)")
class TestAutoAnchorTSA(unittest.TestCase):
    """Aggancio automatico TSA nel seal. Since v0.6 of the spec (2026-11-13) the injected TSA is a local openssl TSA that
    answers real TimeStampResp/TSTInfo tokens (`_fake_tsa_ok`): until then it returned a CMS blob signed with a throwaway
    key whose content was "FAKE-TSTINFO" + the digest's OCTET STRING, and the tests below counted that blob as a
    timestamp, which was the defect (SPEC §6, v0.6). A token counts only against the pinned TSA certificate
    (`tsa_certs=[cls.tsa_crt]`). Il protocollo RFC 3161 vero è coperto da test_tsa.py e dal live gated sotto."""

    @classmethod
    def setUpClass(cls):
        import hashlib
        cls.cms_dir = d = tempfile.mkdtemp()
        # EC P-256 (non Ed25519: openssl cms -sign non lo supporta, "no default digest")
        subprocess.run([_OPENSSL, "req", "-x509", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-keyout", f"{d}/k.pem", "-out", f"{d}/c.pem",
                        "-days", "1", "-subj", "/CN=FakeTestTSA"],
                       check=True, capture_output=True)
        with open(f"{d}/tsa.cnf", "w", encoding="utf-8", newline="") as f:
            f.write("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=local test TSA\n[ext]\n"
                    "extendedKeyUsage=critical,timeStamping\n[tsa]\ndefault_tsa=t1\n[t1]\n"
                    f"serial={cnf_path(d)}/serial\nsigner_cert={cnf_path(d)}/tsa.crt\nsigner_key={cnf_path(d)}/tsa.key\nsigner_digest=sha256\n"
                    "default_policy=1.2.3.4.1\ndigests=sha256\ness_cert_id_alg=sha256\n")
        with open(f"{d}/serial", "w", encoding="utf-8", newline="") as f:
            f.write("01\n")
        subprocess.run([_OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-keyout", f"{d}/tsa.key", "-out", f"{d}/tsa.crt", "-days", "2", "-config", f"{d}/tsa.cnf",
                        "-extensions", "ext"], check=True, capture_output=True)
        cls.tsa_crt = f"{d}/tsa.crt"
        import base64
        with open(cls.tsa_crt, encoding="utf-8") as f:
            der = base64.b64decode("".join(ln for ln in f.read().splitlines() if "-----" not in ln))
        cls.tsa_sha256 = hashlib.sha256(der).hexdigest()
        cls._lock = threading.Lock()

    def setUp(self):
        self.d = tempfile.mkdtemp()

    @classmethod
    def _sign_cms(cls, content: bytes) -> bytes:
        """CMS SignedData REALE (firma valida, cert usa-e-getta) sul contenuto dato.
        Senza openssl: blob nudo (il verify accetta su digest-binding con warning)."""
        if not _OPENSSL:
            return b"\x30\x10" + content
        with tempfile.NamedTemporaryFile(dir=cls.cms_dir, suffix=".bin", delete=False) as f:
            f.write(content); cp = f.name
        tok = cp + ".der"
        subprocess.run([_OPENSSL, "cms", "-sign", "-in", cp, "-binary", "-nodetach",
                        "-outform", "DER", "-inkey", f"{cls.cms_dir}/k.pem",
                        "-signer", f"{cls.cms_dir}/c.pem", "-out", tok],
                       check=True, capture_output=True)
        with open(tok, "rb") as f:
            return f.read()

    @classmethod
    def _fake_tsa_ok(cls, digest, url, timeout=30):
        # a real RFC 3161 token over `digest` from the local openssl TSA (a TSTInfo, its messageImprint = digest)
        with cls._lock, tempfile.TemporaryDirectory(dir=cls.cms_dir) as t:
            subprocess.run([_OPENSSL, "ts", "-query", "-digest", digest.hex(), "-sha256", "-cert", "-out", f"{t}/q.tsq"],
                           check=True, capture_output=True)
            subprocess.run([_OPENSSL, "ts", "-reply", "-config", f"{cls.cms_dir}/tsa.cnf", "-queryfile", f"{t}/q.tsq",
                            "-out", f"{t}/t.der", "-token_out"], check=True, capture_output=True)
            with open(f"{t}/t.der", "rb") as f:
                return True, f.read(), b""

    @classmethod
    def _fake_tsa_qualified(cls, digest, url, timeout=30):
        """SPEC v0.10 §11: the same token with the qualified statement of Regulation (EU) 2025/1929 (re-signed by openssl)"""
        import cryptovalid_tsa as T
        from test_tsa_qualified_statement_20261117 import resign_with_extensions, statement_ext
        ok, tok, raw = cls._fake_tsa_ok(digest, url, timeout)
        with cls._lock, tempfile.TemporaryDirectory(dir=cls.cms_dir) as t:
            resp = resign_with_extensions(tok, [statement_ext()], f"{cls.cms_dir}/tsa.crt", f"{cls.cms_dir}/tsa.key",
                                          f"{cls.cms_dir}/tsa.crt", t)
        return ok, T._token_of(resp), raw

    @classmethod
    def _forged_tsa(cls, digest, url, timeout=30):
        # the blob of the measurement of 2026-11-13: a CMS signed with a throwaway key, content = 04 20 || digest
        return True, cls._sign_cms(b"\x04\x20" + digest), b""

    def test_seal_writes_token_and_verify_counts_it(self):
        w = ing.Ingestor(self.d, batch_size=16, tsa_url="http://fake.tsa")
        w._request_timestamp = self._fake_tsa_ok
        for i in range(40):
            w.append({"i": i})
        sth = w.seal(); w.close(seal=False)
        seg = os.path.join(self.d, sth["segment"])
        self.assertTrue(os.path.exists(seg + ".sth.tsr"))
        meta = json.load(open(seg + ".sth.tsr.json", encoding="utf-8"))
        self.assertTrue(meta["granted"] and meta["digest_bound"])
        self.assertEqual(meta["token_status"], "signature_only")      # the seal pins nothing
        self.assertRegex(meta["gen_time"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(meta["sth_canonical_sha256"], ing._sth_canonical_hash(sth))
        r = ing.verify_archive(self.d, tsa_certs=[self.tsa_crt])
        self.assertTrue(r["ok"])
        self.assertEqual(r["timestamped_segments"], 1)
        self.assertEqual(r["tsa_tokens"][0]["status"], "verified")
        self.assertEqual(r["tsa_tokens"][0]["gen_time"], meta["gen_time"])
        self.assertFalse(any("no_rfc3161_anchor" in x or "tsa_" in x for x in r["warnings"]), r["warnings"])
        # SPEC §11: without a pinned TSA the same token is signature_only — reported, not counted
        r = ing.verify_archive(self.d)
        self.assertTrue(r["ok"])
        self.assertEqual(r["timestamped_segments"], 0)
        self.assertTrue(any(x.startswith("tsa_chain_not_established: 1 token(s): signature valid with the certificate "
                                         "contained in the token, chain not established") for x in r["warnings"]), r["warnings"])
        self.assertTrue(any("no_rfc3161_anchor" in x for x in r["warnings"]))
        # pinned to another certificate: refused
        r = ing.verify_archive(self.d, tsa_certs=[f"{self.cms_dir}/c.pem"])
        self.assertFalse(r["ok"])
        self.assertEqual([f["reason"] for f in r["failures"]], ["tsa_token_not_issued_by_pinned_tsa"])

    def test_forged_cms_blob_carrying_the_digest_is_not_a_timestamp(self):
        # measured 2026-11-13 on 0.22.0: ok True, timestamped_segments 1, no warning (the defect); SPEC §11: refused
        w = ing.Ingestor(self.d, batch_size=16, tsa_url="http://fake.tsa")
        w._request_timestamp = self._forged_tsa
        for i in range(10):
            w.append({"i": i})
        sth = w.seal(); w.close(seal=False)
        meta = json.load(open(os.path.join(self.d, sth["segment"] + ".sth.tsr.json"), encoding="utf-8"))
        self.assertFalse(meta["digest_bound"])
        for pins in (None, [self.tsa_crt], [f"{self.cms_dir}/c.pem"]):
            r = ing.verify_archive(self.d, tsa_certs=pins)
            self.assertFalse(r["ok"], pins)
            self.assertEqual(r["timestamped_segments"], 0)
            self.assertEqual([f["reason"] for f in r["failures"]], ["tsa_token_cms_invalid"])
            self.assertIn("malformed", r["failures"][0]["detail"])

    def test_token_not_bound_to_digest_fails_verify(self):
        w = ing.Ingestor(self.d, batch_size=16, tsa_url="http://fake.tsa")
        # a real token, valid signature, for ANOTHER digest -> deve cadere sul binding (until 0.22.0 this was a CMS blob
        # whose content was "NO-DIGEST-HERE", which SPEC §11 refuses earlier, as not a token)
        w._request_timestamp = lambda d, u, timeout=30: self._fake_tsa_ok(b"\x11" * 32, u)
        for i in range(10):
            w.append({"i": i})
        w.seal(); w.close(seal=False)
        r = ing.verify_archive(self.d)
        self.assertFalse(r["ok"])                   # controllo negativo: token scollegato
        self.assertIn("tsa_token_digest_mismatch", [f["reason"] for f in r["failures"]])

    @unittest.skipUnless(_OPENSSL, "needs openssl for CMS check")
    def test_forged_blob_with_digest_fails_cms_check(self):
        # il buco della review: blob NON-CMS che contiene il digest passava come 'timestamped'
        w = ing.Ingestor(self.d, batch_size=16, tsa_url="http://fake.tsa")
        w._request_timestamp = lambda d, u, timeout=30: (
            True, b"\x30\x10NOT-A-TIMESTAMP" + b"\x04\x20" + d + b"TAIL", b"")
        for i in range(10):
            w.append({"i": i})
        w.seal(); w.close(seal=False)
        r = ing.verify_archive(self.d)
        self.assertFalse(r["ok"])
        self.assertIn("tsa_token_cms_invalid", [f["reason"] for f in r["failures"]])

    @unittest.skipUnless(_OPENSSL, "needs openssl for CMS check")
    def test_truncated_token_fails_closed(self):
        w = ing.Ingestor(self.d, batch_size=16, tsa_url="http://fake.tsa")
        w._request_timestamp = self._fake_tsa_ok
        for i in range(10):
            w.append({"i": i})
        sth = w.seal(); w.close(seal=False)
        tsr = os.path.join(self.d, sth["segment"] + ".sth.tsr")
        with open(tsr, "r+b") as f:                 # corruzione: tronco a metà
            f.truncate(os.path.getsize(tsr) // 2)
        r = ing.verify_archive(self.d)
        self.assertFalse(r["ok"])
        self.assertTrue(any(f["reason"].startswith("tsa_token_") for f in r["failures"]))

    def test_lotl_unavailable_is_a_warning_not_a_traceback(self):
        # 0.20.2: the LOTL is parsed as a trusted list, so a page that is not one raises ValueError (a network error raised
        # already): verify_archive --lotl reports it and leaves eidas_qualified_segments unknown (None)
        import cryptovalid_lotl as lotl
        orig = lotl._get
        w = ing.Ingestor(self.d, batch_size=16, tsa_url="http://fake.tsa")
        w._request_timestamp = self._fake_tsa_ok
        for i in range(10):
            w.append({"i": i})
        w.seal(); w.close(seal=False)
        cache = ing._default_lotl_cache(["ZZ"])
        if os.path.exists(cache):
            os.unlink(cache)
        try:
            for get in (lambda url, timeout=45: b"<html>maintenance</html>",
                        lambda url, timeout=45: (_ for _ in ()).throw(OSError("unreachable"))):
                lotl._get = get
                r = ing.verify_archive(self.d, lotl_check=True, lotl_member_states=["ZZ"])
                self.assertIsNone(r["eidas_qualified_segments"])
                self.assertTrue(any(x.startswith("lotl_unavailable: ") for x in r["warnings"]), r["warnings"])
                self.assertFalse(any(x.startswith("tsa_not_qualified") for x in r["warnings"]))
        finally:
            lotl._get = orig
            if os.path.exists(cache):
                os.unlink(cache)

    def test_lotl_cache_never_colocated_with_archive(self):
        # il buco ALTA della review: cache LOTL nella dir dell'archivio = avvelenabile
        import cryptovalid_lotl as lotl
        seen = {}
        orig = lotl.load_qualified_status   # 0.21.0: the callers load the status with its history errors

        def spy(ms, cache_path=None, **kw):
            seen["cache_path"] = cache_path
            return set(), [], {}

        lotl.load_qualified_status = spy
        try:
            w = ing.Ingestor(self.d, batch_size=16, tsa_url="http://fake.tsa")
            w._request_timestamp = self._fake_tsa_ok
            for i in range(10):
                w.append({"i": i})
            w.seal(); w.close(seal=False)
            r = ing.verify_archive(self.d, lotl_check=True, lotl_member_states=["ES"])
        finally:
            lotl.load_qualified_status = orig
        self.assertIn("cache_path", seen)
        self.assertFalse(os.path.abspath(seen["cache_path"]).startswith(
            os.path.abspath(self.d)), "cache LOTL dentro l'archivio: avvelenabile")
        # e con zero impronte il verdetto resta onesto: nessun qualified, warning presente
        self.assertEqual(r["eidas_qualified_segments"], 0)
        self.assertTrue(any("tsa_not_qualified" in x for x in r["warnings"]))

    def test_lotl_history_error_is_indeterminate_not_unqualified(self):
        # 0.21.0, ETSI TS 119 615 PRO-4.3.4-03A: a token from a QTST service whose history is an error is named apart
        import cryptovalid_lotl as lotl
        orig_s = lotl.load_qualified_status
        lotl.load_qualified_status = lambda ms, cache_path=None, **kw: (set(), [], {self.tsa_sha256: "history_duplicate_start https://tl"})
        try:
            w = ing.Ingestor(self.d, batch_size=16, tsa_url="http://fake.tsa")
            w._request_timestamp = self._fake_tsa_ok
            for i in range(10):
                w.append({"i": i})
            w.seal(); w.close(seal=False)
            r = ing.verify_archive(self.d, lotl_check=True, lotl_member_states=["ES"])
        finally:
            lotl.load_qualified_status = orig_s
        self.assertEqual(r["eidas_qualified_segments"], 0)
        self.assertTrue(any(x.startswith("tsa_qualification_indeterminate: 1 ") and "history_duplicate_start" in x
                            for x in r["warnings"]), r["warnings"])
        self.assertFalse(any(x.startswith("tsa_not_qualified") for x in r["warnings"]), r["warnings"])

    def test_lotl_counts_a_token_through_its_signer_only(self):
        # SPEC §11 (v0.6): the trusted list anchors the certificate that SIGNED the token; until 0.22.0 any certificate the
        # token carried was looked up (a blob signed with any key carrying a QTST certificate was "qualified")
        import cryptovalid_lotl as lotl
        orig = lotl.load_qualified_status
        w = ing.Ingestor(self.d, batch_size=16, tsa_url="http://fake.tsa")
        w._request_timestamp = self._fake_tsa_qualified   # SPEC v0.10 §11: a qualified token carries the qualified statement
        for i in range(10):
            w.append({"i": i})
        w.seal(); w.close(seal=False)
        try:
            lotl.load_qualified_status = lambda ms, cache_path=None, **kw: ({self.tsa_sha256}, [], {})
            r = ing.verify_archive(self.d, lotl_check=True, lotl_member_states=["ES"])
            self.assertEqual((r["ok"], r["eidas_qualified_segments"], r["timestamped_segments"]), (True, 1, 1))
            self.assertFalse(any(x.startswith(("tsa_", "no_rfc3161")) for x in r["warnings"]), r["warnings"])
            lotl.load_qualified_status = lambda ms, cache_path=None, **kw: ({"cd" * 32}, [], {})   # control: not the signer
            r = ing.verify_archive(self.d, lotl_check=True, lotl_member_states=["ES"])
            self.assertEqual((r["eidas_qualified_segments"], r["timestamped_segments"]), (0, 0))
            self.assertTrue(any(x.startswith("tsa_not_qualified: 1 ") for x in r["warnings"]), r["warnings"])
            d2 = tempfile.mkdtemp()   # SPEC v0.10 §11: the signer listed, the token without the qualified statement
            self.addCleanup(shutil.rmtree, d2, ignore_errors=True)
            w = ing.Ingestor(d2, batch_size=16, tsa_url="http://fake.tsa")
            w._request_timestamp = self._fake_tsa_ok
            for i in range(10):
                w.append({"i": i})
            w.seal(); w.close(seal=False)
            lotl.load_qualified_status = lambda ms, cache_path=None, **kw: ({self.tsa_sha256}, [], {})
            r = ing.verify_archive(d2, lotl_check=True, lotl_member_states=["ES"])
            self.assertEqual((r["eidas_qualified_segments"], r["timestamped_segments"]), (0, 0))
            self.assertTrue(any(x.startswith("tsa_qualified_statement_missing: 1 ") for x in r["warnings"]), r["warnings"])
            self.assertFalse(any(x.startswith("tsa_not_qualified") for x in r["warnings"]), r["warnings"])
        finally:
            lotl.load_qualified_status = orig

    def test_tsa_failure_never_blocks_ingestion(self):
        def boom(digest, url, timeout=30):
            raise OSError("TSA irraggiungibile")
        w = ing.Ingestor(self.d, batch_size=16, tsa_url="http://down.tsa")
        w._request_timestamp = boom
        for i in range(10):
            w.append({"i": i})
        sth = w.seal()                              # NON deve sollevare
        w.close(seal=False)
        self.assertIsNotNone(sth)
        self.assertIn("TSA irraggiungibile", w.last_anchor_error)
        seg = os.path.join(self.d, sth["segment"])
        self.assertFalse(os.path.exists(seg + ".sth.tsr"))
        meta = json.load(open(seg + ".sth.tsr.json", encoding="utf-8"))
        self.assertIn("error", meta)                # l'onestà sta nel receipt
        r = ing.verify_archive(self.d)
        self.assertTrue(r["ok"])                    # integrità intatta…
        self.assertTrue(any("no_rfc3161_anchor" in x for x in r["warnings"]))  # …ma lo dice

    def test_rotation_anchors_every_segment(self):
        w = ing.Ingestor(self.d, batch_size=8, rotate_entries=20, tsa_url="http://fake.tsa")
        w._request_timestamp = self._fake_tsa_ok
        for i in range(60):
            w.append({"i": i})
        w.close(seal=False)                         # 3 segmenti pieni già sigillati
        r = ing.verify_archive(self.d, tsa_certs=[self.tsa_crt])
        self.assertTrue(r["ok"])
        self.assertEqual(r["timestamped_segments"], 3)

    def test_slow_tsa_does_not_block_concurrent_appends(self):
        # regressione trovata in auto-audit: l'ancora girava sotto il lock (anche via
        # RLock rientrante dalla rotazione dentro append) → TSA lenta = stallo.
        # Discriminante DETERMINISTICO (la review ha mostrato che una soglia larga
        # non distingue): cronometro un append MENTRE l'ancora è bloccata su un Event.
        anchor_started, anchor_release = threading.Event(), threading.Event()

        def blocking_tsa(digest, url, timeout=30):
            anchor_started.set()
            anchor_release.wait(5)                  # l'ancora resta "in volo"
            return self._fake_tsa_ok(digest, url)

        w = ing.Ingestor(self.d, batch_size=4, rotate_entries=8, tsa_url="http://slow.tsa")
        w._request_timestamp = blocking_tsa
        filler = threading.Thread(target=lambda: [w.append({"i": i}) for i in range(8)])
        filler.start()                              # l'8° append innesca seal+ancora
        try:
            self.assertTrue(anchor_started.wait(5), "l'ancora non è mai partita")
            t0 = time.perf_counter()
            w.append({"concurrent": True})          # DEVE passare mentre l'ancora è bloccata
            dt = time.perf_counter() - t0
            self.assertLess(dt, 0.5, f"append bloccato {dt:.2f}s: l'ancora tiene il lock")
        finally:
            anchor_release.set()
            filler.join()
        w.close()
        r = ing.verify_archive(self.d, tsa_certs=[self.tsa_crt])
        self.assertTrue(r["ok"])
        self.assertGreaterEqual(r["timestamped_segments"], 1)

    @unittest.skipUnless(os.environ.get("CRYPTOVALID_LIVE_TSA"),
                         "set CRYPTOVALID_LIVE_TSA=1 for live QTSP anchor test")
    def test_live_izenpe_qualified_anchor(self):
        w = ing.Ingestor(self.d, batch_size=16, tsa_url="http://tsa.izenpe.com",
                         lotl_check=True, lotl_member_states=["ES"])
        for i in range(20):
            w.append({"i": i})
        sth = w.seal(); w.close(seal=False)
        meta = json.load(open(os.path.join(self.d, sth["segment"] + ".sth.tsr.json"), encoding="utf-8"))
        self.assertTrue(meta["granted"] and meta["digest_bound"])
        self.assertTrue(meta["eidas_qualified"])    # validato 2026-08-16: Izenpe in TL ES
        r = ing.verify_archive(self.d, lotl_check=True, lotl_member_states=["ES"])
        self.assertTrue(r["ok"])
        self.assertEqual(r["eidas_qualified_segments"], 1)


class TestConcurrencyAndThroughput(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_concurrent_appends_keep_chain_intact(self):
        w = ing.Ingestor(self.d, batch_size=64)
        n_threads, per = 4, 500

        def worker(t):
            for i in range(per):
                w.append({"t": t, "i": i})

        ths = [threading.Thread(target=worker, args=(t,)) for t in range(n_threads)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        sth = w.seal(); w.close(seal=False)
        self.assertEqual(sth["tree_size"], n_threads * per)
        self.assertEqual(verifier.verify_ledger(
            os.path.join(self.d, sth["segment"]))["verdict"], "PASS")

    def test_throughput_measured_with_floor(self):
        n = 20_000
        w = ing.Ingestor(self.d, batch_size=256, rotate_entries=n + 1)
        t0 = time.perf_counter()
        for i in range(n):
            w.append({"event": "bench", "i": i})
        w.close()
        dt = time.perf_counter() - t0
        eps = int(n / dt)
        print(f"\n[bench onesto] {n} eventi in {dt:.2f}s = {eps} ev/s "
              f"(batch=256, fsync per batch, QUESTA macchina)")
        self.assertTrue(ing.verify_archive(self.d)["ok"])   # veloce ≠ rotto
        self.assertGreater(eps, 1000, "floor conservativo: sotto 1000 ev/s c'è un problema reale")


@NEEDS_CRYPTO
class TestIngestSignedTip(unittest.TestCase):
    """The production writer maintains the signed chain tip (council 15/09/2026): after every flush the active
    segment's `<segment>.tip.json` matches the file; the snapshot verifier sees a truncated tail; the tip is
    correct after batching, resume and rotation."""
    def setUp(self):
        self.d = tempfile.mkdtemp()
        try:
            import signer
        except Exception:  # noqa: BLE001
            self.skipTest("cryptography assente")
        self.k = os.path.join(self.d, "log.key"); self.pk = signer.keygen(self.k)["public_key_hex"]

    def test_tip_follows_every_flush_resume_and_rotation(self):
        w = ing.Ingestor(self.d, batch_size=8, rotate_entries=50, tip_keyfile=self.k, fsync=False)
        for i in range(37):
            w.append({"i": i})
        w.flush()
        seg = w._seg_path(w._seq)
        r = verifier.verify_ledger(seg, trusted_pubkey_hex=self.pk, require_tip=True)
        self.assertEqual(r["verdict"], "PASS", r.get("parse_errors")); self.assertEqual(r["tip"]["entries"], 37)
        with open(seg, encoding="utf-8") as f:
            first_id = json.loads(f.readline())["self_hash"]
        self.assertEqual(r["tip"]["ledger_id"], first_id)
        w.close(seal=False)
        # resume: the new writer continues the chain AND the tip
        w = ing.Ingestor(self.d, batch_size=8, rotate_entries=50, tip_keyfile=self.k, fsync=False)
        for i in range(37, 45):
            w.append({"i": i})
        w.flush()
        r = verifier.verify_ledger(seg, trusted_pubkey_hex=self.pk, require_tip=True)
        self.assertEqual(r["verdict"], "PASS", r.get("parse_errors")); self.assertEqual(r["tip"]["entries"], 45)
        # a truncated tail is now VISIBLE to the snapshot verifier (positive control: bare verifier passes)
        lines = open(seg, "rb").read().split(b"\n")
        open(seg, "wb").write(b"\n".join(lines[:-3]) + b"\n")
        os.rename(seg + ".tip.json", seg + ".tip.keep")
        self.assertEqual(verifier.verify_ledger(seg)["verdict"], "PASS")          # bare chain: blind
        os.rename(seg + ".tip.keep", seg + ".tip.json")
        r = verifier.verify_ledger(seg, trusted_pubkey_hex=self.pk)
        self.assertEqual(r["verdict"], "FAIL"); self.assertIn("tail_truncated", r["parse_errors"][0]["error"])
        # rotation: the next segment gets its own tip with its own identity
        w.close(seal=False)
        open(seg, "wb").write(b"\n".join(lines))
        w = ing.Ingestor(self.d, batch_size=8, rotate_entries=50, tip_keyfile=self.k, fsync=False)
        for i in range(45, 60):
            w.append({"i": i})
        w.flush(); w.close(seal=False)
        seg2 = w._seg_path(w._seq)
        self.assertNotEqual(seg2, seg)
        r2 = verifier.verify_ledger(seg2, trusted_pubkey_hex=self.pk, require_tip=True)
        self.assertEqual(r2["verdict"], "PASS", r2.get("parse_errors"))
        self.assertNotEqual(r2["tip"]["ledger_id"], first_id)
        self.assertTrue(ing.verify_archive(self.d)["ok"])


class TestCloseOnError(unittest.TestCase):
    """close() closes the segment handle even when seal() raises (0.17.1); before, a signing backend that failed inside
    close() left the handle open with no call left to close it."""
    def test_close_closes_handle_when_seal_raises(self):
        class FailingBackend:
            def sign(self, data): raise RuntimeError("signing backend unavailable")
            def public_key_hex(self): return "00" * 32
        with tempfile.TemporaryDirectory() as d:
            w = ing.Ingestor(d, backend=FailingBackend(), fsync=False)
            w.append({"event": "x"})
            fh = w._fh
            with self.assertRaises(RuntimeError):
                w.close()
            self.assertTrue(fh.closed)


class TestResumeReadsIdxAsTheVerifierDoes(unittest.TestCase):
    """the verifier refuses an idx that is a boolean or a float (FAIL); resuming compared it with !=, so `true` or
    `1.0` passed as 1 and the writer appended to a chain the verifier rejects"""

    def test_true_or_one_point_zero_is_not_one(self):
        import verifier as V
        for bad in ("true", "1.0"):
            with tempfile.TemporaryDirectory() as d:
                w = ing.Ingestor(d, fsync=False)
                for i in range(3):
                    w.append({"i": i})
                w.close(seal=False)
                seg = sorted(x for x in os.listdir(d) if x.endswith(".jsonl"))[0]
                p = os.path.join(d, seg)
                with open(p, "rb") as f:
                    lines = f.read().splitlines(keepends=True)
                e = json.loads(lines[1])
                e["idx"] = json.loads(bad)
                body = {k: v for k, v in e.items() if k != "self_hash"}
                e["self_hash"] = hashlib.sha256(ing._canonical(body)).hexdigest()
                lines[1] = (json.dumps(e) + "\n").encode()
                e2 = json.loads(lines[2]); e2["prev_hash"] = e["self_hash"]   # noqa: E702
                body = {k: v for k, v in e2.items() if k != "self_hash"}
                e2["self_hash"] = hashlib.sha256(ing._canonical(body)).hexdigest()
                lines[2] = (json.dumps(e2) + "\n").encode()
                with open(p, "wb") as f:
                    f.write(b"".join(lines))
                self.assertEqual(V.verify_ledger(p)["verdict"], "FAIL", bad)   # control: the verifier refuses it
                with self.assertRaises(ValueError, msg=bad):
                    ing.Ingestor(d, fsync=False)


class TestConstructorFailureClosesTheSegment(unittest.TestCase):
    """an Ingestor whose construction fails after it opened its segment does not leave the segment open (on Windows
    the open handle kept the directory from being removed: CI of f1e95d5, when the directory fsync failed there)"""

    def test_a_failure_after_the_open_closes_the_handle(self):
        from unittest import mock
        opened = []
        real_open = open

        def tracking_open(*a, **k):
            f = real_open(*a, **k)
            opened.append(f)
            return f
        with tempfile.TemporaryDirectory() as d:
            with mock.patch("builtins.open", tracking_open), \
                    mock.patch.object(ing, "_fsync_dir", side_effect=PermissionError(13, "Permission denied")):
                with self.assertRaises(PermissionError):
                    ing.Ingestor(d, fsync=False)
            segs = [f for f in opened if str(getattr(f, "name", "")).endswith(".jsonl")]
            self.assertTrue(segs)   # control: the segment was opened before the failure
            self.assertTrue(all(f.closed for f in segs))


if __name__ == "__main__":
    unittest.main(verbosity=2)

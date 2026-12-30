#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""evidence_pack._rfc3161_stamp() records anchored: True ONLY for a granted RFC 3161 token whose imprint is the requested digest
(2026-10-03: any HTTP body — an error page, a rejection, a token for another digest — was recorded as anchored: True).
A local TSA built with openssl answers over a local HTTP server; nothing leaves the machine."""
import base64
import hashlib
import http.server
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_platforms_20261124 import cnf_path  # noqa: E402
import evidence_pack as _M  # noqa: E402

EXE = shutil.which("openssl")
CNF = """[ tsa ]
default_tsa = t1
[ t1 ]
serial = {d}/serial
crypto_device = builtin
signer_cert = {d}/tsa.crt
certs = {d}/ca.crt
signer_key = {d}/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256
accuracy = secs:1
ordering = yes
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
[ v3_tsa ]
extendedKeyUsage = critical,timeStamping
basicConstraints = CA:FALSE
"""


def _read(path):
    with open(path, "rb") as f:
        return f.read()


def _run(*a):
    subprocess.run(list(a), check=True, capture_output=True)


def _len(n):
    return bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else bytes([0x82]) + n.to_bytes(2, "big")


@unittest.skipUnless(EXE, "openssl absent: the local TSA cannot be built, so stamp() is not measured")
class TestStampOnlyGrantedTokenForThisDigest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = d = tempfile.mkdtemp(prefix="tsa_")
        with open(os.path.join(d, "tsa.cnf"), "w", encoding="utf-8", newline="") as f:
            f.write(CNF.format(d=cnf_path(d)))
        with open(os.path.join(d, "serial"), "w", encoding="utf-8", newline="") as f:
            f.write("01\n")
        j = lambda n: os.path.join(d, n)  # noqa: E731
        _run(EXE, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", j("ca.key"),
             "-out", j("ca.crt"), "-subj", "/CN=test-ca", "-days", "2")
        _run(EXE, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", j("tsa.key"),
             "-out", j("tsa.csr"), "-subj", "/CN=test-tsa")
        _run(EXE, "x509", "-req", "-in", j("tsa.csr"), "-CA", j("ca.crt"), "-CAkey", j("ca.key"), "-CAcreateserial",
             "-out", j("tsa.crt"), "-days", "2", "-extfile", j("tsa.cnf"), "-extensions", "v3_tsa")
        with open(j("chain.pem"), "w", encoding="utf-8", newline="") as f:
            f.write((_read(j("ca.crt")) + _read(j("tsa.crt"))).decode("ascii"))
        cls.mode = "honest"

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                q = self.rfile.read(int(self.headers["Content-Length"]))
                body = cls._answer(q)
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}/"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        shutil.rmtree(cls.d, ignore_errors=True)

    @classmethod
    def _reply(cls, query_bytes):
        q, r = os.path.join(cls.d, "q.tsq"), os.path.join(cls.d, "r.tsr")
        with open(q, "wb") as f:
            f.write(query_bytes)
        _run(EXE, "ts", "-reply", "-queryfile", q, "-config", os.path.join(cls.d, "tsa.cnf"), "-section", "t1", "-out", r)
        return _read(r)

    @classmethod
    def _query(cls, digest_hex, *extra):
        q = os.path.join(cls.d, "other.tsq")
        _run(EXE, "ts", "-query", "-digest", digest_hex, "-sha256", "-cert", *extra, "-out", q)
        return _read(q)

    @classmethod
    def _answer(cls, q):
        if cls.mode == "honest":
            return cls._reply(q)
        if cls.mode == "other-digest":                       # a genuine granted token, for ANOTHER digest
            return cls._reply(cls._query(hashlib.sha256(b"other").hexdigest()))
        if cls.mode == "rejection":                          # policy the TSA does not serve -> status rejection
            return cls._reply(cls._query(hashlib.sha256(b"x").hexdigest(), "-tspolicy", "1.9.9.9"))
        if cls.mode == "rejection-carrying-a-token":        # hostile: status rejection, a valid token for THIS digest inside
            r = cls._reply(q)
            i = r.find(b"\x02\x01\x00")                      # the first INTEGER 0 is the PKIStatus (granted)
            return r[:i] + b"\x02\x01\x02" + r[i + 3:]
        if cls.mode.startswith("rejection-text-mimicking-granted"):   # hostile, 0.30.0: a REJECTION (status 2) whose
            # statusString imitates openssl's lines for THIS digest; openssl prints the TSA's free text as it is
            d = bytes.fromhex(q[q.find(b"\x04\x20") + 2:][:32].hex())
            nl = {"": "\n", "-crlf": "\r\n", "-cr": "\r"}[cls.mode[len("rejection-text-mimicking-granted"):]]
            rows = "".join("    %04x - %s-%s   ................%s" % (o, " ".join("%02x" % x for x in d[o:o + 8]),
                           " ".join("%02x" % x for x in d[o + 8:o + 16]), nl) for o in (0, 16))
            text = ("x" + nl + "Status: Granted." + nl + nl + "TST info:" + nl + "Message data:" + nl + rows).encode()
            free = b"\x0c" + bytes([len(text)]) + text if len(text) < 128 else b"\x0c\x81" + bytes([len(text)]) + text
            info = b"\x02\x01\x02" + b"\x30" + _len(len(free)) + free
            body = b"\x30" + _len(len(info)) + info
            return b"\x30" + _len(len(body)) + body
        if cls.mode == "granted-with-modifications":        # PKIStatus 1 (RFC 3161 §2.4.2): a token is present and valid
            r = cls._reply(q)
            i = r.find(b"\x02\x01\x00")
            return r[:i] + b"\x02\x01\x01" + r[i + 3:]
        if cls.mode == "tampered-signature":                # the genuine token for this digest, last signature byte flipped
            r = cls._reply(q)
            return r[:-1] + bytes([r[-1] ^ 0x01])
        return b"<html><body>503 Service Unavailable</body></html>"

    def _stamp(self, mode):
        type(self).mode = mode
        return _M._rfc3161_stamp(hashlib.sha256(b"x").hexdigest(), self.url)

    def test_granted_token_for_this_digest_is_anchored_and_verifies(self):   # positive control
        for mode in ("honest", "granted-with-modifications"):                 # status 0 and status 1 both carry a token
            with self.subTest(mode=mode):
                r = self._stamp(mode)
                self.assertIs(r["anchored"], True)
                self.assertTrue(r["tsr_b64"])
                v = _M._verify_rfc3161(r["tsr_b64"], hashlib.sha256(b"x").hexdigest())
                self.assertIs(v["verified"], True, v)
                self.assertIs(v["granted"], True, v)
                self.assertIs(v["imprint_ok"], True, v)

    def test_anything_else_is_not_anchored(self):
        # a token with a broken CMS signature is NOT refused here: proving the signature needs the TSA's trust anchor,
        # which is the verifier's job (stated limit, 2026-10-03)
        for mode in ("other-digest", "rejection", "html", "rejection-carrying-a-token", "rejection-text-mimicking-granted",
                     "rejection-text-mimicking-granted-crlf", "rejection-text-mimicking-granted-cr"):
            with self.subTest(mode=mode):
                r = self._stamp(mode)
                self.assertIs(r["anchored"], False, r)
                self.assertNotIn("tsr_b64", r)
                if mode.startswith("rejection-text-mimicking-granted"):   # what verify_pack puts in the receipt (0.30.0)
                    x = hashlib.sha256(b"x").hexdigest()
                    v = _M._verify_rfc3161(base64.b64encode(self._answer(self._query(x))).decode(), x)
                    self.assertEqual((v["verified"], v["granted"], v["imprint_ok"]), (False, False, False), v)

    def test_real_token_that_section_11_does_not_read_binds_as_before(self):
        # SPEC §10: without a pin a token §11 refuses is `tsa_not_checked`, the pack valid. Sectigo's qualified TSA
        # (spec/vectors/rfc3161, real, 17/11/2026) writes `critical` FALSE, refused by §11 until 0.34.0; here it is made TRUE, which
        # §11 refuses (the signature no longer holds, and is not looked at here)
        vec = os.path.join(os.path.dirname(os.path.abspath(__file__)), "spec", "vectors", "rfc3161")
        with open(os.path.join(vec, "data.txt"), "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        with open(os.path.join(vec, "sectigo_qualified.tsr"), "rb") as f:
            tsr = f.read()
        self.assertEqual(tsr.count(b"\x01\x01\x00\x04"), 1)
        tsr = tsr.replace(b"\x01\x01\x00\x04", b"\x01\x01\xff\x04")
        v = _M._verify_rfc3161(base64.b64encode(tsr).decode(), digest)
        self.assertEqual((v["verified"], v["granted"], v["imprint_ok"], v["imprint_read"]), (True, True, True, True), v)
        v = _M._verify_rfc3161(base64.b64encode(tsr).decode(), hashlib.sha256(b"x").hexdigest())
        self.assertEqual((v["verified"], v["imprint_ok"], v["imprint_read"]), (False, False, True), v)   # binding_mismatch
        i = tsr.find(b"\x02\x01\x00")                       # the same token under a rejection: openssl takes none out
        v = _M._verify_rfc3161(base64.b64encode(tsr[:i] + b"\x02\x01\x02" + tsr[i + 3:]).decode(), digest)
        self.assertEqual((v["verified"], v["granted"], v["imprint_read"]), (False, False, False), v)
        from verifiers import pack_states_bench as B         # and the bench's own reader (invariant C5) agrees
        self.assertIs(B._token_binds(base64.b64encode(tsr).decode(), digest), True)
        self.assertIs(_M._verify_rfc3161(base64.b64encode(tsr).decode(), digest.upper())["verified"], True)   # same digest
        import subprocess                                    # openssl ended by a signal while it takes the token out:
        import cryptovalid_tsa as T                          # a check not run here (SPEC §10), never a verdict on the token
        from unittest import mock
        real, calls = T._run_openssl, []

        def run(cmd, **kw):
            calls.append(cmd)
            return real(cmd, **kw) if len(calls) == 1 else subprocess.CompletedProcess(cmd, -11, b"", b"")
        with mock.patch.object(T, "_run_openssl", run), self.assertRaises(_M.CheckNotRun):
            _M._verify_rfc3161(base64.b64encode(tsr).decode(), digest)
        self.assertIn("-token_out", calls[1])

    def test_bench_reader_reads_only_the_imprint_rows(self):
        # verifiers/pack_states_bench._token_binds with a stand-in openssl: a later hex dump in the token's text is not
        # part of the imprint; openssl failing on the token, or a text without "Message data:", never binds
        from unittest import mock
        from verifiers import pack_states_bench as B
        imp = "e096e86e45dae3f20c6c1fe0da9eeec7aa9ad73b412c5bbae491cad24ae4ea2b"
        text = ("Version: 1\nMessage data:\n    0000 - e0 96 e8 6e 45 da e3 f2-0c 6c 1f e0 da 9e ee c7   ...nE....l......\n"
                "    0010 - aa 9a d7 3b 41 2c 5b ba-e4 91 ca d2 4a e4 ea 2b   ...;A,[.....J..+\nSerial number: 0x02\n"
                "Extensions:\n    0000 - 01 02 03 04                                       ....\n")

        def done(rc, out=""):
            return subprocess.CompletedProcess([], rc, out, "")
        for results, digest, want in (([done(0), done(0, text)], imp, True), ([done(0), done(0, text)], imp.upper(), True),
                                      ([done(0), done(0, text)], "0" * 64, False), ([done(0), done(1, text)], imp, False),
                                      ([done(0), done(0, "Version: 1\n")], imp, False),
                                      ([done(1)], imp, False)):   # openssl takes no token out: a reply not granted
            with mock.patch.object(B.subprocess, "run", side_effect=results):
                self.assertIs(B._token_binds("eA==", digest), want)

    def test_token_text_is_cut_at_line_feeds_only(self):
        # evidence_pack._imprint_openssl_reads with a stand-in openssl: "Message data:" and its rows are lines ended by LF
        # (CR LF on Windows); a field that held one of the other characters str.splitlines() cuts at does not make a
        # line "Message data:" of its own (review of 2026-12-06; not printed by OpenSSL 3.0, measured)
        from unittest import mock
        import cryptovalid_tsa as T
        real = "e096e86e45dae3f20c6c1fe0da9eeec7aa9ad73b412c5bbae491cad24ae4ea2b"
        rows = ("    0000 - e0 96 e8 6e 45 da e3 f2-0c 6c 1f e0 da 9e ee c7   ...nE....l......{nl}"
                "    0010 - aa 9a d7 3b 41 2c 5b ba-e4 91 ca d2 4a e4 ea 2b   ...;A,[.....J..+{nl}")
        fake = "    0000 - " + " ".join(["00"] * 8) + "-" + " ".join(["00"] * 8) + "   ................"

        def reads(text):
            out = iter([subprocess.CompletedProcess([], 0, b"", b""), subprocess.CompletedProcess([], 0, text, b"")])
            with mock.patch.object(T, "_run_openssl", lambda *a, **k: next(out)):
                return _M._imprint_openssl_reads("openssl", "t.tsr", tempfile.gettempdir(), 5)
        for nl in ("\n", "\r\n"):
            text = ("Version: 1" + nl + "Message data:" + nl + rows.format(nl=nl) + "Serial number: 0x02" + nl).encode()
            self.assertEqual(reads(text), real, repr(nl))
        for sep in ("\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"):
            text = ("Policy OID: x" + sep + "Message data:" + sep + fake + sep + "\nMessage data:\n" + rows.format(nl="\n")
                    + "Serial number: 0x02\n").encode("utf-8")
            with self.subTest(sep=repr(sep)):
                self.assertEqual(reads(text), real)

    def test_hexdump_row(self):
        for row, want in (("    0000 - e0 96 e8 6e 45 da e3 f2-0c 6c 1f e0 da 9e ee c7   ...nE....l......", True),
                          ("    0010 - ab cd ef 01                                        ....", True), ("    0000 - e0 96", True),
                          ("    0000 - e096 e8", False), ("0000 - e0 96 e8 6e", False), ("    00g0 - e0 96 ", False)):
            self.assertIs(bool(_M._HEXDUMP_ROW.match(row)), want, row)

    def test_unreadable_token_is_never_verified(self):   # the generic error path (bad base64 before openssl runs)
        v = _M._verify_rfc3161("a", hashlib.sha256(b"x").hexdigest())
        self.assertIs(v["verified"], False, v)
        self.assertIn("Error", v["note"])


if __name__ == "__main__":
    unittest.main()

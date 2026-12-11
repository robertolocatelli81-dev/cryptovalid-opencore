# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""SPEC §10 (0.32.0): an openssl that ended without its verdict checked nothing. On 0.31.0 the first two forms below made
verify_with_openssl and verify_cms_signature answer True for any bytes."""
import hashlib
import os
import shutil
import subprocess
import unittest
from unittest import mock

import cryptovalid_tsa as T
from verifier import CheckNotRun

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "spec", "vectors", "rfc3161")


def read(name):
    with open(os.path.join(VECTORS, name), "rb") as f:
        return f.read()


@unittest.skipUnless(shutil.which("openssl"), "openssl absent")
class NoVerdict(unittest.TestCase):
    # what openssl wrote on stderr, and its exit
    SILENT = {"nothing done": (0, b""), "LibreSSL 4.4.1, configuration of OpenSSL 3": (0, b"Error configuring OpenSSL\n1:error\n"),
              "usage of LibreSSL": (1, b"WARNING: can't open config file: /x\r\nusage: verify [-CAfile file]\r\n"),
              "option": (1, b"verify: Unknown option: -no-CAstore\n")}

    def checks(self):
        tok, digest = read("digicert.tsr"), hashlib.sha256(read("data.txt")).digest()
        return {"token": lambda: T.verify_token(tok, digest, "sha256", [read("digicert.signer.pem")])["status"] == "verified",
                "wrong pin": lambda: T.verify_token(tok, digest, "sha256", [read("globalsign.signer.pem")])["status"] == "verified",
                "with_openssl": lambda: T.verify_with_openssl(b"x", b"y"), "cms_signature": lambda: T.verify_cms_signature(b"x")}

    def test_it_is_a_check_not_run(self):
        self.assertEqual({k: f() for k, f in self.checks().items()},                                  # the real openssl
                         {"token": True, "wrong pin": False, "cms_signature": False,
                          "with_openssl": False if os.path.isdir("/etc/ssl/certs") else None})   # no store there: not made
        for name, (rc, err) in self.SILENT.items():
            for check, f in self.checks().items():
                if check == "with_openssl" and not os.path.isdir("/etc/ssl/certs"):
                    continue
                with self.subTest(openssl=name, check=check), self.assertRaises(CheckNotRun), \
                        mock.patch.object(subprocess, "run", lambda argv, **k: subprocess.CompletedProcess(argv, rc, b"", err)):
                    f()

    def test_only_one_command_gives_no_verdict(self):
        """the others answer: the last step alone must not accept, nor refuse"""
        real = subprocess.run
        for rc, err in ((0, b""), (1, b'ts: Error on line 2 of config file "x"\n')):
            def run(argv, **k):
                return subprocess.CompletedProcess(argv, rc, b"", err) if argv[1:3] == ["ts", "-verify"] else real(argv, **k)
            with self.subTest(rc=rc), mock.patch.object(subprocess, "run", run), self.assertRaises(CheckNotRun):
                self.checks()["token"]()

    @unittest.skipIf(os.name == "nt", "126 and 127 are the exits of a POSIX loader or shell")
    def test_an_openssl_that_did_not_start(self):
        for rc in (126, 127):
            self.assertIn(f"exit {rc}", T._no_verdict(["verify", "x"], rc, b"", b"openssl: error while loading shared libraries\n"))

    def test_an_answer_is_left_alone(self):
        for args, rc, out, err in ((["ts", "-verify"], 1, b"", b"Verification: FAILED\r\n"), (["ts", "-verify"], 0, b"Verification: OK\r\n", b""),
                                   (["verify", "x"], 2, b"", b"error x: verification failed\n"), (["verify", "x"], 0, "x: OK\r\n", ""),
                                   (["cms", "-verify"], 0, b"", b"Verification successful\n"),       # 1.1.1 and LibreSSL
                                   (["cms", "-verify"], 4, b"", b"CMS Verification failure\n"), (["ts", "-reply"], 0, b"", b""),
                                   (["ts", "-verify"], -11, b"", b"")):
            self.assertIsNone(T._no_verdict(args, rc, out, err), (args, rc))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
""".github/reproducible_sdist.py writes the new sdist through a temporary file (05/12/2026, class C25/C26).

Before: the temporary name was always <sdist>.tmp, opened with "wb": a link planted at that name was followed and its
target overwritten, and a write that failed left <sdist>.tmp behind. Now the name is new on every write, opened with
"x", and removed when the write or the rename fails."""
import gzip
import importlib.util
import io
import os
import shutil
import tarfile
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("reproducible_sdist", os.path.join(HERE, ".github", "reproducible_sdist.py"))
rs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rs)


def _sdist(path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        info = tarfile.TarInfo("pkg-1/a.txt")
        info.size = 2
        t.addfile(info, io.BytesIO(b"hi"))
    with open(path, "wb") as f:
        f.write(gzip.compress(buf.getvalue()))


class TmpNewName(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.sdist = os.path.join(self.d, "pkg-1.tar.gz")
        _sdist(self.sdist)

    @unittest.skipIf(os.name == "nt", "a symbolic link needs a privilege on Windows")
    def test_link_at_the_old_fixed_name_is_not_followed(self):
        victim = os.path.join(self.d, "victim")
        with open(victim, "wb") as f:
            f.write(b"untouched")
        os.symlink(victim, self.sdist + ".tmp")
        rs.rewrite(self.sdist, 0)
        with open(victim, "rb") as f:
            self.assertEqual(f.read(), b"untouched")
        with tarfile.open(self.sdist, "r:gz") as t:
            self.assertEqual(t.extractfile("pkg-1/a.txt").read(), b"hi")

    def test_failed_rename_leaves_nothing(self):
        before = sorted(os.listdir(self.d))
        with mock.patch.object(rs.os, "replace", side_effect=OSError("disk")):
            with self.assertRaisesRegex(OSError, "disk"):
                rs.rewrite(self.sdist, 0)
        self.assertEqual(sorted(os.listdir(self.d)), before)

    def test_failed_write_leaves_nothing(self):
        before = sorted(os.listdir(self.d))
        with mock.patch.object(rs.gzip.GzipFile, "write", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                rs.rewrite(self.sdist, 0)
        self.assertEqual(sorted(os.listdir(self.d)), before)

    @unittest.skipIf(os.name == "nt", "a symbolic link needs a privilege on Windows")
    def test_link_at_the_drawn_name_is_refused_and_left(self):
        victim2 = os.path.join(self.d, "victim2")
        with open(victim2, "wb") as f:
            f.write(b"untouched")
        drawn = f"{self.sdist}.{os.getpid()}.00000000.tmp"
        os.symlink(victim2, drawn)
        with mock.patch("os.urandom", return_value=b"\0" * 4), self.assertRaises(FileExistsError):
            rs.rewrite(self.sdist, 0)
        self.assertTrue(os.path.islink(drawn))
        with open(victim2, "rb") as f:
            self.assertEqual(f.read(), b"untouched")

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), "POSIX permissions, not root")
    def test_refused_open_keeps_its_own_error(self):
        ro = self.d
        os.makedirs(ro, exist_ok=True)
        os.chmod(ro, 0o500)
        self.addCleanup(os.chmod, ro, 0o700)
        with self.assertRaises(PermissionError):
            rs.rewrite(self.sdist, 0)

    def test_three_writes_take_three_names(self):
        seen, real = [], os.replace

        def spy(src, dst):
            seen.append(src)
            return real(src, dst)
        with mock.patch("os.replace", side_effect=spy):
            for _ in range(3):
                rs.rewrite(self.sdist, 0)
        self.assertEqual(len(set(seen)), 3)        # a name that does not change can be taken before us
        for name in seen:                          # <file>.<pid>.<8 hex digits>.tmp
            self.assertRegex(name[len(self.sdist):], r"\A\.%d\.[0-9a-f]{8}\.tmp\Z" % os.getpid())
        self.assertEqual(os.listdir(self.d), ["pkg-1.tar.gz"])

    def test_file_at_the_drawn_name_is_refused_and_left(self):      # every system: no link needed
        drawn = f"{self.sdist}.{os.getpid()}.00000000.tmp"
        with open(drawn, "wb") as f:
            f.write(b"untouched")
        with mock.patch("os.urandom", return_value=b"\0" * 4), self.assertRaises(FileExistsError):
            rs.rewrite(self.sdist, 0)
        with open(drawn, "rb") as f:
            self.assertEqual(f.read(), b"untouched")

    def test_refused_exclusive_open_keeps_its_own_error(self):      # every system: no permission bits needed
        real = open

        def refuse(name, mode="r", *a, **k):
            if "x" in mode:
                raise PermissionError(13, "refused", name)
            return real(name, mode, *a, **k)
        with mock.patch("builtins.open", side_effect=refuse), self.assertRaises(PermissionError):
            rs.rewrite(self.sdist, 0)


if __name__ == "__main__":
    unittest.main()

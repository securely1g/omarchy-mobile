#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline cache fixtures; no network requests or real package downloads."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
FETCH = ROOT / "tools/alpine-fetch.py"


class OfflineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cache = self.root / "apks"
        self.cache.mkdir()
        self.files = {}
        for name in ("app-1-r0.apk", "dependency-2-r0.apk"):
            data = name.encode()
            (self.cache / name).write_bytes(data)
            self.files[name] = hashlib.sha256(data).hexdigest()
        self.rootfs = self.root / "alpine-minirootfs-3.24.2-aarch64.tar.gz"
        self.rootfs.write_bytes(b"rootfs fixture")
        self.lock = dict(schema_version=1, alpine_version="3.24.2",
                         rootfs=dict(filename=self.rootfs.name, sha256=hashlib.sha256(self.rootfs.read_bytes()).hexdigest()),
                         requests=[dict(packages=["app"], files=self.files)])
        self.manifest = self.root / "lock.json"
        self.save()

    def save(self):
        self.manifest.write_text(json.dumps(self.lock))

    def fetch(self, args=None, success=True):
        output = io.StringIO()
        args = ["3.24.2", str(self.cache), "app"] if args is None else args
        with patch.dict(os.environ, {"OMAMOBILE_ALPINE_LOCK": str(self.manifest)}, clear=True), \
                patch.object(sys, "argv", [str(FETCH), *args]), \
                patch("urllib.request.urlopen", side_effect=AssertionError("offline attempted network")), \
                contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as exit_result:
                runpy.run_path(str(FETCH), run_name="__main__")
        if success:
            self.assertEqual(exit_result.exception.code, 0)
        else:
            self.assertNotEqual(exit_result.exception.code, 0)
            self.assertEqual(output.getvalue(), "", "no partial APK list after failure")
        return output.getvalue().splitlines()

    def test_complete_closure_and_rootfs_verify_without_network(self):
        self.assertEqual(self.fetch(), [str(self.cache / name) for name in sorted(self.files)])
        self.assertEqual(self.fetch(["--check-rootfs", "3.24.2", str(self.rootfs)]), [])

    def test_missing_or_changed_last_dependency_emits_no_partial_list(self):
        last = self.cache / sorted(self.files)[-1]
        last.write_bytes(b"corrupted")
        self.fetch(success=False)
        last.unlink()
        self.fetch(success=False)

    def test_unlisted_request_version_or_duplicate_argument_fails_closed(self):
        for args in (["3.24.2", str(self.cache), "curl"], ["3.25.0", str(self.cache), "app"],
                     ["3.24.2", str(self.cache), "app", "app"], ["3.24.2", str(self.cache)]):
            with self.subTest(args=args):
                self.fetch(args, success=False)

    def test_missing_changed_or_renamed_rootfs_cannot_be_fetched(self):
        self.rootfs.write_bytes(b"corrupted")
        self.fetch(["--check-rootfs", "3.24.2", str(self.rootfs)], success=False)
        self.rootfs.unlink()
        self.fetch(["--check-rootfs", "3.24.2", str(self.rootfs)], success=False)
        self.fetch(["--check-rootfs", "3.24.2", str(self.root / "other.tar.gz")], success=False)

    def test_symlink_cache_file_and_directory_are_rejected(self):
        first = self.cache / sorted(self.files)[0]
        saved = self.root / "saved.apk"
        first.rename(saved)
        first.symlink_to(saved)
        self.fetch(success=False)
        first.unlink()
        saved.rename(first)
        linked = self.root / "linked"
        linked.symlink_to(self.cache, target_is_directory=True)
        self.fetch(["3.24.2", str(linked), "app"], success=False)

    def test_bad_lock_is_never_treated_as_online_fallback(self):
        for raw in ('{}', '{"schema_version":1,"schema_version":1}', '[]', ' ' * (1024 * 1024 + 1)):
            with self.subTest(raw=raw[:50]):
                self.manifest.write_text(raw)
                self.fetch(success=False)
        self.manifest.unlink()
        self.fetch(success=False)

    def test_ambiguous_request_and_escaping_filename_are_rejected(self):
        self.lock["requests"] *= 2
        self.save()
        self.fetch(success=False)
        self.lock["requests"] = [dict(packages=["app"], files={"../outside.apk": "0" * 64})]
        self.save()
        self.fetch(success=False)

    def test_initramfs_missing_offline_rootfs_stops_before_download_or_staging(self):
        fakebin = self.root / "bin"
        fakebin.mkdir()
        curl = fakebin / "curl"
        curl.write_text('#!/bin/sh\necho attempted > "$NETWORK_MARKER"\nexit 99\n')
        curl.chmod(0o755)
        marker = self.root / "network"
        work, out = self.root / "work", self.root / "out"
        env = dict(os.environ, HOME=str(self.root), WORK=str(work), KERNEL_OUT=str(out),
                   CLANG_DIR=str(self.root / "clang"), DEVICE="cheetah", NETWORK_MARKER=str(marker),
                   PATH=str(fakebin) + os.pathsep + os.environ["PATH"], OMAMOBILE_ALPINE_LOCK=str(self.manifest))
        result = subprocess.run([str(ROOT / "bin/omamobile"), "initramfs", "--release"],
                                env=env, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("offline Alpine root filesystem verification failed", result.stderr)
        self.assertFalse(marker.exists())
        self.assertFalse((out / "initramfs").exists())


if __name__ == "__main__":
    unittest.main()

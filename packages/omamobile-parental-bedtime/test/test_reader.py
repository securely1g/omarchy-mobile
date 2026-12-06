#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import base64
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import reader


def schedule(start="22:30", end="06:00", *, enabled=True, zone="America/Los_Angeles"):
    return json.dumps(dict(version=1, enabled=enabled, start=start, end=end, timezone=zone)).encode()


class ScheduleTest(unittest.TestCase):
    def test_cross_midnight_boundary_and_lease(self):
        for when, blocked in [
            ("2026-12-06T06:29:59.999999Z", False), ("2026-12-06T06:30:00Z", True),
            ("2026-12-06T08:00:00Z", True), ("2026-12-06T13:59:59Z", True),
            ("2026-12-06T14:00:00Z", False),
        ]:
            with self.subTest(when=when):
                instant = datetime.fromisoformat(when)
                state = reader.status(schedule(), instant)
                self.assertIs(state["blocked"], blocked)
                self.assertGreater(datetime.fromisoformat(state["validUntil"]), instant)
                if when.endswith("59.999999Z"):
                    self.assertEqual(state["refreshAfter"], "2026-12-06T06:30:00Z")

    def test_same_day_dst_folds_gaps_and_inactive_state(self):
        for a, b, when, expected in [
            ("08:00", "12:00", "2026-12-06T16:00:00Z", True),
            ("08:00", "12:00", "2026-12-06T20:00:00Z", False),
            ("01:15", "01:45", "2026-11-01T08:30:00Z", True),
            ("01:15", "01:45", "2026-11-01T09:30:00Z", True),
            ("01:30", "03:00", "2026-03-08T09:59:59Z", True),
            ("01:30", "03:00", "2026-03-08T10:00:00Z", False),
        ]:
            instant = datetime.fromisoformat(when)
            with self.subTest(when=when):
                self.assertIs(reader.status(schedule(a, b), instant)["blocked"], expected)
                self.assertFalse(reader.status(None, instant)["blocked"])
                self.assertFalse(reader.status(schedule(enabled=False), instant)["blocked"])

    def test_malformed_fails_closed_instead_of_simulating_absence(self):
        for raw in [b"", b"{}", b'{"version":1,"version":1}', schedule("22:5"), schedule(end="22:30"),
                    schedule(zone="../../etc"), schedule(zone="NoSuch/Zone"), schedule(enabled=1)]:
            with self.subTest(raw=raw), patch.object(reader, "policy_bytes", return_value=raw):
                self.assertEqual(reader.main(["check"]), 2)
                self.assertIs(reader.current()["blocked"], True)

    def test_trusted_reader_rejects_wrong_permissions_links_and_oversize(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy = root / reader.POLICY.relative_to("/")
            def read():
                return reader.policy_bytes(root=root, owner=os.getuid(), group=os.getgid())
            self.assertIsNone(read())
            policy.parent.mkdir(parents=True)
            for part in [root / "var", root / "var/lib", policy.parent]:
                part.chmod(0o755)
            policy.write_bytes(schedule())
            policy.chmod(0o644)
            self.assertEqual(read(), schedule())
            policy.chmod(0o664)
            with self.assertRaises(ValueError):
                read()
            policy.chmod(0o644)
            policy.write_bytes(b" " * (reader.MAX_BYTES + 1))
            with self.assertRaises(ValueError):
                read()
            policy.unlink()
            policy.symlink_to(root / "missing")
            with self.assertRaises(OSError):
                read()
            policy.unlink()
            policy.parent.chmod(0o777)
            with self.assertRaises(ValueError):
                read()


class PayloadTest(unittest.TestCase):
    def test_qualified_qml_pam_and_reader_are_bound(self):
        raw = (HERE / "prebuilt/overlay.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), (HERE / "overlay.sha256").read_text().strip())
        bundle = json.loads(raw)
        self.assertEqual(bundle["reader_sha256"], hashlib.sha256((HERE / "reader.py").read_bytes()).hexdigest())
        files = bundle["files"]
        self.assertEqual(len(files), 8)
        for path, row in files.items():
            data = base64.b64decode(row["data"], validate=True)
            self.assertEqual(hashlib.sha256(data).hexdigest(), row["after"])
            self.assertEqual(row["mode"], 0o644)
            if path.endswith("ScreenTimeGuard.qml"):
                self.assertIn(str(reader.POLICY).encode(), data)
                self.assertNotIn(b"parent-screen-enrollment.json", data)
                self.assertIn(b'"/usr/lib/omamobile-parental-bedtime/reader.py", "status-stream"', data)
            elif path.startswith("/etc/pam.d/omarchy-lock-"):
                self.assertEqual(data.count(b"/usr/lib/omamobile-parental-bedtime/reader.py check"), 2)

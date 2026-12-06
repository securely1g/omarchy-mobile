#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import base64
from datetime import datetime, timedelta
import hashlib
import json
import os
import runpy
import shutil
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

    def test_disabled_poll_late_by_three_seconds_is_not_a_missed_bedtime_deadline(self):
        now = datetime.fromisoformat("2026-12-06T06:29:59.750000Z")
        for raw in (None, schedule(enabled=False)):
            with self.subTest(raw=raw):
                state = reader.status(raw, now)
                expires = datetime.fromisoformat(state["validUntil"])
                horizon = datetime.fromisoformat(state["refreshAfter"])
                self.assertEqual(expires - now, timedelta(milliseconds=250))
                self.assertEqual(horizon - now, timedelta(seconds=59, milliseconds=250))
                self.assertLess(expires, now + timedelta(seconds=3))
                self.assertGreater(horizon, now + timedelta(seconds=8))
        active = reader.status(schedule(), now)
        self.assertEqual(active["refreshAfter"], active["validUntil"])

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
    def test_busy_compositor_does_not_lock_an_unrestricted_session(self):
        harness = HERE.parent / "omamobile-omarchy/test/managed-lock.py"
        if not harness.exists() or not shutil.which("node"):
            self.skipTest("Requires the Mobile checkout and its native Node test harness")
        # Exercise the actual QML handlers with a delayed Qt tick. No real
        # suspend: system uptime and the fake wall clock advance together.
        javascript = runpy.run_path(str(harness))["javascript"]
        bundle = json.loads((HERE / "prebuilt/overlay.json").read_bytes())
        with tempfile.TemporaryDirectory() as temp:
            native = Path(temp)
            for path, record in bundle["files"].items():
                if path.endswith(("/ScreenTimeGuard.qml", "/ScreenTimeDecision.js")):
                    (native / Path(path).name).write_bytes(base64.b64decode(record["data"]))
            javascript.__globals__["SOURCE"] = native
            instant = datetime.fromisoformat("2026-11-16T06:29:59.100Z")
            decision = json.dumps(json.dumps(reader.status(None, instant)))
            javascript("""
const f = fixture('local-bedtime');
f.ctx.clocksContinuous();
f.ctx.refresh();
f.finish(RESPONSE);
assert(f.ctx.configured && !f.ctx.blocked);
f.clock.now += 3500;
f.ctx.bootUptime.text = () => '103.50 170.00';
f.ctx.tick();
assert(f.ctx.configured && !f.ctx.blocked);
assert.equal(f.ctx.allowedNow(), false);
""".replace("RESPONSE", decision))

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
                self.assertIn(b'decision.reason === "disabled" ? Math.min(refreshAfter, Date.now() + 5000) : refreshAfter', data)
                self.assertNotIn(b"parent-screen-enrollment.json", data)
                self.assertIn(b'"/usr/lib/omamobile-parental-bedtime/reader.py", "status-stream"', data)
            elif path.startswith("/etc/pam.d/omarchy-lock-"):
                self.assertEqual(data.count(b"/usr/lib/omamobile-parental-bedtime/reader.py check"), 2)

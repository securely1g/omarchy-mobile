# SPDX-License-Identifier: MIT
from datetime import datetime
import json
import os
import pwd
import select
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch, Mock
from zoneinfo import ZoneInfo

import meter
import observer

ZONE = ZoneInfo("America/Los_Angeles")
APP = "video.desktop"
OTHER = "books.desktop"


class Usage(unittest.TestCase):
    def test_daily_totals_resume_on_the_same_day_and_survive_process_restart(self):
        wall = datetime(2026, 8, 17, 10, tzinfo=ZONE).timestamp()
        limits = {APP: 1, OTHER: 2}
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "usage.sqlite"
            with sqlite3.connect(path) as conn:
                ledger = meter.Ledger(conn)
                for i in range(31):
                    ledger.observe(APP, i * 1000, wall + i, ZONE)
                ledger.observe(OTHER, 31000, wall + 31, ZONE)
                ledger.observe(None, 32000, wall + 32, ZONE)
                ledger.observe(None, 121000, wall + 121, ZONE)
                self.assertEqual(ledger.denied(meter.local_day(wall, ZONE), limits), set())
            with sqlite3.connect(path) as conn:
                ledger = meter.Ledger(conn)
                for i in range(30):
                    ledger.observe(APP, (200 + i) * 1000, wall + 200 + i, ZONE)
                day = meter.local_day(wall, ZONE)
                self.assertEqual(ledger.denied(day, limits), {APP})
                self.assertEqual(ledger.denied(day, {OTHER: 2}), set())
                self.assertEqual(ledger.denied(day, {APP: 2}), set())
                self.assertEqual(ledger.denied(day, limits), {APP})
                self.assertEqual(ledger.denied("2026-08-18", limits), set())

    def test_midnight_splits_and_suspend_wall_clock_jumps_are_not_charged(self):
        start = datetime(2026, 3, 8, 23, 59, 58, tzinfo=ZONE).timestamp()
        with sqlite3.connect(":memory:") as conn:
            ledger = meter.Ledger(conn)
            ledger.observe(APP, 0, start, ZONE)
            ledger.observe(APP, 5000, start + 5, ZONE)
            self.assertEqual(list(conn.execute("SELECT day,ms FROM usage ORDER BY day")),
                             [("2026-03-08", 2000), ("2026-03-09", 3000)])
            ledger.observe(None, 6000, start + 3605, ZONE)
            ledger.observe(APP, 10000, start + 3610, ZONE)
            ledger.observe(APP, 91000, start + 3691, ZONE)
            self.assertEqual(list(conn.execute("SELECT sum(ms) FROM usage")), [(5000,)])

    def test_policy_changes_pause_hidden_apps_and_zero_is_unlimited(self):
        # Drive the production loop through real SQLite writes and repeated watcher starts.
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            state, public = base / "state", base / "public"
            public.mkdir()
            published = base / "published"
            published.mkdir()
            account = pwd.getpwuid(os.getuid())
            now = datetime(2026, 10, 10, 23, 30, tzinfo=ZONE).timestamp()
            elapsed = [0]
            def run(limits, steps):
                def wait(milliseconds):
                    if milliseconds:
                        elapsed[0] += 5
                    return []
                observations = []
                def observe(unused, effective, denied):
                    observations.append(set(denied))
                    return APP if APP in effective and APP not in denied else None
                old_mask = os.umask(0o077)
                try:
                    with patch.object(meter, "PRIVATE", state), patch.object(meter, "PUBLIC", public), patch.object(
                            meter, "public_directory", return_value=published), patch.object(meter, "system_dir",
                            side_effect=lambda p, m: p.mkdir(exist_ok=True)), patch.object(
                            meter, "active_seat", side_effect=[True] * steps + [False]), patch.object(
                            meter, "schema") as config, patch.object(meter, "observe_session", side_effect=observe), patch.object(
                            meter.time, "time", side_effect=lambda: now + elapsed[0]), patch.object(
                            meter.time, "monotonic", side_effect=lambda: float(elapsed[0])):
                        config.return_value.read_effective_limits.side_effect = lambda *_: (ZONE.key, limits())
                        meter.monitor(account, Mock(poll=wait))
                finally:
                    os.umask(old_mask)
                return observations
            # Before and after filters, this stays one application and one account.
            run(lambda: {APP: 1, OTHER: 1}, 7)
            raw = state / f"{account.pw_uid}-{account.pw_name}.sqlite"
            with sqlite3.connect(raw) as conn:
                self.assertEqual(conn.execute("SELECT ms FROM usage WHERE app=?", (APP,)).fetchone()[0], 30000)
            run(lambda: {OTHER: 1}, 8)   # hidden in local allowlist
            run(lambda: {}, 1)           # unlimited or omitted after policy validation
            with sqlite3.connect(raw) as conn:
                self.assertEqual(conn.execute("SELECT ms FROM usage WHERE app=?", (APP,)).fetchone()[0], 30000)
            seen = run(lambda: {APP: 1}, 9)
            self.assertIn({APP}, seen)
            with sqlite3.connect(raw) as conn:
                ledger = meter.Ledger(conn)
                self.assertEqual(ledger.denied(meter.local_day(now, ZONE), {APP: 0}), set())
                self.assertEqual(ledger.denied(meter.local_day(now, ZONE), {APP: 1}), {APP})

    def test_quitting_user_session_revokes_its_privileged_meter_lease(self):
        read_fd, write_fd = os.pipe()
        try:
            lease = select.poll()
            lease.register(read_fd, select.POLLIN | select.POLLHUP)
            self.assertFalse(lease.poll(0))
            os.close(write_fd)
            self.assertTrue(lease.poll(100))
        finally:
            os.close(read_fd)

    def test_dst_fallback_does_not_grant_a_second_budget(self):
        before = datetime(2026, 11, 1, 1, 59, 57, fold=0, tzinfo=ZONE).timestamp()
        with sqlite3.connect(":memory:") as conn:
            meter_ = meter.Ledger(conn)
            meter_.observe(APP, 0, before, ZONE)
            meter_.observe(APP, 6000, before + 6, ZONE)
            self.assertEqual(list(conn.execute("SELECT day,ms FROM usage")), [("2026-11-01", 6000)])

    def test_launch_gate_honours_expiry_policy_change_and_observer_failure(self):
        wall = datetime(2026, 11, 1, 12, tzinfo=ZONE).timestamp()
        limits = {APP: 30, OTHER: 10}
        status = {"policy": meter.policy_key(ZONE, limits), "tick": 5.0,
                  "day": meter.local_day(wall, ZONE), "denied": [APP]}
        self.assertFalse(meter.allowance(status, APP, ZONE, limits, wall, 6))
        self.assertTrue(meter.allowance(status, OTHER, ZONE, limits, wall, 6))
        self.assertFalse(meter.allowance(status, OTHER, ZONE, limits, wall, 65))
        self.assertFalse(meter.allowance(status, OTHER, ZONE, limits, wall + 86400, 6))
        self.assertFalse(meter.allowance(status, OTHER, ZONE, {OTHER: 15}, wall, 6))


class Foreground(unittest.TestCase):
    window = {"mapped": True, "initialClass": "video-preview", "class": "video-preview", "monitor": 1,
              "address": "0xab12"}
    launcher = {"read_entry": lambda path: {"StartupWMClass": "video-preview" if path.name == APP else "books"},
                "matchers": lambda k, e: ({e["StartupWMClass"]}, None),
                "window_matches": lambda client, classes, host: client.get("class") in classes}
    def sample(self, window, monitors, *, locked="false", denied=()):
        commands = []
        def query(path, req):
            commands.append(req)
            values = {"j/activewindow": window, "j/clients": [dict(window), dict(self.window, **{"class":"books", "initialClass":"books","address":"0xbc"})],
                      "j/monitors": monitors}
            return json.dumps(values[req]).encode() if req in values else b"ok"
        with patch.object(observer, "query", side_effect=query), patch.object(observer, "call", return_value=locked):
            observed = observer.sample(None, {APP, OTHER}, set(denied), self.launcher)
        return observed, commands
    def test_counts_only_a_mapped_app_on_awake_monitor_while_unlocked(self):
        monitors = [{"id": 1, "dpmsStatus": True}, {"id": 2, "dpmsStatus": False}]
        self.assertEqual(self.sample(self.window, monitors)[0], APP)
        self.assertIsNone(self.sample(self.window, monitors, locked="true")[0])
        self.assertIsNone(self.sample(dict(self.window, monitor=2), monitors)[0])
        self.assertIsNone(self.sample(dict(self.window, mapped=False), monitors)[0])
        self.assertIsNone(self.sample({}, monitors)[0])
    def test_exhausted_current_or_reopened_window_is_closed_by_address_only(self):
        for unused in range(2):
            result, commands = self.sample(self.window, [], denied={APP})
            self.assertIsNone(result)
            self.assertEqual([c for c in commands if c.startswith("dispatch")],
                             ['dispatch hl.dsp.window.close({ window = "address:0xab12" })'])
        _, commands = self.sample(dict(self.window, address="bad/address"), [], denied={APP})
        self.assertFalse(any(c.startswith("dispatch") for c in commands))
    def test_hidden_or_unmapped_windows_and_ambiguous_classes_do_not_target_other_apps(self):
        self.assertIsNone(self.sample(dict(self.window, hidden=True), [])[0])
        entries = {name: ({"shared"}, ({"shared"}, None)) for name in (APP, OTHER)}
        self.assertIsNone(observer.matching_id(dict(self.window, **{"class":"shared","initialClass":"shared"}),
                                               entries, self.launcher))

if __name__ == "__main__":
    unittest.main()

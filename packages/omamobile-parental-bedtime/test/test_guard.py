# SPDX-License-Identifier: MIT
"""Exercise bedtime installation in a private filesystem fixture."""

import base64
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import guard


class SimulatedPowerLoss(Exception):
    pass


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.guard = guard.Guard(self.root, uid=os.getuid(), gid=os.getgid(), shell_stopped=lambda: None)
        self.path(guard.APP_STATE).mkdir(parents=True)
        self.path(guard.RECEIPT).parent.mkdir(parents=True)
        self.reader = b"test reader fixture\n"
        self.put(guard.READER, self.reader)
        files = {}
        self.originals = {}
        for target in guard.TARGETS:
            if target in guard.BASES:
                old = None
            else:
                old = (target + " before\n").encode()
                self.originals[target] = (old, 0o640)
                self.put(target, old, 0o640)
            body = (target + " after\n").encode()
            if target.endswith("-base"):
                body = (guard.PAM + "omarchy-lock-" + target.split("-")[-2] + " before\n").encode()
            files[target] = {"before": guard.digest(old) if old else None, "after": guard.digest(body),
                             "mode": 0o644, "data": base64.b64encode(body).decode("ascii")}
        self.bundle = {"version": 1, "reader_sha256": guard.digest(self.reader), "files": files}
        self.put(guard.BUNDLE, guard.packed(self.bundle))

    def path(self, path):
        return self.guard.path(path)

    def put(self, path, data, mode=0o644):
        file = self.path(path)
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
        file.chmod(mode)

    def policy(self, enabled):
        self.put(guard.BEDTIME, guard.packed({"version": 1, "enabled": enabled,
                 "start": "21:00", "end": "06:45", "timezone": "America/Los_Angeles"}))

    def assert_originals(self):
        for target in guard.TARGETS:
            if target in self.originals:
                original, mode = self.originals[target]
                self.assertEqual(self.path(target).read_bytes(), original)
                self.assertEqual(stat.S_IMODE(self.path(target).stat().st_mode), mode)
            else:
                self.assertFalse(self.path(target).exists())

    def interrupt_after_write(self, path, action):
        write = self.guard.write

        def cut_power(logical, data, mode):
            write(logical, data, mode)
            if logical == path:
                raise SimulatedPowerLoss

        with patch.object(self.guard, "write", side_effect=cut_power), self.assertRaises(SimulatedPowerLoss):
            action()

    def test_install_verify_update_refusal_and_rollback(self):
        self.assertEqual(self.guard.preflight_update(), {"allowed": True})
        self.put(guard.PARENT_UI_POLICY, b'{"version":1,"locked":false}\n')
        self.assertEqual(self.guard.install(), {"installed": True, "compatible": True})
        self.assertEqual(self.guard.status(), {"installed": True, "compatible": True})
        self.assertEqual(self.path(guard.RECEIPT).stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.path(guard.BEDTIME).exists())
        with self.assertRaisesRegex(ValueError, "Roll back"):
            self.guard.preflight_update()
        self.policy(False)
        saved = self.path(guard.BEDTIME).read_bytes()
        self.assertEqual(self.guard.rollback(), {"rolled_back": True})
        self.assert_originals()
        self.assertEqual(self.path(guard.PARENT_UI_POLICY).read_bytes(), b'{"version":1,"locked":false}\n')
        self.assertEqual(self.path(guard.BEDTIME).read_bytes(), saved)
        self.assertEqual(self.guard.preflight_update(), {"allowed": True})

    def test_managed_collisions_and_running_shell_leave_stock_files(self):
        for path in guard.MANAGED_CONFLICTS:
            self.put(path, b"external")
            with self.assertRaisesRegex(ValueError, "already uses"):
                self.guard.install()
            self.assertEqual(self.path(path).read_bytes(), b"external")
            self.path(path).unlink()
        self.put(guard.PARENT_UI_POLICY, b'{"screenTime":null}\n')
        with self.assertRaisesRegex(ValueError, "owns Screen Time"):
            self.guard.install()
        self.path(guard.PARENT_UI_POLICY).unlink()
        with (patch.object(self.guard, "shell_stopped", side_effect=ValueError("Stop Quickshell")),
              self.assertRaisesRegex(ValueError, "Stop Quickshell")):
            self.guard.install()
        self.assertFalse(self.path(guard.JOURNAL).exists())
        self.assert_originals()

    def test_fails_closed_for_enabled_or_corrupt_bedtime(self):
        self.guard.install()
        self.policy(True)
        with self.assertRaisesRegex(ValueError, "Disable bedtime"):
            self.guard.rollback()
        for corrupt in (b'{"enabled":false}', b'{"version":1,"enabled":false,"start":"00:00",'
                        b'"end":"01:00","timezone":"../UTC"}'):
            self.put(guard.BEDTIME, corrupt)
            with self.assertRaisesRegex(ValueError, "Unable to verify"):
                self.guard.rollback()
        self.path(guard.BEDTIME).unlink()
        self.path(guard.BEDTIME).symlink_to(self.path(guard.READER))
        with self.assertRaises(OSError):
            self.guard.rollback()
        self.assertEqual(self.guard.status(), {"installed": True, "compatible": True})

    def test_recovers_install_interrupted_before_receipt(self):
        self.interrupt_after_write(guard.TARGETS[-2], self.guard.install)
        self.assertFalse(self.path(guard.RECEIPT).exists())
        self.assertTrue(self.path(guard.JOURNAL).is_file())
        for command in (self.guard.install, self.guard.rollback, self.guard.status, self.guard.preflight_update):
            with self.assertRaisesRegex(ValueError, "Recover"):
                command()
        self.assertEqual(self.guard.recover(), {"recovered": True, "installed": False})
        self.assert_originals()
        self.assertFalse(self.path(guard.JOURNAL).exists())

    def test_recovers_already_published_install(self):
        self.interrupt_after_write(guard.RECEIPT, self.guard.install)
        self.assertEqual(self.guard.recover(), {"recovered": True, "installed": True})
        self.assertEqual(self.guard.status(), {"installed": True, "compatible": True})

    def test_recovers_unfinished_rollback(self):
        self.guard.install()
        self.interrupt_after_write(guard.TARGETS[-2], self.guard.rollback)
        self.assertTrue(self.path(guard.RECEIPT).exists())
        self.assertEqual(self.guard.recover(), {"recovered": True, "installed": False})
        self.assert_originals()

    def test_review_required_if_an_interrupted_transaction_has_foreign_changes(self):
        self.interrupt_after_write(guard.TARGETS[-2], self.guard.install)
        target = guard.TARGETS[-1]
        self.put(target, b"locally replaced")
        with self.assertRaisesRegex(ValueError, "changed outside"):
            self.guard.recover()
        self.assertEqual(self.path(target).read_bytes(), b"locally replaced")
        self.assertTrue(self.path(guard.JOURNAL).exists())

    def test_reader_tampering_or_bad_original_pam_base_loses_compatibility(self):
        base = guard.PAM + "omarch-phone-screen-password-base"
        self.bundle["files"][base].update(data=base64.b64encode(b"new").decode("ascii"),
                                          after=guard.digest(b"new"))
        self.put(guard.BUNDLE, guard.packed(self.bundle))
        with self.assertRaisesRegex(ValueError, "PAM fallback"):
            self.guard.install()
        stock = self.originals[guard.PAM + "omarchy-lock-password"][0]
        self.bundle["files"][base].update(data=base64.b64encode(stock).decode("ascii"), after=guard.digest(stock))
        self.put(guard.BUNDLE, guard.packed(self.bundle))
        self.guard.install()
        self.put(guard.READER, b"reader tampered")
        with self.assertRaisesRegex(ValueError, "reader failed"):
            self.guard.status()
        self.assertEqual(self.guard.rollback(), {"rolled_back": True})
        self.assert_originals()


if __name__ == "__main__":
    unittest.main()

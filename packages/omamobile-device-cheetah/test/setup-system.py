#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Native setup against an offline root and stand-in host commands."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "bin/omamobile-setup-system"


class OfflineSetupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "root"
        (self.root / "etc").mkdir(parents=True)
        (self.root / "etc/locale.gen").write_text("# en_US.UTF-8 UTF-8\n#de_DE.UTF-8 UTF-8\n")
        (self.root / "usr/lib/locale").mkdir(parents=True)
        self.log = self.base / "commands"
        fakebin = self.base / "bin"
        fakebin.mkdir()
        for name in ("systemctl", "chroot"):
            command = fakebin / name
            command.write_text("#!/usr/bin/env python3\n" +
                "import json, os, sys\nfrom pathlib import Path\n" +
                "with open(os.environ['SETUP_LOG'], 'a') as log:\n" +
                "    log.write(json.dumps([Path(sys.argv[0]).name, os.environ.get('SYSTEMD_OFFLINE'), *sys.argv[1:]])+'\\n')\n" +
                "if Path(sys.argv[0]).name == os.environ.get('SETUP_FAIL'): sys.exit(9)\n" +
                "if Path(sys.argv[0]).name == 'chroot':\n" +
                "    (Path(sys.argv[1])/'usr/lib/locale/locale-archive').write_bytes(b'generated')\n")
            command.chmod(0o755)
        self.env = dict(os.environ, PATH=str(fakebin) + os.pathsep + os.environ["PATH"], SETUP_LOG=str(self.log))

    def setup(self, *args):
        return subprocess.run(["bash", str(SCRIPT), *(args or ("--offline-root", str(self.root)))],
                              env=self.env, capture_output=True, text=True, timeout=10)

    def commands(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_generates_locale_and_enables_reported_units_without_starting_services(self):
        result = self.setup()
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads(result.stdout)
        self.assertIs(receipt["services_started"], False)
        self.assertEqual(receipt["locale"], "en_US.UTF-8")
        self.assertEqual(self.commands(), [
            ["chroot", "1", str(self.root), "env", "SYSTEMD_OFFLINE=1", "locale-gen"],
            ["systemctl", "1", "--root=" + str(self.root), "enable", *receipt["system_units"]],
            ["systemctl", "1", "--root=" + str(self.root), "--global", "enable", *receipt["user_units"]]])
        self.assertIn("systemd-timesyncd.service", receipt["system_units"])
        self.assertIn("omamobile-gnss-nmea.socket", receipt["system_units"])
        self.assertEqual(receipt["user_units"], ["omamobile-geoclue-agent.service"])
        self.assertEqual((self.root / "etc/locale.conf").read_text(), "LANG=en_US.UTF-8\n")
        self.assertEqual((self.root / "etc/locale.gen").read_text(), "en_US.UTF-8 UTF-8\n#de_DE.UTF-8 UTF-8\n")

    def test_repeat_setup_skips_locale_generation_only_with_archive_and_active_locale(self):
        self.assertEqual(self.setup().returncode, 0)
        self.log.unlink()
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual([call[0] for call in self.commands()], ["systemctl", "systemctl"])
        (self.root / "usr/lib/locale/locale-archive").unlink()
        self.log.unlink()
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.commands()[0][0], "chroot")

    def test_missing_locale_is_added_and_existing_other_locales_preserved(self):
        (self.root / "etc/locale.gen").write_text("de_DE.UTF-8 UTF-8\n")
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual((self.root / "etc/locale.gen").read_text(), "de_DE.UTF-8 UTF-8\nen_US.UTF-8 UTF-8\n")

    def test_failures_cannot_claim_successful_receipt(self):
        for command in ("chroot", "systemctl"):
            with self.subTest(command=command):
                self.env["SETUP_FAIL"] = command
                result = self.setup()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

    def test_live_relative_symlink_or_missing_root_is_rejected_before_commands(self):
        linked = self.base / "linked"
        linked.symlink_to(self.root)
        for root in ("/", ".", str(linked), str(self.base / "missing")):
            with self.subTest(root=root):
                result = self.setup("--offline-root", root)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.commands(), [])

    def test_locale_symlink_cannot_write_outside_image(self):
        outside = self.base / "outside"
        outside.write_text("preserve")
        (self.root / "etc/locale.conf").symlink_to(outside)
        result = self.setup()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.commands(), [])
        self.assertEqual(outside.read_text(), "preserve")


if __name__ == "__main__":
    unittest.main()

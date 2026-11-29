"""Exercise the managed and stock refresh paths against both supported baselines."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import visibility


class LauncherTests(unittest.TestCase):
    def test_xdg_precedence_and_refresh_use_the_allowed_system_command(self):
        trusted = b"[Desktop Entry]\nType=Application\nName=Music\nExec=music %U\n"
        other = trusted.replace(b"Exec=music", b"Exec=other")
        system = {"music.desktop": ("usr/share/applications/music.desktop", trusted)}
        local = {"music.desktop": ("usr/local/share/applications/music.desktop", other)}
        user = {"other.desktop": ("home/mobile/.local/share/applications/other.desktop", other)}
        templates = [("music.desktop", "usr/share/omarchy/applications/music.desktop", other)]
        changes, defaults = visibility.entries(["music.desktop"], system, local, user, templates, "home/mobile")
        self.assertIn(b"Exec=music %U", changes[local["music.desktop"][0]])
        self.assertIn(b"Hidden=true", changes[user["other.desktop"][0]])
        self.assertEqual(defaults[visibility.DEFAULTS + "/music.desktop"], changes[local["music.desktop"][0]])
        self.assertNotIn(system["music.desktop"][0], changes)
        self.assertNotIn(templates[0][1], changes)
        with self.assertRaises(ValueError):
            visibility.entries(["missing.desktop"], system, local, user, templates, "home/mobile")

    def test_real_refresh_retains_stock_behavior_and_uses_managed_defaults(self):
        for fixture in sorted((HERE / "fixtures").iterdir()):
            with self.subTest(baseline=fixture.name), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                profile = root / "image-profile.json"
                managed = root / "managed"
                patched = visibility.patched_refresh(fixture.read_bytes()).decode()
                script = root / "refresh"
                script.write_text(patched.replace("/etc/omamobile/image-profile.json", str(profile))
                                  .replace("/" + visibility.DEFAULTS, str(managed)))
                stock = root / "omarchy/applications"
                stock.mkdir(parents=True)
                (stock / "music.desktop").write_text("stock")
                bin_dir = root / "bin"
                bin_dir.mkdir()
                for cmd, status in (("update-desktop-database", 0), ("omarchy-cmd-present", 1)):
                    stub = bin_dir / cmd
                    stub.write_text(f"#!/bin/sh\nexit {status}\n")
                    stub.chmod(0o755)
                env = dict(os.environ, HOME=str(root), OMARCHY_PATH=str(stock.parent),
                           PATH=str(bin_dir) + ":" + os.environ["PATH"])
                run = lambda: subprocess.run(["bash", str(script)], env=env, capture_output=True)
                self.assertEqual(run().returncode, 0)
                result = root / ".local/share/applications/music.desktop"
                self.assertEqual(result.read_text(), "stock")
                profile.write_text("{}")
                self.assertNotEqual(run().returncode, 0)
                managed.mkdir()
                (managed / "music.desktop").write_text("approved")
                self.assertEqual(run().returncode, 0)
                self.assertEqual(result.read_text(), "approved")
        with self.assertRaisesRegex(ValueError, "Unqualified"):
            visibility.patched_refresh(b"unexpected command")


if __name__ == "__main__":
    unittest.main()

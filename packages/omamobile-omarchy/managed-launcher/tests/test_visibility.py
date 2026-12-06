"""Exercise the managed and stock refresh paths on Omarchy 4.5.0."""
import fcntl
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import visibility


def write_trusted(path, content):
    path.write_text(content)
    path.chmod(0o644)


class RefreshFixture:
    app = "[Desktop Entry]\nType=Application\nName=App\nExec={command} %U\n"

    def __init__(self, root, fixture):
        self.root = root
        self.profile = root / "image-profile.json"
        self.policy = root / "parent-ui-policy.json"
        self.child = root / "launcher-state/launcher.json"
        self.receipt = root / "parent-ui-install.json"
        self.managed = root / "managed"
        self.system = root / "system"
        self.local = root / "local"
        self.helper = root / "installed-ui-validator"
        self.script = root / "refresh"
        self.apps = root / ".local/share/applications"
        self.stock = root / "omarchy/applications"
        replacements = {
            "/var/lib/omamobile-parental-control/launcher.json": self.child,
            "/etc/omamobile/image-profile.json": self.profile,
            "/etc/omamobile/parent-ui-policy.json": self.policy,
            "/etc/omamobile/parent-ui-install.json": self.receipt,
            "/usr/local/libexec/omarch-phone-managed-ui": self.helper,
            "/usr/share/applications": self.system,
            "/usr/local/share/applications": self.local,
            "/" + visibility.DEFAULTS: self.managed,
        }
        original = fixture.read_bytes()
        source = visibility.patched_refresh(original).decode()
        for old, new in replacements.items():
            source = source.replace(old, str(new))
        self.script.write_text(source.replace("TRUSTED_UID = 0", "TRUSTED_UID = " + str(os.getuid())))
        self.stock.mkdir(parents=True)
        (self.stock / "music.desktop").write_text("stock")
        (self.stock.parent / "default/alacritty").mkdir(parents=True)
        (self.stock.parent / "default/alacritty/Alacritty.desktop").write_text("stock terminal")
        (self.stock.parent / "install/user").mkdir(parents=True)
        (self.stock.parent / "install/user/mise.sh").write_text('touch "$HOME/mise-ran"\n')
        commands = root / "bin"
        commands.mkdir()
        for cmd, action in (("update-desktop-database", 'touch "$HOME/db-updated"'),
                            ("omarchy-cmd-present", "exit 0")):
            stub = commands / cmd
            stub.write_text("#!/bin/sh\n" + action + "\n")
            stub.chmod(0o755)
        self.env = dict(os.environ, HOME=str(root), OMARCHY_PATH=str(self.stock.parent),
                        PATH=str(commands) + ":" + os.environ["PATH"])

    def run(self):
        return subprocess.run(["bash", str(self.script)], env=self.env, capture_output=True, text=True)

    def enroll(self):
        self.profile.write_text("{}")
        self.receipt.write_text("{}")
        self.managed.mkdir()
        self.system.mkdir()
        self.local.mkdir()
        for name in ("music", "camera"):
            write_trusted(self.system / (name + ".desktop"), self.app.format(command=name))
        write_trusted(self.managed / "music.desktop", self.app.format(command="signed-music"))
        write_trusted(self.local / "camera.desktop", self.app.format(command="camera") + "Hidden=true\n")
        # Stub for a separately installed Shell schema. Only this component
        # can know whether the other sections of a shared policy are valid.
        write_trusted(self.helper, """def valid_ui_policy(value):
    if not isinstance(value, dict) or value.get("version") != 1 or type(value.get("locked")) is not bool:
        return False
    if value.keys() - {"version", "locked", "allowedDesktopIds", "omamobile.quicksettings", "screenTime"}:
        return False
    if "screenTime" in value and not isinstance(value["screenTime"], dict):
        return False
    if value.get("omamobile.quicksettings", {}) not in ({}, {"tiles": {"dnd": {"toggle": "block"}}}):
        return False
    return value.get("allowedDesktopIds") in (None, ["music.desktop"], ["camera.desktop"], ["missing.desktop"])
""")

    def set_apps(self, *ids, locked=True):
        value = {"version": 1, "locked": locked, "allowedDesktopIds": list(ids),
                 "omamobile.quicksettings": {"tiles": {"dnd": {"toggle": "block"}}}}
        write_trusted(self.policy, json.dumps(value))
        return value

    def set_child(self, *ids, enabled=True):
        self.child.parent.mkdir(mode=0o755, exist_ok=True)
        write_trusted(self.child, json.dumps({"version": 1, "enabled": enabled, "allowed": list(ids)}))


class ApprovedLaunchTests(unittest.TestCase):
    contacts = "org.omamobile.Contacts.desktop"
    phone = "org.omamobile.Phone.desktop"
    launcher = "/usr/bin/omamobile-launch"
    hyprctl = "/usr/bin/hyprctl"

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.fixture = f = RefreshFixture(root, HERE / "fixtures" / "refresh-4.5.0")
        f.enroll()
        write_trusted(f.policy, '{"version":1,"locked":false}')
        f.set_child(self.contacts, self.phone)
        for name, command in ((self.contacts, "omaphone --contacts"), (self.phone, "omaphone")):
            for directory in (f.system, f.managed):
                write_trusted(directory / name, f.app.format(command=command))
        self.approved = runpy.run_path(str(visibility.RUNTIME))["launch_approved"]
        self.enterContext(patch.dict(self.approved.__globals__, {
            "POLICY": f.policy, "INSTALL": f.receipt, "LAUNCHER_POLICY": f.child, "HELPER": f.helper,
            "SYSTEM": f.system, "LOCAL": f.local, "DEFAULT_ENTRIES": f.managed, "TRUSTED_UID": os.getuid(),
        }))
        self.enterContext(patch.dict(os.environ, {
            "XDG_DATA_HOME": "/personal", "XDG_DATA_DIRS": "/local", "OMAMOBILE_HYPRCTL": "/untrusted",
        }))
        self.invoke = self.enterContext(patch("subprocess.run", autospec=True))
        self.direct = self.enterContext(patch("os.execv", autospec=True))
        self.placed = self.enterContext(patch("os.execve", autospec=True))

    @staticmethod
    def result(code, stdout=b"", stderr=b""):
        return subprocess.CompletedProcess([], code, stdout=stdout, stderr=stderr)

    def command(self, name):
        return ["/usr/bin/uwsm-app", "--", "/usr/bin/gio", "launch", str(self.fixture.system / name)]

    def assert_direct(self, name):
        argv = self.command(name)
        self.direct.assert_called_once_with(argv[0], ["uwsm-app", *argv[1:]])
        self.placed.assert_not_called()

    def test_repeated_taps_focus_the_mapped_app_without_another_launch(self):
        for _ in range(2):
            self.invoke.side_effect = [self.result(0, b"0x124a org.omamobile.Phone\n"), self.result(0, b"ok\n")]
            self.approved(self.phone)
        self.assertEqual(self.invoke.call_count, 4)
        for match, focus in zip(self.invoke.call_args_list[::2], self.invoke.call_args_list[1::2], strict=True):
            self.assertEqual(match.args[0], [self.launcher, "match", "org.omamobile.Phone"])
            env = match.kwargs["env"]
            self.assertEqual((env["XDG_DATA_HOME"], env["XDG_DATA_DIRS"], env["OMAMOBILE_HYPRCTL"]),
                             ("/usr/share", "/usr/share", self.hyprctl))
            self.assertEqual(focus.args[0], [self.hyprctl, "dispatch", 'hl.dsp.focus({ window = "address:0x124a" })'])
        self.direct.assert_not_called()
        self.placed.assert_not_called()

    def test_cold_launch_uses_native_placement_with_the_trusted_file_and_session_environment(self):
        self.invoke.return_value = self.result(1)
        self.approved(self.contacts)
        self.assertEqual(self.placed.call_args.args[:2],
                         (self.launcher, [self.launcher, "cmd", "--", *self.command(self.contacts)]))
        env = self.placed.call_args.args[2]
        self.assertEqual((env["XDG_DATA_HOME"], env["XDG_DATA_DIRS"], env["OMAMOBILE_HYPRCTL"]),
                         ("/personal", "/local", self.hyprctl))
        self.invoke.assert_called_once()
        self.direct.assert_not_called()

    def test_contacts_focuses_the_shared_window_then_delivers_the_tab_request(self):
        self.invoke.side_effect = [self.result(0, b"0xab org.omamobile.Phone\n"), self.result(0, b"ok\n")]
        self.direct.side_effect = lambda *_: self.assertEqual(self.invoke.call_count, 2)
        self.approved(self.contacts)
        self.assertEqual(self.invoke.call_args_list[0].args[0], [self.launcher, "match", "org.omamobile.Contacts"])
        self.assert_direct(self.contacts)

    def test_bad_match_and_unavailable_or_failed_focus_use_trusted_direct_launch(self):
        found = self.result(0, b"0xab org.omamobile.Phone\n")
        for effects in ([FileNotFoundError()], [subprocess.TimeoutExpired("match", 3)],
                        [self.result(1, stderr=b"matcher failed")], [self.result(0, b"0x0 Phone\n")],
                        [self.result(0, b'0xab" Phone\n')], [self.result(0, b"0xab Phone\n0xcd Phone\n")],
                        [found, subprocess.TimeoutExpired("hyprctl", 2)], [found, self.result(1)],
                        [found, self.result(0, b"error: client disappeared")]):
            with self.subTest(effects=effects):
                self.invoke.reset_mock()
                self.direct.reset_mock()
                self.invoke.side_effect = effects
                self.approved(self.phone)
                self.assertEqual(self.invoke.call_count, len(effects))
                self.assert_direct(self.phone)

    def test_denied_or_untrusted_contacts_does_not_match_focus_or_start(self):
        self.fixture.set_child(self.phone)
        with self.assertRaises(ValueError):
            self.approved(self.contacts)
        self.fixture.set_child(self.contacts)
        (self.fixture.system / self.contacts).chmod(0o666)
        with self.assertRaises(ValueError):
            self.approved(self.contacts)
        self.invoke.assert_not_called()
        self.placed.assert_not_called()
        self.direct.assert_not_called()


class LauncherTests(unittest.TestCase):
    def test_child_policy_intersects_image_and_keeps_trusted_recovery_app(self):
        f = self.fixture()
        f.enroll()
        f.set_apps("music.desktop")
        admin = "org.homenet.ParentalControl.desktop"
        write_trusted(f.system / admin, f.app.format(command="parent"))
        write_trusted(f.local / admin, f.app.format(command="spoof"))
        self.assert_refreshes(f)
        self.assertIn("Exec=parent %U", (f.apps / admin).read_text())
        for ids, music_visible in [(["music.desktop", "camera.desktop"], True), (["camera.desktop"], False), ([], False)]:
            f.set_child(*ids)
            self.assert_refreshes(f)
            self.assertIn("Hidden=" + str(not music_visible).lower(), (f.apps / "music.desktop").read_text())
            self.assertIn("Hidden=true", (f.apps / "camera.desktop").read_text())
            self.assertIn("Exec=parent %U", (f.apps / admin).read_text())
        for bad in ["{", '{"version":1,"enabled":false,"allowed":"bad"}',
                    '{"version":1,"enabled":true,"enabled":false,"allowed":[]}',
                    '{"version":true,"enabled":false,"allowed":[]}',
                    '{"version":1,"enabled":false,"allowed":["../music.desktop"]}']:
            write_trusted(f.child, bad)
            self.assert_refreshes(f)
            self.assertIn("Hidden=true", (f.apps / "music.desktop").read_text())
            self.assertIn("Exec=parent %U", (f.apps / admin).read_text())
        f.set_child(enabled=False)
        f.child.chmod(0o666)
        self.assert_refreshes(f)
        self.assertIn("Hidden=true", (f.apps / "music.desktop").read_text())
        f.child.chmod(0o644)
        self.assert_refreshes(f)
        self.assertIn("Exec=music %U", (f.apps / "music.desktop").read_text())
        f.set_child()
        f.child.unlink()
        self.assert_refreshes(f)
        self.assertIn("Exec=music %U", (f.apps / "music.desktop").read_text())
        write_trusted(f.policy, "{")
        self.assertNotEqual(f.run().returncode, 0)
        self.assertIn("Exec=parent %U", (f.apps / admin).read_text())
        (f.system / admin).unlink()
        self.assertNotEqual(f.run().returncode, 0)
        self.assertIn("Hidden=true", (f.apps / admin).read_text())

    def test_approval_is_rechecked_before_dispatch_and_uses_only_fixed_system_file(self):
        f = self.fixture()
        f.enroll()
        f.set_apps("music.desktop")
        f.set_child("music.desktop", "camera.desktop")
        command = runpy.run_path(str(visibility.RUNTIME))["launch_approved"]
        env = {"POLICY": f.policy, "INSTALL": f.receipt, "LAUNCHER_POLICY": f.child, "HELPER": f.helper,
               "SYSTEM": f.system, "LOCAL": f.local, "DEFAULT_ENTRIES": f.managed, "TRUSTED_UID": os.getuid()}
        with patch.dict(command.__globals__, env), patch("subprocess.run", side_effect=FileNotFoundError), patch("os.execv") as launch:
            command("music.desktop")
            launch.assert_called_once_with("/usr/bin/uwsm-app", ["uwsm-app", "--", "/usr/bin/gio", "launch", str(f.system / "music.desktop")])
            f.set_child("camera.desktop")
            for name in ("music.desktop", "camera.desktop", "../music.desktop"):
                with self.assertRaises(ValueError):
                    command(name)
            admin = "org.homenet.ParentalControl.desktop"
            write_trusted(f.system / admin, f.app.format(command="parent"))
            write_trusted(f.policy, "{")
            write_trusted(f.child, "{")
            command(admin)
            self.assertEqual(launch.call_args.args[1][-1], str(f.system / admin))
            self.assertEqual(launch.call_count, 2)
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
        admin = "org.homenet.ParentalControl.desktop"
        system[admin] = ("usr/share/applications/" + admin, trusted)
        changes, _ = visibility.entries(["music.desktop"], system, local, user, templates, "home/mobile")
        self.assertIn(b"Hidden=false", changes["usr/local/share/applications/" + admin])
        with self.assertRaises(ValueError):
            visibility.entries(["missing.desktop"], system, local, user, templates, "home/mobile")

    def test_child_selection_preserves_legacy_defaults_and_personal_desktop_files(self):
        f = self.fixture()
        f.enroll()
        f.set_apps("music.desktop", locked=False)
        f.apps.mkdir(parents=True)
        personal = f.apps / "custom.desktop"
        content = f.app.format(command="personal")
        personal.write_text(content)
        f.set_child("music.desktop", "camera.desktop", "custom.desktop")
        self.assert_refreshes(f)
        self.assertIn("Exec=music %U", (f.apps / "music.desktop").read_text())
        self.assertIn("Hidden=true", (f.apps / "camera.desktop").read_text())
        self.assertEqual(personal.read_text(), content)
        f.set_child(enabled=False)
        self.assert_refreshes(f)
        self.assertEqual((f.apps / "music.desktop").read_bytes(), (f.managed / "music.desktop").read_bytes())
        self.assertEqual(personal.read_text(), content)

    def test_refresh_rejects_modified_original(self):
        for fixture in ("refresh-4.5.0", "refresh-4.5.0-3-aarch64"):
            original = (HERE / "fixtures" / fixture).read_bytes()
            with self.subTest(fixture=fixture), self.assertRaisesRegex(ValueError, r"expected the Omarchy 4\.5\.0 original"):
                visibility.patched_refresh(original + b"\n")

    def fixture(self, name="refresh-4.5.0"):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return RefreshFixture(Path(directory.name), HERE / "fixtures" / name)

    def assert_refreshes(self, fixture):
        result = fixture.run()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_unenrolled_refresh_keeps_stock_templates_and_finishes(self):
        f = self.fixture()
        f.set_apps("camera.desktop")
        self.assert_refreshes(f)
        self.assertEqual((f.apps / "music.desktop").read_text(), "stock")
        self.assertEqual((f.apps / "Alacritty.desktop").read_text(), "stock terminal")
        self.assertTrue((f.root / "db-updated").is_file())
        self.assertTrue((f.root / "mise-ran").is_file())
        f.profile.write_text("{}")
        self.assertNotEqual(f.run().returncode, 0)
        self.assertEqual((f.apps / "music.desktop").read_text(), "stock")

    def test_signed_aarch64_release_uses_its_own_stock_and_managed_paths(self):
        f = self.fixture("refresh-4.5.0-3-aarch64")
        self.assert_refreshes(f)
        self.assertEqual((f.apps / "music.desktop").read_text(), "stock")
        self.assertEqual((f.apps / "Alacritty.desktop").read_text(), "stock terminal")
        f.enroll()
        f.set_apps("camera.desktop")
        self.assert_refreshes(f)
        self.assertIn("Hidden=true", (f.apps / "music.desktop").read_text())
        self.assertIn("Exec=camera %U", (f.apps / "camera.desktop").read_text())
        self.assertTrue((f.root / "db-updated").is_file())
        self.assertFalse((f.root / "mise-ran").exists())

    def test_locked_refresh_uses_live_ids_and_exact_system_commands(self):
        f = self.fixture()
        f.enroll()
        write_trusted(f.local / "music.desktop", f.app.format(command="untrusted"))
        f.apps.mkdir(parents=True)
        other = f.apps / "other.desktop"
        other.write_text(f.app.format(command="user-only"))
        f.set_apps("music.desktop")
        self.assert_refreshes(f)
        music, camera = (f.apps / "music.desktop"), (f.apps / "camera.desktop")
        self.assertIn("Exec=music %U", music.read_text())
        self.assertIn("Hidden=true", other.read_text())
        self.assertIn("Hidden=true", camera.read_text())
        f.set_apps("camera.desktop")
        self.assert_refreshes(f)
        self.assertIn("Hidden=true", music.read_text())
        self.assertIn("Exec=camera %U", camera.read_text())
        self.assertTrue((f.root / "db-updated").is_file())
        self.assertTrue((f.root / "mise-ran").is_file())

    def test_launcher_refresh_preserves_the_screen_time_section(self):
        f = self.fixture()
        f.enroll()
        doc = f.set_apps("camera.desktop")
        doc["screenTime"] = {"version": 1, "device": "example-phone", "enabled": True,
                             "timezone": "Etc/UTC", "blockedWindow": {"start": "22:30", "end": "07:00"},
                             "revision": 4, "override": None}
        write_trusted(f.policy, json.dumps(doc))
        self.assert_refreshes(f)
        self.assertIn("Exec=camera %U", (f.apps / "camera.desktop").read_text())
        self.assertIn("Hidden=true", (f.apps / "music.desktop").read_text())
        self.assertEqual(json.loads(f.policy.read_text()), doc)

    def test_queued_refresh_reads_policy_after_previous_refresh_releases_the_directory(self):
        f = self.fixture()
        f.enroll()
        f.set_apps("music.desktop")
        self.assert_refreshes(f)
        # Announce arrival at the actual lock. This distinguishes a queued
        # process from one still starting up independently of machine load.
        source = f.script.read_text().replace("        fcntl.flock(",
                    '        print("waiting", flush=True)\n        fcntl.flock(')
        f.script.write_text(source)
        descriptor = os.open(f.apps, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            with subprocess.Popen(["bash", str(f.script)], env=f.env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as child:
                try:
                    self.assertEqual(child.stdout.readline().strip(), "waiting")
                    f.set_apps("camera.desktop")
                finally:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
                _, errors = child.communicate(timeout=5)
                self.assertEqual(child.returncode, 0, errors)
        finally:
            os.close(descriptor)
        self.assertIn("Hidden=true", (f.apps / "music.desktop").read_text())
        self.assertIn("Exec=camera %U", (f.apps / "camera.desktop").read_text())

    def test_unlocked_and_old_policies_restore_image_masks(self):
        f = self.fixture()
        f.enroll()
        f.set_apps("camera.desktop")
        self.assert_refreshes(f)
        camera = f.apps / "camera.desktop"
        self.assertIn("Hidden=false", camera.read_text())
        f.set_apps("camera.desktop", locked=False)
        self.assert_refreshes(f)
        self.assertIn("Hidden=true", camera.read_text())
        music = f.apps / "music.desktop"
        self.assertEqual(music.read_bytes(), (f.managed / "music.desktop").read_bytes())
        write_trusted(f.policy, '{"version":1,"locked":true}')
        f.helper.unlink()
        self.assert_refreshes(f)
        self.assertIn("Hidden=true", camera.read_text())
        f.policy.unlink()
        self.assertNotEqual(f.run().returncode, 0)
        f.receipt.unlink()
        self.assert_refreshes(f)
        self.assertEqual(music.read_bytes(), (f.managed / "music.desktop").read_bytes())

    def test_refuses_invalid_docs_missing_untrusted_sources_and_protected_apps(self):
        f = self.fixture()
        f.enroll()
        f.set_apps("camera.desktop")
        self.assert_refreshes(f)
        music = f.apps / "music.desktop"
        doc = f.set_apps("music.desktop")
        for bad in ("[", "{}", json.dumps(dict(doc, allowedDesktopIds=[])),
                    json.dumps(dict(doc, allowedDesktopIds=["../music.desktop"])),
                    json.dumps(dict(doc, allowedDesktopIds=["music.desktop"] * 2)),
                    json.dumps(dict(doc, allowedDesktopIds=["missing.desktop"])),
                    json.dumps(dict(doc, unrelated=True)),
                    json.dumps(doc | {"omamobile.quicksettings": {"unexpected": True}})):
            write_trusted(f.policy, bad)
            self.assertNotEqual(f.run().returncode, 0)
            self.assertIn("Hidden=true", music.read_text())
            self.assertIn("Hidden=true", (f.apps / "camera.desktop").read_text())
        f.set_apps("music.desktop")
        for extra in ("Terminal=true", "OnlyShowIn=XFCE;", "NotShowIn=KDE;"):
            write_trusted(f.system / "music.desktop", f.app.format(command="music") + extra + "\n")
            self.assertNotEqual(f.run().returncode, 0)
        write_trusted(f.system / "music.desktop", f.app.format(command="music"))
        f.policy.chmod(0o666)
        self.assertNotEqual(f.run().returncode, 0)
        f.policy.chmod(0o644)
        f.helper.unlink()
        self.assertNotEqual(f.run().returncode, 0)
        self.assertIn("Hidden=true", music.read_text())


if __name__ == "__main__":
    unittest.main()

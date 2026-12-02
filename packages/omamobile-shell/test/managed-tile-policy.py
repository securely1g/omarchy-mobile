#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise the host builder and its agreement with the native policy reader."""
import importlib.util
from contextlib import nullcontext, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


MANAGED = Path(__file__).resolve().parents[1] / 'managed-ui'
SPEC = importlib.util.spec_from_file_location('managed_ui', MANAGED / 'managed-ui.py')
UI = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(UI)
OLD = 'Omarchy 4.0.6 / mobile shell 0.2.107'
NOVEMBER = UI.NOVEMBER_BASELINE
BASE = {'version': 1, 'locked': True}
APPS = ['org.example.Phone.desktop', 'Camera.desktop']
SCREEN_TIME = {'version': 1, 'device': 'example-phone', 'revision': 1, 'enabled': True,
               'timezone': 'Etc/UTC', 'blockedWindow': {'start': '22:30', 'end': '07:00'},
               'override': None}


def with_tiles(tiles):
    return {**BASE, UI.QUICK_SETTINGS: {'tiles': tiles}}


class ManagedTilePolicyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.policy = Path(directory.name) / 'parent-ui-policy.json'

    def write(self, value):
        self.policy.write_text(json.dumps(value))
        return self.policy

    def test_existing_build_and_policies(self):
        self.assertEqual(UI.bundle_policy(NOVEMBER, None, None), BASE)
        self.assertEqual(UI.bundle_policy(NOVEMBER, self.write(BASE), None), BASE)
        expected = {**BASE, 'allowedDesktopIds': APPS}
        self.assertEqual(UI.bundle_policy(NOVEMBER, None, APPS), expected)
        self.assertEqual(UI.bundle_policy(NOVEMBER, self.write(expected), None), expected)

    def test_tile_rules_preserved(self):
        policy = with_tiles({'mobile-data': {'toggle': 'allow', 'details': 'block'},
                             'bluetooth': {'toggle': 'hide'}, 'torch': {'toggle': 'allow'}})
        self.assertEqual(UI.bundle_policy(NOVEMBER, self.write(policy), None), policy)
        self.assertEqual(UI.bundle_policy(NOVEMBER, self.policy, APPS), {**policy, 'allowedDesktopIds': APPS})

    def test_schedule_bundles_with_tile_and_desktop_rules(self):
        policy = {**with_tiles({'wifi': {'details': 'hide'}}), 'screenTime': SCREEN_TIME}
        self.assertEqual(UI.bundle_policy(NOVEMBER, self.write(policy), APPS),
                         {**policy, 'allowedDesktopIds': APPS})

    def test_ui_overlay_preserves_live_schedule_on_install_and_rollback(self):
        for preexisting in (False, True):
            with self.subTest(preexisting=preexisting):
                self.policy.unlink(missing_ok=True)
                initial = {**BASE, 'locked': False, 'screenTime': {**SCREEN_TIME, 'revision': 5}}
                if preexisting:
                    self.write(initial)
                entry = UI.entry(self.policy.relative_to('/').as_posix(),
                                 UI.policy_bytes({**BASE, 'screenTime': SCREEN_TIME}), None, 0o644)
                bundle = self.policy.parent / 'bundle.json'
                bundle.write_text(json.dumps({'version': 1, 'baseline': NOVEMBER, 'files': [entry]}))
                args = SimpleNamespace(bundle=bundle, shell_root=self.policy.parent)
                with (patch.object(UI.os, 'geteuid', return_value=0), patch.object(UI.os, 'chown'),
                      patch.object(UI, 'trusted'), patch.object(UI, 'require_shell_stopped'),
                      patch.object(UI, 'STATE', self.policy.parent / 'state'),
                      patch.object(UI, 'BACKUPS', self.policy.parent / 'backups'),
                      patch.object(UI, 'POLICY', self.policy),
                      patch.object(UI, 'target_path', return_value=self.policy), redirect_stdout(io.StringIO())):
                    UI.install(args)
                    live = UI.read_ui_policy(self.policy)
                    self.assertTrue(live['locked'])
                    self.assertEqual(live['screenTime'], initial['screenTime'] if preexisting else SCREEN_TIME)
                    granted = {**SCREEN_TIME, 'revision': 6, 'override': {
                        'startsAt': '2030-01-01T22:30:00Z', 'expiresAt': '2030-01-01T23:00:00Z'}}
                    self.write({**live, 'screenTime': granted})
                    UI.rollback()
                    self.assertEqual(UI.read_ui_policy(self.policy),
                                     {**BASE, 'locked': False, 'screenTime': granted})

    def test_desktop_policy_composition_preserves_deployment_allowlist(self):
        policy = {**with_tiles({'wifi': {'details': 'block'}}), 'allowedDesktopIds': APPS}
        self.assertEqual(UI.bundle_policy(NOVEMBER, self.write(policy), APPS), policy)
        self.assertEqual(UI.bundle_policy(NOVEMBER, self.policy, list(reversed(APPS))), policy)
        with self.assertRaisesRegex(RuntimeError, 'Conflicting'):
            UI.bundle_policy(NOVEMBER, self.policy, ['Other.desktop'])

    def test_lte_variant_requires_the_complete_mobile_package(self):
        patches = MANAGED / 'ui-patches'
        record = UI.baseline_record(patches)
        stock = record['files']
        variants = record['mobile_shell_variants']['0.2.158.8']
        self.assertEqual(set(variants), {UI.PLUGINS + 'omamobile.launcher/Launcher.qml',
                                         UI.PLUGINS + 'omamobile.quicksettings/BluetoothPanel.qml',
                                         UI.PLUGINS + 'omamobile.quicksettings/QuickSettings.qml'})
        lte = {**stock, **variants}
        label, _ = UI.select_baseline(patches, lte)
        self.assertEqual(label, UI.NOVEMBER_LTE_BASELINE)
        self.assertEqual(UI.bundle_policy(label, None, APPS), {**BASE, 'allowedDesktopIds': APPS})
        for key in variants:
            with self.subTest(path=key), self.assertRaisesRegex(RuntimeError, 'qualified'):
                UI.select_baseline(patches, {**lte, key: stock[key]})

    def test_build_requires_the_qualified_shell_files(self):
        patches = MANAGED / 'ui-patches'
        files = json.loads((patches / 'qualified-baseline.json').read_text())['files']
        self.assertEqual(UI.select_baseline(patches, files)[0], NOVEMBER)
        background = UI.CORE + 'plugins/background/Background.qml'
        # The original Background.qml from the retired 4.0.6 / 0.2.107 image.
        legacy_hash = 'e4a1b52cebd9c85715d817de3156d7923014958da02253b6d2c4a9b32eb97d40'
        for hashes in ({**files, background: legacy_hash},
                       {path: digest for path, digest in files.items() if path != background}):
            with self.assertRaisesRegex(RuntimeError, 'qualified'):
                UI.select_baseline(patches, hashes)

    def test_old_prebuilt_bundle_is_rejected_even_without_an_allowlist(self):
        entry = UI.entry(UI.POLICY.relative_to('/').as_posix(), json.dumps(BASE).encode(), None, 0o644)
        bundle = self.write({'version': 1, 'baseline': OLD, 'files': [entry]})
        with self.assertRaisesRegex(RuntimeError, 'Unsupported managed UI baseline'):
            UI.read_bundle(bundle)

    def test_installed_policy_can_be_unlocked_but_a_bundle_starts_locked(self):
        policy = {**with_tiles({'torch': {'toggle': 'allow'}}), 'locked': False}
        self.assertEqual(UI.read_ui_policy(self.write(policy)), policy)
        with self.assertRaisesRegex(RuntimeError, 'start with a locked policy'):
            UI.bundle_policy(NOVEMBER, self.policy, None)

    def test_malformed_and_oversize_policy_rejected_before_packaging(self):
        self.policy.write_text('{"version":1,"locked":true,"screenTime":{"enabled":true,"enabled":false}}')
        with self.assertRaisesRegex(RuntimeError, 'Duplicate'):
            UI.bundle_policy(NOVEMBER, self.policy, None)
        self.policy.write_bytes(b'{')
        with self.assertRaises(ValueError):
            UI.bundle_policy(NOVEMBER, self.policy, None)
        self.policy.write_bytes(json.dumps(BASE).encode().ljust(UI.MAX_POLICY + 1))
        with self.assertRaisesRegex(RuntimeError, 'too large'):
            UI.bundle_policy(NOVEMBER, self.policy, None)

    def test_install_refuses_rehashed_invalid_policy_before_creating_a_backup(self):
        payload = json.dumps(with_tiles({'wifi': {'details': 'unknown'}})).encode()
        entry = UI.entry(UI.POLICY.relative_to('/').as_posix(), payload, None, 0o644)
        bundle = self.policy.parent / 'bundle.json'
        bundle.write_text(json.dumps({'version': 1, 'baseline': NOVEMBER, 'files': [entry]}))
        args = SimpleNamespace(bundle=bundle, shell_root=self.policy.parent)
        with (patch.object(UI.os, 'geteuid', return_value=0), patch.object(UI, 'trusted'),
              patch.object(UI, 'policy_lock', return_value=nullcontext()),
              patch.object(UI, 'STATE', self.policy.parent / 'state'),
              patch.object(UI, 'require_shell_stopped'), patch.object(Path, 'mkdir') as mkdir,
              patch.object(UI, 'atomic_write') as write):
            with self.assertRaisesRegex(RuntimeError, 'Invalid managed UI policy'):
                UI.install(args)
            mkdir.assert_not_called()
            write.assert_not_called()

    def test_status_reads_current_policy_and_reports_invalid_configuration_as_locked(self):
        state = self.policy.parent / 'install.json'
        state.write_text(json.dumps({'files': [], 'backup': 'fixture'}))
        with (patch.object(UI.os, 'geteuid', return_value=0), patch.object(UI, 'trusted'),
              patch.object(UI, 'POLICY', self.policy), patch.object(UI, 'STATE', state)):
            self.write({**with_tiles({'wifi': {'details': 'hide'}}), 'locked': False})
            with redirect_stdout(io.StringIO()) as output:
                UI.status()
            self.assertFalse(json.loads(output.getvalue())['locked'])
            self.write(with_tiles({'torhc': {'toggle': 'allow'}}))
            with redirect_stdout(io.StringIO()) as output, self.assertRaisesRegex(RuntimeError, 'integrity'):
                UI.status()
            report = json.loads(output.getvalue())
            self.assertTrue(report['locked'])
            self.assertFalse(report['policy_valid'])

    def test_host_and_shell_agree_on_schema(self):
        values = [(BASE, True), (with_tiles({}), True), ({**BASE, 'unknown': True}, False),
                  (with_tiles({'unknown': {}}), False), (with_tiles({'constructor': {}}), False),
                  ({**BASE, 'allowedDesktopIds': ['../x.desktop']}, False),
                  ({**with_tiles({}), 'allowedDesktopIds': APPS}, True)]
        for tile in sorted(UI.TILE_IDS):
            for action in ('toggle', 'details'):
                for mode in ('allow', 'block', 'hide', 'show', None, 1, {}, []):
                    allowed = (action == 'toggle' or tile in UI.DETAIL_TILES) and mode in ('allow', 'block', 'hide')
                    values.append((with_tiles({tile: {action: mode}}), allowed))
        for section, valid in [
            ({'mobileData': {'details': 'block'}}, True),
            ({'tiles': {'mobile-data': {}}, 'mobileData': {}}, False),
            ({'tiles': {'wifi': []}}, False), ({'tiles': {'wifi': {'other': 'allow'}}}, False),
            ({'tiles': []}, False), ({'tiles': {'wifi': {}}, 'tilez': {}}, False), (None, False)
        ]:
            values.append(({**BASE, UI.QUICK_SETTINGS: section}, valid))
        for section in (SCREEN_TIME, {**SCREEN_TIME, 'enabled': False}, None, True, [], 'off'):
            values.append(({**with_tiles({'torch': {'toggle': 'allow'}}), 'screenTime': section},
                           isinstance(section, dict)))
        js = """
const fs = require('node:fs'), vm = require('node:vm');
const policy = vm.createContext({});
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8').replace('.pragma library', ''), policy);
const inputs = JSON.parse(fs.readFileSync(0, 'utf8'));
console.log(JSON.stringify(inputs.map(value => policy.parse(JSON.stringify(value)).valid)));
"""
        outputs = subprocess.run(['node', '-e', js, str(MANAGED / 'ui-policy' / 'Policy.js')],
                                 input=json.dumps([p for p, _ in values]), text=True,
                                 capture_output=True, check=True)
        shell = json.loads(outputs.stdout)
        self.assertEqual(len(values), len(shell))
        for (policy, expected), shell_valid in zip(values, shell):
            with self.subTest(policy=policy):
                self.assertEqual(UI.valid_ui_policy(policy), expected)
                self.assertEqual(shell_valid, expected)


if __name__ == '__main__':
    unittest.main()

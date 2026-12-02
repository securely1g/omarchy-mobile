#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build and install a hash-checked parent-managed native shell overlay."""
import argparse
import base64
from contextlib import contextmanager
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile

STATE = Path('/etc/omamobile/parent-ui-install.json')
POLICY = Path('/etc/omamobile/parent-ui-policy.json')
BACKUPS = Path('/var/lib/omamobile-parent-ui-backups')
HELPER = 'usr/local/libexec/omarch-phone-managed-ui'
HOOK = 'etc/pacman.d/hooks/00-parent-managed-ui.hook'
CORE = 'usr/share/omarchy/shell/'
PLUGINS = 'usr/share/omamobile/shell/plugins/'
SHARED = 'usr/share/omamobile/managed-ui/'
MAX_BUNDLE = 16 * 1024 * 1024
MAX_POLICY = 65536
NOVEMBER_BASELINE = 'Omarchy 4.5.0 / mobile shell 0.2.132'
NOVEMBER_LTE_BASELINE = 'Omarchy 4.5.0 / mobile shell 0.2.158.8'
SUPPORTED_BASELINES = {NOVEMBER_BASELINE, NOVEMBER_LTE_BASELINE}
DESKTOP_ALLOWLIST_BASELINES = SUPPORTED_BASELINES
QUICK_SETTINGS = 'omamobile.quicksettings'
TILE_IDS = frozenset('wifi bluetooth mobile-data airplane hotspot dnd torch rotation-lock '
                     'location nfc battery-saver dark-theme night-light stay-awake mic screenshot '
                     'screen-record fingerprint keyboard clipboard dictation'.split())
DETAIL_TILES = {'wifi', 'bluetooth', 'mobile-data', 'hotspot', 'dark-theme', 'dictation'}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def valid_quick_settings(section):
    if type(section) is not dict or section.keys() - {'tiles', 'mobileData'}:
        return False
    tiles = section.get('tiles', {})
    if type(tiles) is not dict or tiles.keys() - TILE_IDS:
        return False
    if 'mobileData' in section:
        if 'mobile-data' in tiles:
            return False
        tiles = {**tiles, 'mobile-data': section['mobileData']}
    for tile_id, actions in tiles.items():
        allowed_actions = {'toggle', 'details'} if tile_id in DETAIL_TILES else {'toggle'}
        if (type(actions) is not dict or actions.keys() - allowed_actions
                or any(mode not in ('allow', 'block', 'hide') for mode in actions.values())):
            return False
    return True


def valid_desktop_ids(desktop_ids):
    return (type(desktop_ids) is list and 1 <= len(desktop_ids) <= 32
            and all(type(item) is str and re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9_.-]*\.desktop', item)
                    and len(item) <= 128 for item in desktop_ids)
            and len(set(desktop_ids)) == len(desktop_ids))


def valid_ui_policy(policy):
    if (type(policy) is not dict or type(policy.get('version')) is not int
            or policy['version'] != 1 or type(policy.get('locked')) is not bool):
        return False
    if policy.keys() - {'version', 'locked', 'allowedDesktopIds', QUICK_SETTINGS, 'screenTime'}:
        return False
    if 'screenTime' in policy and type(policy['screenTime']) is not dict:
        return False
    if QUICK_SETTINGS in policy and not valid_quick_settings(policy[QUICK_SETTINGS]):
        return False
    return 'allowedDesktopIds' not in policy or valid_desktop_ids(policy['allowedDesktopIds'])


def parse_ui_policy(data):
    require(len(data) <= MAX_POLICY, 'Managed UI policy is too large')
    # Rewriting duplicate keys would silently change what the enrolled helper
    # treats as an invalid schedule into a valid last-key-wins decision.
    def unique_fields(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), 'Duplicate managed policy field')
        return result
    policy = json.loads(data.decode('utf-8'), object_pairs_hook=unique_fields)
    require(valid_ui_policy(policy), 'Invalid managed UI policy')
    return policy


def read_ui_policy(path):
    with path.open('rb') as stream:
        return parse_ui_policy(stream.read(MAX_POLICY + 1))


def policy_bytes(policy):
    data = (json.dumps(policy, separators=(',', ':'), allow_nan=False) + '\n').encode()
    require(len(data) <= MAX_POLICY, 'Managed UI policy is too large')
    return data


def bundle_policy(baseline, policy_path, desktop_ids):
    require(baseline in SUPPORTED_BASELINES, 'Unsupported managed UI baseline')
    policy = read_ui_policy(policy_path) if policy_path is not None else {'version': 1, 'locked': True}
    require(policy['locked'], 'Bundle must start with a locked policy')
    if desktop_ids is not None:
        require(valid_desktop_ids(desktop_ids), 'Invalid managed UI policy')
        if 'allowedDesktopIds' in policy:
            require(set(policy['allowedDesktopIds']) == set(desktop_ids), 'Conflicting managed desktop allowlists')
        else:
            policy['allowedDesktopIds'] = desktop_ids
    return policy


def allowed_path(value):
    require(isinstance(value, str), 'Invalid bundle path')
    path = PurePosixPath(value)
    require(not path.is_absolute() and '..' not in path.parts and str(path) == value, 'Unsafe bundle path')
    require(value.startswith((CORE, PLUGINS, SHARED)) or value in (str(POLICY).lstrip('/'), HELPER, HOOK), 'Unexpected bundle target')
    return value


def read_bundle(path):
    source = Path(path)
    require(source.is_file() and not source.is_symlink(), 'UI bundle must be a regular file')
    with source.open('rb') as stream:
        data = stream.read(MAX_BUNDLE + 1)
    require(len(data) <= MAX_BUNDLE, 'UI bundle is too large')
    value = json.loads(data)
    require(isinstance(value, dict) and type(value.get('version')) is int and value.get('version') == 1 and isinstance(value.get('files'), list), 'Invalid UI bundle')
    require(isinstance(value.get('baseline'), str) and value['baseline'] in SUPPORTED_BASELINES,
            'Unsupported managed UI baseline')
    require(1 <= len(value['files']) <= 64, 'Invalid UI bundle file count')
    seen = set()
    for item in value['files']:
        require(isinstance(item, dict), 'Invalid UI file entry')
        logical = allowed_path(item.get('path'))
        require(logical not in seen, 'Duplicate UI bundle target')
        seen.add(logical)
        payload = base64.b64decode(item['data'], validate=True)
        require(digest(payload) == item['after_sha256'], 'Corrupt UI bundle payload')
        require(item['mode'] in (0o644, 0o755), 'Unexpected UI file mode')
        before = item['before_sha256']
        require(before is None or (isinstance(before, str) and len(before) == 64 and all(c in '0123456789abcdef' for c in before)), 'Invalid original-file hash')
    return value


def target_path(logical, shell_root):
    allowed_path(logical)
    if logical.startswith(CORE):
        return shell_root / logical.removeprefix(CORE)
    return Path('/') / logical


def trusted(path, missing=False):
    current = Path(path)
    while True:
        if current.exists() or current.is_symlink():
            info = current.lstat()
            require(not current.is_symlink() and info.st_uid == 0 and not info.st_mode & 0o022, f'Untrusted system path: {current}')
        else:
            require(missing, f'Missing system path: {current}')
        if current == current.parent:
            break
        current = current.parent


def atomic_write(path, data, mode):
    trusted(path, missing=True)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    descriptor, temporary = tempfile.mkstemp(prefix='.parent-ui-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(temporary, 0, 0)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def patch_paths(patches):
    require(patches, 'Native UI patches are missing')
    paths = set()
    for patch in patches:
        for line in patch.read_text().splitlines():
            if line.startswith('+++ b/'):
                logical = allowed_path(line[6:].split('\t')[0])
                require(logical.startswith((CORE, PLUGINS)), 'Patch must target an existing shell file')
                paths.add(logical)
    return paths


def baseline_record(patch_root):
    return json.loads((patch_root / 'qualified-baseline.json').read_text())


def select_baseline(patch_root, captured):
    record = baseline_record(patch_root)
    patches = sorted(patch_root.glob('*.patch'))
    require(patch_paths(patches) == set(record['files']),
            'Qualified baseline does not match the native patch set')
    layouts = {record['mobile_shell_version']: record['files']}
    for version, overrides in record['mobile_shell_variants'].items():
        require(overrides.keys() <= record['files'].keys(), 'Unknown file in qualified shell variant')
        layouts[version] = {**record['files'], **overrides}
    versions = [version for version, hashes in layouts.items() if hashes == captured]
    require(len(versions) == 1, 'Original shell files do not match a qualified Omarchy 4.5.0 baseline')
    return f"Omarchy {record['omarchy_version']} / mobile shell {versions[0]}", patches


def build(args, *, image_desktop_ids=None):
    here = Path(__file__).resolve().parent
    patch_root = here / 'ui-patches'
    output = args.output.resolve()
    require(not output.exists() and not output.is_symlink(), 'Bundle output already exists')
    paths = sorted(baseline_record(patch_root)['files'])
    originals = {}
    for logical in paths:
        original = args.baseline / allowed_path(logical)
        if not original.exists():
            continue
        require(original.is_file() and not original.is_symlink(), f'Invalid baseline file: {logical}')
        originals[logical] = original.read_bytes()
    hashes = {logical: digest(data) for logical, data in originals.items()}
    baseline, patches = select_baseline(patch_root, hashes)
    desktop_ids = getattr(args, 'allowed_desktop_ids', None)
    if image_desktop_ids is not None:
        desktop_ids = image_desktop_ids
    policy = bundle_policy(baseline, getattr(args, 'policy', None), desktop_ids)
    entries = []
    with tempfile.TemporaryDirectory(prefix='parent-ui-build-') as work:
        stage = Path(work)
        for logical in paths:
            destination = stage / logical
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(originals[logical])
        for patch in patches:
            subprocess.run(['patch', '--batch', '--forward', '--fuzz=0', '-p1', '--directory', str(stage), '-i', str(patch.resolve())], check=True, capture_output=True, text=True)
        for logical in paths:
            payload = (stage / logical).read_bytes()
            require(payload != originals[logical], f'Patch did not change {logical}')
            entries.append(entry(logical, payload, hashes[logical], 0o644))
    for source in sorted((here / 'ui-policy').iterdir()):
        require(source.is_file() and source.suffix in ('.qml', '.js', '') and not source.is_symlink(), 'Unexpected shared policy file')
        entries.append(entry(SHARED + source.name, source.read_bytes(), None, 0o644))
    policy_data = policy_bytes(policy)
    entries.append(entry(str(POLICY).lstrip('/'), policy_data, None, 0o644))
    entries.append(entry(HELPER, Path(__file__).read_bytes(), None, 0o755))
    hook = '''[Trigger]
Operation = Upgrade
Operation = Remove
Type = Package
Target = omarchy
Target = omamobile-shell
Target = omamobile-omarchy

[Action]
Description = Protect the parent-managed phone UI until its overlay is requalified
When = PreTransaction
Exec = /usr/local/libexec/omarch-phone-managed-ui preflight-update
AbortOnFail
'''
    entries.append(entry(HOOK, hook.encode(), None, 0o644))
    value = {'version': 1, 'built_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
             'baseline': baseline, 'files': entries}
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('x') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')
    read_bundle(output)
    print(json.dumps({'bundle': str(output), 'sha256': digest(output.read_bytes()),
                      'baseline': baseline, 'files': len(entries)}))


def capture(args):
    here = Path(__file__).resolve().parent
    paths = sorted(baseline_record(here / 'ui-patches')['files'])
    for logical in paths:
        allowed_path(logical)
    require(not args.output.exists() and not args.output.is_symlink(), 'Capture output already exists')
    require(args.host and not args.host.startswith('-') and not any(c.isspace() for c in args.host), 'Invalid SSH host')
    remote = "import base64,json; from pathlib import Path; paths=" + repr(paths) + "; print(json.dumps({p:base64.b64encode((Path('/')/p).read_bytes()).decode() for p in paths if (Path('/')/p).is_file()}))"
    command = ['ssh', '-o', 'BatchMode=yes', '-o', 'ControlMaster=no', '-o', 'ControlPath=none', '-o', 'ConnectTimeout=8', '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=2']
    if args.identity:
        command += ['-i', str(args.identity)]
    if args.port is not None:
        require(1 <= args.port <= 65535, 'Invalid SSH port')
        command += ['-p', str(args.port)]
    command += [args.host, 'sudo -n python3 -']
    result = subprocess.run(command, input=remote, text=True, capture_output=True, check=True)
    records = json.loads(result.stdout)
    require(set(records) == set(paths), 'Incomplete vendor capture')
    args.output.mkdir(parents=True, mode=0o700)
    for logical, encoded in records.items():
        destination = args.output / logical
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(base64.b64decode(encoded, validate=True))
    print(json.dumps({'baseline': str(args.output), 'files': len(records), 'device_changed': False}))


def test_bundle(args):
    bundle = read_bundle(args.bundle)
    tests = args.test_root / 'tests'
    ui_tests = sorted((args.test_root / 'ui-tests').glob('*.mjs'))
    require(tests.is_dir() and ui_tests, 'Expected Python and native UI integration tests')
    with tempfile.TemporaryDirectory(prefix='parent-ui-test-') as work:
        root = Path(work)
        for item in bundle['files']:
            target = root / item['path']
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(base64.b64decode(item['data'], validate=True))
        environment = dict(os.environ)
        environment['OMARCH_UI_TEST_ROOT'] = str(root)
        environment['PHONE_UI_TEST_PATCHED_ROOT'] = str(root)
        environment['OMARCH_UI_POLICY_FILE'] = str(root / SHARED / 'Policy.js')
        subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', str(tests), '-v'], env=environment, check=True)
        subprocess.run(['node', '--test', *map(str, ui_tests)], env=environment, check=True)


def entry(logical, payload, before, mode):
    return {'path': logical, 'before_sha256': before, 'after_sha256': digest(payload), 'mode': mode, 'data': base64.b64encode(payload).decode()}


def require_shell_stopped(shell_root):
    for process in Path('/proc').iterdir():
        if not process.name.isdigit():
            continue
        try:
            executable = os.readlink(process / 'exe')
            if Path(executable).name not in ('qs', 'quickshell'):
                continue
            arguments = (process / 'cmdline').read_bytes()
            environment = (process / 'environ').read_bytes().split(b'\0')
            same_root = str(shell_root).encode() in arguments
            same_root = same_root or ('OMARCHY_PATH=' + str(shell_root.parent)).encode() in environment
            require(not same_root, 'Stop the affected Quickshell before changing its managed UI files')
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue


@contextmanager
def policy_lock():
    # Screen Time sync and migration use this same stable lock across atomic renames.
    lock = POLICY.with_name('.parent-ui-policy.lock')
    trusted(lock, missing=True)
    if not lock.parent.exists():
        lock.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    descriptor = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def install(args):
    require(os.geteuid() == 0, 'Install requires parent/root administration')
    with policy_lock():
        install_locked(args)


def install_locked(args):
    trusted(STATE, missing=True)
    require(not STATE.exists(), 'A managed UI overlay is already installed; check status or roll it back first')
    bundle = read_bundle(args.bundle)
    root = args.shell_root.resolve()
    trusted(root)
    require_shell_stopped(root)
    planned = []
    for item in bundle['files']:
        target = target_path(item['path'], root)
        trusted(target, missing=True)
        before = item['before_sha256']
        if before is not None:
            require(target.is_file() and digest(target.read_bytes()) == before, f'Unqualified shell version/file: {target}')
        if target == POLICY:
            policy = parse_ui_policy(base64.b64decode(item['data'], validate=True))
            require(policy['locked'], 'Bundle must start with a locked policy')
            for desktop_id in policy.get('allowedDesktopIds', []):
                path = Path('/usr/share/applications') / desktop_id
                trusted(path)
                require(path.is_file(), f'Allowed app must have a system desktop file: {desktop_id}')
            if target.exists():
                require(target.is_file(), 'Managed parent policy must be a regular file')
                live = read_ui_policy(target)
                if 'screenTime' in live:
                    policy['screenTime'] = live['screenTime']
                    item = entry(item['path'], policy_bytes(policy), before, item['mode'])
        elif before is None:
            require(not target.exists(), f'New managed file already exists: {target}')
        planned.append((item, target))
    planned.sort(key=lambda pair: 0 if pair[0]['path'].startswith(SHARED) or pair[1] == POLICY else 1)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    backup = BACKUPS / stamp
    trusted(backup, missing=True)
    backup.mkdir(parents=True, mode=0o700)
    os.chmod(backup.parent, 0o700)
    record = {'version': 1, 'bundle_sha256': digest(args.bundle.read_bytes()), 'backup': str(backup), 'shell_root': str(root), 'files': []}
    for index, (item, target) in enumerate(planned):
        old = target.exists()
        saved = backup / str(index)
        if old:
            saved.write_bytes(target.read_bytes())
            saved.chmod(0o600)
        record['files'].append({'target': str(target), 'existed': old, 'old_mode': target.stat().st_mode & 0o777 if old else None, 'backup_file': str(saved) if old else None, 'after_sha256': item['after_sha256'], 'dynamic_policy': target == POLICY})
    (backup / 'record.json').write_text(json.dumps(record, indent=2) + '\n')
    (backup / 'record.json').chmod(0o600)
    changed = []
    try:
        for (item, target), old in zip(planned, record['files']):
            atomic_write(target, base64.b64decode(item['data'], validate=True), item['mode'])
            changed.append(old)
        atomic_write(STATE, (json.dumps(record, indent=2) + '\n').encode(), 0o600)
    except BaseException:
        for old in reversed(changed):
            restore_one(old)
        raise
    print(json.dumps({'installed': True, 'backup': str(backup), 'files': len(planned), 'restart_required': True, 'policy': str(POLICY)}))


def restore_one(item):
    target = Path(item['target'])
    if item['existed']:
        saved = Path(item['backup_file'])
        trusted(saved)
        atomic_write(target, saved.read_bytes(), item['old_mode'])
    else:
        trusted(target, missing=True)
        target.unlink(missing_ok=True)


def status():
    require(os.geteuid() == 0, 'Status requires parent/root administration')
    trusted(STATE)
    record = json.loads(STATE.read_text())
    changed = []
    for item in record['files']:
        target = Path(item['target'])
        trusted(target)
        if not item['dynamic_policy'] and digest(target.read_bytes()) != item['after_sha256']:
            changed.append(str(target))
    try:
        policy = read_ui_policy(POLICY)
        valid = True
    except (ValueError, RuntimeError):
        policy = {}
        valid = False
    result = {'installed': True, 'source_files_match': not changed, 'changed_files': changed, 'policy_valid': valid, 'locked': policy.get('locked', True) if valid else True, 'backup': record['backup']}
    print(json.dumps(result))
    require(not changed and valid, 'Managed UI integrity check failed')


def rollback():
    require(os.geteuid() == 0, 'Rollback requires parent/root administration')
    with policy_lock():
        rollback_locked()


def rollback_locked():
    trusted(STATE)
    record = json.loads(STATE.read_text())
    require_shell_stopped(Path(record['shell_root']))
    restored_policy = None
    for item in record['files']:
        target = Path(item['target'])
        trusted(target)
        require(item['dynamic_policy'] or digest(target.read_bytes()) == item['after_sha256'], f'Shell file changed since install; review before rollback: {target}')
        if target == POLICY:
            live = read_ui_policy(target)
            previous = {'version': 1, 'locked': False}
            if item['existed']:
                saved = Path(item['backup_file'])
                trusted(saved)
                previous = read_ui_policy(saved)
                previous.pop('screenTime', None)
            if 'screenTime' in live:
                previous['screenTime'] = live['screenTime']
            if item['existed'] or 'screenTime' in live:
                restored_policy = policy_bytes(previous)
    for item in reversed(record['files']):
        if Path(item['target']) == POLICY and restored_policy is not None:
            atomic_write(POLICY, restored_policy, item['old_mode'] or 0o644)
        else:
            restore_one(item)
    STATE.unlink()
    print(json.dumps({'rolled_back': True, 'restart_required': True, 'backup_retained': record['backup']}))


def main(*, test_root=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    command = commands.add_parser('capture')
    command.add_argument('--host', required=True)
    command.add_argument('--output', type=Path, required=True)
    command.add_argument('--identity', type=Path)
    command.add_argument('--port', type=int)
    command = commands.add_parser('test')
    command.add_argument('--bundle', type=Path, required=True)
    command.add_argument('--test-root', type=Path, default=test_root, required=test_root is None,
                         help='Directory containing the Python and native UI integration tests')
    command = commands.add_parser('build')
    command.add_argument('--baseline', type=Path, required=True)
    command.add_argument('--output', type=Path, required=True)
    command.add_argument('--policy', type=Path, help='Initial locked parent-ui-policy.json to include in the overlay')
    command.add_argument('--allow-desktop-id', dest='allowed_desktop_ids', action='append',
                         help='Restrict managed launches to these /usr/share/applications entries (repeatable)')
    command = commands.add_parser('install')
    command.add_argument('--bundle', type=Path, required=True)
    command.add_argument('--shell-root', type=Path, default=Path('/usr/share/omarchy/shell'))
    commands.add_parser('status')
    commands.add_parser('rollback')
    commands.add_parser('preflight-update')
    args = parser.parse_args()
    if args.command == 'capture':
        capture(args)
    elif args.command == 'test':
        test_bundle(args)
    elif args.command == 'build':
        build(args)
    elif args.command == 'install':
        install(args)
    elif args.command == 'status':
        status()
    elif args.command == 'rollback':
        rollback()
    else:
        require(not STATE.exists(), 'Parent-managed UI is installed. Roll back/requalify the UI overlay before changing shell packages; see the parent setup guide.')


def cli(*, test_root=None):
    try:
        main(test_root=test_root)
    except (RuntimeError, ValueError, OSError, subprocess.CalledProcessError) as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(cli())

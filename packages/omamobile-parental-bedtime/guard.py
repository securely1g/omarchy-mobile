#!/usr/bin/python3 -I
# SPDX-License-Identifier: MIT
"""Install and recover the separately packaged native bedtime overlay."""

import argparse
import base64
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


LIB = "/usr/lib/omamobile-parental-bedtime"
BUNDLE = LIB + "/overlay.json"
READER = LIB + "/reader.py"
RECEIPT = "/etc/omamobile/parental-bedtime-install.json"
PARENT_UI_POLICY = "/etc/omamobile/parent-ui-policy.json"
STATE = "/var/lib/omamobile-parental-bedtime"
JOURNAL = STATE + "/transaction.json"
BACKUPS = STATE + "/originals"
APP_STATE = "/var/lib/omamobile-parental-control"
BEDTIME = APP_STATE + "/bedtime.json"
QUICKSHELL_ROOT = "/usr/share/omarchy/shell"
QML = QUICKSHELL_ROOT + "/plugins/lock/"
PAM = "/etc/pam.d/"
BASES = (
    QML + "ScreenTimeGuard.qml", QML + "ScreenTimeDecision.js",
    PAM + "omarch-phone-screen-password-base", PAM + "omarch-phone-screen-fingerprint-base",
)
TARGETS = BASES + (
    PAM + "omarchy-lock-password", PAM + "omarchy-lock-fingerprint",
    QML + "LockView.qml", QML + "Service.qml",
)
MANAGED_CONFLICTS = (
    "/etc/omamobile/parent-screen-install.json",
    "/etc/omamobile/parent-screen-enrollment.json",
    "/etc/omamobile/managed-profile",
    "/etc/omamobile/image-profile.json",
    "/usr/local/libexec/omarch-phone-screen-time",
)
SHA256 = re.compile(r"[0-9a-f]{64}")
TIME = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]")
MAX_FILE = 1024 * 1024
PUBLIC_MODE = 0o644


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def is_hash(value):
    return type(value) is str and SHA256.fullmatch(value) is not None


def unique_fields(pairs):
    fields = {}
    for name, value in pairs:
        require(name not in fields, "Duplicate transaction field")
        fields[name] = value
    return fields


def parse(data):
    return json.loads(data, object_pairs_hook=unique_fields)


def packed(record):
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def require_shell_stopped():
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            name = (entry / "comm").read_text().strip()
            executable = (entry / "exe").readlink().name.removesuffix(" (deleted)")
        except (FileNotFoundError, ProcessLookupError):
            continue
        if {name, executable} & {"quickshell", "qs", "omarchy-shell", "omamobile-shell"}:
            arguments = (entry / "cmdline").read_bytes().split(b"\0")
            if b"ipc" not in arguments and arguments != [b""]:
                raise ValueError("Stop Quickshell before installing, recovering, or rolling back bedtime.")


class Guard:
    def __init__(self, root=Path("/"), *, uid=0, gid=0, shell_stopped=require_shell_stopped):
        # The CLI uses the real system root. Tests can use a private fixture directory.
        self.root = root
        self.uid = uid
        self.gid = gid
        self.shell_stopped = shell_stopped

    def path(self, logical):
        return self.root / logical.removeprefix("/")

    def trusted_directory(self, directory, *, missing=False):
        for parent in reversed([directory, *directory.parents]):
            if not parent.is_relative_to(self.root):
                continue
            try:
                info = parent.lstat()
            except FileNotFoundError:
                require(missing, f"Required system directory is missing: {parent}")
                return False
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == self.uid and not info.st_mode & 0o022,
                    f"Untrusted system directory: {parent}")
        return True

    def trusted_file(self, fd, path, mode=None):
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == self.uid and info.st_gid == self.gid
                and info.st_nlink == 1 and not info.st_mode & 0o022
                and (mode is None or stat.S_IMODE(info.st_mode) == mode),
                f"Untrusted system file: {path}")
        return info

    def read(self, logical, *, missing=False, mode=None, limit=MAX_FILE):
        path = self.path(logical)
        if not self.trusted_directory(path.parent, missing=missing):
            return None
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            require(missing, f"Required system file is missing: {logical}")
            return None
        with os.fdopen(fd, "rb") as stream:
            info = self.trusted_file(stream.fileno(), path, mode)
            require(info.st_size <= limit, f"System file exceeds its size limit: {logical}")
            data = stream.read(limit + 1)
            require(len(data) <= limit, f"System file exceeds its size limit: {logical}")
            return data, stat.S_IMODE(info.st_mode)

    def exists(self, logical):
        return os.path.lexists(self.path(logical))

    def private_dir(self, logical):
        path = self.path(logical)
        self.trusted_directory(path.parent)
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            pass
        self.check_private_dir(logical)
        sync_dir(path.parent)

    def check_private_dir(self, logical):
        path = self.path(logical)
        self.trusted_directory(path)
        info = path.stat()
        require(info.st_gid == self.gid and stat.S_IMODE(info.st_mode) == 0o700,
                f"Untrusted transaction directory: {logical}")

    def write(self, logical, data, mode):
        path = self.path(logical)
        self.trusted_directory(path.parent)
        fd, temporary = tempfile.mkstemp(prefix=".parental-bedtime-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fchmod(stream.fileno(), mode)
                self.trusted_file(stream.fileno(), temporary, mode)
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            sync_dir(path.parent)
        finally:
            Path(temporary).unlink(missing_ok=True)

    def remove(self, logical):
        path = self.path(logical)
        self.trusted_directory(path.parent)
        path.unlink(missing_ok=True)
        sync_dir(path.parent)

    @contextmanager
    def locked(self):
        directory = self.path(APP_STATE)
        self.trusted_directory(directory)
        fd = os.open(directory / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
                     | os.O_CLOEXEC, 0o600)
        try:
            self.trusted_file(fd, directory / ".lock", 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def refuse_managed(self):
        require(not any(self.exists(path) for path in MANAGED_CONFLICTS),
                "This phone already uses a managed Screen Time installation.")
        parent = self.read(PARENT_UI_POLICY, missing=True, limit=65536)
        if parent is not None:
            record = parse(parent[0])
            require(type(record) is dict and "screenTime" not in record,
                    "This phone's existing parent policy owns Screen Time.")

    def require_disabled(self):
        data = self.read(BEDTIME, missing=True, mode=PUBLIC_MODE, limit=1024)
        if data is None:
            return
        record = parse(data[0])
        require(type(record) is dict and record.keys() == {"version", "enabled", "start", "end", "timezone"}
                and type(record["version"]) is int and record["version"] == 1
                and type(record["enabled"]) is bool
                and all(type(record[field]) is str and TIME.fullmatch(record[field])
                        for field in ("start", "end"))
                and record["start"] != record["end"] and type(record["timezone"]) is str,
                "Unable to verify that bedtime is disabled.")
        try:
            ZoneInfo(record["timezone"])
        except (ValueError, ZoneInfoNotFoundError) as error:
            raise ValueError("Unable to verify the saved bedtime timezone.") from error
        require(record["enabled"] is False, "Disable bedtime before removing or changing its installer.")

    def overlay(self):
        encoded, _mode = self.read(BUNDLE, limit=8 * MAX_FILE)
        record = parse(encoded)
        require(type(record) is dict and record.keys() == {"version", "reader_sha256", "files"}
                and type(record["version"]) is int and record["version"] == 1
                and is_hash(record["reader_sha256"]) and type(record["files"]) is dict
                and record["files"].keys() == set(TARGETS), "Invalid packaged bedtime overlay")
        require(digest(self.read(READER)[0]) == record["reader_sha256"], "Bedtime reader failed integrity verification")
        files = {}
        for path in TARGETS:
            entry = record["files"][path]
            require(type(entry) is dict and entry.keys() == {"before", "after", "mode", "data"}
                    and (entry["before"] is None if path in BASES else is_hash(entry["before"]))
                    and is_hash(entry["after"]) and entry["mode"] == PUBLIC_MODE
                    and type(entry["data"]) is str, "Invalid packaged bedtime overlay target")
            body = base64.b64decode(entry["data"], validate=True)
            require(0 < len(body) <= MAX_FILE and digest(body) == entry["after"],
                    "Bedtime overlay target failed integrity verification")
            files[path] = body
        for kind in ("password", "fingerprint"):
            base = PAM + f"omarch-phone-screen-{kind}-base"
            original = PAM + f"omarchy-lock-{kind}"
            require(digest(files[base]) == record["files"][original]["before"],
                    "Overlay PAM fallback does not match the original PAM stack")
        return record, digest(encoded), files

    def validate_receipt(self, record):
        require(type(record) is dict and record.keys() == {"version", "bundle_sha256", "reader_sha256", "files"}
                and type(record["version"]) is int and record["version"] == 1
                and is_hash(record["bundle_sha256"]) and is_hash(record["reader_sha256"])
                and type(record["files"]) is dict and record["files"].keys() == set(TARGETS),
                "Invalid bedtime installation receipt")
        for path, entry in record["files"].items():
            require(type(entry) is dict and entry.keys() == {"before", "before_mode", "after"}
                    and is_hash(entry["after"])
                    and (entry["before"] is None and entry["before_mode"] is None if path in BASES else
                         is_hash(entry["before"]) and type(entry["before_mode"]) is int
                         and 0 <= entry["before_mode"] <= 0o777 and not entry["before_mode"] & 0o022),
                    "Invalid bedtime installation receipt target")
        return record

    def read_receipt(self, *, missing=False):
        saved = self.read(RECEIPT, missing=missing, mode=0o600, limit=65536)
        return None if saved is None else self.validate_receipt(parse(saved[0]))

    def current(self, path):
        item = self.read(path, missing=True)
        return (None, None) if item is None else (digest(item[0]), item[1])

    def verify_files(self, record, *, intermediate=False):
        for path in TARGETS:
            entry = record["files"][path]
            installed = (entry["after"], PUBLIC_MODE)
            before = (entry["before"], entry["before_mode"])
            actual = self.current(path)
            require(actual == installed or (intermediate and actual == before),
                    f"Bedtime target changed outside this transaction: {path}")

    def verify_package(self, receipt):
        overlay, checksum, _files = self.overlay()
        require(receipt["bundle_sha256"] == checksum and receipt["reader_sha256"] == overlay["reader_sha256"],
                "Installed bedtime overlay does not match the package")
        for path, entry in receipt["files"].items():
            require(all(entry[field] == overlay["files"][path][field] for field in ("before", "after")),
                    f"Bedtime installation proof does not match package target: {path}")

    def refuse_pending(self):
        require(not self.exists(JOURNAL), "Recover the interrupted bedtime transaction first.")

    def status(self):
        self.refuse_pending()
        self.refuse_managed()
        receipt = self.read_receipt()
        self.verify_package(receipt)
        self.verify_files(receipt)
        self.refuse_pending()
        return {"installed": True, "compatible": True}

    def preflight_update(self):
        self.refuse_pending()
        require(not self.exists(RECEIPT), "Roll back the bedtime overlay before replacing its packages.")
        return {"allowed": True}

    def backup_path(self, path):
        return BACKUPS + "/" + Path(path).name

    def backups(self, record):
        self.check_private_dir(BACKUPS)
        originals = {}
        for path, entry in record["files"].items():
            if entry["before"] is not None:
                original = self.read(self.backup_path(path), mode=0o600)[0]
                require(digest(original) == entry["before"], f"Bedtime backup failed verification: {path}")
                originals[path] = original
        return originals

    def install(self):
        with self.locked():
            self.refuse_pending()
            require(not self.exists(RECEIPT), "The bedtime overlay is already installed.")
            self.refuse_managed()
            self.require_disabled()
            self.shell_stopped()
            self.trusted_directory(self.path(RECEIPT).parent)
            overlay, checksum, contents = self.overlay()
            original_data = {}
            entries = {}
            for path in TARGETS:
                source = self.read(path, missing=True)
                old = digest(source[0]) if source is not None else None
                require(old == overlay["files"][path]["before"], f"Unqualified original bedtime target: {path}")
                if source is not None:
                    original_data[path] = source[0]
                entries[path] = {"before": old, "before_mode": None if source is None else source[1],
                                 "after": overlay["files"][path]["after"]}
            receipt = self.validate_receipt({"version": 1, "bundle_sha256": checksum,
                                            "reader_sha256": overlay["reader_sha256"], "files": entries})
            self.private_dir(STATE)
            self.private_dir(BACKUPS)
            for path, body in original_data.items():
                self.write(self.backup_path(path), body, 0o600)
            self.shell_stopped()
            self.write(JOURNAL, packed({"action": "install", "receipt": receipt}), 0o600)
            for path in TARGETS:
                self.write(path, contents[path], PUBLIC_MODE)
            self.verify_files(receipt)
            self.write(RECEIPT, packed(receipt), 0o600)
            self.remove(JOURNAL)
        return {"installed": True, "compatible": True}

    def restore(self, receipt, originals):
        # Restore use sites first, then remove their newly added dependencies.
        for path in reversed(TARGETS):
            entry = receipt["files"][path]
            if path in originals:
                self.write(path, originals[path], entry["before_mode"])
            else:
                self.remove(path)
        self.remove(RECEIPT)
        self.remove(JOURNAL)

    def rollback(self):
        with self.locked():
            self.refuse_pending()
            self.refuse_managed()
            self.require_disabled()
            self.shell_stopped()
            receipt = self.read_receipt()
            self.verify_files(receipt)
            originals = self.backups(receipt)
            self.write(JOURNAL, packed({"action": "rollback", "receipt": receipt}), 0o600)
            self.restore(receipt, originals)
        return {"rolled_back": True}

    def recover(self):
        with self.locked():
            self.refuse_managed()
            self.require_disabled()
            self.shell_stopped()
            self.check_private_dir(STATE)
            pending = parse(self.read(JOURNAL, mode=0o600, limit=65536)[0])
            require(type(pending) is dict and pending.keys() == {"action", "receipt"}
                    and pending["action"] in ("install", "rollback"), "Invalid bedtime transaction journal")
            receipt = self.validate_receipt(pending["receipt"])
            published = self.read_receipt(missing=True)
            require(published is None or published == receipt, "Another transaction owns the bedtime receipt")
            if published is not None and pending["action"] == "install":
                self.verify_package(receipt)
                self.verify_files(receipt)
                self.remove(JOURNAL)
                return {"recovered": True, "installed": True}
            self.verify_files(receipt, intermediate=True)
            self.restore(receipt, self.backups(receipt))
        return {"recovered": True, "installed": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "status", "rollback", "recover", "preflight-update"))
    args = parser.parse_args(argv)
    try:
        require(os.geteuid() == 0, "Bedtime installer operations require root.")
        action = getattr(Guard(), args.action.replace("-", "_"))
        print(json.dumps(action(), separators=(",", ":")))
    except (OSError, ValueError, RecursionError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

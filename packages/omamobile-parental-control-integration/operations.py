# SPDX-License-Identifier: MIT
"""Authenticated, local updates to the Omamobile launcher app filter."""

from contextlib import contextmanager
import configparser
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import select
import stat
import subprocess
import sys
import time


STATE_DIR = Path("/var/lib/omamobile-parental-control")
APPLICATIONS_DIR = Path("/usr/share/applications")
MANAGER_ID = "org.homenet.ParentalControl.desktop"
POLICY_FILE = "launcher.json"
BEDTIME_FILE = "bedtime.json"
BEDTIME_INSTALLER = Path("/usr/lib/omamobile-parental-bedtime/guard.py")
BEDTIME_DEFAULT = {
    "version": 1, "enabled": False, "start": "22:30", "end": "06:00",
    "timezone": "America/Los_Angeles",
}
TIME = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]")
CREDENTIAL_FILE = "credential.json"
LOCK_FILE = ".lock"
RECEIPT = Path("/etc/omamobile/parent-ui-install.json")
LAUNCHER_FILES = (
    Path("/usr/share/omamobile/managed-ui/LauncherPolicy.qml"),
    Path("/usr/share/omamobile/managed-ui/ManagedUiPolicy.qml"),
    Path("/usr/share/omamobile/managed-ui/Policy.js"),
    Path("/usr/share/omamobile/managed-ui/qmldir"),
    Path("/usr/share/omarchy/shell/services/AppLibrary.qml"),
    Path("/usr/share/omamobile/shell/plugins/omamobile.launcher/Launcher.qml"),
    Path("/usr/share/omamobile/shell/plugins/omamobile.home/Home.qml"),
)
REFRESH = (
    Path("/usr/bin/omarchy-refresh-applications"),
    Path("/usr/share/omamobile/omarchy/managed-launcher/refresh.py"),
)
REFRESH_MARKER = (
    b'LAUNCHER_POLICY = Path("/var/lib/omamobile-parental-control/launcher.json")'
)
SUGGESTED = {
    "org.omamobile.Phone.desktop",
    "org.omamobile.Messages.desktop",
    "omacam.desktop",
    "org.gnome.Snapshot.desktop",
    "org.gnome.Loupe.desktop",
    "org.gnome.Photos.desktop",
    "org.gnome.clocks.desktop",
    "org.gnome.Calendar.desktop",
    "org.gnome.Calculator.desktop",
}
DESKTOP_ID = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*\.desktop")
ICON_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
PIN = re.compile(r"[0-9]{6,12}")
MAX_ALLOWED = 256
MAX_REQUEST = 40 * 1024
MAX_INSTALL_FILE = 512 * 1024
MAX_FAILURES = 12
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
CREATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
ARGS = {
    "status": set(),
    "unlock": {"pin"},
    "apply": {"pin", "allowed"},
    "disable": {"pin"},
    "change-pin": {"pin", "new_pin"},
    "set-up": {"new_pin"},
    "initialize": {"new_pin"},
    "get-bedtime": {"pin"},
    "set-bedtime": {"pin", "enabled", "start", "end"},
}
ADMIN_VERBS = {"set-up", "initialize"}


class Rejected(Exception):
    """An error code safe to return to the calling application."""


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return result


def parse_json(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)


def canonical_id(value):
    return type(value) is str and len(value) <= 128 and bool(DESKTOP_ID.fullmatch(value))


def id_list(value):
    return (
        type(value) is list
        and len(value) <= MAX_ALLOWED
        and all(canonical_id(item) for item in value)
        and len(set(value)) == len(value)
    )


def valid_bedtime(value):
    return (
        type(value.get("enabled")) is bool
        and all(type(value.get(field)) is str and TIME.fullmatch(value[field])
                for field in ("start", "end"))
        and value["start"] != value["end"]
    )


def request_from_bytes(verb, data):
    try:
        if len(data) > MAX_REQUEST:
            raise ValueError("Request size")
        request = parse_json(data)
    except (ValueError, RecursionError) as exc:
        raise Rejected("invalid-request") from exc
    if type(request) is not dict or request.keys() != ARGS[verb]:
        raise Rejected("invalid-request")
    for field in request.keys() & {"pin", "new_pin"}:
        value = request[field]
        if type(value) is not str or not PIN.fullmatch(value):
            raise Rejected("invalid-request")
    if "allowed" in request and not id_list(request["allowed"]):
        raise Rejected("invalid-request")
    if verb == "set-bedtime" and not valid_bedtime(request):
        raise Rejected("invalid-bedtime")
    return request


def read_stdin(fd):
    """Limit both the bytes and time a client can hold a privileged reader."""
    deadline = time.monotonic() + 5
    data = bytearray()
    while len(data) <= MAX_REQUEST:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            break
        chunk = os.read(fd, min(4096, MAX_REQUEST + 1 - len(data)))
        if not chunk:
            return bytes(data)
        data.extend(chunk)
    raise Rejected("invalid-request")


def check_directory(fd, owner):
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
        raise Rejected("unavailable")


@contextmanager
def open_directory(path):
    """Walk from root without following symlinks or writable ancestors."""
    fd = os.open("/", DIRECTORY_FLAGS)
    try:
        check_directory(fd, 0)
        for child in path.parts[1:]:
            next_fd = os.open(child, DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
            check_directory(fd, 0)
        yield fd
    finally:
        os.close(fd)


class TrustedDirectory:
    def __init__(self, fd, owner=0):
        check_directory(fd, owner)
        self.fd = fd
        self.owner = owner

    def check_file(self, fd, mode=None):
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != self.owner
            or info.st_nlink != 1
            or info.st_mode & 0o022
            or (mode is not None and stat.S_IMODE(info.st_mode) != mode)
        ):
            raise Rejected("unavailable")
        return info

    def read(self, name, mode=None, max_size=MAX_INSTALL_FILE, missing_ok=False):
        try:
            fd = os.open(name, READ_FLAGS, dir_fd=self.fd)
        except FileNotFoundError:
            if missing_ok:
                return None
            raise
        with os.fdopen(fd, "rb") as stream:
            if self.check_file(fd, mode).st_size > max_size:
                raise Rejected("unavailable")
            data = stream.read(max_size + 1)
            if len(data) > max_size:
                raise Rejected("unavailable")
            return data

    def replace_json(self, name, record, mode):
        tmp = "." + name + "." + secrets.token_hex(12)
        fd = os.open(tmp, CREATE_FLAGS, 0o600, dir_fd=self.fd)
        try:
            with os.fdopen(fd, "wb") as stream:
                body = json.dumps(record, ensure_ascii=True, separators=(",", ":"))
                stream.write((body + "\n").encode("ascii"))
                stream.flush()
                os.fchmod(fd, mode)
                os.fsync(fd)
            os.replace(tmp, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
            os.fsync(self.fd)
        finally:
            try:
                os.unlink(tmp, dir_fd=self.fd)
            except FileNotFoundError:
                pass

    @contextmanager
    def locked(self):
        fd = os.open(
            LOCK_FILE,
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            0o600,
            dir_fd=self.fd,
        )
        try:
            self.check_file(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)


def installed_file(path, mode=None):
    with open_directory(path.parent) as fd:
        return TrustedDirectory(fd).read(path.name, mode=mode)


def launcher_supported(read_file=installed_file):
    """Check installation provenance. This does not depend on user IPC."""
    try:
        receipt = parse_json(read_file(RECEIPT, mode=0o600))
        if receipt["version"] != 1 or receipt["shell_root"] != "/usr/share/omarchy/shell":
            return False
        qualified = {}
        for item in receipt["files"]:
            target = item["target"]
            if target in qualified:
                return False
            if item.get("dynamic_policy") is False:
                qualified[target] = item["after_sha256"]
        return (
            all(
                str(path) in qualified
                and qualified[str(path)] == hashlib.sha256(read_file(path)).hexdigest()
                for path in LAUNCHER_FILES
            )
            and all(REFRESH_MARKER in read_file(path) for path in REFRESH)
        )
    except (KeyError, OSError, Rejected, TypeError, ValueError, RecursionError):
        return False


def bedtime_supported():
    try:
        installed_file(BEDTIME_INSTALLER)
        result = subprocess.run(
            ["/usr/bin/python3", "-I", str(BEDTIME_INSTALLER), "status"],
            capture_output=True, check=True, timeout=5,
        )
        status = parse_json(result.stdout)
        return type(status) is dict and status.get("installed") is True and status.get("compatible") is True
    except (OSError, Rejected, ValueError, subprocess.SubprocessError):
        return False


def graphical_app(data, desktop_id):
    parser = configparser.ConfigParser(interpolation=None, default_section=None)
    parser.optionxform = str
    parser.read_string(data.decode("utf-8"))
    entry = parser["Desktop Entry"]
    if entry.get("Type") != "Application" or any(
        entry.get(key, "").strip().lower() == "true"
        for key in ("Hidden", "NoDisplay", "Terminal")
    ):
        return None
    name = entry.get("Name", "").strip()
    if not name or len(name) > 200 or not name.isprintable():
        return None
    icon = entry.get("Icon", "")
    return {
        "id": desktop_id,
        "name": name,
        "icon": icon if ICON_NAME.fullmatch(icon) else "application-x-executable",
        "suggested": desktop_id in SUGGESTED,
    }


def application_inventory(directory):
    apps = {}
    for name in os.listdir(directory.fd):
        if not canonical_id(name):
            continue
        try:
            app = graphical_app(directory.read(name, max_size=128 * 1024), name)
        except (configparser.Error, KeyError, OSError, Rejected, UnicodeError):
            continue
        if app:
            apps[name] = app
    return sorted(apps.values(), key=lambda app: (app["name"].casefold(), app["id"]))


def trusted_inventory():
    try:
        with open_directory(APPLICATIONS_DIR) as fd:
            apps = application_inventory(TrustedDirectory(fd))
        if not apps:
            raise Rejected("inventory-unavailable")
        return apps
    except (OSError, Rejected) as exc:
        raise Rejected("inventory-unavailable") from exc


def pin_hash(pin, salt):
    return hashlib.scrypt(pin.encode("ascii"), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024**2)


def new_credential(pin):
    salt = secrets.token_bytes(16)
    return {
        "version": 1,
        "salt": salt.hex(),
        "hash": pin_hash(pin, salt).hex(),
        "failures": 0,
        "blocked_until": 0,
    }


def valid_hex(value, length):
    return type(value) is str and len(value) == length and bool(re.fullmatch(r"[0-9a-f]+", value))


class ParentalControl:
    def __init__(self, storage, inventory=trusted_inventory, compatible=launcher_supported, clock=time.time,
                 bedtime_ready=bedtime_supported):
        self.storage = storage
        self.inventory = inventory
        self.compatible = compatible
        self.clock = clock
        self.bedtime_ready = bedtime_ready

    def credential(self):
        data = self.storage.read(CREDENTIAL_FILE, 0o600, 4096, missing_ok=True)
        if data is None:
            return None
        record = parse_json(data)
        if not (
            type(record) is dict
            and record.keys() == {"version", "salt", "hash", "failures", "blocked_until"}
            and type(record["version"]) is int
            and record["version"] == 1
            and valid_hex(record["salt"], 32)
            and valid_hex(record["hash"], 128)
            and type(record["failures"]) is int
            and 0 <= record["failures"] <= MAX_FAILURES
            and type(record["blocked_until"]) is int
            and 0 <= record["blocked_until"] < 2**63
        ):
            raise Rejected("unavailable")
        return record

    def launcher(self):
        data = self.storage.read(POLICY_FILE, 0o644, MAX_REQUEST, missing_ok=True)
        if data is None:
            return {"version": 1, "enabled": False, "allowed": []}
        record = parse_json(data)
        if not (
            type(record) is dict
            and record.keys() == {"version", "enabled", "allowed"}
            and type(record["version"]) is int
            and record["version"] == 1
            and type(record["enabled"]) is bool
            and id_list(record["allowed"])
        ):
            raise Rejected("unavailable")
        return record

    def set_pin(self, pin):
        self.storage.replace_json(CREDENTIAL_FILE, new_credential(pin), 0o600)

    def bedtime(self):
        data = self.storage.read(BEDTIME_FILE, 0o644, 4096, missing_ok=True)
        if data is None:
            return BEDTIME_DEFAULT.copy()
        record = parse_json(data)
        if (type(record) is not dict or record.keys() != BEDTIME_DEFAULT.keys()
                or type(record["version"]) is not int or record["version"] != 1
                or record["timezone"] != BEDTIME_DEFAULT["timezone"]
                or not valid_bedtime(record)):
            raise Rejected("unavailable")
        return record

    def authenticate(self, pin, credential):
        if credential is None:
            raise Rejected("not-configured")
        now = int(self.clock())
        if credential["blocked_until"] > now:
            raise Rejected("rate-limited")
        actual = pin_hash(pin, bytes.fromhex(credential["salt"]))
        if not hmac.compare_digest(actual, bytes.fromhex(credential["hash"])):
            attempts = min(credential["failures"] + 1, MAX_FAILURES)
            credential["failures"] = attempts
            if attempts >= 5:
                credential["blocked_until"] = now + min(3600, 30 * 2 ** (attempts - 5))
            self.storage.replace_json(CREDENTIAL_FILE, credential, 0o600)
            raise Rejected("invalid-pin")
        if credential["failures"]:
            credential.update(failures=0, blocked_until=0)
            self.storage.replace_json(CREDENTIAL_FILE, credential, 0o600)

    def run(self, verb, request):
        with self.storage.locked():
            if verb in ADMIN_VERBS:
                # Initial provisioning never overwrites an existing credential.
                previous = self.storage.read(CREDENTIAL_FILE, 0o600, 4096, missing_ok=True)
                if verb == "initialize" and previous is not None:
                    return {"ok": True, "created": False}
                self.set_pin(request["new_pin"])
                return {"ok": True, "created": True} if verb == "initialize" else {"ok": True}
            credential = self.credential()
            if verb == "status":
                return {"initialized": credential is not None}
            self.authenticate(request["pin"], credential)
            if verb == "change-pin":
                self.set_pin(request["new_pin"])
                return {"ok": True}
            if verb == "get-bedtime":
                return {"bedtime": self.bedtime(), "available": self.bedtime_ready()}
            if verb == "set-bedtime":
                if not valid_bedtime(request):
                    raise Rejected("invalid-bedtime")
                if request["enabled"] and not self.bedtime_ready():
                    raise Rejected("bedtime-unavailable")
                record = BEDTIME_DEFAULT | {key: request[key] for key in ("enabled", "start", "end")}
                self.storage.replace_json(BEDTIME_FILE, record, 0o644)
                return {"ok": True}
            state = self.launcher()
            if verb == "unlock":
                return {
                    "enabled": state["enabled"],
                    "allowed": [app for app in state["allowed"] if app != MANAGER_ID],
                    "apps": self.inventory(),
                }
            if not self.compatible():
                raise Rejected("launcher-unavailable")
            if verb == "apply":
                chosen = set(request["allowed"]) - {MANAGER_ID}
                if not chosen <= {app["id"] for app in self.inventory()}:
                    raise Rejected("invalid-app")
                state.update(enabled=True, allowed=sorted(chosen))
            else:
                state["enabled"] = False
            self.storage.replace_json(POLICY_FILE, state, 0o644)
            return {"ok": True}


def main(admin=False):
    try:
        if os.geteuid() != 0:
            raise Rejected("not-authorized")
        args = sys.argv[1:]
        if len(args) != 1 or args[0] not in ARGS or admin != (args[0] in ADMIN_VERBS):
            raise Rejected("invalid-request")
        verb = args[0]
        request = request_from_bytes(verb, read_stdin(sys.stdin.fileno()))
        with open_directory(STATE_DIR) as fd:
            response = ParentalControl(TrustedDirectory(fd)).run(verb, request)
    except Rejected as exc:
        response = {"error": str(exc)}
    except (KeyError, OSError, TypeError, ValueError, RecursionError):
        response = {"error": "unavailable"}
    sys.stdout.write(json.dumps(response, ensure_ascii=True, separators=(",", ":")) + "\n")
    return 0

# SPDX-License-Identifier: MIT
"""Refresh managed XDG entries using the enrolled system's parent policy."""
import configparser
import fcntl
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


POLICY = Path("/etc/omamobile/parent-ui-policy.json")
INSTALL = Path("/etc/omamobile/parent-ui-install.json")
HELPER = Path("/usr/local/libexec/omarch-phone-managed-ui")
SYSTEM = Path("/usr/share/applications")
LOCAL = Path("/usr/local/share/applications")
DEFAULT_ENTRIES = Path("/usr/share/omamobile/managed-launchers/refresh")
LAUNCHER_POLICY = Path("/var/lib/omamobile-parental-control/launcher.json")
ADMIN = "org.homenet.ParentalControl.desktop"
DESKTOP_ID = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*\.desktop", re.ASCII)
TRUSTED_UID = 0
HIDDEN = b"[Desktop Entry]\nType=Application\nName=Managed application\nNoDisplay=true\nHidden=true\n"


def desktop(raw, visible):
    document = configparser.ConfigParser(interpolation=None, strict=True)
    document.optionxform = str
    document.read_string(raw.decode())
    entry = document["Desktop Entry"]
    if visible and (entry.get("Type") != "Application" or not entry.get("Exec")
                    or entry.get("Terminal", "false").lower() == "true"
                    or entry.get("OnlyShowIn") or entry.get("NotShowIn")):
        raise ValueError("Allowed desktop ID requires an ordinary system application")
    entry["Hidden"] = "false" if visible else "true"
    entry["NoDisplay"] = "false" if visible else "true"
    out = io.StringIO()
    document.write(out, space_around_delimiters=False)
    return out.getvalue().encode()


def trusted_bytes(path, *, limit=None):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != TRUSTED_UID or info.st_mode & 0o022:
            raise ValueError("Untrusted managed launcher input: " + str(path))
        if limit is None:
            return stream.read()
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("Managed launcher policy is too large")
        return data


def desktop_ids():
    try:
        data = trusted_bytes(POLICY, limit=65536)
    except FileNotFoundError:
        if os.path.lexists(INSTALL):
            raise ValueError("Enrolled managed UI policy is missing")
        return None
    value = json.loads(data.decode("utf-8"))
    # Use the schema installed with the running Shell. This lets other policy
    # consumers evolve without copying their validators into the launcher.
    try:
        source = trusted_bytes(HELPER)
    except FileNotFoundError:
        if (type(value) is dict and set(value) == {"version", "locked"}
                and type(value["version"]) is int and value["version"] == 1
                and type(value["locked"]) is bool):
            return None
        raise ValueError("Missing installed managed UI policy validator")
    namespace = {"__name__": "_installed_managed_ui", "__file__": str(HELPER)}
    exec(compile(source, str(HELPER), "exec"), namespace)
    if not namespace["valid_ui_policy"](value):
        raise ValueError("Invalid managed launcher policy")
    return value.get("allowedDesktopIds") if value["locked"] else None


def unique_fields(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("Duplicate launcher policy field")
    return value


def launcher_ids():
    """None leaves image visibility intact. An invalid existing policy denies all selections."""
    try:
        info = LAUNCHER_POLICY.parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != TRUSTED_UID or info.st_mode & 0o022:
            raise ValueError("Untrusted launcher policy directory")
        data = trusted_bytes(LAUNCHER_POLICY, limit=65536)
        value = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)
        if (type(value) is not dict or set(value) != {"version", "enabled", "allowed"}
                or type(value["version"]) is not int or value["version"] != 1
                or type(value["enabled"]) is not bool or type(value["allowed"]) is not list):
            raise ValueError("Invalid launcher policy")
        ids = value["allowed"]
        if (len(ids) > 256 or any(type(name) is not str or len(name) > 128 or not DESKTOP_ID.fullmatch(name)
                                  for name in ids) or len(set(ids)) != len(ids)):
            raise ValueError("Invalid launcher desktop ID list")
        return ids if value["enabled"] else None
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError):
        return []


def installed_entry(name):
    try:
        return desktop(trusted_bytes(SYSTEM / name), True)
    except (OSError, ValueError, KeyError, configparser.Error):
        return None


def visible_default(data):
    entry = configparser.ConfigParser(interpolation=None)
    entry.read_string(data.decode())
    return not any(entry["Desktop Entry"].get(key, "false").lower() == "true"
                   for key in ("Hidden", "NoDisplay"))


def reuse_or_start_on_phone(name, command):
    """Use the stock window matcher and placement with a trusted system desktop entry."""
    launcher = "/usr/bin/omamobile-launch"
    session = dict(os.environ, OMAMOBILE_HYPRCTL="/usr/bin/hyprctl")
    lookup = dict(session, XDG_DATA_HOME="/usr/share", XDG_DATA_DIRS="/usr/share")
    try:
        match = subprocess.run([launcher, "match", name.removesuffix(".desktop")], env=lookup,
                               capture_output=True, timeout=3)
        if match.returncode == 1 and not match.stdout and not match.stderr:
            # A cold start gets the same empty workspace as an ordinary drawer launch.
            os.execve(launcher, [launcher, "cmd", "--", *command], session)
            return True
        address = re.fullmatch(rb"(0x[0-9a-fA-F]{1,16}) [^\r\n]*\n?", match.stdout)
        if match.returncode != 0 or not address or int(address[1], 16) == 0:
            return False
        target = address[1].decode("ascii")
        focus = subprocess.run(["/usr/bin/hyprctl", "dispatch", f'hl.dsp.focus({{ window = "address:{target}" }})'],
                               capture_output=True, timeout=2)
        # Contacts uses Phone's window but must still send its --contacts command line.
        return focus.returncode == 0 and focus.stdout.strip() == b"ok" and name != "org.omamobile.Contacts.desktop"
    except (OSError, subprocess.SubprocessError):
        return False


def launch_approved(name):
    # Recheck at activation. The display may still be repainting after a save.
    if not DESKTOP_ID.fullmatch(name) or len(name) > 128:
        raise ValueError("Invalid desktop ID")
    desktop(trusted_bytes(SYSTEM / name), True)
    if name != ADMIN:
        parent = desktop_ids()
        child = launcher_ids()
        if (parent is not None and name not in parent) or (child is not None and name not in child):
            raise ValueError("Application unavailable")
        if parent is None:
            if child is None:
                raise ValueError("No explicit launcher selection")
            source = DEFAULT_ENTRIES / name
            if not source.exists():
                source = LOCAL / name
            if not visible_default(trusted_bytes(source)):
                raise ValueError("Application unavailable")
    command = ["/usr/bin/uwsm-app", "--", "/usr/bin/gio", "launch", str(SYSTEM / name)]
    if not reuse_or_start_on_phone(name, command):
        os.execv(command[0], ["uwsm-app", *command[1:]])


def desktop_files(directory):
    if directory.is_symlink():
        raise ValueError("Symlinked application directory")
    for path in directory.rglob("*.desktop"):
        yield "-".join(path.relative_to(directory).parts), path


def inventory(directory):
    paths = {}
    for name, path in desktop_files(directory):
        if name in paths:
            raise ValueError("Ambiguous desktop ID: " + name)
        paths[name] = path
    return paths


def write_entry(path, data):
    # Replace the directory entry. An old user override may be a symlink.
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        pass
    else:
        with os.fdopen(descriptor, "rb") as stream:
            if stat.S_ISREG(os.fstat(descriptor).st_mode) and stream.read(len(data) + 1) == data:
                return
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".launcher-", delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write(data)
            output.flush()
            os.fchmod(output.fileno(), 0o644)
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def refresh(managed, destination):
    descriptor = os.open(destination, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        refresh_locked(managed, destination)
    finally:
        os.close(descriptor)


def refresh_locked(managed, destination):
    templates = inventory(managed)
    system = inventory(SYSTEM)
    local = inventory(LOCAL)
    user = {}
    for name, path in desktop_files(destination):
        user.setdefault(name, []).append(path)
    known = templates.keys() | system.keys() | local.keys() | user.keys()
    admin = installed_entry(ADMIN)

    def apply(name, data):
        for path in user.get(name, [destination / name]):
            write_entry(path, data)

    try:
        allowed = desktop_ids()
        if allowed is None:
            # An unlocked UI and an old lock-only policy use the image's signed
            # defaults. Restore package masks too, including non-template apps
            # that an earlier live policy made visible to this account.
            changes = {}
            for name in templates.keys() | local.keys() | system.keys():
                source = templates.get(name) or local.get(name)
                changes[name] = trusted_bytes(source) if source else HIDDEN
        else:
            # Allow only exact system desktop files. Neither a user's override
            # nor a /usr/local entry with the same ID can supply its Exec line.
            approved = {name: desktop(trusted_bytes(SYSTEM / name), True) for name in allowed}
            changes = {name: HIDDEN for name in sorted(known - approved.keys())}
            changes.update(approved)
        selected = launcher_ids()
        if selected is not None:
            selected = set(selected)
            # With legacy defaults, user-only launchers are outside the
            # image's refresh set. Preserve those files; the Shell accepts
            # only trusted system entries while child filtering is enabled.
            for name in changes:
                if name not in selected or name not in system:
                    changes[name] = HIDDEN
                elif allowed is None:
                    # Even a matching child selection cannot unmask a signed
                    # image default. Launch visible selections from the system.
                    if not visible_default(changes[name]):
                        changes[name] = HIDDEN
                    else:
                        changes[name] = desktop(trusted_bytes(SYSTEM / name), True)
    except Exception:
        # Revoke stale copies if the common document, installed validator or
        # package identity becomes invalid. A later valid refresh restores them.
        for name in sorted(known):
            apply(name, admin if name == ADMIN and admin is not None else HIDDEN)
        raise
    if ADMIN in known:
        changes[ADMIN] = admin if admin is not None else HIDDEN
    for name, data in changes.items():
        apply(name, data)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--launcher-status"]:
            selected = launcher_ids()
            if selected is not None:
                selected = [name for name in selected if installed_entry(name) is not None]
            print(json.dumps({"allowed": selected, "adminInstalled": installed_entry(ADMIN) is not None}))
        elif len(sys.argv) == 3 and sys.argv[1] == "--launch-approved":
            launch_approved(sys.argv[2])
        else:
            refresh(Path(sys.argv[1]), Path.home() / ".local/share/applications")
    except (OSError, ValueError, KeyError, configparser.Error) as error:
        sys.exit("Managed launcher refresh: " + str(error))

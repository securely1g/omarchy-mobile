# SPDX-License-Identifier: MIT
"""Refresh managed XDG entries using the enrolled system's parent policy."""
import configparser
import fcntl
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile


POLICY = Path("/etc/omamobile/parent-ui-policy.json")
INSTALL = Path("/etc/omamobile/parent-ui-install.json")
HELPER = Path("/usr/local/libexec/omarch-phone-managed-ui")
SYSTEM = Path("/usr/share/applications")
LOCAL = Path("/usr/local/share/applications")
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
    except Exception:
        # Revoke stale copies if the common document, installed validator or
        # package identity becomes invalid. A later valid refresh restores them.
        for name in sorted(known):
            apply(name, HIDDEN)
        raise
    for name, data in changes.items():
        apply(name, data)


if __name__ == "__main__":
    try:
        refresh(Path(sys.argv[1]), Path.home() / ".local/share/applications")
    except (OSError, ValueError, KeyError, configparser.Error) as error:
        sys.exit("Managed launcher refresh: " + str(error))

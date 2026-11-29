"""Build opt-in XDG overrides for the Mobile launcher and Omarchy refresh."""
import configparser
import hashlib
import io
from pathlib import Path
import subprocess
import tempfile

REFRESH = "usr/bin/omarchy-refresh-applications"
DEFAULTS = "usr/share/omamobile/managed-launchers/refresh"
QUALIFIED = {
    "38828b969c10f48c426754d7b70a3d5fcefe9fb912e7e0b320da180a7d0ed67c",
    "8d6da817fe7312ee4d0959e04014cac915fd13beb72d5aeef844fb5b5f6abac1",
}


def patched_refresh(original):
    """Apply the managed refresh patch only to a supported stock command."""
    if hashlib.sha256(original).hexdigest() not in QUALIFIED:
        raise ValueError("Unqualified Omarchy launcher refresh command")
    patch = Path(__file__).with_name("refresh.patch")
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "omarchy-refresh-applications"
        path.write_bytes(original)
        subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", str(path), str(patch.resolve())],
                       check=True, capture_output=True)
        return path.read_bytes()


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


def entries(allowed, system, local, user, templates, user_home):
    """Select launch commands from system packages and mask entries at XDG precedence."""
    allowed = set(allowed)
    if not allowed <= system.keys():
        raise ValueError("An allowed application package is missing")
    changes = {}
    # Local overrides cover every system package even if the user clears their own overrides.
    for name, (_, raw) in (system | local).items():
        content = desktop(system[name][1] if name in allowed else raw, name in allowed)
        dest = local[name][0] if name in local else "usr/local/share/applications/" + name
        changes[dest] = content
        dest = user[name][0] if name in user else user_home + "/.local/share/applications/" + name
        changes[dest] = content
    for name, (path, raw) in user.items():
        if name not in system and name not in local:
            changes[path] = desktop(raw, False)
    refresh = {}
    for name, _, raw in templates:
        content = desktop(system[name][1] if name in allowed else raw, name in allowed)
        refresh[DEFAULTS + "/" + name] = content
    return changes, refresh

"""Build opt-in XDG overrides for the Mobile launcher and Omarchy refresh."""
import hashlib
from runpy import run_path
from pathlib import Path
import subprocess
import tempfile

RUNTIME = Path(__file__).with_name("refresh.py")
runtime = run_path(str(RUNTIME))
desktop = runtime["desktop"]
ADMIN = runtime["ADMIN"]
REFRESH = "usr/bin/omarchy-refresh-applications"
DEFAULTS = "usr/share/omamobile/managed-launchers/refresh"
OMARCHY_450_REFRESH_SHA256 = {
    "8d6da817fe7312ee4d0959e04014cac915fd13beb72d5aeef844fb5b5f6abac1",  # 4.5.0-3 aarch64
    "38828b969c10f48c426754d7b70a3d5fcefe9fb912e7e0b320da180a7d0ed67c",  # 4.5.0 with mise
}


def patched_refresh(original):
    """Prepare the managed refresh command from the Omarchy 4.5.0 original."""
    if hashlib.sha256(original).hexdigest() not in OMARCHY_450_REFRESH_SHA256:
        raise ValueError("Unqualified launcher refresh command: expected the Omarchy 4.5.0 original")
    patch = Path(__file__).with_name("refresh.patch")
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "omarchy-refresh-applications"
        path.write_bytes(original)
        subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", str(path), str(patch.resolve())],
                       check=True, capture_output=True)
        script = path.read_bytes()
        marker = b"# @omamobile-managed-launcher-runtime@"
        if script.count(marker) != 1:
            raise ValueError("Missing managed launcher runtime insertion point")
        return script.replace(marker, RUNTIME.read_bytes().rstrip())


def entries(allowed, system, local, user, templates, user_home):
    """Select launch commands from system packages and mask entries at XDG precedence."""
    allowed = set(allowed)
    if ADMIN in system:
        allowed.add(ADMIN)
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

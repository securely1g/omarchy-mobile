# SPDX-License-Identifier: MIT
"""Daily quotas in the shared parent UI policy. Empty accounts have no limits."""

from pathlib import Path
import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

POLICY = Path("/etc/omamobile/parent-ui-policy.json")
POLICY_LOCK = ".parent-ui-policy.lock"
MAX_BYTES = 65536
DEFAULT_ZONE = "America/Los_Angeles"
PROTECTED_IDS = frozenset({"org.homenet.ParentalControl.desktop", "org.omamobile.Phone.desktop"})
ACCOUNT = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
DESKTOP_ID = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*\.desktop")


def valid_account(name):
    return isinstance(name, str) and name not in {"root", "nobody"} and bool(ACCOUNT.fullmatch(name))


def valid_limits(limits):
    return (
        isinstance(limits, dict)
        and len(limits) <= 256
        and all(isinstance(app, str) and len(app) <= 128 and DESKTOP_ID.fullmatch(app)
                and type(minutes) is int and 0 <= minutes <= 1440 and (minutes == 0 or app not in PROTECTED_IDS)
                for app, minutes in limits.items())
    )


def positive(limits):
    return {app: minutes for app, minutes in limits.items() if minutes > 0}


def effective_visible(document, launcher):
    """Intersect the active owner and local desktop-ID selections; None means no selection."""
    owner = document.get("allowedDesktopIds") if document["locked"] else None
    if owner is not None and (not isinstance(owner, list) or not 1 <= len(owner) <= 32
                              or any(not isinstance(app, str) or len(app) > 128 or not DESKTOP_ID.fullmatch(app)
                                     for app in owner) or len(set(owner)) != len(owner)):
        raise ValueError("Invalid owner app allowlist")
    local = frozenset(launcher["allowed"]) if launcher["enabled"] else None
    if owner is None:
        return local
    return frozenset(owner) if local is None else local.intersection(owner)


def section(document):
    if (not isinstance(document, dict) or type(document.get("version")) is not int
            or document["version"] != 1 or type(document.get("locked")) is not bool):
        raise ValueError("Invalid parent UI policy")
    if "appTimeLimitsSource" in document and (
            document["appTimeLimitsSource"] != "configMap" or "appTimeLimits" not in document):
        raise ValueError("Invalid app time limits source")
    value = document.get("appTimeLimits", {"version": 1, "timezone": DEFAULT_ZONE, "accounts": {}})
    if (not isinstance(value, dict) or value.keys() != {"version", "timezone", "accounts"}
            or type(value["version"]) is not int or value["version"] != 1
            or not isinstance(value["timezone"], str) or not 0 < len(value["timezone"]) <= 128
            or not isinstance(value["accounts"], dict) or len(value["accounts"]) > 64
            or not all(valid_account(name) and valid_limits(limits) for name, limits in value["accounts"].items())):
        raise ValueError("Invalid app time limits")
    try:
        ZoneInfo(value["timezone"])
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError("Invalid app time limit timezone") from exc
    return value


def read_document(directory):
    """Callers updating the document must hold the shared policy lock throughout."""
    from operations import parse_json

    data = directory.read(POLICY.name, max_size=MAX_BYTES, missing_ok=True)
    if data is None:
        # Missing policy on an enrolled phone must not turn it into an unlocked phone.
        if directory.read("parent-ui-install.json", missing_ok=True) is not None:
            raise ValueError("Missing enrolled parent UI policy")
        return {"version": 1, "locked": False}
    return parse_json(data)


def read_limits(path=POLICY):
    """Read an atomic snapshot from the same trusted directory used by the writer."""
    from operations import Rejected, TrustedDirectory, open_directory

    path = Path(path)
    if path.name != POLICY.name:
        raise ValueError("Expected parent UI policy filename")
    try:
        with open_directory(path.parent) as fd:
            return section(read_document(TrustedDirectory(fd)))
    except Rejected as exc:
        raise ValueError("Untrusted parent UI policy") from exc


def read_effective_limits(account, path=POLICY):
    """Return the timezone and active positive limits, excluding hidden applications."""
    from operations import ParentalControl, Rejected, STATE_DIR, TrustedDirectory, open_directory

    path = Path(path)
    if path.name != POLICY.name or not valid_account(account):
        raise ValueError("Invalid app limits source or account")
    try:
        with open_directory(path.parent) as fd:
            document = read_document(TrustedDirectory(fd))
        policy = section(document)
        limits = positive(policy["accounts"].get(account, {}))
        if limits:
            with open_directory(STATE_DIR) as fd:
                launcher = ParentalControl(TrustedDirectory(fd)).launcher()
            visible = effective_visible(document, launcher)
            if visible is not None:
                limits = {app: minutes for app, minutes in limits.items() if app in visible}
        return policy["timezone"], limits
    except Rejected as exc:
        raise ValueError("Untrusted parent UI or launcher policy") from exc

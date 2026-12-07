#!/usr/bin/python3 -I
# SPDX-License-Identifier: MIT
"""Read the local parent bedtime for the lock shell and its PAM entry points."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from zoneinfo import ZoneInfo

POLICY = Path("/var/lib/omamobile-parental-control/bedtime.json")
DEVICE = "local-bedtime"
MAX_BYTES = 1024
UTC = timezone.utc


def policy_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate policy key")
        result[key] = value
    return result


def parse(raw):
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=policy_object)
    if not isinstance(value, dict) or value.keys() != {"version", "enabled", "start", "end", "timezone"}:
        raise ValueError("Invalid bedtime fields")
    if type(value["version"]) is not int or value["version"] != 1 or type(value["enabled"]) is not bool:
        raise ValueError("Invalid bedtime version or switch")
    for key in ("start", "end"):
        clock = value[key]
        if not isinstance(clock, str) or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", clock):
            raise ValueError("Invalid wall clock time")
    if value["start"] == value["end"]:
        raise ValueError("Start and end must differ")
    name = value["timezone"]
    if not isinstance(name, str) or len(name) > 128 or not re.fullmatch(
        r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*", name
    ):
        raise ValueError("Invalid timezone")
    # Always use system tzdata, including for PAM calls made with an inherited environment.
    with (Path("/usr/share/zoneinfo") / name).open("rb") as source:
        zone = ZoneInfo.from_file(source, key=name)
    return value, zone


def policy_bytes(path=POLICY, *, root="/", owner=0, group=0):
    """Only a missing entry in a trusted directory denotes an unconfigured parent."""
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(root, dir_flags)
    try:
        for part in path.parent.parts[1:]:
            try:
                child = os.open(part, dir_flags, dir_fd=directory)
            except FileNotFoundError:
                return None
            os.close(directory)
            directory = child
            info = os.fstat(child)
            if info.st_uid != owner or info.st_gid != group or info.st_mode & 0o022:
                raise ValueError("Untrusted state directory")
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_gid != group
                    or stat.S_IMODE(info.st_mode) != 0o644 or info.st_size > MAX_BYTES):
                raise ValueError("Untrusted bedtime policy")
            data = source.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise ValueError("Oversized bedtime policy")
            return data
    finally:
        os.close(directory)


def status(raw, now):
    """Return a fresh one-second unlock lease and a separate refresh deadline."""
    if now.utcoffset() is None:
        raise ValueError("Timezone-aware clock required")
    now = now.astimezone(UTC)
    if raw is None:
        enabled = False
        start = end = ""
        zone = UTC
    else:
        schedule, zone = parse(raw)
        enabled, start, end = schedule["enabled"], schedule["start"], schedule["end"]

    def blocked_at(instant):
        if not enabled:
            return False
        clock = instant.astimezone(zone).strftime("%H:%M")
        return start <= clock < end if start < end else clock >= start or clock < end

    blocked = blocked_at(now)
    whole = now.replace(microsecond=0)
    # Background observation is independent of permission to finish unlock.
    # A disabled schedule has no earlier window transition.
    refresh = whole + timedelta(seconds=60)
    # Scan UTC seconds so offsets, folds and DST gaps use the same rule as PAM.
    if enabled:
        for offset in range(1, 61):
            instant = whole + timedelta(seconds=offset)
            if blocked_at(instant) != blocked:
                refresh = instant
                break

    def stamp(instant):
        return instant.isoformat().replace("+00:00", "Z")

    return {
        "configured": True, "device": DEVICE, "revision": 1,
        "policySha256": hashlib.sha256(raw if raw is not None else b"unconfigured").hexdigest(),
        "reason": "blocked_window" if blocked else ("outside_blocked_window" if enabled else "disabled"),
        "blocked": blocked, "evaluatedAt": stamp(now), "validUntil": stamp(whole + timedelta(seconds=1)),
        "refreshAfter": stamp(refresh),
    }


def current():
    try:
        raw = policy_bytes()
        return status(raw, datetime.now(UTC))
    except (ValueError, OSError, OverflowError, RecursionError):
        return {"configured": False, "blocked": True, "device": DEVICE}


def main(args):
    if args == ["status-stream"]:
        print("ready", flush=True)
        while request := sys.stdin.buffer.readline(20):
            if re.fullmatch(rb"[1-9][0-9]{0,15}\n", request) is None:
                return 2
            print(request.rstrip().decode("ascii"), json.dumps(current()), sep="\t", flush=True)
        return 0
    if args not in (["status"], ["check"]):
        return 2
    result = current()
    if args == ["status"]:
        print(json.dumps(result))
    if not result["configured"]:
        return 2
    return int(args == ["check"] and result["blocked"])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

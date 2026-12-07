#!/usr/bin/python3 -I
# SPDX-License-Identifier: MIT
"""Meter active foreground time for the local seat using the shared parent UI policy."""
from datetime import datetime, time as midnight, timedelta
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import select
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from zoneinfo import ZoneInfo

LIB = Path("/usr/lib/omamobile/parental-app-time")
PRIVATE = Path("/var/lib/omamobile-parental-app-time")
PUBLIC = Path("/run/omamobile-parental-app-time")
CONFIG = Path("/etc/omamobile/parent-ui-policy.json")
SAMPLE = 2
MAX_GAP = 15
HEARTBEAT = 15


def schema():
    if "/usr/lib/omamobile/parental-control" not in sys.path:
        sys.path.insert(0, "/usr/lib/omamobile/parental-control")
    import app_time_limits
    return app_time_limits


def local_day(stamp, zone):
    return datetime.fromtimestamp(stamp, zone).date().isoformat()


def policy_key(zone, limits):
    return hashlib.sha256(json.dumps([zone.key, limits], sort_keys=True).encode()).hexdigest()


class Ledger:
    def __init__(self, connection):
        self.db = connection
        self.previous = None
        self.db.execute("CREATE TABLE IF NOT EXISTS usage(day TEXT, app TEXT, ms INTEGER NOT NULL,"
                        " PRIMARY KEY(day,app)) WITHOUT ROWID")

    def observe(self, active, clock_ms, wall, zone):
        """Charge observed intervals from a suspend-excluding clock and split at local midnight."""
        previous = self.previous
        self.previous = (active, clock_ms, wall, zone.key)
        if previous is None:
            return
        app, prior_tick, prior_wall, prior_zone = previous
        ms = clock_ms - prior_tick
        if (not app or prior_zone != zone.key or not 0 < ms <= MAX_GAP * 1000
                or abs((wall - prior_wall) * 1000 - ms) > 1500):
            return
        date = datetime.fromtimestamp(wall, zone).date()
        start = datetime.combine(date, midnight(), zone).timestamp()
        today = min(ms, max(0, int((wall - start) * 1000)))
        with self.db:
            for day, duration in ((date, today), (date - timedelta(days=1), ms - today)):
                if duration:
                    self.db.execute("INSERT INTO usage VALUES(?,?,?) ON CONFLICT(day,app)"
                                    " DO UPDATE SET ms=ms+excluded.ms", (day.isoformat(), app, duration))

    def denied(self, day, limits):
        return {name for name, used in self.db.execute("SELECT app,ms FROM usage WHERE day=?", (day,))
                if limits.get(name, 0) > 0 and used >= limits[name] * 60000}


def active_seat(uid):
    def login(*args):
        return subprocess.run(["/usr/bin/loginctl", *args], check=True, capture_output=True,
                              text=True, timeout=3).stdout.strip()
    session = login("show-seat", "seat0", "-p", "ActiveSession", "--value")
    if not session.isalnum():
        return False
    properties = dict(line.split("=", 1) for line in login("show-session", session, "-p", "User", "-p", "Remote",
                      "-p", "Active", "-p", "Type").splitlines())
    return (properties.get("User") == str(uid) and properties.get("Type") == "wayland"
            and properties.get("Active") == "yes" and properties.get("Remote") == "no")


def observe_session(account, limits, denied):
    # Compositor IPC, lock shell and the user's process environment are untrusted.
    # Every operation against them runs without root or supplementary groups.
    runtime = f"/run/user/{account.pw_uid}"
    env = {"HOME": account.pw_dir, "USER": account.pw_name, "LANG": "C.UTF-8",
           "PATH": "/usr/bin:/usr/share/omarchy/bin", "OMARCHY_PATH": "/usr/share/omarchy",
           "XDG_RUNTIME_DIR": runtime, "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus"}
    result = subprocess.run(["/usr/bin/python3", "-I", str(LIB / "observer.py")],
                            input=json.dumps({"names": sorted(limits), "denied": sorted(denied)}),
                            text=True, capture_output=True, check=True, timeout=10, cwd="/", env=env,
                            user=account.pw_uid, group=account.pw_gid, extra_groups=[])
    reported = json.loads(result.stdout)
    if reported is not None and (not isinstance(reported, str) or reported not in limits):
        raise ValueError("Unexpected foreground app identity")
    return reported


def system_dir(path, mode):
    path.mkdir(mode=mode, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("Untrusted usage directory")


def public_directory(uid):
    system_dir(PUBLIC, 0o711)
    folder = PUBLIC / str(uid)
    system_dir(folder, 0o700)
    # The daily user can only traverse their own directory and cannot modify it.
    subprocess.run(["/usr/bin/setfacl", "-m", f"u:{uid}:--x", str(folder)], check=True)
    return folder


def publish(directory, snapshot):
    fd, temporary = tempfile.mkstemp(dir=directory)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(snapshot, f, separators=(",", ":"))
            os.fchmod(f.fileno(), 0o644)
        os.replace(temporary, directory / "availability.json")
    finally:
        Path(temporary).unlink(missing_ok=True)


def allowance(snapshot, name, zone, limits, wall, tick):
    return (snapshot.get("policy") == policy_key(zone, limits)
            and snapshot.get("day") == local_day(wall, zone)
            and 0 <= tick - snapshot.get("tick", -1e10) <= HEARTBEAT * 2
            and name not in snapshot["denied"])


def can_launch(name):
    account = pwd.getpwuid(os.getuid())
    policy = schema()
    if name in policy.PROTECTED_IDS:
        return True
    zone_name, limits = policy.read_effective_limits(account.pw_name, CONFIG)
    if not limits.get(name):
        return True
    zone = ZoneInfo(zone_name)
    state = PUBLIC / str(account.pw_uid) / "availability.json"
    try:
        snapshot = json.loads(state.read_bytes())
        return allowance(snapshot, name, zone, limits, time.time(), time.monotonic())
    except (OSError, ValueError, KeyError, TypeError):
        return False


def monitor(account, lease):
    policy = schema()
    os.umask(0o077)
    system_dir(PRIVATE, 0o700)
    uid = account.pw_uid
    # Public parent must be searchable for each account's ACL, independent of umask.
    PUBLIC.mkdir(mode=0o711, exist_ok=True)
    system_dir(PUBLIC, 0o711)
    PUBLIC.chmod(0o711)
    with (PRIVATE / f"{uid}.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        folder = public_directory(uid)
        with contextlib.closing(sqlite3.connect(PRIVATE / f"{uid}-{account.pw_name}.sqlite")) as db:
            ledger = Ledger(db)
            last_state = None
            while not lease.poll(0) and active_seat(uid):
                zone_name, limits = policy.read_effective_limits(account.pw_name, CONFIG)
                if not limits:
                    return
                zone = ZoneInfo(zone_name)
                if ledger.previous and ledger.previous[0] not in limits:
                    ledger.previous = None
                day = local_day(time.time(), zone)
                denied = ledger.denied(day, limits)
                try:
                    active = observe_session(account, limits, denied)
                except (OSError, ValueError, subprocess.SubprocessError):
                    # Lost telemetry is not foreground use. Do not bridge a sampling gap.
                    ledger.previous = None
                    (folder / "availability.json").unlink(missing_ok=True)
                    last_state = None
                    lease.poll(SAMPLE * 1000)
                    continue
                tick, wall = time.monotonic(), time.time()
                ledger.observe(active, int(tick * 1000), wall, zone)
                day = local_day(wall, zone)
                denied_now = ledger.denied(day, limits)
                state = {"day": day, "policy": policy_key(zone, limits), "denied": sorted(denied_now)}
                if last_state is None or state != last_state or tick >= next_heartbeat:
                    publish(folder, {**state, "tick": tick})
                    last_state, next_heartbeat = state, tick + HEARTBEAT
                if denied_now - denied:
                    # The observed use just exhausted an allowance. Close this turn.
                    continue
                lease.poll(SAMPLE * 1000)


def session():
    # Keep the stock sleep watcher as systemd's main PID, including its wake signals.
    # The observer shares its cgroup and lifetime. It has no listener or separate unit.
    if os.fork():
        os.execv("/usr/bin/omamobile-sleepd", ["omamobile-sleepd"])
    account = pwd.getpwuid(os.getuid())
    while True:
        try:
            _, limits = schema().read_effective_limits(account.pw_name, CONFIG)
            if limits:
                # Holding the write side open binds the privileged worker to this
                # graphical service. pkexec preserves stdin across its exec.
                with subprocess.Popen(["/usr/bin/pkexec", "--disable-internal-agent",
                                       "/usr/libexec/omamobile-app-time-meter"], stdin=subprocess.PIPE) as worker:
                    worker.wait()
        except (OSError, ValueError, RuntimeError):
            pass
        time.sleep(5)


def main(argv):
    if argv == ["session"] and os.getuid() != 0:
        session()
        return 0
    if len(argv) == 2 and argv[0] == "can-launch":
        return 0 if can_launch(argv[1]) else 1
    if not argv and os.geteuid() == 0:
        uid = int(os.environ["PKEXEC_UID"])
        account = pwd.getpwuid(uid)
        if (uid >= 1000 and schema().valid_account(account.pw_name)
                and schema().read_effective_limits(account.pw_name, CONFIG)[1] and active_seat(uid)):
            if not stat.S_ISFIFO(os.fstat(0).st_mode):
                return 2
            lease = select.poll()
            lease.register(0, select.POLLIN | select.POLLHUP | select.POLLERR)
            monitor(account, lease)
        return 0
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (OSError, ValueError, KeyError, RuntimeError, sqlite3.Error, subprocess.SubprocessError) as exc:
        print(f"Parental application time unavailable: {exc}", file=sys.stderr)
        raise SystemExit(1)

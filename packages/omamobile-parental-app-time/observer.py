#!/usr/bin/python3 -I
# SPDX-License-Identifier: MIT
"""Observe the phone compositor and close expired windows as the graphical user."""
import json
import os
from pathlib import Path
import re
import runpy
import socket
import subprocess
import sys

SYSTEM_APPS = Path("/usr/share/applications")
MAX_RESPONSE = 2 * 1024 * 1024
ADDRESS = re.compile(r"0x[0-9a-fA-F]{1,16}")


def call(argv):
    return subprocess.run(argv, capture_output=True, text=True, timeout=3, check=True).stdout.strip()


def configure_session():
    runtime = Path(os.environ["XDG_RUNTIME_DIR"])
    # Use one live compositor only. A second/stale socket cannot select a different user's seat.
    instances = [item for item in json.loads(call(["/usr/bin/hyprctl", "instances", "-j"]))
                 if isinstance(item, dict) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,180}", str(item.get("instance", "")))
                 and re.fullmatch(r"wayland-[0-9]+", str(item.get("wl_socket", "")))
                 and (runtime / "hypr" / item["instance"] / ".socket.sock").is_socket()
                 and (runtime / item["wl_socket"]).is_socket()]
    if len(instances) != 1:
        raise ValueError("Cannot identify a unique phone compositor")
    instance = instances[0]
    os.environ.update(HYPRLAND_INSTANCE_SIGNATURE=instance["instance"], WAYLAND_DISPLAY=instance["wl_socket"])
    return runtime / "hypr" / instance["instance"] / ".socket.sock"


def query(path, request):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(2)
        connection.connect(str(path))
        connection.sendall(request.encode("ascii"))
        response = bytearray()
        while chunk := connection.recv(65536):
            response.extend(chunk)
            if len(response) > MAX_RESPONSE:
                raise ValueError("Oversized compositor response")
    return bytes(response)


def matching_id(client, entries, launcher):
    if not client.get("mapped") or client.get("hidden"):
        return None
    # Prefer exact declared class/desktop ID. Secondary heuristics may be shared
    # by unrelated apps (e.g. two desktop launchers for the same executable).
    classes = {v.lower() for v in (client.get("initialClass"), client.get("class")) if isinstance(v, str) and v}
    exact = [name for name, (declared, _) in entries.items() if classes & declared]
    if len(exact) == 1:
        return exact[0]
    matches = [name for name, (_, rules) in entries.items() if launcher["window_matches"](client, *rules)]
    if len(matches) == 1 and not exact:
        return matches[0]
    # GIO / GTK launches identify the actual system .desktop file in the client environment.
    pid = client.get("pid")
    if type(pid) is int and pid > 0:
        try:
            with Path(f"/proc/{pid}/environ").open("rb") as f:
                env = f.read(131072).split(b"\0")
            for name in entries:
                if os.fsencode("GIO_LAUNCHED_DESKTOP_FILE=" + str(SYSTEM_APPS / name)) in env:
                    return name
        except OSError:
            pass
    return None


def catalog(names, launcher):
    result = {}
    for name in names:
        app_id = name.removesuffix(".desktop")
        entry = launcher["read_entry"](SYSTEM_APPS / name)
        if not entry:
            continue
        declared = {app_id.lower()}
        if cls := entry.get("StartupWMClass"):
            declared.add(cls.lower())
        result[name] = (declared, launcher["matchers"](app_id, entry))
    return result


def panel_lit():
    try:
        name = call(["/usr/bin/omarchy-hw-display"])
    except (OSError, subprocess.SubprocessError):
        return True  # The qualified VM has a virtual DPMS display only.
    if not re.fullmatch(r"[a-zA-Z0-9_.:-]+", name):
        return True
    power = Path("/sys/class/backlight") / name / "bl_power"
    try:
        return power.read_text().strip() == "0"
    except FileNotFoundError:
        return True


def sample(path, names, denied, launcher):
    entries = catalog(names, launcher)
    active = json.loads(query(path, "j/activewindow"))
    current = matching_id(active, entries, launcher)
    if denied:
        for client in json.loads(query(path, "j/clients")):
            address = client.get("address", "")
            if (isinstance(address, str) and ADDRESS.fullmatch(address)
                    and matching_id(client, entries, launcher) in denied):
                # Close the identified window through its owning compositor. Never kill
                # a PID or select whichever unrelated window happens to be focused now.
                result = query(path, f'dispatch hl.dsp.window.close({{ window = "address:{address}" }})')
                if result.strip() != b"ok":
                    raise ValueError("Compositor refused to close an expired application")
    if current and current not in denied:
        monitors = json.loads(query(path, "j/monitors"))
        monitor = active.get("monitor")
        if any(m.get("id") == monitor and m.get("dpmsStatus") is True and not m.get("disabled") for m in monitors):
            # The Shell lock can own an overlay while Hyprland still reports the app.
            locked = call(["/usr/bin/omarchy-shell", "lock", "isLocked"])
            if locked not in ("true", "false"):
                raise ValueError("Unknown shell lock state")
            if locked == "false" and panel_lit():
                return current
    return None


def main():
    if os.geteuid() == 0:
        raise ValueError("Compositor observation requires the daily user's identity")
    request = json.loads(sys.stdin.buffer.read(131072))
    launcher = runpy.run_path("/usr/bin/omamobile-launch")
    result = sample(configure_session(), request["names"], set(request["denied"]), launcher)
    print(json.dumps(result))


if __name__ == "__main__":
    main()

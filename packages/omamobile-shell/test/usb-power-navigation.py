#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Click through the ordinary phone menu and Back in a portrait QEMU fixture."""
import argparse
import csv
import io
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time


class Display:
    def __init__(self, stream, directory, grab):
        self.stream = stream
        self.directory = directory
        self.grab = grab

    def call(self, command, **arguments):
        self.stream.write((json.dumps({"execute": command, "arguments": arguments}) + "\n").encode())
        self.stream.flush()
        while True:
            response = json.loads(self.stream.readline())
            if "error" in response:
                raise RuntimeError(response["error"])
            if "return" in response:
                return response["return"]

    def tap(self, x, y):
        # The phone VM uses a portrait 960x2080 framebuffer. QEMU pointer
        # coordinates span 0..32767 independently on each axis.
        self.call("input-send-event", events=[
            {"type": "abs", "data": {"axis": axis, "value": round(pos * 32767 / length)}}
            for axis, pos, length in (("x", x, 960), ("y", y, 2080))
        ])
        for down in (True, False):
            self.call("input-send-event", events=[{"type": "btn", "data": {"button": "left", "down": down}}])
            time.sleep(0.1)

    def wait_for(self, name, *labels):
        path = self.directory / (name + ".png")
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            if self.grab:
                path.write_bytes(subprocess.check_output(self.grab, timeout=15))
            else:
                self.call("screendump", filename=str(path), format="png")
            output = subprocess.check_output(["tesseract", str(path), "stdout", "-l", "eng", "tsv"],
                                             stderr=subprocess.DEVNULL, text=True, timeout=10)
            rows = list(csv.DictReader(io.StringIO(output), delimiter="\t"))
            if not rows or (int(rows[0]["width"]), int(rows[0]["height"])) != (960, 2080):
                raise RuntimeError("Expected the 960x2080 portrait phone VM")
            words = {row["text"].strip(".…").casefold(): row for row in rows if row["level"] == "5"}
            if all(label.casefold() in words for label in labels):
                return words
            time.sleep(0.2)
        raise RuntimeError(f"{name}: expected visible words {labels!r}")

    def tap_word(self, row):
        self.tap(int(row["left"]) + int(row["width"]) / 2, int(row["top"]) + int(row["height"]) / 2)

    def check(self):
        self.wait_for("quick-settings", "Bluetooth", "Torch")
        self.tap(870, 94)  # ordinary Settings gear in the expanded shade
        self.tap_word(self.wait_for("root-menu", "Setup", "Install")["setup"])
        self.tap_word(self.wait_for("setup", "Power", "Monitors")["power"])
        self.tap_word(self.wait_for("power", "Back", "computer")["back"])
        self.wait_for("after-back", "Power", "Monitors", "Keybindings")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qmp", required=True, type=Path, help="local QMP socket of the disposable phone VM")
    parser.add_argument("--captures", type=Path, help="new directory for the five screenshots")
    parser.add_argument("--grab", nargs=argparse.REMAINDER, help="guest screenshot command emitting PNG for a headless GPU")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as client:
        directory = Path(tmp)
        if args.captures:
            directory = args.captures.resolve()
            directory.mkdir(mode=0o700)
        client.settimeout(15)
        client.connect(str(args.qmp))
        with client.makefile("rwb") as stream:
            if "QMP" not in json.loads(stream.readline()):
                raise RuntimeError("Expected a QEMU monitor")
            display = Display(stream, directory, args.grab)
            display.call("qmp_capabilities")
            display.check()
    print("Passed: ordinary gear → Setup → Power & sleep → Back to Setup")


if __name__ == "__main__":
    main()

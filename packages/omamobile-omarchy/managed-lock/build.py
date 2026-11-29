#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Prepare the opt-in Screen Time lock from a qualified Omarchy baseline."""

import hashlib
from pathlib import Path
import subprocess
import tempfile


SOURCE = Path(__file__).resolve().parent
TARGET = "/usr/share/omarchy/shell/plugins/lock/"
SHELL_FILES = ("Service.qml", "LockView.qml")
ADDITIONS = ("ScreenTimeGuard.qml", "ScreenTimeDecision.js")
BASELINES = {
    (
        "3653eca4e1c837f25415ea72146fdf52b137be732bfd04f77aa02271326ceb94",
        "53eb8a76d4959d451542b521ecdbbf14447a29413d91cd2b6d4b861ed0ab2de1",
    ): "original.patch",
    (
        "f279db56b063ba67a65069dc1e5a4cdfdc37bfaf8da23bd8610c717896b2cde0",
        "531602a6cce187c3989a09a897e5dbbe53f72e47bc8f371e1a0b782b905c523d",
    ): "november.patch",
}


def build(baseline):
    lock = Path(baseline)
    if not (lock / SHELL_FILES[0]).is_file():
        lock /= TARGET.lstrip("/")
    before = {TARGET + name: (lock / name).read_bytes() for name in SHELL_FILES}
    hashes = tuple(hashlib.sha256(data).hexdigest() for data in before.values())
    patch = BASELINES.get(hashes)
    if patch is None:
        raise ValueError("Unqualified lock baseline")
    for name in ADDITIONS:
        if (lock / name).exists() or (lock / name).is_symlink():
            raise ValueError("Native screen policy already exists in baseline: " + name)
        before[TARGET + name] = None
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        for name in SHELL_FILES:
            (work / name).write_bytes(before[TARGET + name])
        result = subprocess.run(
            ["patch", "--batch", "--forward", "--fuzz=0", "-p1", "--input", str(SOURCE / patch)],
            cwd=work, capture_output=True, text=True, timeout=30,
        )
        if result.returncode:
            raise ValueError("Managed lock patch failed: " + result.stdout + result.stderr)
        after = {TARGET + name: (work / name).read_bytes() for name in SHELL_FILES}
    after.update({TARGET + name: (SOURCE / name).read_bytes() for name in ADDITIONS})
    return before, after


def pam_wrapper(name):
    if name not in ("password", "fingerprint"):
        raise ValueError("Unsupported PAM service")
    return (SOURCE / "pam" / ("omarchy-lock-" + name)).read_bytes()

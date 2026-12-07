#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Stage exactly one unqualified OpenSSH public key as inert image data."""

import os
from pathlib import Path
import stat
import subprocess
import sys


KEY_TYPES = {
    b"ssh-ed25519", b"ssh-rsa", b"sk-ssh-ed25519@openssh.com",
    b"sk-ecdsa-sha2-nistp256@openssh.com",
    *(f"ecdsa-sha2-nistp{size}".encode("ascii") for size in (256, 384, 521)),
}
MAX_KEY_BYTES = 8192


def stage(source, target):
    descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError
        contents = stream.read(MAX_KEY_BYTES + 1)
    line = contents.removesuffix(b"\n")
    if len(contents) > MAX_KEY_BYTES or not line.decode("utf-8").isprintable():
        raise ValueError
    fields = line.split(maxsplit=2)
    if len(fields) < 2 or fields[0] not in KEY_TYPES:
        raise ValueError
    subprocess.run(["ssh-keygen", "-l", "-f", "-"], input=b" ".join(fields[:2]) + b"\n",
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=10)
    with Path(target).open("xb") as stream:
        stream.write(contents)


if __name__ == "__main__":
    try:
        stage(*sys.argv[1:])
    except (OSError, ValueError, subprocess.SubprocessError):
        sys.exit("error: the parent SSH preset must be one readable, plain OpenSSH public key (ssh-keygen required)")

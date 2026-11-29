#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Download Alpine aarch64 packages plus their dependencies, verifying checksums.

Usage: alpine-fetch.py <alpine-version> <download-dir> <package>...
Prints the paths of the downloaded .apk files. Exits, before downloading or
printing anything, if a package or a dependency has no package or provider in
either index.

OMAMOBILE_ALPINE_LOCK selects an offline JSON lock: schema_version 1,
alpine_version, rootfs {filename, sha256}, and requests [{packages, files}].
Each packages array is an allowed command-line request; its files object maps
the complete pinned dependency closure's APK basenames to SHA-256.
Nothing is fetched or printed unless all selected files verify. In this mode,
--check-rootfs <version> <tarball> checks the separately cached root filesystem.
"""
import base64, hashlib, io, json, os, re, stat, sys, tarfile, urllib.request
from pathlib import Path


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate offline lock key")
        result[key] = value
    return result


def checked_file(path, expected):
    path = Path(path).absolute()
    if path.resolve() != path or not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("offline cache needs a regular nonsymlink file: " + str(path))
    if not isinstance(expected, str) or not re.fullmatch("[0-9a-f]{64}", expected):
        raise ValueError("invalid offline checksum")
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != expected:
        raise ValueError("offline checksum mismatch: " + path.name)
    return path


def offline(argv, lock_path):
    with Path(lock_path).open("rb") as stream:
        data = stream.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError("offline lock is too large")
    lock = json.loads(data, object_pairs_hook=unique_object)
    if (not isinstance(lock, dict)
            or set(lock) != {"schema_version", "alpine_version", "rootfs", "requests"}
            or type(lock["schema_version"]) is not int or lock["schema_version"] != 1):
        raise ValueError("invalid offline lock schema")
    rootfs = bool(argv and argv[0] == "--check-rootfs")
    args = argv[1:] if rootfs else argv
    if len(args) < 2 or args[0] != lock["alpine_version"]:
        raise ValueError("offline Alpine version differs")
    version, destination, *wanted = args
    if rootfs:
        pin = lock["rootfs"]
        if (wanted or not isinstance(pin, dict) or set(pin) != {"filename", "sha256"}
                or pin["filename"] != f"alpine-minirootfs-{version}-aarch64.tar.gz"
                or Path(destination).name != pin["filename"]):
            raise ValueError("unexpected offline root filesystem")
        checked_file(destination, pin["sha256"])
        return
    if not wanted or len(set(wanted)) != len(wanted) or not isinstance(lock["requests"], list):
        raise ValueError("invalid offline package request")
    matches = []
    for request in lock["requests"]:
        if (not isinstance(request, dict) or set(request) != {"packages", "files"}
                or not isinstance(request["packages"], list)
                or not all(isinstance(name, str) for name in request["packages"])
                or len(set(request["packages"])) != len(request["packages"])):
            raise ValueError("invalid offline request definition")
        if set(request["packages"]) == set(wanted):
            matches.append(request)
    if len(matches) != 1:
        raise ValueError("unlisted or ambiguous offline package request")
    files = matches[0]["files"]
    if not isinstance(files, dict) or not files:
        raise ValueError("empty offline package closure")
    paths = []
    for name, checksum in sorted(files.items()):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*\.apk", name):
            raise ValueError("invalid offline package filename")
        paths.append(checked_file(Path(destination) / name, checksum))
    for path in paths:
        print(path)


if "OMAMOBILE_ALPINE_LOCK" in os.environ:
    try:
        offline(sys.argv[1:], os.environ["OMAMOBILE_ALPINE_LOCK"])
    except (ValueError, OSError, TypeError, KeyError) as error:
        sys.exit("alpine-fetch: " + str(error))
    sys.exit(0)
if len(sys.argv) < 3 or sys.argv[1] == "--check-rootfs":
    sys.exit("alpine-fetch: expected version, directory and packages; --check-rootfs requires an offline lock")

version, dest, wanted = sys.argv[1], Path(sys.argv[2]), sys.argv[3:]
branch = "v" + ".".join(version.split(".")[:2])
repos = [f"https://dl-cdn.alpinelinux.org/alpine/{branch}/{r}/aarch64" for r in ("main", "community")]
dest.mkdir(parents=True, exist_ok=True)

pkgs, provides = {}, {}
for repo in repos:
    index = urllib.request.urlopen(f"{repo}/APKINDEX.tar.gz").read()
    with tarfile.open(fileobj=io.BytesIO(index)) as t:
        text = t.extractfile("APKINDEX").read().decode()
    for block in text.strip().split("\n\n"):
        p = dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
        p["repo"] = repo
        pkgs.setdefault(p["P"], p)
        for prov in p.get("p", "").split():
            provides.setdefault(prov.split("=")[0], p["P"])

# Already in the minirootfs
base = {"musl", "busybox", "busybox-binsh", "alpine-baselayout", "alpine-baselayout-data",
        "alpine-keys", "apk-tools", "ca-certificates-bundle", "libcrypto3", "libssl3",
        "ssl_client", "zlib", "scanelf", "musl-utils", "libc-utils", "alpine-release"}

def requirement(dep):
    """The name a D: entry needs (version constraint dropped), or None for a conflict (!name)."""
    return None if dep.startswith("!") else re.split(r"[<>=~]", dep, maxsplit=1)[0]

todo, seen, missing = [(w, "the command line") for w in wanted], set(), set()
while todo:
    name, needed_by = todo.pop()
    name = provides.get(name, name)
    if name in seen or name in base:
        continue
    if name not in pkgs:
        missing.add(f"{name} (needed by {needed_by})")
        continue
    seen.add(name)
    todo += [(d, name) for d in map(requirement, pkgs[name].get("D", "").split()) if d]
if missing:
    sys.exit("alpine-fetch: no package or provider in the index for " + ", ".join(sorted(missing)))

for name in sorted(seen):
    p = pkgs[name]
    path = dest / f"{name}-{p['V']}.apk"
    # A cached file counts only at the index's size. Each run writes its own
    # temporary file beside it and renames it into place, so a write cut off
    # part-way (a full disk, a killed run) never lands under the package's name
    if not path.exists() or ("S" in p and path.stat().st_size != int(p["S"])):
        data = urllib.request.urlopen(f"{p['repo']}/{path.name}").read()
        # C: is "Q1" + base64(sha1) of the control section; check the whole file's size instead
        if int(p["S"]) != len(data):
            sys.exit(f"size mismatch for {path.name}")
        part = f"{path}.{os.urandom(4).hex()}.part"  # this run's own, created exclusively
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.replace(part, path)
        except BaseException:
            os.unlink(part)
            raise
    print(path)

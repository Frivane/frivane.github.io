#!/usr/bin/env python3
"""Write downloads.json for a release from the final local files.

Usage: make_downloads.py VERSION MACOS_ZIP ANDROID_APK OUTPUT [PLATFORM=FILE ...]
Optional platforms (direct site download): windows, linux, openwrt-apk-x86_64,
openwrt-apk-aarch64, openwrt-ipk-x86_64, openwrt-ipk-aarch64.
The owner then signs OUTPUT with the release key and uploads both files:
  openssl pkeyutl -sign -rawin -inkey KEY -in downloads.json -out downloads.json.sig
"""
import hashlib
import json
import pathlib
import sys

from render import SCHEMA, parse


def entry(path):
    body = path.read_bytes()
    return {"name": path.name, "size": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def build(version, macos, android, extra=None):
    files = {"macos": entry(macos), "android": entry(android)}
    for platform, path in (extra or {}).items():
        files[platform] = entry(path)
    data = {"schema": SCHEMA, "tag": f"v{version}", "version": version, "files": files}
    raw = (json.dumps(data, indent=2) + "\n").encode("ascii")
    parse(raw)
    return raw


if __name__ == "__main__":
    if len(sys.argv) < 5 or any("=" not in item for item in sys.argv[5:]):
        sys.exit(__doc__)
    extra = {key: pathlib.Path(value) for key, value in (item.split("=", 1) for item in sys.argv[5:])}
    with open(sys.argv[4], "xb") as handle:
        handle.write(build(sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]), extra))

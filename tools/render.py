#!/usr/bin/env python3
"""Build the site for the newest published Frivane release.

The site never trusts a release because it exists. A release is shown only when
its `downloads.json` carries a valid Ed25519 signature of the release key whose
public half is committed here (release/public-key.pem), and when every listed
file has exactly the signed name, size and SHA-256. `release/pinned.json` is the
reviewed starting point: an older version is never shown again. Any doubt ends
with a non-zero exit code; nothing is deployed and the site stays as it was.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

import leaks

REPOSITORY = "Frivane/frivane"
API = f"https://api.github.com/repos/{REPOSITORY}/releases/latest"
RELEASES = f"https://github.com/{REPOSITORY}/releases"
LIVE = "https://frivane.com/downloads.json"
SCHEMA = "frivane-site-downloads-v1"
DOCUMENT_LIMIT = 65536
FILE_LIMIT = 512 * 1024 * 1024
NUMBER = r"(?:0|[1-9][0-9]{0,5})"
VERSION = re.compile(rf"({NUMBER})\.({NUMBER})\.({NUMBER})")
REQUIRED = {
    "macos": r"(?:AEGIS|Frivane)-macOS-[0-9]{1,6}\.zip",
    "android": r"(?:AEGIS|Frivane)-Android-{version}-r[0-9]{1,6}\.apk",
}
# Optional direct downloads; without them the button opens the release page.
OPTIONAL = {
    "windows": r"Frivane-Windows-{version}-x64\.zip",
    "linux": r"get-frivane\.sh",
    "openwrt-apk-x86_64": r"(?:aegis|frivane)-{version}-r[0-9]{1,4}\.x86_64\.apk",
    "openwrt-apk-aarch64": r"(?:aegis|frivane)-{version}-r[0-9]{1,4}\.aarch64_cortex-a53\.apk",
    "openwrt-ipk-x86_64": r"(?:aegis|frivane)_{version}-r[0-9]{1,4}_x86_64\.ipk",
    "openwrt-ipk-aarch64": r"(?:aegis|frivane)_{version}-r[0-9]{1,4}_aarch64_cortex-a53\.ipk",
}
NAMES = {**REQUIRED, **OPTIONAL}
# Page placeholder of each optional platform.
OPTIONAL_TOKENS = {
    "linux": "@@LINUX_URL@@",
    "windows": "@@WINDOWS_URL@@",
    "openwrt-apk-x86_64": "@@OPENWRT_APK_X86_64_URL@@",
    "openwrt-apk-aarch64": "@@OPENWRT_APK_AARCH64_URL@@",
    "openwrt-ipk-x86_64": "@@OPENWRT_IPK_X86_64_URL@@",
    "openwrt-ipk-aarch64": "@@OPENWRT_IPK_AARCH64_URL@@",
}
# Every placeholder must be found exactly this often: page HTML and its script.
TOKENS = {"@@MACOS_URL@@": 2, "@@ANDROID_URL@@": 2, **{token: 2 for token in OPTIONAL_TOKENS.values()}}


class Refused(Exception):
    """The release cannot be shown; the published site must stay unchanged."""


def need(condition, reason):
    if not condition:
        raise Refused(reason)


def unique(pairs):
    result = dict(pairs)
    need(len(result) == len(pairs), "duplicate key in the download list")
    return result


def version_key(text):
    match = VERSION.fullmatch(text) if isinstance(text, str) else None
    need(match, "invalid version")
    return tuple(int(part) for part in match.groups())


def parse(raw):
    """Read a download list strictly: known fields only, no free-form values."""
    need(0 < len(raw) <= DOCUMENT_LIMIT, "download list size")
    try:
        data = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise Refused("download list is not plain JSON") from error
    need(isinstance(data, dict) and set(data) == {"schema", "tag", "version", "files"},
         "unexpected fields in the download list")
    need(data["schema"] == SCHEMA, "unknown download list schema")
    version_key(data["version"])
    need(data["tag"] == "v" + data["version"], "tag and version differ")
    files = data["files"]
    need(isinstance(files, dict) and set(REQUIRED) <= set(files) <= set(NAMES),
         "unexpected platforms")
    for platform, entry in files.items():
        need(isinstance(entry, dict) and set(entry) == {"name", "size", "sha256"},
             f"unexpected fields for {platform}")
        pattern = NAMES[platform].replace("{version}", re.escape(data["version"]))
        need(isinstance(entry["name"], str) and re.fullmatch(pattern, entry["name"]),
             f"unexpected file name for {platform}")
        need(type(entry["size"]) is int and 0 < entry["size"] <= FILE_LIMIT,
             f"unexpected size for {platform}")
        need(isinstance(entry["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]),
             f"invalid SHA-256 for {platform}")
    return data


def verify_signature(raw, signature, key):
    need(len(signature) == 64, "signature length")
    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        (root / "document").write_bytes(raw)
        (root / "signature").write_bytes(signature)
        result = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(key), "-rawin",
             "-in", str(root / "document"), "-sigfile", str(root / "signature")],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False)
    need(result.returncode == 0, "the download list is not signed by the release key")


def fetch(url, limit, token=None):
    """GET with a size limit. The token goes to the GitHub API only."""
    need(url.startswith("https://"), "not an HTTPS address")
    headers = {"User-Agent": "frivane-site"}
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=60) as response:
        body = response.read(limit + 1)
    need(len(body) <= limit, "response is larger than allowed")
    return body


def asset(release, name):
    found = [item for item in release.get("assets", []) if item.get("name") == name]
    need(len(found) == 1, f"the release does not contain {name}")
    need(found[0].get("state") == "uploaded", f"{name} is not fully uploaded")
    return found[0]


def select(release, pinned, key, get):
    """Return (data, raw, signature) of the release, or refuse it."""
    need(release.get("draft") is False and release.get("prerelease") is False,
         "not a published stable release")
    tag = release.get("tag_name")
    if tag == pinned["tag"]:
        return pinned, None, None
    need(isinstance(tag, str) and VERSION.fullmatch(tag[1:]) and tag[0] == "v", "unexpected tag")
    base = f"{RELEASES}/download/{tag}/"
    for name in ("downloads.json", "downloads.json.sig"):
        asset(release, name)
    raw = get(base + "downloads.json", DOCUMENT_LIMIT)
    signature = get(base + "downloads.json.sig", 64)
    verify_signature(raw, signature, key)
    data = parse(raw)
    need(data["tag"] == tag, "the signed list belongs to another release")
    return data, raw, signature


def check_files(data, release, get):
    for entry in data["files"].values():
        listed = asset(release, entry["name"])
        need(listed.get("size") == entry["size"], f"{entry['name']}: size differs")
        need(listed.get("digest") == "sha256:" + entry["sha256"], f"{entry['name']}: digest differs")
        body = get(f"{RELEASES}/download/{data['tag']}/{entry['name']}", entry["size"])
        need(len(body) == entry["size"] and hashlib.sha256(body).hexdigest() == entry["sha256"],
             f"{entry['name']}: downloaded bytes differ")


def live_version(get):
    """Version on the published site; None before the first automatic build."""
    try:
        return parse(get(LIVE, DOCUMENT_LIMIT))["version"]
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def render(source, output, data, raw=None, signature=None):
    base = f"{RELEASES}/download/{data['tag']}/"
    release_page = f"{RELEASES}/tag/{data['tag']}"
    values = {
        "@@MACOS_URL@@": base + data["files"]["macos"]["name"],
        "@@ANDROID_URL@@": base + data["files"]["android"]["name"],
    }
    for platform, token in OPTIONAL_TOKENS.items():
        entry = data["files"].get(platform)
        values[token] = base + entry["name"] if entry else release_page
    shutil.copytree(source, output)
    counts = dict.fromkeys(TOKENS, 0)
    for path in output.rglob("*"):
        need(not path.is_symlink(), "links are not allowed in the site")
        if path.suffix not in (".html", ".js"):
            continue
        body = path.read_bytes()
        for token, value in values.items():
            counts[token] += body.count(token.encode())
            body = body.replace(token.encode(), value.encode())
        need(not re.search(rb"@@[A-Z_]+@@", body), f"unknown placeholder in {path.name}")
        path.write_bytes(body)
    need(counts == TOKENS, f"placeholders changed: {counts}")
    document = raw or (json.dumps(data, indent=2) + "\n").encode()
    (output / "downloads.json").write_bytes(document)
    if signature:
        (output / "downloads.json.sig").write_bytes(signature)
    found = leaks.findings(output)
    need(not found, "; ".join(f"{name}: {rule}" for name, rule in found))


def run(root, output, get, live=True):
    pinned = parse((root / "release/pinned.json").read_bytes())
    release = json.loads(get(API, 8 * 1024 * 1024))
    data, raw, signature = select(release, pinned, root / "release/public-key.pem", get)
    shown = live_version(get) if live else None
    floor = max(version_key(pinned["version"]), version_key(shown) if shown else (0, 0, 0))
    need(version_key(data["version"]) >= floor, "older than the version already shown")
    check_files(data, release, get)
    render(root / "public", output, data, raw, signature)
    return data["version"], shown


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    arguments = parser.parse_args()
    root = pathlib.Path(__file__).resolve().parent.parent
    token = os.environ.get("GITHUB_TOKEN")
    try:
        version, shown = run(root, arguments.output, lambda url, limit: fetch(url, limit, token))
    except Refused as error:
        sys.exit(f"REFUSED: {error}. The published site is unchanged.")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"REFUSED: {type(error).__name__}. The published site is unchanged.")
    print(f"site built for {version}; the site shows {shown or 'a manual build'}")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="ascii") as handle:
            handle.write(f"changed={'true' if version != shown else 'false'}\n")


if __name__ == "__main__":
    main()

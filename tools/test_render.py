"""Tests of the release-to-site rules. Every refusal must leave no built site."""
import copy
import hashlib
import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest
import urllib.error

import make_downloads
import render

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASE = render.RELEASES + "/download/"


class World:
    """One fake GitHub with a signed release 0.3.52, served from memory."""

    def __init__(self, directory):
        self.root = directory / "repo"
        shutil.copytree(ROOT / "public", self.root / "public")
        (self.root / "release").mkdir()
        self.key = self.new_key(directory / "key.pem", self.root / "release/public-key.pem")
        self.other = self.new_key(directory / "other.pem", directory / "other.pub")
        self.output = directory / "out"
        self.web = {}
        pinned = self.files("0.3.51", "AEGIS-macOS-68.zip")
        (self.root / "release/pinned.json").write_bytes(pinned)
        self.raw = self.files("0.3.52", "AEGIS-macOS-70.zip")
        self.publish("0.3.52", self.raw, self.sign(self.raw, self.key))
        self.live("0.3.51")

    @staticmethod
    def new_key(private, public):
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", private], check=True)
        subprocess.run(["openssl", "pkey", "-in", private, "-pubout", "-out", public], check=True)
        return private

    def sign(self, raw, key):
        document = self.root.parent / "document"
        document.write_bytes(raw)
        signature = self.root.parent / "signature"
        subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key,
                        "-in", document, "-out", signature], check=True)
        return signature.read_bytes()

    def files(self, version, macos):
        folder = self.root.parent / version
        folder.mkdir(exist_ok=True)
        names = [macos, f"AEGIS-Android-{version}-r7.apk"]
        for name in names:
            (folder / name).write_bytes(f"{version} {name}".encode())
            self.web[f"{BASE}v{version}/{name}"] = (folder / name).read_bytes()
        return make_downloads.build(version, *(folder / name for name in names))

    def publish(self, version, raw, signature):
        base = f"{BASE}v{version}/"
        self.web[base + "downloads.json"] = raw
        self.web[base + "downloads.json.sig"] = signature
        self.release = {"tag_name": f"v{version}", "draft": False, "prerelease": False, "assets": [
            {"name": url[len(base):], "state": "uploaded", "size": len(body),
             "digest": "sha256:" + hashlib.sha256(body).hexdigest()}
            for url, body in self.web.items() if url.startswith(base)]}

    def live(self, version):
        self.web[render.LIVE] = self.files(version, "AEGIS-macOS-1.zip")

    def get(self, url, limit):
        if url == render.API:
            return json.dumps(self.release).encode()
        if url not in self.web:
            raise urllib.error.HTTPError(url, 404, "missing", {}, None)
        render.need(len(self.web[url]) <= limit, "response is larger than allowed")
        return self.web[url]

    def run(self):
        return render.run(self.root, self.output, self.get)


class RenderTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.world = World(pathlib.Path(temporary.name))

    def refused(self, reason):
        with self.assertRaisesRegex(render.Refused, reason):
            self.world.run()
        self.assertFalse(self.world.output.exists())

    def resign(self, change, key=None):
        data = json.loads(self.world.raw)
        change(data)
        raw = json.dumps(data).encode()
        self.world.publish("0.3.52", raw, self.world.sign(raw, key or self.world.key))

    def test_signed_release_appears_everywhere(self):
        self.assertEqual(self.world.run(), ("0.3.52", "0.3.51"))
        page = (self.world.output / "index.html").read_text()
        script = next(self.world.output.glob("assets/routes-*.js")).read_text()
        for text in (page, script):
            self.assertEqual(text.count(BASE + "v0.3.52/AEGIS-macOS-70.zip"), 1)
            self.assertEqual(text.count(BASE + "v0.3.52/AEGIS-Android-0.3.52-r7.apk"), 1)
            # Without direct files, Linux, Windows and four OpenWrt buttons open the release page.
            self.assertEqual(text.count(render.RELEASES + "/tag/v0.3.52"), 6)
            self.assertNotIn("v0.3.51", text)
        self.assertEqual((self.world.output / "downloads.json").read_bytes(), self.world.raw)

    def test_optional_platforms_download_directly(self):
        folder = self.world.root.parent / "0.3.52"
        names = {"windows": "Frivane-Windows-0.3.52-x64.zip", "linux": "get-frivane.sh",
                 "openwrt-apk-x86_64": "aegis-0.3.52-r1.x86_64.apk",
                 "openwrt-apk-aarch64": "aegis-0.3.52-r1.aarch64_cortex-a53.apk",
                 "openwrt-ipk-x86_64": "aegis_0.3.52-r1_x86_64.ipk",
                 "openwrt-ipk-aarch64": "aegis_0.3.52-r1_aarch64_cortex-a53.ipk"}
        for name in names.values():
            (folder / name).write_bytes(name.encode())
            self.world.web[f"{BASE}v0.3.52/{name}"] = name.encode()
        raw = make_downloads.build("0.3.52", folder / "AEGIS-macOS-70.zip",
                                   folder / "AEGIS-Android-0.3.52-r7.apk",
                                   {key: folder / name for key, name in names.items()})
        self.world.publish("0.3.52", raw, self.world.sign(raw, self.world.key))
        self.assertEqual(self.world.run()[0], "0.3.52")
        page = (self.world.output / "index.html").read_text()
        script = next(self.world.output.glob("assets/routes-*.js")).read_text()
        for text in (page, script):
            for name in names.values():
                self.assertEqual(text.count(BASE + "v0.3.52/" + name), 1)
            self.assertNotIn(render.RELEASES + "/tag/v0.3.52", text)

    def test_unknown_optional_name_is_refused(self):
        self.resign(lambda data: data["files"].update(
            windows={"name": "setup.exe", "size": 1, "sha256": "0" * 64}))
        self.refused("unexpected file name for windows")

    def test_pinned_release_needs_no_signature(self):
        self.world.files("0.3.51", "AEGIS-macOS-68.zip")
        self.world.publish("0.3.51", b"", b"")
        self.assertEqual(self.world.run()[0], "0.3.51")

    def test_first_automatic_build_without_a_live_list(self):
        del self.world.web[render.LIVE]
        self.assertEqual(self.world.run(), ("0.3.52", None))

    def test_unsigned_release(self):
        self.world.release["assets"] = [a for a in self.world.release["assets"]
                                        if a["name"] != "downloads.json.sig"]
        self.refused("does not contain downloads.json.sig")

    def test_foreign_key(self):
        self.resign(lambda data: None, self.world.other)
        self.refused("not signed by the release key")

    def test_changed_after_signing(self):
        raw = self.world.raw.replace(b"macOS-70", b"macOS-71")
        self.world.publish("0.3.52", raw, self.world.sign(self.world.raw, self.world.key))
        self.refused("not signed by the release key")

    def test_replaced_file_with_updated_github_digest(self):
        name = "AEGIS-Android-0.3.52-r7.apk"
        self.world.web[f"{BASE}v0.3.52/{name}"] = b"x" * len(f"0.3.52 {name}")
        self.world.publish("0.3.52", self.world.raw, self.world.sign(self.world.raw, self.world.key))
        self.refused("digest differs")

    def test_replaced_bytes_with_the_old_github_digest(self):
        name = "AEGIS-macOS-70.zip"
        self.world.web[f"{BASE}v0.3.52/{name}"] = b"x" * len(f"0.3.52 {name}")
        self.refused("downloaded bytes differ")

    def test_old_signed_list_in_a_new_release(self):
        old = self.world.files("0.3.50", "AEGIS-macOS-67.zip")
        self.world.publish("0.3.52", old, self.world.sign(old, self.world.key))
        self.refused("belongs to another release")

    def test_rollback_below_the_pinned_version(self):
        old = self.world.files("0.3.50", "AEGIS-macOS-67.zip")
        self.world.publish("0.3.50", old, self.world.sign(old, self.world.key))
        self.refused("older than the version already shown")

    def test_rollback_below_the_shown_version(self):
        self.world.live("0.3.60")
        self.refused("older than the version already shown")

    def test_draft_and_prerelease(self):
        for field in ("draft", "prerelease"):
            with self.subTest(field):
                saved = copy.deepcopy(self.world.release)
                self.world.release[field] = True
                self.refused("not a published stable release")
                self.world.release = saved

    def test_signed_values_are_still_limited(self):
        cases = (
            (lambda d: d["files"]["macos"].update(name='x"><script>.zip'), "unexpected file name"),
            (lambda d: d["files"]["android"].update(name="AEGIS-Android-0.3.51-r7.apk"), "unexpected file name"),
            (lambda d: d["files"]["macos"].update(url="https://example.org"), "unexpected fields"),
            (lambda d: d["files"]["macos"].update(size=True), "unexpected size"),
            (lambda d: d.update(schema="aegis_release_policy_v1"), "unknown download list schema"),
            (lambda d: d.update(version="0.3.052", tag="v0.3.052"), "invalid version"),
        )
        for change, reason in cases:
            with self.subTest(reason):
                self.resign(change)
                self.refused(reason)

    def test_unfinished_upload(self):
        self.world.release["assets"][0]["state"] = "starter"
        self.refused("not fully uploaded")

    def test_unreachable_live_site_is_not_treated_as_new(self):
        def get(url, limit):
            if url == render.LIVE:
                raise urllib.error.HTTPError(url, 503, "down", {}, None)
            return self.world.get(url, limit)
        with self.assertRaises(urllib.error.HTTPError):
            render.run(self.world.root, self.world.output, get)
        self.assertFalse(self.world.output.exists())

    def test_lost_placeholder(self):
        page = self.world.root / "public/index.html"
        page.write_bytes(page.read_bytes().replace(b"@@MACOS_URL@@", b"#"))
        with self.assertRaisesRegex(render.Refused, "placeholders changed"):
            self.world.run()

    def test_private_data_stops_the_build(self):
        (self.world.root / "public/assets/extra.js").write_text("192.0.2.17")
        with self.assertRaisesRegex(render.Refused, "assets/extra.js: IPv4 address"):
            self.world.run()

    def test_committed_pin_and_key(self):
        pinned = render.parse((ROOT / "release/pinned.json").read_bytes())
        self.assertGreaterEqual(render.version_key(pinned["version"]), (0, 3, 51))
        self.assertIn("BEGIN PUBLIC KEY", (ROOT / "release/public-key.pem").read_text())


if __name__ == "__main__":
    unittest.main()

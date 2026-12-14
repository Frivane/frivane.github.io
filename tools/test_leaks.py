"""Every kind of private data must stop the site, without being repeated in the log."""
import pathlib
import shutil
import tempfile
import unittest

import leaks

PUBLIC = pathlib.Path(__file__).resolve().parent.parent / "public"


class LeakTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.site = pathlib.Path(temporary.name) / "site"
        shutil.copytree(PUBLIC, self.site)

    def test_committed_site_is_clean(self):
        self.assertEqual(leaks.findings(self.site), [])

    def test_private_data_is_refused_by_rule(self):
        cases = {
            "IPv4 address": "server 192.0.2.17 here",
            "home directory": "/" + "Users/someone/build",
            "private key": "-----BEGIN PRIVATE KEY-----",
            "access token": "ghp_" + "a" * 36,
            "invitation": "aegis://join",
            "source map": "//# sourceMappingURL=x.js.map",
            "e-mail address": "person@example.org",
            "unexpected host": "https://relay.example.org/x",
        }
        page = self.site / "assets/extra.js"
        for rule, text in cases.items():
            with self.subTest(rule):
                page.write_text(text)
                found = leaks.findings(self.site)
                self.assertIn(("assets/extra.js", rule), found)
                self.assertNotIn(text, str(found))

    def test_protocol_relative_tracker_is_refused(self):
        (self.site / "assets/extra.js").write_text('load("//stats.example.org/a.js")')
        self.assertEqual(leaks.findings(self.site), [("assets/extra.js", "unexpected host")])

    def test_page_without_the_tag_manager(self):
        page = self.site / "index.html"
        page.write_bytes(page.read_bytes().replace(b"gtm.js?id=", b"gtm.js?x="))
        self.assertEqual(leaks.findings(self.site), [("index.html", "tag manager is missing")])

    def test_every_page_names_the_container(self):
        # Once in the loader and once in the noscript frame; the privacy page also names it in its text.
        for page in self.site.rglob("*.html"):
            with self.subTest(page.name):
                body = page.read_bytes()
                self.assertEqual(body.count(b"'dataLayer','" + leaks.GTM + b"'"), 1)
                self.assertEqual(body.count(b"ns.html?id=" + leaks.GTM + b"\""), 1)

    def test_licence_text_may_name_authors_but_not_servers(self):
        (self.site / "third-party-notices.txt").write_text("author@example.org 192.0.2.1")
        self.assertEqual(leaks.findings(self.site), [("third-party-notices.txt", "IPv4 address")])

    def test_unexpected_files(self):
        for name in (".env", "assets/a.js.map", "notes.md", "release.key"):
            with self.subTest(name):
                path = self.site / name
                path.write_text("x")
                self.assertEqual(leaks.findings(self.site), [(name, "unexpected file")])
                path.unlink()

    def test_page_without_the_policy(self):
        page = self.site / "index.html"
        page.write_bytes(page.read_bytes().replace(leaks.POLICY, b""))
        self.assertEqual(leaks.findings(self.site), [("index.html", "content policy is missing")])


if __name__ == "__main__":
    unittest.main()

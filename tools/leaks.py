"""Refuse a site that carries private data or contacts anyone but itself and Google Tag Manager.

The build log is public, so a finding names the file and the rule, never the value.
"""
import re

SUFFIXES = {".html", ".js", ".css", ".svg", ".txt", ".woff2", ".json", ".sig"}
LICENCES = ("third-party-notices.txt", "fonts/LICENSE-")  # authors named by their own licences
RULES = {
    "IPv4 address": rb"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w.])",
    "home directory": rb"/(?:Users|home)/[A-Za-z0-9._-]+|[A-Za-z]:\\+Users\\",
    "private key": rb"BEGIN [A-Z ]*PRIVATE KEY",
    "access token": rb"gh[pousr]_[A-Za-z0-9]{20}|github_pat_|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{20}",
    "invitation": rb"(?:aegis|frivane)://",
    "source map": rb"sourceMappingURL=",
}
EMAIL = rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}"
HOST = rb"(?:https?:)?//([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)"
# Names in links and XML namespaces; the policy below keeps the page from loading them.
# Google Tag Manager (container GTM-PP76XNF5) is the only outside service the pages load.
# The privacy page links to Google's privacy policy and the Google Analytics opt-out add-on.
HOSTS = {b"github.com", b"www.w3.org", b"react.dev", b"tailwindcss.com", b"www.googletagmanager.com",
         b"policies.google.com", b"tools.google.com"}
POLICY = (b"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
          b"script-src 'self' 'unsafe-inline' *.googletagmanager.com tagmanager.google.com; "
          b"style-src 'self' 'unsafe-inline' tagmanager.google.com fonts.googleapis.com; "
          b"img-src 'self' data: *.googletagmanager.com *.google-analytics.com ssl.gstatic.com www.gstatic.com; "
          b"font-src 'self' data: fonts.gstatic.com; "
          b"connect-src 'self' *.googletagmanager.com *.google-analytics.com *.analytics.google.com; "
          b"frame-src www.googletagmanager.com; "
          b"base-uri 'none'; form-action 'none'\"/>"
          b"<meta name=\"referrer\" content=\"no-referrer\"/>")
GTM = b"GTM-PP76XNF5"


def findings(root):
    result = []
    for path in sorted(root.rglob("*")):
        if path.is_dir() and not path.is_symlink():
            continue
        name = path.relative_to(root).as_posix()
        if name == ".nojekyll" and not path.read_bytes():
            continue
        if path.is_symlink() or path.suffix not in SUFFIXES or path.name.startswith("."):
            result.append((name, "unexpected file"))
            continue
        body = path.read_bytes()
        result += [(name, rule) for rule, pattern in RULES.items() if re.search(pattern, body)]
        if name.startswith(LICENCES) or path.suffix == ".woff2":
            continue
        if re.search(EMAIL, body):
            result.append((name, "e-mail address"))
        if set(re.findall(HOST, body)) - HOSTS:
            result.append((name, "unexpected host"))
        if path.suffix == ".html" and body.count(POLICY) != 1:
            result.append((name, "content policy is missing"))
        if path.suffix == ".html" and body.count(b"gtm.js?id='+i+dl") != 1:
            result.append((name, "tag manager is missing"))
    return result

"""Refuse a site that carries private data or contacts anyone but itself.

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
HOSTS = {b"github.com", b"www.w3.org", b"react.dev", b"tailwindcss.com"}
POLICY = (b"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
          b"script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
          b"img-src 'self' data:; font-src 'self'; connect-src 'self'; "
          b"base-uri 'none'; form-action 'none'\"/>"
          b"<meta name=\"referrer\" content=\"no-referrer\"/>")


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
    return result

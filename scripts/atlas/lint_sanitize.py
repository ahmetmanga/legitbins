"""Sanitization lint: keep employer and personal data out of the repo.

Scans raw text, line by line, so nothing hidden in sample events, overrides or
free-text fields slips through.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

DEFAULT_DENYLIST = Path.home() / ".config" / "benign-atlas" / "denylist.txt"
STAGED_SCOPE = ("data/", "tests/fixtures/")

_ALLOWED_IPS = {"0.0.0.0", "127.0.0.1"}
_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
_IP_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.]*\d)")
_INTERNAL_RE = re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.(local|corp|lan|internal|intra)\b", re.I)
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_SID_RE = re.compile(r"S-1-5-21-\d+-\d+-\d+")
_WIN_USER_RE = re.compile(r"\\+Users\\+([^\\\"'\s]+)\\", re.I)
# /home/ only at the start of a path, not as a URL segment (example.com/support/home/...)
_NIX_USER_RE = re.compile(r"(?:^|(?<=[\s\"'=(\[,:]))/home/([^/\"'\s]+)/")
_USER_OK = {"*", "public", "default", "all users", "<user>"}


@dataclass(frozen=True)
class Finding:
    rule: str
    line: int
    excerpt: str


def load_denylist(path: Path) -> list[str]:
    out = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        s = raw.strip()
        if s and not s.startswith("#"):
            out.append(s.lower())
    return out


def _is_flagged_ip(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    if text in _ALLOWED_IPS:
        return False
    return not any(ip in n for n in _DOC_NETS)


def scan_text(text: str, denylist: list[str] | None = None) -> list[Finding]:
    deny = [d.lower() for d in (denylist or [])]
    findings: list[Finding] = []
    for n, line in enumerate(text.splitlines(), start=1):
        excerpt = line.strip()[:120]

        def add(rule: str) -> None:
            findings.append(Finding(rule, n, excerpt))

        if any(_is_flagged_ip(m.group(1)) for m in _IP_RE.finditer(line)):
            add("ip")
        if _INTERNAL_RE.search(line):
            add("internal-domain")
        if _EMAIL_RE.search(line):
            add("email")
        if _SID_RE.search(line):
            add("sid")
        users = [m.group(1) for m in _WIN_USER_RE.finditer(line)]
        users += [m.group(1) for m in _NIX_USER_RE.finditer(line)]
        if any(u.lower() not in _USER_OK for u in users):
            add("user-path")
        low = line.lower()
        if any(d in low for d in deny):
            add("denylist")
    return findings


def _staged_files(repo: Path) -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(repo), "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
        check=True, capture_output=True, text=True,
    ).stdout.split()
    return [p for p in out if p.startswith(STAGED_SCOPE)]


def _staged_content(repo: Path, path: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "show", f":{path}"], check=True, capture_output=True, text=True,
    ).stdout


def main_lint_staged(repo: Path | None = None, denylist_path: Path = DEFAULT_DENYLIST) -> int:
    repo = repo or Path.cwd()
    if not denylist_path.exists():
        print("denylist missing: ~/.config/benign-atlas/denylist.txt", file=sys.stderr)
        return 1
    deny = load_denylist(denylist_path)
    bad = 0
    for path in _staged_files(repo):
        for f in scan_text(_staged_content(repo, path), deny):
            # never echo denylist matches: the excerpt is the sensitive string itself
            shown = "<redacted>" if f.rule == "denylist" else f.excerpt
            print(f"{path}:{f.line}: {f.rule}: {shown}", file=sys.stderr)
            bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main_lint_staged())

"""Scan every blob in git history for sensitive strings before the repo goes public."""

from __future__ import annotations

import subprocess
from pathlib import Path

from atlas.lint_sanitize import Finding, scan_text

AUDIT_PREFIXES = ("data/", "tests/fixtures/", "site/src/")
AUDIT_FILES = ("README.md", "CONTRIBUTING.md")


def _in_scope(path: str) -> bool:
    return path.startswith(AUDIT_PREFIXES) or path in AUDIT_FILES


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True,
        errors="replace",
    ).stdout


def audit_history(repo: Path, denylist: list[str]) -> list[tuple[str, str, Finding]]:
    results: list[tuple[str, str, Finding]] = []
    seen_blobs: set[str] = set()
    commits = _git(repo, "rev-list", "--all", "--reverse").split()
    for sha in commits:
        for row in _git(repo, "ls-tree", "-r", sha).splitlines():
            meta, path = row.split("\t", 1)
            _mode, kind, blob = meta.split()
            if kind != "blob" or blob in seen_blobs or not _in_scope(path):
                continue
            seen_blobs.add(blob)
            for f in scan_text(_git(repo, "cat-file", "-p", blob), denylist):
                results.append((sha, path, f))
    return results

"""Pinned SigmaHQ rule index and trigger validation."""

from __future__ import annotations

import io
import ssl
import sys
import tarfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import certifi
import yaml

from atlas.load import LoadedEntry
from atlas.model import SigmaLogsource

ARCHIVE_URL = "https://github.com/SigmaHQ/sigma/archive/refs/tags/{tag}.tar.gz"
BLOB_URL = "https://github.com/SigmaHQ/sigma/blob/{tag}/{path}"


@dataclass(frozen=True)
class RuleMeta:
    id: str
    title: str
    path: str
    logsource: SigmaLogsource
    url: str


def _download(url: str) -> bytes:
    ctx = ssl.create_default_context(cafile=certifi.where())
    with urllib.request.urlopen(url, timeout=120, context=ctx) as resp:
        return resp.read()


def fetch_sigmahq(tag: str, cache_dir: Path) -> Path:
    """Download and extract the tagged SigmaHQ source once; return its root."""
    dest = cache_dir / tag
    marker = dest / ".complete"
    if marker.exists():
        return next(p for p in dest.iterdir() if p.is_dir())
    dest.mkdir(parents=True, exist_ok=True)
    data = _download(ARCHIVE_URL.format(tag=tag))
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        tar.extractall(dest, filter="data")
    marker.write_text(tag)
    return next(p for p in dest.iterdir() if p.is_dir())


def build_rule_index(root: Path, tag: str) -> dict[str, RuleMeta]:
    index: dict[str, RuleMeta] = {}
    for path in sorted(root.glob("rules*/**/*.yml")):
        rel = path.relative_to(root).as_posix()
        try:
            docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        except yaml.YAMLError:
            print(f"warning: skipping unparseable SigmaHQ file {rel}", file=sys.stderr)
            continue
        doc = docs[0] if docs else None
        if not isinstance(doc, dict) or "id" not in doc or "logsource" not in doc:
            continue
        ls = doc["logsource"] or {}
        index[str(doc["id"])] = RuleMeta(
            id=str(doc["id"]),
            title=str(doc.get("title", "")),
            path=rel,
            logsource=SigmaLogsource(
                category=ls.get("category"), product=ls.get("product") or "", service=ls.get("service")
            ),
            url=BLOB_URL.format(tag=tag, path=rel),
        )
    return index


def _same_logsource(a: SigmaLogsource, b: SigmaLogsource) -> bool:
    return (a.category, a.product, a.service) == (b.category, b.product, b.service)


def check_triggers(loaded: list[LoadedEntry], index: dict[str, RuleMeta]) -> list[str]:
    errors: list[str] = []
    for le in loaded:
        name = le.path.name
        for b in le.entry.behaviors:
            where = f"{name}: behavior '{b.id}'"
            sigma_ids = {t.rule_id for t in b.triggers if t.type == "sigma"}
            for rid in sorted(sigma_ids):
                if rid not in index:
                    errors.append(f"{where}: unknown Sigma rule id {rid} in pinned SigmaHQ release")
            for i, f in enumerate(b.filters):
                for rid in f.targets:
                    if rid not in sigma_ids:
                        errors.append(f"{where}: filter {i} target {rid} is not listed as a sigma trigger")
                    meta = index.get(rid)
                    if meta is None:
                        errors.append(f"{where}: filter {i}: unknown Sigma rule id {rid} in pinned SigmaHQ release")
                    elif not _same_logsource(meta.logsource, f.logsource):
                        errors.append(
                            f"{where}: filter {i}: logsource mismatch with rule {rid} "
                            f"({meta.logsource.model_dump()} vs {f.logsource.model_dump()})"
                        )
    return errors

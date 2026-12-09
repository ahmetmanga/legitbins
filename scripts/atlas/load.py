"""Load and validate entry YAML files."""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import ValidationError

from atlas.model import Entry, entry_json_schema

REPO_ROOT = Path(__file__).resolve().parents[2]


class AtlasValidationError(Exception):
    def __init__(self, errors: list[str]):
        super().__init__("\n".join(errors))
        self.errors = errors


@dataclass(frozen=True)
class AtlasConfig:
    sigmahq_tag: str
    abuse_note_min: int


@dataclass(frozen=True)
class LoadedEntry:
    path: Path
    raw_text: str
    entry: Entry


def load_config(repo_root: Path = REPO_ROOT) -> AtlasConfig:
    data = tomllib.loads((repo_root / "atlas.toml").read_text())
    return AtlasConfig(sigmahq_tag=data["sigmahq_tag"], abuse_note_min=int(data["abuse_note_min"]))


def _format_pydantic(name: str, err: ValidationError) -> list[str]:
    out = []
    for e in err.errors():
        loc = ".".join(str(p) for p in e["loc"])
        out.append(f"{name}: {loc}: {e['msg']} ({e['type']})")
    return out


def _semantic_errors(name: str, stem: str, entry: Entry, abuse_note_min: int) -> list[str]:
    errors = []
    if stem != entry.id:
        errors.append(f"{name}: filename '{stem}' does not match id '{entry.id}'")
    seen: set[str] = set()
    for b in entry.behaviors:
        if b.id in seen:
            errors.append(f"{name}: duplicate behavior id '{b.id}'")
        seen.add(b.id)
        if len(b.abuse_note.strip()) < abuse_note_min:
            errors.append(
                f"{name}: behavior '{b.id}': abuse_note shorter than {abuse_note_min} characters"
            )
    return errors


def load_entries(directory: Path, *, abuse_note_min: int | None = None) -> list[LoadedEntry]:
    if abuse_note_min is None:
        abuse_note_min = load_config().abuse_note_min
    loaded: list[LoadedEntry] = []
    errors: list[str] = []
    for path in sorted(directory.glob("*.yaml")):
        name = path.name
        raw = path.read_text(encoding="utf-8")
        try:
            data = yaml.safe_load(raw)
        except yaml.YAMLError as exc:
            errors.append(f"{name}: YAML parse error: {exc}")
            continue
        try:
            entry = Entry.model_validate(data)
        except ValidationError as exc:
            errors.extend(_format_pydantic(name, exc))
            continue
        errors.extend(_semantic_errors(name, path.stem, entry, abuse_note_min))
        loaded.append(LoadedEntry(path=path, raw_text=raw, entry=entry))
    if errors:
        raise AtlasValidationError(errors)
    return loaded


def write_json_schema(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(entry_json_schema(), indent=2, sort_keys=True) + "\n")

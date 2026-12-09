"""Index of executables named in entries, keyed by lower-case file name.

Feeds the per-binary pages: for each binary, where it shows up (as the process,
its parent, a loaded image...), with which parent and child, and its known paths.
"""

from __future__ import annotations

import re

from atlas.model import Entry

ROLE_BY_FIELD = {
    "Image": "process",
    "ParentImage": "parent",
    "SourceImage": "source",
    "TargetImage": "target",
    "ImageLoaded": "loaded",
}
_BINARY = re.compile(r"^[^*?]+\.(?:exe|dll|sys|com|scr|cpl|ocx)$", re.I)


def _values(v) -> list[str]:
    return [x for x in (v if isinstance(v, list) else [v]) if isinstance(x, str)]


def basename(value: str) -> str | None:
    name = re.split(r"[\\/]", value)[-1]
    return name if _BINARY.match(name) else None


def _is_full_path(value: str, mods: list[str]) -> bool:
    return not mods and "*" not in value and "?" not in value and basename(value) is not None


def _record(index: dict, name: str) -> dict:
    return index.setdefault(name.lower(), {"name": name, "paths": [], "entries": [], "appearances": []})


def _add_path(rec: dict, path: str) -> None:
    if path not in rec["paths"]:
        rec["paths"].append(path)


def _add_entry(rec: dict, entry_id: str) -> None:
    if entry_id not in rec["entries"]:
        rec["entries"].append(entry_id)


def binary_index(entries: list[Entry]) -> dict[str, dict]:
    index: dict[str, dict] = {}
    for e in entries:
        for path in e.identifiers.paths:
            if name := basename(path):
                rec = _record(index, name)
                _add_path(rec, path)
                _add_entry(rec, e.id)
        for b in e.behaviors:
            for f in b.filters:
                fields: dict[str, list[tuple[str, list[str]]]] = {}
                for key, raw in f.selection.items():
                    field, *mods = key.split("|")
                    fields.setdefault(field, []).extend((v, mods) for v in _values(raw))
                names = {
                    field: [n for v, _ in vals if (n := basename(v))]
                    for field, vals in fields.items() if field in ROLE_BY_FIELD
                }
                cmd = [v for field, vals in fields.items() if field == "CommandLine" for v, _ in vals]
                for field, vals in fields.items():
                    role = ROLE_BY_FIELD.get(field)
                    if role is None:
                        continue
                    for value, mods in vals:
                        if not (name := basename(value)):
                            continue
                        rec = _record(index, name)
                        if _is_full_path(value, mods):
                            _add_path(rec, value)
                        _add_entry(rec, e.id)
                        rec["appearances"].append({
                            "entry_id": e.id,
                            "behavior_id": b.id,
                            "role": role,
                            "parents": names.get("ParentImage", []),
                            "children": names.get("Image", []),
                            "command_line": cmd,
                        })
    for rec in index.values():
        rec["paths"].sort(key=str.lower)
        rec["entries"].sort()
    return dict(sorted(index.items()))

"""Filter-strength lint.

A filter must anchor on hard-to-forge attributes. For each Sigma logsource
category (or service) there is a required anchor and a set of supporting
attributes; the filter needs the anchor plus enough attributes to reach two.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from atlas.model import Filter

_FULL_PATH_RE = re.compile(r"^([A-Za-z]:\\|%[A-Za-z_]+%\\|\\Device\\|/)")
_LOOSE_MODS = {"contains", "endswith", "startswith", "re"}
_HIVES = ("HKLM\\", "HKU\\", "HKCR\\", "HKCU\\", "\\REGISTRY\\")
MIN_COMMANDLINE = 6


@dataclass(frozen=True)
class Issue:
    code: str
    message: str


def _values(v) -> list[str]:
    return [str(x) for x in (v if isinstance(v, list) else [v])]


def is_full_path(value: str, modifiers: list[str]) -> bool:
    if _LOOSE_MODS & set(modifiers):
        return False
    if not _FULL_PATH_RE.match(value):
        return False
    seps = [i for i, c in enumerate(value) if c in "\\/"]
    # the last segment must name a file, with no wildcard in it
    last = value[seps[-1] + 1:] if seps else value
    if not last or "*" in last:
        return False
    star = value.find("*")
    if star == -1:
        return True
    # a wildcard may only appear after the second path separator
    return len(seps) >= 2 and star > seps[1]


# --- attribute predicates over (values, modifiers) ---------------------------------
Pred = Callable[[list[str], list[str]], bool]


def _any(values, mods) -> bool:
    return True


def _full(values, mods) -> bool:
    return all(is_full_path(v, mods) for v in values)


def _exact(values, mods) -> bool:
    return not mods


def _cmdline(values, mods) -> bool:
    return all(len(v) >= MIN_COMMANDLINE for v in values)


_USER_HIVE = "HKU\\*\\"


def _key_ok(v: str) -> bool:
    if not v.upper().startswith(_HIVES):
        return False
    rest = v[len(_USER_HIVE):] if v.upper().startswith(_USER_HIVE) else v
    # the only wildcard allowed in a key is the user SID right after HKU\
    return "*" not in rest and rest.count("\\") >= 2


def _registry_key(values, mods) -> bool:
    if {"contains", "endswith", "re"} & set(mods):
        return False
    return all(_key_ok(v) for v in values)


def _specific(values, mods) -> bool:
    return all(len(v.replace("*", "")) >= MIN_COMMANDLINE for v in values)


def _registry_object(values, mods) -> bool:
    if {"contains", "endswith"} & set(mods):
        return _specific(values, mods)
    return _registry_key(values, mods)


def _registry_details(values, mods) -> bool:
    # a value fragment anyone can echo is not an attribute; pin it from the start
    if {"contains", "endswith", "re"} & set(mods):
        return False
    return _specific(values, mods)


@dataclass(frozen=True)
class Rule:
    # every group in `required` must be satisfied; a group is satisfied when ANY
    # of its (field, predicate) pairs matches
    required: tuple[tuple[tuple[str, Pred], ...], ...]
    supporting: tuple[tuple[str, Pred], ...] = ()


def _r(*groups, supporting=()):
    return Rule(required=tuple(tuple(g) for g in groups), supporting=tuple(supporting))


RULES: dict[str, Rule] = {
    "process_creation": _r(
        [("Image", _full), ("ParentImage", _full)],
        supporting=[
            ("Image", _any), ("ParentImage", _any), ("CommandLine", _cmdline),
            ("Hashes", _any), ("OriginalFileName", _any),
        ],
    ),
    "wmi_event": _r([("Name", _exact)], [("Destination", _any), ("Query", _any)]),
    # file and registry filters anchor on the actor (full path of the process doing it):
    # without it any process can write the same file or value. The object is then the
    # second attribute. Image-load filters may anchor on either side.
    "file_event": _r([("Image", _full)], supporting=[("TargetFilename", _any)]),
    "file_delete": _r([("Image", _full)], supporting=[("TargetFilename", _any)]),
    "file_rename": _r([("Image", _full)], supporting=[("TargetFilename", _any)]),
    "file_access": _r([("Image", _full)], supporting=[("FileName", _any)]),
    "file_change": _r([("Image", _full)], supporting=[("TargetFilename", _any)]),
    "create_stream_hash": _r([("Image", _full)], supporting=[("TargetFilename", _any), ("Hash", _any)]),
    "pipe_created": _r([("Image", _full)], supporting=[("PipeName", _any)]),
    "registry_event": _r([("Image", _full)], supporting=[("TargetObject", _registry_object), ("Details", _registry_details)]),
    "registry_set": _r([("Image", _full)], supporting=[("TargetObject", _registry_object), ("Details", _registry_details)]),
    "registry_add": _r([("Image", _full)], supporting=[("TargetObject", _registry_object)]),
    "registry_delete": _r([("Image", _full)], supporting=[("TargetObject", _registry_object)]),
    "process_access": _r(
        [("SourceImage", _full)],
        supporting=[("TargetImage", _any), ("GrantedAccess", _exact), ("CallTrace", _any)],
    ),
    "create_remote_thread": _r(
        [("SourceImage", _full)],
        supporting=[("TargetImage", _any), ("StartModule", _any), ("StartFunction", _exact)],
    ),
    "network_connection": _r(
        [("Image", _full)],
        supporting=[("DestinationHostname", _any), ("DestinationPort", _any), ("DestinationIp", _any)],
    ),
    "dns_query": _r(
        [("Image", _full)],
        supporting=[("QueryName", _any), ("DestinationHostname", _any)],
    ),
    "image_load": _r(
        [("ImageLoaded", _full), ("Image", _full)],
        supporting=[("Image", _full), ("ImageLoaded", _any), ("Signature", _exact), ("Hashes", _any)],
    ),
    "service:system": _r([("ServiceName", _exact)], [("ImagePath", _full)]),
    "service:security": _r([("TaskName", _exact)], [("TaskContent", _any)]),
}


def _parse(selection: dict) -> list[tuple[str, list[str], list[str]]]:
    out = []
    for key, value in selection.items():
        field, *mods = key.split("|")
        out.append((field, [m for m in mods if m not in ("all", "cased")], _values(value)))
    return out


def _rule_for(f: Filter) -> tuple[str, Rule | None]:
    if f.logsource.category:
        return f.logsource.category, RULES.get(f.logsource.category)
    key = f"service:{f.logsource.service}"
    return key, RULES.get(key)


def check_filter(f: Filter) -> list[Issue]:
    name, rule = _rule_for(f)
    if rule is None:
        return [Issue("no-strength-rule", f"no strength rule for logsource '{name}'; add one before using it")]
    items = _parse(f.selection)

    def matches(field: str, pred: Pred) -> list[str]:
        return [fld for fld, mods, vals in items if fld == field and pred(vals, mods)]

    used: set[str] = set()
    for group in rule.required:
        hit = next((m for field, pred in group for m in matches(field, pred)), None)
        if hit is None:
            wanted = " or ".join(field for field, _ in group)
            return [Issue("missing-anchor", f"{name}: needs a strong {wanted}")]
        used.add(hit)
    for field, pred in rule.supporting:
        if field not in used and matches(field, pred):
            used.add(field)
    if len(used) < 2:
        return [Issue("too-few-attributes", f"{name}: needs at least two independent attributes, has {len(used)}")]
    return []

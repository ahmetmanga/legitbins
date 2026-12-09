"""Turn SigmaHQ's own false-positive exclusions into atlas entry drafts.

SigmaHQ rules carry `filter_optional_<name>` and `filter_main_<name>` blocks that
exclude named legitimate software. Each block becomes a behavior: the rule is its trigger and the block,
rewritten as full paths and checked by the strength lint, is its filter.
Products are mapped from block names by a curated table; unmapped names are reported.
"""

from __future__ import annotations

import datetime as dt
import itertools
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from atlas.describe import action
from atlas.convert import ConversionError, KnownGap, _auto
from atlas.lint_strength import check_filter
from atlas.model import Filter

_OPTIONAL = re.compile(r"^filter_(?:optional|main)_(.+?)(?:_\d+)?$")
_ATTACK = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)
_PATH_FIELDS = {"Image", "ParentImage", "SourceImage", "TargetImage", "ImageLoaded", "TargetFilename"}
_USER_WRITABLE = re.compile(r"\\(Users|ProgramData|Temp|AppData)\\", re.I)
# a folder made directly under the drive root inherits write access for authenticated users
_ROOT_FOLDER = re.compile(r"^\"?[A-Za-z]:\\(?!Windows\\|Program Files\\|Program Files \(x86\)\\|ProgramData\\|Users\\)"
                          r"[^\\*]+\\", re.I)
# network-facing servers: a shell under one of them is the exploitation chain, never noise
_SERVERS = {"sqlservr.exe", "postgres.exe", "mysqld.exe", "w3wp.exe", "httpd.exe", "nginx.exe",
            "java.exe", "javaw.exe", "tomcat.exe", "node.exe", "php-cgi.exe", "oracle.exe"}
_PAD_OK = {"network_connection", "dns_query"}


@dataclass
class Candidate:
    name: str
    rule_id: str
    rule_title: str
    rule_path: str  # relative to the SigmaHQ checkout root
    author: str
    logsource: dict
    attack: list[str]
    selection: dict  # the rule's own selection, when it is a single simple block
    selections: list[dict]


def _simple(sel) -> bool:
    return isinstance(sel, dict) and all(
        isinstance(v, (str, int)) or (isinstance(v, list) and all(isinstance(x, (str, int)) for x in v))
        for v in sel.values()
    )


def extract_candidates(root: Path) -> list[Candidate]:
    out: list[Candidate] = []
    for path in sorted(root.glob("**/rules*/**/*.yml")):
        parts = path.relative_to(root).parts
        rel = "/".join(parts[next(i for i, x in enumerate(parts) if x.startswith("rules")):])
        try:
            rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            continue
        if not isinstance(rule, dict) or not rule.get("id") or not isinstance(rule.get("detection"), dict):
            continue
        det = rule["detection"]
        sel_keys = [k for k in det if k.startswith("selection")]
        selection = det[sel_keys[0]] if len(sel_keys) == 1 and _simple(det[sel_keys[0]]) else {}
        for key, block in det.items():
            m = _OPTIONAL.match(key)
            if not m:
                continue
            blocks = block if isinstance(block, list) else [block]
            sels = [b for b in blocks if _simple(b)]
            if not sels:
                continue
            out.append(Candidate(
                name=m.group(1),
                rule_id=str(rule["id"]),
                rule_title=str(rule.get("title", "")),
                rule_path=rel,
                author=str(rule.get("author", "")).strip(),
                logsource={k: v for k, v in (rule.get("logsource") or {}).items()
                           if k in ("category", "product", "service")},
                attack=[m2.group(1).upper() for t in rule.get("tags", []) or []
                        if (m2 := _ATTACK.match(str(t)))],
                selection=selection,
                selections=sels,
            ))
    return out


def _variants(parts: list[str]) -> list[str]:
    """Join path parts with '*'. Where a joint has a separator on both sides, Sigma's '*'
    may also match nothing, so emit the collapsed variant too, except after \\Users\\
    (a user folder name is never empty)."""
    choices = []
    for left, right in zip(parts, parts[1:]):
        both = left.endswith("\\") and right.startswith("\\")
        choices.append(["*", ""] if both and not left.lower().endswith("\\users\\") else ["*"])
    out = []
    for combo in itertools.product(*choices):
        v = parts[0]
        for joint, nxt in zip(combo, parts[1:]):
            v = v + "*" + nxt if joint else v + nxt[1:]
        out.append(v)
    return out


def _one(v):
    return v[0] if isinstance(v, list) and len(v) == 1 else v


def strengthen(selection: dict) -> dict:
    """Rewrite startswith/contains/endswith path parts of one field as full paths."""
    fields: dict[str, dict[str, object]] = {}
    for key, value in selection.items():
        field, *mods = key.split("|")
        fields.setdefault(field, {})["|".join(mods)] = value
    out: dict = {}
    for field, by_mod in fields.items():
        single = lambda m: isinstance(by_mod.get(m), str)  # noqa: E731
        drive = lambda v: bool(re.match(r"^[A-Za-z]?:\\", str(v)))  # noqa: E731
        as_list = lambda v: v if isinstance(v, list) else [v]  # noqa: E731
        if field in _PATH_FIELDS and set(by_mod) == {"endswith"}:
            ends = as_list(by_mod["endswith"])
            if all(isinstance(e, str) and re.match(r"^[A-Za-z]:\\", e) and "*" not in e for e in ends):
                out[field] = _one(ends)  # already full paths
                continue
            if single("endswith") and str(by_mod["endswith"]).lower().startswith("\\appdata\\"):
                out[field] = "C:\\Users\\*" + str(by_mod["endswith"])
                continue
        mids = by_mod.get("contains")
        if field in _PATH_FIELDS and "startswith" not in by_mod and mids is not None \
                and all(isinstance(m, str) and drive(m) for m in as_list(mids)):
            # a contains value rooted at a drive is a start in disguise
            by_mod = {**{k: v for k, v in by_mod.items() if k != "contains"},
                      "startswith": [("C" + m if m.startswith(":") else m) for m in as_list(mids)]}
        starts = by_mod.get("startswith")
        starts_ok = single("startswith") or (isinstance(starts, list) and starts and all(isinstance(x, str) for x in starts))
        if field in _PATH_FIELDS and set(by_mod) <= {"startswith", "contains", "endswith"} and "endswith" in by_mod \
                and single("endswith") and (starts is None or starts_ok) and (by_mod.get("contains") is None or single("contains")):
            mid, end = by_mod.get("contains"), by_mod["endswith"]
            if starts is None and mid is None and str(end).startswith(":\\"):
                out[field] = "C" + str(end)
                continue
            if starts is None and mid is not None and str(mid).lower().startswith("\\appdata\\"):
                starts = "C:\\Users\\"  # an AppData folder only exists inside a user profile
            roots = starts if isinstance(starts, list) else [starts] if starts is not None else []
            if roots and all(re.match(r"^[A-Za-z]:\\", str(r)) for r in roots):
                out[field] = _one([v for r in roots for v in _variants([p for p in (r, mid, end) if p is not None])])
                continue
        for mods, value in by_mod.items():
            out[field + ("|" + mods if mods else "")] = value
    return out


def _attributes(selection: dict) -> int:
    return len({k.split("|")[0] for k in selection})


def _abuse_note(selection: dict, title: str) -> str:
    values = [v for vs in selection.values() for v in (vs if isinstance(vs, list) else [vs]) if isinstance(v, str)]
    if any(_USER_WRITABLE.search(v) for v in values):
        return (
            "The path in this filter is writable by the user (or by every user, under ProgramData), so "
            "anyone running code as that user can drop a binary with this name there and inherit the "
            "exclusion. Check the file's signer in your EDR before trusting it, and keep alerting when "
            f"the behavior behind \"{title}\" comes from the same name in any other folder."
        )
    if any(_ROOT_FOLDER.match(v) for v in values):
        return (
            "A path in this filter is in a folder made directly under the drive root, which by default "
            "inherits write access for every authenticated user unless the installer tightened it. Check "
            "the folder's permissions before trusting the filter, and keep alerting on "
            f"\"{title}\" activity from any other path."
        )
    return (
        "The path in this filter needs administrator rights to write, so it holds against a standard "
        "user but not against an attacker who already has admin rights. Keep alerting on unsigned "
        f"modules loaded by this binary and on \"{title}\" activity from any other path."
    )


def reason_for(lang: str, message: str) -> str:
    if "Unable to determine table name" in message:
        return ("Defender XDR has no table for this Sysmon event category; write the query against "
                "DeviceEvents for the matching ActionType.")
    if "file name of parent image" in message:
        return ("Falcon events carry only the parent's file name, not its full path, so this filter "
                "cannot be expressed without weakening it.")
    return f"Automatic conversion is not possible: {message.splitlines()[0][:240]}"


def _filter(c: Candidate, branch: dict) -> dict | None:
    sel = strengthen(branch)
    actors = [v for k, vs in sel.items() if k.split("|")[0] in ("Image", "ParentImage", "SourceImage")
              for v in (vs if isinstance(vs, list) else [vs]) if isinstance(v, str)]
    if any(re.split(r"[\\/]", a)[-1].lower() in _SERVERS for a in actors):
        return None
    if c.logsource.get("category") == "process_access" and any(_USER_WRITABLE.search(a) for a in actors):
        return None  # process memory access from a folder users can write to is never safe to exclude
    if _attributes(sel) < 2:
        # the rule's own selection matches every alerting event, so it adds no strength;
        # only network and DNS filters accept it (spec: process path + destination)
        if c.logsource.get("category") not in _PAD_OK:
            return None
        for k, v in c.selection.items():
            if k not in sel:
                sel[k] = v
    f = {"logsource": c.logsource, "targets": [c.rule_id], "selection": sel}
    try:
        model = Filter.model_validate(f)
    except ValueError:
        return None
    if check_filter(model):
        return None
    unsupported = {}
    for lang in ("splunk", "elastic", "kql", "cql"):
        try:
            _auto(model, lang)
        except KnownGap:
            continue  # the build explains known backend gaps itself
        except ConversionError as e:
            unsupported[lang] = reason_for(lang, str(e))
    if unsupported:
        f["unsupported"] = unsupported
    return f


def sigma_description(rule: str, author: str, product: str) -> str:
    by = f" (rule by {author})" if author else ""
    return (f"SigmaHQ's \"{rule}\"{by} fires on this and lists {product} as a known false positive. "
            "The filter below is the rule's exclusion as full paths, for older rule versions and for SIEM "
            "or EDR rules built on the same logic.")


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60].strip("-")


def generate_entries(cands: list[Candidate], products: dict[str, dict], *, tag: str,
                     today: dt.date | None = None) -> tuple[dict[str, dict], dict]:
    today = today or dt.date.today()
    entries: dict[str, dict] = {}
    report = {"unmapped": [], "weak_branches": 0, "behaviors": 0}
    for c in cands:
        prod = products.get(c.name)
        if prod is None:
            if c.name not in report["unmapped"]:
                report["unmapped"].append(c.name)
            continue
        filters = []
        for branch in c.selections:
            f = _filter(c, branch)
            if f is None:
                report["weak_branches"] += 1
            else:
                filters.append(f)
        if not filters:
            continue
        url = f"https://github.com/SigmaHQ/sigma/blob/{tag}/{c.rule_path}"
        e = entries.setdefault(prod["id"], {
            "id": prod["id"], "name": prod["name"], "vendor": prod["vendor"], "category": prod["category"],
            "platforms": ["linux"] if c.logsource.get("product") == "linux" else ["windows"],
            "description": (
                f"{prod['name']} ({prod['vendor']}). The behaviors below are documented as known false "
                "positives in SigmaHQ rules; each filter is the rule's own exclusion, rewritten as full "
                "paths and checked for strength."
            ),
            "references": [], "behaviors": [], "created": today, "modified": today,
        })
        if url not in e["references"]:
            e["references"].append(url)
        bid = _slug(c.rule_title) or "behavior"
        existing = {b["id"] for b in e["behaviors"]}
        n = 2
        base = bid
        while bid in existing:
            bid, n = f"{base}-{n}", n + 1
        title = action(c.logsource.get("category") or "", filters[0]["selection"])
        if title in {b["title"] for b in e["behaviors"]}:
            title = f"{title} (\"{c.rule_title}\")"
        e["behaviors"].append({
            "id": bid,
            "title": title,
            "description": sigma_description(c.rule_title, c.author, prod["name"]),
            "looks_like": c.attack,
            "seen_in": ["sysmon"] if c.logsource.get("product") == "windows" and c.logsource.get("category") else [],
            "triggers": [{"type": "sigma", "rule_id": c.rule_id, "title": c.rule_title}],
            "filters": filters,
            "abuse_note": _abuse_note(filters[0]["selection"], c.rule_title),
        })
        report["behaviors"] += 1
    return entries, report


class _Dumper(yaml.SafeDumper):
    pass


def _str(dumper, value: str):
    style = ">" if len(value) > 100 and "\n" not in value and "\\" not in value else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style=style)


_Dumper.add_representer(str, _str)


def write_entries(entries: dict[str, dict], directory: Path) -> tuple[list[str], list[str]]:
    """Write one YAML file per entry; never touch an entry file that already exists."""
    directory.mkdir(parents=True, exist_ok=True)
    written, skipped = [], []
    for eid in sorted(entries):
        path = directory / f"{eid}.yaml"
        if path.exists():
            skipped.append(eid)
            continue
        path.write_text(
            yaml.dump(entries[eid], Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=100),
            encoding="utf-8",
        )
        written.append(eid)
    return written, skipped

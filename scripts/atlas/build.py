"""Validate all entries and produce the site data, JSON API and filter bundle."""

from __future__ import annotations

import datetime as dt
import json
import re
import zipfile
from dataclasses import asdict
from pathlib import Path

from atlas.binaries import binary_index
from atlas.describe import facts
from atlas.convert import BACKENDS, ConversionError, convert_filter, filter_id, sigma_filter_document
from atlas.lint_sanitize import scan_text
from atlas.lint_strength import check_filter
from atlas.load import AtlasValidationError, LoadedEntry, load_config, load_entries
from atlas.sigmahq import RuleMeta, build_rule_index, check_triggers, fetch_sigmahq

RULE_TRIGGERS = ("sigma", "elastic", "splunk-escu")
ALERT_TRIGGERS = ("crowdstrike", "defender")


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _index(repo: Path, tag: str, offline_index: Path | None) -> dict[str, RuleMeta]:
    root = offline_index if offline_index else fetch_sigmahq(tag, repo / ".cache" / "sigmahq")
    return build_rule_index(root, tag)


def _load(repo: Path) -> list[LoadedEntry]:
    cfg = load_config(repo)
    return load_entries(repo / "data" / "entries", abuse_note_min=cfg.abuse_note_min)


def validate(repo: Path, *, offline_index: Path | None = None) -> list[str]:
    try:
        loaded = _load(repo)
    except AtlasValidationError as exc:
        return exc.errors
    errors: list[str] = []
    for le in loaded:
        name = le.path.name
        for f in scan_text(le.raw_text):
            errors.append(f"{name}:{f.line}: sanitization {f.rule}: {f.excerpt}")
        for b in le.entry.behaviors:
            for i, flt in enumerate(b.filters):
                where = f"{name}: behavior '{b.id}' filter {i}"
                for issue in check_filter(flt):
                    errors.append(f"{where}: strength {issue.code}: {issue.message}")
                try:
                    convert_filter(flt)
                except ConversionError as exc:
                    errors.append(
                        f"{where}: {exc.lang} conversion failed: {exc.message} "
                        f"(add overrides.{exc.lang} or unsupported.{exc.lang} with a reason)"
                    )
    cfg = load_config(repo)
    errors.extend(check_triggers(loaded, _index(repo, cfg.sigmahq_tag, offline_index)))
    return errors


def _ref(entry_id: str, behavior_id: str) -> dict[str, str]:
    return {"entry_id": entry_id, "behavior_id": behavior_id}


def _atlas(loaded: list[LoadedEntry], index: dict[str, RuleMeta], tag: str) -> tuple[dict, dict[str, str]]:
    entries, rules, alerts, attack, filters_out = [], {}, {}, {}, {}
    for le in loaded:
        e = le.entry
        data = e.model_dump(mode="json")
        for b, bdata in zip(e.behaviors, data["behaviors"]):
            ref = _ref(e.id, b.id)
            for i, (flt, fdata) in enumerate(zip(b.filters, bdata["filters"])):
                fid = filter_id(e.id, b.id, i)
                yml = sigma_filter_document(flt, f"{e.name}: {b.title}", fid, [str(r) for r in e.references])
                fdata["filter_id"] = fid
                fdata["sigma_filter_yaml"] = yml
                fdata["queries"] = {lang: asdict(q) for lang, q in convert_filter(flt).items()}
                fdata["facts"] = [{"label": k, "values": v} for k, v in facts(flt.selection)]
                filters_out[f"{e.id}__{b.id}__{i}.yml"] = yml
            for t in b.triggers:
                if t.type in RULE_TRIGGERS:
                    meta = index.get(t.rule_id) if t.type == "sigma" else None
                    rec = rules.setdefault(f"{t.type}:{t.rule_id}", {
                        "source": t.type,
                        "rule_id": t.rule_id,
                        "title": meta.title if meta else (t.title or t.rule_id),
                        "url": meta.url if meta else t.url,
                        "behaviors": [],
                    })
                    rec["behaviors"].append(ref)
                else:
                    rec = alerts.setdefault(f"{t.type}:{slugify(t.name)}", {
                        "vendor": t.type, "name": t.name, "behaviors": [],
                    })
                    rec["behaviors"].append(ref)
            for tech in b.looks_like:
                attack.setdefault(tech, []).append(ref)
        entries.append(data)
    atlas = {
        "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "sigmahq_tag": tag,
        "backends": {lang: {"target": t, "pipelines": p} for lang, (t, p) in BACKENDS.items()},
        "entries": entries,
        "rules": rules,
        "alerts": alerts,
        "attack": dict(sorted(attack.items())),
        "binaries": binary_index([le.entry for le in loaded]),
    }
    return atlas, filters_out


def _write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def build(repo: Path, out: Path, *, offline_index: Path | None = None) -> None:
    errors = validate(repo, offline_index=offline_index)
    if errors:
        raise AtlasValidationError(errors)
    cfg = load_config(repo)
    loaded = _load(repo)
    atlas, filters = _atlas(loaded, _index(repo, cfg.sigmahq_tag, offline_index), cfg.sigmahq_tag)
    _write_json(out / "atlas.json", atlas)
    _write_json(out / "api" / "v1" / "entries.json", atlas["entries"])
    _write_json(out / "api" / "v1" / "rules.json", atlas["rules"])
    _write_json(out / "api" / "v1" / "binaries.json", atlas["binaries"])
    zpath = out / "downloads" / "sigma-filters.zip"
    zpath.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(filters):
            z.writestr(name, filters[name])

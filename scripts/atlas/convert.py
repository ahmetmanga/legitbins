"""Convert atlas filters into exclusion clauses for each query language."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from functools import lru_cache
from typing import Literal

import yaml
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.plugins import InstalledSigmaPlugins

from atlas.model import LANGS, Filter, Lang

# lang -> (pySigma target, pipelines). Verified with sigma-cli on 2026-12-08.
BACKENDS: dict[Lang, tuple[str, list[str]]] = {
    "splunk": ("splunk", ["sysmon", "splunk_windows"]),
    "elastic": ("lucene", ["ecs_windows"]),
    "kql": ("kusto", ["microsoft_xdr"]),
    "cql": ("log_scale", ["crowdstrike_falcon"]),
}


@dataclass(frozen=True)
class ConvertedQuery:
    lang: Lang
    query: str | None
    source: Literal["auto", "hand", "unsupported"]
    note: str | None = None


class ConversionError(Exception):
    def __init__(self, lang: Lang, message: str):
        super().__init__(f"{lang}: {message}")
        self.lang = lang
        self.message = message


class KnownGap(ConversionError):
    """The backend would produce a query that runs but can never match; show why instead."""


# categories the crowdstrike_falcon pipeline maps; others pass raw Sigma field names through
CQL_CATEGORIES = {"process_creation", "network_connection", "dns_query", "image_load", "driver_load", "ps_script"}
# Sysmon puts key and value name in TargetObject; Defender XDR splits off RegistryValueName
KQL_VALUE_EVENTS = {"registry_set", "registry_event"}
# a '*' inside a quoted KQL string, other than the '.*' of a regex
_QUOTED_STAR = re.compile(r'"[^"]*(?<!\.)\*[^"]*"')


def _gap(f: Filter, lang: Lang) -> str | None:
    category = f.logsource.category
    if lang == "cql" and f.logsource.product == "windows" and category not in CQL_CATEGORIES:
        return ("The Falcon conversion has no field mapping for this event category, so an automatic query "
                "would test Sysmon field names that Falcon events do not have. Write it by hand against the "
                "matching Falcon event (for registry: AsepValueUpdate or RegGenericValueUpdate).")
    if lang == "kql" and category in KQL_VALUE_EVENTS:
        return ("Defender XDR stores the registry value name in RegistryValueName, apart from RegistryKey, "
                "so the Sysmon TargetObject cannot be mapped one to one. Write it by hand against "
                "DeviceRegistryEvents with RegistryKey, RegistryValueName and RegistryValueData.")
    return None


@lru_cache(maxsize=1)
def _plugins() -> InstalledSigmaPlugins:
    return InstalledSigmaPlugins.autodiscover()


def _backend(lang: Lang):
    target, pipelines = BACKENDS[lang]
    plugins = _plugins()
    pipeline = plugins.get_pipeline_resolver().resolve(pipelines)
    return plugins.backends[target](processing_pipeline=pipeline)


def _sigma_value(v):
    """Atlas values are natural paths: '*' and '?' are always wildcards.

    In Sigma a backslash before a wildcard escapes it, so 'Vendor\\*\\a.exe'
    would match a literal '*'. Windows file names cannot contain '*' or '?',
    so double the path separator in front of them.
    """
    if isinstance(v, list):
        return [_sigma_value(x) for x in v]
    if not isinstance(v, str):
        return v
    out, prev = [], ""
    for ch in v:
        if ch in "*?" and prev == "\\":
            out.append("\\")
        out.append(ch)
        prev = ch
    return "".join(out)


def _sigma_selection(f: Filter) -> dict:
    return {k: _sigma_value(v) for k, v in f.selection.items()}


def _logsource_dict(f: Filter) -> dict:
    return {k: v for k, v in f.logsource.model_dump().items() if v is not None}


def _synthetic_rule(f: Filter) -> str:
    rule = {
        "title": "atlas synthetic filter",
        "id": "00000000-0000-0000-0000-000000000000",
        "status": "test",
        "logsource": _logsource_dict(f),
        "detection": {"selection": _sigma_selection(f), "condition": "selection"},
    }
    return yaml.safe_dump(rule, sort_keys=False, allow_unicode=True)


def _to_clause(lang: Lang, query: str) -> str:
    query = query.strip()
    if lang in ("splunk", "elastic"):
        return f"NOT ({query})"
    if lang == "kql":
        table, sep, rest = query.partition("\n")
        expr = rest.strip()
        if not sep or not expr.startswith("| where "):
            raise ConversionError(lang, f"unexpected KQL shape: {query!r}")
        return f"// table: {table.strip()}\n| where not({expr[len('| where '):]})"
    # cql: LogScale negates a filter group with !( ... ); see
    # https://library.humio.com/data-analysis/syntax-operators.html
    if "|" in query:
        raise ConversionError(lang, "converted LogScale query is a pipeline and cannot be negated as one clause")
    return f"!({query})"


def _auto(f: Filter, lang: Lang) -> str:
    gap = _gap(f, lang)
    if gap:
        raise KnownGap(lang, gap)
    try:
        queries = _backend(lang).convert(SigmaCollection.from_yaml(_synthetic_rule(f)))
    except SigmaError as exc:
        raise ConversionError(lang, str(exc)) from exc
    if isinstance(queries, str):  # the log_scale backend returns a bare string
        queries = [queries]
    if len(queries) != 1:
        raise ConversionError(lang, f"expected one query, got {len(queries)}")
    query = str(queries[0])
    if lang == "kql" and _QUOTED_STAR.search(query):
        raise KnownGap(lang, "Defender XDR string operators treat '*' as a literal character, so this "
                             "wildcard path cannot be expressed automatically. Write it by hand with "
                             "startswith/endswith or matches regex.")
    if lang == "elastic":
        # ECS network.direction takes egress/outbound or ingress/inbound, not Sysmon's true/false
        query = re.sub(r"network\.direction:true\b", "network.direction:(egress OR outbound)", query)
        query = re.sub(r"network\.direction:false\b", "network.direction:(ingress OR inbound)", query)
    return _to_clause(lang, query)


def convert_filter(f: Filter) -> dict[Lang, ConvertedQuery]:
    out: dict[Lang, ConvertedQuery] = {}
    for lang in LANGS:
        if lang in f.overrides:
            out[lang] = ConvertedQuery(lang, f.overrides[lang], "hand")
        elif lang in f.unsupported:
            out[lang] = ConvertedQuery(lang, None, "unsupported", f.unsupported[lang])
        else:
            try:
                out[lang] = ConvertedQuery(lang, _auto(f, lang), "auto")
            except KnownGap as gap:
                out[lang] = ConvertedQuery(lang, None, "unsupported", gap.message)
    return out


def filter_id(entry_id: str, behavior_id: str, index: int) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"benign-atlas:{entry_id}/{behavior_id}/{index}"))


def sigma_filter_document(f: Filter, title: str, filter_id: str, references: list[str] = ()) -> str:
    rules = ", ".join(f.targets) or "none"
    doc = {
        "title": title,
        "id": filter_id,
        "description": (
            "Benign Behavior Atlas filter. Review before use. Modified from the exclusion logic of the "
            f"SigmaHQ rule(s) {rules}, used under the Detection Rule License (DRL) 1.1; the references "
            "name the original rules and their authors."
        ),
        "license": "DRL-1.1",
        "references": list(references),
        "logsource": _logsource_dict(f),
        "filter": {"rules": list(f.targets), "selection": _sigma_selection(f), "condition": "not selection"},
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)

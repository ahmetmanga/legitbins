"""Plain-language summaries of a filter selection: which process does what, to which key, file or host."""
from __future__ import annotations

_ROLES = [  # (label, base field names), in display order
    ("Parent", ("ParentImage",)),
    ("Process", ("Image",)),
    ("Source", ("SourceImage",)),
    ("Target", ("TargetImage",)),
    ("Loads", ("ImageLoaded",)),
    ("Parent command line", ("ParentCommandLine",)),
    ("Command line", ("CommandLine",)),
    ("Registry", ("TargetObject",)),
    ("Value data", ("Details",)),
    ("File", ("TargetFilename", "FileName")),
    ("Pipe", ("PipeName",)),
    ("Destination", ("DestinationHostname", "DestinationIp")),
    ("Port", ("DestinationPort",)),
    ("DNS query", ("QueryName",)),
    ("Access mask", ("GrantedAccess",)),
    ("Start function", ("StartFunction",)),
    ("User", ("User",)),
]
_HOSTS = {"DestinationHostname", "QueryName"}


def _list(v) -> list:
    return v if isinstance(v, list) else [v]


def _show(field: str, mods: list[str], value) -> str:
    v = str(value)
    if field in _HOSTS and "endswith" in mods:
        return "*" + v if v.startswith(".") else "*." + v
    if field in _HOSTS and "contains" in mods:
        return v
    if "contains" in mods:
        return f"…{v}…" if v.endswith("\\") else f"…{v}"
    if "endswith" in mods:
        return f"…{v}"
    if "startswith" in mods:
        return f"{v}…"
    return v


def _values(selection: dict, fields: tuple[str, ...]) -> list[str]:
    out: list[str] = []
    for key, value in selection.items():
        field, *mods = key.split("|")
        if field in fields:
            out += [_show(field, mods, v) for v in _list(value) if _show(field, mods, v) not in out]
    return out


def facts(selection: dict) -> list[tuple[str, list[str]]]:
    """The selection's values grouped by role (Process, Parent, Registry...), for display."""
    return [(label, vals) for label, fields in _ROLES if (vals := _values(selection, fields))]


def _name(path: str) -> str:
    return path.strip("…").split("\\")[-1] or path


def _names(values: list[str]) -> str:
    names = list(dict.fromkeys(_name(v) for v in values))
    return _join(names, " or ")


def _join(items: list[str], last: str = " and ") -> str:
    if len(items) > 3:
        return f"{items[0]}, {items[1]} and {len(items) - 2} more"
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + last + items[-1]


def action(category: str, selection: dict) -> str:
    """One sentence saying what the matched process does, e.g. 'Teams.exe writes the registry value …\\Run\\Teams'."""
    get = lambda *f: _values(selection, f)
    img, parent, src, tgt = get("Image"), get("ParentImage"), get("SourceImage"), get("TargetImage")
    actor = _names(img or src or parent) if (img or src or parent) else "A process"
    if category == "process_creation":
        if parent and img:
            return f"{_names(parent)} starts {_names(img)}"
        cmd = [str(v) for k, val in selection.items() if k.split("|")[0] == "CommandLine" for v in _list(val)]
        who = _names(parent) if parent else actor
        child = f"a process with {_join(cmd)} on its command line" if cmd else "a child process"
        return f"{who} starts {child}" if parent else f"{actor} runs with {_join(cmd)} on its command line" if cmd else f"{actor} starts"
    if category in ("registry_set", "registry_event", "registry_add"):
        return f"{actor} writes the registry value {_join(get('TargetObject'))}"
    if category == "registry_delete":
        return f"{actor} deletes the registry value {_join(get('TargetObject'))}"
    if category == "network_connection":
        hosts = get("DestinationHostname", "DestinationIp")
        if hosts:
            return f"{actor} connects to {_join(hosts)}"
        ports = get("DestinationPort")
        return f"{actor} connects out on port{'s' if len(ports) > 1 else ''} {_join(ports)}"
    if category == "dns_query":
        return f"{actor} looks up {_join(get('QueryName'))}"
    if category == "process_access":
        return f"{actor} opens {_names(tgt)}" if tgt else f"{actor} opens another process"
    if category == "create_remote_thread":
        return f"{actor} starts a thread in {_names(tgt)}" if tgt else f"{actor} starts a thread in another process"
    if category == "image_load":
        return f"{actor} loads {_names(get('ImageLoaded'))}"
    if category.startswith("file_") or category == "create_stream_hash":
        return f"{actor} writes files under {_join(get('TargetFilename', 'FileName'))}"
    if category == "pipe_created":
        return f"{actor} creates the named pipe {_join(get('PipeName'))}"
    return f"{actor} triggers this rule"

import pytest
import yaml

from atlas.convert import ConversionError, convert_filter, filter_id, sigma_filter_document
from atlas.model import Filter

FIXTURE_SELECTION = {
    "Image": "C:\\Windows\\System32\\nltest.exe",
    "ParentImage|endswith": "\\vmware-svi-ga.exe",
    "CommandLine|contains": ["/dsgetdc:", "/pdc"],
}
RULE_ID = "5cc90652-4cbd-4241-aa3b-4b462fa5a248"


def _f(selection=FIXTURE_SELECTION, **kw):
    return Filter(
        logsource={"category": "process_creation", "product": "windows"},
        targets=[RULE_ID],
        selection=selection,
        **kw,
    )


def test_converts_all_langs():
    q = convert_filter(_f())
    assert {k: v.source for k, v in q.items()} == {
        "splunk": "auto", "elastic": "auto", "kql": "auto", "cql": "auto",
    }
    assert q["splunk"].query.startswith("NOT (") and "nltest.exe" in q["splunk"].query
    assert "DeviceProcessEvents" in q["kql"].query and "| where not(" in q["kql"].query
    assert "process.command_line" in q["elastic"].query
    assert q["elastic"].query.startswith("NOT (")
    assert "ParentBaseFileName" in q["cql"].query


def test_backslash_paths_roundtrip():
    q = convert_filter(_f({
        "Image": "C:\\Program Files\\Vendor\\*\\agent.exe",
        "CommandLine|contains": "--update",
    }))
    assert "Program Files\\\\Vendor\\\\*\\\\agent.exe" in q["splunk"].query
    assert "Program Files" in q["kql"].query
    assert all(v.query for v in q.values())


def test_override_wins():
    q = convert_filter(_f(overrides={"cql": "X"}))
    assert (q["cql"].source, q["cql"].query) == ("hand", "X")


def test_unexpressible_without_reason_fails():
    with pytest.raises(ConversionError) as exc:
        convert_filter(_f({
            "ParentImage": "C:\\Program Files\\VMware\\vmware-svi-ga.exe",
            "CommandLine|contains": "/dsgetdc:",
        }))
    assert exc.value.lang == "cql"
    assert "parent" in exc.value.message.lower()


def test_unexpressible_with_reason():
    reason = "Falcon exposes only ParentBaseFileName"
    q = convert_filter(_f(
        {"ParentImage": "C:\\Program Files\\VMware\\vmware-svi-ga.exe", "CommandLine|contains": "/dsgetdc:"},
        unsupported={"cql": reason},
    ))
    assert (q["cql"].source, q["cql"].query, q["cql"].note) == ("unsupported", None, reason)
    assert q["splunk"].source == "auto"


def test_sigma_filter_document_parses():
    doc = yaml.safe_load(sigma_filter_document(_f(), "VMware Horizon Agent: nltest", filter_id("a", "b", 0)))
    assert doc["filter"]["condition"] == "not selection"
    assert doc["filter"]["rules"] == [RULE_ID]
    assert doc["filter"]["selection"] == FIXTURE_SELECTION
    assert doc["logsource"] == {"category": "process_creation", "product": "windows"}


def test_filter_id_stable():
    assert filter_id("a", "b", 0) == filter_id("a", "b", 0)
    assert filter_id("a", "b", 0) != filter_id("a", "b", 1)


def test_sigma_filter_document_escapes_wildcard_after_backslash():
    f = _f({"Image": "C:\\Program Files\\Vendor\\*\\agent.exe", "CommandLine|contains": "--update"})
    doc = yaml.safe_load(sigma_filter_document(f, "t", filter_id("a", "b", 0)))
    assert doc["filter"]["selection"]["Image"] == "C:\\Program Files\\Vendor\\\\*\\agent.exe"


# --- review fixes: known backend gaps become "unsupported", not dead queries ------------

def _reg(category="registry_set"):
    return Filter(
        logsource={"category": category, "product": "windows"},
        targets=[RULE_ID],
        selection={"Image": "C:\\Program Files\\Vendor\\agent.exe",
                   "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Vendor"},
    )


def test_cql_registry_is_unsupported_not_raw_sigma_fields():
    q = convert_filter(_reg())
    assert q["cql"].source == "unsupported" and q["cql"].query is None
    assert "Falcon" in q["cql"].note


def test_kql_registry_value_events_are_unsupported():
    q = convert_filter(_reg())
    assert q["kql"].source == "unsupported"
    assert "RegistryValueName" in q["kql"].note


def test_kql_literal_wildcard_is_unsupported():
    # KQL =~ and startswith treat '*' as a literal character, so such a query never matches
    f = Filter(logsource={"category": "registry_add", "product": "windows"}, targets=[RULE_ID],
               selection={"Image": "C:\\Program Files\\Vendor\\agent.exe",
                          "TargetObject": "HKU\\*\\SOFTWARE\\Vendor\\Key"})
    q = convert_filter(f)
    assert q["kql"].source == "unsupported" and "wildcard" in q["kql"].note


def test_elastic_initiated_maps_to_ecs_direction():
    f = Filter(logsource={"category": "network_connection", "product": "windows"}, targets=[RULE_ID],
               selection={"Image": "C:\\Program Files\\Vendor\\a.exe", "Initiated": "true", "DestinationPort": 443},
               unsupported={"cql": "Falcon has only the image file name"})
    q = convert_filter(f)["elastic"].query
    assert "network.direction:true" not in q
    assert "egress" in q and "outbound" in q


def test_sigma_filter_document_carries_attribution():
    doc = yaml.safe_load(sigma_filter_document(
        _f(), "t", filter_id("a", "b", 0),
        references=["https://github.com/SigmaHQ/sigma/blob/r2026-07-01/rules/windows/x.yml"]))
    assert doc["license"] == "DRL-1.1"
    assert doc["references"] == ["https://github.com/SigmaHQ/sigma/blob/r2026-07-01/rules/windows/x.yml"]
    assert "Detection Rule License" in doc["description"] and RULE_ID in doc["description"]

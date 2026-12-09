from pathlib import Path

from atlas.describe import action
from atlas.mine import extract_candidates, generate_entries, strengthen

ROOT = Path(__file__).parent / "fixtures" / "mine"
RID = "22222222-0000-0000-0000-000000000001"
PRODUCTS = {
    "teams": {"id": "microsoft-teams-classic", "name": "Microsoft Teams (classic)",
              "vendor": "Microsoft", "category": "collaboration"},
    "edge": {"id": "microsoft-edge", "name": "Microsoft Edge", "vendor": "Microsoft", "category": "browser"},
}


def test_extracts_named_filters():
    cands = extract_candidates(ROOT)
    # filter_main_<name> blocks name legitimate software too
    assert sorted(c.name for c in cands) == ["edge", "system", "teams", "vendor", "weak"]
    edge = next(c for c in cands if c.name == "edge")
    assert len(edge.selections) == 2  # list form = OR
    assert edge.rule_id == RID and edge.rule_title == "Fixture Suspicious Child Of Cmd"
    assert edge.attack == ["T1059.001"]
    assert edge.logsource == {"category": "process_creation", "product": "windows"}
    assert edge.author == "Fixture Author"


def test_strengthen_joins_path_parts():
    sel = {"Image|startswith": "C:\\Users\\", "Image|contains": "\\AppData\\Local\\Microsoft\\Teams\\",
           "Image|endswith": "\\Teams.exe"}
    assert strengthen(sel) == {"Image": [
        "C:\\Users\\*\\AppData\\Local\\Microsoft\\Teams\\*\\Teams.exe",
        "C:\\Users\\*\\AppData\\Local\\Microsoft\\Teams\\Teams.exe",
    ]}


def test_strengthen_drive_relative_endswith_becomes_c_drive():
    sel = {"Image|endswith": ":\\Program Files\\Vendor\\app.exe"}
    assert strengthen(sel) == {"Image": "C:\\Program Files\\Vendor\\app.exe"}


def test_strengthen_leaves_other_fields():
    sel = {"Image": "C:\\a\\b.exe", "CommandLine|contains": "--flag"}
    assert strengthen(sel) == sel


def test_generate_entries_strong_only():
    entries, report = generate_entries(extract_candidates(ROOT), PRODUCTS, tag="r2026-07-01")
    assert set(entries) == {"microsoft-teams-classic", "microsoft-edge"}
    teams = entries["microsoft-teams-classic"]
    b = teams["behaviors"][0]
    assert b["triggers"] == [{"type": "sigma", "rule_id": RID, "title": "Fixture Suspicious Child Of Cmd"}]
    assert b["looks_like"] == ["T1059.001"]
    assert b["filters"][0]["targets"] == [RID]
    assert "writable by the user" in b["abuse_note"]
    assert b["title"] == action("process_creation", b["filters"][0]["selection"])
    assert b["description"].startswith("SigmaHQ's \"Fixture Suspicious Child Of Cmd\"")
    assert b["title"] not in b["description"]
    assert teams["references"] == [
        "https://github.com/SigmaHQ/sigma/blob/r2026-07-01/rules/windows/process_creation/proc_creation_win_fixture_child.yml"
    ]
    assert sorted(report["unmapped"]) == ["system", "vendor", "weak"]


def test_generate_drops_weak_or_branch():
    entries, report = generate_entries(extract_candidates(ROOT), PRODUCTS, tag="r2026-07-01")
    filters = entries["microsoft-edge"]["behaviors"][0]["filters"]
    assert [f["selection"] for f in filters] == [
        {"Image": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
         "CommandLine|contains": "--single-argument"}
    ]
    assert report["weak_branches"] == 1


def test_write_entries_skips_existing_and_round_trips(tmp_path):
    from atlas.load import load_entries
    from atlas.mine import write_entries
    entries, _ = generate_entries(extract_candidates(ROOT), PRODUCTS, tag="r2026-07-01")
    (tmp_path / "microsoft-edge.yaml").write_text("hand-written\n")
    written, skipped = write_entries(entries, tmp_path)
    assert written == ["microsoft-teams-classic"] and skipped == ["microsoft-edge"]
    assert (tmp_path / "microsoft-edge.yaml").read_text() == "hand-written\n"
    (tmp_path / "microsoft-edge.yaml").unlink()
    loaded = load_entries(tmp_path, abuse_note_min=80)
    assert [le.entry.id for le in loaded] == ["microsoft-teams-classic"]


def test_cli_mine_sigmahq(tmp_path, monkeypatch):
    import shutil
    import yaml as _yaml
    from atlas.cli import main
    repo = tmp_path / "repo"
    (repo / "data" / "entries").mkdir(parents=True)
    shutil.copy(Path(__file__).parent.parent / "atlas.toml", repo / "atlas.toml")
    (repo / "data" / "sigmahq-products.yaml").write_text(_yaml.safe_dump(PRODUCTS))
    monkeypatch.chdir(repo)
    assert main(["mine-sigmahq", "--offline-index", str(ROOT)]) == 0
    assert sorted(p.name for p in (repo / "data" / "entries").iterdir()) == [
        "microsoft-edge.yaml", "microsoft-teams-classic.yaml"]


def test_unsupported_reasons_are_readable():
    from atlas.mine import reason_for
    assert reason_for("kql", "kql: Unable to determine table name from rule.  The query table is ...") == (
        "Defender XDR has no table for this Sysmon event category; write the query against DeviceEvents "
        "for the matching ActionType.")
    assert reason_for("cql", "Only file name of parent image is available in CrowdStrike Query Language events.") == (
        "Falcon events carry only the parent's file name, not its full path, so this filter cannot be "
        "expressed without weakening it.")
    assert reason_for("splunk", "something else\nsecond line") == "Automatic conversion is not possible: something else"


# --- review fixes -----------------------------------------------------------------------

from atlas.mine import Candidate, _abuse_note, _filter  # noqa: E402


def _cand(category, selection):
    return Candidate(name="x", rule_id=RID, rule_title="T", rule_path="rules/x.yml", author="",
                     logsource={"category": category, "product": "windows"}, attack=[],
                     selection=selection, selections=[])


def test_abuse_note_sees_writable_path_in_any_value():
    sel = {"Image": "C:\\Windows\\System32\\services.exe",
           "Details": "C:\\Users\\*\\AppData\\Local\\Temp\\setup.exe"}
    assert "writable by the user" in _abuse_note(sel, "T")


def test_abuse_note_flags_folder_off_drive_root():
    sel = {"Image": "C:\\Hexnode\\Hexnode Agent\\Current\\HexnodeAgent.exe", "TargetObject": "HKLM\\SYSTEM\\x\\y"}
    note = _abuse_note(sel, "T")
    assert "drive root" in note and "needs administrator rights" not in note


def test_abuse_note_admin_path_is_admin():
    sel = {"Image": "C:\\Program Files\\Vendor\\agent.exe", "TargetObject": "HKLM\\SOFTWARE\\Vendor\\x"}
    assert "needs administrator rights" in _abuse_note(sel, "T")


def test_server_parent_branch_is_dropped():
    # a database server spawning a shell is the exploitation chain such rules exist to catch
    c = _cand("process_creation", {"Image|endswith": "\\cmd.exe"})
    branch = {"ParentImage": "C:\\Program Files\\Microsoft SQL Server\\MSSQL15.DATEV\\MSSQL\\Binn\\sqlservr.exe",
              "Image": "C:\\Windows\\System32\\cmd.exe"}
    assert _filter(c, branch) is None


def test_padding_with_rule_selection_does_not_count_for_registry():
    c = _cand("registry_set", {"TargetObject|contains": "\\CurrentVersion\\Run"})
    assert _filter(c, {"Image": "C:\\Program Files\\Vendor\\integrator.exe"}) is None


def test_padding_still_allowed_for_network():
    c = _cand("network_connection", {"DestinationPort": 3389})
    f = _filter(c, {"Image": "C:\\Program Files\\Vendor\\agent.exe"})
    assert f is not None and f["selection"]["DestinationPort"] == 3389


def test_strengthen_startswith_list_joins_each_root():
    sel = {"Image|startswith": ["C:\\Program Files\\Falkon\\", "C:\\Program Files (x86)\\Falkon\\"],
           "Image|endswith": "\\falkon.exe"}
    assert sorted(strengthen(sel)["Image"]) == sorted([
        "C:\\Program Files\\Falkon\\*\\falkon.exe", "C:\\Program Files\\Falkon\\falkon.exe",
        "C:\\Program Files (x86)\\Falkon\\*\\falkon.exe", "C:\\Program Files (x86)\\Falkon\\falkon.exe",
    ])


def test_strengthen_appdata_contains_gets_user_profile_root():
    sel = {"Image|contains": "\\AppData\\Local\\Discord\\", "Image|endswith": "\\Discord.exe"}
    assert sorted(strengthen(sel)["Image"]) == sorted([
        "C:\\Users\\*\\AppData\\Local\\Discord\\*\\Discord.exe",
        "C:\\Users\\*\\AppData\\Local\\Discord\\Discord.exe",
    ])


def test_strengthen_other_contains_without_root_is_left_alone():
    sel = {"Image|contains": "\\Vendor\\", "Image|endswith": "\\a.exe"}
    assert strengthen(sel) == sel


def test_strengthen_full_path_endswith_is_exact():
    sel = {"Image|endswith": ["C:\\Program Files (x86)\\PRTG Network Monitor\\PRTG Probe.exe",
                              "C:\\Program Files\\PRTG Network Monitor\\PRTG Probe.exe"]}
    assert strengthen(sel) == {"Image": ["C:\\Program Files (x86)\\PRTG Network Monitor\\PRTG Probe.exe",
                                         "C:\\Program Files\\PRTG Network Monitor\\PRTG Probe.exe"]}


def test_strengthen_drive_rooted_contains_acts_as_root():
    sel = {"Image|contains": ["C:\\Program Files\\Google\\Drive File Stream\\"], "Image|endswith": "GoogleDriveFS.exe"}
    assert "C:\\Program Files\\Google\\Drive File Stream\\*GoogleDriveFS.exe" in strengthen(sel)["Image"]
    sel = {"Image|contains": ":\\Program Files\\Microsoft Office\\", "Image|endswith": "\\ONENOTE.EXE"}
    assert "C:\\Program Files\\Microsoft Office\\*\\ONENOTE.EXE" in strengthen(sel)["Image"]


def test_strengthen_appdata_endswith_gets_user_profile_root():
    sel = {"Image|endswith": "\\AppData\\Local\\Programs\\Notion\\Notion.exe"}
    assert strengthen(sel) == {"Image": "C:\\Users\\*\\AppData\\Local\\Programs\\Notion\\Notion.exe"}


def test_process_access_from_user_writable_actor_is_dropped():
    # an LSASS-access exclusion for a Temp path hands credential dumping to anyone who can write there
    c = _cand("process_access", {"TargetImage|endswith": "\\lsass.exe"})
    branch = {"SourceImage": "C:\\Windows\\Temp\\*.tmp\\DropboxUpdate.exe", "GrantedAccess": "0x1410"}
    assert _filter(c, branch) is None

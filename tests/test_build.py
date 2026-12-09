import json
import shutil
import zipfile
from pathlib import Path

import pytest

from atlas.build import build, validate
from atlas.load import AtlasValidationError

HERE = Path(__file__).parent
VALID = HERE / "fixtures" / "entries" / "valid" / "vmware-horizon-agent.yaml"
INDEX = HERE / "fixtures" / "sigmahq"
NLTEST = "5cc90652-4cbd-4241-aa3b-4b462fa5a248"


def make_repo(tmp_path: Path, *texts: tuple[str, str]) -> Path:
    repo = tmp_path / "repo"
    (repo / "data" / "entries").mkdir(parents=True)
    shutil.copy(HERE.parent / "atlas.toml", repo / "atlas.toml")
    for name, text in texts or [("vmware-horizon-agent.yaml", VALID.read_text())]:
        (repo / "data" / "entries" / name).write_text(text)
    return repo


def built(tmp_path, *texts):
    repo = make_repo(tmp_path, *texts)
    out = tmp_path / "out"
    build(repo, out, offline_index=INDEX)
    return out, json.loads((out / "atlas.json").read_text())


def test_build_writes_outputs(tmp_path):
    out, atlas = built(tmp_path)
    for rel in ("atlas.json", "api/v1/entries.json", "api/v1/rules.json", "downloads/sigma-filters.zip"):
        assert (out / rel).exists(), rel
    f0 = atlas["entries"][0]["behaviors"][0]["filters"][0]
    assert f0["queries"]["kql"]["source"] == "auto"
    assert f0["sigma_filter_yaml"].startswith("title:")
    assert f0["facts"] and f0["facts"][0]["label"] in {"Parent", "Process", "Source"}
    assert all(isinstance(v, str) for fact in f0["facts"] for v in fact["values"])
    assert atlas["sigmahq_tag"] == "r2026-07-01"
    assert atlas["backends"]["kql"] == {"target": "kusto", "pipelines": ["microsoft_xdr"]}


def test_rules_map_links_behavior(tmp_path):
    _, atlas = built(tmp_path)
    rule = atlas["rules"][f"sigma:{NLTEST}"]
    assert rule["behaviors"] == [{"entry_id": "vmware-horizon-agent", "behavior_id": "nltest-dc-discovery"}]
    assert rule["title"] == "Fixture Nltest Recon"
    assert rule["url"].endswith("proc_creation_win_nltest_recon.yml")


def test_alerts_map(tmp_path):
    text = VALID.read_text().replace(
        "        title: Fixture nltest recon rule\n",
        "        title: Fixture nltest recon rule\n      - type: crowdstrike\n        name: Suspicious Domain Discovery\n",
    )
    _, atlas = built(tmp_path, ("vmware-horizon-agent.yaml", text))
    alert = atlas["alerts"]["crowdstrike:suspicious-domain-discovery"]
    assert alert["vendor"] == "crowdstrike" and alert["name"] == "Suspicious Domain Discovery"


def test_attack_index(tmp_path):
    _, atlas = built(tmp_path)
    assert atlas["attack"]["T1482"] == [{"entry_id": "vmware-horizon-agent", "behavior_id": "nltest-dc-discovery"}]


def test_api_files_match_atlas(tmp_path):
    out, atlas = built(tmp_path)
    assert json.loads((out / "api/v1/entries.json").read_text()) == atlas["entries"]
    assert json.loads((out / "api/v1/rules.json").read_text()) == atlas["rules"]


def test_zip_contains_filter_yaml(tmp_path):
    out, _ = built(tmp_path)
    with zipfile.ZipFile(out / "downloads/sigma-filters.zip") as z:
        assert z.namelist() == ["vmware-horizon-agent__nltest-dc-discovery__0.yml"]
        assert b"not selection" in z.read(z.namelist()[0])


def test_validate_collects_all_errors(tmp_path):
    weak = VALID.read_text().replace(
        "          Image: 'C:\\Windows\\System32\\nltest.exe'\n          ParentImage|endswith: '\\vmware-svi-ga.exe'\n",
        "",
    )
    leaky = VALID.read_text().replace("id: vmware-horizon-agent", "id: leaky").replace(
        "  - https://docs.omnissa.com/", "  - https://docs.omnissa.com/\n  - https://wiki.acme.corp/x"
    ).replace(f"rule_id: {NLTEST}", "rule_id: 99999999-0000-0000-0000-000000000000")
    repo = make_repo(tmp_path, ("vmware-horizon-agent.yaml", weak), ("leaky.yaml", leaky))
    errors = validate(repo, offline_index=INDEX)
    joined = "\n".join(errors)
    assert "missing-anchor" in joined
    assert "internal-domain" in joined
    assert "unknown Sigma rule" in joined
    with pytest.raises(AtlasValidationError):
        build(repo, tmp_path / "out", offline_index=INDEX)


def test_conversion_error_reported(tmp_path):
    text = VALID.read_text().replace(
        "          Image: 'C:\\Windows\\System32\\nltest.exe'\n          ParentImage|endswith: '\\vmware-svi-ga.exe'\n",
        "          ParentImage: 'C:\\Program Files\\VMware\\VMware View\\Agent\\bin\\vmware-svi-ga.exe'\n",
    )
    errors = validate(make_repo(tmp_path, ("vmware-horizon-agent.yaml", text)), offline_index=INDEX)
    assert any("cql" in e and "conversion" in e for e in errors)


def test_unsupported_rendered_in_atlas_json(tmp_path):
    reason = "Falcon exposes only ParentBaseFileName"
    text = VALID.read_text().replace(
        "          Image: 'C:\\Windows\\System32\\nltest.exe'\n          ParentImage|endswith: '\\vmware-svi-ga.exe'\n",
        "          ParentImage: 'C:\\Program Files\\VMware\\VMware View\\Agent\\bin\\vmware-svi-ga.exe'\n",
    ).replace(
        "          CommandLine|contains: ['/dsgetdc:', '/pdc']\n",
        f"          CommandLine|contains: ['/dsgetdc:']\n        unsupported:\n          cql: {reason}\n",
    )
    _, atlas = built(tmp_path, ("vmware-horizon-agent.yaml", text))
    cql = atlas["entries"][0]["behaviors"][0]["filters"][0]["queries"]["cql"]
    assert cql == {"lang": "cql", "query": None, "source": "unsupported", "note": reason}


def test_cli_build_copies_into_site(tmp_path, monkeypatch):
    from atlas.cli import main

    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    assert main(["build", "--out", "build", "--offline-index", str(INDEX)]) == 0
    assert (repo / "site/src/data/atlas.json").exists()
    assert (repo / "site/public/api/v1/entries.json").exists()
    assert (repo / "site/public/downloads/sigma-filters.zip").exists()


def test_binaries_child_side(tmp_path):
    _, atlas = built(tmp_path)
    nl = atlas["binaries"]["nltest.exe"]
    assert nl["name"] == "nltest.exe"
    assert nl["paths"] == ["C:\\Windows\\System32\\nltest.exe"]
    assert nl["appearances"] == [{
        "entry_id": "vmware-horizon-agent",
        "behavior_id": "nltest-dc-discovery",
        "role": "process",
        "parents": ["vmware-svi-ga.exe"],
        "children": ["nltest.exe"],
        "command_line": ["/dsgetdc:", "/pdc"],
    }]


def test_binaries_parent_side_and_install_path(tmp_path):
    _, atlas = built(tmp_path)
    ga = atlas["binaries"]["vmware-svi-ga.exe"]
    assert [a["role"] for a in ga["appearances"]] == ["parent"]
    assert ga["appearances"][0]["children"] == ["nltest.exe"]
    # wildcard filter values never become paths; identifiers.paths do
    assert ga["paths"] == ["C:\\Program Files\\VMware\\VMware View\\Agent\\bin\\vmware-svi-ga.exe"]
    assert ga["entries"] == ["vmware-horizon-agent"]


def test_binaries_keys_are_case_insensitive(tmp_path):
    text = VALID.read_text().replace("'C:\\Windows\\System32\\nltest.exe'", "'C:\\Windows\\System32\\NLTEST.EXE'")
    _, atlas = built(tmp_path, ("vmware-horizon-agent.yaml", text))
    assert "nltest.exe" in atlas["binaries"]
    assert atlas["binaries"]["nltest.exe"]["name"] == "NLTEST.EXE"


def test_binaries_api_file(tmp_path):
    out, atlas = built(tmp_path)
    assert json.loads((out / "api/v1/binaries.json").read_text()) == atlas["binaries"]

"""Builds the real Astro site from fixture data and checks the rendered HTML."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from atlas.build import build

HERE = Path(__file__).parent
REPO = HERE.parent
SITE = REPO / "site"
DIST = SITE / "dist"
VALID = HERE / "fixtures" / "entries" / "valid" / "vmware-horizon-agent.yaml"
INDEX = HERE / "fixtures" / "sigmahq"
NLTEST = "5cc90652-4cbd-4241-aa3b-4b462fa5a248"

DRAFT = """\
id: example-draft-tool
name: Example Draft Tool
vendor: Example Corp
category: other
platforms: [windows]
description: A fixture entry that is not yet verified.
behaviors:
  - id: spawns-shell
    title: Spawns cmd.exe from its updater
    description: The updater runs a batch file through cmd.exe after each update.
    looks_like: [T1059.003]
    seen_in: [crowdstrike]
    triggers:
      - type: crowdstrike
        name: Suspicious Command Shell
    filters:
      - logsource: {category: process_creation, product: windows}
        selection:
          ParentImage: 'C:\\Program Files\\Example\\Updater\\updater.exe'
          CommandLine|contains: 'post-update.bat'
        unsupported:
          cql: Falcon exposes only ParentBaseFileName, not the parent's full path
    abuse_note: >
      Anyone able to write to the Example program folder could replace post-update.bat;
      the program folder is admin-writable only, so check its ACLs before using this filter.
created: 2026-12-08
modified: 2026-12-08
"""


@pytest.fixture(scope="module")
def dist(tmp_path_factory) -> Path:
    tmp = tmp_path_factory.mktemp("site")
    repo = tmp / "repo"
    (repo / "data" / "entries").mkdir(parents=True)
    shutil.copy(REPO / "atlas.toml", repo / "atlas.toml")
    shutil.copy(VALID, repo / "data" / "entries" / VALID.name)
    (repo / "data" / "entries" / "example-draft-tool.yaml").write_text(DRAFT)
    out = tmp / "out"
    build(repo, out, offline_index=INDEX)
    (SITE / "src" / "data").mkdir(parents=True, exist_ok=True)
    shutil.copy(out / "atlas.json", SITE / "src" / "data" / "atlas.json")
    for sub in ("api", "downloads"):
        dest = SITE / "public" / sub
        shutil.rmtree(dest, ignore_errors=True)
        shutil.copytree(out / sub, dest)
    subprocess.run(["npm", "--prefix", str(SITE), "run", "build"], check=True, capture_output=True)
    return DIST


def page(dist: Path, rel: str) -> str:
    return (dist / rel / "index.html").read_text(encoding="utf-8")


def test_software_page_exists(dist):
    html = page(dist, "software/vmware-horizon-agent")
    assert 'id="nltest-dc-discovery"' in html
    assert "abuse" in html.lower()
    assert "VMware Horizon Agent" in html


def test_query_tabs_labelled(dist):
    html = page(dist, "software/vmware-horizon-agent")
    for label in ("Sigma", "Splunk", "Elastic", "KQL", "CQL"):
        assert f">{label}<" in html
    assert "auto" in html
    assert "DeviceProcessEvents" in html


def test_unsupported_tab_shows_note(dist):
    html = page(dist, "software/example-draft-tool")
    assert "not expressible" in html
    assert "Falcon exposes only ParentBaseFileName" in html


def test_no_status_ui(dist):
    for path in ("", "software/example-draft-tool", "bin/nltest.exe"):
        html = page(dist, path)
        assert "Draft: not yet verified" not in html
        assert "badge draft" not in html and "badge verified" not in html
    assert "Draft: not yet verified" not in page(dist, "software/vmware-horizon-agent")


def test_home_lists_entries(dist):
    html = page(dist, "")
    assert "/software/vmware-horizon-agent/" in html
    assert "/software/example-draft-tool/" in html


def test_rule_page(dist):
    html = page(dist, f"rules/sigma/{NLTEST}")
    assert "sigma convert" in html
    assert "--filter" in html
    assert "/software/vmware-horizon-agent/#nltest-dc-discovery" in html
    assert "proc_creation_win_nltest_recon.yml" in html


def test_alert_page(dist):
    html = page(dist, "alerts/crowdstrike/suspicious-command-shell")
    assert "Suspicious Command Shell" in html
    assert "/software/example-draft-tool/#spawns-shell" in html


def test_attack_page(dist):
    html = page(dist, "attack/T1482")
    assert "/software/vmware-horizon-agent/#nltest-dc-discovery" in html
    assert "/attack/T1482/" in page(dist, "attack")


def test_vendor_and_logsource_pages(dist):
    assert "/software/vmware-horizon-agent/" in page(dist, "vendors")
    assert "/software/vmware-horizon-agent/#nltest-dc-discovery" in page(dist, "log-sources/sysmon")


def test_api_files_served(dist):
    entries = json.loads((dist / "api" / "v1" / "entries.json").read_text())
    assert {e["id"] for e in entries} == {"vmware-horizon-agent", "example-draft-tool"}
    assert "/api/v1/entries.json" in page(dist, "api")
    assert "review" in page(dist, "api").lower()


def test_download_zip_served(dist):
    assert (dist / "downloads" / "sigma-filters.zip").stat().st_size > 0


def test_contribute_has_strength_table(dist):
    html = page(dist, "contribute")
    assert "process_creation" in html and "wmi_event" in html
    assert "Abuse note" in html
    assert "atlas validate" in html


def _pagefind_body(html: str) -> str:
    start = html.index("data-pagefind-body")
    return html[start:]


def test_search_keywords_block(dist):
    body = _pagefind_body(page(dist, "software/vmware-horizon-agent"))
    for token in ("T1482", "vmware-svi-ga.exe", "vmware svi ga exe", "nltest.exe", "nltest exe", NLTEST):
        assert token in body, token
    assert (dist / "pagefind" / "pagefind.js").exists()


def test_only_software_pages_indexed(dist):
    assert "data-pagefind-body" not in page(dist, f"rules/sigma/{NLTEST}")
    assert "data-pagefind-body" not in page(dist, "attack/T1482")


def test_home_has_search(dist):
    html = page(dist, "")
    assert "/pagefind/pagefind-ui.js" in html
    assert 'id="search"' in html


def test_binary_page_child_side(dist):
    html = page(dist, "bin/nltest.exe")
    assert "C:\\Windows\\System32\\nltest.exe" in html
    assert "vmware-svi-ga.exe" in html
    assert 'href="/software/vmware-horizon-agent/"' in html
    assert 'href="/bin/vmware-svi-ga.exe/"' in html


def test_binary_page_parent_side(dist):
    html = page(dist, "bin/vmware-svi-ga.exe")
    assert "is the parent" in html
    assert 'href="/bin/nltest.exe/"' in html


def test_home_binary_autocomplete(dist):
    html = page(dist, "")
    assert 'id="binary-search"' in html
    data = html.split('<script type="application/json" id="binary-index">', 1)[1].split("</script>", 1)[0]
    names = {b["name"] for b in json.loads(data)}
    assert {"nltest.exe", "vmware-svi-ga.exe"} <= names


def test_binaries_index_page(dist):
    html = page(dist, "bin")
    assert 'href="/bin/nltest.exe/"' in html


def test_binary_page_is_self_contained(dist):
    html = page(dist, "bin/nltest.exe")
    # filter queries, triggers and abuse note live on the binary page itself
    assert 'role="tab"' in html and "Splunk" in html and "CQL" in html
    assert "Potential Recon Activity Via Nltest.EXE" in html or "Fixture nltest recon rule" in html
    assert "An attacker can name a binary vmware-svi-ga.exe" in html
    assert 'class="chain"' in html and 'class="self"' in html


def test_report_false_positive_link(dist):
    for path in ("", "contribute"):
        assert "issues/new?template=benign-behavior.yml" in page(dist, path)


def test_issue_form_exists():
    import yaml as _yaml
    form = _yaml.safe_load((Path(__file__).parent.parent / ".github/ISSUE_TEMPLATE/benign-behavior.yml").read_text())
    ids = {b.get("id") for b in form["body"] if isinstance(b, dict)}
    assert {"product", "behavior", "detection", "evidence", "abuse"} <= ids

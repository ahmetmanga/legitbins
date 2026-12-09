import io
import tarfile
from pathlib import Path

from atlas import sigmahq
from atlas.load import load_entries
from atlas.sigmahq import build_rule_index, check_triggers, fetch_sigmahq

ROOT = Path(__file__).parent / "fixtures" / "sigmahq"
VALID = Path(__file__).parent / "fixtures" / "entries" / "valid"
TAG = "r2026-07-01"
NLTEST = "5cc90652-4cbd-4241-aa3b-4b462fa5a248"
DLL = "11111111-2222-3333-4444-555555555555"


def _index():
    return build_rule_index(ROOT, TAG)


def _entries(tmp_path, transform=lambda s: s):
    src = (VALID / "vmware-horizon-agent.yaml").read_text()
    (tmp_path / "vmware-horizon-agent.yaml").write_text(transform(src))
    return load_entries(tmp_path)


def test_index_reads_ids():
    idx = _index()
    assert set(idx) == {NLTEST, DLL}
    meta = idx[NLTEST]
    assert meta.title == "Fixture Nltest Recon"
    assert meta.logsource.category == "process_creation"
    assert meta.path == "rules/windows/process_creation/proc_creation_win_nltest_recon.yml"
    assert meta.url == f"https://github.com/SigmaHQ/sigma/blob/{TAG}/{meta.path}"


def test_valid_entry_has_no_errors(tmp_path):
    assert check_triggers(_entries(tmp_path), _index()) == []


def test_unknown_rule_id(tmp_path):
    loaded = _entries(tmp_path, lambda s: s.replace(f"rule_id: {NLTEST}", "rule_id: 99999999-0000-0000-0000-000000000000"))
    errors = check_triggers(loaded, _index())
    assert any("unknown Sigma rule" in e and "99999999" in e for e in errors)


def test_target_logsource_mismatch(tmp_path):
    loaded = _entries(tmp_path, lambda s: s.replace(f"rule_id: {NLTEST}", f"rule_id: {DLL}").replace(f"targets: [{NLTEST}]", f"targets: [{DLL}]"))
    errors = check_triggers(loaded, _index())
    assert any("logsource mismatch" in e for e in errors)


def test_target_not_in_triggers(tmp_path):
    loaded = _entries(tmp_path, lambda s: s.replace(f"targets: [{NLTEST}]", f"targets: [{NLTEST}, {DLL}]"))
    errors = check_triggers(loaded, _index())
    assert any("not listed as a sigma trigger" in e for e in errors)


def test_fetch_is_idempotent(tmp_path, monkeypatch):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = (ROOT / "rules/windows/process_creation/proc_creation_win_nltest_recon.yml").read_bytes()
        info = tarfile.TarInfo(f"sigma-{TAG}/rules/windows/x.yml")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    calls = []

    def fake_download(url: str) -> bytes:
        calls.append(url)
        return buf.getvalue()

    monkeypatch.setattr(sigmahq, "_download", fake_download)
    root1 = fetch_sigmahq(TAG, tmp_path)
    root2 = fetch_sigmahq(TAG, tmp_path)
    assert root1 == root2
    assert calls == [f"https://github.com/SigmaHQ/sigma/archive/refs/tags/{TAG}.tar.gz"]
    assert NLTEST in build_rule_index(root1, TAG)

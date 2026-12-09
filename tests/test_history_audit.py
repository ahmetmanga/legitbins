import subprocess
from pathlib import Path

from atlas.history_audit import audit_history


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True,
        env={"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
             "GIT_COMMITTER_EMAIL": "t@t", "PATH": "/usr/bin:/bin:/opt/homebrew/bin",
             "HOME": str(repo)},
    ).stdout.strip()


def test_history_audit_finds_removed_secret(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "data" / "entries").mkdir(parents=True)
    bad = repo / "data" / "entries" / "x.yaml"
    bad.write_text("ip: 10.1.2.3\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "add")
    first = _git(repo, "rev-parse", "HEAD")
    bad.unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "remove")

    findings = audit_history(repo, [])
    assert [(sha, path, f.rule) for sha, path, f in findings] == [(first, "data/entries/x.yaml", "ip")]


def test_history_audit_ignores_out_of_scope_paths(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_x.py").write_text("x = '10.1.2.3'\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "add")
    assert audit_history(repo, []) == []


def test_history_audit_uses_denylist(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "README.md").write_text("Built at AcmeBank\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "add")
    assert [f.rule for _, _, f in audit_history(repo, ["acmebank"])] == ["denylist"]

import shutil
from pathlib import Path

import pytest

from atlas.load import AtlasValidationError, load_entries, write_json_schema

FIXTURES = Path(__file__).parent / "fixtures" / "entries"
REPO = Path(__file__).parent.parent


def _load_single(tmp_path: Path, name: str):
    shutil.copy(FIXTURES / "invalid" / name, tmp_path / name)
    return load_entries(tmp_path)


def test_valid_fixture_loads():
    loaded = load_entries(FIXTURES / "valid")
    assert len(loaded) == 1
    assert loaded[0].entry.id == "vmware-horizon-agent"
    assert loaded[0].raw_text.startswith("id: vmware-horizon-agent")


@pytest.mark.parametrize(
    "name, fragment",
    [
        ("filename-mismatch.yaml", "filename"),
        ("duplicate-behavior.yaml", "duplicate behavior id"),
        ("has-status.yaml", "status"),
        ("short-abuse-note.yaml", "abuse_note"),
        ("unknown-field.yaml", "extra"),
        ("bad-attack-id.yaml", "looks_like"),
        ("sigma-trigger-no-rule-id.yaml", "rule_id"),
    ],
)
def test_invalid_fixture_rejected(tmp_path, name, fragment):
    with pytest.raises(AtlasValidationError) as exc:
        _load_single(tmp_path, name)
    message = "\n".join(exc.value.errors)
    assert fragment in message
    assert name in message  # every error names its file


def test_schema_file_in_sync(tmp_path):
    out = tmp_path / "entry.schema.json"
    write_json_schema(out)
    assert out.read_bytes() == (REPO / "schema" / "entry.schema.json").read_bytes()

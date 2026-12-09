"""`atlas` command line."""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

from atlas.build import build, validate
from atlas.history_audit import audit_history
from atlas.lint_sanitize import DEFAULT_DENYLIST, load_denylist, main_lint_staged
from atlas.load import AtlasValidationError, write_json_schema


def find_repo(start: Path | None = None) -> Path:
    here = (start or Path.cwd()).resolve()
    for p in (here, *here.parents):
        if (p / "atlas.toml").exists():
            return p
    raise SystemExit("atlas.toml not found: run inside the atlas repository")


def _print_errors(errors: list[str]) -> None:
    for e in errors:
        print(e, file=sys.stderr)
    print(f"{len(errors)} error(s)", file=sys.stderr)


def cmd_validate(args) -> int:
    errors = validate(find_repo())
    if errors:
        _print_errors(errors)
        return 1
    print("ok")
    return 0


def cmd_build(args) -> int:
    repo = find_repo()
    out = (repo / args.out).resolve()
    try:
        build(repo, out, offline_index=Path(args.offline_index) if args.offline_index else None)
    except AtlasValidationError as exc:
        _print_errors(exc.errors)
        return 1
    site_data = repo / "site" / "src" / "data"
    site_data.mkdir(parents=True, exist_ok=True)
    shutil.copy(out / "atlas.json", site_data / "atlas.json")
    public = repo / "site" / "public"
    for sub in ("api", "downloads"):
        shutil.rmtree(public / sub, ignore_errors=True)
        shutil.copytree(out / sub, public / sub)
    print(f"built {out}")
    return 0


def cmd_lint_staged(args) -> int:
    return main_lint_staged(find_repo())


def cmd_audit_history(args) -> int:
    if not DEFAULT_DENYLIST.exists():
        print("denylist missing: ~/.config/benign-atlas/denylist.txt", file=sys.stderr)
        return 1
    findings = audit_history(find_repo(), load_denylist(DEFAULT_DENYLIST))
    for sha, path, f in findings:
        shown = "<redacted>" if f.rule == "denylist" else f.excerpt
        print(f"{sha[:10]} {path}:{f.line}: {f.rule}: {shown}", file=sys.stderr)
    print(f"{len(findings)} finding(s)")
    return 1 if findings else 0


def cmd_schema(args) -> int:
    write_json_schema(find_repo() / "schema" / "entry.schema.json")
    return 0


def cmd_mine_sigmahq(args) -> int:
    import yaml

    from atlas.load import load_config
    from atlas.mine import extract_candidates, generate_entries, write_entries
    from atlas.sigmahq import fetch_sigmahq

    repo = find_repo()
    cfg = load_config(repo)
    root = Path(args.offline_index) if args.offline_index else fetch_sigmahq(cfg.sigmahq_tag, repo / ".cache" / "sigmahq")
    products = yaml.safe_load((repo / "data" / "sigmahq-products.yaml").read_text(encoding="utf-8")) or {}
    entries, report = generate_entries(extract_candidates(root), products, tag=cfg.sigmahq_tag)
    written, skipped = write_entries(entries, repo / "data" / "entries")
    print(f"wrote {len(written)} entries ({report['behaviors']} behaviors); "
          f"skipped existing: {', '.join(skipped) or '-'}; weak branches dropped: {report['weak_branches']}")
    print(f"unmapped filter names: {len(report['unmapped'])}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="atlas")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate").set_defaults(fn=cmd_validate)
    b = sub.add_parser("build")
    b.add_argument("--out", default="build")
    b.add_argument("--offline-index", help="use a local SigmaHQ checkout instead of the pinned download")
    b.set_defaults(fn=cmd_build)
    sub.add_parser("lint-staged").set_defaults(fn=cmd_lint_staged)
    sub.add_parser("audit-history").set_defaults(fn=cmd_audit_history)
    sub.add_parser("schema").set_defaults(fn=cmd_schema)
    m = sub.add_parser("mine-sigmahq", help="draft entries from SigmaHQ false-positive exclusions")
    m.add_argument("--offline-index", help="use a local SigmaHQ checkout instead of the pinned download")
    m.set_defaults(fn=cmd_mine_sigmahq)
    args = parser.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())

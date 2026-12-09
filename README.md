# Benign Behavior Atlas

Live at <https://legitbins.vercel.app>.

A community catalogue of **legitimate software behaviors that look like attacks**. For each
product it records which detections fire, what the telemetry looks like, how to suppress it
safely in Splunk, Elastic, KQL and CrowdStrike LogScale, and how an attacker could abuse that
suppression.

## Layout

| Path | What it holds |
|---|---|
| `data/entries/` | one YAML file per product |
| `schema/entry.schema.json` | JSON Schema, generated from `scripts/atlas/model.py` |
| `scripts/atlas/` | the `atlas` tool: validation, lints, pySigma conversion, build |
| `site/` | the Astro website |

## Develop

```sh
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
git config core.hooksPath scripts/hooks   # sanitization hook; needs ~/.config/benign-atlas/denylist.txt
.venv/bin/pytest
.venv/bin/atlas validate
.venv/bin/atlas build --out build          # also copies data into site/
npm ci --prefix site && npm --prefix site run build
```

`atlas audit-history` scans every commit for sensitive strings.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the entry format and the rules filters must follow.

## Licence

- Code (`scripts/`, `site/`, `tests/`, workflows): [MIT](LICENSE).
- Entries and other data (`data/`, `schema/`): [CC BY 4.0](LICENSE-CONTENT).
- Sigma filter files built from SigmaHQ exclusions are derived from the
  [SigmaHQ rules](https://github.com/SigmaHQ/sigma) and stay under the
  [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License); each one says so.
- Entries cite Elastic's public rules by link. No Elastic rule text is copied.

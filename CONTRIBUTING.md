# Contributing

The atlas lists **publicly available software** whose normal behavior trips security detections.
Each product is one YAML file in `data/entries/<id>.yaml`. The JSON Schema in
`schema/entry.schema.json` gives editors autocompletion.

## Adding or changing an entry

1. Copy an existing entry, rename the file, and set `id` to the file name (kebab-case).
2. For each behavior, describe what the software does and when, list the detections it triggers,
   and write at least one filter.
3. Run the checks locally:

   ```sh
   python -m venv .venv && .venv/bin/pip install -e '.[dev]'
   .venv/bin/atlas validate
   ```

4. Open a pull request. CI runs the same checks and builds a preview of the site.

`atlas validate` checks the schema, filter strength, sanitization, conversion to every query
language, and that every Sigma rule ID exists in the pinned SigmaHQ release.

## Filters

Write the filter once, as a single Sigma selection. The atlas converts it to Splunk SPL, Elastic
(Lucene), KQL (Defender XDR tables) and CrowdStrike LogScale. If a conversion is wrong or
impossible, add a hand-written version under `overrides`, or explain why the language cannot
express it under `unsupported`.

Write paths as they appear on disk. `*` is always a wildcard.

### Filter strength

A filter must anchor on attributes an attacker cannot easily copy. A file name alone, or a
directory prefix alone, is rejected. "Full path" means a complete path such as
`C:\Program Files\Vendor\agent.exe`; a `*` may appear only after the second path separator,
for versioned folders, and never in the file name itself. A path ending in `\` is a directory,
not a full path. In a registry key the only `*` allowed is the user SID right after `HKU\`.

| Logsource | Required | Plus at least one of |
|---|---|---|
| `process_creation` | full path of `Image` or `ParentImage` | the other of `Image`/`ParentImage`, `CommandLine` (6+ characters), `Hashes`, `OriginalFileName` |
| `wmi_event` | exact consumer `Name`, and `Destination` or `Query` | — |
| `file_*`, `create_stream_hash` | full `Image` (the writer) | `TargetFilename` (`FileName` for `file_access`), `Hash` |
| `registry_*` | full `Image` (the writer) | `TargetObject` from a hive (or a 6+ character `endswith`), `Details` pinned exactly or with `startswith` |
| `pipe_created` | full `Image` | `PipeName` |
| `create_remote_thread` | full `SourceImage` | `TargetImage`, `StartModule`, exact `StartFunction` |
| `process_access` | full `SourceImage` | `TargetImage`, exact `GrantedAccess`, `CallTrace` |
| `network_connection`, `dns_query` | full `Image` | destination host, port, IP or query name |
| `image_load` | full `ImageLoaded` or full `Image` | the other one, exact `Signature`, `Hashes` |
| service `system` (7045) | exact `ServiceName` | full `ImagePath` |
| service `security` (4698) | exact `TaskName` | `TaskContent` |

A logsource that is not in this table is rejected until a rule for it is added. A file or
registry filter without the writer is rejected: any process could write the same file or
value. `Details|contains` does not count, because anyone can put the vendor's path somewhere
inside a command that runs their own binary.

## Abuse note

Every behavior needs an `abuse_note` of at least 80 characters. It answers two questions:
what could an attacker copy to blend in with this software, and why does the filter still
catch them, or what risk do you accept by deploying it?

## Sanitization

Entries must not contain anything that identifies an organisation or a person:

- no internal hostnames or domains (`.local`, `.corp`, `.lan`, `.internal`, ...);
- no IP addresses, except `127.0.0.1` and the documentation ranges `192.0.2.0/24`,
  `198.51.100.0/24` and `203.0.113.0/24` as placeholders;
- no user names in paths: write `C:\Users\*\...`;
- no email addresses or SIDs;
- no in-house application names.

Sample events should come from a lab, or be fully sanitized. Maintainers may also run a local
pre-commit hook (`git config core.hooksPath scripts/hooks`) with a private denylist kept
outside the repository.

## Verification

An entry is merged only after a maintainer has seen the behavior in the field and it agrees
with vendor documentation or another public source. A behavior may record who verified it,
against which product version and when (`verified`). Behaviors reproduced in a lab set
`lab_reproduced: true`.

## Entries mined from SigmaHQ

`atlas mine-sigmahq` drafts entries from the `filter_optional_<name>` and `filter_main_<name>`
exclusions in the pinned SigmaHQ release. Product names come from `data/sigmahq-products.yaml`;
unmapped names (most `filter_main_*` names are generic, such as `system` or `null`) are skipped.
Path fragments are rewritten as full paths: a `\AppData\` fragment gets the `C:\Users\*` root it
can only live under, and a list of install roots becomes one path per root. A branch is dropped
when it stays weak, when its actor is a network-facing server, or when it would exclude process
memory access from a folder users can write to. Each
mined behavior names the source rule and its authors, as the Detection Rule License 1.1 requires.
The command never overwrites an existing entry file, so hand edits are safe.

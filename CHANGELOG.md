# Changelog

All notable changes to AutoTimeliner are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
semantic versioning.

## [2.3.0] - Unreleased

The "Hunt" release: Malhunt's malware-hunting workflow folded into
AutoTimeliner as a layer over the canonical event model.

### Added

- YARA collector (`--yara-rules PATH`): hits as canonical events
  anchored to the owning process, phase failure isolation, no silent
  zero when rules are absent.
- Opt-in Yara-Forge acquisition (`--yara-forge`) with 7-day cache,
  manifest provenance (source, SHA-256, rule count) and `--offline`
  respected.
- Hunt scoring: YARA hit +50, cross-event PID combinations for
  YARA+malfind and external connections from flagged processes.
- `autotimeliner hunt` focused command: findings JSONL with scores
  and reasons, standard manifest, extraction exit codes.
- Explicit suspicious-process artifacts (`--dump-suspicious DIR`):
  memory dumps and handles above a score threshold, SHA-256 in the
  manifest, optional ClamAV pass.
- `docs/hunt.md`.

## [2.2.1] - 2026-12-22

### Fixed

- Packaging metadata: the v2.2.0 tag published 2.0.0 to PyPI from a
  stale `pyproject.toml`; 2.2.1 is the correct first PyPI release and
  the accidental 2.0.0 was yanked. No code changes.

## [2.2.0] - 2026-12-22

### Added

- Optional AI analysis layer, local-first and cited (`docs/ai.md`):
  deterministic interest scoring (`autotimeliner analyze`), exportable
  context pack with secret masking, `--ai-summary` against an
  OpenAI-compatible endpoint defaulting to local Ollama with citation
  and indicator validation plus an AI manifest, `--ai-query` translated
  to validated deterministic filters, and a read-only MCP server
  (`autotimeliner mcp`). No AI dependency in the core; extraction is
  unchanged and deterministic.
- JSONL export of canonical events (`export_jsonl`).

## [2.1.0] - 2026-12-22 (first published as part of 2.2.0)

The "Trust" release: forensic output quality and run reproducibility. The
extraction stays deterministic; what changes is that every record now says
what its timestamp means, where it came from, and what else observed it.

### Added

- Canonical event model: deterministic `event_id` (source-independent, so
  the same fact from two plugins shares an identity), `timestamp_type`,
  `timestamp_quality` (`native` / `inferred` / `none`), structured entity
  fields (PID, PPID, process, path, user, addresses, offset), `sources`
  corroboration list and the raw plugin row kept in the model (#15).
- CSV schema v2: canonical columns appended after the original nine, so
  positional parsers keep working. New columns: Event ID, Timestamp Type,
  Timestamp Quality, Sources, PID, PPID, Process, Path, User, Local
  Address, Foreign Address, Offset, Anchored To.
- Untimed records (cmdline, malfind, handles, envars, lsof, svcscan,
  filescan) are anchored to their process start time when a process-start
  record matches, marked `inferred` with the anchoring event id. PID reuse
  is handled conservatively. Records that cannot be anchored go to a
  separate `-context.csv` instead of polluting the timeline at epoch 1970;
  `--include-untimed` merges them back, sorted last (#16).
- Deduplication across the timeliner plugin and dedicated collectors, with
  corroboration preserved in `Sources`; `--no-dedup` restores raw output
  (#17).
- Run manifest `<output>-manifest.json` (schema v1) on success, partial
  success and failure: versions, image size and optional SHA-256
  (`--hash`), OS identification method, per-plugin status/durations/
  failures, record counts, outputs, command line, exit status (#18).
- `--offline` mode (never downloads symbol packs, fails with preparation
  instructions), `--symbols-dir`, targeted per-family symbol downloads,
  archive extraction with path-traversal and symlink checks, archive
  SHA-256 recorded in symbol state (#20).
- Timeframes with ISO 8601 datetimes and offsets, validated before
  collection; implausible timestamps flagged (`implausible-early` /
  `implausible-future`) in a `Flags` column and counted in the manifest,
  never dropped (#21).
- Documentation: timestamp semantics per source, triage workflow,
  privacy/network behaviour and troubleshooting; README plugin tables
  deduplicated (#24).
- CI on Python 3.9-3.13, PyPI release workflow with trusted publishing,
  synthetic-row tests for all 19 collectors (#23).

### Changed

- Plugin failures are isolated: one failing plugin no longer kills the run.
  Exit codes are `0` success, `2` partial success, `1` failure. Batch runs
  continue past a failed image and never overwrite outputs; zero-record
  runs write a header-only CSV (#19).
- CSV cells that could execute as spreadsheet formulas are sanitised by
  default (OWASP guidance); `--no-sanitize` restores byte-exact values
  (#22).

### Removed

- ShellBags collector and `--skip-shellbags`: `windows.shellbags` is not
  part of Volatility3 core (absent in 2.28.2, verified on the documented
  sample run), so the phase could only ever report zero records. A
  permanently empty phase in the manifest is worse than no phase: it
  reads as "checked, nothing found". Folder-interaction evidence belongs
  to dedicated registry tooling on the hives. Scripts passing
  `--skip-shellbags` must drop the flag.

### Fixed

- `yara-python` is now a declared dependency: without it the
  `windows.mftscan` plugin silently never loads.
- Plugin failures with an empty exception message are recorded by
  exception type in the manifest instead of as an empty string.
- Volatility3 automagic logging is quieted to warnings unless `-v`.

### Migration from 2.0.0

- Parsers reading the first nine CSV columns positionally are unaffected.
  Parsers asserting an exact column count must allow the appended v2
  columns.
- Records previously emitted at `1970-01-01` now appear either anchored at
  process start (`inferred`) or in `-context.csv`. Anything filtering on
  epoch timestamps should switch to `Timestamp Quality`.
- Duplicate rows from timeliner plus dedicated collectors now appear once
  with multiple `Sources`; use `--no-dedup` for the old behaviour.
- Exit code `2` is new: scripts treating any non-zero as total failure
  should distinguish partial success.

## [2.0.0]

- Volatility3-based extraction for Windows, Linux and macOS memory images
  with automatic OS identification, CSV and legacy mactime output.

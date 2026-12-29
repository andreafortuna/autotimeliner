<p align="center"><img src="docs/assets/logo.png" alt="AutoTimeliner logo" width="160"></p>

# AutoTimeliner

> **Forensic timelines and malware hunting from memory dumps: canonical events, deterministic scoring, optional cited AI analysis (Volatility3).**

[![PyPI](https://img.shields.io/pypi/v/autotimeliner)](https://pypi.org/project/autotimeliner/)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![Volatility3](https://img.shields.io/badge/volatility-3.x-orange)](https://github.com/volatilityfoundation/volatility3)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

AutoTimeliner runs multiple Volatility3 plugins against Windows, Linux, and
macOS memory images, then merges their output into a single, sorted CSV timeline:

![AutoTimeliner demo run on a public Windows XP image](docs/assets/autotimeliner-demo.gif)

Demo: documented run on the Volatility Foundation's public Windows XP
test image, sped up 8x. Details and counts in
[docs/sample-run.md](docs/sample-run.md).

| Family | Plugins | What they capture |
|---|---|---|
| All | `timeliner` | Cross-plugin timestamp events |
| Windows | `mftscan` | MFT file entries in memory |
| Windows | `psscan`, `cmdline`, `userassist` | Active, terminated and hidden processes; command lines; execution evidence |
| Windows | `netscan` | Network connections with creation timestamps |
| Windows | `malfind`, `svcscan` | Injection and suspicious regions; services and persistence |
| Windows (opt-in) | `dlllist`, `filescan`, `handles`, `envars` | Loaded DLLs; open files; handles; environment variables |
| All (opt-in) | `yarascan` | YARA rule hits anchored to the owning process (`--yara-rules` / `--yara-forge`) |
| Linux | `linux.pslist`, `linux.bash`, `linux.lsof` | Processes; shell history; open files |
| macOS | `mac.pslist`, `mac.bash`, `mac.lsof` | Processes; shell history; open files |

Every record states what its timestamp means and how it was obtained.
Read [Timestamp semantics](docs/timestamp-semantics.md) before drawing
conclusions from the timeline: anchored records, corroboration,
implausible timestamps, privacy and troubleshooting are covered there.

---

## Requirements

| Dependency | Version | Notes |
|---|---|---|
| Python | ≥ 3.10 | |
| [Volatility3](https://github.com/volatilityfoundation/volatility3) | ≥ 2.5 | installed automatically via Poetry/pip |
| [jsonschema](https://pypi.org/project/jsonschema/) | ≥ 4.0 | enables Volatility3 schema validation and avoids `Dependency for validation unavailable: jsonschema` warning |
| [mactime](https://www.sleuthkit.org/) | any | **optional** — only needed for `--use-mactime` legacy mode |

> AutoTimeliner identifies the memory image family automatically and enables
> the appropriate plugin set for Windows, Linux, or macOS.
> For faster startup you can pass `--os-hint` to skip automatic detection.

---

## Installation

### From PyPI (recommended)

```bash
pip install autotimeliner
```

Upgrade an existing install with `pip install -U autotimeliner`. Releases
are published from GitHub with PyPI trusted publishing; see the
[CHANGELOG](CHANGELOG.md) for what changed in each version.

### From source, with Poetry

```bash
git clone https://github.com/andreafortuna/autotimeliner.git
cd autotimeliner
poetry install
```

---

## Usage

```
autotimeliner -f IMAGEFILE [-t TIMEFRAME] [-o OUTPUT] [options]
```

### Options

Core flags are below; the full reference, including per-plugin skip and
opt-in switches, is in the [usage guide](docs/usage.md#cli-reference).

| Flag | Description |
|---|---|
| `-f`, `--imagefile` | Memory dump file or glob (e.g. `'*.raw'`) |
| `-t`, `--timeframe` | Filter to `START..END` (dates or ISO 8601 datetimes with offset) |
| `-o`, `--output` | Output CSV path (default: `<imagefile>-timeline.csv`) |
| `--os-hint` | Force image OS family (`windows`, `linux`, `mac`) and skip auto-identification |
| `--offline` | Never download symbol packs; fail with instructions if missing |
| `--symbols-dir DIR` | Directory holding Volatility3 symbol packs |
| `--hash` | Record the image SHA-256 in the run manifest |
| `--no-dedup` | Keep duplicate events instead of merging with all sources listed |
| `--include-untimed` | Merge untimed context into the timeline instead of `-context.csv` |
| `--no-sanitize` | Disable CSV injection sanitization (byte-exact values) |
| `--use-mactime` | Legacy mode: use external `mactime` binary |
| `-v`, `--verbose` | Enable debug logging |
| `--version` | Print version and exit |

Exit codes: `0` success, `2` partial success (some plugins failed, output
written), `1` failure.

### Examples

Extract a full timeline from a single image:

```bash
autotimeliner -f TargetServer.raw
```

Filter to a specific time window:

```bash
autotimeliner -f TargetServer.raw -t 2023-10-17..2023-10-21
```

Process all `.raw` files in a directory, specifying output path:

```bash
autotimeliner -f './*.raw' -o /evidence/timeline.csv
```

With multiple images, `-o` is treated as a filename prefix when it ends in
`.csv` (here: `/evidence/timeline-<image>-timeline.csv` per image) or as an
output directory otherwise, so batch outputs never overwrite each other. One
image or plugin failing does not stop the batch: partial output is written
and the exit code reports it (0 success, 2 partial success, 1 failure).

Speed up startup when you already know the dump OS:

```bash
autotimeliner -f TargetServer.raw --os-hint windows
```

Use macOS alias values for convenience:

```bash
autotimeliner -f MacbookCapture.mem --os-hint darwin
```

Skip the MFT scan:

```bash
autotimeliner -f TargetServer.raw --skip-mftscan
```

Full forensic scan (Windows plugin set + optional extended plugins):

```bash
autotimeliner -f TargetServer.raw --with-dlllist --with-filescan --with-handles --with-envars
```

Quick malware-focused scan:

```bash
autotimeliner -f TargetServer.raw --skip-timeliner --skip-mftscan
```

Linux-focused timeline collection (auto-enables linux plugins):

```bash
autotimeliner -f UbuntuWorkstation.mem
```

macOS-focused timeline collection (auto-enables macOS plugins):

```bash
autotimeliner -f MacbookCapture.mem
```

---

## Output

The output CSV has the following columns:

| Column | Description |
|---|---|
| `Timestamp (UTC)` | ISO 8601 UTC timestamp |
| `Source` | Plugin that produced the record |
| `Description` | File name, path, process, or registry key |
| `Detail` | Timestamp type, user, or extra context |
| `Inode` | MFT inode number (where applicable) |
| `UID` / `GID` | User/group identifiers |
| `Size` | File size in bytes |
| `Mode` | File mode string |
| `Event ID` | Deterministic event identity (stable across runs; same fact from two plugins shares it) |
| `Timestamp Type` | What the timestamp means: `created`, `modified`, `accessed`, `changed`, `started`, `exited`, `connected`, `last_write`, `loaded`, `executed`, `unknown` |
| `Timestamp Quality` | `native` (reported by the plugin), `inferred` (derived), `none` (no usable timestamp) |
| `Sources` | Plugins that observed the event, `;`-separated |
| `PID` / `PPID` / `Process` | Process identity where applicable |
| `Path` / `User` | File path and user where applicable |
| `Local Address` / `Foreign Address` | Network endpoints where applicable |
| `Offset` | Memory offset where applicable |
| `Anchored To` | Event ID of the process-start event an inferred timestamp was anchored to |
| `Flags` | Plausibility flags: `implausible-early`, `implausible-future` |

CSV schema v2: the canonical columns above are appended after the original
nine, so existing positional parsers keep working.

Evidence strings come from a possibly compromised memory image, so text cells
that a spreadsheet could execute as a formula (leading `=`, `+`, `-`, `@`,
tab or carriage return, including after spaces) are prefixed with a single
quote by default. Pass `--no-sanitize` only for pipelines that need
byte-exact values.

Records without a native timestamp (cmdline, malfind, svcscan, filescan,
handles, envars, lsof) are anchored to their process creation time when
available and marked `inferred`; the rest are written to a separate
`<output>-context.csv` file instead of polluting the timeline with epoch
1970 timestamps. `--include-untimed` merges them back, sorted last.

Duplicate events reported by several plugins (the timeliner plugin already
aggregates pslist and registry timestamps that dedicated collectors report
again) are merged into a single record whose `Sources` column lists every
plugin that observed it: corroboration is kept, double counting is not.
`--no-dedup` restores the raw merged output.

Every run also writes a `<output>-manifest.json` provenance record: tool and
Volatility3 versions, image size (and SHA-256 with `--hash`), how the OS was
identified, per-plugin status, durations and failures, record counts across
collection, anchoring and deduplication, timeframe, outputs and exit status.

---

## Identification Performance

AutoTimeliner includes several optimizations to reduce identification time:

- `--os-hint` bypasses automatic OS probing entirely.
- Probe order is optimized using filename hints (for example `linux`, `ubuntu`, `macos`).
- Identification results are cached per image key (`path + size + mtime`).

Cache file:

```text
~/.cache/autotimeliner/volatility3/.autotimeliner_profile_cache.json
```

During detection, logs include probe progress and result messages such as:

```text
OS probe attempt: family=windows plugin=windows.info.Info
OS probe returned no rows: windows.info.Info
Memory image identification succeeded: os=linux profile=linux:... probe=linux.banners.Banners
```

---

## Migrating from v1 (Volatility2)

See [docs/migration.md](docs/migration.md) for a full comparison.

Key changes:
- **Volatility3 profile identification** — AutoTimeliner performs a best-effort OS/profile probe via Volatility3 plugins.
- **Automatic symbol tables setup** — Windows/macOS/Linux symbol packs are downloaded and installed automatically.
- **`-p / --customprofile` is deprecated** — it is silently ignored.
- **`mftparser` → `mftscan`** — same data, new plugin name.
- **No body files written to disk** — data flows through Python directly to CSV.
- **`mactime` is now optional** — use `--use-mactime` for the old body-file workflow.

---

## Development

```bash
poetry install
poetry run pytest
```

---

## Hunting (from [Malhunt](https://github.com/andreafortuna/malhunt), folded in)

YARA hits, malfind regions and network signals as scored, cited
events: `--yara-rules PATH` or opt-in `--yara-forge` in a timeline
run, or the focused `autotimeliner hunt IMAGE` command with explicit
`--dump-suspicious DIR` artifact collection. See
[docs/hunt.md](docs/hunt.md).

## Optional AI analysis

Post-extraction, local-first, cited: deterministic interest scoring,
context pack export, cited summaries from a local model, natural-language
queries executed as deterministic filters, and a read-only MCP server.
Extraction stays deterministic and nothing is sent anywhere by default.
See [docs/ai.md](docs/ai.md).

## Documentation

- [Usage guide and CLI reference](docs/usage.md)
- [Timestamp semantics, triage, privacy, troubleshooting](docs/timestamp-semantics.md)
- [Migrating from v1 (Volatility2)](docs/migration.md)
- [Changelog](CHANGELOG.md), including migration notes from 2.0.0
- [Releasing](RELEASING.md)

## License

MIT — see [LICENSE](LICENSE).

## Author

Andrea Fortuna — [andrea@andreafortuna.org](mailto:andrea@andreafortuna.org) — [andreafortuna.org](https://andreafortuna.org)


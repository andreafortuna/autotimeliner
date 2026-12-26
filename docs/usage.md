# Usage Guide

## Installation

### From PyPI (recommended)

```bash
pip install autotimeliner
autotimeliner --help
```

Upgrade an existing install with `pip install -U autotimeliner`.

### From source, with Poetry

```bash
git clone https://github.com/andreafortuna/autotimeliner.git
cd autotimeliner
poetry install
```

The `autotimeliner` command will be available inside the Poetry virtualenv:

```bash
poetry run autotimeliner --help
```

---

## CLI Reference

At startup, AutoTimeliner automatically downloads/installs Volatility3 symbol
tables (Windows/macOS/Linux) and performs a best-effort memory OS/profile probe.
Based on the detected image family, it enables the appropriate plugin set
automatically:

- `windows`: timeliner + Windows plugin set (mftscan, psscan, netscan, etc.)
- `linux`: timeliner + `linux.pslist`, `linux.bash`, `linux.lsof`
- `mac`: timeliner + `mac.pslist`, `mac.bash`, `mac.lsof`
Schema validation is enabled via `jsonschema` (included in project dependencies).

To speed up repeated runs, OS identification results are cached locally and
reused when the same image (path/size/mtime) is analyzed again.

Cache file location:

```text
~/.cache/autotimeliner/volatility3/.autotimeliner_profile_cache.json
```

```
autotimeliner -f IMAGEFILE [-t TIMEFRAME] [-o OUTPUT] [options]
```

### Required

| Flag | Description |
|---|---|
| `-f`, `--imagefile` | Path to the memory image, or a glob pattern (quote it: `'*.raw'`) |

### Optional

| Flag | Description |
|---|---|
| `-t`, `--timeframe` | Restrict output to `START..END` (dates or ISO 8601 datetimes with offset) |
| `-o`, `--output` | CSV output path (default: `<imagefile>-timeline.csv`) |
| `--os-hint` | Force OS family (`windows`, `linux`, `mac`; aliases: `win`, `macos`, `darwin`) and skip auto-identification |

#### Core Plugins (enabled by default)

| Flag | Description |
|---|---|
| `--skip-timeliner` | Do not run the timeliner plugin |
| `--skip-mftscan` | Do not run the mftscan plugin |
| `--skip-psscan` | Do not run process scanning |
| `--skip-cmdline` | Do not extract command-line arguments |
| `--skip-netscan` | Do not scan network connections |
| `--skip-userassist` | Do not extract program execution evidence |
| `--skip-svcscan` | Do not scan Windows services |
| `--skip-malfind` | Do not run malware/injection detection |

> `--skip-mftscan`, `--skip-psscan`, `--skip-cmdline`,
> `--skip-netscan`, `--skip-userassist`, `--skip-svcscan`, and
> `--skip-malfind` are meaningful for Windows images.

#### Extended Plugins (disabled by default - opt-in)

| Flag | Description |
|---|---|
| `--with-dlllist` | Enable DLL analysis (can be slow) |
| `--with-filescan` | Enable open files scanning (generates many records) |
| `--with-handles` | Enable handle scanning (generates many records) |
| `--with-envars` | Enable environment variables extraction |
| `--yara-rules PATH` | Run YARA scanning with a rules file; hits become events anchored to the owning process |
| `--yara-forge` | Run YARA scanning with the cached/fetched Yara-Forge ruleset (opt-in download, provenance in manifest) |

> `--with-dlllist`, `--with-filescan`, `--with-handles`, and `--with-envars`
> are Windows-only options and are ignored for Linux/macOS images.

#### Other Options

| Flag | Description |
|---|---|
| `--use-mactime` | Legacy mode: write body files and call `mactime` (requires SleuthKit) |
| `--offline` | Never download symbol packs or YARA rules; fail with instructions if missing |
| `--symbols-dir DIR` | Directory holding Volatility3 symbol packs |
| `--hash` | Record the image SHA-256 in the run manifest (reads the whole image) |
| `--no-dedup` | Keep duplicate events from multiple plugins instead of merging them with all sources listed |
| `--include-untimed` | Merge untimed context records into the timeline (sorted last) instead of a separate `-context.csv` file |
| `--no-sanitize` | Disable CSV injection sanitization (byte-exact values; spreadsheet formula risk) |
| `-v`, `--verbose` | Show debug-level output |
| `--version` | Print version string and exit |

---

## Examples

### Full timeline (all plugins)

```bash
autotimeliner -f /evidence/memory.raw
# → /evidence/memory.raw-timeline.csv
```

### Linux memory timeline

```bash
autotimeliner -f /evidence/linux-memory.mem
```

### Faster startup with OS hint

```bash
autotimeliner -f /evidence/memory.raw --os-hint windows
```

### Faster startup with macOS alias

```bash
autotimeliner -f /evidence/macos-memory.mem --os-hint darwin
```

### macOS memory timeline

```bash
autotimeliner -f /evidence/macos-memory.mem
```

### Filtered by time window

```bash
autotimeliner -f /evidence/memory.raw -t 2023-10-17..2023-10-21
```

### Custom output path

```bash
autotimeliner -f /evidence/memory.raw -o /results/memory-timeline.csv
```

### Process multiple images with a glob

```bash
autotimeliner -f '/evidence/*.raw' -t 2023-10-01..2023-10-31
```

With multiple images, `-o` is treated as a filename prefix when it ends in
`.csv` (`<prefix>-<image>-timeline.csv` per image) or as an output directory
otherwise. A failing image does not stop the batch, and a failing plugin
does not stop the remaining plugins for that image: partial output is
written whenever at least one plugin produced records. A run that collects
zero records still writes a header-only CSV, so "ran and found nothing" is
distinguishable from "never ran".

Exit codes: `0` success, `2` partial success (some plugins or images failed
but output was written), `1` failure (no output).

### Full forensic scan (all plugins)

```bash
autotimeliner -f /evidence/memory.raw --with-dlllist --with-filescan --with-handles --with-envars
```

### Quick malware-focused scan

Run only process, network, and malware detection plugins:

```bash
autotimeliner -f /evidence/memory.raw --skip-timeliner --skip-mftscan
```

### Network-focused investigation

```bash
autotimeliner -f /evidence/memory.raw --skip-mftscan
```

### Verbose debug output

```bash
autotimeliner -f /evidence/memory.raw -v
```

### Identification progress logs

During OS identification, AutoTimeliner logs probe progress explicitly:

```text
Starting OS identification using 5 probe plugins
OS probe attempt: family=windows plugin=windows.info.Info
OS probe returned no rows: windows.info.Info
OS probe attempt: family=linux plugin=linux.banners.Banners
Memory image identification succeeded: os=linux profile=linux:... probe=linux.banners.Banners
```

---

## Output Format

The CSV file contains these columns:

| Column | Description |
|---|---|
| `Timestamp (UTC)` | ISO 8601 timestamp, always UTC |
| `Source` | Plugin that produced the record (e.g. `timeliner/pslist`, `mftscan`, `psscan`, `netscan`, `malfind`) |
| `Description` | File path, process name, registry key, network connection, or folder path |
| `Detail` | Timestamp type, PID, network addresses, or extra context |
| `Inode` | MFT record number (from mftscan; `0` for other sources) |
| `UID` | User identifier |
| `GID` | Group identifier |
| `Size` | File size in bytes |
| `Mode` | File mode string (e.g. `----------`) |
| `Event ID` | Deterministic event identity, stable across runs on the same image; the same fact observed by two plugins shares the same ID |
| `Timestamp Type` | `created`, `modified`, `accessed`, `changed`, `started`, `exited`, `connected`, `last_write`, `loaded`, `executed` or `unknown` |
| `Timestamp Quality` | `native` (plugin-reported), `inferred` (derived) or `none` (no usable timestamp) |
| `Sources` | Plugins that observed the event, `;`-separated |
| `PID` / `PPID` / `Process` | Process identity where applicable |
| `Path` / `User` | File path and user where applicable |
| `Local Address` / `Foreign Address` | Network endpoints where applicable |
| `Offset` | Memory offset where applicable |
| `Anchored To` | Event ID of the process-start event an inferred timestamp was anchored to |

CSV schema v2: canonical columns are appended after the original nine
columns, so existing positional parsers keep working.

### Example rows

```csv
Timestamp (UTC),Source,Description,Detail,Inode,UID,GID,Size,Mode
2023-10-18T09:14:22+00:00,mftscan,\Windows\System32\cmd.exe,Created Date | type=FILE,123456,0,0,368640,----------
2023-10-18T09:14:23+00:00,userassist,C:\Users\victim\Desktop.exe,last execution,0,0,0,0,----------
2023-10-18T09:14:25+00:00,timeliner/pslist,cmd.exe (PID 1234),Created Date: 2023-10-18T09:14:25+00:00,0,0,0,0,----------
2023-10-18T09:14:26+00:00,psscan,Process Created: powershell.exe,PID=5678 PPID=1234 Offset=0x1a2b3c4d,0,0,0,0,----------
2023-10-18T09:14:30+00:00,netscan,Network TCP ESTABLISHED: 192.168.1.100:49876 → 185.123.45.67:443,PID=5678 Owner=powershell.exe,0,0,0,0,----------
2023-10-18T09:14:10+00:00,malfind,⚠️ Suspicious Memory: svchost.exe,PID=2468 VPN=0x7ff00000-0x7ff10000 Protection=PAGE_EXECUTE_READWRITE,0,0,0,0,----------
2023-10-18T09:14:10+00:00,svcscan,Service: MaliciousSvc (Malicious Service),State=Running Start=Auto PID=9999 Binary=C:\Temp\malware.exe,0,0,0,0,----------
```

> **CSV injection**: text cells that a spreadsheet could execute as a
> formula (leading `=`, `+`, `-`, `@`, tab or carriage return, including
> after spaces) are prefixed with a single quote by default, because
> evidence strings come from a possibly compromised image. Pass
> `--no-sanitize` only for pipelines that need byte-exact values.

> **Note**: Records from plugins without native timestamps (cmdline,
> svcscan, filescan, malfind, handles, envars, lsof) are anchored to their
> process creation time when a matching process-start record exists
> (PID + process name; ambiguous PID reuse is never guessed) and marked
> `Timestamp Quality = inferred` with the anchoring event in `Anchored To`.
> Records that cannot be anchored are written to a separate
> `<output>-context.csv` file with `Timestamp Quality = none`, instead of
> appearing in the timeline at epoch 1970. `--include-untimed` merges them
> into the timeline, sorted last. Timeframe filtering applies to native and
> inferred timestamps; the context file is never timeframe-filtered.

---

## Running Tests

```bash
poetry run pytest
# or with coverage:
poetry run pytest --cov=autotimeliner
```


## Run Manifest

Every run writes `<output>-manifest.json` (schema version 1) next to the
timeline, on success, partial success and failure after collection. It
records tool/Volatility3/Python versions, image path, size and optional
SHA-256 (`--hash`), OS family, profile hint and how identification happened
(`os-hint` or the probe plugin), planned plugins with per-phase status,
record counts and durations, failures, collected/anchored/deduplicated/final
counts, timeframe, timeline and context counts, output files, command line,
UTC start/end times and exit status. Symbol directory and state are included
when present.


## Offline and Symbol Packs

Symbol packs are downloaded only for the OS family being analysed when it
is known (`--os-hint`); without a hint, probing may need all three. With
`--offline` nothing is ever downloaded: a missing pack fails immediately
with instructions, which is the mode for air-gapped analysis stations.
Prepare a station by running once with network access, or copy a prepared
symbols directory and point `--symbols-dir` at it. Downloaded archives are
extracted with path-traversal and symlink checks, and their SHA-256 and
size are recorded in the symbol state and the run manifest.


## Timeframes and Implausible Timestamps

`-t START..END` accepts dates (`2023-06-01..2023-06-02`, whole UTC days,
legacy behaviour) and ISO 8601 datetimes with offsets
(`2023-06-01T08:00:00+02:00..2023-06-01T18:00:00+02:00`), converted to
UTC. A naive datetime is read as UTC; a datetime end bound is the exact
instant. Invalid timeframes fail before collection starts. The same
filtering applies to legacy mactime output, applied in Python.

Timestamps before 1980 or more than a day in the future are flagged
`implausible-early` / `implausible-future` in the `Flags` column and
counted in the run manifest. They are kept, not dropped: zeroed
structures and timestomping are evidence, and the analyst decides.

---

## Subcommands

| Command | Description |
|---|---|
| `autotimeliner hunt IMAGE` | Focused hunting (YARA, malfind, netscan): scored findings JSONL plus manifest. Flags: `--yara-rules PATH`, `--yara-forge`, `--offline`, `--min-score N`, `--dump-suspicious DIR`, `--dump-threshold N`. See [hunt.md](hunt.md) |
| `autotimeliner analyze TIMELINE.csv` | Deterministic scoring, context pack, optional local-first AI summary/query. See [ai.md](ai.md) |
| `autotimeliner mcp TIMELINE.csv` | Read-only MCP server over a timeline CSV. See [ai.md](ai.md) |

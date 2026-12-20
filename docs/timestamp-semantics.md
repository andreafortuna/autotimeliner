# Timestamp Semantics, Triage, Privacy and Troubleshooting

A timeline is only as trustworthy as the meaning of its timestamps. This
page states what each timestamp in AutoTimeliner output actually means,
what it does not prove, and how to work with the result.

## What each timestamp means

All timestamps are UTC. `Timestamp Type` says what happened at that
instant; `Timestamp Quality` says how the instant was obtained.

| Source | Timestamp type | Meaning |
|---|---|---|
| `timeliner/*` | `created` / `modified` / `accessed` / `changed` | MACB-style times reported by the underlying Volatility3 plugin for that object |
| `mftscan` | MACB types | File times from the MFT entry found in memory. `created` is file creation, not first execution |
| `shellbags` | `last_write` / `accessed` / `modified` | Registry shellbag times: folder interaction evidence, not proof a file inside was opened |
| `psscan`, `linux.pslist`, `mac.pslist` | `started` / `exited` | Process creation and exit. `psscan` also finds terminated and hidden processes |
| `netscan` | `connected` | Connection object creation time. It is not a packet capture: no duration, no bytes, no proof of successful transfer |
| `userassist` | `executed` | Last execution recorded by UserAssist, with run count in `Detail` |
| `dlllist` | `loaded` | DLL load time for that process |
| `linux.bash`, `mac.bash` | `executed` | Shell history timestamp where the plugin could recover one |
| `cmdline`, `malfind`, `svcscan`, `filescan`, `handles`, `envars`, `lsof` | `unknown` | No native timestamp exists for this evidence |

## Timestamp quality

- `native`: the plugin reported this instant for this event.
- `inferred`: the record had no native timestamp and was anchored to its
  process start time. `Anchored To` holds the anchoring event's
  `Event ID`. Read it as "this state existed at acquisition and belongs to
  a process that started then", never as "this happened at process start".
  A command line anchored to process start does not prove the arguments
  were present from the beginning, and a malfind region anchored the same
  way does not date the injection.
- `none`: no usable timestamp and no anchor. These records are written to
  `<output>-context.csv`, outside the timeline, unless `--include-untimed`
  merges them last.

## Corroboration, duplicates and flags

The same fact is often observed by the timeliner plugin and a dedicated
collector. Duplicates are merged into one record and `Sources` lists every
observer: two sources corroborate, they do not double-count. `--no-dedup`
restores raw output.

Timestamps before 1980 or more than a day in the future are flagged
`implausible-early` / `implausible-future` in the `Flags` column and kept.
Zeroed structures, uninitialised memory and timestomping all produce such
values; the flag marks the record for scrutiny, it does not decide.

`Event ID` is deterministic and source-independent: the same fact keeps
the same identity across runs and across plugins, which makes it the
stable handle for notes, diffs between images and later analysis layers.

## A triage pass

1. Read the manifest first: which plugins failed, how the OS was
   identified, how many records were anchored, merged or flagged. A
   partial run (exit code 2) is usable, but know what is missing.
2. Bound the window with `-t` using the incident's local offset, for
   example `-t 2023-06-01T08:00:00+02:00..2023-06-01T18:00:00+02:00`.
3. Start from `native` records; treat `inferred` as process context.
4. Pivot on `PID` and `Process` columns rather than description text, and
   check `Sources` before treating an event as independently confirmed.
5. Review `Flags` and the context file before concluding: persistence
   (svcscan), injection (malfind) and command lines often live there.

## Privacy and network behaviour

- The memory image never leaves the machine. The only network access
  AutoTimeliner itself performs is downloading Volatility3 symbol packs
  from the Volatility Foundation mirror, targeted to the OS family when
  known. `--offline` disables even that and fails with instructions if a
  pack is missing; `--symbols-dir` points at a prepared directory for
  air-gapped stations.
- Evidence strings come from a possibly compromised image and are treated
  as hostile: CSV cells that a spreadsheet could execute as formulas are
  sanitised by default (`--no-sanitize` restores byte-exact values for
  pipelines that need them). Filenames and command lines can also contain
  text crafted to mislead a human or an AI summariser; treat descriptions
  as data, not instructions.
- Outputs contain sensitive material by design: command lines, paths,
  usernames, environment variables, network endpoints. The manifest
  records image paths and the full command line. Handle timeline, context
  file and manifest with the same care as the image itself.

## Troubleshooting

| Symptom | Likely cause and remedy |
|---|---|
| Exit code 2, some phases failed | One or more plugins failed; the rest of the timeline is written. The manifest names the failed phases and errors. Missing symbols for the exact kernel build are the usual cause |
| Exit code 1, header-only CSV | No plugin produced records: wrong OS family, unsupported image format, or missing symbol pack. Retry with `--os-hint` and check symbol state in the manifest |
| `Offline mode: ... symbol pack is not installed` | Prepare the station once with network access, or copy a symbols directory and pass `--symbols-dir` |
| Identification is slow | Probing runs several plugins. Pass `--os-hint` when the family is known; results are cached per image afterwards |
| Timeline has far fewer rows than expected | Deduplication merged timeliner duplicates (check `Sources` and the manifest counts) or a timeframe filtered them. `--no-dedup` shows raw output |
| Records at process start that "cannot" be that old | They are `inferred` anchors for untimed evidence, not event times. See Timestamp quality above |
| Huge output, slow run | `filescan`, `handles` and `envars` are opt-in for a reason; drop them or bound the window with `-t` |
| `mactime binary not found` | Legacy mode needs SleuthKit on PATH. The default CSV mode needs no external binary |
| Invalid timeframe error | Bounds are dates or ISO 8601 datetimes joined by `..`; validation happens before collection |

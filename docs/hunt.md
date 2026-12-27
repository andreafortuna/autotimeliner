# Hunting: YARA, injection and network signals

This is [Malhunt](https://github.com/andreafortuna/malhunt)'s workflow,
folded into AutoTimeliner in v2.3 "Hunt". Malhunt was a standalone
malware-hunting tool (YARA scanning, injection detection, network
analysis, suspicious-process artifact collection); it is now in
maintenance mode, and its README explains the merge and the migration
path. Findings here are canonical events with `event_id`,
deterministic scores and printed reasons. A YARA hit is evidence, not
a verdict: the tool surfaces cited signals, the analyst decides.

## In a timeline run

```bash
autotimeliner IMAGE --yara-rules rules.yar
autotimeliner IMAGE --yara-forge        # cached Yara-Forge ruleset
autotimeliner IMAGE --yara-forge --offline
```

The YARA Scanning phase runs Volatility3 `yarascan`. Hits bind to the
owning process and anchor to its creation time with timestamp quality
`inferred`, like malfind regions. No rules flag means no phase,
declared in the manifest, never a silent zero. Broken rules fail only
that phase, with the compiler error named.

`--yara-forge` is opt-in: it fetches the Yara-Forge full ruleset once,
caches it for 7 days under `~/.cache/autotimeliner/yara-forge`, and
records source URL, archive and rules SHA-256, rule count and fetch
time in the run manifest. `--offline` never fetches: a stale cache is
used and declared as such, a missing cache is a clear error with
preparation instructions. User-supplied rules are hashed into the
manifest too.

## Focused hunt

```bash
autotimeliner hunt IMAGE --yara-forge
autotimeliner hunt IMAGE --yara-rules rules.yar --min-score 40 -o findings.jsonl
```

Only psscan (for anchoring), netscan, malfind and yarascan run.
Findings are JSONL canonical events with `interest_score` and
`interest_reasons`, plus the standard run manifest. Scoring is the
same `annotate()` used by `analyze`, so hunt and timeline runs agree
on shared evidence. Exit codes match extraction: 0, 2 partial, 1
failure.

## Scoring

| Signal | Points |
|---|---|
| YARA rule hit in process memory | +50 |
| Malfind region (possible injected code) | +40 |
| YARA hit and malfind region in same process | +25 on both |
| External connection from process with YARA/malfind evidence | +25 |
| External network endpoint | +20 |
| Inferred timestamp | -5 |

Reasons are printed on every participating event, so citations in a
context pack explain themselves.

## Artifacts, explicit only

```bash
autotimeliner hunt IMAGE --yara-forge --dump-suspicious ./artifacts
autotimeliner hunt IMAGE --yara-forge --dump-suspicious ./artifacts --dump-threshold 70
```

Memory dumps and handles for processes at or above the threshold
(default 50, capped at 10 processes, declared in the manifest).
No flag, no artifacts. Every file is SHA-256 hashed in the manifest
with the triggering event IDs. A ClamAV pass runs when `clamscan`
exists; its absence is declared, never fatal.

Treat dumped process memory as sensitive evidence: it can contain
credentials, keys and personal data. Store and share it accordingly.

## Limits

- Rule quality bounds result quality. Yara-Forge full is broad and
  noisy on some images; `--min-score` and curated rules help.
- Kernel-space hits have no owning process and stay unanchored
  context records.
- No online IP reputation, by design: nothing touches the network
  implicitly on evidence.

## Origin: Malhunt

The hunting features come from
[Malhunt](https://github.com/andreafortuna/malhunt), the author's
earlier standalone tool. What moved: YARA scanning with Yara-Forge
rules, malfind and network signals, suspicious-process dumps and
handles, the optional ClamAV pass. What deliberately did not: the
duplicate Volatility wrapper, online IP reputation, and any automatic
verdict. The Malhunt repository stays available for reference, with a
migration table in its README.

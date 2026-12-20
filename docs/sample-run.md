# Documented Sample Run (v2.1.0)

A reproducible run on a public image, recorded 2026-12-20. The animated
demo in the README is this run, sped up 8x.

## Image

- `win-xp-laptop-2005-06-25.img`, the Windows XP test image published by
  the Volatility Foundation:
  `https://downloads.volatilityfoundation.org/volatility3/images/win-xp-laptop-2005-06-25.img.gz`
- Size: 536,715,264 bytes
- SHA-256: `c4aeeb1b461378eef796944884d1d60adaa99cbae4d035923c144b08deee1e6e`

## Command

```bash
autotimeliner -f win-xp-laptop-2005-06-25.img --os-hint windows --hash \
    --offline --symbols-dir ~/symbols-targeted -o timeline.csv
```

The targeted symbols directory contains only the exact kernel PDB symbol
file for this image (`windows/ntoskrnl.pdb/32962337F0F646388B39535CD8DD70E8-2.json.xz`,
180 KB), fetched once by Volatility3 automagic from the Microsoft symbol
server. The recorded run itself is offline. Downloading the full Windows
symbol pack instead (about 840 MB, 1.6 GB extracted, 1,724 ntkrnlmp
variants) makes the first run spend many minutes building the Volatility3
identifier cache; targeted symbols avoid that entirely.

Versions: AutoTimeliner 2.1.0, Volatility3 2.28.2, Python 3.12.3.

## Result

Exit code **2 (partial success)** in 137 seconds. One phase failed and the
run continued, which is the behaviour the exit code exists to signal:

| Phase | Records | Seconds |
|---|---:|---:|
| Timeliner | 85,098 | 52.2 |
| MFT Scanning | 0 | 34.8 |
| ShellBags Scanning | 0 | 0.0 |
| Process Scanning (PsScan) | 65 | 8.6 |
| Command Line Extraction | 47 | 3.9 |
| Network Scanning | failed | 3.7 |
| UserAssist Registry | 19 | 4.7 |
| Service Scanning | 299 | 5.1 |
| Malware Detection (Malfind) | 20 | 20.1 |

- Collected 85,548 records; 124 untimed records anchored to process
  start; 14,378 duplicates merged with corroboration in `Sources`;
  71,170 final records: **71,077 timeline** plus **93 context**.
- Covered range: 2004-05-04T23:02:53Z to 2005-06-25T16:58:46Z. The bulk
  is `timeliner/MFTScan` file records; process and execution evidence is
  the small, high-value tail (`psscan`, `cmdline`, `userassist`).
- Network Scanning failed with `This version of Windows is not
  supported: 5.1 15.2600!`: Volatility3 netscan does not support
  Windows XP. The failure is recorded in the manifest, not hidden.
- ShellBags produced nothing: `windows.shellbags` is not present in
  Volatility3 2.28.2. Decision: the collector and the `--skip-shellbags`
  flag were removed rather than kept as a permanently empty phase. If
  shellbag evidence is needed, run a dedicated registry tool on the
  hives; folder-interaction times are not reconstructed from memory
  here.
- MFT Scanning as a dedicated collector returned 0 records while the
  timeliner plugin's MFTScan component supplied the file records; the
  `yara-python` dependency (now declared) is what enables that component.

Outputs: `timeline.csv` (16 MB), `timeline-context.csv` (27 KB),
`timeline-manifest.json` with image hash, per-phase status and counts.

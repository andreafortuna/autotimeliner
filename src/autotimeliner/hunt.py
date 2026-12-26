"""Focused hunting pipeline (issue #41): YARA, malfind, netscan only.

Findings are canonical events with deterministic scores and printed
reasons, the same scoring `analyze` applies to a full timeline, so a
hunt run and a timeline run agree on shared evidence.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from autotimeliner.analysis import annotate
from autotimeliner.exporter import record_to_dict
from autotimeliner.manifest import build_manifest, write_manifest
from autotimeliner.timeliner import create_timeline

log = logging.getLogger(__name__)
FINDING_SOURCES = ("yarascan", "malfind", "netscan")


def run_hunt(
    image_path: Path,
    output: Path,
    *,
    os_family: str = "windows",
    yara_rules: Optional[Path] = None,
    yara_provenance: Optional[dict] = None,
    min_score: int = 1,
) -> int:
    """Run hunt phases, write findings JSONL + manifest. Exit codes as
    extraction: 0 success, 2 partial, 1 failure."""
    started = datetime.now(timezone.utc)
    failures: list[tuple[str, str]] = []
    stats: dict = {}
    records = create_timeline(
        image_path=image_path, os_family=os_family,
        run_timeliner=False, run_mftscan=False, run_psscan=True,
        run_cmdline=False, run_netscan=True, run_userassist=False,
        run_svcscan=False, run_malfind=True,
        run_linux_pslist=False, run_linux_bash=False, run_linux_lsof=False,
        run_mac_pslist=False, run_mac_bash=False, run_mac_lsof=False,
        yara_rules=yara_rules, failures=failures, stats=stats,
    )
    events = [record_to_dict(r) for r in records]
    for e in events:  # annotate() keys combinations by pid value
        try:
            e["pid"] = int(e["pid"])
        except (TypeError, ValueError):
            e["pid"] = None
    findings = [e for e in annotate(events)
                if e["source"] in FINDING_SOURCES
                and e["interest_score"] >= min_score]
    findings.sort(key=lambda e: -e["interest_score"])
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8") as fh:
        for e in findings:
            fh.write(json.dumps(e) + "\n")
    status = 2 if failures and findings else 1 if failures and not records else 0
    manifest = build_manifest(
        image_path=image_path, started_at=started,
        finished_at=datetime.now(timezone.utc), os_family=os_family,
        profile_hint="hunt", identification="hunt",
        planned_plugins=["psscan", "netscan", "malfind"]
        + (["yarascan"] if yara_rules else []),
        stats=stats, failures=failures, timeframe=None,
        timeline_records=len(findings), context_records=0,
        outputs=[output], status=status, yara=yara_provenance,
    )
    manifest_file = write_manifest(manifest, output)
    log.info("Hunt: %d findings -> %s (manifest %s)",
             len(findings), output, manifest_file)
    for e in findings[:20]:
        print(f"{e['interest_score']:>4}  [{e['source']}] {e['description']}  "
              f"({'; '.join(e['interest_reasons'])})")
    return status

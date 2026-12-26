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
    dump_dir: Optional[Path] = None,
    dump_threshold: int = 50,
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
    artifacts = None
    if dump_dir is not None:
        artifacts = collect_artifacts(image_path, findings, dump_dir,
                                      threshold=dump_threshold)
    status = 2 if failures and findings else 1 if failures and not records else 0
    manifest = build_manifest(
        image_path=image_path, started_at=started,
        finished_at=datetime.now(timezone.utc), os_family=os_family,
        profile_hint="hunt", identification="hunt",
        planned_plugins=["psscan", "netscan", "malfind"]
        + (["yarascan"] if yara_rules else []),
        stats=stats, failures=failures, timeframe=None,
        timeline_records=len(findings), context_records=0,
        outputs=[output], status=status, yara=yara_provenance, artifacts=artifacts,
    )
    manifest_file = write_manifest(manifest, output)
    log.info("Hunt: %d findings -> %s (manifest %s)",
             len(findings), output, manifest_file)
    for e in findings[:20]:
        print(f"{e['interest_score']:>4}  [{e['source']}] {e['description']}  "
              f"({'; '.join(e['interest_reasons'])})")
    return status


def collect_artifacts(image_path: Path, findings: list[dict], dump_dir: Path,
                      threshold: int = 50, cap: int = 10) -> dict:
    """Dump memory + handles for processes at/above threshold (issue #42).

    Explicit only: called solely when --dump-suspicious is given. Every
    artifact is hashed; ClamAV runs when clamscan exists, its absence
    is declared, never fatal.
    """
    import shutil
    import subprocess

    from autotimeliner.manifest import sha256_file
    from autotimeliner.vol3_runner import get_plugin_class, run_plugin

    by_pid: dict[int, dict] = {}
    for e in findings:
        if e.get("pid") is not None and e["interest_score"] >= threshold:
            cur = by_pid.setdefault(e["pid"], {"pid": e["pid"],
                "process": e.get("process", ""), "event_ids": [],
                "max_score": 0})
            cur["event_ids"].append(e["event_id"])
            cur["max_score"] = max(cur["max_score"], e["interest_score"])
    targets = sorted(by_pid.values(), key=lambda d: -d["max_score"])[:cap]
    dump_dir.mkdir(parents=True, exist_ok=True)
    clamscan = shutil.which("clamscan")
    result: dict = {"dir": str(dump_dir), "threshold": threshold,
                    "cap": cap, "clamav": "available" if clamscan else "absent",
                    "processes": []}
    for target in targets:
        pid = target["pid"]
        entry = {**target, "files": []}
        dumped: list[Path] = []

        def consumer(file_obj, _pid=pid):
            name = getattr(file_obj, "preferred_filename", f"{_pid}.dmp")
            dest = dump_dir / f"{_pid}-{Path(name).name}"
            data = file_obj.data.getvalue() if hasattr(file_obj, "data") else b""
            dest.write_bytes(data)
            dumped.append(dest)
            return dest.name

        try:
            plugin = get_plugin_class("windows.pslist.PsList")
            run_plugin(image_path, plugin,
                       plugin_config={"pid": [pid], "dump": True},
                       file_consumer=consumer)
        except Exception as exc:  # noqa: BLE001 declared, not fatal
            entry["dump_error"] = str(exc) or type(exc).__name__
        try:
            plugin = get_plugin_class("windows.handles.Handles")
            rows = run_plugin(image_path, plugin, plugin_config={"pid": [pid]})
            handles_file = dump_dir / f"{pid}.handles"
            handles_file.write_text(
                "\n".join(str(r) for r in rows) + "\n", encoding="utf-8")
            dumped.append(handles_file)
        except Exception as exc:  # noqa: BLE001
            entry["handles_error"] = str(exc) or type(exc).__name__
        for path in dumped:
            info = {"path": str(path), "size_bytes": path.stat().st_size,
                    "sha256": sha256_file(path)}
            if clamscan and path.suffix != ".handles":
                proc = subprocess.run([clamscan, "--no-summary", str(path)],
                                      capture_output=True, text=True, timeout=600)
                info["clamav"] = (proc.stdout.strip().split(": ", 1)[-1]
                                  if "FOUND" in proc.stdout else "clean")
            entry["files"].append(info)
        result["processes"].append(entry)
    return result

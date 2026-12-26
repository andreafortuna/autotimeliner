"""
manifest.py
~~~~~~~~~~~
Run manifest: the provenance record written next to every timeline output.

Another analyst should be able to tell, from the manifest alone, which tool
and Volatility3 versions produced a timeline, which image it came from,
which plugins ran or failed, how the OS was identified, and how record
counts changed between collection, anchoring, deduplication and filtering.
"""

from __future__ import annotations

import hashlib
import json
import platform
import sys
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import Any, Optional

from autotimeliner import __version__

MANIFEST_SCHEMA_VERSION = 1


def _package_version(name: str) -> str:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return "not installed"


def sha256_file(path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    """Streaming SHA-256 of a file, without loading it into memory."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def manifest_path_for(out_path: Path) -> Path:
    return out_path.with_name(out_path.stem + "-manifest.json")


def build_manifest(
    *,
    image_path: Path,
    started_at: datetime,
    finished_at: datetime,
    os_family: str,
    profile_hint: str,
    identification: str,
    planned_plugins: list[str],
    stats: dict[str, Any],
    failures: list[tuple[str, str]],
    timeframe: Optional[str],
    timeline_records: int,
    context_records: int,
    outputs: list[Path],
    status: int,
    image_sha256: Optional[str] = None,
    symbols_dir: Optional[Path] = None,
    symbols_state: Optional[dict] = None,
    command_line: Optional[list[str]] = None,
    yara: Optional[dict] = None,
    artifacts: Optional[dict] = None,
) -> dict[str, Any]:
    try:
        image_size: Optional[int] = image_path.stat().st_size
    except OSError:
        image_size = None
    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "tool": {
            "name": "autotimeliner",
            "version": __version__,
            "volatility3_version": _package_version("volatility3"),
            "python_version": platform.python_version(),
            "platform": platform.platform(),
        },
        "run": {
            "started_at": started_at.astimezone(timezone.utc).isoformat(),
            "finished_at": finished_at.astimezone(timezone.utc).isoformat(),
            "duration_seconds": round(
                (finished_at - started_at).total_seconds(), 3
            ),
            "command_line": command_line if command_line is not None else sys.argv,
            "status": status,
            "status_meaning": {0: "success", 2: "partial success", 1: "failure"}.get(
                status, "unknown"
            ),
        },
        "image": {
            "path": str(image_path),
            "size_bytes": image_size,
            "sha256": image_sha256,
            "os_family": os_family,
            "profile_hint": profile_hint,
            "identification": identification,
        },
        "symbols": {
            "dir": str(symbols_dir) if symbols_dir else None,
            "state": symbols_state or {},
        },
        "plugins": {
            "planned": planned_plugins,
            "phases": stats.get("phases", []),
            "failures": [
                {"label": label, "error": error} for label, error in failures
            ],
        },
        "records": {
            "collected": stats.get("collected"),
            "anchored": stats.get("anchored"),
            "duplicates_merged": stats.get("duplicates_merged"),
            "flagged_implausible": stats.get("flagged_implausible"),
            "final": stats.get("final"),
            "timeline": timeline_records,
            "context": context_records,
            "timeframe": timeframe,
        },
        "yara": yara,
        "artifacts": artifacts,
        "outputs": [str(p) for p in outputs],
    }


def write_manifest(manifest: dict[str, Any], out_path: Path) -> Path:
    path = manifest_path_for(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return path

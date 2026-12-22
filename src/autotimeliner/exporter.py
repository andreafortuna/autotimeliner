"""
exporter.py
~~~~~~~~~~~
Merge, filter, and export timeline records to CSV.

Two modes are supported:
  1. Pure-Python  (default): filter by timeframe in Python, write CSV with
     the ``csv`` stdlib module — no external tools required.
  2. Legacy mactime (--use-mactime): write intermediate body files and call
     the ``mactime`` binary from SleuthKit via subprocess (opt-in only).
"""

from __future__ import annotations

import csv
import logging
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .timeliner import TimelineRecord

log = logging.getLogger(__name__)

# Body-file field order used for mactime interop
_BODY_HEADER = ["MD5", "name", "inode", "mode_as_string", "UID", "GID",
                 "size", "atime", "mtime", "ctime", "crtime"]

# CSV output columns (human-friendly). Schema v2: canonical event fields
# (issue #15) are appended after the original columns so existing positional
# parsers keep working.
CSV_SCHEMA_VERSION = 2
CSV_COLUMNS = ["Timestamp (UTC)", "Source", "Description", "Detail",
               "Inode", "UID", "GID", "Size", "Mode",
               "Event ID", "Timestamp Type", "Timestamp Quality", "Sources",
               "PID", "PPID", "Process", "Path", "User",
               "Local Address", "Foreign Address", "Offset", "Anchored To",
               "Flags"]

# Leading characters that spreadsheet applications may interpret as the start
# of a formula (CSV injection). Evidence strings come from a possibly
# compromised memory image, so they are treated as hostile by default.
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: object) -> object:
    """Neutralise a cell that a spreadsheet could execute as a formula.

    Follows OWASP CSV injection guidance: if the first non-space character is
    one of ``= + - @`` (or the value starts with a tab/carriage return), the
    cell is prefixed with a single quote so spreadsheet applications treat it
    as text. Non-string values are returned unchanged.
    """
    if not isinstance(value, str) or not value:
        return value
    stripped = value.lstrip(" ")
    if value[0] in _CSV_FORMULA_PREFIXES or (
        stripped and stripped[0] in _CSV_FORMULA_PREFIXES
    ):
        return "'" + value
    return value


# ---------------------------------------------------------------------------
# Timeframe parsing
# ---------------------------------------------------------------------------

def _parse_timeframe_bound(text: str, *, is_end: bool) -> datetime:
    """Parse one timeframe bound as a timezone-aware UTC datetime.

    A bare date means the whole UTC day (start of day for the lower bound,
    last microsecond for the upper). A full ISO 8601 datetime may carry an
    offset or ``Z``; a naive datetime is read as UTC. A datetime upper
    bound is the exact instant given, not end of day.
    """
    text = text.strip()
    try:
        day = datetime.strptime(text, "%Y-%m-%d")
    except ValueError:
        day = None
    if day is not None:
        if is_end:
            return day.replace(
                hour=23, minute=59, second=59, microsecond=999999,
                tzinfo=timezone.utc,
            )
        return day.replace(tzinfo=timezone.utc)
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    parsed = datetime.fromisoformat(candidate)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_timeframe(timeframe: str) -> tuple[datetime, datetime]:
    """Parse a ``START..END`` timeframe string.

    Each bound is a date (``YYYY-MM-DD``, whole UTC day) or an ISO 8601
    datetime with optional offset, for example
    ``2023-06-01T08:00:00+02:00..2023-06-01T18:00:00+02:00``. Incident
    windows rarely align to UTC midnights, and the analyst's local offset
    should not be converted by hand. Returns timezone-aware UTC bounds.

    Raises ValueError if the format is invalid or end precedes start.
    """
    parts = timeframe.split("..")
    if len(parts) != 2:
        raise ValueError(
            f"Invalid timeframe '{timeframe}'. Expected START..END with "
            "dates (YYYY-MM-DD) or ISO 8601 datetimes"
        )
    try:
        start = _parse_timeframe_bound(parts[0], is_end=False)
        end = _parse_timeframe_bound(parts[1], is_end=True)
    except ValueError as exc:
        raise ValueError(
            f"Invalid timeframe '{timeframe}'. Expected START..END with "
            "dates (YYYY-MM-DD) or ISO 8601 datetimes"
        ) from exc
    if end < start:
        raise ValueError("Timeframe end must be >= start.")
    return start, end


def filter_timeframe(
    records: list[TimelineRecord], timeframe: Optional[str]
) -> list[TimelineRecord]:
    """Records inside the timeframe; untimed context is the caller's call."""
    if not timeframe:
        return list(records)
    start, end = parse_timeframe(timeframe)
    return [r for r in records if start <= r.timestamp <= end]


# ---------------------------------------------------------------------------
# Pure-Python export
# ---------------------------------------------------------------------------

def export_csv(
    records: list[TimelineRecord],
    output_path: str | Path,
    timeframe: Optional[str] = None,
    sanitize: bool = True,
) -> Path:
    """Write *records* to a CSV file at *output_path*.

    Parameters
    ----------
    records:
        Sorted list of TimelineRecord instances (from timeliner.create_timeline).
    output_path:
        Destination CSV path (will be overwritten if it exists).
    timeframe:
        Optional ``YYYY-MM-DD..YYYY-MM-DD`` string. When supplied, only records
        whose timestamp falls within the range are written.
    sanitize:
        When True (default), text cells that a spreadsheet could interpret as
        a formula are prefixed with a single quote (CSV injection defence).
        Pass False only for pipelines that need byte-exact evidence strings.

    Returns
    -------
    The resolved output Path.
    """
    output_path = Path(output_path).resolve()

    start: Optional[datetime] = None
    end: Optional[datetime] = None
    if timeframe:
        start, end = parse_timeframe(timeframe)
        log.info("Filtering to timeframe %s .. %s", start.isoformat(), end.isoformat())

    filtered = []
    for rec in records:
        if start is not None and rec.timestamp < start:
            continue
        if end is not None and rec.timestamp > end:
            continue
        filtered.append(rec)

    log.info("Writing %d records to %s", len(filtered), output_path)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(CSV_COLUMNS)
        for rec in filtered:
            row = [
                rec.timestamp.isoformat(),
                rec.source,
                rec.description,
                rec.detail,
                rec.inode,
                rec.uid,
                rec.gid,
                rec.size,
                rec.mode,
                rec.event_id,
                rec.timestamp_type,
                rec.timestamp_quality,
                ";".join(rec.sources),
                rec.pid,
                rec.ppid,
                rec.process,
                rec.path,
                rec.user,
                rec.local_addr,
                rec.foreign_addr,
                rec.offset,
                rec.anchored_to,
                ";".join(rec.flags),
            ]
            if sanitize:
                row = [sanitize_csv_cell(cell) for cell in row]
            writer.writerow(row)

    return output_path


# ---------------------------------------------------------------------------
# Legacy mactime export (opt-in)
# ---------------------------------------------------------------------------

def _record_to_body_line(rec: TimelineRecord, sanitize: bool = True) -> str:
    """Convert a TimelineRecord to a Sleuth Kit body-file line.

    Body format: MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime
    We use the event timestamp for every time column (conservative approach).
    """
    ts_epoch = int(rec.timestamp.timestamp())
    name = rec.description.replace("|", "_")
    if sanitize:
        name = str(sanitize_csv_cell(name))
    return "|".join([
        "0",             # MD5 (unknown)
        name,
        rec.inode,
        rec.mode,
        rec.uid,
        rec.gid,
        str(rec.size),
        str(ts_epoch),   # atime
        str(ts_epoch),   # mtime
        str(ts_epoch),   # ctime
        str(ts_epoch),   # crtime
    ])


def export_mactime(
    records: list[TimelineRecord],
    output_path: str | Path,
    timeframe: Optional[str] = None,
    sanitize: bool = True,
) -> Path:
    """Write timeline using the external ``mactime`` binary (legacy mode).

    Creates a temporary body file from *records*, then calls::

        mactime -d -b <bodyfile> [timeframe] > <output_path>

    Requires ``mactime`` from SleuthKit to be on PATH.
    """
    output_path = Path(output_path).resolve()
    # Filter in Python: mactime only understands date ranges, while the
    # timeframe may carry datetimes and offsets.
    records = filter_timeframe(records, timeframe)

    mactime_bin = _find_mactime()
    if mactime_bin is None:
        raise RuntimeError(
            "mactime binary not found. Install SleuthKit or use pure-Python mode."
        )

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".body", delete=False, encoding="utf-8"
    ) as tmp:
        body_path = Path(tmp.name)
        for rec in records:
            tmp.write(_record_to_body_line(rec, sanitize=sanitize) + "\n")

    log.info("Body file written to %s (%d lines)", body_path, len(records))

    cmd = [mactime_bin, "-d", "-b", str(body_path)]

    log.info("Running: %s", " ".join(cmd))
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(
            f"mactime failed (exit {exc.returncode}):\n{exc.stderr}"
        ) from exc
    finally:
        body_path.unlink(missing_ok=True)

    with output_path.open("w", encoding="utf-8") as fh:
        fh.write(result.stdout)

    log.info("mactime output written to %s", output_path)
    return output_path


def _find_mactime() -> Optional[str]:
    """Return the path of the ``mactime`` binary, or None if not found."""
    import shutil
    return shutil.which("mactime")


def record_to_dict(rec: TimelineRecord) -> dict:
    """Canonical event as a JSON-ready dict (JSONL export, context packs)."""
    return {
        "event_id": rec.event_id,
        "timestamp": rec.timestamp.isoformat(),
        "timestamp_type": rec.timestamp_type,
        "timestamp_quality": rec.timestamp_quality,
        "source": rec.source,
        "sources": list(rec.sources),
        "description": rec.description,
        "detail": rec.detail,
        "pid": rec.pid, "ppid": rec.ppid, "process": rec.process,
        "path": rec.path, "user": rec.user,
        "local_addr": rec.local_addr, "foreign_addr": rec.foreign_addr,
        "offset": rec.offset, "anchored_to": rec.anchored_to,
        "flags": list(rec.flags),
    }


def export_jsonl(records: list[TimelineRecord],
                 output_path: str | Path) -> Path:
    """Write records as JSON Lines, one canonical event per line."""
    import json as _json
    output_path = Path(output_path).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(_json.dumps(record_to_dict(rec)) + "\n")
    log.info("Writing %d records to %s", len(records), output_path)
    return output_path

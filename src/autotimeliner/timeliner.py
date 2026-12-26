"""
timeliner.py
~~~~~~~~~~~~
Runs Volatility3 plugins that contribute to the forensic timeline and returns
normalised records ready for the exporter.

Volatility2 → Volatility3 plugin mapping
-----------------------------------------
timeliner      → volatility3.plugins.timeliner.Timeliner
mftparser      → volatility3.plugins.windows.mftscan.MFTScan

Each `collect_*` function returns a list of TimelineRecord namedtuples with
the fields expected by exporter.py.
"""

from __future__ import annotations

import hashlib
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from .vol3_runner import run_plugin, get_plugin_class

log = logging.getLogger(__name__)
SUCCESS_LEVEL = 25


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

# Timestamp semantics. ``timestamp_type`` says what the timestamp means,
# ``timestamp_quality`` how much it can be trusted as an event time:
# native (reported by the plugin), inferred (derived, e.g. anchored to a
# process creation time), none (no usable timestamp; epoch placeholder).
TIMESTAMP_TYPES = (
    "created", "modified", "accessed", "changed", "started", "exited",
    "connected", "last_write", "loaded", "executed", "unknown",
)
TIMESTAMP_QUALITIES = ("native", "inferred", "none")


@dataclass
class TimelineRecord:
    """A single forensic event with its associated UTC timestamp.

    Structured entity fields (pid, process, path, ...) carry the facts that
    used to be packed into description/detail strings, so downstream
    filtering, deduplication and export do not need to re-parse text.
    ``raw`` keeps the original plugin row for structured exporters; it is
    not written to CSV.
    """

    timestamp: datetime          # always UTC
    source: str                  # e.g. "timeliner", "mftscan", "psscan"
    description: str             # human-readable description of the event
    detail: str = ""             # optional extra detail (file path, size, …)
    inode: str = "0"
    uid: str = "0"
    gid: str = "0"
    size: int = 0
    mode: str = "----------"
    timestamp_type: str = "unknown"
    timestamp_quality: str = "native"
    pid: str = ""
    ppid: str = ""
    process: str = ""
    path: str = ""
    user: str = ""
    local_addr: str = ""
    foreign_addr: str = ""
    offset: str = ""
    anchored_to: str = ""
    flags: list[str] = field(default_factory=list)        # event_id of the anchoring event, if inferred
    sources: list[str] = field(default_factory=list)
    raw: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.sources:
            self.sources = [self.source]

    @property
    def entity_key(self) -> str:
        """Stable identity of the entity the event is about."""
        parts = [
            self.pid, self.process, self.path, self.user,
            self.local_addr, self.foreign_addr, self.offset, self.inode,
        ]
        key = "|".join(part for part in parts if part and part != "0")
        return key or self.description

    @property
    def event_id(self) -> str:
        """Deterministic event identity, stable across runs on one image.

        The source plugin is deliberately excluded: the same fact observed
        by two plugins (e.g. timeliner and psscan) gets the same event_id,
        which is what deduplication and corroboration build on.
        """
        canonical = "|".join([
            self.timestamp.isoformat(),
            self.timestamp_type,
            self.entity_key,
            self.description,
        ])
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _to_utc(value: Any) -> Optional[datetime]:
    """Convert a Vol3 timestamp value (renderers.Datetime or similar) to a
    timezone-aware UTC datetime, or *None* if the value is invalid / None."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    # Vol3 sometimes returns integer/float epoch seconds
    try:
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    except (TypeError, ValueError, OSError):
        return None


def _raw(row: dict) -> dict[str, str]:
    """Original plugin row as plain strings, for structured exporters."""
    return {str(k): "" if v is None else str(v) for k, v in row.items()}


def _progress(label: str) -> Callable[[float, str], None]:
    """Return a simple progress callback that logs at DEBUG level."""
    def _cb(pct: float, msg: str) -> None:
        log.debug("[%s] %.0f%% — %s", label, pct, msg)
    return _cb


def _pick_plugin_class(candidates: list[str]) -> Optional[type]:
    """Return the first available plugin class from a list of dotted names."""
    for name in candidates:
        plugin_class = get_plugin_class(name)
        if plugin_class is not None:
            return plugin_class
    return None


# ---------------------------------------------------------------------------
# Plugin collectors
# ---------------------------------------------------------------------------

def collect_timeliner(image_path: str | Path) -> list[TimelineRecord]:
    """Run the Vol3 Timeliner plugin and return normalised records.

    The Timeliner plugin already aggregates timestamps from many sub-plugins
    (pslist, cmdline, registry, …) — it is the closest equivalent to the
    old `volatility2 timeliner --output=body`.
    """
    try:
        _Plugin = get_plugin_class("timeliner.Timeliner")
        if _Plugin is None:
            raise ImportError("timeliner.Timeliner not in plugin registry")
    except (ImportError, Exception) as exc:
        log.warning("timeliner plugin not available — skipping (%s)", exc)
        return []

    log.info("Running timeliner plugin…")
    rows = run_plugin(image_path, _Plugin, progress_callback=_progress("timeliner"))

    records: list[TimelineRecord] = []
    for row in rows:
        # Timeliner columns: Plugin, Description, Created Date, Modified Date,
        #                     Accessed Date, Changed Date  (not all always present)
        plugin_name = str(row.get("Plugin", "timeliner"))
        description = str(row.get("Description", ""))

        ts_types = {
            "Created Date": "created",
            "Modified Date": "modified",
            "Accessed Date": "accessed",
            "Changed Date": "changed",
        }
        for ts_col, ts_type in ts_types.items():
            ts = _to_utc(row.get(ts_col))
            if ts is None:
                continue
            records.append(TimelineRecord(
                timestamp=ts,
                source=f"timeliner/{plugin_name}",
                description=description,
                detail=f"{ts_col}: {ts.isoformat()}",
                timestamp_type=ts_type,
                raw=_raw(row),
            ))

    log.log(SUCCESS_LEVEL, "Timeliner scan complete: %d records collected", len(records))
    return records


def collect_mftscan(image_path: str | Path) -> list[TimelineRecord]:
    """Run the Vol3 MFTScan plugin and return normalised records.

    MFTScan (windows.mftscan.MFTScan) scans memory for MFT FILE objects and
    exposes creation/modification/access/entry timestamps — equivalent to the
    old `mftparser --output=body`.
    """
    try:
        _Plugin = get_plugin_class("windows.mftscan.MFTScan")
        if _Plugin is None:
            raise ImportError("windows.mftscan.MFTScan not in plugin registry")
    except (ImportError, Exception) as exc:
        log.warning("windows.mftscan plugin not available — skipping (%s)", exc)
        return []

    log.info("Running mftscan plugin…")
    rows = run_plugin(image_path, _Plugin, progress_callback=_progress("mftscan"))

    records: list[TimelineRecord] = []
    for row in rows:
        # MFTScan columns include: Inode, Type, in-use, Filename,
        #   Created Date, Modified Date, Accessed Date, Changed Date, Size
        filename = str(row.get("Filename", ""))
        inode = str(row.get("Inode", "0"))
        size = int(row.get("Size", 0) or 0)
        ftype = str(row.get("Type", ""))

        ts_types = {
            "Created Date": "created",
            "Modified Date": "modified",
            "Accessed Date": "accessed",
            "Changed Date": "changed",
        }
        for ts_col, ts_type in ts_types.items():
            ts = _to_utc(row.get(ts_col))
            if ts is None:
                continue
            records.append(TimelineRecord(
                timestamp=ts,
                source="mftscan",
                description=filename,
                detail=f"{ts_col} | type={ftype}",
                inode=inode,
                size=size,
                timestamp_type=ts_type,
                path=filename,
                raw=_raw(row),
            ))

    log.log(SUCCESS_LEVEL, "MFT scan complete: %d records collected", len(records))
    return records


def collect_psscan(image_path: str | Path) -> list[TimelineRecord]:
    """Run the Vol3 PsScan plugin and return normalised records.

    PsScan (windows.psscan.PsScan) scans memory for EPROCESS structures,
    finding both active and terminated/hidden processes with their timestamps.
    """
    try:
        _Plugin = get_plugin_class("windows.psscan.PsScan")
        if _Plugin is None:
            raise ImportError("windows.psscan.PsScan not in plugin registry")
    except (ImportError, Exception) as exc:
        log.warning("windows.psscan plugin not available — skipping (%s)", exc)
        return []

    log.info("Running psscan plugin…")
    rows = run_plugin(image_path, _Plugin, progress_callback=_progress("psscan"))

    records: list[TimelineRecord] = []
    for row in rows:
        # PsScan columns: PID, PPID, ImageFileName, Offset, Threads, Handles,
        #   SessionId, Wow64, CreateTime, ExitTime
        pid = str(row.get("PID", ""))
        ppid = str(row.get("PPID", ""))
        name = str(row.get("ImageFileName", ""))
        offset = str(row.get("Offset", ""))

        for ts_col, event_type, ts_type in [
            ("CreateTime", "Process Created", "started"),
            ("ExitTime", "Process Exited", "exited"),
        ]:
            ts = _to_utc(row.get(ts_col))
            if ts is None:
                continue
            records.append(TimelineRecord(
                timestamp=ts,
                source="psscan",
                description=f"{event_type}: {name}",
                detail=f"PID={pid} PPID={ppid} Offset={offset}",
                timestamp_type=ts_type,
                pid=pid,
                ppid=ppid,
                process=name,
                offset=offset,
                raw=_raw(row),
            ))

    log.log(SUCCESS_LEVEL, "PsScan complete: %d records collected", len(records))
    return records


def collect_cmdline(image_path: str | Path) -> list[TimelineRecord]:
    """Run the Vol3 CmdLine plugin and return normalised records.

    CmdLine (windows.cmdline.CmdLine) extracts command-line arguments for
    each running process — useful for detecting malicious parameters.

    Note: CmdLine does not provide timestamps directly. We pair it with
    process creation times from psscan when available.
    """
    try:
        _Plugin = get_plugin_class("windows.cmdline.CmdLine")
        if _Plugin is None:
            raise ImportError("windows.cmdline.CmdLine not in plugin registry")
    except (ImportError, Exception) as exc:
        log.warning("windows.cmdline plugin not available — skipping (%s)", exc)
        return []

    log.info("Running cmdline plugin…")
    rows = run_plugin(image_path, _Plugin, progress_callback=_progress("cmdline"))

    # CmdLine doesn't have timestamps, so we return records without timeline value
    # These are useful for enriching other records but are returned with epoch 0
    records: list[TimelineRecord] = []
    epoch_zero = datetime(1970, 1, 1, tzinfo=timezone.utc)

    for row in rows:
        # CmdLine columns: PID, Process, Args
        pid = str(row.get("PID", ""))
        process = str(row.get("Process", ""))
        args = str(row.get("Args", ""))

        if not args or args == "N/A":
            continue

        records.append(TimelineRecord(
            timestamp=epoch_zero,
            source="cmdline",
            description=f"Command Line: {process}",
            detail=f"PID={pid} Args={args}",
            timestamp_quality="none",
            pid=pid,
            process=process,
            raw=_raw(row),
        ))

    log.log(SUCCESS_LEVEL, "CmdLine complete: %d records collected", len(records))
    return records


def collect_netscan(image_path: str | Path) -> list[TimelineRecord]:
    """Run the Vol3 NetScan plugin and return normalised records.

    NetScan (windows.netscan.NetScan) extracts network connections and
    listening sockets with their creation timestamps — essential for
    detecting C2 communications and lateral movement.
    """
    try:
        _Plugin = get_plugin_class("windows.netscan.NetScan")
        if _Plugin is None:
            raise ImportError("windows.netscan.NetScan not in plugin registry")
    except (ImportError, Exception) as exc:
        log.warning("windows.netscan plugin not available — skipping (%s)", exc)
        return []

    log.info("Running netscan plugin…")
    rows = run_plugin(image_path, _Plugin, progress_callback=_progress("netscan"))

    records: list[TimelineRecord] = []
    for row in rows:
        # NetScan columns: Offset, Proto, LocalAddr, LocalPort, ForeignAddr,
        #   ForeignPort, State, PID, Owner, Created
        proto = str(row.get("Proto", ""))
        local_addr = str(row.get("LocalAddr", ""))
        local_port = str(row.get("LocalPort", ""))
        foreign_addr = str(row.get("ForeignAddr", ""))
        foreign_port = str(row.get("ForeignPort", ""))
        state = str(row.get("State", ""))
        pid = str(row.get("PID", ""))
        owner = str(row.get("Owner", ""))

        ts = _to_utc(row.get("Created"))
        if ts is None:
            continue

        conn_desc = f"{local_addr}:{local_port} → {foreign_addr}:{foreign_port}"
        records.append(TimelineRecord(
            timestamp=ts,
            source="netscan",
            description=f"Network {proto} {state}: {conn_desc}",
            detail=f"PID={pid} Owner={owner}",
            timestamp_type="connected",
            pid=pid,
            process=owner,
            local_addr=f"{local_addr}:{local_port}",
            foreign_addr=f"{foreign_addr}:{foreign_port}",
            raw=_raw(row),
        ))

    log.log(SUCCESS_LEVEL, "NetScan complete: %d records collected", len(records))
    return records


def collect_userassist(image_path: str | Path) -> list[TimelineRecord]:
    """Run the Vol3 UserAssist plugin and return normalised records.

    UserAssist (windows.registry.userassist.UserAssist) extracts evidence
    of program execution from the Windows registry, including run counts
    and last execution timestamps.
    """
    try:
        _Plugin = get_plugin_class("windows.registry.userassist.UserAssist")
        if _Plugin is None:
            raise ImportError("windows.registry.userassist.UserAssist not in plugin registry")
    except (ImportError, Exception) as exc:
        log.warning("windows.registry.userassist plugin not available — skipping (%s)", exc)
        return []

    log.info("Running userassist plugin…")
    rows = run_plugin(image_path, _Plugin, progress_callback=_progress("userassist"))

    records: list[TimelineRecord] = []
    for row in rows:
        # UserAssist columns: Hive Offset, Hive Name, Path, Last Write Time,
        #   Subkey Name, Value Name, ID, Count, Focus, Time, Last Updated
        path = str(row.get("Path", ""))
        value_name = str(row.get("Value Name", ""))
        count = str(row.get("Count", ""))
        focus = str(row.get("Focus", ""))

        ts = _to_utc(row.get("Last Updated") or row.get("Last Write Time"))
        if ts is None:
            continue

        records.append(TimelineRecord(
            timestamp=ts,
            source="userassist",
            description=f"Program Executed: {value_name}",
            detail=f"Path={path} Count={count} Focus={focus}",
            timestamp_type="executed",
            process=value_name,
            path=path,
            raw=_raw(row),
        ))

    log.log(SUCCESS_LEVEL, "UserAssist complete: %d records collected", len(records))
    return records


def collect_dlllist(image_path: str | Path) -> list[TimelineRecord]:
    """Run the Vol3 DllList plugin and return normalised records.

    DllList (windows.dlllist.DllList) lists DLLs loaded by each process.
    Useful for detecting DLL injection and suspicious library loads.
    
    Note: DllList provides LoadTime for some DLLs.
    """
    try:
        _Plugin = get_plugin_class("windows.dlllist.DllList")
        if _Plugin is None:
            raise ImportError("windows.dlllist.DllList not in plugin registry")
    except (ImportError, Exception) as exc:
        log.warning("windows.dlllist plugin not available — skipping (%s)", exc)
        return []

    log.info("Running dlllist plugin…")
    rows = run_plugin(image_path, _Plugin, progress_callback=_progress("dlllist"))

    records: list[TimelineRecord] = []
    for row in rows:
        # DllList columns: PID, Process, Base, Size, Name, Path, LoadTime
        pid = str(row.get("PID", ""))
        process = str(row.get("Process", ""))
        dll_name = str(row.get("Name", ""))
        dll_path = str(row.get("Path", ""))
        base = str(row.get("Base", ""))
        size = row.get("Size", 0)

        ts = _to_utc(row.get("LoadTime"))
        if ts is None:
            continue

        records.append(TimelineRecord(
            timestamp=ts,
            source="dlllist",
            description=f"DLL Loaded: {dll_name}",
            detail=f"Process={process} PID={pid} Path={dll_path} Base={base}",
            size=int(size) if size else 0,
            timestamp_type="loaded",
            pid=pid,
            process=process,
            path=dll_path,
            offset=base,
            raw=_raw(row),
        ))

    log.log(SUCCESS_LEVEL, "DllList complete: %d records collected", len(records))
    return records


def collect_svcscan(image_path: str | Path) -> list[TimelineRecord]:
    """Run the Vol3 SvcScan plugin and return normalised records.

    SvcScan (windows.svcscan.SvcScan) extracts Windows services information.
    Useful for detecting malicious services used for persistence.
    
    Note: Services typically don't have individual timestamps in memory,
    but the presence of unusual services is forensically relevant.
    """
    try:
        _Plugin = get_plugin_class("windows.svcscan.SvcScan")
        if _Plugin is None:
            raise ImportError("windows.svcscan.SvcScan not in plugin registry")
    except (ImportError, Exception) as exc:
        log.warning("windows.svcscan plugin not available — skipping (%s)", exc)
        return []

    log.info("Running svcscan plugin…")
    rows = run_plugin(image_path, _Plugin, progress_callback=_progress("svcscan"))

    # Services don't have timestamps, return with epoch 0 for reference
    records: list[TimelineRecord] = []
    epoch_zero = datetime(1970, 1, 1, tzinfo=timezone.utc)

    for row in rows:
        # SvcScan columns: Offset, Order, PID, Start, State, Type, Name, Display, Binary
        name = str(row.get("Name", ""))
        display = str(row.get("Display", ""))
        binary = str(row.get("Binary", ""))
        state = str(row.get("State", ""))
        start = str(row.get("Start", ""))
        pid = str(row.get("PID", ""))
        svc_type = str(row.get("Type", ""))

        records.append(TimelineRecord(
            timestamp=epoch_zero,
            source="svcscan",
            description=f"Service: {name} ({display})",
            detail=f"State={state} Start={start} PID={pid} Type={svc_type} Binary={binary}",
            timestamp_quality="none",
            pid=pid,
            process=name,
            path=binary,
            raw=_raw(row),
        ))

    log.log(SUCCESS_LEVEL, "SvcScan complete: %d records collected", len(records))
    return records


def collect_filescan(image_path: str | Path) -> list[TimelineRecord]:
    """Run the Vol3 FileScan plugin and return normalised records.

    FileScan (windows.filescan.FileScan) scans memory for FILE_OBJECT structures,
    revealing files that were open at the time of memory acquisition.
    
    Note: FileScan doesn't provide timestamps, but file presence is valuable.
    """
    try:
        _Plugin = get_plugin_class("windows.filescan.FileScan")
        if _Plugin is None:
            raise ImportError("windows.filescan.FileScan not in plugin registry")
    except (ImportError, Exception) as exc:
        log.warning("windows.filescan plugin not available — skipping (%s)", exc)
        return []

    log.info("Running filescan plugin…")
    rows = run_plugin(image_path, _Plugin, progress_callback=_progress("filescan"))

    # FileScan doesn't have timestamps
    records: list[TimelineRecord] = []
    epoch_zero = datetime(1970, 1, 1, tzinfo=timezone.utc)

    for row in rows:
        # FileScan columns: Offset, Name (file path)
        offset = str(row.get("Offset", ""))
        name = str(row.get("Name", ""))

        if not name:
            continue

        records.append(TimelineRecord(
            timestamp=epoch_zero,
            source="filescan",
            description=f"Open File: {name}",
            detail=f"Offset={offset}",
            timestamp_quality="none",
            path=name,
            offset=offset,
            raw=_raw(row),
        ))

    log.log(SUCCESS_LEVEL, "FileScan complete: %d records collected", len(records))
    return records


def collect_malfind(image_path: str | Path) -> list[TimelineRecord]:
    """Run the Vol3 Malfind plugin and return normalised records.

    Malfind (windows.malfind.Malfind) detects injected code and suspicious
    memory regions — critical for malware detection.
    
    Note: Malfind doesn't provide timestamps, but findings are high-priority.
    """
    try:
        _Plugin = get_plugin_class("windows.malfind.Malfind")
        if _Plugin is None:
            raise ImportError("windows.malfind.Malfind not in plugin registry")
    except (ImportError, Exception) as exc:
        log.warning("windows.malfind plugin not available — skipping (%s)", exc)
        return []

    log.info("Running malfind plugin…")
    rows = run_plugin(image_path, _Plugin, progress_callback=_progress("malfind"))

    records: list[TimelineRecord] = []
    epoch_zero = datetime(1970, 1, 1, tzinfo=timezone.utc)

    for row in rows:
        # Malfind columns: PID, Process, Start VPN, End VPN, Tag, Protection, CommitCharge, etc.
        pid = str(row.get("PID", ""))
        process = str(row.get("Process", ""))
        start_vpn = str(row.get("Start VPN", ""))
        end_vpn = str(row.get("End VPN", ""))
        protection = str(row.get("Protection", ""))
        tag = str(row.get("Tag", ""))

        records.append(TimelineRecord(
            timestamp=epoch_zero,
            source="malfind",
            description=f"⚠️ Suspicious Memory: {process}",
            detail=f"PID={pid} VPN={start_vpn}-{end_vpn} Protection={protection} Tag={tag}",
            timestamp_quality="none",
            pid=pid,
            process=process,
            offset=str(start_vpn),
            raw=_raw(row),
        ))

    log.log(SUCCESS_LEVEL, "Malfind complete: %d records collected", len(records))
    return records


def collect_yarascan(image_path: str | Path, rules_path: str | Path) -> list[TimelineRecord]:
    """Run Volatility3 YaraScan with user-supplied rules.

    Hits become untimed records bound to the owning process (PID parsed
    from the Owner column); anchor_untimed_records then inherits the
    process creation time with quality "inferred", like malfind.
    Rules are validated before the plugin runs so a broken rule file
    fails this phase in isolation with the compiler error named.
    """
    rules = Path(rules_path)
    if not rules.is_file():
        raise FileNotFoundError(f"YARA rules file not found: {rules}")
    try:
        import yara
    except ImportError as exc:
        raise RuntimeError("yara-python is required for --yara-rules") from exc
    try:
        compiled = yara.compile(filepath=str(rules))
    except yara.Error as exc:
        raise ValueError(f"Invalid YARA rules in {rules}: {exc}") from exc
    rule_count = len(list(compiled))
    log.info("Running yarascan plugin with %d rules from %s…", rule_count, rules)

    _Plugin = get_plugin_class("yarascan.YaraScan")
    if _Plugin is None:
        raise ImportError("yarascan.YaraScan not in plugin registry")
    rows = run_plugin(
        image_path, _Plugin,
        plugin_config={"yara_file": str(rules.resolve())},
        progress_callback=_progress("yarascan"),
    )
    records: list[TimelineRecord] = []
    epoch_zero = datetime(1970, 1, 1, tzinfo=timezone.utc)
    for row in rows:
        rule = str(row.get("Rule", ""))
        owner = str(row.get("Owner", ""))
        offset = str(row.get("Offset", ""))
        # Owner looks like "Process 1234 svchost.exe" or "Kernel".
        pid = process = ""
        parts = owner.split(maxsplit=2)
        if len(parts) >= 2 and parts[0] == "Process" and parts[1].isdigit():
            pid = parts[1]
            process = parts[2] if len(parts) > 2 else ""
        records.append(TimelineRecord(
            timestamp=epoch_zero,
            source="yarascan",
            description=f"YARA hit: {rule}" + (f" in {process}" if process else ""),
            detail=f"Rule={rule} Owner={owner} Offset={offset}",
            timestamp_quality="none",
            pid=pid,
            process=process,
            offset=offset,
            raw=_raw(row),
        ))
    log.log(SUCCESS_LEVEL, "YaraScan complete: %d hits collected", len(records))
    return records


def collect_handles(image_path: str | Path) -> list[TimelineRecord]:
    """Run the Vol3 Handles plugin and return normalised records.

    Handles (windows.handles.Handles) lists open handles for processes,
    including files, registry keys, mutexes, etc.
    
    Note: Handles don't have timestamps, but are useful for context.
    """
    try:
        _Plugin = get_plugin_class("windows.handles.Handles")
        if _Plugin is None:
            raise ImportError("windows.handles.Handles not in plugin registry")
    except (ImportError, Exception) as exc:
        log.warning("windows.handles plugin not available — skipping (%s)", exc)
        return []

    log.info("Running handles plugin…")
    rows = run_plugin(image_path, _Plugin, progress_callback=_progress("handles"))

    records: list[TimelineRecord] = []
    epoch_zero = datetime(1970, 1, 1, tzinfo=timezone.utc)

    for row in rows:
        # Handles columns: PID, Process, Offset, HandleValue, Type, GrantedAccess, Name
        pid = str(row.get("PID", ""))
        process = str(row.get("Process", ""))
        handle_type = str(row.get("Type", ""))
        name = str(row.get("Name", ""))
        granted_access = str(row.get("GrantedAccess", ""))

        if not name or name == "N/A":
            continue

        records.append(TimelineRecord(
            timestamp=epoch_zero,
            source="handles",
            description=f"Handle ({handle_type}): {name}",
            detail=f"Process={process} PID={pid} Access={granted_access}",
            timestamp_quality="none",
            pid=pid,
            process=process,
            path=name,
            raw=_raw(row),
        ))

    log.log(SUCCESS_LEVEL, "Handles complete: %d records collected", len(records))
    return records


def collect_envars(image_path: str | Path) -> list[TimelineRecord]:
    """Run the Vol3 Envars plugin and return normalised records.

    Envars (windows.envars.Envars) extracts environment variables for processes.
    Useful for detecting suspicious PATH modifications or malware configuration.
    
    Note: No timestamps available.
    """
    try:
        _Plugin = get_plugin_class("windows.envars.Envars")
        if _Plugin is None:
            raise ImportError("windows.envars.Envars not in plugin registry")
    except (ImportError, Exception) as exc:
        log.warning("windows.envars plugin not available — skipping (%s)", exc)
        return []

    log.info("Running envars plugin…")
    rows = run_plugin(image_path, _Plugin, progress_callback=_progress("envars"))

    records: list[TimelineRecord] = []
    epoch_zero = datetime(1970, 1, 1, tzinfo=timezone.utc)

    for row in rows:
        # Envars columns: PID, Process, Block, Variable, Value
        pid = str(row.get("PID", ""))
        process = str(row.get("Process", ""))
        variable = str(row.get("Variable", ""))
        value = str(row.get("Value", ""))

        # Only capture interesting environment variables
        interesting_vars = {"PATH", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA", 
                           "USERPROFILE", "COMSPEC", "SYSTEMROOT"}
        if variable.upper() not in interesting_vars:
            continue

        records.append(TimelineRecord(
            timestamp=epoch_zero,
            source="envars",
            description=f"Environment: {variable}",
            detail=f"Process={process} PID={pid} Value={value[:200]}",  # Truncate long values
            timestamp_quality="none",
            pid=pid,
            process=process,
            raw=_raw(row),
        ))

    log.log(SUCCESS_LEVEL, "Envars complete: %d records collected", len(records))
    return records


def collect_linux_pslist(image_path: str | Path) -> list[TimelineRecord]:
    """Run a Linux PsList-equivalent plugin and normalize process records."""
    candidates = [
        "linux.pslist.PsList",
        "linux.pslist.Pslist",
    ]
    plugin_class = _pick_plugin_class(candidates)
    if plugin_class is None:
        log.warning("Linux pslist plugin not available - skipping")
        return []

    log.info("Running Linux pslist plugin...")
    rows = run_plugin(image_path, plugin_class, progress_callback=_progress("linux.pslist"))

    records: list[TimelineRecord] = []
    for row in rows:
        pid = str(row.get("PID", ""))
        ppid = str(row.get("PPID", ""))
        name = str(row.get("COMM") or row.get("Name") or row.get("Process") or "")

        for ts_col, event_type, ts_type in [
            ("Start Time", "Process Started", "started"),
            ("Create Time", "Process Started", "started"),
            ("Exit Time", "Process Exited", "exited"),
        ]:
            ts = _to_utc(row.get(ts_col))
            if ts is None:
                continue
            records.append(TimelineRecord(
                timestamp=ts,
                source="linux.pslist",
                description=f"{event_type}: {name}",
                detail=f"PID={pid} PPID={ppid}",
                timestamp_type=ts_type,
                pid=pid,
                ppid=ppid,
                process=name,
                raw=_raw(row),
            ))

    log.log(SUCCESS_LEVEL, "Linux PsList complete: %d records collected", len(records))
    return records


def collect_linux_bash(image_path: str | Path) -> list[TimelineRecord]:
    """Run Linux bash history plugin and normalize command history events."""
    plugin_class = _pick_plugin_class(["linux.bash.Bash"])
    if plugin_class is None:
        log.warning("Linux bash plugin not available - skipping")
        return []

    log.info("Running Linux bash plugin...")
    rows = run_plugin(image_path, plugin_class, progress_callback=_progress("linux.bash"))

    # For rows without timestamp we keep epoch 0 to retain useful context.
    records: list[TimelineRecord] = []
    epoch_zero = datetime(1970, 1, 1, tzinfo=timezone.utc)

    for row in rows:
        command = str(row.get("Command") or row.get("Cmd") or row.get("History") or "")
        task = str(row.get("Task") or row.get("Process") or "")
        pid = str(row.get("PID", ""))

        if not command:
            continue

        ts = _to_utc(
            row.get("Command Time")
            or row.get("Time")
            or row.get("Timestamp")
            or row.get("History Time")
        )
        records.append(TimelineRecord(
            timestamp=ts or epoch_zero,
            source="linux.bash",
            description="Shell Command Executed",
            detail=f"PID={pid} Task={task} Command={command}",
            timestamp_type="executed" if ts else "unknown",
            timestamp_quality="native" if ts else "none",
            pid=pid,
            process=task,
            raw=_raw(row),
        ))

    log.log(SUCCESS_LEVEL, "Linux bash complete: %d records collected", len(records))
    return records


def collect_linux_lsof(image_path: str | Path) -> list[TimelineRecord]:
    """Run Linux Lsof plugin and normalize open-file evidence."""
    plugin_class = _pick_plugin_class(["linux.lsof.Lsof"])
    if plugin_class is None:
        log.warning("Linux lsof plugin not available - skipping")
        return []

    log.info("Running Linux lsof plugin...")
    rows = run_plugin(image_path, plugin_class, progress_callback=_progress("linux.lsof"))

    records: list[TimelineRecord] = []
    epoch_zero = datetime(1970, 1, 1, tzinfo=timezone.utc)

    for row in rows:
        pid = str(row.get("PID", ""))
        process = str(row.get("Process") or row.get("Task") or "")
        fd = str(row.get("FD", ""))
        path = str(row.get("Path") or row.get("Name") or "")

        if not path:
            continue

        records.append(TimelineRecord(
            timestamp=epoch_zero,
            source="linux.lsof",
            description=f"Open File: {path}",
            detail=f"Process={process} PID={pid} FD={fd}",
            timestamp_quality="none",
            pid=pid,
            process=process,
            path=path,
            raw=_raw(row),
        ))

    log.log(SUCCESS_LEVEL, "Linux Lsof complete: %d records collected", len(records))
    return records


def collect_mac_pslist(image_path: str | Path) -> list[TimelineRecord]:
    """Run a macOS PsList-equivalent plugin and normalize process events."""
    candidates = [
        "mac.pslist.PsList",
        "mac.pslist.Pslist",
    ]
    plugin_class = _pick_plugin_class(candidates)
    if plugin_class is None:
        log.warning("macOS pslist plugin not available - skipping")
        return []

    log.info("Running macOS pslist plugin...")
    rows = run_plugin(image_path, plugin_class, progress_callback=_progress("mac.pslist"))

    records: list[TimelineRecord] = []
    for row in rows:
        pid = str(row.get("PID", ""))
        ppid = str(row.get("PPID", ""))
        name = str(row.get("COMM") or row.get("Name") or row.get("Process") or "")

        for ts_col, event_type, ts_type in [
            ("Start Time", "Process Started", "started"),
            ("Create Time", "Process Started", "started"),
            ("Exit Time", "Process Exited", "exited"),
        ]:
            ts = _to_utc(row.get(ts_col))
            if ts is None:
                continue
            records.append(TimelineRecord(
                timestamp=ts,
                source="mac.pslist",
                description=f"{event_type}: {name}",
                detail=f"PID={pid} PPID={ppid}",
                timestamp_type=ts_type,
                pid=pid,
                ppid=ppid,
                process=name,
                raw=_raw(row),
            ))

    log.log(SUCCESS_LEVEL, "macOS PsList complete: %d records collected", len(records))
    return records


def collect_mac_bash(image_path: str | Path) -> list[TimelineRecord]:
    """Run macOS bash history plugin and normalize command history events."""
    plugin_class = _pick_plugin_class(["mac.bash.Bash"])
    if plugin_class is None:
        log.warning("macOS bash plugin not available - skipping")
        return []

    log.info("Running macOS bash plugin...")
    rows = run_plugin(image_path, plugin_class, progress_callback=_progress("mac.bash"))

    records: list[TimelineRecord] = []
    epoch_zero = datetime(1970, 1, 1, tzinfo=timezone.utc)

    for row in rows:
        command = str(row.get("Command") or row.get("Cmd") or row.get("History") or "")
        process = str(row.get("Process") or row.get("Task") or "")
        pid = str(row.get("PID", ""))

        if not command:
            continue

        ts = _to_utc(
            row.get("Command Time")
            or row.get("Time")
            or row.get("Timestamp")
            or row.get("History Time")
        )
        records.append(TimelineRecord(
            timestamp=ts or epoch_zero,
            source="mac.bash",
            description="Shell Command Executed",
            detail=f"PID={pid} Process={process} Command={command}",
            timestamp_type="executed" if ts else "unknown",
            timestamp_quality="native" if ts else "none",
            pid=pid,
            process=process,
            raw=_raw(row),
        ))

    log.log(SUCCESS_LEVEL, "macOS bash complete: %d records collected", len(records))
    return records


def collect_mac_lsof(image_path: str | Path) -> list[TimelineRecord]:
    """Run macOS Lsof plugin and normalize open-file evidence."""
    plugin_class = _pick_plugin_class(["mac.lsof.Lsof"])
    if plugin_class is None:
        log.warning("macOS lsof plugin not available - skipping")
        return []

    log.info("Running macOS lsof plugin...")
    rows = run_plugin(image_path, plugin_class, progress_callback=_progress("mac.lsof"))

    records: list[TimelineRecord] = []
    epoch_zero = datetime(1970, 1, 1, tzinfo=timezone.utc)

    for row in rows:
        pid = str(row.get("PID", ""))
        process = str(row.get("Process") or row.get("Task") or "")
        fd = str(row.get("FD", ""))
        path = str(row.get("Path") or row.get("Name") or "")

        if not path:
            continue

        records.append(TimelineRecord(
            timestamp=epoch_zero,
            source="mac.lsof",
            description=f"Open File: {path}",
            detail=f"Process={process} PID={pid} FD={fd}",
            timestamp_quality="none",
            pid=pid,
            process=process,
            path=path,
            raw=_raw(row),
        ))

    log.log(SUCCESS_LEVEL, "macOS Lsof complete: %d records collected", len(records))
    return records


# ---------------------------------------------------------------------------
# Anchoring untimed records
# ---------------------------------------------------------------------------

def anchor_untimed_records(records: list[TimelineRecord]) -> int:
    """Anchor process-bound untimed records to their process start time.

    Records with ``timestamp_quality="none"`` and a PID (cmdline, malfind,
    dlllist without LoadTime, handles, envars, lsof, ...) inherit the
    creation time of their process when a native process-start record for
    the same PID is present. Anchored records become
    ``timestamp_quality="inferred"`` and reference the anchoring event.

    PID reuse is handled conservatively: when several distinct processes
    share a PID, only an exact PID+process-name match anchors; an ambiguous
    PID-only match is left untimed rather than guessed.

    Returns the number of records anchored. Mutates records in place.
    """
    starts_by_pid_process: dict[tuple[str, str], TimelineRecord] = {}
    starts_by_pid: dict[str, list[TimelineRecord]] = {}
    for rec in records:
        if (
            rec.timestamp_quality == "native"
            and rec.timestamp_type in ("started", "created")
            and rec.pid
            and rec.process
        ):
            key = (rec.pid, rec.process.lower())
            existing = starts_by_pid_process.get(key)
            if existing is None or rec.timestamp < existing.timestamp:
                starts_by_pid_process[key] = rec
            starts_by_pid.setdefault(rec.pid, []).append(rec)

    anchored = 0
    for rec in records:
        if rec.timestamp_quality != "none" or not rec.pid:
            continue
        anchor = None
        if rec.process:
            anchor = starts_by_pid_process.get((rec.pid, rec.process.lower()))
        if anchor is None:
            candidates = starts_by_pid.get(rec.pid, [])
            distinct = {(c.process.lower(), c.timestamp) for c in candidates}
            if len(distinct) == 1:
                anchor = candidates[0]
        if anchor is None:
            continue
        rec.timestamp = anchor.timestamp
        rec.timestamp_quality = "inferred"
        rec.anchored_to = anchor.event_id
        rec.detail = (
            f"{rec.detail} | timestamp inferred from process start "
            f"(event {anchor.event_id})"
        ).strip(" |")
        anchored += 1
    return anchored


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

_PID_IN_TEXT = re.compile(r"\bPID[= ]?(\d+)\b", re.IGNORECASE)
# Timestamp types that describe the same underlying fact across plugins.
_TYPE_GROUPS = {"last_write": "modified"}


def _dedup_key(rec: TimelineRecord) -> tuple:
    """Canonical identity for deduplication.

    The timeliner plugin re-emits facts that dedicated collectors also
    report, often with different description wording and without structured
    fields. Keys therefore prefer entity identity over description:
    process lifecycle by PID, file/registry events by path, everything
    else by event_id. Near-duplicates with different timestamps never
    share a key: no fuzzy merging.
    """
    pid = rec.pid
    if not pid:
        match = _PID_IN_TEXT.search(f"{rec.description} {rec.detail}")
        pid = match.group(1) if match else ""
    if pid and rec.timestamp_type in ("started", "exited", "created"):
        # timeliner reports process creation as "created", psscan/pslist
        # as "started": same lifecycle fact.
        ts_type = "started" if rec.timestamp_type == "created" else rec.timestamp_type
        return ("process", rec.timestamp.isoformat(), ts_type, pid)
    if rec.path:
        ts_type = _TYPE_GROUPS.get(rec.timestamp_type, rec.timestamp_type)
        return ("path", rec.timestamp.isoformat(), ts_type, rec.path.lower())
    return ("event", rec.event_id)


def _richness(rec: TimelineRecord) -> int:
    fields = [
        rec.pid, rec.ppid, rec.process, rec.path, rec.user,
        rec.local_addr, rec.foreign_addr, rec.offset, rec.anchored_to,
    ]
    return sum(1 for f in fields if f) + (1 if rec.raw else 0)


def deduplicate_records(
    records: list[TimelineRecord],
) -> tuple[list[TimelineRecord], int]:
    """Merge duplicate events, keeping corroboration in ``sources``.

    The surviving record is the one with the richest structured fields;
    its ``sources`` list names every plugin that observed the event.
    Returns ``(deduplicated records, number merged away)``.
    """
    by_key: dict[tuple, TimelineRecord] = {}
    order: list[tuple] = []
    merged = 0
    for rec in records:
        key = _dedup_key(rec)
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = rec
            order.append(key)
            continue
        merged += 1
        primary, secondary = (
            (rec, existing) if _richness(rec) > _richness(existing)
            else (existing, rec)
        )
        for source in secondary.sources:
            if source not in primary.sources:
                primary.sources.append(source)
        if len(secondary.detail) > len(primary.detail):
            primary.detail = secondary.detail
        by_key[key] = primary
    return [by_key[key] for key in order], merged


# ---------------------------------------------------------------------------
# Timestamp plausibility
# ---------------------------------------------------------------------------

# Memory images routinely contain timestamps that cannot be real event
# times: zeroed or uninitialised structures, timestomping, clock skew.
# They are flagged, never dropped: the analyst decides.
_PLAUSIBLE_EARLIEST = datetime(1980, 1, 1, tzinfo=timezone.utc)


def flag_timestamp_plausibility(
    records: list[TimelineRecord], now: Optional[datetime] = None
) -> int:
    """Flag implausible native/inferred timestamps in place.

    ``implausible-early`` before 1980, ``implausible-future`` more than a
    day ahead of the analysis time. Untimed context records are skipped:
    their placeholder timestamp means nothing. Returns the flagged count.
    """
    from datetime import timedelta

    horizon = (now or datetime.now(timezone.utc)) + timedelta(days=1)
    flagged = 0
    for rec in records:
        if rec.timestamp_quality == "none":
            continue
        flag = None
        if rec.timestamp < _PLAUSIBLE_EARLIEST:
            flag = "implausible-early"
        elif rec.timestamp > horizon:
            flag = "implausible-future"
        if flag and flag not in rec.flags:
            rec.flags.append(flag)
            flagged += 1
    return flagged


# ---------------------------------------------------------------------------
# Main facade
# ---------------------------------------------------------------------------

def create_timeline(
    image_path: str | Path,
    os_family: str = "windows",
    run_timeliner: bool = True,
    run_mftscan: bool = True,
    run_psscan: bool = True,
    run_cmdline: bool = True,
    run_netscan: bool = True,
    run_userassist: bool = True,
    run_dlllist: bool = False,      # Disabled by default (can be slow)
    run_svcscan: bool = True,
    run_filescan: bool = False,     # Disabled by default (generates many records)
    run_malfind: bool = True,
    run_handles: bool = False,      # Disabled by default (generates many records)
    run_envars: bool = False,       # Disabled by default (generates many records)
    run_linux_pslist: bool = True,
    run_linux_bash: bool = True,
    run_linux_lsof: bool = True,
    run_mac_pslist: bool = True,
    run_mac_bash: bool = True,
    run_mac_lsof: bool = True,
    yara_rules: Optional[str | Path] = None,
    failures: Optional[list[tuple[str, str]]] = None,
    dedup: bool = True,
    stats: Optional[dict] = None,
) -> list[TimelineRecord]:
    """Collect and merge timeline records from all selected plugins.

    Returns records sorted by timestamp (ascending).

    Each plugin phase is isolated: a collector that raises is logged and
    skipped, and the remaining plugins still run, so callers always get the
    partial timeline instead of losing the whole run to one bad plugin.
    When *failures* is a list, ``(phase label, error message)`` pairs are
    appended to it so the caller can report partial success.
    """
    records: list[TimelineRecord] = []
    family = (os_family or "unknown").lower()

    plan: list[tuple[str, Callable[[str | Path], list[TimelineRecord]]]] = []

    if run_timeliner:
        plan.append(("Timeliner", collect_timeliner))

    if family == "windows":
        windows_plan = [
            ("MFT Scanning", run_mftscan, collect_mftscan),
            ("Process Scanning (PsScan)", run_psscan, collect_psscan),
            ("Command Line Extraction", run_cmdline, collect_cmdline),
            ("Network Scanning", run_netscan, collect_netscan),
            ("UserAssist Registry", run_userassist, collect_userassist),
            ("DLL List", run_dlllist, collect_dlllist),
            ("Service Scanning", run_svcscan, collect_svcscan),
            ("File Scanning", run_filescan, collect_filescan),
            ("Malware Detection (Malfind)", run_malfind, collect_malfind),
            ("Handle Scanning", run_handles, collect_handles),
            ("Environment Variables", run_envars, collect_envars),
        ]
        plan.extend((label, collector) for label, enabled, collector in windows_plan if enabled)
    elif family == "linux":
        linux_plan = [
            ("Linux Process Scanning (PsList)", run_linux_pslist, collect_linux_pslist),
            ("Linux Shell History", run_linux_bash, collect_linux_bash),
            ("Linux Open Files", run_linux_lsof, collect_linux_lsof),
        ]
        plan.extend((label, collector) for label, enabled, collector in linux_plan if enabled)
    elif family in {"mac", "macos", "darwin"}:
        mac_plan = [
            ("macOS Process Scanning (PsList)", run_mac_pslist, collect_mac_pslist),
            ("macOS Shell History", run_mac_bash, collect_mac_bash),
            ("macOS Open Files", run_mac_lsof, collect_mac_lsof),
        ]
        plan.extend((label, collector) for label, enabled, collector in mac_plan if enabled)
    else:
        log.warning("Unknown memory image family '%s': running only generic plugins", family)

    if yara_rules is not None:
        plan.append(("YARA Scanning", lambda img: collect_yarascan(img, yara_rules)))

    total_phases = len(plan)
    if total_phases == 0:
        log.warning("No plugins selected for timeline extraction")
        return records

    log.info("=" * 70)
    log.info("Starting comprehensive timeline scan (%d plugins enabled)", total_phases)
    log.info("=" * 70)

    scan_phases: list[str] = []
    phase_stats: list[dict] = []
    for phase, (label, collector) in enumerate(plan, start=1):
        log.info("Phase %d/%d: %s", phase, total_phases, label)
        started = time.monotonic()
        try:
            phase_records = collector(image_path)
        except Exception as exc:  # noqa: BLE001 - isolate plugin failures
            log.error("Phase %s failed, continuing with remaining plugins: %s", label, exc)
            # Some Volatility3 exceptions carry an empty message; the
            # manifest must still say what failed.
            error = str(exc) or type(exc).__name__
            if failures is not None:
                failures.append((label, error))
            scan_phases.append(f"{label}: FAILED ({error})")
            phase_stats.append({
                "label": label, "status": "failed", "records": 0,
                "duration_seconds": round(time.monotonic() - started, 3),
                "error": error,
            })
            continue
        records.extend(phase_records)
        scan_phases.append(f"{label}: {len(phase_records)} records")
        phase_stats.append({
            "label": label, "status": "ok", "records": len(phase_records),
            "duration_seconds": round(time.monotonic() - started, 3),
            "error": None,
        })

    collected = len(records)
    anchored = anchor_untimed_records(records)
    if anchored:
        log.info("Anchored %d untimed records to process start times", anchored)
    merged = 0
    if dedup:
        records, merged = deduplicate_records(records)
        if merged:
            log.info(
                "Deduplication: %d collected, %d duplicates merged, %d final",
                collected, merged, len(records),
            )
    # Untimed records sort last: they are context, not timeline events.
    records.sort(key=lambda r: (r.timestamp_quality == "none", r.timestamp))

    flagged = flag_timestamp_plausibility(records)
    if flagged:
        log.warning(
            "%d records carry implausible timestamps (flagged, kept)", flagged
        )
    if stats is not None:
        stats.update({
            "phases": phase_stats,
            "collected": collected,
            "anchored": anchored,
            "duplicates_merged": merged,
            "flagged_implausible": flagged,
            "final": len(records),
        })
    log.info("=" * 70)
    log.info("Scan Summary:")
    for phase_summary in scan_phases:
        log.info("  - %s", phase_summary)
    log.log(SUCCESS_LEVEL, "Total timeline records: %d", len(records))
    log.info("=" * 70)
    return records

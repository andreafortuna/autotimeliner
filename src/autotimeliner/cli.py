"""
cli.py
~~~~~~
Command-line entry point for AutoTimeliner.

Installed as the ``autotimeliner`` script via pyproject.toml:
    [tool.poetry.scripts]
    autotimeliner = "autotimeliner.cli:main"
"""

from __future__ import annotations

import logging
import sys
import textwrap
from collections import Counter
from datetime import datetime, timezone
from glob import glob
from pathlib import Path
from typing import Optional

from autotimeliner import __version__
from autotimeliner.timeliner import create_timeline
from autotimeliner.exporter import export_csv, export_mactime, parse_timeframe
from autotimeliner.manifest import build_manifest, sha256_file, write_manifest
from autotimeliner.vol3_runner import (
    _read_symbol_state,
    configure_symbols,
    effective_symbols_dir,
    identify_memory_profile,
)

ASCII_LOGO = r"""
                _     _______ _                _ _                 
     /\        | |   |__   __(_)              | (_)                
    /  \  _   _| |_ ___ | |   _ _ __ ___   ___| |_ _ __   ___ _ __ 
   / /\ \| | | | __/ _ \| |  | | '_ ` _ \ / _ \ | | '_ \ / _ \ '__|
  / ____ \ |_| | || (_) | |  | | | | | | |  __/ | | | | |  __/ |   
 /_/    \_\__,_|\__\___/|_|  |_|_| |_| |_|\___|_|_|_| |_|\___|_|                                                                       
                            Memory Timeline Extraction
"""

SUCCESS_LEVEL = 25

_OS_HINT_MAP = {
    "windows": "windows",
    "win": "windows",
    "linux": "linux",
    "mac": "mac",
    "macos": "mac",
    "darwin": "mac",
}


class _MalhuntStyleFormatter(logging.Formatter):
    _RESET = "\033[0m"
    _LEVEL_COLORS = {
        "DEBUG": "\033[37m",
        "INFO": "\033[36m",
        "SUCCESS": "\033[32m",
        "WARNING": "\033[33m",
        "ERROR": "\033[31m",
        "CRITICAL": "\033[1;31m",
    }

    def __init__(self, use_colors: bool) -> None:
        super().__init__("%(levelname)-8s | %(name)s:%(funcName)s:%(lineno)d - %(message)s")
        self.use_colors = use_colors

    def format(self, record: logging.LogRecord) -> str:
        if not self.use_colors:
            return super().format(record)

        level = record.levelname
        color = self._LEVEL_COLORS.get(level, "")
        if color:
            record.levelname = f"{color}{level}{self._RESET}"
        try:
            return super().format(record)
        finally:
            record.levelname = level


def _install_success_level() -> None:
    logging.addLevelName(SUCCESS_LEVEL, "SUCCESS")

    if hasattr(logging.Logger, "success"):
        return

    def _success(self: logging.Logger, message: str, *args: object, **kwargs: object) -> None:
        if self.isEnabledFor(SUCCESS_LEVEL):
            self._log(SUCCESS_LEVEL, message, args, **kwargs)

    logging.Logger.success = _success  # type: ignore[attr-defined]


def _render_banner(version: str) -> str:
    title = f"AUTOTIMELINER v{version} - Timeline Extraction with Volatility3"
    top = "╔" + "═" * (len(title) + 4) + "╗"
    middle = f"║  {title}  ║"
    bottom = "╚" + "═" * (len(title) + 4) + "╝"

    return textwrap.dedent(
        f"""\
        {top}
        {middle}
        {bottom}

        {ASCII_LOGO}
        Extract timelines from memory dumps with Volatility3!

        Andrea Fortuna
        andrea@andreafortuna.org
        https://andreafortuna.org
        """
    )


def _setup_logging(verbose: bool) -> None:
    _install_success_level()
    level = logging.DEBUG if verbose else logging.INFO
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_MalhuntStyleFormatter(use_colors=sys.stderr.isatty()))

    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(level)
    root.addHandler(handler)

    # Volatility may emit YARA availability messages even when YARA-based
    # plugins are not used by AutoTimeliner.
    logging.getLogger("volatility3.plugins.yarascan").setLevel(logging.ERROR)
    if not verbose:
        # Volatility3 automagic chatter drowns the run summary; warnings
        # and errors still surface, -v restores everything.
        logging.getLogger("volatility3").setLevel(logging.WARNING)


def _bold(text: str) -> str:
    return f"\033[1m{text}\033[0m"


def _normalize_os_family(value: Optional[str]) -> str:
    if not value:
        return "unknown"
    return _OS_HINT_MAP.get(value.strip().lower(), "unknown")


def _output_for_image(
    image_path: Path,
    output: Optional[Path],
    multiple: bool,
) -> Optional[Path]:
    """Resolve the output path for one image.

    With a single image, ``-o`` is used as given. With multiple images,
    ``-o`` is treated as a directory (no ``.csv`` suffix) or as a filename
    prefix (``.csv`` suffix), so batch outputs never overwrite each other.
    """
    if output is None or not multiple:
        return output
    if output.suffix.lower() == ".csv":
        return output.parent / f"{output.stem}-{image_path.name}-timeline.csv"
    return output / f"{image_path.name}-timeline.csv"


def _context_path(out_path: Path) -> Path:
    """Context file for untimed records, next to the timeline output."""
    return out_path.with_name(out_path.stem + "-context.csv")


def process_image(
    image_path: Path,
    timeframe: Optional[str],
    output: Optional[Path],
    use_mactime: bool,
    skip_timeliner: bool,
    skip_mftscan: bool,
    skip_psscan: bool,
    skip_cmdline: bool,
    skip_netscan: bool,
    skip_userassist: bool,
    with_dlllist: bool,
    skip_svcscan: bool,
    with_filescan: bool,
    skip_malfind: bool,
    with_handles: bool,
    with_envars: bool,
    os_hint: Optional[str] = None,
    sanitize: bool = True,
    include_untimed: bool = False,
    dedup: bool = True,
    hash_image: bool = False,
    offline: bool = False,
    symbols_dir: Optional[Path] = None,
    yara_rules: Optional[Path] = None,
    yara_forge: bool = False,
) -> int:
    """Process one image. Returns 0 on success, 2 on partial success
    (some plugins failed but output was written), 1 on failure."""
    log = logging.getLogger(__name__)
    if timeframe:
        parse_timeframe(timeframe)  # fail fast, before any collection
    started_at = datetime.now(timezone.utc)
    # Targeted symbol packs: with an OS hint only that family is needed;
    # without one, probing may need any of them.
    _hint_family = {"windows": "windows", "linux": "linux",
                    "macos": "mac", "mac": "mac"}.get(
        _normalize_os_family(os_hint)
    )
    configure_symbols(
        symbols_dir,
        offline=offline,
        families=[_hint_family] if _hint_family else None,
    )
    if offline:
        log.info("Offline mode: no symbol downloads will be attempted")
    out_path = output or image_path.parent / (image_path.name + "-timeline.csv")

    log.info("=" * 70)
    log.info("Processing image: %s", image_path)
    log.info("=" * 70)

    normalized_hint = _normalize_os_family(os_hint)
    if normalized_hint != "unknown":
        log.info("Using --os-hint=%s: skipping automatic OS identification", normalized_hint)
        os_family = normalized_hint
        profile_hint = f"hint:{normalized_hint}"
        probe = "user-hint"
        identification = "os-hint"
    else:
        log.info("Identifying memory dump OS and version...")
        log.info("OS identification may take some time while Volatility automagics initialize")
        profile = identify_memory_profile(image_path)
        os_family = profile.get("os") or "unknown"
        profile_hint = profile.get("profile") or "n/a"
        probe = profile.get("probe_plugin") or "n/a"
        identification = f"probe:{probe}"
    log.info(
        "OS identification result -> os=%s, profile=%s, probe=%s",
        os_family,
        profile_hint,
        probe,
    )
    log.log(
        SUCCESS_LEVEL,
        "Memory OS: %s | profile hint: %s | probe: %s",
        os_family,
        profile_hint,
        probe,
    )

    effective_os_family = _normalize_os_family(os_family)

    effective_skip_mftscan = skip_mftscan
    effective_skip_psscan = skip_psscan
    effective_skip_cmdline = skip_cmdline
    effective_skip_netscan = skip_netscan
    effective_skip_userassist = skip_userassist
    effective_with_dlllist = with_dlllist
    effective_skip_svcscan = skip_svcscan
    effective_with_filescan = with_filescan
    effective_skip_malfind = skip_malfind
    effective_with_handles = with_handles
    effective_with_envars = with_envars

    run_linux_pslist = False
    run_linux_bash = False
    run_linux_lsof = False
    run_mac_pslist = False
    run_mac_bash = False
    run_mac_lsof = False

    if effective_os_family == "windows":
        log.info("Windows image detected: Windows forensic plugin set enabled")
    elif effective_os_family == "linux":
        # Disable Windows-only plugin set and enable Linux-specific collectors.
        effective_skip_mftscan = True
        effective_skip_psscan = True
        effective_skip_cmdline = True
        effective_skip_netscan = True
        effective_skip_userassist = True
        effective_with_dlllist = False
        effective_skip_svcscan = True
        effective_with_filescan = False
        effective_skip_malfind = True
        effective_with_handles = False
        effective_with_envars = False

        run_linux_pslist = True
        run_linux_bash = True
        run_linux_lsof = True
        log.info("Linux image detected: enabling linux.pslist/linux.bash/linux.lsof")
    elif effective_os_family == "mac":
        # Disable Windows-only plugin set and enable macOS-specific collectors.
        effective_skip_mftscan = True
        effective_skip_psscan = True
        effective_skip_cmdline = True
        effective_skip_netscan = True
        effective_skip_userassist = True
        effective_with_dlllist = False
        effective_skip_svcscan = True
        effective_with_filescan = False
        effective_skip_malfind = True
        effective_with_handles = False
        effective_with_envars = False

        run_mac_pslist = True
        run_mac_bash = True
        run_mac_lsof = True
        log.info("macOS image detected: enabling mac.pslist/mac.bash/mac.lsof")
    else:
        # Unknown images fall back to generic timeline extraction.
        effective_skip_mftscan = True
        effective_skip_psscan = True
        effective_skip_cmdline = True
        effective_skip_netscan = True
        effective_skip_userassist = True
        effective_with_dlllist = False
        effective_skip_svcscan = True
        effective_with_filescan = False
        effective_skip_malfind = True
        effective_with_handles = False
        effective_with_envars = False
        log.warning("Unknown image family '%s': running generic plugins only", os_family)

    if effective_os_family != "windows":
        unsupported_requested: list[str] = []
        if with_dlllist:
            unsupported_requested.append("--with-dlllist")
        if with_filescan:
            unsupported_requested.append("--with-filescan")
        if with_handles:
            unsupported_requested.append("--with-handles")
        if with_envars:
            unsupported_requested.append("--with-envars")
        if unsupported_requested:
            log.warning(
                "Ignored Windows-only flags for %s image: %s",
                effective_os_family,
                ", ".join(unsupported_requested),
            )

    planned_plugins: list[str] = []
    if not skip_timeliner:
        planned_plugins.append("timeliner.Timeliner")

    if effective_os_family == "windows":
        if not effective_skip_mftscan:
            planned_plugins.append("windows.mftscan.MFTScan")
        if not effective_skip_psscan:
            planned_plugins.append("windows.psscan.PsScan")
        if not effective_skip_cmdline:
            planned_plugins.append("windows.cmdline.CmdLine")
        if not effective_skip_netscan:
            planned_plugins.append("windows.netscan.NetScan")
        if not effective_skip_userassist:
            planned_plugins.append("windows.registry.userassist.UserAssist")
        if effective_with_dlllist:
            planned_plugins.append("windows.dlllist.DllList")
        if not effective_skip_svcscan:
            planned_plugins.append("windows.svcscan.SvcScan")
        if effective_with_filescan:
            planned_plugins.append("windows.filescan.FileScan")
        if not effective_skip_malfind:
            planned_plugins.append("windows.malfind.Malfind")
        if effective_with_handles:
            planned_plugins.append("windows.handles.Handles")
        if effective_with_envars:
            planned_plugins.append("windows.envars.Envars")
    elif effective_os_family == "linux":
        if run_linux_pslist:
            planned_plugins.append("linux.pslist.PsList")
        if run_linux_bash:
            planned_plugins.append("linux.bash.Bash")
        if run_linux_lsof:
            planned_plugins.append("linux.lsof.Lsof")
    elif effective_os_family == "mac":
        if run_mac_pslist:
            planned_plugins.append("mac.pslist.PsList")
        if run_mac_bash:
            planned_plugins.append("mac.bash.Bash")
        if run_mac_lsof:
            planned_plugins.append("mac.lsof.Lsof")

    if planned_plugins:
        log.info(
            "Plugins scheduled for execution (%d): %s",
            len(planned_plugins),
            ", ".join(planned_plugins),
        )
    else:
        log.warning("No plugins scheduled for execution with current options")

    log.info("Collecting timeline data from Volatility3 plugins...")
    yara_provenance = None
    if yara_forge:
        from autotimeliner.hunt_rules import ensure_yara_forge
        yara_rules, yara_provenance = ensure_yara_forge(offline=offline)
    elif yara_rules is not None:
        from autotimeliner.manifest import sha256_file as _sha
        yara_provenance = {"rules_path": str(yara_rules),
                           "rules_sha256": _sha(Path(yara_rules)),
                           "cache": "user-supplied"}
    failures: list[tuple[str, str]] = []
    stats: dict = {}
    records = create_timeline(
        image_path=image_path,
        os_family=effective_os_family,
        run_timeliner=not skip_timeliner,
        run_mftscan=not effective_skip_mftscan,
        run_psscan=not effective_skip_psscan,
        run_cmdline=not effective_skip_cmdline,
        run_netscan=not effective_skip_netscan,
        run_userassist=not effective_skip_userassist,
        run_dlllist=effective_with_dlllist,
        run_svcscan=not effective_skip_svcscan,
        run_filescan=effective_with_filescan,
        run_malfind=not effective_skip_malfind,
        run_handles=effective_with_handles,
        run_envars=effective_with_envars,
        run_linux_pslist=run_linux_pslist,
        run_linux_bash=run_linux_bash,
        run_linux_lsof=run_linux_lsof,
        run_mac_pslist=run_mac_pslist,
        run_mac_bash=run_mac_bash,
        run_mac_lsof=run_mac_lsof,
        yara_rules=yara_rules,
        failures=failures,
        dedup=dedup,
        stats=stats,
    )

    if failures:
        log.warning(
            "%d plugin phase(s) failed: %s",
            len(failures),
            "; ".join(f"{label} ({error})" for label, error in failures),
        )

    # Untimed records are context, not timeline events: they go to a
    # separate file unless --include-untimed merges them at the end.
    # Anchoring to process start times already happened in create_timeline.
    if include_untimed:
        timeline_records = sorted(
            records,
            key=lambda r: (r.timestamp_quality == "none", r.timestamp),
        )
        context_records = []
    else:
        timeline_records = [r for r in records if r.timestamp_quality != "none"]
        context_records = [r for r in records if r.timestamp_quality == "none"]

    outputs: list[Path] = []
    if context_records:
        context_path = _context_path(out_path)
        export_csv(context_records, context_path, sanitize=sanitize)
        outputs.append(context_path)
        log.log(
            SUCCESS_LEVEL,
            "%d untimed context records saved to: %s",
            len(context_records),
            context_path,
        )

    if not timeline_records:
        # Still write a header-only output so "ran and found nothing" is
        # distinguishable from "never ran".
        log.warning(
            "No timeline records collected - verify Volatility support/symbols for this %s memory image. "
            "Writing header-only output to %s",
            effective_os_family,
            out_path,
        )
        if use_mactime:
            export_mactime(timeline_records, out_path, timeframe, sanitize=sanitize)
        else:
            export_csv(timeline_records, out_path, timeframe, sanitize=sanitize)
        outputs.append(out_path)
        status = 1 if failures and not context_records else 2 if failures else 0
    else:
        log.log(
            SUCCESS_LEVEL,
            "%d timeline records collected (%d untimed context). Writing output...",
            len(timeline_records),
            len(context_records),
        )
        if use_mactime:
            log.info("Legacy mode enabled: using external mactime binary")
            result = export_mactime(timeline_records, out_path, timeframe, sanitize=sanitize)
        else:
            result = export_csv(timeline_records, out_path, timeframe, sanitize=sanitize)
        outputs.append(result)
        log.log(SUCCESS_LEVEL, "Timeline saved to: %s", result)
        status = 2 if failures else 0

    # End-of-run summary and provenance manifest.
    if timeline_records:
        timed = [r for r in timeline_records if r.timestamp_quality != "none"]
        top_sources = ", ".join(
            f"{name}={count}"
            for name, count in Counter(r.source for r in timeline_records).most_common(5)
        )
        time_range = (
            f"{min(r.timestamp for r in timed).isoformat()} .. "
            f"{max(r.timestamp for r in timed).isoformat()}"
            if timed else "n/a"
        )
        log.info(
            "Run summary: %d timeline records, %d context, range %s, top sources: %s",
            len(timeline_records), len(context_records), time_range, top_sources,
        )
    image_sha256 = sha256_file(image_path) if hash_image else None
    manifest = build_manifest(
        image_path=image_path,
        started_at=started_at,
        finished_at=datetime.now(timezone.utc),
        os_family=effective_os_family,
        profile_hint=profile_hint,
        identification=identification,
        planned_plugins=planned_plugins,
        stats=stats,
        failures=failures,
        timeframe=timeframe,
        timeline_records=len(timeline_records),
        context_records=len(context_records),
        outputs=outputs,
        status=status,
        image_sha256=image_sha256,
        symbols_dir=effective_symbols_dir(),
        symbols_state=_read_symbol_state(effective_symbols_dir()),
        yara=yara_provenance,
    )
    manifest_file = write_manifest(manifest, out_path)
    log.log(SUCCESS_LEVEL, "Run manifest saved to: %s", manifest_file)
    return status


def _analyze_main(argv: list[str]) -> int:
    """Post-extraction analysis: scoring, context pack, optional AI."""
    import argparse
    import json as _json

    from autotimeliner.ai import DEFAULT_ENDPOINT, AIError, ai_query_filters, ai_summary
    from autotimeliner.analysis import (
        annotate, apply_filters, context_pack, load_timeline,
        render_context_markdown,
    )

    parser = argparse.ArgumentParser(
        prog="autotimeliner analyze",
        description="Analyse an existing timeline CSV. Deterministic by "
                    "default; AI is opt-in, local-first and cited.")
    parser.add_argument("timeline", help="Timeline CSV from a previous run")
    parser.add_argument("--top", type=int, default=20,
                        help="Show the N highest-scored events (default 20)")
    parser.add_argument("--context-pack", metavar="PATH",
                        help="Write an AI context pack (.json or .md) and exit")
    parser.add_argument("--max-events", type=int, default=200,
                        help="Cap on events in the context pack / AI prompt")
    parser.add_argument("--no-redact", action="store_true",
                        help="Do not mask obvious secrets in exported strings")
    parser.add_argument("--ai-summary", action="store_true",
                        help="Cited incident narrative from a local model")
    parser.add_argument("--ai-query", metavar="QUESTION",
                        help="Natural-language question, translated to "
                             "deterministic filters and executed locally")
    parser.add_argument("--ai-endpoint", default=DEFAULT_ENDPOINT,
                        help="OpenAI-compatible endpoint "
                             f"(default {DEFAULT_ENDPOINT}, local Ollama)")
    parser.add_argument("--ai-model", default="llama3.1",
                        help="Model name at the endpoint (default llama3.1)")
    parser.add_argument("--ai-dry-run", action="store_true",
                        help="Show what would be sent, send nothing")
    args = parser.parse_args(argv)

    events = load_timeline(args.timeline)
    if args.context_pack:
        pack = context_pack(events, max_events=args.max_events,
                            redact_secrets=not args.no_redact,
                            source_name=args.timeline)
        out = Path(args.context_pack)
        out.write_text(render_context_markdown(pack)
                       if out.suffix == ".md" else _json.dumps(pack, indent=2),
                       encoding="utf-8")
        print(f"Context pack: {pack['selected_events']} of "
              f"{pack['total_events']} events -> {out} "
              f"(sha256 {pack['pack_sha256'][:16]}...)")
        return 0
    try:
        if args.ai_summary:
            result = ai_summary(events, model=args.ai_model,
                                endpoint=args.ai_endpoint,
                                max_events=args.max_events,
                                dry_run=args.ai_dry_run)
            print(_json.dumps(result, indent=2))
            return 0
        if args.ai_query:
            spec = ai_query_filters(args.ai_query, model=args.ai_model,
                                    endpoint=args.ai_endpoint)
            print(f"Filters: {_json.dumps(spec)}")
            for event in apply_filters(events, spec):
                print(f"{event['timestamp']} [{event['source']}] "
                      f"score={event['interest_score']} {event['description']}")
            return 0
    except AIError as exc:
        print(f"AI error: {exc}", file=sys.stderr)
        return 1
    ranked = sorted(annotate(events), key=lambda e: -e["interest_score"])
    for event in ranked[: args.top]:
        reasons = "; ".join(event["interest_reasons"]) or "no rule matched"
        print(f"{event['interest_score']:>4}  {event['timestamp']} "
              f"[{event['source']}] {event['description']}  ({reasons})")
    return 0


def _hunt_main(argv: list[str]) -> int:
    """Focused hunting: YARA, malfind, netscan findings with scores."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="autotimeliner hunt",
        description="Hunt malware signals in a memory image without "
                    "building the full timeline. Findings are canonical "
                    "events with deterministic scores and reasons.")
    parser.add_argument("image", help="Memory image to hunt in")
    parser.add_argument("-o", "--output", type=Path, default=None,
                        help="Findings JSONL (default: <image>-hunt.jsonl)")
    parser.add_argument("--os-hint", default="windows",
                        choices=["windows", "linux", "macos"],
                        help="OS family (default windows)")
    parser.add_argument("--yara-rules", type=Path, default=None, metavar="PATH")
    parser.add_argument("--yara-forge", action="store_true",
                        help="Use cached/fetched Yara-Forge rules")
    parser.add_argument("--offline", action="store_true",
                        help="Never download rules or symbols")
    parser.add_argument("--dump-suspicious", type=Path, default=None,
                        metavar="DIR",
                        help="Dump memory+handles of processes at/above "
                             "--dump-threshold into DIR (never default)")
    parser.add_argument("--dump-threshold", type=int, default=50,
                        help="Score threshold for dumping (default 50)")
    parser.add_argument("--min-score", type=int, default=1,
                        help="Drop findings below this score (default 1)")
    args = parser.parse_args(argv)
    _setup_logging(False)
    image = Path(args.image)
    output = args.output or image.parent / (image.name + "-hunt.jsonl")
    rules, provenance = args.yara_rules, None
    if args.yara_forge:
        from autotimeliner.hunt_rules import ensure_yara_forge
        rules, provenance = ensure_yara_forge(offline=args.offline)
    elif rules is not None:
        from autotimeliner.manifest import sha256_file
        provenance = {"rules_path": str(rules),
                      "rules_sha256": sha256_file(rules),
                      "cache": "user-supplied"}
    from autotimeliner.hunt import run_hunt
    return run_hunt(image, output, os_family=args.os_hint,
                    yara_rules=rules, yara_provenance=provenance,
                    min_score=args.min_score,
                    dump_dir=args.dump_suspicious,
                    dump_threshold=args.dump_threshold)


def main() -> None:
    import argparse

    if len(sys.argv) > 1 and sys.argv[1] == "hunt":
        sys.exit(_hunt_main(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "analyze":
        sys.exit(_analyze_main(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "mcp":
        from autotimeliner.mcp_server import serve
        if len(sys.argv) != 3:
            print("usage: autotimeliner mcp TIMELINE.csv", file=sys.stderr)
            sys.exit(2)
        serve(sys.argv[2])
        return

    print(_render_banner(__version__))

    parser = argparse.ArgumentParser(
        prog="autotimeliner",
        description="Automagically extract forensic timeline from volatile memory dumps (Volatility3).",
        epilog=(
            "Exit codes: 0 = success, 2 = partial success (some plugins or "
            "images failed but output was written), 1 = failure (no output). "
            "With multiple images, -o is treated as an output directory, or "
            "as a filename prefix when it ends in .csv."
        ),
    )
    parser.add_argument(
        "-f", "--imagefile",
        required=True,
        help="Memory dump file or glob pattern (e.g. '*.raw')",
        metavar="IMAGEFILE",
    )
    parser.add_argument(
        "-t", "--timeframe",
        required=False,
        default=None,
        help="Filter output to START..END; each bound is a date "
             "(YYYY-MM-DD, whole UTC day) or an ISO 8601 datetime with "
             "optional offset, e.g. 2023-06-01T08:00:00+02:00..2023-06-01T18:00:00+02:00",
        metavar="TIMEFRAME",
    )
    parser.add_argument(
        "-o", "--output",
        required=False,
        default=None,
        help="Output CSV path (default: <imagefile>-timeline.csv)",
        metavar="OUTPUT",
    )
    parser.add_argument(
        "-p", "--customprofile",
        required=False,
        default=None,
        help="[DEPRECATED] Volatility2 profiles are not used in Volatility3. "
             "OS detection is automatic. This flag is ignored.",
        metavar="PROFILE",
    )
    parser.add_argument(
        "--os-hint",
        required=False,
        default=None,
        choices=["windows", "linux", "mac", "macos", "darwin", "win"],
        help="Optional OS hint to skip auto-identification and speed up startup",
        metavar="OS",
    )
    parser.add_argument(
        "--skip-timeliner",
        action="store_true",
        help="Skip the timeliner plugin",
    )
    parser.add_argument(
        "--skip-mftscan",
        action="store_true",
        help="Skip the mftscan (mftparser) plugin",
    )
    parser.add_argument(
        "--skip-psscan",
        action="store_true",
        help="Skip the psscan plugin (process scanning)",
    )
    parser.add_argument(
        "--skip-cmdline",
        action="store_true",
        help="Skip the cmdline plugin (command line arguments)",
    )
    parser.add_argument(
        "--skip-netscan",
        action="store_true",
        help="Skip the netscan plugin (network connections)",
    )
    parser.add_argument(
        "--skip-userassist",
        action="store_true",
        help="Skip the userassist plugin (program execution evidence)",
    )
    parser.add_argument(
        "--with-dlllist",
        action="store_true",
        help="Enable dlllist plugin (DLL analysis - can be slow)",
    )
    parser.add_argument(
        "--skip-svcscan",
        action="store_true",
        help="Skip the svcscan plugin (Windows services)",
    )
    parser.add_argument(
        "--with-filescan",
        action="store_true",
        help="Enable filescan plugin (open files - generates many records)",
    )
    parser.add_argument(
        "--skip-malfind",
        action="store_true",
        help="Skip the malfind plugin (malware/injection detection)",
    )
    parser.add_argument(
        "--yara-rules",
        type=Path,
        default=None,
        metavar="PATH",
        help="YARA rules file: run the yarascan phase, hits become "
             "timeline events anchored to the owning process",
    )
    parser.add_argument(
        "--yara-forge",
        action="store_true",
        help="Fetch/cache the Yara-Forge full ruleset for the yarascan "
             "phase (opt-in download, provenance in the manifest; "
             "--offline uses cache only)",
    )
    parser.add_argument(
        "--with-handles",
        action="store_true",
        help="Enable handles plugin (open handles - generates many records)",
    )
    parser.add_argument(
        "--with-envars",
        action="store_true",
        help="Enable envars plugin (environment variables)",
    )
    parser.add_argument(
        "--use-mactime",
        action="store_true",
        help="Legacy mode: use the external mactime binary (requires SleuthKit)",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Never download symbol packs; fail with instructions if the "
             "needed pack is not already installed (air-gapped stations)",
    )
    parser.add_argument(
        "--symbols-dir",
        type=Path,
        default=None,
        metavar="DIR",
        help="Directory holding Volatility3 symbol packs "
             "(default: ~/.cache/autotimeliner/volatility3/symbols)",
    )
    parser.add_argument(
        "--hash",
        action="store_true",
        help="Compute the SHA-256 of the memory image and record it in the "
             "run manifest (reads the whole image; off by default)",
    )
    parser.add_argument(
        "--no-dedup",
        action="store_true",
        help="Keep duplicate events reported by multiple plugins instead of "
             "merging them into one record with all sources listed",
    )
    parser.add_argument(
        "--include-untimed",
        action="store_true",
        help="Merge untimed context records into the timeline (sorted last) "
             "instead of writing them to a separate -context.csv file",
    )
    parser.add_argument(
        "--no-sanitize",
        action="store_true",
        help="Disable CSV injection sanitization. WARNING: evidence strings "
             "starting with =, +, - or @ will be written byte-exact and could "
             "execute as spreadsheet formulas. Use only for pipelines that "
             "need exact values.",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose/debug output",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"autotimeliner {__version__}",
    )

    args = parser.parse_args()
    _setup_logging(args.verbose)

    if args.customprofile:
        logging.getLogger(__name__).warning(
            "--customprofile is a Volatility2 concept and is ignored in this version. "
            "Volatility3 identifies the memory profile/OS via automagic and symbol tables."
        )

    image_files = glob(args.imagefile)
    if not image_files:
        logging.getLogger(__name__).error("No files matched: %s", args.imagefile)
        sys.exit(1)

    output = Path(args.output) if args.output else None
    sorted_images = sorted(image_files)
    multiple = len(sorted_images) > 1

    outcomes: list[tuple[str, int]] = []
    for image_file in sorted_images:
        try:
            status = process_image(
                image_path=Path(image_file),
                timeframe=args.timeframe,
                output=_output_for_image(Path(image_file), output, multiple),
                use_mactime=args.use_mactime,
                skip_timeliner=args.skip_timeliner,
                skip_mftscan=args.skip_mftscan,
                skip_psscan=args.skip_psscan,
                skip_cmdline=args.skip_cmdline,
                skip_netscan=args.skip_netscan,
                skip_userassist=args.skip_userassist,
                with_dlllist=args.with_dlllist,
                skip_svcscan=args.skip_svcscan,
                with_filescan=args.with_filescan,
                skip_malfind=args.skip_malfind,
                with_handles=args.with_handles,
                with_envars=args.with_envars,
                os_hint=args.os_hint,
                sanitize=not args.no_sanitize,
                include_untimed=args.include_untimed,
                dedup=not args.no_dedup,
                hash_image=args.hash,
                offline=args.offline,
                symbols_dir=args.symbols_dir,
                yara_rules=args.yara_rules,
                yara_forge=args.yara_forge,
            )
        except Exception as exc:  # noqa: BLE001
            # One bad image must not stop the batch.
            logging.getLogger(__name__).error("Failed to process %s: %s", image_file, exc, exc_info=args.verbose)
            status = 1
        outcomes.append((image_file, status))

    if multiple:
        summary = ", ".join(
            f"{Path(name).name}: {'ok' if code == 0 else 'partial' if code == 2 else 'failed'}"
            for name, code in outcomes
        )
        logging.getLogger(__name__).info("Batch summary (%d images): %s", len(outcomes), summary)

    codes = [code for _, code in outcomes]
    if all(code == 0 for code in codes):
        return
    if all(code == 1 for code in codes):
        sys.exit(1)
    sys.exit(2)


if __name__ == "__main__":
    main()

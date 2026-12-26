"""Yara-Forge rule acquisition with provenance (issue #39).

Opt-in only (--yara-forge). The ruleset is fetched once, cached, and
every fact about it (source, hashes, rule count, fetch time, cache
age) is returned for the run manifest. --offline never fetches.
"""
from __future__ import annotations

import hashlib
import io
import json
import logging
import re
import time
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger(__name__)

YARA_FORGE_URL = (
    "https://github.com/YARAHQ/yara-forge/releases/latest/"
    "download/yara-forge-rules-full.zip"
)
CACHE_TTL_SECONDS = 7 * 24 * 3600
DEFAULT_CACHE_DIR = Path.home() / ".cache" / "autotimeliner" / "yara-forge"


class RulesUnavailable(RuntimeError):
    pass


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _count_rules(text: str) -> int:
    return len(re.findall(r"(?m)^\s*(?:private\s+|global\s+)*rule\s+\w+", text))


def ensure_yara_forge(
    cache_dir: Path | None = None,
    offline: bool = False,
    url: str = YARA_FORGE_URL,
    ttl_seconds: int = CACHE_TTL_SECONDS,
) -> tuple[Path, dict]:
    """Return (rules_path, provenance). Fetch only when needed/allowed."""
    cache = Path(cache_dir) if cache_dir else DEFAULT_CACHE_DIR
    rules_path = cache / "yara-rules-full.yar"
    meta_path = cache / "provenance.json"
    meta: dict = {}
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            meta = {}
    fresh = (
        rules_path.is_file()
        and meta.get("fetched_at_epoch", 0) + ttl_seconds > time.time()
    )
    if fresh:
        return rules_path, {**meta, "cache": "fresh"}
    if offline:
        if rules_path.is_file():
            return rules_path, {**meta, "cache": "stale-offline"}
        raise RulesUnavailable(
            "Offline mode and no cached Yara-Forge rules. Prepare them on a "
            "connected station with --yara-forge once, copy "
            f"{cache} across, or pass --yara-rules PATH."
        )
    log.info("Fetching Yara-Forge rules from %s", url)
    with urllib.request.urlopen(url, timeout=120) as resp:  # noqa: S310 opt-in
        payload = resp.read()
    with zipfile.ZipFile(io.BytesIO(payload)) as zf:
        member = next(
            (n for n in zf.namelist() if n.endswith("yara-rules-full.yar")), None
        )
        if member is None:
            raise RulesUnavailable("Yara-Forge archive has no yara-rules-full.yar")
        rules_bytes = zf.read(member)
    cache.mkdir(parents=True, exist_ok=True)
    rules_path.write_bytes(rules_bytes)
    meta = {
        "source_url": url,
        "archive_sha256": _sha256(payload),
        "rules_sha256": _sha256(rules_bytes),
        "rules_path": str(rules_path),
        "rule_count": _count_rules(rules_bytes.decode("utf-8", "replace")),
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "fetched_at_epoch": time.time(),
    }
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return rules_path, {**meta, "cache": "fetched"}

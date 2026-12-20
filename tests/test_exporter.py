"""
tests/test_exporter.py
~~~~~~~~~~~~~~~~~~~~~~~
Unit tests for autotimeliner.exporter — pure-Python CSV export and
timeframe filtering (no Volatility3 or mactime required).
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
from pathlib import Path

import pytest

from autotimeliner.exporter import (
    parse_timeframe,
    export_csv,
    sanitize_csv_cell,
    CSV_COLUMNS,
)
from autotimeliner.timeliner import TimelineRecord


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_record(ts: str, source: str = "test", desc: str = "event") -> TimelineRecord:
    return TimelineRecord(
        timestamp=datetime.fromisoformat(ts).replace(tzinfo=timezone.utc),
        source=source,
        description=desc,
    )


# ---------------------------------------------------------------------------
# parse_timeframe
# ---------------------------------------------------------------------------

class TestParseTimeframe:
    def test_valid_range(self):
        start, end = parse_timeframe("2023-01-01..2023-12-31")
        assert start.year == 2023 and start.month == 1 and start.day == 1
        assert end.year == 2023 and end.month == 12 and end.day == 31
        assert end.hour == 23 and end.minute == 59

    def test_same_day(self):
        start, end = parse_timeframe("2023-06-15..2023-06-15")
        assert start.date() == end.date()

    def test_invalid_format_raises(self):
        with pytest.raises(ValueError, match="Invalid timeframe"):
            parse_timeframe("2023-01-01 2023-12-31")

    def test_reversed_range_raises(self):
        with pytest.raises(ValueError, match="end date must be"):
            parse_timeframe("2023-12-31..2023-01-01")


# ---------------------------------------------------------------------------
# export_csv
# ---------------------------------------------------------------------------

class TestExportCsv:
    def test_writes_header_and_rows(self, tmp_path: Path):
        records = [
            _make_record("2023-06-01T10:00:00", desc="alpha"),
            _make_record("2023-06-02T10:00:00", desc="beta"),
        ]
        out = tmp_path / "out.csv"
        result = export_csv(records, out)
        assert result == out
        rows = list(csv.reader(out.open()))
        assert rows[0] == CSV_COLUMNS
        assert len(rows) == 3  # header + 2 records

    def test_timeframe_filter_includes(self, tmp_path: Path):
        records = [
            _make_record("2023-01-15T00:00:00", desc="inside"),
            _make_record("2023-03-01T00:00:00", desc="outside"),
        ]
        out = tmp_path / "out.csv"
        export_csv(records, out, timeframe="2023-01-01..2023-01-31")
        rows = list(csv.reader(out.open()))
        descs = [r[2] for r in rows[1:]]
        assert "inside" in descs
        assert "outside" not in descs

    def test_empty_records_writes_header_only(self, tmp_path: Path):
        out = tmp_path / "out.csv"
        export_csv([], out)
        rows = list(csv.reader(out.open()))
        assert rows[0] == CSV_COLUMNS
        assert len(rows) == 1

    def test_output_path_returned(self, tmp_path: Path):
        out = tmp_path / "subdir" / "timeline.csv"
        result = export_csv([], out)
        assert result.exists()


# ---------------------------------------------------------------------------
# CSV injection sanitization (issue #22)
# ---------------------------------------------------------------------------

class TestSanitizeCsvCell:
    @pytest.mark.parametrize("payload", [
        "=2+2",
        "+2+2",
        "-2+2",
        "@SUM(A1:A10)",
        "\t=2+2",
        "\r=2+2",
        "  =2+2",
        " =cmd|' /C calc'!A0",
    ])
    def test_formula_payloads_are_neutralised(self, payload):
        assert sanitize_csv_cell(payload) == "'" + payload

    @pytest.mark.parametrize("value", [
        r"C:\Windows\System32\cmd.exe",
        "powershell.exe -enc AAAA",
        "Process Created: svchost.exe",
        "user=victim | Last Write Time",
        "",
        "a=b",
    ])
    def test_normal_values_unchanged(self, value):
        assert sanitize_csv_cell(value) == value

    def test_non_strings_unchanged(self):
        assert sanitize_csv_cell(0) == 0
        assert sanitize_csv_cell(368640) == 368640

    def test_export_csv_sanitizes_by_default(self, tmp_path: Path):
        records = [_make_record("2023-06-01T10:00:00", desc="=2+2")]
        out = tmp_path / "out.csv"
        export_csv(records, out)
        rows = list(csv.reader(out.open()))
        assert rows[1][2] == "'=2+2"

    def test_export_csv_no_sanitize_keeps_exact_value(self, tmp_path: Path):
        records = [_make_record("2023-06-01T10:00:00", desc="=2+2")]
        out = tmp_path / "out.csv"
        export_csv(records, out, sanitize=False)
        rows = list(csv.reader(out.open()))
        assert rows[1][2] == "=2+2"


class TestCanonicalColumns:
    def test_new_columns_appended_after_original(self, tmp_path: Path):
        rec = _make_record("2023-06-01T10:00:00", source="psscan", desc="x")
        rec.pid = "1234"
        rec.process = "cmd.exe"
        rec.timestamp_type = "started"
        out = tmp_path / "out.csv"
        export_csv([rec], out)
        rows = list(csv.DictReader(out.open()))
        assert rows[0]["Event ID"] == rec.event_id
        assert rows[0]["Timestamp Type"] == "started"
        assert rows[0]["Timestamp Quality"] == "native"
        assert rows[0]["Sources"] == "psscan"
        assert rows[0]["PID"] == "1234"
        assert rows[0]["Process"] == "cmd.exe"
        # Original columns keep their positions for positional parsers.
        header = list(csv.reader(out.open()))[0]
        assert header[:9] == [
            "Timestamp (UTC)", "Source", "Description", "Detail",
            "Inode", "UID", "GID", "Size", "Mode",
        ]

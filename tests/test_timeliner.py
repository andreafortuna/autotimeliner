"""
tests/test_timeliner.py
~~~~~~~~~~~~~~~~~~~~~~~
Plugin failure isolation in create_timeline (issue #19): one collector
raising must not lose the records collected by the others.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from autotimeliner import timeliner
from autotimeliner.timeliner import TimelineRecord, create_timeline


def _record(desc: str) -> TimelineRecord:
    return TimelineRecord(
        timestamp=datetime(2023, 6, 1, 10, 0, 0, tzinfo=timezone.utc),
        source="test",
        description=desc,
    )


def _windows_kwargs(**overrides):
    kwargs = dict(
        image_path=Path("/tmp/sample.raw"),
        os_family="windows",
        run_timeliner=True,
        run_mftscan=True,
        run_shellbags=False,
        run_psscan=False,
        run_cmdline=False,
        run_netscan=False,
        run_userassist=False,
        run_dlllist=False,
        run_svcscan=False,
        run_filescan=False,
        run_malfind=False,
        run_handles=False,
        run_envars=False,
        run_linux_pslist=False,
        run_linux_bash=False,
        run_linux_lsof=False,
        run_mac_pslist=False,
        run_mac_bash=False,
        run_mac_lsof=False,
    )
    kwargs.update(overrides)
    return kwargs


class TestFailureIsolation:
    def test_failing_collector_does_not_lose_other_records(self, monkeypatch):
        def boom(_path):
            raise RuntimeError("symbol table missing")

        monkeypatch.setattr(timeliner, "collect_timeliner", boom)
        monkeypatch.setattr(
            timeliner, "collect_mftscan", lambda _path: [_record("kept")]
        )

        failures: list[tuple[str, str]] = []
        records = create_timeline(**_windows_kwargs(failures=failures))

        assert [r.description for r in records] == ["kept"]
        assert len(failures) == 1
        assert failures[0][0] == "Timeliner"
        assert "symbol table missing" in failures[0][1]

    def test_all_collectors_failing_returns_empty(self, monkeypatch):
        def boom(_path):
            raise ValueError("corrupt image")

        monkeypatch.setattr(timeliner, "collect_timeliner", boom)
        monkeypatch.setattr(timeliner, "collect_mftscan", boom)

        failures: list[tuple[str, str]] = []
        records = create_timeline(**_windows_kwargs(failures=failures))

        assert records == []
        assert len(failures) == 2

    def test_no_failures_list_still_isolates(self, monkeypatch):
        def boom(_path):
            raise RuntimeError("boom")

        monkeypatch.setattr(timeliner, "collect_timeliner", boom)
        monkeypatch.setattr(
            timeliner, "collect_mftscan", lambda _path: [_record("kept")]
        )

        records = create_timeline(**_windows_kwargs())
        assert [r.description for r in records] == ["kept"]

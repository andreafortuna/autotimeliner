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


# ---------------------------------------------------------------------------
# Canonical event model (issue #15)
# ---------------------------------------------------------------------------

def _mock_plugin(monkeypatch, rows):
    monkeypatch.setattr(timeliner, "get_plugin_class", lambda name: object)
    monkeypatch.setattr(
        timeliner, "run_plugin",
        lambda image_path, plugin_class, progress_callback=None: rows,
    )


TS = datetime(2023, 6, 1, 10, 0, 0, tzinfo=timezone.utc)


class TestEventModel:
    def test_event_id_deterministic(self):
        a = TimelineRecord(timestamp=TS, source="psscan", description="x", pid="4")
        b = TimelineRecord(timestamp=TS, source="psscan", description="x", pid="4")
        assert a.event_id == b.event_id
        assert len(a.event_id) == 32

    def test_event_id_ignores_source_for_corroboration(self):
        a = TimelineRecord(
            timestamp=TS, source="timeliner/pslist",
            description="Process Created: cmd.exe", pid="4",
            timestamp_type="started",
        )
        b = TimelineRecord(
            timestamp=TS, source="psscan",
            description="Process Created: cmd.exe", pid="4",
            timestamp_type="started",
        )
        assert a.event_id == b.event_id

    def test_event_id_changes_with_timestamp_and_entity(self):
        a = TimelineRecord(timestamp=TS, source="psscan", description="x", pid="4")
        later = TimelineRecord(
            timestamp=datetime(2023, 6, 1, 11, 0, 0, tzinfo=timezone.utc),
            source="psscan", description="x", pid="4",
        )
        other_pid = TimelineRecord(timestamp=TS, source="psscan", description="x", pid="8")
        assert a.event_id != later.event_id
        assert a.event_id != other_pid.event_id

    def test_sources_defaults_to_source(self):
        rec = TimelineRecord(timestamp=TS, source="mftscan", description="x")
        assert rec.sources == ["mftscan"]
        assert rec.timestamp_quality == "native"
        assert rec.timestamp_type == "unknown"


class TestCollectorStructuredFields:
    def test_psscan(self, monkeypatch):
        _mock_plugin(monkeypatch, [{
            "PID": 1234, "PPID": 500, "ImageFileName": "cmd.exe",
            "Offset": "0xabc", "CreateTime": TS, "ExitTime": None,
        }])
        (rec,) = timeliner.collect_psscan("/tmp/x.raw")
        assert (rec.pid, rec.ppid, rec.process, rec.offset) == ("1234", "500", "cmd.exe", "0xabc")
        assert rec.timestamp_type == "started"
        assert rec.timestamp_quality == "native"
        assert rec.raw["ImageFileName"] == "cmd.exe"

    def test_mftscan_timestamp_types(self, monkeypatch):
        _mock_plugin(monkeypatch, [{
            "Filename": r"\Windows\cmd.exe", "Inode": 42, "Size": 100,
            "Type": "FILE", "Created Date": TS, "Modified Date": TS,
            "Accessed Date": None, "Changed Date": None,
        }])
        records = timeliner.collect_mftscan("/tmp/x.raw")
        assert [r.timestamp_type for r in records] == ["created", "modified"]
        assert all(r.path == r"\Windows\cmd.exe" for r in records)
        assert records[0].event_id != records[1].event_id

    def test_shellbags_user_and_path(self, monkeypatch):
        _mock_plugin(monkeypatch, [{
            "Path": r"C:\Users\victim\Desktop", "User": "victim",
            "Last Write Time": TS, "Last Accessed": None, "Modified Date": None,
        }])
        (rec,) = timeliner.collect_shellbags("/tmp/x.raw")
        assert rec.user == "victim"
        assert rec.path == r"C:\Users\victim\Desktop"
        assert rec.timestamp_type == "last_write"

    def test_cmdline_is_untimed(self, monkeypatch):
        _mock_plugin(monkeypatch, [{
            "PID": 99, "Process": "powershell.exe", "Args": "-enc AAAA",
        }])
        (rec,) = timeliner.collect_cmdline("/tmp/x.raw")
        assert rec.timestamp_quality == "none"
        assert rec.pid == "99"
        assert rec.process == "powershell.exe"

    def test_netscan_endpoints(self, monkeypatch):
        _mock_plugin(monkeypatch, [{
            "Proto": "TCPv4", "LocalAddr": "192.168.1.10", "LocalPort": 50000,
            "ForeignAddr": "203.0.113.5", "ForeignPort": 443,
            "State": "ESTABLISHED", "PID": 99, "Owner": "powershell.exe",
            "Created": TS,
        }])
        (rec,) = timeliner.collect_netscan("/tmp/x.raw")
        assert rec.local_addr == "192.168.1.10:50000"
        assert rec.foreign_addr == "203.0.113.5:443"
        assert rec.timestamp_type == "connected"
        assert rec.process == "powershell.exe"

    def test_malfind_is_untimed_with_offset(self, monkeypatch):
        _mock_plugin(monkeypatch, [{
            "PID": 2468, "Process": "svchost.exe", "Start VPN": "0x1000",
            "End VPN": "0x2000", "Protection": "PAGE_EXECUTE_READWRITE",
            "Tag": "VadS",
        }])
        (rec,) = timeliner.collect_malfind("/tmp/x.raw")
        assert rec.timestamp_quality == "none"
        assert rec.offset == "0x1000"
        assert rec.pid == "2468"

    def test_linux_bash_without_time_is_untimed(self, monkeypatch):
        _mock_plugin(monkeypatch, [{
            "PID": 100, "Task": "bash", "Command": "id",
        }])
        (rec,) = timeliner.collect_linux_bash("/tmp/x.mem")
        assert rec.timestamp_quality == "none"
        assert rec.process == "bash"

    def test_linux_bash_with_time_is_native(self, monkeypatch):
        _mock_plugin(monkeypatch, [{
            "PID": 100, "Task": "bash", "Command": "id", "Command Time": TS,
        }])
        (rec,) = timeliner.collect_linux_bash("/tmp/x.mem")
        assert rec.timestamp_quality == "native"
        assert rec.timestamp_type == "executed"

    def test_mac_pslist(self, monkeypatch):
        _mock_plugin(monkeypatch, [{
            "PID": 7, "PPID": 1, "COMM": "launchd",
            "Start Time": TS, "Exit Time": None,
        }])
        (rec,) = timeliner.collect_mac_pslist("/tmp/x.mem")
        assert rec.process == "launchd"
        assert rec.timestamp_type == "started"

    def test_timeliner_plugin_timestamp_types(self, monkeypatch):
        _mock_plugin(monkeypatch, [{
            "Plugin": "pslist", "Description": "cmd.exe",
            "Created Date": TS, "Modified Date": None,
            "Accessed Date": None, "Changed Date": None,
        }])
        (rec,) = timeliner.collect_timeliner("/tmp/x.raw")
        assert rec.source == "timeliner/pslist"
        assert rec.timestamp_type == "created"


# ---------------------------------------------------------------------------
# Anchoring untimed records (issue #16)
# ---------------------------------------------------------------------------

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _start(pid="99", process="powershell.exe", ts=TS):
    return TimelineRecord(
        timestamp=ts, source="psscan",
        description=f"Process Created: {process}",
        timestamp_type="started", pid=pid, process=process,
    )


def _untimed(pid="99", process="powershell.exe", source="cmdline"):
    return TimelineRecord(
        timestamp=EPOCH, source=source, description="Command Line",
        timestamp_quality="none", pid=pid, process=process,
    )


class TestAnchoring:
    def test_anchors_to_process_start(self):
        start, cmd = _start(), _untimed()
        assert timeliner.anchor_untimed_records([start, cmd]) == 1
        assert cmd.timestamp == TS
        assert cmd.timestamp_quality == "inferred"
        assert cmd.anchored_to == start.event_id

    def test_no_anchor_stays_untimed(self):
        cmd = _untimed(pid="4242")
        assert timeliner.anchor_untimed_records([_start(), cmd]) == 0
        assert cmd.timestamp_quality == "none"
        assert cmd.timestamp == EPOCH

    def test_pid_reuse_requires_process_match(self):
        later = datetime(2023, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        records = [
            _start(pid="99", process="cmd.exe", ts=TS),
            _start(pid="99", process="powershell.exe", ts=later),
            _untimed(pid="99", process="powershell.exe"),
            _untimed(pid="99", process="unknown.exe"),
        ]
        assert timeliner.anchor_untimed_records(records) == 1
        assert records[2].timestamp == later
        assert records[3].timestamp_quality == "none"

    def test_pid_only_anchor_when_unambiguous(self):
        rec = _untimed(pid="99", process="")
        assert timeliner.anchor_untimed_records([_start(), rec]) == 1
        assert rec.timestamp_quality == "inferred"

    def test_native_records_untouched(self):
        start = _start()
        assert timeliner.anchor_untimed_records([start]) == 0
        assert start.timestamp_quality == "native"


# ---------------------------------------------------------------------------
# Deduplication (issue #17)
# ---------------------------------------------------------------------------

class TestDeduplication:
    def test_process_creation_timeliner_and_psscan_merge(self):
        from_timeliner = TimelineRecord(
            timestamp=TS, source="timeliner/pslist",
            description="cmd.exe (PID 1234)", timestamp_type="created",
        )
        # timeliner reports creation as "created", psscan as "started":
        # deduplication must still recognise the same lifecycle fact.
        from_psscan = TimelineRecord(
            timestamp=TS, source="psscan",
            description="Process Created: cmd.exe",
            timestamp_type="started", pid="1234", ppid="500",
            process="cmd.exe", offset="0xabc",
        )
        records, merged = timeliner.deduplicate_records(
            [from_timeliner, from_psscan]
        )
        assert merged == 1
        assert len(records) == 1
        assert records[0].sources == ["psscan", "timeliner/pslist"] or \
            set(records[0].sources) == {"psscan", "timeliner/pslist"}
        # Richest record survives.
        assert records[0].pid == "1234"
        assert records[0].offset == "0xabc"

    def test_exact_duplicates_merge(self):
        a = TimelineRecord(timestamp=TS, source="mftscan", description="x")
        b = TimelineRecord(timestamp=TS, source="mftscan", description="x")
        records, merged = timeliner.deduplicate_records([a, b])
        assert (len(records), merged) == (1, 1)

    def test_macb_types_same_path_not_merged(self):
        created = TimelineRecord(
            timestamp=TS, source="mftscan", description=r"\a.txt",
            timestamp_type="created", path=r"\a.txt",
        )
        modified = TimelineRecord(
            timestamp=TS, source="mftscan", description=r"\a.txt",
            timestamp_type="modified", path=r"\a.txt",
        )
        records, merged = timeliner.deduplicate_records([created, modified])
        assert (len(records), merged) == (2, 0)

    def test_shellbags_and_timeliner_registry_merge(self):
        shellbags = TimelineRecord(
            timestamp=TS, source="shellbags",
            description=r"C:\Users\victim\Desktop",
            timestamp_type="last_write",
            path=r"C:\Users\victim\Desktop", user="victim",
        )
        from_timeliner = TimelineRecord(
            timestamp=TS, source="timeliner/registry",
            description=r"C:\Users\victim\Desktop",
            timestamp_type="modified", path=r"C:\Users\victim\Desktop",
        )
        records, merged = timeliner.deduplicate_records(
            [shellbags, from_timeliner]
        )
        assert (len(records), merged) == (1, 1)
        assert set(records[0].sources) == {"shellbags", "timeliner/registry"}

    def test_different_timestamps_never_merge(self):
        later = datetime(2023, 6, 1, 10, 0, 1, tzinfo=timezone.utc)
        a = TimelineRecord(
            timestamp=TS, source="psscan", description="Process Created: x",
            timestamp_type="started", pid="1", process="x",
        )
        b = TimelineRecord(
            timestamp=later, source="psscan", description="Process Created: x",
            timestamp_type="started", pid="1", process="x",
        )
        records, merged = timeliner.deduplicate_records([a, b])
        assert (len(records), merged) == (2, 0)

    def test_create_timeline_no_dedup_keeps_duplicates(self, monkeypatch):
        rows = [{
            "Plugin": "pslist", "Description": "cmd.exe (PID 1234)",
            "Created Date": TS, "Modified Date": None,
            "Accessed Date": None, "Changed Date": None,
        }]
        _mock_plugin(monkeypatch, rows)
        monkeypatch.setattr(
            timeliner, "collect_mftscan",
            lambda _path: [TimelineRecord(
                timestamp=TS, source="psscan",
                description="Process Created: cmd.exe",
                timestamp_type="started", pid="1234", process="cmd.exe",
            )],
        )
        records = create_timeline(**_windows_kwargs(dedup=False))
        assert len(records) == 2
        records = create_timeline(**_windows_kwargs(dedup=True))
        assert len(records) == 1
        assert set(records[0].sources) == {"timeliner/pslist", "psscan"}



class TestPlausibilityFlags:
    def test_early_and_future_flagged_kept(self):
        early = TimelineRecord(
            timestamp=datetime(1970, 1, 1, tzinfo=timezone.utc),
            source="mftscan", description="zeroed",
            timestamp_type="created", path=r"\a.txt",
        )
        future = TimelineRecord(
            timestamp=datetime(2099, 1, 1, tzinfo=timezone.utc),
            source="mftscan", description="stomped",
            timestamp_type="modified", path=r"\b.txt",
        )
        normal = TimelineRecord(
            timestamp=TS, source="mftscan", description="ok",
            timestamp_type="created", path=r"\c.txt",
        )
        untimed = TimelineRecord(
            timestamp=datetime(1970, 1, 1, tzinfo=timezone.utc),
            source="cmdline", description="context",
            timestamp_quality="none", pid="1", process="cmd.exe",
        )
        flagged = timeliner.flag_timestamp_plausibility(
            [early, future, normal, untimed], now=TS
        )
        assert flagged == 2
        assert early.flags == ["implausible-early"]
        assert future.flags == ["implausible-future"]
        assert normal.flags == []
        assert untimed.flags == []

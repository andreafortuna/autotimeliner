"""
tests/test_cli.py
~~~~~~~~~~~~~~~~~
Smoke tests for the autotimeliner CLI — verifies argparse wiring
without requiring Volatility3 or a real memory image.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from autotimeliner import cli


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "autotimeliner.cli"] + list(args),
        capture_output=True,
        text=True,
    )


class TestCli:
    def test_help_exits_zero(self):
        result = _run("--help")
        assert result.returncode == 0
        assert "--imagefile" in result.stdout

    def test_version_flag(self):
        result = _run("--version")
        assert result.returncode == 0
        assert "autotimeliner" in result.stdout

    def test_missing_imagefile_exits_nonzero(self):
        result = _run("--timeframe", "2023-01-01..2023-12-31")
        assert result.returncode != 0

    def test_nonexistent_glob_exits_nonzero(self):
        result = _run("-f", "/tmp/no_such_file_xyzzy.raw")
        assert result.returncode == 1
        assert "No files matched" in result.stderr


class TestProcessImageOsAwareSelection:
    def test_linux_image_enables_linux_plugins(self, monkeypatch):
        captured: dict[str, object] = {}

        def fake_identify_memory_profile(_image_path):
            return {"os": "linux", "profile": "linux:fake", "probe_plugin": "linux.banners.Banners"}

        def fake_create_timeline(**kwargs):
            captured.update(kwargs)
            return []

        monkeypatch.setattr(cli, "identify_memory_profile", fake_identify_memory_profile)
        monkeypatch.setattr(cli, "create_timeline", fake_create_timeline)

        cli.process_image(
            image_path=Path("/tmp/sample-linux.mem"),
            timeframe=None,
            output=None,
            use_mactime=False,
            skip_timeliner=False,
            skip_mftscan=False,
            skip_shellbags=False,
            skip_psscan=False,
            skip_cmdline=False,
            skip_netscan=False,
            skip_userassist=False,
            with_dlllist=True,
            skip_svcscan=False,
            with_filescan=True,
            skip_malfind=False,
            with_handles=True,
            with_envars=True,
        )

        assert captured["os_family"] == "linux"
        assert captured["run_timeliner"] is True
        assert captured["run_mftscan"] is False
        assert captured["run_shellbags"] is False
        assert captured["run_psscan"] is False
        assert captured["run_cmdline"] is False
        assert captured["run_netscan"] is False
        assert captured["run_userassist"] is False
        assert captured["run_dlllist"] is False
        assert captured["run_svcscan"] is False
        assert captured["run_filescan"] is False
        assert captured["run_malfind"] is False
        assert captured["run_handles"] is False
        assert captured["run_envars"] is False
        assert captured["run_linux_pslist"] is True
        assert captured["run_linux_bash"] is True
        assert captured["run_linux_lsof"] is True
        assert captured["run_mac_pslist"] is False
        assert captured["run_mac_bash"] is False
        assert captured["run_mac_lsof"] is False

    def test_macos_image_enables_macos_plugins(self, monkeypatch):
        captured: dict[str, object] = {}

        def fake_identify_memory_profile(_image_path):
            return {"os": "mac", "profile": "mac", "probe_plugin": "mac.pslist.PsList"}

        def fake_create_timeline(**kwargs):
            captured.update(kwargs)
            return []

        monkeypatch.setattr(cli, "identify_memory_profile", fake_identify_memory_profile)
        monkeypatch.setattr(cli, "create_timeline", fake_create_timeline)

        cli.process_image(
            image_path=Path("/tmp/sample-macos.mem"),
            timeframe=None,
            output=None,
            use_mactime=False,
            skip_timeliner=False,
            skip_mftscan=False,
            skip_shellbags=False,
            skip_psscan=False,
            skip_cmdline=False,
            skip_netscan=False,
            skip_userassist=False,
            with_dlllist=False,
            skip_svcscan=False,
            with_filescan=False,
            skip_malfind=False,
            with_handles=False,
            with_envars=False,
        )

        assert captured["os_family"] == "mac"
        assert captured["run_timeliner"] is True
        assert captured["run_mac_pslist"] is True
        assert captured["run_mac_bash"] is True
        assert captured["run_mac_lsof"] is True
        assert captured["run_linux_pslist"] is False
        assert captured["run_linux_bash"] is False
        assert captured["run_linux_lsof"] is False
        assert captured["run_mftscan"] is False
        assert captured["run_psscan"] is False

    def test_os_hint_skips_identification_and_enables_linux_plugins(self, monkeypatch):
        captured: dict[str, object] = {}

        def fail_identify(_image_path):
            raise AssertionError("identify_memory_profile should not be called when --os-hint is used")

        def fake_create_timeline(**kwargs):
            captured.update(kwargs)
            return []

        monkeypatch.setattr(cli, "identify_memory_profile", fail_identify)
        monkeypatch.setattr(cli, "create_timeline", fake_create_timeline)

        cli.process_image(
            image_path=Path("/tmp/sample-hinted.mem"),
            timeframe=None,
            output=None,
            use_mactime=False,
            skip_timeliner=False,
            skip_mftscan=False,
            skip_shellbags=False,
            skip_psscan=False,
            skip_cmdline=False,
            skip_netscan=False,
            skip_userassist=False,
            with_dlllist=False,
            skip_svcscan=False,
            with_filescan=False,
            skip_malfind=False,
            with_handles=False,
            with_envars=False,
            os_hint="linux",
        )

        assert captured["os_family"] == "linux"
        assert captured["run_linux_pslist"] is True
        assert captured["run_linux_bash"] is True
        assert captured["run_linux_lsof"] is True
        assert captured["run_mftscan"] is False
        assert captured["run_psscan"] is False


class TestOutputForImage:
    def test_single_image_uses_output_as_given(self):
        out = cli._output_for_image(Path("/ev/a.raw"), Path("/out/t.csv"), multiple=False)
        assert out == Path("/out/t.csv")

    def test_multiple_images_csv_output_becomes_prefix(self):
        out = cli._output_for_image(Path("/ev/a.raw"), Path("/out/t.csv"), multiple=True)
        assert out == Path("/out/t-a.raw-timeline.csv")

    def test_multiple_images_plain_output_becomes_directory(self):
        out = cli._output_for_image(Path("/ev/a.raw"), Path("/out"), multiple=True)
        assert out == Path("/out/a.raw-timeline.csv")

    def test_no_output_stays_none(self):
        assert cli._output_for_image(Path("/ev/a.raw"), None, multiple=True) is None


def _process_kwargs(tmp_path, **overrides):
    kwargs = dict(
        image_path=tmp_path / "sample.raw",
        timeframe=None,
        output=tmp_path / "out.csv",
        use_mactime=False,
        skip_timeliner=False,
        skip_mftscan=False,
        skip_shellbags=True,
        skip_psscan=True,
        skip_cmdline=True,
        skip_netscan=True,
        skip_userassist=True,
        with_dlllist=False,
        skip_svcscan=True,
        with_filescan=False,
        skip_malfind=True,
        with_handles=False,
        with_envars=False,
        os_hint="windows",
    )
    kwargs.update(overrides)
    return kwargs


class TestProcessImageStatus:
    def test_partial_failure_returns_2_and_writes_output(self, monkeypatch, tmp_path):
        from datetime import datetime, timezone

        from autotimeliner.timeliner import TimelineRecord

        def fake_create_timeline(**kwargs):
            kwargs["failures"].append(("Timeliner", "boom"))
            return [TimelineRecord(
                timestamp=datetime(2023, 6, 1, tzinfo=timezone.utc),
                source="mftscan",
                description="kept",
            )]

        monkeypatch.setattr(cli, "create_timeline", fake_create_timeline)
        status = cli.process_image(**_process_kwargs(tmp_path))
        assert status == 2
        assert "kept" in (tmp_path / "out.csv").read_text()

    def test_zero_records_writes_header_only_and_returns_0(self, monkeypatch, tmp_path):
        monkeypatch.setattr(cli, "create_timeline", lambda **kwargs: [])
        status = cli.process_image(**_process_kwargs(tmp_path))
        assert status == 0
        lines = (tmp_path / "out.csv").read_text().strip().splitlines()
        assert len(lines) == 1  # header only

    def test_zero_records_with_failures_returns_1(self, monkeypatch, tmp_path):
        def fake_create_timeline(**kwargs):
            kwargs["failures"].append(("Timeliner", "boom"))
            return []

        monkeypatch.setattr(cli, "create_timeline", fake_create_timeline)
        status = cli.process_image(**_process_kwargs(tmp_path))
        assert status == 1
        assert (tmp_path / "out.csv").exists()


class TestBatchMain:
    def _run_main(self, monkeypatch, tmp_path, statuses):
        import pytest

        for name in statuses:
            (tmp_path / name).write_bytes(b"x")
        attempted = []

        def fake_process_image(image_path, **kwargs):
            attempted.append(image_path.name)
            result = statuses[image_path.name]
            if isinstance(result, Exception):
                raise result
            return result

        monkeypatch.setattr(cli, "process_image", fake_process_image)
        monkeypatch.setattr(
            sys, "argv", ["autotimeliner", "-f", str(tmp_path / "*.raw")]
        )
        try:
            cli.main()
            code = 0
        except SystemExit as exc:
            code = exc.code
        return code, attempted

    def test_batch_continues_after_image_failure(self, monkeypatch, tmp_path):
        code, attempted = self._run_main(
            monkeypatch, tmp_path,
            {"a.raw": RuntimeError("corrupt"), "b.raw": 0},
        )
        assert attempted == ["a.raw", "b.raw"]
        assert code == 2

    def test_batch_all_failed_exits_1(self, monkeypatch, tmp_path):
        code, attempted = self._run_main(
            monkeypatch, tmp_path,
            {"a.raw": RuntimeError("corrupt"), "b.raw": 1},
        )
        assert attempted == ["a.raw", "b.raw"]
        assert code == 1

    def test_batch_all_ok_exits_0(self, monkeypatch, tmp_path):
        code, attempted = self._run_main(
            monkeypatch, tmp_path, {"a.raw": 0, "b.raw": 0}
        )
        assert attempted == ["a.raw", "b.raw"]
        assert code == 0

    def test_batch_partial_plugin_failure_exits_2(self, monkeypatch, tmp_path):
        code, _ = self._run_main(
            monkeypatch, tmp_path, {"a.raw": 2, "b.raw": 0}
        )
        assert code == 2


class TestUntimedContext:
    def _records(self):
        from datetime import datetime, timezone

        from autotimeliner.timeliner import TimelineRecord

        return [
            TimelineRecord(
                timestamp=datetime(2023, 6, 1, tzinfo=timezone.utc),
                source="psscan", description="timed",
                timestamp_type="started", pid="99", process="cmd.exe",
            ),
            TimelineRecord(
                timestamp=datetime(1970, 1, 1, tzinfo=timezone.utc),
                source="svcscan", description="untimed-context",
                timestamp_quality="none",
            ),
        ]

    def test_untimed_go_to_context_file(self, monkeypatch, tmp_path):
        monkeypatch.setattr(
            cli, "create_timeline", lambda **kwargs: self._records()
        )
        status = cli.process_image(**_process_kwargs(tmp_path))
        assert status == 0
        timeline = (tmp_path / "out.csv").read_text()
        context = (tmp_path / "out-context.csv").read_text()
        assert "timed" in timeline and "untimed-context" not in timeline
        assert "untimed-context" in context
        assert "1970" not in timeline

    def test_include_untimed_merges_sorted_last(self, monkeypatch, tmp_path):
        monkeypatch.setattr(
            cli, "create_timeline", lambda **kwargs: self._records()
        )
        status = cli.process_image(
            **_process_kwargs(tmp_path, include_untimed=True)
        )
        assert status == 0
        assert not (tmp_path / "out-context.csv").exists()
        lines = (tmp_path / "out.csv").read_text().strip().splitlines()
        assert "timed" in lines[1]
        assert "untimed-context" in lines[2]

    def test_context_path_naming(self):
        assert cli._context_path(Path("/ev/a.raw-timeline.csv")) == Path(
            "/ev/a.raw-timeline-context.csv"
        )

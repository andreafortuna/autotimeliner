"""
tests/test_manifest.py
~~~~~~~~~~~~~~~~~~~~~~
Run manifest (issue #18): provenance written next to every output.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from autotimeliner import cli
from autotimeliner.manifest import (
    MANIFEST_SCHEMA_VERSION,
    build_manifest,
    manifest_path_for,
    sha256_file,
    write_manifest,
)
from autotimeliner.timeliner import TimelineRecord

TS = datetime(2023, 6, 1, 10, 0, 0, tzinfo=timezone.utc)


class TestSha256:
    def test_streaming_hash_matches_hashlib(self, tmp_path: Path):
        data = b"memory-image" * 100000
        image = tmp_path / "a.raw"
        image.write_bytes(data)
        assert sha256_file(image) == hashlib.sha256(data).hexdigest()


class TestBuildManifest:
    def test_schema_and_fields(self, tmp_path: Path):
        image = tmp_path / "a.raw"
        image.write_bytes(b"x" * 1234)
        manifest = build_manifest(
            image_path=image,
            started_at=TS,
            finished_at=TS,
            os_family="windows",
            profile_hint="windows:10",
            identification="probe:windows.info.Info",
            planned_plugins=["timeliner.Timeliner"],
            stats={
                "phases": [{"label": "Timeliner", "status": "ok",
                            "records": 3, "duration_seconds": 0.1,
                            "error": None}],
                "collected": 5, "anchored": 1,
                "duplicates_merged": 2, "final": 3,
            },
            failures=[("MFT Scanning", "boom")],
            timeframe="2023-06-01..2023-06-02",
            timeline_records=3,
            context_records=1,
            outputs=[tmp_path / "out.csv"],
            status=2,
            image_sha256="abc",
            command_line=["autotimeliner", "-f", "a.raw"],
        )
        assert manifest["schema_version"] == MANIFEST_SCHEMA_VERSION
        assert manifest["tool"]["name"] == "autotimeliner"
        assert manifest["image"]["size_bytes"] == 1234
        assert manifest["image"]["sha256"] == "abc"
        assert manifest["image"]["identification"] == "probe:windows.info.Info"
        assert manifest["records"]["duplicates_merged"] == 2
        assert manifest["plugins"]["failures"] == [
            {"label": "MFT Scanning", "error": "boom"}
        ]
        assert manifest["run"]["status_meaning"] == "partial success"

    def test_write_manifest_next_to_output(self, tmp_path: Path):
        out = tmp_path / "a.raw-timeline.csv"
        path = write_manifest({"schema_version": 1}, out)
        assert path == tmp_path / "a.raw-timeline-manifest.json"
        assert json.loads(path.read_text()) == {"schema_version": 1}
        assert manifest_path_for(out) == path


class TestCliWritesManifest:
    def _kwargs(self, tmp_path, **overrides):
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

    def test_manifest_written_on_success(self, monkeypatch, tmp_path):
        (tmp_path / "sample.raw").write_bytes(b"fake-image")

        def fake_create_timeline(**kwargs):
            kwargs["stats"].update({
                "phases": [], "collected": 1, "anchored": 0,
                "duplicates_merged": 0, "final": 1,
            })
            return [TimelineRecord(
                timestamp=TS, source="psscan", description="timed",
                timestamp_type="started", pid="1", process="cmd.exe",
            )]

        monkeypatch.setattr(cli, "create_timeline", fake_create_timeline)
        status = cli.process_image(**self._kwargs(tmp_path, hash_image=True))
        assert status == 0
        manifest = json.loads((tmp_path / "out-manifest.json").read_text())
        assert manifest["image"]["sha256"] == hashlib.sha256(b"fake-image").hexdigest()
        assert manifest["image"]["identification"] == "os-hint"
        assert manifest["records"]["timeline"] == 1
        assert manifest["run"]["status"] == 0

    def test_manifest_written_on_partial_failure(self, monkeypatch, tmp_path):
        (tmp_path / "sample.raw").write_bytes(b"fake")

        def fake_create_timeline(**kwargs):
            kwargs["failures"].append(("Timeliner", "boom"))
            kwargs["stats"].update({
                "phases": [], "collected": 0, "anchored": 0,
                "duplicates_merged": 0, "final": 0,
            })
            return []

        monkeypatch.setattr(cli, "create_timeline", fake_create_timeline)
        status = cli.process_image(**self._kwargs(tmp_path))
        assert status == 1
        manifest = json.loads((tmp_path / "out-manifest.json").read_text())
        assert manifest["run"]["status"] == 1
        assert manifest["plugins"]["failures"][0]["label"] == "Timeliner"
        assert manifest["image"]["sha256"] is None

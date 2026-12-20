"""
tests/test_symbols.py
~~~~~~~~~~~~~~~~~~~~~
Offline mode and safe, targeted symbol handling (issue #20).
"""

from __future__ import annotations

import hashlib
import io
import zipfile
from pathlib import Path

import pytest

from autotimeliner import vol3_runner
from autotimeliner.vol3_runner import (
    SymbolTablesUnavailable,
    ensure_symbol_tables,
)


def _zip_bytes(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buffer.getvalue()


class _FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class TestOffline:
    def test_offline_missing_pack_fails_without_network(self, monkeypatch, tmp_path):
        def boom(url):  # pragma: no cover - must not be called
            raise AssertionError("network touched in offline mode")

        monkeypatch.setattr(vol3_runner.urllib.request, "urlopen", boom)
        with pytest.raises(SymbolTablesUnavailable, match="Offline mode"):
            ensure_symbol_tables(tmp_path, families=["windows"], offline=True)

    def test_offline_installed_pack_is_used(self, monkeypatch, tmp_path):
        vol3_runner._write_symbol_state(tmp_path, {
            "windows": {
                "source": vol3_runner.SYMBOL_TABLE_URLS["windows"],
                "archive": "windows.zip",
                "installed": True,
            }
        })
        monkeypatch.setattr(
            vol3_runner.urllib.request, "urlopen",
            lambda url: (_ for _ in ()).throw(AssertionError("network")),
        )
        assert ensure_symbol_tables(
            tmp_path, families=["windows"], offline=True
        ) == tmp_path

    def test_unknown_family_rejected(self, tmp_path):
        with pytest.raises(ValueError, match="Unknown symbol families"):
            ensure_symbol_tables(tmp_path, families=["solaris"])


class TestTargetedDownload:
    def test_only_requested_family_downloaded_and_hashed(self, monkeypatch, tmp_path):
        payload = _zip_bytes({"windows/ntkrnlmp.pdb.json": b"{}"})
        requested = []

        def fake_urlopen(url):
            requested.append(url)
            return _FakeResponse(payload)

        monkeypatch.setattr(vol3_runner.urllib.request, "urlopen", fake_urlopen)
        ensure_symbol_tables(tmp_path, families=["windows"])
        assert requested == [vol3_runner.SYMBOL_TABLE_URLS["windows"]]
        assert (tmp_path / "windows" / "ntkrnlmp.pdb.json").exists()
        state = vol3_runner._read_symbol_state(tmp_path)
        assert state["windows"]["archive_sha256"] == hashlib.sha256(payload).hexdigest()
        assert state["windows"]["archive_size_bytes"] == len(payload)
        assert "linux" not in state and "mac" not in state


class TestSafeExtraction:
    def test_zip_slip_rejected(self, tmp_path):
        archive = tmp_path / "evil.zip"
        archive.write_bytes(_zip_bytes({"../escape.txt": b"x"}))
        with pytest.raises(SymbolTablesUnavailable, match="escapes"):
            vol3_runner._safe_extract_zip(archive, tmp_path / "symbols")
        assert not (tmp_path / "escape.txt").exists()

    def test_absolute_member_rejected(self, tmp_path):
        archive = tmp_path / "evil.zip"
        archive.write_bytes(_zip_bytes({"/tmp/escape.txt": b"x"}))
        with pytest.raises(SymbolTablesUnavailable, match="escapes"):
            vol3_runner._safe_extract_zip(archive, tmp_path / "symbols")

    def test_symlink_member_rejected(self, tmp_path):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            info = zipfile.ZipInfo("link")
            info.external_attr = 0o120777 << 16
            zf.writestr(info, "/etc/passwd")
        archive = tmp_path / "evil.zip"
        archive.write_bytes(buffer.getvalue())
        with pytest.raises(SymbolTablesUnavailable, match="symlink"):
            vol3_runner._safe_extract_zip(archive, tmp_path / "symbols")

    def test_normal_archive_extracts(self, tmp_path):
        archive = tmp_path / "ok.zip"
        archive.write_bytes(_zip_bytes({"linux/a.json": b"{}", "linux/b.json": b"{}"}))
        target = tmp_path / "symbols"
        target.mkdir()
        vol3_runner._safe_extract_zip(archive, target)
        assert (target / "linux" / "a.json").exists()

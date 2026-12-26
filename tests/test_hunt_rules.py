import io, json, time, zipfile
import pytest
from autotimeliner.hunt_rules import RulesUnavailable, ensure_yara_forge

def _zip_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("yara-rules-full.yar", "rule A { condition: true }\nrule B { condition: true }\n")
    return buf.getvalue()

def test_fetch_and_cache(tmp_path, monkeypatch):
    import autotimeliner.hunt_rules as hr
    class Resp:
        def read(self): return _zip_bytes()
        def __enter__(self): return self
        def __exit__(self, *a): pass
    monkeypatch.setattr(hr.urllib.request, "urlopen", lambda url, timeout=0: Resp())
    path, meta = ensure_yara_forge(cache_dir=tmp_path)
    assert path.is_file() and meta["rule_count"] == 2 and meta["cache"] == "fetched"
    assert len(meta["rules_sha256"]) == 64
    _, meta2 = ensure_yara_forge(cache_dir=tmp_path, offline=True)
    assert meta2["cache"] == "fresh"

def test_offline_missing(tmp_path):
    with pytest.raises(RulesUnavailable, match="Offline"):
        ensure_yara_forge(cache_dir=tmp_path, offline=True)

def test_offline_stale_used(tmp_path):
    (tmp_path / "yara-rules-full.yar").write_text("rule A { condition: true }")
    (tmp_path / "provenance.json").write_text(json.dumps({"fetched_at_epoch": time.time() - 999999}))
    _, meta = ensure_yara_forge(cache_dir=tmp_path, offline=True)
    assert meta["cache"] == "stale-offline"

"""YARA collector tests with synthetic plugin rows (issue #38)."""
import sys, types
from pathlib import Path
import pytest
from autotimeliner import timeliner

RULE = "rule Demo { strings: $a = \"evil\" condition: $a }"

@pytest.fixture()
def rules(tmp_path):
    p = tmp_path / "rules.yar"; p.write_text(RULE); return p

def _fake_yara(monkeypatch):
    mod = types.ModuleType("yara")
    class Err(Exception): pass
    mod.Error = Err
    mod.compile = lambda filepath: [object()]
    monkeypatch.setitem(sys.modules, "yara", mod)
    return mod

def test_hit_bound_to_process(monkeypatch, rules):
    _fake_yara(monkeypatch)
    monkeypatch.setattr(timeliner, "get_plugin_class", lambda name: object)
    monkeypatch.setattr(timeliner, "run_plugin", lambda *a, **k: [
        {"Rule": "Demo", "Owner": "Process 1234 svchost.exe", "Offset": "0x1000"},
        {"Rule": "Demo", "Owner": "Kernel", "Offset": "0x2000"},
    ])
    recs = timeliner.collect_yarascan("img", rules)
    assert recs[0].pid == "1234" and recs[0].process == "svchost.exe"
    assert recs[0].source == "yarascan" and recs[0].timestamp_quality == "none"
    assert recs[1].pid == ""

def test_missing_rules_file(rules):
    with pytest.raises(FileNotFoundError):
        timeliner.collect_yarascan("img", rules.parent / "nope.yar")

def test_invalid_rules_named(monkeypatch, rules):
    mod = _fake_yara(monkeypatch)
    def boom(filepath): raise mod.Error("syntax error line 1")
    mod.compile = boom
    with pytest.raises(ValueError, match="Invalid YARA rules"):
        timeliner.collect_yarascan("img", rules)

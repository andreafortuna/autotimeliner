import io
import json

import pytest

from autotimeliner import ai, analysis, mcp_server
from autotimeliner.exporter import CSV_COLUMNS


def _event(**kw):
    base = {"event_id": "a" * 32, "timestamp": "2026-01-01T10:00:00+00:00",
            "timestamp_type": "started", "timestamp_quality": "native",
            "source": "psscan", "sources": ["psscan"], "description": "",
            "detail": "", "pid": 1, "ppid": 0, "process": "", "path": "",
            "user": "", "local_addr": "", "foreign_addr": "", "flags": []}
    return {**base, **kw}


def test_scoring_rules():
    malfind = _event(source="malfind")
    assert analysis.score_event(malfind)[0] == 40
    encoded = _event(process="powershell.exe",
                     detail="powershell -enc " + "A" * 60)
    score, reasons = analysis.score_event(encoded)
    assert score >= 50 and any("encoded" in r for r in reasons)
    external = _event(foreign_addr="203.0.113.9:4444")
    assert analysis.score_event(external)[0] == 20
    internal = _event(foreign_addr="192.168.1.5:445")
    assert analysis.score_event(internal)[0] == 0


def test_load_timeline_roundtrip(tmp_path):
    path = tmp_path / "t.csv"
    row = ["2026-01-01T10:00:00+00:00", "psscan", "cmd.exe", "", "0", "0",
           "0", "0", "----------", "b" * 32, "started", "native",
           "psscan;timeliner/psscan", "42", "4", "cmd.exe", "", "", "", "",
           "", "", ""]
    path.write_text(",".join(CSV_COLUMNS) + "\n" + ",".join(row) + "\n")
    (event,) = analysis.load_timeline(path)
    assert event["pid"] == 42 and event["sources"] == ["psscan", "timeliner/psscan"]


def test_context_pack_redacts_and_caps():
    events = [_event(event_id=f"{i:032d}", detail="password=hunter2")
              for i in range(500)]
    pack = analysis.context_pack(events, max_events=50)
    assert pack["selected_events"] == 50 and pack["total_events"] == 500
    assert "hunter2" not in json.dumps(pack)
    assert pack["pack_sha256"]


def test_validate_summary_drops_uncited_and_flags_iocs():
    events = [_event(description="connect 203.0.113.9")]
    summary = {"narrative": "x", "claims": [
        {"text": "beacon to 203.0.113.9 and 198.51.100.7",
         "event_ids": ["a" * 32]},
        {"text": "invented", "event_ids": ["f" * 32]},
        {"text": "no citation", "event_ids": []}]}
    out = ai.validate_summary(summary, events)
    assert out["dropped_uncited_claims"] == 2
    assert out["claims"][0]["unverified_indicators"] == ["198.51.100.7"]


def test_ai_summary_dry_run_sends_nothing(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network called")
    monkeypatch.setattr(ai.urllib.request, "urlopen", boom)
    result = ai.ai_summary([_event()], model="m", dry_run=True)
    assert result["dry_run"] and result["manifest"]["local_endpoint"]


def test_ai_summary_validates_model_output(monkeypatch):
    payload = {"choices": [{"message": {"content": json.dumps({
        "narrative": "n",
        "claims": [{"text": "cmd ran", "event_ids": ["a" * 32]},
                   {"text": "ghost", "event_ids": ["e" * 32]}]})}}]}

    class FakeResponse:
        def read(self):
            return json.dumps(payload).encode()
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    monkeypatch.setattr(ai.urllib.request, "urlopen",
                        lambda *a, **k: FakeResponse())
    result = ai.ai_summary([_event()], model="m")
    assert len(result["claims"]) == 1
    assert result["dropped_uncited_claims"] == 1
    assert result["manifest"]["prompt_sha256"]


def test_filter_validation_rejects_unknown_fields():
    with pytest.raises(ValueError):
        analysis.validate_filters({"drop_table": "events"})
    with pytest.raises(ValueError):
        analysis.validate_filters({"limit": "many"})


def test_apply_filters_deterministic():
    events = [_event(process="powershell.exe"),
              _event(event_id="c" * 32, process="notepad.exe")]
    out = analysis.apply_filters(events, {"process": "powershell"})
    assert len(out) == 1


def test_mcp_query_and_get(tmp_path):
    path = tmp_path / "t.csv"
    header = ",".join(CSV_COLUMNS)
    row = ["2026-01-01T10:00:00+00:00", "malfind", "region", "", "0", "0",
           "0", "0", "----------", "d" * 32, "unknown", "inferred",
           "malfind", "7", "4", "csrss.exe", "", "", "", "", "", "", ""]
    path.write_text(header + "\n" + ",".join(row) + "\n")
    requests = "\n".join(json.dumps(r) for r in [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "get_event", "arguments": {"event_id": "d" * 32}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "query_events",
                    "arguments": {"min_score": 30}}},
    ]) + "\n"
    out = io.StringIO()
    mcp_server.serve(str(path), stdin=io.StringIO(requests), stdout=out)
    responses = [json.loads(line) for line in out.getvalue().splitlines()]
    assert responses[0]["result"]["serverInfo"]["name"] == "autotimeliner"
    assert len(responses[1]["result"]["tools"]) == 3
    assert "csrss.exe" in responses[2]["result"]["content"][0]["text"]
    assert "malfind" in responses[3]["result"]["content"][0]["text"]

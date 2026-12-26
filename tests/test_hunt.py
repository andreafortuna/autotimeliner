import json
from datetime import datetime, timezone
from autotimeliner import hunt
from autotimeliner.timeliner import TimelineRecord

def rec(source, pid="7", foreign=""):
    return TimelineRecord(timestamp=datetime(2026,1,1,tzinfo=timezone.utc),
        source=source, description=f"{source} hit", detail="",
        timestamp_quality="inferred", pid=pid, process="x.exe",
        foreign_addr=foreign)

def test_hunt_findings_scored(tmp_path, monkeypatch):
    monkeypatch.setattr(hunt, "create_timeline", lambda **k: [
        rec("yarascan"), rec("malfind"), rec("psscan"),
        rec("netscan", foreign="8.8.8.8:443")])
    out = tmp_path / "f.jsonl"
    assert hunt.run_hunt(tmp_path / "img", out) == 0
    findings = [json.loads(l) for l in out.read_text().splitlines()]
    assert [f["source"] for f in findings] == ["yarascan", "malfind", "netscan"]
    assert findings[0]["interest_score"] == 70  # 50 +25 combo -5 inferred
    assert (tmp_path / "f-manifest.json").is_file()

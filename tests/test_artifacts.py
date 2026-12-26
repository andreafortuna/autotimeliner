import json
from autotimeliner import hunt

def test_no_dump_without_flag(tmp_path, monkeypatch):
    monkeypatch.setattr(hunt, "create_timeline", lambda **k: [])
    out = tmp_path / "f.jsonl"
    hunt.run_hunt(tmp_path / "img", out)
    manifest = json.loads((tmp_path / "f-manifest.json").read_text())
    assert manifest["artifacts"] is None

def test_collect_artifacts_threshold_and_hash(tmp_path, monkeypatch):
    import autotimeliner.vol3_runner as vr
    monkeypatch.setattr(vr, "get_plugin_class", lambda name: object)
    def fake_run(image, plugin, plugin_config=None, file_consumer=None):
        if file_consumer:
            class F:
                preferred_filename = "x.dmp"
                class data:
                    @staticmethod
                    def getvalue(): return b"MZfake"
            file_consumer(F())
            return []
        return [{"Name": "\\evil"}]
    monkeypatch.setattr(vr, "run_plugin", fake_run)
    findings = [{"pid": 7, "process": "x.exe", "event_id": "a",
                 "interest_score": 80},
                {"pid": 9, "process": "ok.exe", "event_id": "b",
                 "interest_score": 10}]
    result = hunt.collect_artifacts(tmp_path / "img", findings,
                                    tmp_path / "dump", threshold=50)
    assert [p["pid"] for p in result["processes"]] == [7]
    files = result["processes"][0]["files"]
    assert len(files) == 2 and all(len(f["sha256"]) == 64 for f in files)
    assert result["clamav"] in ("available", "absent")

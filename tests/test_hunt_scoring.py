from autotimeliner.analysis import annotate, score_event

def ev(source, pid=1, foreign=""):
    return {"source": source, "pid": pid, "process": "x.exe",
            "description": "", "detail": "", "path": "",
            "foreign_addr": foreign, "flags": [], "sources": [source],
            "timestamp_quality": "native"}

def test_yara_hit_scores_50():
    score, reasons = score_event(ev("yarascan"))
    assert score == 50 and any("YARA" in r for r in reasons)

def test_yara_malfind_combo():
    out = annotate([ev("yarascan"), ev("malfind")])
    assert out[0]["interest_score"] == 75
    assert out[1]["interest_score"] == 65
    assert all(any("same process" in r for r in e["interest_reasons"]) for e in out)

def test_external_conn_from_flagged_process():
    out = annotate([ev("yarascan"), ev("netscan", foreign="8.8.8.8:443")])
    conn = out[1]
    assert conn["interest_score"] == 45  # 20 external + 25 combo
    assert any("external connection from process" in r for r in conn["interest_reasons"])

def test_no_combo_across_pids():
    out = annotate([ev("yarascan", pid=1), ev("malfind", pid=2)])
    assert out[0]["interest_score"] == 50 and out[1]["interest_score"] == 40

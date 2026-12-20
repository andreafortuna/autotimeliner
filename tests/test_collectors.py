"""
tests/test_collectors.py
~~~~~~~~~~~~~~~~~~~~~~~~
Synthetic-row coverage for every collector (issue #23): each collector must
normalise a representative plugin row into canonical records with structured
fields, without a real memory image or Volatility3.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from autotimeliner import timeliner

TS = datetime(2023, 6, 1, 10, 0, 0, tzinfo=timezone.utc)

CASES = [
    ("collect_timeliner",
     {"Plugin": "pslist", "Description": "cmd.exe (PID 1234)",
      "Created Date": TS},
     "timeliner/pslist", "created"),
    ("collect_mftscan",
     {"Filename": r"\Users\victim\a.txt", "Inode": "42", "Size": 10,
      "Type": "FILE", "Created Date": TS},
     "mftscan", "created"),
    ("collect_shellbags",
     {"Path": r"C:\Users\victim\Desktop", "User": "victim",
      "Last Write Time": TS},
     "shellbags", "last_write"),
    ("collect_psscan",
     {"PID": 1234, "PPID": 500, "ImageFileName": "cmd.exe",
      "Offset": "0xabc", "CreateTime": TS},
     "psscan", "started"),
    ("collect_cmdline",
     {"PID": 1234, "Process": "cmd.exe", "Args": "cmd.exe /c whoami"},
     "cmdline", "unknown"),
    ("collect_netscan",
     {"Proto": "TCPv4", "LocalAddr": "10.0.0.2", "LocalPort": 49152,
      "ForeignAddr": "93.184.216.34", "ForeignPort": 443,
      "State": "ESTABLISHED", "PID": 1234, "Owner": "cmd.exe",
      "Created": TS},
     "netscan", "connected"),
    ("collect_userassist",
     {"Path": r"...\UserAssist", "Value Name": "cmd.exe", "Count": 3,
      "Focus": "0", "Last Updated": TS},
     "userassist", "executed"),
    ("collect_dlllist",
     {"PID": 1234, "Process": "cmd.exe", "Name": "ntdll.dll",
      "Path": r"C:\Windows\System32\ntdll.dll", "Base": "0x7ff",
      "Size": 100, "LoadTime": TS},
     "dlllist", "loaded"),
    ("collect_svcscan",
     {"Name": "EvilSvc", "Display": "Evil", "Binary": r"C:\evil.exe",
      "State": "SERVICE_RUNNING", "Start": "SERVICE_AUTO_START",
      "PID": 1234, "Type": "SERVICE_WIN32_OWN_PROCESS"},
     "svcscan", "unknown"),
    ("collect_filescan",
     {"Offset": "0xabc", "Name": r"\Device\HarddiskVolume1\a.txt"},
     "filescan", "unknown"),
    ("collect_malfind",
     {"PID": 1234, "Process": "cmd.exe", "Start VPN": "0x1000",
      "End VPN": "0x2000", "Protection": "PAGE_EXECUTE_READWRITE",
      "Tag": "VadS"},
     "malfind", "unknown"),
    ("collect_handles",
     {"PID": 1234, "Process": "cmd.exe", "Type": "File",
      "Name": r"\Device\a.txt", "GrantedAccess": "0x1"},
     "handles", "unknown"),
    ("collect_envars",
     {"PID": 1234, "Process": "cmd.exe", "Variable": "PATH",
      "Value": r"C:\Windows"},
     "envars", "unknown"),
    ("collect_linux_pslist",
     {"PID": 1234, "PPID": 1, "COMM": "bash", "Start Time": TS},
     "linux.pslist", "started"),
    ("collect_linux_bash",
     {"Command": "id", "Task": "bash", "PID": 1234, "Command Time": TS},
     "linux.bash", "executed"),
    ("collect_linux_lsof",
     {"PID": 1234, "Process": "bash", "FD": 3, "Path": "/etc/passwd"},
     "linux.lsof", "unknown"),
    ("collect_mac_pslist",
     {"PID": 1234, "PPID": 1, "COMM": "zsh", "Start Time": TS},
     "mac.pslist", "started"),
    ("collect_mac_bash",
     {"Command": "id", "Process": "zsh", "PID": 1234, "Command Time": TS},
     "mac.bash", "executed"),
    ("collect_mac_lsof",
     {"PID": 1234, "Process": "zsh", "FD": 3, "Path": "/etc/passwd"},
     "mac.lsof", "unknown"),
]


@pytest.mark.parametrize(
    "collector_name,row,expected_source,expected_type",
    CASES,
    ids=[case[0] for case in CASES],
)
def test_collector_normalises_synthetic_row(
    monkeypatch, collector_name, row, expected_source, expected_type
):
    monkeypatch.setattr(timeliner, "get_plugin_class", lambda name: object)
    monkeypatch.setattr(
        timeliner, "run_plugin", lambda *a, **k: [dict(row)]
    )
    records = getattr(timeliner, collector_name)("image.raw")
    assert records, f"{collector_name} produced no records"
    record = records[0]
    assert record.source == expected_source
    assert record.timestamp_type == expected_type
    assert record.raw, "raw plugin row must be preserved in the model"
    assert record.event_id
    if expected_type == "unknown":
        assert record.timestamp_quality == "none"
    else:
        assert record.timestamp == TS
        assert record.timestamp_quality == "native"

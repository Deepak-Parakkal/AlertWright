"""Tests for file ingestion: good lines stored, bad lines counted, nothing lost silently."""

import json
from pathlib import Path

from ai_triage.ingest import ingest_file
from ai_triage.storage import connect, get_alert

SAMPLE = Path(__file__).resolve().parents[1] / "data" / "sample-alerts" / "synthetic_sshd_auth_failed.json"


def raw_alert(alert_id):
    with open(SAMPLE) as f:
        raw = json.load(f)
    raw["id"] = alert_id
    return raw


def write_lines(tmp_path, lines):
    path = tmp_path / "alerts.json"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def test_valid_lines_are_ingested(tmp_path):
    conn = connect(":memory:")
    path = write_lines(tmp_path, [json.dumps(raw_alert("a1")), json.dumps(raw_alert("a2"))])
    report = ingest_file(conn, path, is_synthetic=True)
    assert report.accepted == 2
    assert report.rejected == 0


def test_bad_json_line_is_rejected_and_counted(tmp_path):
    conn = connect(":memory:")
    path = write_lines(tmp_path, [json.dumps(raw_alert("a1")), "{not json"])
    report = ingest_file(conn, path, is_synthetic=True)
    assert report.accepted == 1
    assert report.rejected == 1
    assert report.rejections[0][0] == 2


def test_invalid_alert_is_rejected(tmp_path):
    conn = connect(":memory:")
    path = write_lines(tmp_path, [json.dumps({"id": "x"})])
    report = ingest_file(conn, path, is_synthetic=True)
    assert report.accepted == 0
    assert report.rejected == 1


def test_duplicate_is_counted_separately(tmp_path):
    conn = connect(":memory:")
    line = json.dumps(raw_alert("a1"))
    path = write_lines(tmp_path, [line, line])
    report = ingest_file(conn, path, is_synthetic=True)
    assert report.accepted == 1
    assert report.duplicates == 1
    assert report.rejected == 0


def test_blank_lines_are_ignored(tmp_path):
    conn = connect(":memory:")
    path = write_lines(tmp_path, ["", json.dumps(raw_alert("a1")), ""])
    report = ingest_file(conn, path, is_synthetic=True)
    assert report.accepted == 1
    assert report.rejected == 0


def test_is_synthetic_flag_is_applied_to_stored_alerts(tmp_path):
    conn = connect(":memory:")
    path = write_lines(tmp_path, [json.dumps(raw_alert("a1"))])
    ingest_file(conn, path, is_synthetic=False)
    assert get_alert(conn, "a1").is_synthetic is False

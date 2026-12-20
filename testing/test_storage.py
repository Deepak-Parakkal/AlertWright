"""Tests for SQLite storage: round trip, duplicates, injection safety, persistence."""

import pytest

from ai_triage.models import Alert
from ai_triage.storage import DuplicateAlertError, connect, get_alert, save_alert


def make_alert(alert_id="t1"):
    return Alert(
        alert_id=alert_id,
        timestamp="2026-12-20T10:00:00Z",
        rule_id="100001",
        rule_level=7,
        rule_description="test",
        agent_name="lab",
        is_synthetic=True,
    )


def test_saved_alert_round_trips_unchanged():
    conn = connect(":memory:")
    alert = make_alert()
    save_alert(conn, alert)
    assert get_alert(conn, "t1") == alert


def test_unknown_alert_returns_none():
    conn = connect(":memory:")
    assert get_alert(conn, "missing") is None


def test_duplicate_alert_id_is_rejected():
    conn = connect(":memory:")
    save_alert(conn, make_alert())
    with pytest.raises(DuplicateAlertError):
        save_alert(conn, make_alert())


def test_sql_injection_text_is_stored_as_plain_data():
    conn = connect(":memory:")
    evil = make_alert("x'; DROP TABLE alerts; --")
    save_alert(conn, evil)
    save_alert(conn, make_alert("t2"))
    count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    assert count == 2
    assert get_alert(conn, "x'; DROP TABLE alerts; --") == evil


def test_alert_survives_reconnect(tmp_path):
    db_file = str(tmp_path / "alerts.db")
    conn = connect(db_file)
    save_alert(conn, make_alert())
    conn.close()
    reopened = connect(db_file)
    assert get_alert(reopened, "t1") == make_alert()

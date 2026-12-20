"""SQLite storage for validated alerts."""

import sqlite3

from ai_triage.models import Alert


class DuplicateAlertError(ValueError):
    """Raised when an alert_id is already stored."""


SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    alert_id     TEXT PRIMARY KEY,
    timestamp    TEXT NOT NULL,
    rule_id      TEXT NOT NULL,
    rule_level   INTEGER NOT NULL,
    agent_name   TEXT NOT NULL,
    is_synthetic INTEGER NOT NULL,
    record_json  TEXT NOT NULL
)
"""


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.execute(SCHEMA)
    conn.commit()
    return conn


def save_alert(conn: sqlite3.Connection, alert: Alert) -> None:
    """Store one alert. Values are passed as parameters, never pasted into SQL."""
    try:
        conn.execute(
            "INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                alert.alert_id,
                alert.timestamp.isoformat(),
                alert.rule_id,
                alert.rule_level,
                alert.agent_name,
                int(alert.is_synthetic),
                alert.model_dump_json(),
            ),
        )
        conn.commit()
    except sqlite3.IntegrityError as exc:
        raise DuplicateAlertError(alert.alert_id) from exc


def get_alert(conn: sqlite3.Connection, alert_id: str) -> Alert | None:
    row = conn.execute(
        "SELECT record_json FROM alerts WHERE alert_id = ?", (alert_id,)
    ).fetchone()
    if row is None:
        return None
    return Alert.model_validate_json(row[0])

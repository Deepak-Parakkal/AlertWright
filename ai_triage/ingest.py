"""Read a Wazuh alerts file (one JSON object per line) into storage."""

import json
import sqlite3
from dataclasses import dataclass, field

from ai_triage.normalizer import NormalizationError, normalize
from ai_triage.storage import DuplicateAlertError, save_alert


@dataclass
class IngestReport:
    accepted: int = 0
    duplicates: int = 0
    rejected: int = 0
    rejections: list[tuple[int, str]] = field(default_factory=list)  # (line number, short reason)


def _short(exc: Exception) -> str:
    """First line only, capped, so hostile log text cannot flood the report."""
    text = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
    return text[:200]


def ingest_file(conn: sqlite3.Connection, path: str, *, is_synthetic: bool) -> IngestReport:
    """Store every valid alert; count duplicates and rejects instead of dropping them silently."""
    report = IngestReport()
    with open(path, encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
                alert = normalize(raw, is_synthetic=is_synthetic)
                save_alert(conn, alert)
            except json.JSONDecodeError:
                report.rejected += 1
                report.rejections.append((line_no, "not valid JSON"))
            except NormalizationError as exc:
                report.rejected += 1
                report.rejections.append((line_no, _short(exc)))
            except DuplicateAlertError:
                report.duplicates += 1
            else:
                report.accepted += 1
    return report

"""Tests for the Alert model: good data passes, bad data is rejected."""

import pytest
from pydantic import ValidationError

from ai_triage.models import Alert


def valid_fields():
    return dict(
        alert_id="t1",
        timestamp="2026-12-20T10:00:00Z",
        rule_id="100001",
        rule_level=7,
        rule_description="test",
        agent_name="lab",
        is_synthetic=True,
    )


def test_valid_alert_is_accepted():
    alert = Alert(**valid_fields())
    assert alert.alert_id == "t1"
    assert alert.is_synthetic is True


def test_missing_is_synthetic_is_rejected():
    fields = valid_fields()
    del fields["is_synthetic"]
    with pytest.raises(ValidationError):
        Alert(**fields)


def test_empty_alert_id_is_rejected():
    fields = valid_fields()
    fields["alert_id"] = ""
    with pytest.raises(ValidationError):
        Alert(**fields)


@pytest.mark.parametrize("bad_level", [-1, 16])
def test_rule_level_out_of_range_is_rejected(bad_level):
    fields = valid_fields()
    fields["rule_level"] = bad_level
    with pytest.raises(ValidationError):
        Alert(**fields)


def test_unknown_field_is_rejected():
    fields = valid_fields()
    fields["surprise"] = "x"
    with pytest.raises(ValidationError):
        Alert(**fields)


def test_alert_cannot_be_modified_after_creation():
    alert = Alert(**valid_fields())
    with pytest.raises(ValidationError):
        alert.rule_level = 15


def test_invalid_timestamp_is_rejected():
    fields = valid_fields()
    fields["timestamp"] = "not-a-date"
    with pytest.raises(ValidationError):
        Alert(**fields)

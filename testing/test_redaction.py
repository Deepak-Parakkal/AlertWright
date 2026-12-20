"""Tests for redaction: sensitive values are replaced consistently, limits are documented."""

from ai_triage.redaction import Redactor

LOG = "Failed password for invalid user testuser from 192.0.2.10 port 50000 ssh2"


def test_ipv4_is_replaced():
    assert Redactor().redact(LOG) == (
        "Failed password for invalid user testuser from <IP_1> port 50000 ssh2"
    )


def test_same_value_gets_same_placeholder():
    assert Redactor().redact("192.0.2.10 then 192.0.2.10") == "<IP_1> then <IP_1>"


def test_different_values_get_different_placeholders():
    assert Redactor().redact("192.0.2.10 and 192.0.2.11") == "<IP_1> and <IP_2>"


def test_email_is_replaced():
    assert Redactor().redact("contact admin@example.com now") == "contact <EMAIL_1> now"


def test_known_host_name_is_replaced_everywhere():
    redactor = Redactor(known_names=["lab-synthetic"])
    out = redactor.redact("agent lab-synthetic reported; lab-synthetic is quiet")
    assert out == "agent <HOST_1> reported; <HOST_1> is quiet"


def test_original_values_never_appear_in_output():
    redactor = Redactor(known_names=["lab-synthetic"])
    out = redactor.redact("lab-synthetic: user a@b.org from 192.0.2.10")
    for secret in ("lab-synthetic", "a@b.org", "192.0.2.10"):
        assert secret not in out


def test_mapping_allows_local_restore():
    redactor = Redactor()
    redactor.redact(LOG)
    assert redactor.mapping["<IP_1>"] == "192.0.2.10"


def test_text_without_sensitive_values_is_unchanged():
    assert Redactor().redact("sshd: authentication failed.") == "sshd: authentication failed."


def test_usernames_are_not_yet_detected_known_limitation():
    out = Redactor().redact("invalid user testuser")
    assert "testuser" in out  # documents a gap; flip this test when usernames are handled

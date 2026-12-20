"""Turn a raw Wazuh alert (a dict) into a validated Alert."""

from pydantic import ValidationError

from ai_triage.models import Alert


class NormalizationError(ValueError):
    """Raised when a raw alert is missing fields or fails validation."""


def normalize(raw: dict, *, is_synthetic: bool) -> Alert:
    """Validate a raw alert. is_synthetic is decided by our code, never read from the log data."""
    if not isinstance(raw, dict):
        raise NormalizationError("alert must be a JSON object")
    rule = raw.get("rule")
    agent = raw.get("agent")
    if not isinstance(rule, dict) or not isinstance(agent, dict):
        raise NormalizationError("alert needs 'rule' and 'agent' objects")
    mitre = rule.get("mitre")
    mitre_ids = mitre.get("id", []) if isinstance(mitre, dict) else []
    try:
        return Alert(
            alert_id=raw.get("id"),
            timestamp=raw.get("timestamp"),
            rule_id=rule.get("id"),
            rule_level=rule.get("level"),
            rule_description=rule.get("description"),
            agent_name=agent.get("name"),
            mitre_ids=mitre_ids,
            full_log=raw.get("full_log", ""),
            is_synthetic=is_synthetic,
        )
    except ValidationError as exc:
        raise NormalizationError(str(exc)) from exc

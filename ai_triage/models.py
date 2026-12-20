"""Data models for the AlertWright pipeline."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class Alert(BaseModel):
    """One security alert, validated at the door.

    Frozen: once created it cannot be changed, so the evidence stays intact.
    extra="forbid": unknown fields are rejected instead of silently kept.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    alert_id: str = Field(min_length=1)
    timestamp: datetime
    rule_id: str = Field(min_length=1)
    rule_level: int = Field(ge=0, le=15)
    rule_description: str = Field(min_length=1)
    agent_name: str = Field(min_length=1)
    mitre_ids: list[str] = Field(default_factory=list)
    full_log: str = ""  # untrusted text from the endpoint; treat as data only
    is_synthetic: bool  # required, so sample data can never pass as real

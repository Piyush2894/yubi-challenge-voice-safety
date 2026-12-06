"""Transcript ingestion and canonicalization schemas."""

import hashlib
import json
import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class SpeakerRole(StrEnum):
    """Allowed speaker roles in a voice transcript."""

    USER = "user"
    AGENT = "agent"
    SYSTEM = "system"


def _normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


_CALL_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


class TranscriptMessage(BaseModel):
    """Single conversational turn inside a call transcript."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    speaker: SpeakerRole
    text: str = Field(..., max_length=20000)
    timestamp: datetime
    message_index: int | None = Field(default=None, ge=0)

    @field_validator("speaker", mode="before")
    @classmethod
    def normalize_speaker(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("timestamp")
    @classmethod
    def normalize_timestamp(cls, value: datetime) -> datetime:
        return _normalize_utc(value)


class TranscriptIngestRequest(BaseModel):
    """Validated transcript submission payload for one voice call."""

    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(..., min_length=1, max_length=128)
    agent_id: str = Field(default="default-voice-agent", min_length=1, max_length=128)
    channel: str = Field(default="voice", min_length=1, max_length=64)
    started_at: datetime
    ended_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    messages: list[TranscriptMessage] = Field(..., min_length=1, max_length=2000)

    @field_validator("call_id", "agent_id", "channel", mode="before")
    @classmethod
    def strip_identifiers(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip()
        return value

    @field_validator("call_id")
    @classmethod
    def validate_call_id(cls, value: str) -> str:
        if not _CALL_ID_PATTERN.match(value):
            raise ValueError(
                "call_id must be 1-128 chars using only letters, digits, '.', '_', ':', or '-'"
            )
        return value

    @field_validator("started_at")
    @classmethod
    def normalize_started_at(cls, value: datetime) -> datetime:
        return _normalize_utc(value)

    @field_validator("ended_at")
    @classmethod
    def normalize_ended_at(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return _normalize_utc(value)

    @model_validator(mode="after")
    def validate_temporal_bounds(self) -> "TranscriptIngestRequest":
        if self.ended_at is not None and self.ended_at < self.started_at:
            raise ValueError("ended_at cannot be earlier than started_at")
        for idx, msg in enumerate(self.messages):
            if msg.message_index is None:
                msg.message_index = idx
        return self

    def canonical_payload_hash(self) -> str:
        """Compute deterministic SHA-256 hash of canonicalized call content."""
        canonical = {
            "call_id": self.call_id,
            "agent_id": self.agent_id,
            "channel": self.channel,
            "started_at": self.started_at.isoformat(),
            "ended_at": self.ended_at.isoformat() if self.ended_at else None,
            "messages": [
                {
                    "message_index": m.message_index,
                    "speaker": m.speaker.value,
                    "text": m.text,
                    "timestamp": m.timestamp.isoformat(),
                }
                for m in self.messages
            ],
        }
        encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4
from pydantic import BaseModel, Field, ConfigDict


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class IncidentStatus(str, Enum):
    open = "open"
    investigating = "investigating"
    monitoring = "monitoring"
    resolved = "resolved"


class EventCreate(BaseModel):
    occurred_at: datetime = Field(default_factory=utcnow)
    source: str = Field(min_length=1, max_length=120)
    service: str = Field(min_length=1, max_length=120)
    kind: str = Field(default="note", min_length=1, max_length=80)
    message: str = Field(min_length=1, max_length=5000)
    severity: str = Field(default="info", pattern="^(info|warning|error|critical)$")
    deployment_id: str | None = Field(default=None, max_length=200)


class Event(EventCreate):
    id: str = Field(default_factory=lambda: str(uuid4()))


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    summary: str = Field(default="", max_length=5000)
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    affected_services: list[str] = Field(default_factory=list, max_length=100)


class IncidentUpdate(BaseModel):
    status: IncidentStatus | None = None
    summary: str | None = Field(default=None, max_length=5000)


class Incident(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str = Field(default_factory=lambda: str(uuid4()))
    title: str
    summary: str = ""
    severity: str = "medium"
    status: IncidentStatus = IncidentStatus.open
    affected_services: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    events: list[Event] = Field(default_factory=list)

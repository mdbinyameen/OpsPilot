from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class IncidentStatus(str, Enum):
    open = "open"
    investigating = "investigating"
    monitoring = "monitoring"
    resolved = "resolved"


class ActionItemStatus(str, Enum):
    open = "open"
    done = "done"


class ActionItem(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    description: str = Field(min_length=1, max_length=500)
    owner: str = ""
    status: ActionItemStatus = ActionItemStatus.open
    due_at: datetime | None = None


class ClaimStatus(str, Enum):
    proposed = "proposed"
    supported = "supported"
    rejected = "rejected"


class Claim(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    statement: str = Field(min_length=1, max_length=1000)
    status: ClaimStatus = ClaimStatus.proposed
    evidence_ids: list[str] = Field(default_factory=list, max_length=100)
    owner: str = ""
    created_at: datetime = Field(default_factory=utcnow)


class EventCreate(BaseModel):
    occurred_at: datetime = Field(default_factory=utcnow)
    source: str = Field(min_length=1, max_length=120)
    service: str = Field(min_length=1, max_length=120)
    kind: str = Field(default="note", min_length=1, max_length=80)
    message: str = Field(min_length=1, max_length=5000)
    severity: str = Field(default="info", pattern="^(info|warning|error|critical)$")
    deployment_id: str | None = Field(default=None, max_length=200)
    external_ref: str | None = Field(default=None, max_length=500)
    captured_by: str = Field(default="manual", max_length=120)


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
    owner: str | None = Field(default=None, max_length=120)
    action_items: list[ActionItem] | None = None
    claims: list[Claim] | None = None


class Incident(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str = Field(default_factory=lambda: str(uuid4()))
    title: str
    summary: str = ""
    severity: str = "medium"
    status: IncidentStatus = IncidentStatus.open
    affected_services: list[str] = Field(default_factory=list)
    owner: str = ""
    action_items: list[ActionItem] = Field(default_factory=list)
    claims: list[Claim] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    events: list[Event] = Field(default_factory=list)


class SecuritySeverity(str, Enum):
    unknown = "unknown"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Asset(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    name: str = Field(min_length=1, max_length=200)
    kind: str = Field(default="service", max_length=80)
    environment: str = Field(default="production", max_length=80)
    owner: str = Field(default="", max_length=120)
    repository: str | None = Field(default=None, max_length=500)
    deployed_version: str | None = Field(default=None, max_length=200)
    internet_facing: bool = False
    external_ref: str | None = Field(default=None, max_length=500)


class VulnerabilityFinding(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    cve_id: str = Field(min_length=3, max_length=40)
    title: str = Field(default="", max_length=300)
    severity: SecuritySeverity = SecuritySeverity.unknown
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    package: str = Field(default="", max_length=300)
    installed_version: str = Field(default="", max_length=200)
    fixed_version: str | None = Field(default=None, max_length=200)
    affected_assets: list[str] = Field(default_factory=list, max_length=500)
    known_exploited: bool = False
    detected_at: datetime = Field(default_factory=utcnow)
    source: str = Field(default="scanner", max_length=120)
    external_ref: str | None = Field(default=None, max_length=500)


class SBOMComponent(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    asset_id: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=300)
    version: str = Field(default="", max_length=200)
    purl: str | None = Field(default=None, max_length=500)
    ecosystem: str = Field(default="", max_length=80)
    supplier: str = Field(default="", max_length=200)
    licenses: list[str] = Field(default_factory=list, max_length=100)
    source: str = Field(default="sbom", max_length=120)
    external_ref: str | None = Field(default=None, max_length=500)


class SBOMRecord(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    asset_id: str = Field(min_length=1, max_length=200)
    format: str = Field(default="cyclonedx", max_length=80)
    generated_at: datetime = Field(default_factory=utcnow)
    source: str = Field(default="sbom", max_length=120)
    external_ref: str | None = Field(default=None, max_length=500)
    components: list[SBOMComponent] = Field(default_factory=list, max_length=10000)


class PQCStatus(str, Enum):
    unknown = "unknown"
    inventory_needed = "inventory_needed"
    inventory_complete = "inventory_complete"
    migration_planned = "migration_planned"
    hybrid = "hybrid"
    pqc = "pqc"
    not_applicable = "not_applicable"


class CryptographicAsset(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    name: str = Field(min_length=1, max_length=200)
    kind: str = Field(default="certificate", max_length=80)
    algorithm: str = Field(default="", max_length=120)
    key_type: str = Field(default="", max_length=120)
    key_size: int | None = Field(default=None, ge=0)
    endpoint: str | None = Field(default=None, max_length=500)
    certificate_not_after: datetime | None = None
    pqc_status: PQCStatus = PQCStatus.unknown
    migration_owner: str = Field(default="", max_length=120)
    migration_target: str = Field(default="", max_length=200)
    data_retention_years: int | None = Field(default=None, ge=0)
    source: str = Field(default="inventory", max_length=120)
    external_ref: str | None = Field(default=None, max_length=500)


class ActionStatus(str, Enum):
    PROPOSED = "proposed"
    VALIDATING = "validating"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    EXECUTING = "executing"
    VERIFYING = "verifying"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    REJECTED = "rejected"
    CANCELLED = "cancelled"
    ROLLBACK_PENDING = "rollback_pending"
    ROLLED_BACK = "rolled_back"
    ROLLBACK_FAILED = "rollback_failed"


class Action(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    description: str = Field(min_length=1, max_length=500)
    owner: str = ""
    status: ActionStatus = ActionStatus.PROPOSED
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    status_reason: str | None = None
    status_details: dict[str, str] = Field(default_factory=dict)

    # For idempotency support
    idempotency_key: str | None = Field(default=None)
    execution_environment: str = Field(default="live")

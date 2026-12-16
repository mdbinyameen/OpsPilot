import hashlib
import hmac
import os
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .approval import require_mutation_approval
from .containment import (
    ContainmentActionType,
    ContainmentProposal,
    ContainmentRecord,
    ContainmentStatus,
    ContainmentStore,
    KubernetesContainmentAdapter,
    validate_target,
)
from .evidence import EvidenceStore
from .intelligence import build_investigation, render_markdown
from .models import (
    Asset,
    CryptographicAsset,
    Event,
    EventCreate,
    Incident,
    IncidentCreate,
    IncidentUpdate,
    SBOMRecord,
    VulnerabilityFinding,
)
from .security import SecurityStore
from .store import IncidentStore

app = FastAPI(
    title="OpsPilot API", version="0.1.0", description="Local-first incident intelligence API."
)
database = os.getenv("OPSPILOT_DB", "opspilot.db")
store = IncidentStore(database)
evidence_store = EvidenceStore(database)
security_store = SecurityStore(database)
containment_store = ContainmentStore(database)
containment_adapter = KubernetesContainmentAdapter(os.getenv("OPSPILOT_KUBECTL", "kubectl"))

app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in os.getenv("OPSPILOT_CORS_ORIGINS", "*").split(",")],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def require_approver_key(x_approver_key: str | None = Header(default=None)):
    approver_key = os.getenv("OPSPILOT_APPROVER_KEY")
    agent_key = os.getenv("OPSPILOT_API_KEY")
    if not approver_key:
        raise HTTPException(status_code=503, detail="Separate approver key is not configured")
    if agent_key and approver_key == agent_key:
        raise HTTPException(status_code=503, detail="Approver key must differ from agent API key")
    if not hmac.compare_digest(x_approver_key or "", approver_key):
        raise HTTPException(status_code=401, detail="Invalid approver key")


def require_api_key(x_api_key: str | None = Header(default=None)):
    import hmac

    expected = os.getenv("OPSPILOT_API_KEY")
    if expected and (not hmac.compare_digest(x_api_key or "", expected)):
        raise HTTPException(status_code=401, detail="Invalid API key")


@app.get("/health")
def health():
    return {"status": "ok", "service": "opspilot-api"}


class ContainmentApproval(BaseModel):
    approver: str = Field(min_length=1, max_length=120)
    execute_immediately: bool = True
    force_live: bool = False


@app.post(
    "/containment/propose",
    response_model=ContainmentRecord,
    status_code=201,
    dependencies=[Depends(require_api_key)],
)
def propose_containment(payload: ContainmentProposal):
    get_or_404(payload.incident_id)
    valid_fingerprints = {
        item.get("fingerprint") for item in evidence_store.list_evidence(payload.incident_id)
    }
    if not any(evidence_id in valid_fingerprints for evidence_id in payload.evidence_ids):
        raise HTTPException(
            status_code=422, detail="At least one evidence_id must reference recorded evidence"
        )
    try:
        validate_target(payload.action_type, payload.target_identifier)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record = ContainmentRecord(
        id=f"cnt-{uuid.uuid4().hex[:12]}",
        proposed_by="mcp-agent",
        **payload.model_dump(),
    )
    if payload.action_type == ContainmentActionType.K8S_SCALE_ZERO:
        if payload.dry_run:
            parts = payload.target_identifier.strip().split("/", 1)
            if len(parts) != 2:
                raise HTTPException(
                    status_code=422, detail="Scale-zero target must use namespace/deployment"
                )
            namespace, deployment = parts
            record.rollback_payload = {
                "execute_args": [],
                "rollback_args": [],
                "evidence": "dry run: no infrastructure command or rollback command was created",
            }
        else:
            try:
                execute, rollback, evidence = containment_adapter.scale_zero(record)
            except (RuntimeError, ValueError) as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            record.rollback_payload = {
                "execute_args": execute,
                "rollback_args": rollback,
                "evidence": evidence,
            }
    else:
        if payload.dry_run:
            record.rollback_payload = {
                "execute_args": [],
                "rollback_args": [],
                "execute_input": None,
                "evidence": "dry run: no infrastructure command or rollback command was created",
            }
        else:
            execute, rollback, manifest = containment_adapter.quarantine_namespace(record)
            record.rollback_payload = {
                "execute_args": execute,
                "execute_input": manifest,
                "rollback_args": rollback,
            }
    return containment_store.create(record)


@app.get(
    "/containment/{containment_id}",
    response_model=ContainmentRecord,
    dependencies=[Depends(require_api_key)],
)
def get_containment(containment_id: str):
    record = containment_store.get(containment_id)
    if not record:
        raise HTTPException(status_code=404, detail="Containment proposal not found")
    return record


@app.post(
    "/containment/{containment_id}/approve",
    response_model=ContainmentRecord,
    dependencies=[Depends(require_api_key), Depends(require_approver_key)],
)
def approve_containment(containment_id: str, approval: ContainmentApproval):
    record = containment_store.get(containment_id)
    if not record:
        raise HTTPException(status_code=404, detail="Containment proposal not found")
    if record.status != ContainmentStatus.PENDING_APPROVAL:
        raise HTTPException(status_code=409, detail="Containment proposal is not pending approval")

    record.status = ContainmentStatus.APPROVED
    record.approved_by = approval.approver
    if approval.execute_immediately:
        dry_run = record.dry_run and not approval.force_live
        if not dry_run:
            record.dry_run = False
        if dry_run:
            record.status = ContainmentStatus.EXECUTED
            record.execution_output = "[DRY-RUN] No infrastructure command was executed"
            record.executed_at = datetime.now(timezone.utc)
            record.rollback_due_at = record.executed_at + timedelta(minutes=record.ttl_minutes)
        else:
            if record.action_type == ContainmentActionType.K8S_SCALE_ZERO:
                try:
                    execute, rollback, evidence = containment_adapter.scale_zero(record)
                except (RuntimeError, ValueError) as exc:
                    raise HTTPException(status_code=422, detail=str(exc)) from exc
                record.rollback_payload = {
                    "execute_args": execute,
                    "rollback_args": rollback,
                    "evidence": evidence,
                }
            if record.action_type == ContainmentActionType.K8S_QUARANTINE_NAMESPACE:
                execute, rollback, manifest = containment_adapter.quarantine_namespace(record)
                record.rollback_payload = {
                    "execute_args": execute,
                    "execute_input": manifest,
                    "rollback_args": rollback,
                }
            success, output = containment_adapter.execute(
                record.rollback_payload["execute_args"],
                record.rollback_payload.get("execute_input"),
            )
            record.execution_output = output
            record.executed_at = datetime.now(timezone.utc) if success else None
            record.rollback_due_at = (
                record.executed_at + timedelta(minutes=record.ttl_minutes) if success else None
            )
            record.status = ContainmentStatus.EXECUTED if success else ContainmentStatus.FAILED
    return containment_store.save(record)


@app.post(
    "/containment/{containment_id}/rollback",
    response_model=ContainmentRecord,
    dependencies=[Depends(require_api_key), Depends(require_approver_key)],
)
def rollback_containment(containment_id: str, operator: str):
    record = containment_store.get(containment_id)
    if not record:
        raise HTTPException(status_code=404, detail="Containment proposal not found")
    if record.status != ContainmentStatus.EXECUTED:
        raise HTTPException(status_code=409, detail="Only executed containment can be rolled back")
    rollback_args = record.rollback_payload.get("rollback_args", [])
    if record.dry_run or not rollback_args:
        prefix = record.execution_output or ""
        record.execution_output = (prefix + "\nRollback: no infrastructure command was run").strip()
        record.status = ContainmentStatus.ROLLED_BACK
        return containment_store.save(record)
    success, output = containment_adapter.execute(rollback_args)
    prefix = record.execution_output or ""
    record.execution_output = (prefix + "\nRollback by " + operator + ": " + output).strip()
    if not success:
        record.status = ContainmentStatus.ROLLBACK_FAILED
        return containment_store.save(record)
    if record.action_type == ContainmentActionType.K8S_SCALE_ZERO:
        verified, verification = containment_adapter.verify_scale_ready(record)
        record.verification_output = verification
        record.status = ContainmentStatus.ROLLED_BACK if verified else ContainmentStatus.ROLLBACK_FAILED
    else:
        record.status = ContainmentStatus.ROLLED_BACK
    return containment_store.save(record)


@app.post(
    "/containment/{containment_id}/keep",
    response_model=ContainmentRecord,
    dependencies=[Depends(require_api_key), Depends(require_approver_key)],
)
def keep_containment(containment_id: str, approver: str):
    record = containment_store.get(containment_id)
    if not record:
        raise HTTPException(status_code=404, detail="Containment proposal not found")
    if record.dry_run or record.status != ContainmentStatus.EXECUTED:
        raise HTTPException(status_code=409, detail="Only live executed containment can be kept")
    record.status = ContainmentStatus.KEPT
    record.kept_by = approver
    record.kept_at = datetime.now(timezone.utc)
    record.rollback_due_at = None
    return containment_store.save(record)


@app.post("/security/assets", status_code=201, dependencies=[Depends(require_api_key)])
def add_security_asset(payload: Asset):
    data = payload.model_dump(mode="json")
    evidence_store.audit(None, "security.asset.add", "api", data)
    return security_store.save_asset(data)


@app.get("/security/assets", dependencies=[Depends(require_api_key)])
def list_security_assets():
    return security_store.list_assets()


@app.post("/security/vulnerabilities", status_code=201, dependencies=[Depends(require_api_key)])
def add_vulnerability(payload: VulnerabilityFinding):
    data = payload.model_dump(mode="json")
    evidence_store.audit(None, "security.vulnerability.add", "api", data)
    return security_store.save_vulnerability(data)


@app.get("/security/vulnerabilities", dependencies=[Depends(require_api_key)])
def list_vulnerabilities():
    return security_store.list_vulnerabilities()


@app.post("/security/sbom", status_code=201, dependencies=[Depends(require_api_key)])
def add_sbom(payload: SBOMRecord):
    data = payload.model_dump(mode="json")
    evidence_store.audit(None, "security.sbom.add", "api", data)
    return security_store.save_sbom(data)


@app.get("/security/sbom", dependencies=[Depends(require_api_key)])
def list_sboms():
    return security_store.list_sboms()


@app.post("/security/cryptography", status_code=201, dependencies=[Depends(require_api_key)])
def add_crypto_asset(payload: CryptographicAsset):
    data = payload.model_dump(mode="json")
    evidence_store.audit(None, "security.crypto.add", "api", data)
    return security_store.save_crypto_asset(data)


@app.get("/security/cryptography", dependencies=[Depends(require_api_key)])
def list_crypto_assets():
    return security_store.list_crypto_assets()


@app.get("/security/summary", dependencies=[Depends(require_api_key)])
def security_summary():
    return security_store.summary()


@app.get("/incidents", response_model=list[Incident], dependencies=[Depends(require_api_key)])
def list_incidents(
    status: str | None = None, severity: str | None = None, limit: int = 100, offset: int = 0
):
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 500")
    if offset < 0:
        raise HTTPException(status_code=422, detail="offset must be zero or greater")
    if status not in (None, "open", "investigating", "monitoring", "resolved"):
        raise HTTPException(status_code=422, detail="Invalid incident status")
    if severity not in (None, "low", "medium", "high", "critical"):
        raise HTTPException(status_code=422, detail="Invalid incident severity")
    return store.list(status=status, severity=severity, limit=limit, offset=offset)


@app.post("/incidents", response_model=Incident, status_code=201, dependencies=[Depends(require_api_key)])
def create_incident(payload: IncidentCreate):
    return store.create(Incident(**payload.model_dump()))


def get_or_404(incident_id: str) -> Incident:
    incident = store.get(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@app.get("/incidents/{incident_id}/evidence", dependencies=[Depends(require_api_key)])
def list_evidence(incident_id: str):
    get_or_404(incident_id)
    return evidence_store.list_evidence(incident_id)


@app.get("/incidents/{incident_id}/audit", dependencies=[Depends(require_api_key)])
def list_audit(incident_id: str):
    get_or_404(incident_id)
    return evidence_store.audit_list(incident_id)


@app.get("/incidents/{incident_id}", response_model=Incident, dependencies=[Depends(require_api_key)])
def get_incident(incident_id: str):
    return get_or_404(incident_id)


@app.patch("/incidents/{incident_id}", response_model=Incident, dependencies=[Depends(require_api_key)])
def update_incident(incident_id: str, payload: IncidentUpdate, approved: bool = True):
    if (
        payload.status is not None
        or payload.summary is not None
        or payload.owner is not None
        or (payload.action_items is not None)
        or (payload.claims is not None)
    ):
        require_mutation_approval("incident.update", approved)
    incident = get_or_404(incident_id)
    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(incident, key, value)
    return store.save(incident)


@app.delete("/incidents/{incident_id}", status_code=204, dependencies=[Depends(require_api_key)])
def delete_incident(incident_id: str):
    get_or_404(incident_id)
    store.delete(incident_id)


@app.post("/incidents/{incident_id}/events", response_model=Event, status_code=201, dependencies=[Depends(require_api_key)])
def add_event(incident_id: str, payload: EventCreate):
    incident = get_or_404(incident_id)
    event = Event(**payload.model_dump())
    normalized = evidence_store.add_evidence(incident_id, event.model_dump(mode="json"))
    incident.events.append(event)
    store.save(incident)
    evidence_store.audit(incident_id, "evidence.add", normalized["captured_by"], normalized)
    return event


@app.post("/incidents/{incident_id}/webhooks/events", response_model=Event, status_code=201)
async def add_signed_webhook_event(
    incident_id: str, request: Request, x_webhook_signature: str | None = Header(default=None)
):
    incident = get_or_404(incident_id)
    secret = os.getenv("OPSPILOT_WEBHOOK_SECRET")
    if not secret:
        raise HTTPException(status_code=503, detail="Webhook ingestion is not configured")
    body = await request.body()
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    supplied = (x_webhook_signature or "").removeprefix("sha256=").strip()
    if not hmac.compare_digest(supplied, digest):
        raise HTTPException(status_code=401, detail="Invalid webhook signature")
    try:
        payload = EventCreate.model_validate_json(body)
    except Exception as exc:
        raise HTTPException(status_code=422, detail="Invalid webhook event payload") from exc
    event = Event(**payload.model_dump())
    normalized = evidence_store.add_evidence(incident_id, event.model_dump(mode="json"))
    incident.events.append(event)
    store.save(incident)
    evidence_store.audit(incident_id, "evidence.webhook", normalized["captured_by"], normalized)
    return event


@app.get("/incidents/{incident_id}/report", dependencies=[Depends(require_api_key)])
def investigation_report(incident_id: str):
    return build_investigation(get_or_404(incident_id))


@app.get("/incidents/{incident_id}/report.md", dependencies=[Depends(require_api_key)])
def markdown_report(incident_id: str):
    from fastapi.responses import PlainTextResponse

    return PlainTextResponse(render_markdown(build_investigation(get_or_404(incident_id))))


@app.post("/containment/sweep-expired", dependencies=[Depends(require_api_key), Depends(require_approver_key)])
def sweep_expired_containment():
    records = containment_store.list_executable_due(datetime.now(timezone.utc))
    rolled_back = []
    for record in records:
        rollback_args = record.rollback_payload.get("rollback_args", [])
        if record.dry_run or not rollback_args:
            prefix = record.execution_output or ""
            record.execution_output = (prefix + "\nTTL expiry: no infrastructure command was run").strip()
            record.status = ContainmentStatus.ROLLED_BACK
            containment_store.save(record)
            rolled_back.append(record)
            continue
        success, output = containment_adapter.execute(rollback_args)
        prefix = record.execution_output or ""
        record.execution_output = (prefix + "\nAutomatic TTL rollback: " + output).strip()
        if not success:
            record.status = ContainmentStatus.ROLLBACK_FAILED
            containment_store.save(record)
            rolled_back.append(record)
            continue
        if record.action_type == ContainmentActionType.K8S_SCALE_ZERO:
            verified, verification = containment_adapter.verify_scale_ready(record)
            record.verification_output = verification
            record.status = ContainmentStatus.ROLLED_BACK if verified else ContainmentStatus.ROLLBACK_FAILED
        else:
            record.status = ContainmentStatus.ROLLED_BACK
        containment_store.save(record)
        rolled_back.append(record)
    return {"rolled_back": len(rolled_back), "records": rolled_back}

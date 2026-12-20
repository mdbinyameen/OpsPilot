import hashlib
import hmac
import logging
import os
import uuid
from contextlib import asynccontextmanager
from threading import Event as ThreadEvent
from threading import Thread

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .approval import require_mutation_approval
from .containment import (
    Conflict,
    ContainmentProposal,
    ContainmentRecord,
    ContainmentStatus,
    ContainmentStore,
    DemoScaleProvider,
    ProviderUnavailable,
    ReversibleActions,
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

database = os.getenv("OPSPILOT_DB", "opspilot.db")
store = IncidentStore(database)
evidence_store = EvidenceStore(database)
security_store = SecurityStore(database)
containment_store = ContainmentStore(database)
actions = ReversibleActions(containment_store)
logger = logging.getLogger(__name__)
worker_healthy = False


def action_service():
    # One service instance per database (tests can replace the store).
    global actions
    if actions.store is not containment_store:
        actions = ReversibleActions(containment_store)
    return actions


@asynccontextmanager
async def lifespan(app: FastAPI):
    global worker_healthy
    stop = ThreadEvent()
    interval = max(1, min(60, int(os.getenv("OPSPILOT_SWEEP_SECONDS", "5"))))

    def expiry_loop():
        global worker_healthy
        while not stop.is_set():
            try:
                action_service().sweep()
                worker_healthy = True
            except Exception:
                worker_healthy = False
                logger.exception("Reversible action recovery sweep failed")
            stop.wait(interval)

    with containment_store.exclusive_service():
        worker = Thread(target=expiry_loop, name="opspilot-expiry")
        worker.start()
        try:
            yield
        finally:
            stop.set()
            worker.join()
            worker_healthy = False


app = FastAPI(title="OpsPilot API", version="0.2.0",
              description="Human-approved reversible infrastructure changes.", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in os.getenv("OPSPILOT_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")],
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
    return {"status": "ok", "service": "opspilot-api", "expiry_worker_healthy": worker_healthy}


class ContainmentApproval(BaseModel):
    approver: str = Field(min_length=1, max_length=120)
    plan_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    execute_immediately: bool = True
    force_live: bool = False


class ContainmentDecision(BaseModel):
    operator: str = Field(min_length=1, max_length=120)
    minutes: int = Field(default=0, ge=0, le=1440)


def action_call(call, *args, **kwargs):
    try:
        return call(*args, **kwargs)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Action not found") from exc
    except Conflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ProviderUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/containment/propose", response_model=ContainmentRecord, status_code=201,
          dependencies=[Depends(require_api_key)])
def propose_containment(payload: ContainmentProposal):
    get_or_404(payload.incident_id)
    fingerprints = {item.get("fingerprint") for item in evidence_store.list_evidence(payload.incident_id)}
    if not set(payload.evidence_ids).issubset(fingerprints):
        raise HTTPException(status_code=422, detail="Every evidence_id must reference evidence for this incident")
    record = ContainmentRecord(id=f"cnt-{uuid.uuid4().hex}", **payload.model_dump())
    return action_call(action_service().prepare, record)


@app.get("/containment", response_model=list[ContainmentRecord], dependencies=[Depends(require_api_key)])
def list_containment():
    return containment_store.list()


@app.get("/containment/demo-target", dependencies=[Depends(require_api_key)])
def demo_target():
    return DemoScaleProvider(containment_store).read("demo/web")


@app.get("/containment/{containment_id}/state", dependencies=[Depends(require_api_key)])
def observe_containment(containment_id: str):
    return action_call(action_service().observe, containment_id)


@app.get("/containment/{containment_id}", response_model=ContainmentRecord, dependencies=[Depends(require_api_key)])
def get_containment(containment_id: str):
    return action_call(action_service().get, containment_id)


@app.get("/containment/{containment_id}/audit", dependencies=[Depends(require_api_key)])
def containment_audit(containment_id: str):
    action_call(action_service().get, containment_id)
    return containment_store.audit(containment_id)


@app.post("/containment/{containment_id}/approve", response_model=ContainmentRecord,
          dependencies=[Depends(require_api_key), Depends(require_approver_key)])
def approve_containment(containment_id: str, approval: ContainmentApproval):
    if approval.force_live or not approval.execute_immediately:
        raise HTTPException(status_code=422, detail="Approval cannot alter the plan or defer execution")
    record = action_call(action_service().get, containment_id)
    if not record.dry_run and record.rollback_payload.get("mode") == "kubernetes" and not worker_healthy:
        raise HTTPException(status_code=503, detail="Expiry worker is unavailable; live execution refused")
    return action_call(action_service().approve, containment_id, approval.approver, approval.plan_digest)


@app.post("/containment/{containment_id}/rollback", response_model=ContainmentRecord,
          dependencies=[Depends(require_api_key), Depends(require_approver_key)])
def rollback_containment(containment_id: str, operator: str):
    if not operator.strip() or len(operator) > 120:
        raise HTTPException(status_code=422, detail="Operator name required (max 120 characters)")
    return action_call(action_service().rollback, containment_id, operator)


@app.post("/containment/{containment_id}/keep", response_model=ContainmentRecord,
          dependencies=[Depends(require_api_key), Depends(require_approver_key)])
def keep_containment(containment_id: str, decision: ContainmentDecision):
    return action_call(action_service().decide, containment_id, decision.operator, "keep")


@app.post("/containment/{containment_id}/extend", response_model=ContainmentRecord,
          dependencies=[Depends(require_api_key), Depends(require_approver_key)])
def extend_containment(containment_id: str, decision: ContainmentDecision):
    if decision.minutes < 1:
        raise HTTPException(status_code=422, detail="Extension must be at least one minute")
    return action_call(action_service().decide, containment_id, decision.operator, "extend", decision.minutes)


@app.post("/containment/{containment_id}/reject", response_model=ContainmentRecord,
          dependencies=[Depends(require_api_key), Depends(require_approver_key)])
def reject_containment(containment_id: str, decision: ContainmentDecision):
    return action_call(action_service().decide, containment_id, decision.operator, "reject")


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


@app.get("/follow-ups", dependencies=[Depends(require_api_key)])
def follow_ups(
    owner: str | None = None,
    unassigned: bool = False,
    overdue: bool = False,
    limit: int = 100,
    offset: int = 0,
):

    if not 1 <= limit <= 500 or offset < 0:
        raise HTTPException(422, "Use limit 1–500 and a nonnegative offset")
    if owner is not None and (unassigned or not owner.strip()):
        raise HTTPException(422, "Specify a nonempty owner or use unassigned alone")
    key = "" if unassigned else owner.strip().casefold() if owner else None
    return store.follow_ups(key, overdue, limit, offset)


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
    event.message = normalized["message"]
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
    event.message = normalized["message"]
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
    records = action_service().sweep()
    return {"rolled_back": sum(r.status == ContainmentStatus.ROLLED_BACK for r in records),
            "needs_attention": sum(r.status == ContainmentStatus.NEEDS_ATTENTION for r in records),
            "retry_pending": sum(r.status == ContainmentStatus.ROLLBACK_PENDING for r in records),
            "records": records}

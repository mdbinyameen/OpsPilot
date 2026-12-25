import asyncio
import hashlib
import hmac
import logging
import os
import uuid
from contextlib import asynccontextmanager, suppress
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from importlib.metadata import version
from pathlib import Path
from typing import Annotated

import httpx
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import slack
from .approval import require_mutation_approval
from .auth import (
    LOGIN_COOKIE,
    SESSION_COOKIE,
    SESSION_SECONDS,
    Principal,
    auth_store,
    begin_login,
    check_oidc_settings,
    digest,
    finish_login,
    oidc_enabled,
    require_same_origin,
    secure_cookies,
)
from .containment import (
    ContainmentProposal,
    ContainmentRecord,
    ContainmentStatus,
    ContainmentStore,
    KubernetesContainmentAdapter,
    parse_target,
    validate_guardrails,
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
from .policy import PolicyError, limits_blast_radius, load_policies, violations
from .security import SecurityStore
from .store import IncidentStore

logger = logging.getLogger(__name__)
DEFAULT_ORIGINS = "http://127.0.0.1:5173,http://localhost:5173"


async def rollback_worker(app, interval: int):
    """Enforce containment deadlines while the API runs."""
    while True:
        try:
            await asyncio.to_thread(sweep_expired, True)
            app.state.rollback_worker = "ok"
        except Exception:
            app.state.rollback_worker = "error"
            logger.exception("Containment rollback sweep failed")
        await asyncio.sleep(interval)


@asynccontextmanager
async def lifespan(app):
    check_oidc_settings()
    load_policies()  # Refuse to start with broken policies.
    sweep_interval = int(os.getenv("OPSPILOT_SWEEP_SECONDS", "30"))
    if sweep_interval < 0:
        raise ValueError("OPSPILOT_SWEEP_SECONDS must be 0 (disabled) or positive.")
    if not sweep_interval:
        async with monitoring(app):
            yield
        return
    app.state.rollback_worker = "starting"
    worker = asyncio.create_task(rollback_worker(app, sweep_interval))
    try:
        async with monitoring(app):
            yield
    finally:
        worker.cancel()
        with suppress(asyncio.CancelledError):
            await worker


@asynccontextmanager
async def monitoring(app):
    from .monitor import watch

    interval = int(os.getenv("OPSPILOT_MONITOR_SECONDS","0"))
    app.state.monitor_interval = interval
    app.state.monitor_error = False
    if not interval:
        yield
        return
    if interval < 5:
        raise ValueError("Use at least 5 seconds between checks, or 0 to disable monitoring.")
    task = asyncio.create_task(watch(app, store.database, interval, getattr(app.state,"monitor_stdio",())))
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


app = FastAPI(
    lifespan=lifespan,
    title="OpsPilot API", version=version("opspilot"), description="Local-first incident intelligence API."
)
database = os.getenv("OPSPILOT_DB", "opspilot.db")
store = IncidentStore(database)
evidence_store = EvidenceStore(database)
security_store = SecurityStore(database)
containment_store = ContainmentStore(database)
containment_adapter = KubernetesContainmentAdapter(os.getenv("OPSPILOT_KUBECTL", "kubectl"))

app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in os.getenv("OPSPILOT_CORS_ORIGINS", DEFAULT_ORIGINS).split(",")],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    # Approval buttons must not be framed by another site.
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def require_api_key(request: Request) -> Principal:
    principal = auth_store(store.database).identify(request)
    if not principal:
        raise HTTPException(status_code=401, detail="Invalid API key")
    if principal.role == "viewer" and request.method not in {"GET", "HEAD"}:
        raise HTTPException(status_code=403, detail="Your role is read-only")
    return principal


Caller = Annotated[Principal, Depends(require_api_key)]


def require_approver(principal: Caller, x_approver_key: str | None = Header(default=None)) -> Principal:
    if principal.role == "approver":
        return principal
    if x_approver_key is None and not principal.shared:
        raise HTTPException(status_code=403, detail="This needs the approver role")
    approver_key = os.getenv("OPSPILOT_APPROVER_KEY")
    if not approver_key:
        raise HTTPException(status_code=503, detail="Separate approver key is not configured")
    if approver_key == os.getenv("OPSPILOT_API_KEY"):
        raise HTTPException(status_code=503, detail="Approver key must differ from agent API key")
    if not hmac.compare_digest((x_approver_key or "").encode(), approver_key.encode()):
        raise HTTPException(status_code=401, detail="Invalid approver key")
    # A named caller stays named. Otherwise the person is whoever they say they are.
    return Principal("" if principal.shared else principal.name, "approver", shared=principal.shared)


Approver = Annotated[Principal, Depends(require_approver)]


def named(principal: Principal, claimed: str) -> Principal:
    if not principal.shared:
        return principal
    if not claimed.strip():
        raise HTTPException(status_code=422, detail="Give your name when using the shared approver key")
    return Principal(f"{claimed.strip()} (shared key)", principal.role, shared=True)


@app.get("/auth/me")
def who_am_i(request: Request):
    principal = auth_store(store.database).identify(request)
    return {
        "authenticated": principal is not None,
        "sso": oidc_enabled(),
        **(asdict(principal) if principal else {}),
    }


def start_session(request: Request, response: Response, principal: Principal, **claims):
    auth = auth_store(store.database)
    response.set_cookie(
        SESSION_COOKIE, auth.sign("session", SESSION_SECONDS, **claims),
        max_age=SESSION_SECONDS, httponly=True, samesite="lax", secure=secure_cookies(request),
    )
    evidence_store.audit(None, "auth.login", principal.name, {"role": principal.role})


class TokenLogin(BaseModel):
    token: str = Field(min_length=1, max_length=500)


@app.post("/auth/token", status_code=204)
def token_login(payload: TokenLogin, request: Request, response: Response):
    require_same_origin(request)
    principal = auth_store(store.database).by_hash(digest(payload.token))
    if not principal:
        raise HTTPException(status_code=401, detail="Invalid API key")
    start_session(request, response, principal, token=digest(payload.token))


@app.post("/auth/logout", status_code=204)
def logout(request: Request, response: Response):
    require_same_origin(request)
    response.delete_cookie(SESSION_COOKIE)


@app.get("/auth/login")
def sso_login(request: Request):
    if not oidc_enabled():
        raise HTTPException(status_code=404, detail="Single sign-on is not configured")
    try:
        url, cookie = begin_login(auth_store(store.database))
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        logger.exception("Could not read the identity provider configuration")
        raise HTTPException(status_code=502, detail="Identity provider is unavailable") from exc
    response = RedirectResponse(url, status_code=302)
    response.set_cookie(LOGIN_COOKIE, cookie, max_age=600, httponly=True, samesite="lax",
                        secure=secure_cookies(request), path="/auth")
    return response


@app.get("/auth/callback")
def sso_callback(request: Request, code: str = "", state: str = ""):
    if not oidc_enabled():
        raise HTTPException(status_code=404, detail="Single sign-on is not configured")
    try:
        principal = finish_login(
            auth_store(store.database), request.cookies.get(LOGIN_COOKIE), code, state
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        logger.exception("Sign-in failed")
        raise HTTPException(status_code=502, detail="Identity provider is unavailable") from exc
    response = RedirectResponse("/", status_code=302)
    response.delete_cookie(LOGIN_COOKIE, path="/auth")
    start_session(request, response, principal, name=principal.name, role=principal.role)
    return response


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "opspilot-api",
        "rollback_worker": getattr(app.state, "rollback_worker", "disabled"),
    }


@app.get("/ready")
def ready():
    """Readiness: the database answers."""
    try:
        containment_store.counts()
    except Exception as exc:
        logger.exception("Database is not reachable")
        raise HTTPException(status_code=503, detail="Database is not reachable") from exc
    return {"status": "ready"}


@app.get("/metrics", dependencies=[Depends(require_api_key)], response_class=PlainTextResponse)
def metrics():
    lines = [
        "# HELP opspilot_containments Containment records by status and mode.",
        "# TYPE opspilot_containments gauge",
    ]
    for status, dry_run, count in containment_store.counts():
        mode = "dry_run" if dry_run else "live"
        lines.append(f'opspilot_containments{{status="{status}",mode="{mode}"}} {count}')
    overdue = len(containment_store.list_executable_due(datetime.now(timezone.utc)))
    lines += [
        "# HELP opspilot_containments_overdue Containments past their rollback deadline.",
        "# TYPE opspilot_containments_overdue gauge",
        f"opspilot_containments_overdue {overdue}",
        "# HELP opspilot_rollback_worker_up Whether the last rollback sweep succeeded.",
        "# TYPE opspilot_rollback_worker_up gauge",
        f"opspilot_rollback_worker_up {int(getattr(app.state, 'rollback_worker', '') == 'ok')}",
        "# HELP opspilot_incidents Incidents by status.",
        "# TYPE opspilot_incidents gauge",
    ]
    lines += [f'opspilot_incidents{{status="{s}"}} {n}' for s, n in store.counts()]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")


@app.post("/slack/actions")
async def slack_action(request: Request, background: BackgroundTasks):
    body = await request.body()
    if not slack.verified(
        body,
        request.headers.get("x-slack-request-timestamp", ""),
        request.headers.get("x-slack-signature", ""),
    ):
        raise HTTPException(status_code=401, detail="Invalid Slack signature")
    try:
        action = slack.parse_action(body)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    # Slack expects an answer within three seconds. Cluster verification can take longer.
    background.add_task(decide_from_slack, *action)
    return Response(status_code=200)


def decide_from_slack(user: str, action: str, containment_id: str, reply_url: str):
    name = slack.approvers().get(user)
    try:
        if not name:
            raise HTTPException(status_code=403, detail="Your Slack account is not an OpsPilot approver")
        actor = Principal(name, "approver")
        if action == "reject":
            record = reject(containment_id, actor)
        elif action in {"approve_live", "approve_dry_run"}:
            live = action == "approve_live"
            record = approve(containment_id, ContainmentApproval(force_live=live), actor)
        else:
            return
    except HTTPException as exc:
        slack.post(reply_url, {"response_type": "ephemeral", "replace_original": False,
                               "text": str(exc.detail).replace("<", "&lt;")})
    except Exception:
        logger.exception("Slack decision failed")
        slack.post(reply_url, {"response_type": "ephemeral", "replace_original": False,
                               "text": "The request failed. Check the dashboard before retrying."})
    else:
        text = slack.describe(record, action, name)
        slack.post(reply_url, {"replace_original": True, "text": "OpsPilot containment decided", "blocks": [
            {"type": "section", "text": {"type": "plain_text", "text": text}}]})


class ContainmentApproval(BaseModel):
    approver: str = Field(default="", max_length=100)
    execute_immediately: bool = True
    force_live: bool = False


@app.post(
    "/containment/propose",
    response_model=ContainmentRecord,
    status_code=201,
    dependencies=[Depends(require_api_key)],
)
def propose_containment(payload: ContainmentProposal, caller: Caller):
    get_or_404(payload.incident_id)
    valid_fingerprints = {
        item.get("fingerprint") for item in evidence_store.list_evidence(payload.incident_id)
    }
    if not any(evidence_id in valid_fingerprints for evidence_id in payload.evidence_ids):
        raise HTTPException(
            status_code=422, detail="At least one evidence_id must reference recorded evidence"
        )
    try:
        validate_guardrails(payload.target_identifier)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        parse_target(payload.action_type, payload.target_identifier)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    record = ContainmentRecord(
        id=f"cnt-{uuid.uuid4().hex[:12]}",
        proposed_by="mcp-agent" if caller.shared else caller.name,
        # Pin the cluster now so the approver sees it and rollback cannot reach another one.
        kube_context=containment_adapter.current_context(),
        **payload.model_dump(),
    )
    enforce_policies(record, caller)
    if payload.dry_run:
        record.rollback_payload = {
            "execute_args": [],
            "rollback_args": [],
            "evidence": "dry run: no infrastructure command or rollback command was created",
        }
    else:
        try:
            record.rollback_payload = containment_adapter.plan(record)
        except (RuntimeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    containment_store.create(record)
    audit_containment(record, "propose", record.proposed_by)
    return record


def enforce_policies(record: ContainmentRecord, actor: Principal, approving: bool = False):
    try:
        policies = load_policies()
        namespace, _ = parse_target(record.action_type, record.target_identifier)
        pods = None
        if approving and not record.dry_run and limits_blast_radius(policies):
            pods = containment_adapter.affected_pods(record)
        problems = violations(policies, namespace, pods, not actor.shared if approving else None)
    except PolicyError as exc:
        logger.error("Refusing containment: %s", exc)
        raise HTTPException(status_code=503, detail="Policies cannot be loaded. Check the server log.") from exc
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if problems:
        evidence_store.audit(
            record.incident_id, "containment.policy_denied", actor.name,
            {"id": record.id, "target": record.target_identifier, "problems": problems},
        )
        raise HTTPException(status_code=403, detail="Blocked by policy. " + "; ".join(problems))


def audit_containment(record: ContainmentRecord, event: str, actor: str):
    evidence_store.audit(
        record.incident_id,
        f"containment.{event}",
        actor,
        record.model_dump(mode="json", exclude={"rollback_payload"}),
    )
    slack.notify(record, event, actor)


@app.get("/containment", dependencies=[Depends(require_api_key)])
def list_containment():
    return [record.model_dump(exclude={"rollback_payload", "execution_output"})
            for record in containment_store.list_records()]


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


@app.post("/containment/{containment_id}/approve", response_model=ContainmentRecord)
def approve_containment(containment_id: str, approval: ContainmentApproval, approver: Approver):
    return approve(containment_id, approval, named(approver, approval.approver))


def approve(containment_id: str, approval: ContainmentApproval, actor: Principal) -> ContainmentRecord:
    record = get_containment(containment_id)
    approvable = (ContainmentStatus.PENDING_APPROVAL, ContainmentStatus.APPROVED)
    conflict = HTTPException(status_code=409, detail="Containment proposal is not pending approval")
    if record.status not in approvable:
        raise conflict
    if actor.name.casefold() == record.proposed_by.casefold():
        raise HTTPException(status_code=403, detail="Someone else must approve your own proposal")

    record.approved_by = actor.name
    record.dry_run = record.dry_run and not approval.force_live
    if not record.dry_run:
        record.kube_context = record.kube_context or containment_adapter.current_context()
    enforce_policies(record, actor, approving=True)
    if not approval.execute_immediately:
        record.status = ContainmentStatus.APPROVED
        if not containment_store.transition(record, *approvable):
            raise conflict
        audit_containment(record, "approve", actor.name)
        return record

    if not record.dry_run:
        try:
            record.rollback_payload = containment_adapter.plan(record)
        except (RuntimeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    record.executed_at = datetime.now(timezone.utc)
    record.rollback_due_at = record.executed_at + timedelta(minutes=record.ttl_minutes)
    record.auto_rollback = True
    if record.dry_run:
        record.status = ContainmentStatus.EXECUTED
        record.execution_output = "[DRY-RUN] No infrastructure command was executed"
        if not containment_store.transition(record, *approvable):
            raise conflict
        audit_containment(record, "approve", actor.name)
        return record

    # Save the rollback plan and deadline before touching the cluster, so a crash is recoverable.
    record.status = ContainmentStatus.EXECUTING
    if not containment_store.transition(record, *approvable):
        raise conflict
    audit_containment(record, "approve", actor.name)
    containment_adapter.apply(record)
    containment_store.transition(record, ContainmentStatus.EXECUTING)
    audit_containment(record, "execute", actor.name)
    return record


@app.post("/containment/{containment_id}/reject", response_model=ContainmentRecord)
def reject_containment(containment_id: str, approver: Approver, operator: str = ""):
    return reject(containment_id, named(approver, operator))


def reject(containment_id: str, actor: Principal) -> ContainmentRecord:
    record = get_containment(containment_id)
    record.status = ContainmentStatus.REJECTED
    if not containment_store.transition(
        record, ContainmentStatus.PENDING_APPROVAL, ContainmentStatus.APPROVED
    ):
        raise HTTPException(status_code=409, detail="Containment proposal is not pending approval")
    audit_containment(record, "reject", actor.name)
    return record


@app.post("/containment/{containment_id}/rollback", response_model=ContainmentRecord)
def rollback_containment(containment_id: str, approver: Approver, operator: str = ""):
    actor = named(approver, operator)
    record = get_containment(containment_id)
    if not record.can_roll_back(datetime.now(timezone.utc)):
        raise HTTPException(status_code=409, detail="Only executed containment can be rolled back")
    return run_rollback(record, actor.name)


def run_rollback(record: ContainmentRecord, actor: str) -> ContainmentRecord:
    success, output = containment_adapter.restore(record)
    record.status = ContainmentStatus.ROLLED_BACK if success else ContainmentStatus.ROLLBACK_FAILED
    note = f"Rollback by {actor}: {output}"
    # The worker retries failures, so record each distinct outcome once.
    is_new = note not in (record.execution_output or "")
    if is_new:
        record.execution_output = f"{record.execution_output or ''}\n{note}".strip()
    saved = containment_store.transition(
        record,
        ContainmentStatus.EXECUTED,
        ContainmentStatus.EXECUTING,
        ContainmentStatus.FAILED,
        ContainmentStatus.ROLLBACK_FAILED,
    )
    if not saved:  # A concurrent rollback already finished.
        return containment_store.get(record.id)
    if is_new:
        audit_containment(record, "rollback", actor)
    return record


@app.post("/security/assets", status_code=201, dependencies=[Depends(require_api_key)])
def add_security_asset(payload: Asset, caller: Caller):
    data = payload.model_dump(mode="json")
    evidence_store.audit(None, "security.asset.add", caller.name, data)
    return security_store.save_asset(data)


@app.get("/security/assets", dependencies=[Depends(require_api_key)])
def list_security_assets():
    return security_store.list_assets()


@app.post("/security/vulnerabilities", status_code=201, dependencies=[Depends(require_api_key)])
def add_vulnerability(payload: VulnerabilityFinding, caller: Caller):
    data = payload.model_dump(mode="json")
    evidence_store.audit(None, "security.vulnerability.add", caller.name, data)
    return security_store.save_vulnerability(data)


@app.get("/security/vulnerabilities", dependencies=[Depends(require_api_key)])
def list_vulnerabilities():
    return security_store.list_vulnerabilities()


@app.post("/security/sbom", status_code=201, dependencies=[Depends(require_api_key)])
def add_sbom(payload: SBOMRecord, caller: Caller):
    data = payload.model_dump(mode="json")
    evidence_store.audit(None, "security.sbom.add", caller.name, data)
    return security_store.save_sbom(data)


@app.get("/security/sbom", dependencies=[Depends(require_api_key)])
def list_sboms():
    return security_store.list_sboms()


@app.post("/security/cryptography", status_code=201, dependencies=[Depends(require_api_key)])
def add_crypto_asset(payload: CryptographicAsset, caller: Caller):
    data = payload.model_dump(mode="json")
    evidence_store.audit(None, "security.crypto.add", caller.name, data)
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
    from .models import ActionItem

    if not 1 <= limit <= 500 or offset < 0:
        raise HTTPException(422, "Use limit 1–500 and a nonnegative offset")
    if owner is not None and (unassigned or not owner.strip()):
        raise HTTPException(422, "Specify a nonempty owner or use unassigned alone")
    now = datetime.now(timezone.utc)
    items = []
    for row in store.open_actions():
        action = ActionItem.model_validate_json(row.pop("action")).model_dump()
        assigned = action["owner"].strip()
        if unassigned and assigned:
            continue
        if owner is not None and assigned.casefold() != owner.strip().casefold():
            continue
        due = action["due_at"]
        if due:
            if due.tzinfo is None:
                due = due.replace(tzinfo=timezone.utc)
            due = due.astimezone(timezone.utc)
        late = due is not None and due < now
        if overdue and not late:
            continue
        items.append({**row, **action, "due_at": due, "overdue": late, "unassigned": not assigned})
    items.sort(key=lambda item: (item["due_at"] is None, item["due_at"], item["incident_id"], item["id"]))
    return {
        "as_of": now,
        "total": len(items),
        "overdue": sum(item["overdue"] for item in items),
        "unassigned": sum(item["unassigned"] for item in items),
        "unscheduled": sum(item["due_at"] is None for item in items),
        "items": items[offset : offset + limit],
    }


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
def update_incident(
    incident_id: str, payload: IncidentUpdate, caller: Caller, approved: bool = True
):
    if (
        payload.status is not None
        or payload.summary is not None
        or payload.owner is not None
        or (payload.action_items is not None)
        or (payload.claims is not None)
    ):
        try:
            require_mutation_approval("incident.update", approved)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
    fields = sorted(payload.model_fields_set)
    for key in fields:
        if getattr(payload, key) is None:
            raise HTTPException(status_code=422, detail=f"{key} cannot be null")

    def change(incident: Incident):
        for key in fields:
            setattr(incident, key, getattr(payload, key))

    saved = store.update(incident_id, change)
    if saved is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    evidence_store.audit(incident_id, "incident.update", caller.name, {"fields": fields})
    return saved


@app.delete("/incidents/{incident_id}", status_code=204, dependencies=[Depends(require_api_key)])
def delete_incident(incident_id: str, caller: Caller):
    incident = get_or_404(incident_id)
    store.delete(incident_id)
    evidence_store.audit(incident_id, "incident.delete", caller.name, {"title": incident.title})


@app.post("/incidents/{incident_id}/events", response_model=Event, status_code=201, dependencies=[Depends(require_api_key)])
def add_event(incident_id: str, payload: EventCreate):
    get_or_404(incident_id)
    return record_event(incident_id, payload, "evidence.add")


def record_event(incident_id: str, payload: EventCreate, action: str) -> Event:
    event = Event(**payload.model_dump())
    normalized = evidence_store.add_evidence(incident_id, event.model_dump(mode="json"))
    event.message = normalized["message"]
    store.update(incident_id, lambda incident: incident.events.append(event))
    evidence_store.audit(incident_id, action, normalized["captured_by"], normalized)
    return event


@app.post("/incidents/{incident_id}/webhooks/events", response_model=Event, status_code=201)
async def add_signed_webhook_event(
    incident_id: str, request: Request, x_webhook_signature: str | None = Header(default=None)
):
    get_or_404(incident_id)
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
    return await asyncio.to_thread(record_event, incident_id, payload, "evidence.webhook")


@app.get("/incidents/{incident_id}/report", dependencies=[Depends(require_api_key)])
def investigation_report(incident_id: str):
    return build_investigation(get_or_404(incident_id))


@app.get("/incidents/{incident_id}/report.md", dependencies=[Depends(require_api_key)])
def markdown_report(incident_id: str):
    return PlainTextResponse(render_markdown(build_investigation(get_or_404(incident_id))))


@app.post("/containment/sweep-expired", dependencies=[Depends(require_approver)])
def sweep_expired_containment():
    records = sweep_expired()
    rolled_back = sum(record.status == ContainmentStatus.ROLLED_BACK for record in records)
    return {"rolled_back": rolled_back, "records": records}


def sweep_expired(automatic: bool = False) -> list[ContainmentRecord]:
    # shortcut: sequential, a slow rollout delays the next one by up to two minutes. Use a pool
    # when many containments expire together.
    due = containment_store.list_executable_due(datetime.now(timezone.utc))
    return [
        run_rollback(record, "ttl-expiry")
        for record in due
        if record.auto_rollback or not automatic
    ]


@app.get("/environment", dependencies=[Depends(require_api_key)])
def get_environment(request: Request):
    from .environment import snapshot

    origin = request.headers.get("origin")
    allowed = os.getenv("OPSPILOT_CORS_ORIGINS", DEFAULT_ORIGINS)
    if origin and origin not in {str(request.base_url).rstrip("/"), *map(str.strip, allowed.split(","))}:
        raise HTTPException(status_code=403, detail="Dashboard origin is not configured")
    interval = getattr(request.app.state, "monitor_interval", 0)
    if interval:
        from .monitor import current

        data = current(store.database, interval, request.app.state.monitor_error)
        if "monitor" not in data:
            data["monitor"] = {"state": "Error" if request.app.state.monitor_error else "Starting", "interval": interval}
        return data
    return snapshot(store.database)


# Mounted last so every API route takes precedence. Absent in a source checkout until
# `npm run build` has run in web/.
dashboard = Path(__file__).with_name("dashboard")
if dashboard.is_dir():
    app.mount("/", StaticFiles(directory=dashboard, html=True), name="dashboard")

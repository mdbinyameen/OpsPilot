import hashlib
import hmac
import os
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from .models import Incident, IncidentCreate, IncidentUpdate, Event, EventCreate
from .store import IncidentStore
from .intelligence import build_investigation, render_markdown
from .evidence import EvidenceStore
from .approval import require_mutation_approval
from .security import SecurityStore
from fastapi.middleware.cors import CORSMiddleware
from .models import Asset, VulnerabilityFinding, SBOMRecord, CryptographicAsset
app = FastAPI(title='OpsPilot API', version='0.1.0', description='Local-first incident intelligence API.')
database = os.getenv('OPSPILOT_DB', 'opspilot.db')
store = IncidentStore(database)
evidence_store = EvidenceStore(database)
security_store = SecurityStore(database)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in os.getenv("OPSPILOT_CORS_ORIGINS", "*").split(",")],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

def require_api_key(x_api_key: str | None=Header(default=None)):
    import hmac
    expected = os.getenv('OPSPILOT_API_KEY')
    if expected and (not hmac.compare_digest(x_api_key or '', expected)):
        raise HTTPException(status_code=401, detail='Invalid API key')

@app.get('/health')
def health():
    return {'status': 'ok', 'service': 'opspilot-api'}

@app.post('/security/assets', status_code=201)
def add_security_asset(payload: Asset):
    data = payload.model_dump(mode='json')
    evidence_store.audit(None, 'security.asset.add', 'api', data)
    return security_store.save_asset(data)

@app.get('/security/assets')
def list_security_assets():
    return security_store.list_assets()

@app.post('/security/vulnerabilities', status_code=201)
def add_vulnerability(payload: VulnerabilityFinding):
    data = payload.model_dump(mode='json')
    evidence_store.audit(None, 'security.vulnerability.add', 'api', data)
    return security_store.save_vulnerability(data)

@app.get('/security/vulnerabilities')
def list_vulnerabilities():
    return security_store.list_vulnerabilities()

@app.post('/security/sbom', status_code=201)
def add_sbom(payload: SBOMRecord):
    data = payload.model_dump(mode='json')
    evidence_store.audit(None, 'security.sbom.add', 'api', data)
    return security_store.save_sbom(data)

@app.get('/security/sbom')
def list_sboms():
    return security_store.list_sboms()

@app.post('/security/cryptography', status_code=201)
def add_crypto_asset(payload: CryptographicAsset):
    data = payload.model_dump(mode='json')
    evidence_store.audit(None, 'security.crypto.add', 'api', data)
    return security_store.save_crypto_asset(data)

@app.get('/security/cryptography')
def list_crypto_assets():
    return security_store.list_crypto_assets()

@app.get('/security/summary')
def security_summary():
    return security_store.summary()

@app.get('/incidents', response_model=list[Incident], dependencies=[Depends(require_api_key)])
def list_incidents(status: str | None = None, severity: str | None = None, limit: int = 100, offset: int = 0):
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=422, detail='limit must be between 1 and 500')
    if offset < 0:
        raise HTTPException(status_code=422, detail='offset must be zero or greater')
    if status not in (None, 'open', 'investigating', 'monitoring', 'resolved'):
        raise HTTPException(status_code=422, detail='Invalid incident status')
    if severity not in (None, 'low', 'medium', 'high', 'critical'):
        raise HTTPException(status_code=422, detail='Invalid incident severity')
    return store.list(status=status, severity=severity, limit=limit, offset=offset)

@app.post('/incidents', response_model=Incident, status_code=201)
def create_incident(payload: IncidentCreate):
    return store.create(Incident(**payload.model_dump()))

def get_or_404(incident_id: str) -> Incident:
    incident = store.get(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail='Incident not found')
    return incident

@app.get('/incidents/{incident_id}/evidence', dependencies=[Depends(require_api_key)])
def list_evidence(incident_id: str):
    get_or_404(incident_id)
    return evidence_store.list_evidence(incident_id)

@app.get('/incidents/{incident_id}/audit', dependencies=[Depends(require_api_key)])
def list_audit(incident_id: str):
    get_or_404(incident_id)
    return evidence_store.audit_list(incident_id)

@app.get('/incidents/{incident_id}', response_model=Incident)
def get_incident(incident_id: str):
    return get_or_404(incident_id)

@app.patch('/incidents/{incident_id}', response_model=Incident)
def update_incident(incident_id: str, payload: IncidentUpdate, approved: bool=True):
    if payload.status is not None or payload.summary is not None or payload.owner is not None or (payload.action_items is not None) or (payload.claims is not None):
        require_mutation_approval('incident.update', approved)
    incident = get_or_404(incident_id)
    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(incident, key, value)
    return store.save(incident)

@app.delete('/incidents/{incident_id}', status_code=204)
def delete_incident(incident_id: str):
    get_or_404(incident_id)
    store.delete(incident_id)

@app.post('/incidents/{incident_id}/events', response_model=Event, status_code=201)
def add_event(incident_id: str, payload: EventCreate):
    incident = get_or_404(incident_id)
    event = Event(**payload.model_dump())
    normalized = evidence_store.add_evidence(incident_id, event.model_dump(mode='json'))
    incident.events.append(event)
    store.save(incident)
    evidence_store.audit(incident_id, 'evidence.add', normalized['captured_by'], normalized)
    return event

@app.post('/incidents/{incident_id}/webhooks/events', response_model=Event, status_code=201)
async def add_signed_webhook_event(incident_id: str, request: Request, x_webhook_signature: str | None = Header(default=None)):
    incident = get_or_404(incident_id)
    secret = os.getenv('OPSPILOT_WEBHOOK_SECRET')
    if not secret:
        raise HTTPException(status_code=503, detail='Webhook ingestion is not configured')
    body = await request.body()
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    supplied = (x_webhook_signature or '').removeprefix('sha256=').strip()
    if not hmac.compare_digest(supplied, digest):
        raise HTTPException(status_code=401, detail='Invalid webhook signature')
    try:
        payload = EventCreate.model_validate_json(body)
    except Exception as exc:
        raise HTTPException(status_code=422, detail='Invalid webhook event payload') from exc
    event = Event(**payload.model_dump())
    normalized = evidence_store.add_evidence(incident_id, event.model_dump(mode='json'))
    incident.events.append(event)
    store.save(incident)
    evidence_store.audit(incident_id, 'evidence.webhook', normalized['captured_by'], normalized)
    return event

@app.get('/incidents/{incident_id}/report')
def investigation_report(incident_id: str):
    return build_investigation(get_or_404(incident_id))

@app.get('/incidents/{incident_id}/report.md')
def markdown_report(incident_id: str):
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse(render_markdown(build_investigation(get_or_404(incident_id))))

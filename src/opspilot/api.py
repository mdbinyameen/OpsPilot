import os
from fastapi import FastAPI, HTTPException
from .models import Incident, IncidentCreate, IncidentUpdate, Event, EventCreate
from .store import IncidentStore
from .intelligence import build_investigation, render_markdown

app = FastAPI(title="OpsPilot API", version="0.1.0",
              description="Local-first incident intelligence API.")
store = IncidentStore(os.getenv("OPSPILOT_DB", "opspilot.db"))


@app.get("/health")
def health():
    return {"status": "ok", "service": "opspilot-api"}


@app.get("/incidents", response_model=list[Incident])
def list_incidents():
    return store.list()


@app.post("/incidents", response_model=Incident, status_code=201)
def create_incident(payload: IncidentCreate):
    return store.create(Incident(**payload.model_dump()))


def get_or_404(incident_id: str) -> Incident:
    incident = store.get(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@app.get("/incidents/{incident_id}", response_model=Incident)
def get_incident(incident_id: str):
    return get_or_404(incident_id)


@app.patch("/incidents/{incident_id}", response_model=Incident)
def update_incident(incident_id: str, payload: IncidentUpdate):
    incident = get_or_404(incident_id)
    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(incident, key, value)
    return store.save(incident)


@app.delete("/incidents/{incident_id}", status_code=204)
def delete_incident(incident_id: str):
    get_or_404(incident_id)
    store.delete(incident_id)


@app.post("/incidents/{incident_id}/events", response_model=Event, status_code=201)
def add_event(incident_id: str, payload: EventCreate):
    incident = get_or_404(incident_id)
    event = Event(**payload.model_dump())
    incident.events.append(event)
    store.save(incident)
    return event


@app.get("/incidents/{incident_id}/report")
def investigation_report(incident_id: str):
    return build_investigation(get_or_404(incident_id))


@app.get("/incidents/{incident_id}/report.md")
def markdown_report(incident_id: str):
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse(render_markdown(build_investigation(get_or_404(incident_id))))

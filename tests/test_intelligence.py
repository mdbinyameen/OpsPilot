from datetime import datetime, timedelta, timezone

from opspilot.intelligence import build_investigation, render_markdown
from opspilot.models import Event, Incident, IncidentStatus


def test_report_correlates_events_and_deployments():
    now = datetime.now(timezone.utc)
    incident = Incident(id="inc-1", title="Checkout errors", status=IncidentStatus.investigating)
    incident.events = [
        Event(
            id="e1",
            occurred_at=now,
            source="deploy",
            service="checkout",
            kind="deployment",
            message="release 42",
            deployment_id="deploy-42",
        ),
        Event(
            id="e2",
            occurred_at=now + timedelta(seconds=10),
            source="logs",
            service="checkout",
            kind="exception",
            severity="critical",
            message="database timeout",
        ),
    ]
    report = build_investigation(incident)
    assert report["event_count"] == 2
    assert report["deployment_ids"] == ["deploy-42"]
    assert report["error_events"][0]["message"] == "database timeout"
    assert "does not prove causation" in " ".join(report["limitations"])
    assert "Follow-up checklist" in render_markdown(report)


def test_empty_incident_report_is_safe():
    report = build_investigation(Incident(id="x", title="Empty"))
    assert report["event_count"] == 0
    assert report["error_events"] == []

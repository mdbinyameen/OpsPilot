from collections import Counter

from .models import Incident


def build_investigation(incident: Incident) -> dict:
    events = sorted(incident.events, key=lambda e: e.occurred_at)
    services = Counter(e.service for e in events)
    deployments = sorted({e.deployment_id for e in events if e.deployment_id})
    claims = [
        {
            "statement": c.statement,
            "status": c.status.value,
            "evidence_ids": c.evidence_ids,
            "owner": c.owner,
        }
        for c in getattr(incident, "claims", [])
    ]
    errors = [e for e in events if e.severity in {"error", "critical"}]
    return {
        "incident_id": incident.id,
        "title": incident.title,
        "status": incident.status.value,
        "severity": incident.severity,
        "owner": incident.owner,
        "summary": incident.summary,
        "action_items": [item.model_dump(mode="json") for item in incident.action_items],
        "event_count": len(events),
        "affected_services": sorted(set(incident.affected_services) | set(services)),
        "most_active_services": [{"service": k, "events": v} for k, v in services.most_common()],
        "error_events": [
            {
                "time": e.occurred_at.isoformat(),
                "service": e.service,
                "source": e.source,
                "message": e.message,
            }
            for e in errors
        ],
        "deployment_ids": deployments,
        "claims": claims,
        "evidence_sources": sorted({e.source for e in events}),
        "external_references": sorted(
            {e.external_ref for e in events if getattr(e, "external_ref", None)}
        ),
        "timeline": [
            {
                "time": e.occurred_at.isoformat(),
                "service": e.service,
                "source": e.source,
                "kind": e.kind,
                "severity": e.severity,
                "message": e.message,
                "deployment_id": e.deployment_id,
            }
            for e in events
        ],
        "limitations": [
            "Correlation is based on supplied event metadata and timestamps.",
            "Temporal proximity does not prove causation.",
            "Validate hypotheses against system telemetry and change records.",
        ],
    }


def render_markdown(report: dict) -> str:
    lines = [
        f"# Incident report: {report['title']}",
        "",
        f"- Incident: `{report['incident_id']}`",
        f"- Status: **{report['status']}**",
        f"- Severity: {report['severity']}",
        f"- Owner: {report['owner'] or 'Unassigned'}",
        f"- Events: **{report['event_count']}**",
        f"- Affected services: {', '.join(report['affected_services']) or 'Not specified'}",
        "",
        report["summary"],
        "",
        "## Deployment references",
    ]
    lines += [f"- `{d}`" for d in report["deployment_ids"]] or ["- None recorded"]
    lines += ["", "## Error and critical events"]
    lines += [
        f"- **{e['time']}** · `{e['service']}` · {e['message']}" for e in report["error_events"]
    ] or ["- No error/critical events recorded"]
    lines += ["", "## Timeline"]
    lines += [
        f"- {e['time']} · **{e['severity']}** · `{e['service']}` / {e['source']}: {e['message']}"
        for e in report["timeline"]
    ] or ["- No events recorded"]
    lines += ["", "## Hypotheses and claims"]
    lines += [
        f"- **{claim['status']}**: {claim['statement']}"
        + (f" Evidence: {', '.join(claim['evidence_ids'])}" if claim["evidence_ids"] else "")
        for claim in report["claims"]
    ] or ["- No hypotheses or claims recorded"]
    lines += ["", "## Assigned actions"]
    lines += [
        f"- [{'x' if item['status'] == 'done' else ' '}] {item['description']} "
        f"({item['owner'] or 'Unassigned'})"
        for item in report["action_items"]
    ] or ["- No actions recorded"]
    lines += ["", "## Investigation caveats"] + [f"- {x}" for x in report["limitations"]]
    lines += [
        "",
        "## Follow-up checklist",
        "- [ ] Confirm customer and business impact",
        "- [ ] Verify suspected trigger against deployment and telemetry data",
        "- [ ] Record mitigation and recovery actions",
        "- [ ] Add prevention actions with owners and due dates",
        "",
    ]
    return "\n".join(lines)

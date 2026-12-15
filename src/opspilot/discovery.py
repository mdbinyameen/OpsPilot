import json
import os
from pathlib import Path

DEFAULT_PROFILE = "opspilot.organization.json"


def profile_path() -> Path:
    return Path(os.getenv("OPSPILOT_ORGANIZATION_PROFILE", DEFAULT_PROFILE))


def classify_tool(name: str, description: str = "", tools: list[str] | None = None) -> dict:
    text = " ".join([name, description, *(tools or [])]).lower()
    categories: list[str] = []
    category_markers = {
        "observability": (
            "grafana",
            "prometheus",
            "datadog",
            "dynatrace",
            "new relic",
            "metric",
            "trace",
            "tempo",
            "jaeger",
        ),
        "logging": (
            "log",
            "splunk",
            "elastic",
            "opensearch",
            "kibana",
            "loki",
            "cloudwatch",
            "azure monitor",
            "logging",
        ),
        "ticketing": (
            "jira",
            "service",
            "servicenow",
            "incident",
            "pagerduty",
            "opsgenie",
            "itsm",
            "ticket",
        ),
        "deployment": (
            "deploy",
            "kubernetes",
            "kubectl",
            "docker",
            "helm",
            "argo",
            "terraform",
            "github",
            "gitlab",
            "azure devops",
        ),
        "repository": ("git", "github", "gitlab", "azure devops", "pull request", "commit", "code"),
        "cloud": ("aws", "azure", "gcp", "google cloud", "cloud", "kubernetes"),
        "communication": ("slack", "teams", "chat", "mattermost"),
    }
    for category, markers in category_markers.items():
        if any(marker in text for marker in markers):
            categories.append(category)
    if not categories:
        categories.append("custom")
    return {
        "name": name,
        "description": description,
        "tools": tools or [],
        "categories": categories,
    }


def build_profile(discovered_tools: list[dict], organization: str = "") -> dict:
    wired = [
        classify_tool(
            name=str(item.get("name", "unknown")),
            description=str(item.get("description", "")),
            tools=[str(tool) for tool in item.get("tools", [])],
        )
        for item in discovered_tools
    ]
    return {
        "organization": organization,
        "sources": wired,
        "categories": sorted({category for source in wired for category in source["categories"]}),
        "workflow": {
            "evidence_order": [
                "alert and incident context",
                "recent deployments and infrastructure changes",
                "service metrics and traces",
                "application and platform logs",
                "related tickets and prior incidents",
                "repository commits and code ownership",
                "chat and mitigation actions",
            ],
            "rules": [
                "Prefer native MCP tools from this environment",
                "Record source, timestamp, service, external reference, and evidence ID",
                "Keep observations separate from hypotheses",
                "Do not infer root cause from correlation alone",
                "Request approval before writing or mutating external systems",
            ],
        },
    }


def save_profile(profile: dict) -> dict:
    path = profile_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
    return {"path": str(path), "profile": profile}


def load_profile() -> dict:
    path = profile_path()
    if not path.exists():
        return {"organization": "", "sources": [], "categories": [], "workflow": {}}
    return json.loads(path.read_text(encoding="utf-8"))


def merge_discovered_tools(discovered_tools: list[dict]) -> dict:
    profile = build_profile(discovered_tools)
    profile["refresh"] = {
        "mode": "on-session-start-and-on-tool-change",
        "max_age_hours": 24,
        "approval_required_for_mutations": True,
    }
    profile["routing"] = {
        "alert": ["observability", "ticketing", "logging"],
        "deployment": ["deployment", "repository", "observability"],
        "metrics": ["observability"],
        "traces": ["observability", "logging"],
        "logs": ["logging", "observability"],
        "ticket": ["ticketing", "communication"],
        "code": ["repository", "deployment"],
        "infrastructure": ["cloud", "deployment", "logging"],
        "communication": ["communication", "ticketing"],
    }
    return profile

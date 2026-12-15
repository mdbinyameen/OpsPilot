from opspilot.discovery import build_profile, load_profile, save_profile


def test_profile_classifies_visible_tools():
    profile = build_profile(
        [
            {
                "name": "grafana",
                "description": "Metrics and dashboards",
                "tools": ["query_prometheus"],
            },
            {
                "name": "servicenow",
                "description": "ITSM incidents and changes",
                "tools": ["search_incidents"],
            },
            {
                "name": "github",
                "description": "Repositories and pull requests",
                "tools": ["search_commits"],
            },
        ],
        "Example Org",
    )
    assert "observability" in profile["categories"]
    assert "ticketing" in profile["categories"]
    assert "repository" in profile["categories"]
    assert profile["workflow"]["evidence_order"][0] == "alert and incident context"


def test_profile_is_persisted(monkeypatch, tmp_path):
    path = tmp_path / "organization.json"
    monkeypatch.setenv("OPSPILOT_ORGANIZATION_PROFILE", str(path))
    profile = build_profile([{"name": "kubernetes", "description": "Cluster resources"}], "Example")
    saved = save_profile(profile)
    assert saved["profile"] == profile
    assert load_profile() == profile


def test_profile_has_source_routing_and_refresh_policy():
    from opspilot.discovery import merge_discovered_tools

    profile = merge_discovered_tools(
        [{"name": "grafana", "description": "Dashboards", "tools": ["query"]}]
    )
    assert profile["routing"]["logs"] == ["logging", "observability"]
    assert profile["refresh"]["max_age_hours"] == 24
    assert profile["refresh"]["approval_required_for_mutations"] is True

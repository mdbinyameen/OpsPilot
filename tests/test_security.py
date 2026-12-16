from fastapi.testclient import TestClient

from opspilot import api
from opspilot.evidence import EvidenceStore
from opspilot.security import SecurityStore


def test_security_summary_prioritizes_known_exploited_internet_facing_asset(tmp_path):
    store = SecurityStore(str(tmp_path / "security.db"))
    store.save_asset({"id": "asset-1", "name": "checkout", "internet_facing": True})
    store.save_vulnerability(
        {
            "id": "vuln-1",
            "cve_id": "CVE-2026-0001",
            "severity": "critical",
            "known_exploited": True,
            "affected_assets": ["asset-1"],
        }
    )
    store.save_vulnerability(
        {
            "id": "vuln-2",
            "cve_id": "CVE-2026-0002",
            "severity": "low",
            "known_exploited": False,
            "affected_assets": [],
        }
    )
    store.save_crypto_asset(
        {"id": "crypto-1", "name": "api certificate", "pqc_status": "migration_planned"}
    )

    summary = store.summary()
    assert summary["asset_count"] == 1
    assert summary["known_exploited_vulnerability_count"] == 1
    assert summary["pqc_status_counts"]["migration_planned"] == 1
    assert summary["prioritized_vulnerabilities"][0]["cve_id"] == "CVE-2026-0001"


def test_security_api_persists_asset_finding_and_summary(monkeypatch, tmp_path):
    api.store.database = str(tmp_path / "api.db")
    api.store._init_db()
    api.evidence_store = EvidenceStore(api.store.database)
    api.security_store = SecurityStore(api.store.database)

    monkeypatch.setenv("OPSPILOT_API_KEY", "test-secret")
    client = TestClient(api.app)
    asset = client.post(
        "/security/assets", json={"name": "api", "kind": "service", "internet_facing": True},
        headers={"X-API-Key": "test-secret"},
    )
    assert asset.status_code == 201

    finding = client.post(
        "/security/vulnerabilities",
        json={
            "cve_id": "CVE-2026-1234",
            "severity": "critical",
            "known_exploited": True,
            "affected_assets": [asset.json()["id"]],
        },
        headers={"X-API-Key": "test-secret"},
    )
    assert finding.status_code == 201

    summary = client.get("/security/summary", headers={"X-API-Key": "test-secret"})
    assert summary.status_code == 200
    assert summary.json()["known_exploited_vulnerability_count"] == 1
    assert summary.json()["internet_facing_asset_count"] == 1

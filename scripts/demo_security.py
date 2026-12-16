import json
import os

import httpx

BASE_URL = os.getenv("OPSPILOT_URL", "http://127.0.0.1:8000")


def request(method, path, payload=None):
    headers = {}
    api_key = os.getenv("OPSPILOT_API_KEY")
    if api_key:
        headers["X-API-Key"] = api_key
    response = httpx.request(method, BASE_URL + path, json=payload, headers=headers, timeout=10)
    response.raise_for_status()
    return response.json()


def main():
    asset = request(
        "POST",
        "/security/assets",
        {
            "name": "checkout-api",
            "kind": "service",
            "environment": "production",
            "owner": "payments-platform",
            "deployed_version": "3.4.2",
            "internet_facing": True,
            "external_ref": "urn:demo:asset:checkout-api",
        },
    )
    request(
        "POST",
        "/security/vulnerabilities",
        {
            "cve_id": "CVE-DEMO-2026-1001",
            "title": "Demonstration vulnerability",
            "severity": "critical",
            "cvss_score": 9.8,
            "package": "example-library",
            "installed_version": "1.4.0",
            "fixed_version": "1.4.3",
            "affected_assets": [asset["id"]],
            "known_exploited": True,
            "source": "synthetic-scanner",
            "external_ref": "urn:demo:cve:CVE-DEMO-2026-1001",
        },
    )
    request(
        "POST",
        "/security/cryptography",
        {
            "name": "checkout-api TLS endpoint",
            "kind": "tls_endpoint",
            "algorithm": "ECDSA P-256",
            "key_type": "EC",
            "pqc_status": "inventory_needed",
            "migration_owner": "identity-platform",
            "migration_target": "crypto-agile hybrid policy",
            "data_retention_years": 7,
            "source": "synthetic-inventory",
        },
    )
    incident = request(
        "POST",
        "/incidents",
        {
            "title": "Demo critical CVE exposure review",
            "severity": "critical",
            "summary": "Demonstration findings for GitHub and MCP users.",
            "affected_services": ["checkout-api"],
        },
    )
    print(
        json.dumps(
            {"incident": incident, "security_summary": request("GET", "/security/summary")},
            indent=2,
        )
    )


if __name__ == "__main__":
    main()

import argparse
import json
import os
import subprocess
from pathlib import Path

import httpx

BASE_URL = os.getenv("OPSPILOT_URL", "http://127.0.0.1:8000")


def request(method: str, path: str, payload: dict | None = None):
    response = httpx.request(method, BASE_URL + path, json=payload, timeout=30)
    response.raise_for_status()
    return response.json()


def run(command: list[str], timeout: int = 120) -> str:
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or f"command failed: {' '.join(command)}")
    return result.stdout


def parse_syft(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    artifacts = data.get("artifacts", [])
    return {
        "format": data.get("bomFormat", "syft") or "syft",
        "components": [
            {
                "name": item.get("name", ""),
                "version": item.get("version", ""),
                "purl": item.get("purl"),
                "ecosystem": item.get("type", ""),
                "supplier": "",
                "licenses": item.get("licenses", []),
            }
            for item in artifacts
        ],
    }


def parse_vulnerability_json(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    findings = []
    for result in data.get("Results", []) or []:
        for vulnerability in result.get("Vulnerabilities", []) or []:
            findings.append(
                {
                    "cve_id": vulnerability.get("VulnerabilityID", "unknown"),
                    "title": vulnerability.get("Title", ""),
                    "severity": vulnerability.get("Severity", "unknown").lower(),
                    "cvss_score": None,
                    "package": vulnerability.get("PkgName", ""),
                    "installed_version": vulnerability.get("InstalledVersion", ""),
                    "fixed_version": vulnerability.get("FixedVersion") or None,
                    "known_exploited": bool(vulnerability.get("VendorIDs", [])),
                    "source": "trivy",
                }
            )
    return findings


def ingest(asset_id: str, sbom_path: str | None, findings_path: str | None, tls_host: str | None):
    if sbom_path:
        sbom = parse_syft(Path(sbom_path))
        request(
            "POST",
            "/security/sbom",
            {
                "asset_id": asset_id,
                "format": sbom["format"],
                "source": "syft",
                "components": sbom["components"],
            },
        )
    if findings_path:
        for finding in parse_vulnerability_json(Path(findings_path)):
            finding["affected_assets"] = [asset_id]
            request("POST", "/security/vulnerabilities", finding)
    if tls_host:
        run(["testssl.sh", "--jsonfile", "-", tls_host])
        request(
            "POST",
            "/security/cryptography",
            {
                "name": tls_host,
                "kind": "tls_endpoint",
                "endpoint": tls_host,
                "pqc_status": "inventory_needed",
                "source": "testssl.sh",
            },
        )
        request(
            "POST",
            "/security/vulnerabilities",
            {
                "cve_id": "TLS-INVENTORY",
                "title": "TLS inventory evidence collected; classify findings separately",
                "severity": "unknown",
                "package": "TLS",
                "affected_assets": [asset_id],
                "source": "testssl.sh",
                "external_ref": tls_host,
            },
        )
    print(json.dumps(request("GET", "/security/summary"), indent=2))


def main():
    parser = argparse.ArgumentParser(description="Ingest security evidence into OpsPilot")
    parser.add_argument("--asset-id", required=True)
    parser.add_argument("--sbom")
    parser.add_argument("--findings")
    parser.add_argument("--tls-host")
    args = parser.parse_args()
    ingest(args.asset_id, args.sbom, args.findings, args.tls_host)


if __name__ == "__main__":
    main()

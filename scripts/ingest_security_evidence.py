import argparse
import json
import os
import subprocess
from pathlib import Path

import httpx

BASE_URL = os.getenv("OPSPILOT_URL", "http://127.0.0.1:8000")


def request(method: str, path: str, payload: dict | None = None):
    key = os.getenv("OPSPILOT_API_KEY")
    headers = {"X-API-Key": key} if key else {}
    response = httpx.request(method, BASE_URL + path, json=payload, headers=headers, timeout=30)
    response.raise_for_status()
    return response.json()


def run(command: list[str], timeout: int = 120) -> str:
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or f"command failed: {' '.join(command)}")
    return result.stdout


def license_names(entries: list) -> list[str]:
    names = []
    for entry in entries:
        if isinstance(entry, str):
            names.append(entry)
        elif isinstance(entry, dict):
            detail = entry.get("license") or entry
            name = (
                detail.get("id")
                or detail.get("name")
                or detail.get("value")
                or detail.get("expression")
            )
            if name:
                names.append(name)
    return names


def parse_syft(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    artifacts = data.get("artifacts", data.get("components"))
    if not isinstance(artifacts, list):
        raise ValueError("Expected Syft artifacts or CycloneDX components")
    return {
        "format": data.get("bomFormat", "syft") or "syft",
        "components": [
            {
                "name": item.get("name", ""),
                "version": item.get("version", ""),
                "purl": item.get("purl"),
                "ecosystem": item.get("type", ""),
                "supplier": "",
                "licenses": license_names(item.get("licenses") or []),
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
                    "known_exploited": False,
                    "source": "trivy",
                }
            )
    return findings


def ingest(asset_id: str, sbom_path: str | None, findings_path: str | None, tls_host: str | None):
    if sbom_path:
        sbom = parse_syft(Path(sbom_path))
        for component in sbom["components"]:
            component["asset_id"] = asset_id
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

import json

from scripts.ingest_security_evidence import parse_syft, parse_vulnerability_json


def test_parse_syft_components(tmp_path):
    path = tmp_path / "sbom.json"
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "artifacts": [
                    {
                        "name": "openssl",
                        "version": "3.0",
                        "purl": "pkg:generic/openssl@3.0",
                        "type": "library",
                    }
                ],
            }
        )
    )
    sbom = parse_syft(path)
    assert sbom["components"][0]["name"] == "openssl"


def test_parse_trivy_findings(tmp_path):
    path = tmp_path / "trivy.json"
    path.write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2026-1",
                                "Severity": "HIGH",
                                "VendorIDs": ["vendor-advisory"],
                                "PkgName": "demo",
                                "InstalledVersion": "1",
                                "FixedVersion": "2",
                            }
                        ]
                    }
                ]
            }
        )
    )
    findings = parse_vulnerability_json(path)
    assert findings[0]["cve_id"] == "CVE-2026-1"
    assert findings[0]["severity"] == "high"
    assert findings[0]["known_exploited"] is False


def test_cyclonedx_components_and_licenses(tmp_path):
    path = tmp_path / "cyclonedx.json"
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "components": [{"name": "lib", "licenses": [{"license": {"id": "MIT"}}]}],
            }
        )
    )
    (component,) = parse_syft(path)["components"]
    assert component["name"] == "lib"
    assert component["licenses"] == ["MIT"]

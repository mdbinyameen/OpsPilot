import json
import sqlite3
from pathlib import Path
from threading import RLock


class SecurityStore:
    def __init__(self, database: str = "opspilot.db"):
        self.database = database
        self._lock = RLock()
        Path(database).parent.mkdir(parents=True, exist_ok=True) if database != ":memory:" else None
        with self._connect() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS security_assets (\n                id TEXT PRIMARY KEY, payload TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS security_vulnerabilities (\n                id TEXT PRIMARY KEY, payload TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS security_sboms (\n                id TEXT PRIMARY KEY, payload TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS security_crypto (\n                id TEXT PRIMARY KEY, payload TEXT NOT NULL)"
            )

    def _connect(self):
        connection = sqlite3.connect(self.database, check_same_thread=False)
        return connection

    def _save(self, table: str, item_id: str, payload: dict):
        with self._lock, self._connect() as connection:
            connection.execute(
                f"INSERT INTO {table}(id,payload) VALUES (?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload",
                (item_id, json.dumps(payload)),
            )
        return payload

    def _list(self, table: str) -> list[dict]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(f"SELECT payload FROM {table} ORDER BY rowid DESC").fetchall()
        return [json.loads(row[0]) for row in rows]

    def save_asset(self, payload: dict):
        return self._save("security_assets", payload["id"], payload)

    def list_assets(self):
        return self._list("security_assets")

    def save_vulnerability(self, payload: dict):
        return self._save("security_vulnerabilities", payload["id"], payload)

    def list_vulnerabilities(self):
        return self._list("security_vulnerabilities")

    def save_sbom(self, payload: dict):
        return self._save("security_sboms", payload["id"], payload)

    def list_sboms(self):
        return self._list("security_sboms")

    def save_crypto_asset(self, payload: dict):
        return self._save("security_crypto", payload["id"], payload)

    def list_crypto_assets(self):
        return self._list("security_crypto")

    def summary(self) -> dict:
        assets = self.list_assets()
        vulnerabilities = self.list_vulnerabilities()
        sboms = self.list_sboms()
        crypto = self.list_crypto_assets()
        severity_counts = {}
        for finding in vulnerabilities:
            severity = finding.get("severity", "unknown")
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        pqc_status_counts = {}
        for item in crypto:
            status = item.get("pqc_status", "unknown")
            pqc_status_counts[status] = pqc_status_counts.get(status, 0) + 1
        exploitable = sum(1 for finding in vulnerabilities if finding.get("known_exploited"))
        internet_facing = sum(1 for asset in assets if asset.get("internet_facing"))
        priority = []
        for finding in vulnerabilities:
            score = {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(
                finding.get("severity"), 0
            )
            if finding.get("known_exploited"):
                score += 3
            affected_assets = [asset_id for asset_id in finding.get("affected_assets", [])]
            if any(

                    asset.get("id") in affected_assets and asset.get("internet_facing")
                    for asset in assets

            ):
                score += 2
            priority.append({**finding, "priority_score": score})
        priority.sort(key=lambda item: item["priority_score"], reverse=True)
        return {
            "asset_count": len(assets),
            "internet_facing_asset_count": internet_facing,
            "vulnerability_count": len(vulnerabilities),
            "known_exploited_vulnerability_count": exploitable,
            "severity_counts": severity_counts,
            "sbom_count": len(sboms),
            "cryptographic_asset_count": len(crypto),
            "pqc_status_counts": pqc_status_counts,
            "prioritized_vulnerabilities": priority,
        }

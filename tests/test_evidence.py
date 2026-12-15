from opspilot.evidence import EvidenceStore, normalize_evidence


def test_redaction_and_normalization():
    raw = {
        "message": "Authorization: Bearer secret123; password=admin",
        "source": "grafana",
        "service": "checkout",
        "severity": "error",
    }
    evidence = normalize_evidence(raw)
    assert "REDACTED" in evidence["message"]
    assert evidence["redacted"] is True


def test_evidence_deduplicates_by_fingerprint(tmp_path):
    store = EvidenceStore(str(tmp_path / "evidence.db"))
    raw = {
        "occurred_at": "2026-12-15T20:00:00Z",
        "source": "splunk",
        "service": "payments",
        "kind": "log",
        "message": "timeout",
    }
    first = store.add_evidence("inc-1", raw)
    second = store.add_evidence("inc-1", raw)
    assert first["deduplicated"] is False
    assert second["deduplicated"] is True


def test_audit_log_is_redacted(tmp_path):
    store = EvidenceStore(str(tmp_path / "audit.db"))
    record = store.audit("inc-1", "evidence.add", "agent", {"message": "token=secret123"})
    assert "secret123" not in record["payload"]


def test_mutation_requires_explicit_approval(monkeypatch):
    import pytest

    from opspilot.approval import require_mutation_approval

    monkeypatch.setenv("OPSPILOT_REQUIRE_APPROVAL", "true")
    with pytest.raises(PermissionError):
        require_mutation_approval("ticket.update", False)

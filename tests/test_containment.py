import sqlite3

import pytest

from opspilot.containment import ContainmentRecord, ContainmentStatus, ContainmentStore
from opspilot.policy import PolicyError, load_policies, violations


def test_duplicate_record_cannot_replace_original(tmp_path):
    store = ContainmentStore(str(tmp_path / "records.db"))
    record = ContainmentRecord(
        id="cnt-1",
        incident_id="inc-1",
        asset_id="asset-1",
        action_type="k8s_scale_zero",
        target_identifier="staging/api",
        evidence_ids=["observation"],
        justification="Isolate staging service",
    )
    assert store.create(record).status == ContainmentStatus.PENDING_APPROVAL
    with pytest.raises(sqlite3.IntegrityError):
        store.create(record.model_copy(update={"status": ContainmentStatus.EXECUTED}))
    assert store.list_records() == [record]


def test_example_policies():
    policies = load_policies("examples/policies")
    assert violations(policies, "staging", pods=100, named_approver=False) == []
    assert "denied" in violations(policies, "default")[0]
    assert "allowed list" in violations(policies, "sandbox")[0]
    assert "101 pods" in violations(policies, "staging", pods=101)[0]
    assert "signed in by name" in violations(policies, "production", named_approver=False)[0]
    assert violations(policies, "production", pods=1, named_approver=True) == []


@pytest.mark.parametrize("text", [
    "name: x\nlimit: {blast_radius: {max_resources: 1}}",
    "name: x\nrestrictions: {namespace: {deny: [a]}}",
    "name: [",
    "",
])
def test_unusable_policies_are_refused(tmp_path, text):
    with pytest.raises(PolicyError):
        load_policies(str(tmp_path))  # Configured but empty.
    (tmp_path / "rule.yaml").write_text(text)
    with pytest.raises(PolicyError):
        load_policies(str(tmp_path))

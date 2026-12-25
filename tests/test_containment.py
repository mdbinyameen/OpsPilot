import pytest

from opspilot.policy import PolicyError, load_policies, violations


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

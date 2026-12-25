"""Rules a containment action must satisfy. Loaded from YAML in OPSPILOT_POLICY_DIR."""

import os
from fnmatch import fnmatchcase
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError


class PolicyError(Exception):
    """Policies are configured but cannot be used. Callers must refuse the action."""


class _Strict(BaseModel):
    # A misspelled rule must fail to load, not silently allow everything.
    model_config = ConfigDict(extra="forbid")


class NamespaceRule(_Strict):
    allowed: list[str] = Field(default_factory=list)
    denied: list[str] = Field(default_factory=list)


class Restrictions(_Strict):
    namespace: NamespaceRule


class BlastRadius(_Strict):
    max_resources: int = Field(ge=0)


class Limits(_Strict):
    blast_radius: BlastRadius


class ProductionApproval(_Strict):
    enabled: bool = True
    description: str = ""
    namespaces: list[str] = Field(default=["production", "prod", "prod-*"], min_length=1)


class Requirements(_Strict):
    production_approval: ProductionApproval


class Policy(_Strict):
    name: str
    description: str = ""
    restrictions: Restrictions | None = None
    limits: Limits | None = None
    requirements: Requirements | None = None


def load_policies(directory: str | None = None) -> list[Policy]:
    directory = directory or os.getenv("OPSPILOT_POLICY_DIR")
    if not directory:
        return []
    files = sorted(p for p in Path(directory).glob("*") if p.suffix in {".yaml", ".yml"})
    if not files:
        raise PolicyError(f"No policy files found in {directory}")
    policies = []
    for file in files:
        try:
            policies.append(Policy.model_validate(yaml.safe_load(file.read_text(encoding="utf-8"))))
        except (OSError, yaml.YAMLError, ValidationError) as exc:
            raise PolicyError(f"Policy {file.name} is not valid: {exc}") from exc
    return policies


def _matches(namespace: str, patterns: list[str]) -> bool:
    return any(fnmatchcase(namespace, pattern) for pattern in patterns)


def limits_blast_radius(policies: list[Policy]) -> bool:
    return any(policy.limits for policy in policies)


def violations(
    policies: list[Policy],
    namespace: str,
    pods: int | None = None,
    named_approver: bool | None = None,
) -> list[str]:
    """Explain each broken rule. None means that fact is not known yet, so its rule is skipped."""
    problems = []
    for policy in policies:
        if policy.restrictions:
            rule = policy.restrictions.namespace
            if _matches(namespace, rule.denied):
                problems.append(f"{policy.name}: namespace {namespace} is denied")
            elif rule.allowed and not _matches(namespace, rule.allowed):
                problems.append(f"{policy.name}: namespace {namespace} is not in the allowed list")
        if policy.limits and pods is not None:
            maximum = policy.limits.blast_radius.max_resources
            if pods > maximum:
                problems.append(f"{policy.name}: affects {pods} pods, limit is {maximum}")
        if policy.requirements and named_approver is False:
            rule = policy.requirements.production_approval
            if rule.enabled and _matches(namespace, rule.namespaces):
                problems.append(
                    f"{policy.name}: {namespace} needs an approver signed in by name, not a shared key"
                )
    return problems

# Policy Engine Implementation

## Overview
Implemented a policy engine that evaluates Kubernetes resources against defined policies including production approval requirements and blast radius limits.

## Files Created
- `src/opspilot/policy.py`: Policy engine implementation with YAML policy support
- `examples/policies/production_approval.yaml`: Production approval policy
- `examples/policies/namespace_restrictions.yaml`: Namespace restriction policy
- `examples/policies/blast_radius.yaml`: Blast radius limit policy

## Implementation Details
The policy engine supports:
- Production approval requirements
- Namespace restrictions
- Blast radius limits
- Policy evaluation with detailed results
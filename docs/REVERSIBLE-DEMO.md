# 60-second reversible containment demo

## What to say

“An agent proposes a temporary infrastructure change. OpsPilot shows the undo plan,
a human approves with a separate key, and the change is reversed at expiry unless
a human keeps it. This demo proves that the rollback restores three ready replicas.”

## Commands

```bash
kind create cluster --name opspilot-phase1
kubectl config use-context kind-opspilot-phase1
kubectl create namespace opspilot-demo
kubectl create deployment checkout -n opspilot-demo --image=nginx:1.27 --replicas=3
kubectl rollout status deployment/checkout -n opspilot-demo --timeout=90s

OPSPILOT_DB=/tmp/opspilot-phase1.db \
OPSPILOT_API_KEY=agent-secret \
OPSPILOT_APPROVER_KEY=human-secret \
OPSPILOT_KUBECTL=/tmp/kubectl-opspilot-kind \
python -m uvicorn opspilot.api:app --host 127.0.0.1 --port 8000

python scripts/kind_reversible_demo.py
```

## Human keep

```bash
opspilot contain-keep CNT_ID --approver security-on-call
```

Cleanup:

```bash
kind delete cluster --name opspilot-phase1
```

# Launch draft (after CI and disposable-cluster validation)

**Show HN: OpsPilot — preview, approve, and expire AI infrastructure changes**

OpsPilot experiments with a narrow question: can an agent propose a supported change and show the exact inverse before independent human approval?

The offline demo illustrates a temporary replica change and automatic restoration with no cluster or AI provider. An experimental Kubernetes adapter, CLI, dashboard and MCP proposal interface extend the same workflow. It is single-instance and cannot promise general application recovery or prevent an agent from bypassing it.

```bash
opspilot demo
```

I'd like feedback from SREs and platform engineers on stale-state checks, restart recovery, approval boundaries and which resource types deserve a dedicated adapter next.

## Release checklist
- Pass Python, web build and disposable kind CI.
- Review live opt-in and least-privilege instructions.
- Ask at least two engineers to complete a sandbox trial.
- Merge reviewed changes into develop, then release through the normal main workflow.
- Tag only after verification; don't claim production readiness or untested support.

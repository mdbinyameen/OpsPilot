# LinkedIn draft

What if an AI agent had to show the undo plan before touching infrastructure?

I'm building OpsPilot, an open-source safety layer for typed infrastructure changes. An agent proposes a change; OpsPilot captures the prior state and shows the inverse; a human approves the exact plan. A timed lease attempts to restore the previous configuration unless the human keeps or extends it.

Try the isolated simulation with `opspilot demo` — no Kubernetes or AI provider needed. The experimental Kubernetes provider supports Deployment replica changes on an explicitly configured test cluster. This is not a guarantee of application recovery.

I'm looking for infrastructure engineers willing to challenge the safety model and try it in a disposable environment.

Repository: https://github.com/mdbinyameen/OpsPilot

#!/bin/bash
set -e
cd ~/myprojects/OpsPilot
mkdir -p docs/audit

# Ensure Pi config has safe 4096 maxTokens & 32768 contextWindow
python3 -c '
import json, os
p = os.path.expanduser("~/.pi/agent/models.json")
d = json.load(open(p))
for prov in d.get("providers", {}).values():
    for m in prov.get("models", []):
        m["maxTokens"] = 4096
        m["contextWindow"] = 32768
json.dump(d, open(p, "w"), indent=2)
'

TASKS=(
  "01_arch_docs|Read ONLY README.md and ROADMAP.md. Summarize documented features, API endpoints, and stated limitations into docs/audit/01_arch_docs.md, then stop."
  "02_arch_code|Run ls src/opspilot/ pqcheck/ and read pyproject.toml plus src/opspilot/models.py. Summarize actual implemented modules vs documented architecture into docs/audit/02_arch_code.md, then stop."
  "03_security_store|Read ONLY src/opspilot/security.py and src/opspilot/store.py. Check dry-run vs live execution, rollback verification, state transitions, and API key defaults. Write findings to docs/audit/03_security_store.md, then stop."
  "04_mcp_cli|Read ONLY src/opspilot/mcp_server.py and src/opspilot/cli.py. Verify whether MCP tools are strictly read/propose-only and check CLI error handling. Write findings to docs/audit/04_mcp_cli.md, then stop."
  "05_tests_ci|Run ls tests/ and read ONLY .github/workflows/ci.yml. List existing test filenames and identify test gaps for state transitions, duplicate execution, and rollback failures. Write findings to docs/audit/05_tests_ci.md, then stop."
  "06_final_audit|Read all markdown files in docs/audit/ (01 through 05). Synthesize them into docs/PRODUCT_AUDIT.md with: 1) Architecture Status, 2) Top 5 Critical Bugs/Security Risks, 3) Test Gaps, and 4) Prioritized 3-Phase Remediation Plan. Then stop."
)

TOTAL=${#TASKS[@]}
COUNT=0

for ITEM in "${TASKS[@]}"; do
  COUNT=$((COUNT + 1))
  STEP_NAME="${ITEM%%|*}"
  PROMPT="${ITEM#*|}"
  OUT_FILE="docs/audit/${STEP_NAME}.md"
  [ "$STEP_NAME" = "06_final_audit" ] && OUT_FILE="docs/PRODUCT_AUDIT.md"

  if [ -f "$OUT_FILE" ] && [ -s "$OUT_FILE" ]; then
    echo "✅ [$COUNT/$TOTAL] Skipping $STEP_NAME (already exists: $OUT_FILE)"
    continue
  fi

  echo "🚀 [$COUNT/$TOTAL] Running $STEP_NAME (Fresh 0% context)..."
  timeout 300 pi --no-skills --no-extensions -p "$PROMPT" || {
    echo "⚠️  Step $STEP_NAME timed out—restarting oMLX and retrying once..."
    /opt/homebrew/bin/omlx restart >/dev/null 2>&1
    sleep 4
    timeout 300 pi --no-skills --no-extensions -p "$PROMPT"
  }
  echo "✔️  [$COUNT/$TOTAL] Completed $STEP_NAME -> $OUT_FILE"
  sleep 2
done

echo "🎉 All audit tasks finished! Final report saved at: docs/PRODUCT_AUDIT.md"

#!/bin/bash
# set -e
cd ~/myprojects/OpsPilot
mkdir -p docs/build_checkpoints

CURRENT_BRANCH=$(git branch --show-current)
if [ "$CURRENT_BRANCH" = "main" ] || [ "$CURRENT_BRANCH" = "master" ]; then
  git checkout -b feat/action-control-plane 2>/dev/null || git checkout feat/action-control-plane
fi

RULE="CRITICAL: Emit ONLY ONE tool call per turn, then stop and wait for its result. Never emit two tool calls in one response."

STEPS=(
  "01a_models|$RULE Read ONLY src/opspilot/models.py. Add the strict ActionState enum (PROPOSED, VALIDATING, AWAITING_APPROVAL, APPROVED, EXECUTING, VERIFYING, SUCCEEDED, REJECTED, EXPIRED, CANCELLED, FAILED, ROLLBACK_PENDING, ROLLED_BACK, ROLLBACK_FAILED), valid state transition map, idempotency_key field, and dry_run flag to the action/containment models. Write a 5-line summary to docs/build_checkpoints/01a_models.md and stop."
  "01b_store|$RULE Read ONLY src/opspilot/store.py and docs/build_checkpoints/01a_models.md. Enforce valid state transitions, duplicate idempotency_key rejection, and strict isolation so dry-run executions never record as live executions in store.py. Write a 5-line summary to docs/build_checkpoints/01b_store.md and stop."
  "02_rollback_verification|$RULE Read ONLY src/opspilot/security.py and docs/build_checkpoints/01b_store.md. Add stale-plan precondition validation before execution and rollback, and require post-rollback health verification before marking ROLLED_BACK (otherwise mark ROLLBACK_FAILED). Write a 5-line summary to docs/build_checkpoints/02_rollback_verification.md and stop."
  "03_policy_engine|$RULE Read ONLY src/opspilot/security.py. Create src/opspilot/policy.py with a YAML policy evaluator (production approval gates, restricted namespaces, blast-radius thresholds) plus 3 sample YAML files in examples/policies/. Write a 5-line summary to docs/build_checkpoints/03_policy_engine.md and stop."
  "04_cli_mcp_alignment|$RULE Read ONLY src/opspilot/cli.py and src/opspilot/mcp_server.py. Expose the new action states, policy results, and verification statuses while keeping MCP tools strictly propose/read-only. Write a 5-line summary to docs/build_checkpoints/04_cli_mcp_alignment.md and stop."
  "05_tests_and_docs|$RULE Check tests/ and add unit tests in tests/test_control_plane.py for invalid state transitions, duplicate idempotency keys, dry-run isolation, rollback verification failure, and YAML policy evaluation. Run pytest and ruff check . via bash, fix any errors, and write docs/IMPLEMENTATION_STATUS.md."
)

TOTAL=${#STEPS[@]}
COUNT=0

for ITEM in "${STEPS[@]}"; do
  COUNT=$((COUNT + 1))
  NAME="${ITEM%%|*}"
  PROMPT="${ITEM#*|}"
  CHECKPOINT="docs/build_checkpoints/${NAME}.md"
  [ "$NAME" = "05_tests_and_docs" ] && CHECKPOINT="docs/IMPLEMENTATION_STATUS.md"

  if [ -f "$CHECKPOINT" ] && [ -s "$CHECKPOINT" ]; then
    echo "✅ [$COUNT/$TOTAL] Skipping $NAME (already completed: $CHECKPOINT)"
    continue
  fi

  echo "🚀 [$COUNT/$TOTAL] Executing $NAME (Fresh 0% context)..."
  timeout 600 pi --no-skills --no-extensions -p "$PROMPT" || {
    echo "⚠️  Step $NAME hit timeout/error—restarting oMLX and retrying once..."
    /opt/homebrew/bin/omlx restart >/dev/null 2>&1
    sleep 4
    timeout 600 pi --no-skills --no-extensions -p "$PROMPT"
  }

  git add -A
  git commit -m "feat(control-plane): complete step $NAME" >/dev/null 2>&1 || true
  echo "✔️  [$COUNT/$TOTAL] Finished $NAME -> $CHECKPOINT"
  sleep 2
done

echo "🎉 All implementation steps complete! Review docs/IMPLEMENTATION_STATUS.md and git log."

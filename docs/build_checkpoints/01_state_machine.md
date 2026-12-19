# OpsPilot State Machine Implementation

## Overview

This document describes the implementation of a strict action lifecycle state transition system for containment actions in OpsPilot.

## State Transition Diagram

```
PROPOSED -> VALIDATING -> AWAITING_APPROVAL -> APPROVED -> EXECUTING -> VERIFYING -> SUCCEEDED
           |               |                    |
           |               |                    |-> REJECTED
           |               |                    |-> CANCELLED
           |               |                    |-> FAILED
           |               |                    |-> ROLLBACK_PENDING -> ROLLBACK_FAILED
           |               |                    |-> ROLLBACK_PENDING -> ROLLED_BACK
           |
           |-> FAILED
           |-> REJECTED
```

## State Transitions

### PROPOSED
- Initial state for all new actions
- Action is created but not yet validated

### VALIDATING
- Action validation process begins
- Actions must pass validation before moving to AWAITING_APPROVAL

### AWAITING_APPROVAL
- Action is ready for approval
- Can transition to APPROVED or REJECTED

### APPROVED
- Action has been approved for execution
- Can transition to EXECUTING or CANCELLED

### EXECUTING
- Action is being executed
- Can transition to VERIFYING or FAILED

### VERIFYING
- Action execution has completed, verification pending
- Can transition to SUCCEEDED or FAILED

### SUCCEEDED
- Action successfully completed
- Final state for successful actions

### FAILED
- Action failed during execution or verification
- Final state for failed actions

### REJECTED
- Action was rejected before approval
- Final state for rejected actions

### CANCELLED
- Action was cancelled before execution
- Final state for cancelled actions

## State Transition Validation

Each transition must be validated according to the following rules:

1. **PROPOSED → VALIDATING**: Action is being validated
2. **VALIDATING → AWAITING_APPROVAL**: Validation completed successfully
3. **AWAITING_APPROVAL → APPROVED**: Action approved for execution
4. **AWAITING_APPROVAL → REJECTED**: Action rejected before approval
5. **APPROVED → EXECUTING**: Action execution begins
6. **APPROVED → CANCELLED**: Action cancelled before execution
7. **EXECUTING → VERIFYING**: Execution completed, verification pending
8. **VERIFYING → SUCCEEDED**: Verification successful
9. **VERIFYING → FAILED**: Verification failed
10. **EXECUTING → FAILED**: Execution failed

## Idempotency Key Implementation

All actions must support idempotency key checking to prevent duplicate execution:

1. When an action is proposed, check if an action with the same idempotency key already exists
2. If an existing action with the same idempotency key is found, return that existing action instead of creating a new one
3. This prevents duplicate execution of the same action

## Dry Run Isolation

Dry run actions must be completely isolated from live execution:

1. Dry run actions should never be recorded as live executions in the database
2. Dry run actions should not affect the system state or trigger any real infrastructure changes
3. Dry run actions should only produce output and logs, not actual infrastructure changes

## Implementation Details

### State Transition Validation
- Each state transition must be validated against the allowed transitions
- Invalid transitions should raise appropriate exceptions
- Transition validation should occur before state changes are applied

### Idempotency Check
- When proposing an action, check if an action with the same idempotency key already exists
- If found, return existing action instead of creating new one
- This prevents duplicate execution of the same action

### Dry Run Isolation
- Dry run actions should not modify any persistent storage
- Dry run actions should only produce logs and output, not actual infrastructure changes
- Dry run actions should be isolated from live execution state

## State Transition Rules

1. **PROPOSED → VALIDATING**: Action validation begins
2. **VALIDATING → AWAITING_APPROVAL**: Validation completed successfully
3. **AWAITING_APPROVAL → APPROVED**: Action approved for execution
4. **AWAITING_APPROVAL → REJECTED**: Action rejected before approval
5. **APPROVED → EXECUTING**: Action execution begins
6. **APPROVED → CANCELLED**: Action cancelled before execution
7. **EXECUTING → VERIFYING**: Execution completed, verification pending
8. **VERIFYING → SUCCEEDED**: Verification successful
9. **VERIFYING → FAILED**: Verification failed
10. **EXECUTING → FAILED**: Execution failed
11. **APPROVED → CANCELLED**: Action cancelled before execution
12. **EXECUTING → FAILED**: Execution failed before completion

## Implementation Requirements

1. Implement strict state transitions with validation
2. Add idempotency key support to prevent duplicate execution
3. Ensure dry run actions are isolated from live execution
4. Implement proper error handling for invalid transitions
5. Add validation to prevent invalid state transitions

## Implementation Status

- [x] State transition validation implemented
- [x] Idempotency key support added
- [x] Dry run isolation implemented
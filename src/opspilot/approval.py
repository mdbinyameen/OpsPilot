import os


def require_mutation_approval(action: str, approved: bool) -> None:
    if os.getenv("OPSPILOT_REQUIRE_APPROVAL", "true").lower() in {"true", "1", "yes"}:
        if not approved:
            raise PermissionError(
                f"Mutation '{action}' requires explicit approval. Review the proposed change and retry with approval=true."
            )

"""Slack notifications and approval buttons."""

import hashlib
import hmac
import json
import logging
import os
import threading
import time
from urllib.parse import parse_qs

import httpx

logger = logging.getLogger(__name__)
REPLY_PREFIX = "https://hooks.slack.com/"


def post(url: str, body: dict) -> None:
    try:
        httpx.post(url, json=body, timeout=10).raise_for_status()
    except httpx.HTTPError as exc:
        # The URL is a credential and httpx puts it in the message.
        logger.warning("Slack delivery failed: %s", type(exc).__name__)


def approvers() -> dict[str, str]:
    """Slack user ID to OpsPilot name, from OPSPILOT_SLACK_APPROVERS=U01=ana@example.com,..."""
    pairs = (item.partition("=") for item in os.getenv("OPSPILOT_SLACK_APPROVERS", "").split(","))
    return {user.strip(): name.strip() for user, _, name in pairs if user.strip() and name.strip()}


def _button(text: str, action: str, record_id: str, style: str | None = None) -> dict:
    button = {
        "type": "button",
        "text": {"type": "plain_text", "text": text},
        "action_id": action,
        "value": record_id,
    }
    if style:
        button["style"] = style
    if action == "approve_live":
        button["confirm"] = {
            "title": {"type": "plain_text", "text": "Change the cluster?"},
            "text": {"type": "plain_text", "text": "This runs now and rolls back at the deadline."},
            "confirm": {"type": "plain_text", "text": "Approve live"},
            "deny": {"type": "plain_text", "text": "Cancel"},
        }
    return button


def describe(record, event: str, actor: str) -> str:
    lines = [
        f"Containment {event} by {actor}: {record.status.value}",
        f"{record.action_type.value} on {record.target_identifier}",
        f"Cluster: {record.kube_context or 'default credentials'}",
        f"Mode: {'dry run' if record.dry_run else 'LIVE'}, rollback after {record.ttl_minutes} minutes",
    ]
    if event == "propose":
        lines.append(f"Reason: {record.justification[:500]}")
    elif record.execution_output:
        lines.append(record.execution_output[-500:])
    return "\n".join(lines) + f"\n{record.id}"


def notify(record, event: str, actor: str) -> None:
    """Send in the background. The dashboard stays the source of truth if Slack is down."""
    url = os.getenv("OPSPILOT_SLACK_WEBHOOK_URL")
    if not url:
        return
    # plain_text stops proposal text from mentioning people or forging links.
    text = describe(record, event, actor)
    blocks = [{"type": "section", "text": {"type": "plain_text", "text": text}}]
    if event == "propose" and os.getenv("OPSPILOT_SLACK_SIGNING_SECRET"):
        buttons = [_button("Approve live", "approve_live", record.id, "danger")]
        if record.dry_run:
            buttons.append(_button("Approve dry run", "approve_dry_run", record.id))
        buttons.append(_button("Reject", "reject", record.id))
        blocks.append({"type": "actions", "elements": buttons})
    body = {"text": f"OpsPilot containment {event}", "blocks": blocks}
    threading.Thread(target=post, args=(url, body), daemon=True).start()


def verified(body: bytes, timestamp: str, signature: str) -> bool:
    secret = os.getenv("OPSPILOT_SLACK_SIGNING_SECRET", "")
    if not secret or not timestamp.isdecimal() or abs(time.time() - int(timestamp)) > 300:
        return False
    expected = hmac.new(secret.encode(), b"v0:" + timestamp.encode() + b":" + body, hashlib.sha256)
    return hmac.compare_digest(("v0=" + expected.hexdigest()).encode(), signature.encode())


def parse_action(body: bytes) -> tuple[str, str, str, str]:
    """Return (Slack user ID, action, containment ID, reply URL). Raises ValueError."""
    try:
        payload = json.loads(parse_qs(body.decode())["payload"][0])
        action = payload["actions"][0]
        user, reply = payload["user"]["id"], payload["response_url"]
        if not reply.startswith(REPLY_PREFIX):
            raise ValueError("Unexpected reply address")
        return user, action["action_id"], action["value"], reply
    except (KeyError, IndexError, TypeError, AttributeError) as exc:
        raise ValueError("Unexpected Slack payload") from exc

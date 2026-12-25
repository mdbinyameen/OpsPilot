# Operations guide

For what an action does and how it recovers, see [reversible actions](REVERSIBLE_ACTIONS.md).

## Identity and roles

| Role | Can |
|---|---|
| `viewer` | Read everything |
| `responder` | Also record incidents and evidence, and propose containment |
| `approver` | Also approve, reject and roll back containment |

**Tokens** identify one person or agent. The value is shown once and only its hash is stored.

```bash
opspilot token create triage-agent --role responder --days 90
opspilot token list
opspilot token revoke triage-agent
```

These commands write to the database in `OPSPILOT_DB`, so run them where the API runs. Use a
token as `OPSPILOT_API_KEY` in the CLI and MCP clients, or paste it into the dashboard. Creating
the first token turns authentication on. Revoking the last one turns it off again unless
`OPSPILOT_API_KEY` or single sign-on is set on the server.

**Single sign-on** uses OpenID Connect. Register the redirect address
`<OPSPILOT_PUBLIC_URL>/auth/callback` with your provider, then set:

| Variable | Value |
|---|---|
| `OPSPILOT_PUBLIC_URL` | Address people open, for example `https://opspilot.example.com` |
| `OPSPILOT_OIDC_ISSUER` | Provider issuer URL |
| `OPSPILOT_OIDC_CLIENT_ID`, `OPSPILOT_OIDC_CLIENT_SECRET` | Client credentials |
| `OPSPILOT_OIDC_APPROVER_GROUPS`, `_RESPONDER_GROUPS`, `_VIEWER_GROUPS` | Comma-separated group names. An account in none of them is refused. |
| `OPSPILOT_OIDC_ROLE_CLAIM` | Claim that lists groups. Default `groups`. |
| `OPSPILOT_OIDC_SCOPES` | Default `openid email profile` |

Sign-on is tested with Keycloak 26. A session lasts four hours. Removing someone from a group takes effect at their next sign-in.

Nobody can approve a proposal made under their own name. The older `OPSPILOT_APPROVER_KEY` still
works, but it is shared and the name typed with it is not verified. Records show
`(shared key)`. Leave it unset once approvers have their own identity.

## Policies

Set `OPSPILOT_POLICY_DIR` to a directory of YAML files, or use `policies` in the Helm values.
Start from [examples/policies](../examples/policies).

- `restrictions.namespace` lists allowed and denied namespaces. Patterns such as `team-*` work.
- `limits.blast_radius.max_resources` caps how many replicas one live action can add or remove.
- `requirements.production_approval` refuses the shared approver key for matching namespaces.

Policies are checked at proposal and approval, and never block a rollback. Simulated actions are exempt. A misspelled or
unreadable policy stops the server from starting, or refuses the action if it breaks later.

## Slack approvals

1. Create a Slack app with an incoming webhook. Set `OPSPILOT_SLACK_WEBHOOK_URL`.
2. For buttons, enable Interactivity with the request URL `<OPSPILOT_PUBLIC_URL>/slack/actions`
   and set `OPSPILOT_SLACK_SIGNING_SECRET`.
3. Map Slack user IDs to names: `OPSPILOT_SLACK_APPROVERS=U012AB=ana@example.com,U034CD=lee@example.com`.
   Use the same names as their tokens or sign-on, so nobody can approve their own proposal.

Each button approves only the plan shown in its message. Anyone else who presses one is refused. Messages are not retried if Slack is unavailable.

## Operations

- **Database:** SQLite supports one API process. For more replicas set `OPSPILOT_DB` to a
  `postgresql://` URL and install `opspilot[postgres]`, which the image includes. Existing SQLite
  data is not migrated.
- **Backups:** `opspilot backup FILE` copies SQLite while the API runs. Use `pg_dump` for
  PostgreSQL. To restore SQLite, stop the API and replace the database file. Backups contain the
  session signing secret, so keep them private.
- **Worker:** the API restores overdue changes every `OPSPILOT_SWEEP_SECONDS` (default 5). Nothing is
  restored while the API is stopped.
- **Metrics:** `GET /metrics` serves Prometheus text and needs a `viewer` token. Alert when
  `opspilot_containments_overdue > 0` or `opspilot_rollback_worker_up == 0` for five minutes, and on
  `opspilot_containments{status="needs_attention"} > 0`.
- **Probes:** `/health` checks the process and `/ready` checks the database.

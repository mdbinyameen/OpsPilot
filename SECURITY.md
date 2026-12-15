# Security Policy

OpsPilot is an early-stage project. Do not use it as the sole system of record for
production incident response.

## Reporting a vulnerability
Please do not publish exploitable details in a public issue. Use GitHub's private
vulnerability reporting feature when enabled, or contact the repository owner
through the verified contact details on the GitHub profile.

## Data handling
- Treat incident payloads, logs and traces as potentially sensitive.
- Do not send customer data, credentials or secrets to optional AI providers.
- Restrict API access at the network boundary; the initial API has no built-in
  authentication and should only be exposed on trusted networks.
- Back up and protect the SQLite database.
- Review retention, access controls and redaction before production use.

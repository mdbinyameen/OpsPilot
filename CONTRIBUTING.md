# Contributing to OpsPilot

Thanks for helping improve OpsPilot. Contributions of code, documentation, tests,
bug reports and operational examples are welcome.

## Before opening a pull request
1. Search existing issues and discussions.
2. For substantial changes, open an issue first to agree on scope.
3. Never include production logs, secrets, customer data or credentials in issues.
4. Keep changes focused and include tests.

## Development
```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
ruff check .
pytest
```
For the web app:
```bash
cd web && npm install && npm run build
```

## Pull requests
- Explain the problem and solution.
- Link related issues.
- Include tests and documentation updates.
- Call out schema/API compatibility changes.
- Ensure CI passes.

By submitting a contribution, you agree that it is provided under the Apache-2.0
licence. The project maintainer may request changes before merging.

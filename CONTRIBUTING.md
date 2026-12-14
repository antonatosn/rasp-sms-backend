# Contributing to RaspSMS Backend

Contributions, bug reports, and security improvements are welcome.

## Reporting Bugs & Enhancements

- Open a public issue at <https://github.com/antonatosn/rasp-sms-backend/issues> with reproduction steps, expected behavior, and relevant logs (redact any credentials or personal phone numbers).
- For **security vulnerabilities**, do **not** open a public issue — follow [SECURITY.md](SECURITY.md) and use GitHub Private Vulnerability Reporting.

## Pull Request Process

1. Fork the repository and create a topic branch from `main`.
2. Keep changes focused and well-scoped.
3. Add or update automated tests under `backend/tests/` for every new feature or bug fix (this is required for all behavior changes).
4. Ensure all local checks pass before opening a pull request against `main`:

```bash
cd backend
PYTHONPATH=. DISABLE_MODEM_WORKERS=1 pytest -v --cov=app --cov=scripts --cov-fail-under=85
ruff check app/ tests/ scripts/ fuzz/ --select=E9,F63,F7,F82
bandit -r app/ -lll -iii
pip-audit -r requirements.txt
```

For shell script edits, run:

```bash
shellcheck -S error install.sh backend/scripts/init_db.sh deploy/cutover_to_sql.sh deploy/setup-letsencrypt.sh
```

## Coding & Quality Standards

- Python 3.11+ with type annotations and parameterized SQL (`psycopg3`) — never interpolate user input into SQL or log lines without sanitization.
- Test coverage must remain above **85%** (`--cov-fail-under=85`), and all CI workflows (`CI`, `CodeQL`, `Security`) must pass cleanly.
- All contributions are licensed under the repository's [MIT License](LICENSE).

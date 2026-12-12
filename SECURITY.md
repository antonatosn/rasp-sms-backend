# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| `main`  | :white_check_mark: |

## Security Controls in This Repository

- **Dependency Scanning**: Automated via GitHub **Dependabot** ([`.github/dependabot.yml`](.github/dependabot.yml)) for Python (`backend/requirements.txt`) and GitHub Actions.
- **Static Analysis & CI Verification**: Every push and pull request runs automated **Ruff** linting, **Bandit** Python SAST security scanning, `pip-audit`, **ShellCheck**, and **Pytest** integration tests ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).
- **Database & Audit Compliance**: Append-only `sms_status_log` audit table with PostgreSQL role privileges revoking `UPDATE`, `DELETE`, and `TRUNCATE` on compliance records.

## Reporting a Vulnerability

If you discover a security vulnerability in this project, please report it privately to the repository owner via GitHub Security Advisories rather than opening a public issue.

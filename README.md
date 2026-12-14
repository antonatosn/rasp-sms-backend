# RaspSMS Backend Server (`rasp-sms-backend`)

[![Build & Test](https://img.shields.io/github/actions/workflow/status/antonatosn/rasp-sms-backend/ci.yml?branch=main&label=build%20%26%20test&logo=githubactions&logoColor=white)](https://github.com/antonatosn/rasp-sms-backend/actions/workflows/ci.yml)
[![Release Build](https://img.shields.io/github/actions/workflow/status/antonatosn/rasp-sms-backend/release.yml?label=release%20build&logo=githubactions&logoColor=white)](https://github.com/antonatosn/rasp-sms-backend/actions/workflows/release.yml)
[![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB?logo=python&logoColor=white)](https://github.com/antonatosn/rasp-sms-backend/blob/main/backend/requirements.txt)
[![FastAPI](https://img.shields.io/badge/FastAPI-async-009688?logo=fastapi&logoColor=white)](https://github.com/antonatosn/rasp-sms-backend)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)](https://github.com/antonatosn/rasp-sms-backend)
[![SLSA Attested](https://img.shields.io/badge/SLSA-attested%20builds-brightgreen?logo=github&logoColor=white)](https://github.com/antonatosn/rasp-sms-backend/attestations)

[![CodeQL](https://img.shields.io/github/actions/workflow/status/antonatosn/rasp-sms-backend/codeql.yml?branch=main&label=CodeQL&logo=github&logoColor=white)](https://github.com/antonatosn/rasp-sms-backend/actions/workflows/codeql.yml)
[![Security Scan](https://img.shields.io/github/actions/workflow/status/antonatosn/rasp-sms-backend/security.yml?branch=main&label=security%20scan&logo=githubactions&logoColor=white)](https://github.com/antonatosn/rasp-sms-backend/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/antonatosn/rasp-sms-backend/badge)](https://scorecard.dev/viewer/?uri=github.com/antonatosn/rasp-sms-backend)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18171/badge)](https://www.bestpractices.dev/projects/18171)
[![Coverage](https://img.shields.io/badge/coverage-%3E85%25%20enforced-brightgreen?logo=pytest&logoColor=white)](https://github.com/antonatosn/rasp-sms-backend/actions/workflows/ci.yml)

[![Latest Release](https://img.shields.io/github/v/release/antonatosn/rasp-sms-backend?sort=semver&logo=github)](https://github.com/antonatosn/rasp-sms-backend/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/antonatosn/rasp-sms-backend/total?logo=github)](https://github.com/antonatosn/rasp-sms-backend/releases)
[![Stars](https://img.shields.io/github/stars/antonatosn/rasp-sms-backend?logo=github)](https://github.com/antonatosn/rasp-sms-backend/stargazers)
[![Issues](https://img.shields.io/github/issues/antonatosn/rasp-sms-backend?logo=github)](https://github.com/antonatosn/rasp-sms-backend/issues)
[![Last Commit](https://img.shields.io/github/last-commit/antonatosn/rasp-sms-backend?logo=github)](https://github.com/antonatosn/rasp-sms-backend/commits/main)
[![License: MIT](https://img.shields.io/github/license/antonatosn/rasp-sms-backend)](LICENSE)

Central **FastAPI + PostgreSQL** control plane for the open-source **RaspSMS** multi-SIM SMS gateway. Designed to run cleanly on any cloud VPS or local Linux server without direct USB/modem hardware attached — remote **[`rasp-sms-agent`](https://github.com/antonatosn/rasp-sms-agent)** hosts and **[`rasp-sms-esp32`](https://github.com/antonatosn/rasp-sms-esp32)** nodes connect outbound over WebSocket/HTTPS.

---

## Architecture

```mermaid
flowchart LR
    subgraph Clients["Clients & Modem Nodes"]
        Web["RaspSMS Web Console (Angular)"]
        Agent["rasp-sms-agent (Linux / Pi / Windows USB Modems)"]
        ESP["rasp-sms-esp32 (LILYGO T-Call Wi-Fi Relays)"]
    end

    subgraph Backend["RaspSMS Backend (Cloud VPS or Local Server)"]
        Nginx["Nginx Reverse Proxy (TLS)"]
        API["FastAPI Control Plane (REST / WebSocket / SSE)"]
        Dispatch["Unified Async Dispatcher (agent:// & esp32://)"]
        Notify["Notification Engine (Webhooks, Email, Telegram, Jira)"]
        DB[("PostgreSQL 16 (SMS, SIMs, Agents, Audit Log)")]
        Nginx <--> API
        API <--> Dispatch
        API <--> DB
        Dispatch <--> DB
        API --> Notify
        Notify <--> DB
    end

    Web <-->|"HTTPS REST + SSE (/api/*)"| Nginx
    Agent <-->|"Outbound WSS / HTTPS (/api/agents/*)"| Nginx
    ESP <-->|"Outbound WSS / HTTPS (/api/esp32/*)"| Nginx
```

---

## Key Capabilities

- **Go Modem Agent Control Plane (`/api/agents/*`, `WS /api/agents/ws`)**: Enrollment token bootstrap (`agt_enroll_*` → per-agent `agt_*` API key), WebSocket + HTTP fallback sessions, automatic IMSI binding & cross-host SIM roaming (`agent://<agent_id>/<modem_key>`), and ACK-idempotent SMS ingestion.
- **ESP32 T-Call Relay Control Plane (`/api/esp32/*`, `WS /api/esp32/ws`)**: Remote Wi-Fi SIM relays (`esp32://<node_id>`), 1-click `config.h` provisioning, NVS config management, hardware diagnostics, and OTA firmware updates.
- **Unified Async Dispatcher (`modem_manager.py`)**: Dispatches outbound SMS, USSD, raw AT, SIM flush, re-init, and hard reset seamlessly across Go Agent modems and ESP32 relays.
- **Unified Notification & Webhook Engine (`/api/notifications/*`)**:
  - **HTTP Webhooks**: Generic JSON, **Slack**, **Discord**, and **Microsoft Teams** presets, custom JSON payload templates, custom & encrypted secret headers, `X-RaspSMS-Signature-256` HMAC-SHA256 signing, and exponential-backoff retries.
  - **Email**: **SMTP** (STARTTLS / SSL-TLS / Plain + Auth), **Gmail REST API** (OAuth2 browser connect flow or refresh token), and **Outlook / Microsoft 365 Graph API** (App-Only Client Credentials or Delegated OAuth2). Any configured email channel can be marked as the **Default Email Server** for per-SIM forwarding.
  - **Telegram Bot**: Bot API `sendMessage` for chats, groups, channels, and forum topics (`message_thread_id`) with safe HTML/MarkdownV2 escaping.
  - **Jira**: Jira Cloud (REST API v3 ADF) and Jira Server/Data Center (REST API v2, Basic or PAT) supporting both **Create Issue** and **Add Comment**.
  - **Full Event & Filter Routing**: Subscribe per channel to `sms.received`, `sms.sent`, `sms.delivered`, `sms.failed`, `agent.online/offline`, `modem.online/offline`, and `esp32.online/offline`, with per-SIM, sender/number, and keyword (`/regex/` or substring) filters, Fernet-encrypted secrets at rest (`NOTIFICATION_ENCRYPTION_KEY`), and a full delivery audit log with manual/automatic retries.
- **Compliance & Real-Time Streaming**: Append-only `sms_status_log` delivery audit trail, Web Push (VAPID) notifications, and Server-Sent Events (`/api/events`).

---

## Installation (Cloud VM or Local Server)

```bash
sudo ADMIN_USER=admin ADMIN_PASSWORD='YourStrongPassword!' ./install.sh
sudo /opt/sms-app/deploy/setup-letsencrypt.sh sms.example.com admin@example.com
```

Or download a signed release tarball from **[GitHub Releases](https://github.com/antonatosn/rasp-sms-backend/releases/latest)** and verify its checksum & SLSA provenance:

```bash
sha256sum --ignore-missing -c SHA256SUMS.txt
gh attestation verify rasp-sms-backend_v1.0.0.tar.gz -R antonatosn/rasp-sms-backend
```

Next steps:
1. Deploy the Web UI from **[`rasp-sms-frontend`](https://github.com/antonatosn/rasp-sms-frontend)** (`sudo ./deploy/deploy-web.sh` → `/var/www/sms-app`), or pass `--web-dist=...` to `install.sh`.
2. Create an enrollment token in **System → Go Agents → Enroll agent** and install **[`rasp-sms-agent`](https://github.com/antonatosn/rasp-sms-agent)** on each Raspberry Pi / Linux / Windows modem host.
3. Optionally flash **[`rasp-sms-esp32`](https://github.com/antonatosn/rasp-sms-esp32)** onto LILYGO T-Call boards.

---

## Project Structure

```text
├── backend/
│   ├── app/
│   │   ├── main.py                 # FastAPI entrypoint & lifespan hooks
│   │   ├── auth.py                 # Argon2 password hashing, Session & API key auth
│   │   ├── db.py                   # Async psycopg3 connection pool
│   │   ├── routers/                # agents, esp32, messages, notifications, sims, system, auth, users, push
│   │   └── services/               # agent_manager, esp32_manager, modem_manager, notification_*, forward_service, events
│   ├── sql/                        # PostgreSQL schema & indexes
│   └── tests/                      # Pytest suite (CI enforces >85% coverage)
├── deploy/                         # systemd unit (sms-api.service), Nginx config & TLS/DDNS scripts
├── install.sh                      # Standalone server installer
└── SECURITY.md                     # Vulnerability reporting & SLSA verification
```

---

## Development & Testing

```bash
cd backend
PYTHONPATH=. DISABLE_MODEM_WORKERS=1 pytest -v --cov=app --cov=scripts --cov-report=term-missing --cov-fail-under=85
ruff check app/ tests/ scripts/ --select=E9,F63,F7,F82
bandit -r app/ -lll -iii
pip-audit -r requirements.txt
```

---

## Security

- Automated **CodeQL** (`python` + `actions`), **Bandit SARIF**, **pip-audit**, **Dependency Review**, **OpenSSF Scorecard**, **Dependabot**, and **Secret Scanning** run continuously.
- See [SECURITY.md](SECURITY.md) for private vulnerability reporting and release attestation verification, and [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines and test requirements.

---

## RaspSMS Ecosystem

| Repository | Description |
|---|---|
| **[`rasp-sms-backend`](https://github.com/antonatosn/rasp-sms-backend)** *(this repo)* | Central FastAPI + PostgreSQL server managing agents, modems, inbox/outbox, and APIs |
| [`rasp-sms-frontend`](https://github.com/antonatosn/rasp-sms-frontend) | Angular v22 zoneless signals Web Console SPA |
| [`rasp-sms-agent`](https://github.com/antonatosn/rasp-sms-agent) | Standalone Go 1.27 serial/AT/PDU modem agent for Raspberry Pi, Linux & Windows |
| [`rasp-sms-esp32`](https://github.com/antonatosn/rasp-sms-esp32) | Firmware for LILYGO TTGO T-Call ESP32 + SIM800L/C remote Wi-Fi relay nodes |

---

## License

MIT — see [LICENSE](LICENSE).

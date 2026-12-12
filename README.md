# RaspSMS Backend Server (`rasp-sms-backend`)

<!-- STATUS_BADGES_START -->
[![Build & Test](https://img.shields.io/github/actions/workflow/status/antonatosn/rasp-sms-backend/ci.yml?branch=main&label=build%20%26%20test&logo=githubactions&logoColor=white)](https://github.com/antonatosn/rasp-sms-backend/actions/workflows/ci.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/antonatosn/rasp-sms-backend/codeql.yml?branch=main&label=CodeQL&logo=github&logoColor=white)](https://github.com/antonatosn/rasp-sms-backend/actions/workflows/codeql.yml)
[![Security](https://img.shields.io/github/actions/workflow/status/antonatosn/rasp-sms-backend/security.yml?branch=main&label=security&logo=githubactions&logoColor=white)](https://github.com/antonatosn/rasp-sms-backend/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/antonatosn/rasp-sms-backend/badge)](https://scorecard.dev/viewer/?uri=github.com/antonatosn/rasp-sms-backend)
[![Coverage](https://img.shields.io/badge/coverage-%3E85%25%20enforced-brightgreen?logo=pytest&logoColor=white)](https://github.com/antonatosn/rasp-sms-backend/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.168-009688?logo=fastapi&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
[![License: MIT](https://img.shields.io/github/license/antonatosn/rasp-sms-backend)](LICENSE)
<!-- STATUS_BADGES_END -->

Hardware-free **FastAPI + PostgreSQL** central server for the RaspSMS Multi-SIM SMS Gateway. Designed to run in the cloud or on a local server with **zero `libGammu`, `pyserial`, or `udev` dependencies**.

## Companion Repositories

| Repository | Role |
|---|---|
| **[`rasp-sms-backend`](https://github.com/antonatosn/rasp-sms-backend)** *(this repo)* | Hardware-free FastAPI + PostgreSQL central server, schema, Nginx & systemd |
| [`rasp-sms-frontend`](https://github.com/antonatosn/rasp-sms-frontend) | Standalone Angular v22 zoneless signals Web Console SPA |
| [`rasp-sms-agent`](https://github.com/antonatosn/rasp-sms-agent) | Standalone Go serial/AT/PDU modem agent for Raspberry Pi & Linux USB modem hosts |
| [`rasp-sms-esp32`](https://github.com/antonatosn/rasp-sms-esp32) | Standalone LILYGO TTGO T-Call ESP32 + SIM800L/C remote Wi-Fi relay firmware |

---

## ✨ Key Capabilities

- **Go Modem Agent Control Plane (`/api/agents/*`, `WS /api/agents/ws`)**:
  - Enrollment token bootstrap (`agt_enroll_*` → per-agent `agt_*` API key), WebSocket + HTTP fallback sessions, automatic IMSI binding & cross-host SIM roaming (`agent://<agent_id>/<modem_key>`), and ACK-idempotent SMS ingestion (`inbox_meta.source_event_id`).
- **ESP32 T-Call Relay Control Plane (`/api/esp32/*`, `WS /api/esp32/ws`)**:
  - Remote Wi-Fi SIM relays (`esp32://<node_id>`), 1-click `config.h` provisioning, NVS config management, diagnostics, and OTA updates.
- **Unified Async Dispatcher (`modem_manager.py`)**:
  - Dispatches outbound SMS, USSD, raw AT, SIM flush, re-init, and hard reset seamlessly across Go Agent modems and ESP32 relays.
- **Compliance, Forwarding & Real-Time Streaming**:
  - Append-only `sms_status_log` delivery audit trail, automated SMS-to-email forwarding, Web Push (VAPID) notifications, and Server-Sent Events (`/api/events`).

---

## 🏗 Project Structure

```text
rasp-sms-backend/
├── backend/
│   ├── app/
│   │   ├── main.py                 # FastAPI entrypoint & lifespan hooks
│   │   ├── auth.py                 # Session, Bearer token & API key authentication
│   │   ├── db.py                   # Async psycopg3 connection pool
│   │   ├── routers/                # agents, esp32, messages, sims, system, auth, users, compliance, push, sms_templates
│   │   └── services/
│   │       ├── agent_manager.py    # Go Agent enrollment, WS/HTTP sessions & IMSI auto-binding
│   │       ├── esp32_manager.py    # LILYGO T-Call ESP32 WS/HTTP session manager
│   │       ├── modem_manager.py    # Unified async dispatcher across agent:// and esp32://
│   │       ├── multipart.py        # UDH multipart SMS assembly & GSM-7/UCS-2 encoding
│   │       ├── forward_service.py  # Automated SMS-to-email forwarding engine
│   │       ├── system_manager.py   # Service status & agent/backend log aggregation
│   │       └── events.py           # Real-time Server-Sent Events (SSE) broadcaster
│   ├── sql/
│   │   ├── 001_gammu.sql           # Core SMS tables (inbox, outbox, sentitems, phones)
│   │   └── 002_app.sql             # App, Go Agent, ESP32 & compliance schema + indexes
│   └── tests/                      # Pytest backend test suite
├── deploy/                         # systemd unit (sms-api.service), Nginx config & TLS/DDNS scripts
└── install.sh                      # Hardware-free backend server installer
```

---

## 🚀 Installation (Cloud VM or Local Server)

```bash
sudo ADMIN_USER=admin ADMIN_PASSWORD='YourStrongPassword!' ./install.sh
sudo /opt/sms-app/deploy/setup-letsencrypt.sh sms.example.com admin@example.com
```

Then:
1. Deploy the Web UI from **`rasp-sms-frontend`** (`sudo ./deploy/deploy-web.sh` → `/var/www/sms-app`), or pass `--web-dist=...` to `install.sh`.
2. Create an enrollment token in **System → Go Agents → Enroll agent** and install **`rasp-sms-agent`** on each Raspberry Pi / USB modem host.
3. Optionally flash **`rasp-sms-esp32`** onto LILYGO T-Call boards.

---

## 🛠 Running Backend Tests & Checks

```bash
cd backend
PYTHONPATH=. DISABLE_MODEM_WORKERS=1 pytest -v --cov=app --cov=scripts --cov-report=term-missing --cov-fail-under=85
ruff check app/ tests/ scripts/ --select=E9,F63,F7,F82
bandit -r app/ -lll -iii
```

---

## License

MIT — see [LICENSE](LICENSE).

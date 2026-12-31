#!/usr/bin/env bash
# ==============================================================================
# RaspSMS Backend Server — Standalone Installation Script
# ==============================================================================
# Installs the hardware-free FastAPI + PostgreSQL central server and Nginx
# reverse proxy on Debian / Ubuntu / Raspberry Pi OS (Bookworm / Trixie).
# Requires ZERO serial hardware, Gammu, udev, Go, or Node.js packages.
#
# Companion repositories:
#   - rasp-sms-frontend : Angular v22 Web Console (deploy static bundle to /var/www/sms-app)
#   - rasp-sms-agent    : Standalone Go Modem Agent for USB GSM hosts
#   - rasp-sms-esp32    : LILYGO TTGO T-Call ESP32 Wi-Fi relay firmware
#
# Usage:
#   sudo ./install.sh
#   sudo ADMIN_USER=admin ADMIN_PASSWORD='StrongPassword!' ./install.sh
#   sudo ./install.sh --web-dist=/path/to/rasp-sms-frontend/dist/frontend/browser
# ==============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info()  { echo -e "${BLUE}[INFO]${NC} $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*" >&2; }

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  log_error "This script must be run as root (use: sudo ./install.sh)"
  exit 1
fi

WEB_DIST_SRC="${WEB_DIST_SRC:-}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --web-dist=*) WEB_DIST_SRC="${1#*=}"; shift ;;
    --web-dist)   WEB_DIST_SRC="${2:-}"; shift 2 ;;
    -h|--help)
      sed -n '2,18p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *)
      log_error "Unknown argument: $1"
      exit 1
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="${APP_DIR:-/opt/sms-app}"
WEB_DIR="${WEB_DIR:-/var/www/sms-app}"
ENV_DIR="/etc/sms-app"
ENV_FILE="${ENV_DIR}/env"
ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:-}"

log_info "Starting RaspSMS Backend installation from ${REPO_ROOT}..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq

log_info "Installing server packages (PostgreSQL, Python 3, Nginx, Exim4)..."
apt-get install -y --no-install-recommends \
  ca-certificates \
  curl \
  openssl \
  sudo \
  build-essential \
  libpq-dev \
  postgresql \
  postgresql-client \
  postgresql-contrib \
  python3 \
  python3-venv \
  python3-pip \
  python3-dev \
  nginx \
  logrotate \
  certbot \
  python3-certbot-nginx \
  exim4-daemon-light
log_ok "Server packages installed."

# Hardware-free service user: smsapp (no dialout group)
log_info "Configuring hardware-free 'smsapp' system user..."
if ! getent group smsapp >/dev/null 2>&1; then
  groupadd --system smsapp
fi
if ! id -u smsapp >/dev/null 2>&1; then
  useradd --system --gid smsapp --home-dir "${APP_DIR}" --shell /usr/sbin/nologin smsapp
fi
if getent group systemd-journal >/dev/null 2>&1; then
  usermod -aG systemd-journal smsapp
fi
mkdir -p "${ENV_DIR}" "${APP_DIR}" "${WEB_DIR}"

if [[ ! -f "${ENV_FILE}" ]]; then
  log_info "Generating environment configuration at ${ENV_FILE}..."
  APP_PW="$(openssl rand -hex 16)"
  if [[ -z "${ADMIN_PASSWORD}" ]]; then
    ADMIN_PASSWORD="$(openssl rand -hex 12)"
  fi
  cat > "${ENV_FILE}" <<EOF
APP_DB_PASSWORD=${APP_PW}
DATABASE_URL=postgresql://smsapp:${APP_PW}@127.0.0.1:5432/sms
INITIAL_ADMIN_USER=${ADMIN_USER}
INITIAL_ADMIN_PASSWORD=${ADMIN_PASSWORD}
EOF
  log_ok "Created ${ENV_FILE} (initial admin user: '${ADMIN_USER}')."
else
  log_info "Preserving existing ${ENV_FILE}."
fi

chown root:smsapp "${ENV_DIR}" "${ENV_FILE}"
chmod 750 "${ENV_DIR}"
chmod 640 "${ENV_FILE}"

# shellcheck disable=SC1090
. "${ENV_FILE}"

log_info "Starting PostgreSQL and configuring 'sms' database..."
systemctl enable --now postgresql

DB_PASS="${APP_DB_PASSWORD:-}"
if [[ -z "${DB_PASS}" ]]; then
  DB_PASS="$(openssl rand -hex 16)"
fi

sudo -u postgres psql -v ON_ERROR_STOP=1 -v app_pw="${DB_PASS}" <<'EOSQL'
SELECT 'CREATE ROLE smsapp LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'smsapp')\gexec
ALTER ROLE smsapp WITH LOGIN PASSWORD :'app_pw';

SELECT 'CREATE DATABASE sms OWNER smsapp' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'sms')\gexec
EOSQL

if ! sudo -u postgres psql -d sms -tAc "SELECT 1 FROM information_schema.tables WHERE table_name='gammu'" | grep -q 1; then
  log_info "Applying base SMS schema (001_gammu.sql)..."
  sudo -u postgres psql -v ON_ERROR_STOP=1 -d sms -f "${REPO_ROOT}/backend/sql/001_gammu.sql"
fi

log_info "Applying application, Go Agent, ESP32 & compliance schema (002_app.sql)..."
sudo -u postgres psql -v ON_ERROR_STOP=1 -d sms -f "${REPO_ROOT}/backend/sql/002_app.sql"

sudo -u postgres psql -v ON_ERROR_STOP=1 -d sms <<'EOSQL'
GRANT CONNECT ON DATABASE sms TO smsapp;
GRANT CREATE, USAGE ON SCHEMA public TO smsapp;
DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename <> 'sms_status_log' LOOP
    EXECUTE format('ALTER TABLE public.%I OWNER TO smsapp', r.tablename);
  END LOOP;
  FOR r IN SELECT sequencename FROM pg_sequences WHERE schemaname = 'public' AND sequencename <> 'sms_status_log_id_seq' LOOP
    EXECUTE format('ALTER SEQUENCE public.%I OWNER TO smsapp', r.sequencename);
  END LOOP;
END $$;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO smsapp;
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO smsapp;
REVOKE UPDATE, DELETE, TRUNCATE ON sms_status_log FROM smsapp;
EOSQL
log_ok "PostgreSQL database 'sms' initialized."

log_info "Deploying FastAPI backend to ${APP_DIR}..."
mkdir -p "${APP_DIR}/deploy"
cp -r "${REPO_ROOT}/backend/"* "${APP_DIR}/"
cp -r "${REPO_ROOT}/deploy/"* "${APP_DIR}/deploy/"
chmod +x "${APP_DIR}/scripts/init_db.sh" "${APP_DIR}/deploy/setup-letsencrypt.sh" || true

if [[ ! -d "${APP_DIR}/venv" ]]; then
  python3 -m venv "${APP_DIR}/venv"
fi
"${APP_DIR}/venv/bin/pip" install --upgrade pip -q
"${APP_DIR}/venv/bin/pip" install -r "${APP_DIR}/requirements.txt" -q

chown -R root:smsapp "${APP_DIR}"
chmod -R a+rX "${APP_DIR}"
log_ok "Backend deployed to ${APP_DIR}."

if [[ -n "${WEB_DIST_SRC}" && -d "${WEB_DIST_SRC}" ]]; then
  log_info "Copying prebuilt frontend assets from ${WEB_DIST_SRC} to ${WEB_DIR}..."
  # firmware/ and flasher/ belong to the ESP32 boards and are not part of the web app
  find "${WEB_DIR:?}" -mindepth 1 -maxdepth 1 ! -name firmware ! -name flasher ! -name '.*' -exec rm -rf {} +
  cp -r "${WEB_DIST_SRC}/"* "${WEB_DIR}/"
  mkdir -p "${APP_DIR}/static"
  cp -r "${WEB_DIST_SRC}/"* "${APP_DIR}/static/"
  chown -R www-data:www-data "${WEB_DIR}"
  chmod -R a+rX "${WEB_DIR}"
  log_ok "Frontend assets installed to ${WEB_DIR}."
else
  log_warn "No --web-dist directory provided. Deploy the Angular SPA separately from rasp-sms-frontend (deploy/deploy-web.sh -> ${WEB_DIR})."
fi

cp "${REPO_ROOT}/deploy/sms-api.service" /etc/systemd/system/sms-api.service
systemctl daemon-reload
systemctl enable sms-api.service
systemctl restart sms-api.service

# The three nginx files belong together. A server that already has the site file keeps its own versions
if [[ ! -f /etc/nginx/sites-available/sms-app ]]; then
  mkdir -p /etc/nginx/conf.d /etc/nginx/snippets
  cp "${REPO_ROOT}/deploy/nginx-hardening.conf" /etc/nginx/conf.d/00-raspsms-hardening.conf
  cp "${REPO_ROOT}/deploy/nginx-security-headers.conf" /etc/nginx/snippets/raspsms-security-headers.conf
  cp "${REPO_ROOT}/deploy/nginx-sms.conf" /etc/nginx/sites-available/sms-app
fi
ln -sf /etc/nginx/sites-available/sms-app /etc/nginx/sites-enabled/sms-app
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl enable --now nginx
systemctl reload nginx

if [[ -n "${LE_DOMAIN:-}" ]]; then
  log_info "LE_DOMAIN=${LE_DOMAIN} provided — running Let's Encrypt setup..."
  "${REPO_ROOT}/deploy/setup-letsencrypt.sh" "${LE_DOMAIN}" "${LE_EMAIL:-admin@${LE_DOMAIN#*.}}"
fi

sleep 2
API_STATUS="$(systemctl is-active sms-api.service || true)"
NGINX_STATUS="$(systemctl is-active nginx || true)"
IP_ADDR="$(hostname -I | awk '{print $1}')"

echo ""
echo -e "${GREEN}======================================================================${NC}"
echo -e "${GREEN} RaspSMS Backend Installation Complete!${NC}"
echo -e "${GREEN}======================================================================${NC}"
echo -e "  API / Web URL   : http://${IP_ADDR:-localhost}/"
echo -e "  HTTPS / TLS     : sudo ${APP_DIR}/deploy/setup-letsencrypt.sh sms.example.com admin@example.com"
echo -e "  Admin Username  : ${INITIAL_ADMIN_USER:-${ADMIN_USER}}"
echo -e "  Admin Password  : (stored in ${ENV_FILE})"
echo -e "  API Service     : ${API_STATUS} (sms-api.service)"
echo -e "  Nginx Service   : ${NGINX_STATUS} (nginx.service)"
echo -e "  Frontend Dir    : ${WEB_DIR} (deploy from rasp-sms-frontend)"
echo -e "${GREEN}======================================================================${NC}"

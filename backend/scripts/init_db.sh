#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SQL_DIR="${SCRIPT_DIR}/../sql"

mkdir -p /etc/sms-app
chmod 700 /etc/sms-app
if [ ! -f /etc/sms-app/env ]; then
  APP_PW=$(openssl rand -hex 16)
  ADMIN_PW=$(openssl rand -hex 12)
  cat > /etc/sms-app/env <<EOF
APP_DB_PASSWORD=$APP_PW
DATABASE_URL=postgresql://smsapp:$APP_PW@127.0.0.1:5432/sms
INITIAL_ADMIN_USER=admin
INITIAL_ADMIN_PASSWORD=$ADMIN_PW
EOF
  chmod 600 /etc/sms-app/env
fi
# shellcheck disable=SC1091
. /etc/sms-app/env

cd /tmp

sudo -u postgres psql -v ON_ERROR_STOP=1 -v app_pw="$APP_DB_PASSWORD" <<'EOSQL'
SELECT 'CREATE ROLE smsapp LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'smsapp')\gexec
ALTER ROLE smsapp WITH LOGIN PASSWORD :'app_pw';

SELECT 'CREATE DATABASE sms OWNER smsapp' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'sms')\gexec
EOSQL

if ! sudo -u postgres psql -d sms -tAc "SELECT 1 FROM information_schema.tables WHERE table_name='gammu'" | grep -q 1; then
  sudo -u postgres psql -v ON_ERROR_STOP=1 -d sms -f "${SQL_DIR}/001_gammu.sql"
fi
sudo -u postgres psql -v ON_ERROR_STOP=1 -d sms -f "${SQL_DIR}/002_app.sql"

sudo -u postgres psql -v ON_ERROR_STOP=1 -d sms <<'EOSQL'
GRANT CONNECT ON DATABASE sms TO smsapp;
GRANT USAGE ON SCHEMA public TO smsapp;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO smsapp;
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO smsapp;
ALTER TABLE IF EXISTS esp32_node OWNER TO smsapp;
ALTER TABLE IF EXISTS agent_host OWNER TO smsapp;
ALTER TABLE IF EXISTS agent_modem OWNER TO smsapp;
ALTER TABLE IF EXISTS agent_enrollment_token OWNER TO smsapp;
REVOKE UPDATE, DELETE, TRUNCATE ON sms_status_log FROM smsapp;
EOSQL

sudo -u postgres psql -d sms -c "\dt" -c "SELECT phone_id, active, device_path FROM sim ORDER BY active DESC, phone_id;"

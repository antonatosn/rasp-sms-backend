#!/usr/bin/env bash
set -euo pipefail

# shellcheck disable=SC1091
. /etc/sms-app/env
chown root:gammu /etc/sms-app /etc/sms-app/env
chmod 750 /etc/sms-app /etc/gammusms
chmod 640 /etc/sms-app/env
chmod -R a+rX /opt/sms-app

BACKUP_DIR="/root/backup-gammu-files-$(date +%F-%H%M%S)"
mkdir -p "$BACKUP_DIR"
cp -a /etc/gammusms "$BACKUP_DIR/gammusms"
cp -a /usr/local/bin/sms.sh "$BACKUP_DIR/sms.sh"
cp -a /usr/local/bin/mobile.sh "$BACKUP_DIR/mobile.sh"
cp -a /etc/systemd/system/gammu-smsd@.service "$BACKUP_DIR/gammu-smsd@.service"
echo "Backed up configs to $BACKUP_DIR"

echo "Stopping active gammu-smsd services..."
systemctl stop gammu-smsd@1000000001 gammu-smsd@1000000002 gammu-smsd@1000000003

echo "Running final spool import..."
PYTHONPATH=/opt/sms-app /opt/sms-app/venv/bin/python /opt/sms-app/scripts/import_spool.py

write_cfg() {
  local phone="$1"
  local dev="$2"
  cat > "/etc/gammusms/$phone" <<EOF
[gammu]
device = $dev
connection = at

[smsd]
Service = sql
Driver = native_pgsql
Host = 127.0.0.1
User = gammu
Password = $GAMMU_DB_PASSWORD
Database = sms
PhoneID = $phone
DeliveryReport = sms
StatusFrequency = 15
CheckSecurity = 0
EOF
  chown gammu:gammu "/etc/gammusms/$phone"
  chmod 640 "/etc/gammusms/$phone"
}

write_cfg "1000000001" "/dev/sim800_001010000000001"
write_cfg "1000000002" "/dev/sim800_001010000000002"
write_cfg "1000000003" "/dev/sim800_001010000000003"
write_cfg "1000000004" "/dev/sim800_001010000000004"

mkdir -p /etc/systemd/system/gammu-smsd@.service.d
cp /opt/sms-app/deploy/wait-device.conf /etc/systemd/system/gammu-smsd@.service.d/wait-device.conf
cp /opt/sms-app/deploy/sms-api.service /etc/systemd/system/sms-api.service

systemctl daemon-reload
systemctl enable sms-api.service
systemctl restart sms-api.service
systemctl start gammu-smsd@1000000001 gammu-smsd@1000000002 gammu-smsd@1000000003

echo "Cutover complete."

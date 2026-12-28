#!/usr/bin/env bash
# ==============================================================================
# Raspberry Pi Multi-SIM SMS Gateway — Let's Encrypt + Google Cloud DNS Setup
# ==============================================================================
# Provisions and auto-renews a free Let's Encrypt TLS certificate for Nginx,
# and (when /etc/sms-app/gcp-dns-sa.json is present) configures automatic
# Google Cloud DNS A (IPv4) + AAAA (Raspberry Pi native IPv6) updates every 2m.
#
# Usage:
#   sudo ./deploy/setup-letsencrypt.sh [domain] [email] [gcp_zone_name]
#
# Examples:
#   sudo ./deploy/setup-letsencrypt.sh sms.example.com admin@example.com example-zone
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
  log_error "This script must be run as root (use: sudo ./deploy/setup-letsencrypt.sh)"
  exit 1
fi

DOMAIN="${1:-${DOMAIN:-sms.example.com}}"
LE_EMAIL="${2:-${LE_EMAIL:-admin@${DOMAIN#*.}}}"
GCP_DNS_ZONE_ARG="${3:-${GCP_DNS_ZONE:-}}"
NGINX_SITE="/etc/nginx/sites-available/sms-app"
WEB_DIR="${WEB_DIR:-/var/www/sms-app}"
APP_DIR="${APP_DIR:-/opt/sms-app}"
ENV_FILE="/etc/sms-app/env"
GCP_SA_KEY_FILE="${GCP_SA_KEY_FILE:-/etc/sms-app/gcp-dns-sa.json}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log_info "Configuring Let's Encrypt HTTPS for domain: ${DOMAIN} (email: ${LE_EMAIL})"

# ------------------------------------------------------------------------------
# 1. Install Certbot & Nginx / Google Cloud DNS Plugins
# ------------------------------------------------------------------------------
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends \
  certbot \
  python3-certbot-nginx \
  python3-certbot-dns-google \
  python3-cryptography
log_ok "Certbot and plugins installed."

# ------------------------------------------------------------------------------
# 2. Ensure EUI-64 IPv6 Suffix & Configure Google Cloud DNS Dynamic Updater
# ------------------------------------------------------------------------------
if command -v nmcli >/dev/null 2>&1; then
  ETH_CON="$(nmcli -t -f NAME,TYPE connection show --active | awk -F: '$2=="802-3-ethernet"{print $1; exit}')"
  if [[ -n "${ETH_CON}" ]]; then
    CUR_MODE="$(nmcli -g ipv6.addr-gen-mode connection show "${ETH_CON}" 2>/dev/null || true)"
    if [[ "${CUR_MODE}" != "eui64" && "${CUR_MODE}" != "0" ]]; then
      log_info "Configuring ${ETH_CON} to use EUI-64 IPv6 address generation..."
      nmcli connection modify "${ETH_CON}" ipv6.addr-gen-mode eui64 || true
      nmcli connection up "${ETH_CON}" || true
      sleep 2
    fi
  fi
fi

if [[ -f "${GCP_SA_KEY_FILE}" ]]; then
  chmod 600 "${GCP_SA_KEY_FILE}"
  mkdir -p "${APP_DIR}/deploy"
  if [[ "$(realpath "${SCRIPT_DIR}/gcp-ddns-update.py")" != "$(realpath "${APP_DIR}/deploy/gcp-ddns-update.py" 2>/dev/null || true)" ]]; then
    cp "${SCRIPT_DIR}/gcp-ddns-update.py" "${APP_DIR}/deploy/gcp-ddns-update.py"
  fi
  chmod +x "${APP_DIR}/deploy/gcp-ddns-update.py"

  if [[ -f "${ENV_FILE}" ]]; then
    sed -i '/^GCP_DNS_ZONE=/d;/^GCP_DNS_DOMAIN=/d;/^GCP_SA_KEY_FILE=/d' "${ENV_FILE}"
    {
      echo "GCP_SA_KEY_FILE=${GCP_SA_KEY_FILE}"
      echo "GCP_DNS_DOMAIN=${DOMAIN}"
      if [[ -n "${GCP_DNS_ZONE_ARG}" ]]; then
        echo "GCP_DNS_ZONE=${GCP_DNS_ZONE_ARG}"
      fi
    } >> "${ENV_FILE}"
  fi

  PYTHON_BIN="${APP_DIR}/venv/bin/python"
  if [[ ! -x "${PYTHON_BIN}" ]]; then
    PYTHON_BIN="/usr/bin/python3"
  fi

  log_info "Running Google Cloud DNS updater to publish A + AAAA records for ${DOMAIN}..."
  GCP_SA_KEY_FILE="${GCP_SA_KEY_FILE}" \
  GCP_DNS_ZONE="${GCP_DNS_ZONE_ARG}" \
  GCP_DNS_DOMAIN="${DOMAIN}" \
    "${PYTHON_BIN}" "${APP_DIR}/deploy/gcp-ddns-update.py"

  cp "${SCRIPT_DIR}/sms-ddns.service" /etc/systemd/system/sms-ddns.service
  cp "${SCRIPT_DIR}/sms-ddns.timer" /etc/systemd/system/sms-ddns.timer
  systemctl daemon-reload
  systemctl enable --now sms-ddns.timer
  log_ok "Google Cloud DNS A + AAAA auto-updater enabled (sms-ddns.timer every 2m)."
fi

# ------------------------------------------------------------------------------
# 3. Prepare Nginx Virtual Host with Domain Name
# ------------------------------------------------------------------------------
mkdir -p "${WEB_DIR}/.well-known/acme-challenge"
chown -R www-data:www-data "${WEB_DIR}"

mkdir -p /etc/nginx/conf.d /etc/nginx/snippets
if [[ -f "${SCRIPT_DIR}/nginx-hardening.conf" && ! -f /etc/nginx/conf.d/00-raspsms-hardening.conf ]]; then
  cp "${SCRIPT_DIR}/nginx-hardening.conf" /etc/nginx/conf.d/00-raspsms-hardening.conf
fi
if [[ -f "${SCRIPT_DIR}/nginx-security-headers.conf" && ! -f /etc/nginx/snippets/raspsms-security-headers.conf ]]; then
  cp "${SCRIPT_DIR}/nginx-security-headers.conf" /etc/nginx/snippets/raspsms-security-headers.conf
fi
if [[ -f "${SCRIPT_DIR}/nginx-sms.conf" && ! -f "${NGINX_SITE}" ]]; then
  cp "${SCRIPT_DIR}/nginx-sms.conf" "${NGINX_SITE}"
  ln -sf "${NGINX_SITE}" /etc/nginx/sites-enabled/sms-app
  rm -f /etc/nginx/sites-enabled/default
fi

if [[ -f "${NGINX_SITE}" ]]; then
  log_info "Updating server_name in ${NGINX_SITE} to include ${DOMAIN}..."
  sed -i -E "s/^\s*server_name\s+.*;/    server_name ${DOMAIN} _;/" "${NGINX_SITE}"
fi

nginx -t
systemctl enable --now nginx
systemctl reload nginx
log_ok "Nginx reloaded with server_name ${DOMAIN}."

# ------------------------------------------------------------------------------
# 4. Issue & Install Let's Encrypt Certificate
# ------------------------------------------------------------------------------
if [[ -f "${GCP_SA_KEY_FILE}" ]]; then
  log_info "Requesting Let's Encrypt certificate via Google Cloud DNS (DNS-01 challenge)..."
  certbot \
    --dns-google \
    --dns-google-credentials "${GCP_SA_KEY_FILE}" \
    --dns-google-propagation-seconds 30 \
    -i nginx \
    -d "${DOMAIN}" \
    --non-interactive \
    --agree-tos \
    --email "${LE_EMAIL}" \
    --redirect \
    --keep-until-expiring
else
  log_info "Requesting Let's Encrypt certificate via Nginx (HTTP-01 challenge)..."
  certbot --nginx \
    -d "${DOMAIN}" \
    --non-interactive \
    --agree-tos \
    --email "${LE_EMAIL}" \
    --redirect \
    --keep-until-expiring
fi

# ------------------------------------------------------------------------------
# 5. Enable Systemd Auto-Renewal Timer
# ------------------------------------------------------------------------------
if systemctl list-unit-files | grep -q "^certbot.timer"; then
  systemctl enable --now certbot.timer
  log_ok "Enabled systemd certbot.timer for automatic certificate renewal."
fi

mkdir -p /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh <<'EOF'
#!/usr/bin/env bash
systemctl reload nginx
EOF
chmod +x /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh

echo ""
echo -e "${GREEN}======================================================================${NC}"
echo -e "${GREEN} Let's Encrypt HTTPS Enabled for https://${DOMAIN}/${NC}"
echo -e "${GREEN}======================================================================${NC}"
echo -e "  PWA URL         : https://${DOMAIN}/"
echo -e "  Certificate     : /etc/letsencrypt/live/${DOMAIN}/fullchain.pem"
echo -e "  Auto-Renewal    : $(systemctl is-active certbot.timer 2>/dev/null || echo 'enabled')"
echo -e "  GCP DDNS Timer  : $(systemctl is-active sms-ddns.timer 2>/dev/null || echo 'not configured')"
echo -e "${GREEN}======================================================================${NC}"

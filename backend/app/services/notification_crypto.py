"""Encryption, redaction, safe templating, URL validation, and filter matching for notifications."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import socket
from typing import Any
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken

from app.config import settings
from app.db import get_conn

# ---------------------------------------------------------------------------
# Constants & Metadata shared with the API and Frontend UI
# ---------------------------------------------------------------------------

CHANNEL_TYPES: tuple[str, ...] = (
    "webhook",
    "email_smtp",
    "email_gmail",
    "email_outlook",
    "telegram",
    "jira",
)

EMAIL_CHANNEL_TYPES: frozenset[str] = frozenset(
    {"email_smtp", "email_gmail", "email_outlook"}
)

WEBHOOK_PRESETS: tuple[str, ...] = ("generic", "slack", "discord", "teams")

SUPPORTED_FORWARDING_SERVICES: tuple[dict[str, str], ...] = (
    {"type": "email_smtp", "group": "email", "label": "Email (SMTP)"},
    {"type": "email_gmail", "group": "email", "label": "Email (Gmail API)"},
    {"type": "email_outlook", "group": "email", "label": "Email (Outlook / M365)"},
    {"type": "webhook", "group": "webhook", "label": "Webhook (HTTP / Slack / Discord / Teams)"},
    {"type": "telegram", "group": "telegram", "label": "Telegram Bot"},
    {"type": "jira", "group": "jira", "label": "Jira (Cloud / Server)"},
)

EVENT_TYPES: tuple[dict[str, str], ...] = (
    {"id": "sms.received", "group": "sms", "label": "Incoming SMS Received"},
    {"id": "sms.sent", "group": "sms", "label": "Outbound SMS Sent"},
    {"id": "sms.delivered", "group": "sms", "label": "Outbound SMS Delivered"},
    {"id": "sms.failed", "group": "sms", "label": "Outbound SMS Failed"},
    {"id": "agent.online", "group": "infrastructure", "label": "Go Agent Online"},
    {"id": "agent.offline", "group": "infrastructure", "label": "Go Agent Offline"},
    {"id": "modem.online", "group": "infrastructure", "label": "Modem Online"},
    {"id": "modem.offline", "group": "infrastructure", "label": "Modem Offline"},
    {"id": "esp32.online", "group": "infrastructure", "label": "ESP32 Node Online"},
    {"id": "esp32.offline", "group": "infrastructure", "label": "ESP32 Node Offline"},
    {"id": "security.login_lockout", "group": "security", "label": "Security: Login Brute-Force Lockout"},
    {"id": "security.password_changed", "group": "security", "label": "Security: Password Changed"},
    {"id": "security.mfa_changed", "group": "security", "label": "Security: 2FA / TOTP Changed"},
    {"id": "security.admin_action", "group": "security", "label": "Security: Sensitive Admin Action"},
)

VALID_EVENT_IDS: frozenset[str] = frozenset(
    [e["id"] for e in EVENT_TYPES] + ["*"]
)

TEMPLATE_VARIABLES: tuple[dict[str, str], ...] = (
    {"name": "event", "description": "Event identifier (e.g. sms.received, agent.offline)"},
    {"name": "title", "description": "Short human-readable notification title"},
    {"name": "summary", "description": "One-line summary of the event"},
    {"name": "phone_id", "description": "SIM phone ID (MSISDN / slot ID)"},
    {"name": "sim_label", "description": "Friendly SIM label or phone_id"},
    {"name": "sender", "description": "Incoming SMS sender number"},
    {"name": "destination", "description": "Outbound SMS recipient number"},
    {"name": "text", "description": "SMS message text or event details"},
    {"name": "status", "description": "Delivery or device status"},
    {"name": "agent_id", "description": "Go Agent host identifier"},
    {"name": "modem_key", "description": "Agent modem key (IMSI/IMEI/port)"},
    {"name": "node_id", "description": "ESP32 relay node identifier"},
    {"name": "timestamp", "description": "UTC ISO-8601 event timestamp"},
)

# Secret fields stored exclusively in secret_config_enc (never returned in plaintext)
SECRET_FIELD_KEYS: dict[str, tuple[str, ...]] = {
    "webhook": ("signing_secret", "secret_headers"),
    "email_smtp": ("smtp_password",),
    "email_gmail": ("client_secret", "refresh_token"),
    "email_outlook": ("client_secret", "refresh_token"),
    "telegram": ("bot_token",),
    "jira": ("api_token", "password"),
}

_TEMPLATE_TOKEN_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}")
_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "metadata.google.internal",
        "metadata.goog",
        "fd00:ec2::254",
    }
)

_KEYSTORE_NAME = "notification_fernet_key"
_cached_fernet_key: bytes | None = None


def sanitize_log_value(val: Any, max_len: int = 200) -> str:
    """Strip CR/LF and control characters before logging to prevent log injection."""
    text = str(val or "").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = "".join(ch if ord(ch) >= 32 else " " for ch in text).strip()
    if len(text) > max_len:
        return text[: max_len - 3] + "..."
    return text


def derive_fernet_key(raw: str) -> bytes:
    """Accept a valid 32-byte urlsafe-base64 Fernet key or derive one with PBKDF2-HMAC-SHA256."""
    cleaned = (raw or "").strip()
    if not cleaned:
        raise ValueError("Empty encryption key material")
    candidate = cleaned.encode("utf-8")
    try:
        Fernet(candidate)
        return candidate
    except Exception:
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            candidate,
            b"rasp-sms-notification-key-v1",
            200_000,
            dklen=32,
        )
        return base64.urlsafe_b64encode(dk)


def reset_cached_fernet_key() -> None:
    """Clear the cached Fernet key (primarily used in tests)."""
    global _cached_fernet_key
    _cached_fernet_key = None


async def get_fernet() -> Fernet:
    """Return a Fernet instance backed by env config or a persistent DB keystore."""
    global _cached_fernet_key
    if settings.notification_encryption_key.strip():
        return Fernet(derive_fernet_key(settings.notification_encryption_key))

    if _cached_fernet_key is not None:
        return Fernet(_cached_fernet_key)

    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                "SELECT key_value FROM app_kv_secret WHERE key_name = %s",
                (_KEYSTORE_NAME,),
            )
            row = await cur.fetchone()
            if row and row.get("key_value"):
                _cached_fernet_key = derive_fernet_key(str(row["key_value"]))
                return Fernet(_cached_fernet_key)

            generated = Fernet.generate_key()
            await cur.execute(
                """
                INSERT INTO app_kv_secret (key_name, key_value)
                VALUES (%s, %s)
                ON CONFLICT (key_name) DO NOTHING
                """,
                (_KEYSTORE_NAME, generated.decode("ascii")),
            )
            await conn.commit()
            await cur.execute(
                "SELECT key_value FROM app_kv_secret WHERE key_name = %s",
                (_KEYSTORE_NAME,),
            )
            row2 = await cur.fetchone()
            final_key = str(row2["key_value"]) if row2 else generated.decode("ascii")
            _cached_fernet_key = derive_fernet_key(final_key)
            return Fernet(_cached_fernet_key)


async def encrypt_secrets(secrets_dict: dict[str, Any]) -> str:
    """Encrypt a secret dictionary as a Fernet token string."""
    cleaned: dict[str, Any] = {}
    for k, v in (secrets_dict or {}).items():
        if v is None:
            continue
        if isinstance(v, str):
            if v.strip():
                cleaned[k] = v.strip()
        elif isinstance(v, dict):
            sub = {str(sk).strip(): str(sv).strip() for sk, sv in v.items() if str(sk).strip() and str(sv).strip()}
            if sub:
                cleaned[k] = sub
        else:
            cleaned[k] = v
    if not cleaned:
        return ""
    fernet = await get_fernet()
    raw = json.dumps(cleaned, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return fernet.encrypt(raw).decode("ascii")


async def decrypt_secrets(token: str | None) -> dict[str, Any]:
    """Decrypt a Fernet-encrypted secrets blob back into a dictionary."""
    if not token or not token.strip():
        return {}
    fernet = await get_fernet()
    try:
        raw = fernet.decrypt(token.strip().encode("ascii"))
    except InvalidToken as exc:
        raise ValueError(
            "Unable to decrypt stored channel secrets (check NOTIFICATION_ENCRYPTION_KEY)"
        ) from exc
    data = json.loads(raw.decode("utf-8"))
    return data if isinstance(data, dict) else {}


def mask_secret(value: Any) -> str:
    """Produce a safe redacted hint without revealing secret material."""
    if isinstance(value, dict):
        keys = sorted(str(k) for k in value.keys())
        return f"{len(keys)} header(s): {', '.join(keys)}" if keys else ""
    text = str(value or "")
    if not text:
        return ""
    if len(text) <= 6:
        return "••••••"
    return f"{text[:2]}••••{text[-2:]}"


def provider_short_label(channel_type: str, config: dict[str, Any] | None = None) -> str:
    """Return a concise human-readable provider label for UI badges and summaries."""
    cfg = config if isinstance(config, dict) else {}
    if channel_type == "webhook":
        preset = str(cfg.get("preset") or "generic").strip().lower()
        if preset == "slack":
            return "Slack Webhook"
        if preset == "discord":
            return "Discord Webhook"
        if preset == "teams":
            return "Teams Webhook"
        return "Webhook"
    if channel_type == "email_smtp":
        return "Email (SMTP)"
    if channel_type == "email_gmail":
        return "Gmail API"
    if channel_type == "email_outlook":
        return "Outlook Graph"
    if channel_type == "telegram":
        return "Telegram Bot"
    if channel_type == "jira":
        return "Jira Server/DC" if str(cfg.get("deployment") or "").strip().lower() == "server" else "Jira Cloud"
    return channel_type


def _has_configured_emails(raw: Any) -> bool:
    if isinstance(raw, list):
        return any(str(x).strip() for x in raw)
    if isinstance(raw, str):
        return any(x.strip() for x in re.split(r"[,;\n]+", raw))
    return False


def evaluate_channel_readiness(
    channel_type: str,
    config: dict[str, Any] | None,
    secret_fields_set: list[str] | set[str],
    secret_error: str | None = None,
) -> tuple[bool, str | None]:
    """Return (is_configured, reason_if_not) indicating whether a channel has all required config & credentials."""
    if secret_error:
        return False, secret_error

    cfg = config if isinstance(config, dict) else {}
    secrets_present = set(secret_fields_set or ())

    if channel_type == "webhook":
        if not str(cfg.get("url") or "").strip():
            return False, "Webhook URL is missing"
        return True, None

    if channel_type == "email_smtp":
        if not str(cfg.get("smtp_host") or "").strip():
            return False, "SMTP host is missing"
        return True, None

    if channel_type == "email_gmail":
        if not str(cfg.get("client_id") or "").strip():
            return False, "Google OAuth Client ID is missing"
        if "client_secret" not in secrets_present:
            return False, "Google OAuth Client Secret is missing"
        if "refresh_token" not in secrets_present:
            return False, "Google OAuth2 account not connected"
        return True, None

    if channel_type == "email_outlook":
        if not str(cfg.get("client_id") or "").strip():
            return False, "Microsoft Client ID is missing"
        if "client_secret" not in secrets_present:
            return False, "Microsoft Client Secret is missing"
        auth_mode = str(cfg.get("auth_mode") or "client_credentials").strip().lower()
        if auth_mode == "oauth_delegated":
            if "refresh_token" not in secrets_present:
                return False, "Microsoft OAuth2 account not connected"
        else:
            if not str(cfg.get("sender_mailbox") or "").strip():
                return False, "Sender mailbox is missing"
        return True, None

    if channel_type == "telegram":
        if not str(cfg.get("chat_id") or "").strip():
            return False, "Telegram chat ID is missing"
        if "bot_token" not in secrets_present:
            return False, "Telegram bot token is missing"
        return True, None

    if channel_type == "jira":
        if not str(cfg.get("base_url") or "").strip():
            return False, "Jira base URL is missing"
        mode = str(cfg.get("mode") or "create_issue").strip().lower()
        if mode == "add_comment":
            if not str(cfg.get("issue_key") or "").strip():
                return False, "Jira issue key is missing"
        else:
            if not str(cfg.get("project_key") or "").strip():
                return False, "Jira project key is missing"
        deployment = str(cfg.get("deployment") or "cloud").strip().lower()
        auth_mode = str(cfg.get("auth_mode") or ("basic" if deployment == "cloud" else "pat")).strip().lower()
        if auth_mode == "pat":
            if "api_token" not in secrets_present:
                return False, "Jira Personal Access Token is missing"
        else:
            email_or_user = str(cfg.get("email") or cfg.get("username") or "").strip()
            has_pw = "api_token" in secrets_present or "password" in secrets_present
            if not email_or_user or not has_pw:
                return False, "Jira account email/username and API token are required"
        return True, None

    return False, f"Unsupported channel type '{channel_type}'"


async def redact_channel_row(row: dict[str, Any]) -> dict[str, Any]:
    """Convert a DB notification_channel row into a safe API response object."""
    enc = row.get("secret_config_enc") or ""
    secret_fields_set: list[str] = []
    secret_hints: dict[str, str] = {}
    secret_error: str | None = None
    if enc:
        try:
            decrypted = await decrypt_secrets(enc)
            for k, v in decrypted.items():
                if v:
                    secret_fields_set.append(k)
                    secret_hints[k] = mask_secret(v)
        except ValueError as exc:
            secret_error = str(exc)

    cfg = row.get("config")
    if isinstance(cfg, str):
        try:
            cfg = json.loads(cfg)
        except Exception:
            cfg = {}
    if not isinstance(cfg, dict):
        cfg = {}

    ctype = str(row["channel_type"])
    enabled = bool(row["enabled"])
    configured, config_issue = evaluate_channel_readiness(ctype, cfg, secret_fields_set, secret_error)
    has_default_recipients = _has_configured_emails(cfg.get("to")) if ctype in EMAIL_CHANNEL_TYPES else False

    return {
        "id": row["id"],
        "name": row["name"],
        "channel_type": ctype,
        "provider_label": provider_short_label(ctype, cfg),
        "enabled": enabled,
        "configured": configured,
        "ready": enabled and configured,
        "config_issue": config_issue,
        "has_default_recipients": has_default_recipients,
        "is_default_email": bool(row.get("is_default_email", False)),
        "events": list(row.get("events") or []),
        "sim_filter": list(row.get("sim_filter") or []),
        "sender_filter": row.get("sender_filter") or "",
        "keyword_filter": row.get("keyword_filter") or "",
        "config": cfg,
        "secret_fields_set": sorted(secret_fields_set),
        "secret_hints": secret_hints,
        "secret_error": secret_error,
        "oauth_connected": "refresh_token" in secret_fields_set,
        "last_status": row.get("last_status") or "",
        "last_error": row.get("last_error"),
        "last_sent_at": row["last_sent_at"].isoformat() if row.get("last_sent_at") else None,
        "created_at": row["created_at"].isoformat() if row.get("created_at") else None,
        "updated_at": row["updated_at"].isoformat() if row.get("updated_at") else None,
    }


def _check_ip_allowed(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_private: bool) -> None:
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise ValueError("Link-local, multicast, or unspecified IP addresses are not allowed")
    if not allow_private and (ip.is_private or ip.is_loopback or ip.is_reserved):
        raise ValueError("Private or loopback addresses are blocked for this channel")


def validate_external_url(
    url: str,
    *,
    allow_private: bool = True,
    require_https: bool = False,
    resolve_dns: bool = True,
) -> str:
    """Validate an outbound HTTP(S) URL and block metadata, link-local, and (optionally) private/loopback IPs."""
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError("URL is required")
    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if require_https:
        if scheme != "https":
            raise ValueError("URL must use https://")
    elif scheme not in ("http", "https"):
        raise ValueError("URL must start with http:// or https://")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("URL must include a valid hostname")
    if host in _BLOCKED_METADATA_HOSTS:
        raise ValueError("Cloud metadata endpoints are not allowed")
    if not allow_private and host in ("localhost", "localhost.localdomain") or host.endswith(".localhost"):
        raise ValueError("Private or loopback addresses are blocked for this channel")
    try:
        ip = ipaddress.ip_address(host)
        _check_ip_allowed(ip, allow_private=allow_private)
        return cleaned
    except ValueError as exc:
        if "not allowed" in str(exc) or "blocked" in str(exc):
            raise
    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if scheme == "https" else 80), type=socket.SOCK_STREAM)
            for info in infos:
                addr_str = info[4][0]
                if not addr_str:
                    continue
                resolved_ip = ipaddress.ip_address(addr_str.split("%", 1)[0])
                _check_ip_allowed(resolved_ip, allow_private=allow_private)
        except ValueError as exc:
            if "not allowed" in str(exc) or "blocked" in str(exc):
                raise
        except OSError:
            # Offline/unresolvable DNS handled at delivery time; literal IPs and metadata hostnames already checked
            pass
    return cleaned


def render_template(template: str, context: dict[str, Any]) -> str:
    """Safely interpolate {{variable}} placeholders without Python str.format attribute access."""
    if not template:
        return ""

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in context:
            return match.group(0)
        val = context.get(key)
        return "" if val is None else str(val)

    return _TEMPLATE_TOKEN_RE.sub(_replace, template)


def _matches_pattern_expr(expr: str, value: str) -> bool:
    """Match an optional comma-separated substring list or /regex/ expression."""
    cleaned = (expr or "").strip()
    if not cleaned:
        return True
    target = value or ""
    if len(cleaned) >= 2 and cleaned.startswith("/") and cleaned.endswith("/"):
        pattern = cleaned[1:-1]
        if len(pattern) > 200:
            return False
        try:
            return re.search(pattern, target, flags=re.IGNORECASE) is not None
        except re.error:
            return False
    tokens = [t.strip().lower() for t in cleaned.split(",") if t.strip()]
    if not tokens:
        return True
    lower_target = target.lower()
    return any(tok in lower_target for tok in tokens)


def matches_channel_filters(
    channel: dict[str, Any],
    event_type: str,
    phone_id: str | None,
    context: dict[str, Any],
) -> bool:
    """Return True if a channel's event, SIM, sender, and keyword filters match the event."""
    if not channel.get("enabled"):
        return False

    events = list(channel.get("events") or [])
    if "*" not in events and event_type not in events:
        return False

    sim_filter = [s.strip() for s in (channel.get("sim_filter") or []) if s and s.strip()]
    if sim_filter:
        if not phone_id or phone_id not in sim_filter:
            return False

    sender_expr = str(channel.get("sender_filter") or "").strip()
    if sender_expr:
        sender_candidate = str(context.get("sender") or context.get("destination") or "")
        if not _matches_pattern_expr(sender_expr, sender_candidate):
            return False

    keyword_expr = str(channel.get("keyword_filter") or "").strip()
    if keyword_expr:
        text_candidate = str(context.get("text") or context.get("summary") or "")
        if not _matches_pattern_expr(keyword_expr, text_candidate):
            return False

    return True

"""Notification provider clients: Webhook (Generic/Slack/Discord/Teams), Email (SMTP/Gmail/Outlook), Telegram, Jira."""
from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.message import EmailMessage
import hashlib
import hmac
import html
import json
import re
import smtplib
import ssl
import time
from typing import Any
from urllib.parse import quote, urlencode

import httpx

from app.services.notification_crypto import (
    render_template,
    validate_external_url,
)

DEFAULT_HTTP_TIMEOUT_SEC = 15.0
GMAIL_TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GMAIL_SEND_URL = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"
GMAIL_SCOPES = "https://www.googleapis.com/auth/gmail.send"

OUTLOOK_AUTH_URL_TMPL = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize"
OUTLOOK_TOKEN_URL_TMPL = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
OUTLOOK_GRAPH_BASE = "https://graph.microsoft.com/v1.0"
OUTLOOK_DELEGATED_SCOPES = "offline_access https://graph.microsoft.com/Mail.Send"

TELEGRAM_API_BASE = "https://api.telegram.org"

_TENANT_RE = re.compile(r"^[a-zA-Z0-9._-]{2,128}$")
_ISSUE_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,20}-\d+$")

# In-memory short-lived OAuth2 access token cache: cache_key -> (access_token, expires_at_mono)
_oauth_token_cache: dict[str, tuple[str, float]] = {}


def clear_oauth_token_cache() -> None:
    _oauth_token_cache.clear()


@dataclass
class DeliveryResult:
    ok: bool
    http_status: int | None = None
    response_snippet: str = ""
    error_message: str | None = None


@dataclass
class NotificationEvent:
    event_type: str
    phone_id: str | None = None
    sim_label: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_context(self) -> dict[str, Any]:
        p = self.payload or {}
        sim_name = self.sim_label or self.phone_id or ""
        sender = str(p.get("sender") or "")
        destination = str(p.get("destination") or "")
        text = str(p.get("text") or p.get("reason") or p.get("message") or "")
        status = str(p.get("status") or "")
        agent_id = str(p.get("agent_id") or "")
        modem_key = str(p.get("modem_key") or "")
        node_id = str(p.get("node_id") or "")

        title = format_default_title(self.event_type, sim_name, sender, destination, agent_id, modem_key, node_id, status)
        summary = format_default_summary(self.event_type, sim_name, sender, destination, text, agent_id, modem_key, node_id, status)
        return {
            "event": self.event_type,
            "title": title,
            "summary": summary,
            "phone_id": self.phone_id or "",
            "sim_label": sim_name,
            "sender": sender,
            "destination": destination,
            "text": text,
            "status": status,
            "agent_id": agent_id,
            "modem_key": modem_key,
            "node_id": node_id,
            "timestamp": self.timestamp,
        }


def format_default_title(
    event_type: str,
    sim_name: str,
    sender: str,
    destination: str,
    agent_id: str,
    modem_key: str,
    node_id: str,
    status: str,
) -> str:
    if event_type == "sms.received":
        return f"SMS from {sender or 'Unknown'} -> {sim_name or 'SIM'}"
    if event_type == "sms.sent":
        return f"SMS sent to {destination or 'Unknown'} via {sim_name or 'SIM'}"
    if event_type == "sms.delivered":
        return f"SMS delivered to {destination or 'Unknown'} ({sim_name or 'SIM'})"
    if event_type == "sms.failed":
        return f"SMS delivery failed for {destination or 'Unknown'} ({status or 'Error'})"
    if event_type == "agent.online":
        return f"Agent online: {agent_id or 'unknown'}"
    if event_type == "agent.offline":
        return f"Agent offline: {agent_id or 'unknown'}"
    if event_type == "modem.online":
        return f"Modem online: {sim_name or modem_key or 'unknown'}"
    if event_type == "modem.offline":
        return f"Modem offline: {sim_name or modem_key or 'unknown'}"
    if event_type == "esp32.online":
        return f"ESP32 node online: {node_id or sim_name or 'unknown'}"
    if event_type == "esp32.offline":
        return f"ESP32 node offline: {node_id or sim_name or 'unknown'}"
    return f"RaspSMS Event: {event_type}"


def format_default_summary(
    event_type: str,
    sim_name: str,
    sender: str,
    destination: str,
    text: str,
    agent_id: str,
    modem_key: str,
    node_id: str,
    status: str,
) -> str:
    if event_type == "sms.received":
        return f"[{sim_name or 'SIM'}] From {sender or 'Unknown'}: {text}"
    if event_type in ("sms.sent", "sms.delivered", "sms.failed"):
        detail = f" — {text}" if text else ""
        return f"[{sim_name or 'SIM'}] {event_type} to {destination or 'Unknown'} ({status or 'ok'}){detail}"
    if event_type.startswith("agent."):
        return f"Agent {agent_id or 'unknown'} is now {'online' if event_type.endswith('.online') else 'offline'}"
    if event_type.startswith("modem."):
        return f"Modem {modem_key or sim_name or 'unknown'} on {agent_id or 'agent'} is now {'online' if event_type.endswith('.online') else 'offline'}"
    if event_type.startswith("esp32."):
        return f"ESP32 node {node_id or 'unknown'} ({sim_name or 'unbound'}) is now {'online' if event_type.endswith('.online') else 'offline'}"
    return text or event_type


def format_default_body(ctx: dict[str, Any]) -> str:
    lines = [ctx["title"]]
    if ctx["event"].startswith("sms."):
        if ctx["sim_label"]:
            lines.append(f"SIM: {ctx['sim_label']}")
        if ctx["sender"]:
            lines.append(f"From: {ctx['sender']}")
        if ctx["destination"]:
            lines.append(f"To: {ctx['destination']}")
        if ctx["status"]:
            lines.append(f"Status: {ctx['status']}")
        if ctx["text"]:
            lines.append("")
            lines.append(ctx["text"])
    else:
        lines.append(ctx["summary"])
        if ctx["agent_id"]:
            lines.append(f"Agent: {ctx['agent_id']}")
        if ctx["modem_key"]:
            lines.append(f"Modem: {ctx['modem_key']}")
        if ctx["node_id"]:
            lines.append(f"ESP32 Node: {ctx['node_id']}")
        if ctx["sim_label"]:
            lines.append(f"SIM: {ctx['sim_label']}")
        if ctx["text"]:
            lines.append(f"Details: {ctx['text']}")
    lines.append("")
    lines.append(f"Timestamp: {ctx['timestamp']}")
    return "\n".join(lines)


def _split_emails(raw: Any) -> list[str]:
    if isinstance(raw, list):
        items = [str(x).strip() for x in raw]
    elif isinstance(raw, str):
        items = [x.strip() for x in re.split(r"[,;\n]+", raw)]
    else:
        items = []
    return [x for x in items if x]


def _truncate(text: str, limit: int = 400) -> str:
    cleaned = (text or "").strip()
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 3] + "..."


def _escape_markdown_v2(text: str) -> str:
    return re.sub(r"([_*\[\]()~`>#+\-=|{}.!\\])", r"\\\1", text or "")


# ---------------------------------------------------------------------------
# 1. Generic Webhook + Slack / Discord / Teams Presets
# ---------------------------------------------------------------------------


def build_webhook_payload(
    config: dict[str, Any],
    event: NotificationEvent,
    delivery_id: int | None = None,
) -> dict[str, Any]:
    ctx = event.to_context()
    preset = str(config.get("preset") or "generic").strip().lower()
    custom_tmpl = str(config.get("payload_template") or "").strip()
    if custom_tmpl:
        # JSON-escape interpolated values so quotes/newlines in SMS text cannot break or inject JSON.
        json_ctx = {k: json.dumps(str(v), ensure_ascii=False)[1:-1] for k, v in ctx.items()}
        rendered = render_template(custom_tmpl, json_ctx)
        parsed = json.loads(rendered)
        if isinstance(parsed, dict):
            return parsed
        return {"payload": parsed}

    if preset == "slack":
        fields: list[dict[str, str]] = []
        if ctx["sim_label"]:
            fields.append({"type": "mrkdwn", "text": f"*SIM:*\n{ctx['sim_label']}"})
        if ctx["sender"]:
            fields.append({"type": "mrkdwn", "text": f"*From:*\n{ctx['sender']}"})
        if ctx["destination"]:
            fields.append({"type": "mrkdwn", "text": f"*To:*\n{ctx['destination']}"})
        if ctx["status"]:
            fields.append({"type": "mrkdwn", "text": f"*Status:*\n{ctx['status']}"})
        blocks: list[dict[str, Any]] = [
            {"type": "header", "text": {"type": "plain_text", "text": ctx["title"][:150]}},
        ]
        if fields:
            blocks.append({"type": "section", "fields": fields})
        if ctx["text"]:
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": ctx["text"][:2900]}})
        blocks.append(
            {
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": f"`{ctx['event']}` · {ctx['timestamp']}"}],
            }
        )
        return {"text": ctx["summary"], "blocks": blocks}

    if preset == "discord":
        color_map = {
            "sms.received": 0x10B981,
            "sms.delivered": 0x22C55E,
            "sms.sent": 0x3B82F6,
            "sms.failed": 0xEF4444,
            "agent.offline": 0xEF4444,
            "modem.offline": 0xF59E0B,
            "esp32.offline": 0xEF4444,
        }
        embed_fields: list[dict[str, Any]] = []
        if ctx["sim_label"]:
            embed_fields.append({"name": "SIM", "value": ctx["sim_label"], "inline": True})
        if ctx["sender"]:
            embed_fields.append({"name": "From", "value": ctx["sender"], "inline": True})
        if ctx["destination"]:
            embed_fields.append({"name": "To", "value": ctx["destination"], "inline": True})
        if ctx["status"]:
            embed_fields.append({"name": "Status", "value": ctx["status"], "inline": True})
        return {
            "content": "",
            "embeds": [
                {
                    "title": ctx["title"][:256],
                    "description": (ctx["text"] or ctx["summary"])[:4000],
                    "color": color_map.get(ctx["event"], 0x3B82F6),
                    "fields": embed_fields,
                    "footer": {"text": f"RaspSMS · {ctx['event']}"},
                    "timestamp": ctx["timestamp"],
                }
            ],
        }

    if preset == "teams":
        facts: list[dict[str, str]] = [{"title": "Event", "value": ctx["event"]}]
        if ctx["sim_label"]:
            facts.append({"title": "SIM", "value": ctx["sim_label"]})
        if ctx["sender"]:
            facts.append({"title": "From", "value": ctx["sender"]})
        if ctx["destination"]:
            facts.append({"title": "To", "value": ctx["destination"]})
        if ctx["status"]:
            facts.append({"title": "Status", "value": ctx["status"]})
        return {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [
                            {"type": "TextBlock", "size": "Medium", "weight": "Bolder", "text": ctx["title"]},
                            {"type": "FactSet", "facts": facts},
                            {"type": "TextBlock", "text": ctx["text"] or ctx["summary"], "wrap": True},
                        ],
                    },
                }
            ],
        }

    return {
        "event": event.event_type,
        "delivery_id": delivery_id,
        "timestamp": event.timestamp,
        "phone_id": event.phone_id,
        "sim_label": ctx["sim_label"],
        "title": ctx["title"],
        "summary": ctx["summary"],
        "data": {k: v for k, v in (event.payload or {}).items() if not str(k).startswith("_")},
    }


async def deliver_webhook(
    config: dict[str, Any],
    secrets: dict[str, Any],
    event: NotificationEvent,
    delivery_id: int | None = None,
) -> DeliveryResult:
    allow_private = bool(config.get("allow_private_networks", True))
    url = validate_external_url(str(config.get("url") or ""), allow_private=allow_private)
    method = str(config.get("method") or "POST").strip().upper()
    if method not in ("POST", "PUT"):
        method = "POST"
    timeout_sec = max(2.0, min(60.0, float(config.get("timeout_sec") or DEFAULT_HTTP_TIMEOUT_SEC)))

    body_dict = build_webhook_payload(config, event, delivery_id=delivery_id)
    raw_body = json.dumps(body_dict, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    headers: dict[str, str] = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "RaspSMS-Notifier/2.0",
        "X-RaspSMS-Event": event.event_type,
        "X-RaspSMS-Timestamp": event.timestamp,
    }
    if delivery_id is not None:
        headers["X-RaspSMS-Delivery"] = str(delivery_id)

    custom_headers = config.get("headers") or {}
    if isinstance(custom_headers, dict):
        for k, v in custom_headers.items():
            if str(k).strip():
                headers[str(k).strip()] = str(v)

    secret_headers = secrets.get("secret_headers") or {}
    if isinstance(secret_headers, dict):
        for k, v in secret_headers.items():
            if str(k).strip():
                headers[str(k).strip()] = str(v)

    signing_secret = str(secrets.get("signing_secret") or "").strip()
    if signing_secret:
        sig = hmac.new(signing_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        headers["X-RaspSMS-Signature-256"] = f"sha256={sig}"

    async with httpx.AsyncClient(timeout=timeout_sec, follow_redirects=False) as client:
        resp = await client.request(method, url, content=raw_body, headers=headers)

    ok = 200 <= resp.status_code < 300
    snippet = _truncate(resp.text)
    return DeliveryResult(
        ok=ok,
        http_status=resp.status_code,
        response_snippet=snippet,
        error_message=None if ok else f"HTTP {resp.status_code}: {snippet or resp.reason_phrase}",
    )


# ---------------------------------------------------------------------------
# 2. Email — SMTP (STARTTLS / SSL-TLS / Plain + Auth)
# ---------------------------------------------------------------------------


def _build_mime_message(
    sender: str,
    to_addrs: list[str],
    cc_addrs: list[str],
    subject: str,
    body: str,
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = ", ".join(to_addrs)
    if cc_addrs:
        msg["Cc"] = ", ".join(cc_addrs)
    msg["Subject"] = subject.replace("\r", " ").replace("\n", " ").strip()
    msg.set_content(body, subtype="plain", charset="utf-8")
    return msg


def _send_smtp_channel_sync(
    host: str,
    port: int,
    security: str,
    username: str,
    password: str,
    sender: str,
    to_addrs: list[str],
    cc_addrs: list[str],
    subject: str,
    body: str,
    timeout_sec: float = DEFAULT_HTTP_TIMEOUT_SEC,
) -> None:
    msg = _build_mime_message(sender, to_addrs, cc_addrs, subject, body)
    all_recipients = [*to_addrs, *cc_addrs]
    sec = (security or "starttls").strip().lower()
    tls_ctx = ssl.create_default_context()

    if sec == "ssl":
        with smtplib.SMTP_SSL(host, port, timeout=timeout_sec, context=tls_ctx) as server:
            if username:
                server.login(username, password)
            server.send_message(msg, from_addr=sender, to_addrs=all_recipients)
    else:
        with smtplib.SMTP(host, port, timeout=timeout_sec) as server:
            server.ehlo()
            if sec == "starttls":
                server.starttls(context=tls_ctx)
                server.ehlo()
            if username:
                server.login(username, password)
            server.send_message(msg, from_addr=sender, to_addrs=all_recipients)


async def send_email_smtp(
    config: dict[str, Any],
    secrets: dict[str, Any],
    *,
    sender_override: str | None = None,
    recipients_override: list[str] | None = None,
    subject: str,
    body: str,
) -> DeliveryResult:
    host = str(config.get("smtp_host") or "").strip()
    if not host:
        raise ValueError("SMTP host is required")
    port = int(config.get("smtp_port") or 587)
    security = str(config.get("security") or "starttls").strip().lower()
    if security not in ("starttls", "ssl", "none"):
        raise ValueError("SMTP security must be one of: starttls, ssl, none")
    username = str(config.get("smtp_username") or "").strip()
    password = str(secrets.get("smtp_password") or "")
    sender = (sender_override or str(config.get("from_addr") or "") or username).strip()
    if not sender:
        raise ValueError("From email address is required")
    to_addrs = recipients_override if recipients_override is not None else _split_emails(config.get("to"))
    cc_addrs = [] if recipients_override is not None else _split_emails(config.get("cc"))
    if not to_addrs:
        raise ValueError("At least one recipient email address is required")
    timeout_sec = max(3.0, min(60.0, float(config.get("timeout_sec") or DEFAULT_HTTP_TIMEOUT_SEC)))

    await asyncio.to_thread(
        _send_smtp_channel_sync,
        host,
        port,
        security,
        username,
        password,
        sender,
        to_addrs,
        cc_addrs,
        subject,
        body,
        timeout_sec,
    )
    return DeliveryResult(ok=True, response_snippet=f"SMTP delivered to {len(to_addrs) + len(cc_addrs)} recipient(s)")


# ---------------------------------------------------------------------------
# 3. Email — Gmail REST API (OAuth2 Refresh Token + Browser Connect Flow)
# ---------------------------------------------------------------------------


def build_gmail_authorize_url(client_id: str, redirect_uri: str, state: str) -> str:
    params = {
        "client_id": client_id.strip(),
        "redirect_uri": redirect_uri.strip(),
        "response_type": "code",
        "scope": GMAIL_SCOPES,
        "access_type": "offline",
        "prompt": "consent",
        "state": state,
    }
    return f"{GMAIL_AUTH_URL}?{urlencode(params)}"


async def exchange_gmail_code(
    client_id: str,
    client_secret: str,
    code: str,
    redirect_uri: str,
) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=DEFAULT_HTTP_TIMEOUT_SEC) as client:
        resp = await client.post(
            GMAIL_TOKEN_URL,
            data={
                "code": code,
                "client_id": client_id.strip(),
                "client_secret": client_secret.strip(),
                "redirect_uri": redirect_uri.strip(),
                "grant_type": "authorization_code",
            },
        )
    if resp.status_code >= 400:
        raise ValueError(f"Google token exchange failed (HTTP {resp.status_code}): {_truncate(resp.text)}")
    data = resp.json()
    if not data.get("refresh_token"):
        raise ValueError(
            "Google did not return a refresh_token. Ensure prompt=consent and revoke prior app access if re-connecting."
        )
    return data


async def _get_gmail_access_token(
    channel_id: int | None,
    client_id: str,
    client_secret: str,
    refresh_token: str,
    timeout_sec: float,
) -> str:
    fp = hashlib.sha256(f"{client_id}:{refresh_token}".encode("utf-8")).hexdigest()[:16]
    cache_key = f"gmail:{channel_id}:{fp}"
    cached = _oauth_token_cache.get(cache_key)
    now = time.monotonic()
    if cached and cached[1] > now:
        return cached[0]

    async with httpx.AsyncClient(timeout=timeout_sec) as client:
        resp = await client.post(
            GMAIL_TOKEN_URL,
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
            },
        )
    if resp.status_code >= 400:
        raise ValueError(f"Gmail OAuth token refresh failed (HTTP {resp.status_code}): {_truncate(resp.text)}")
    payload = resp.json()
    access_token = str(payload.get("access_token") or "").strip()
    if not access_token:
        raise ValueError("Gmail OAuth token response missing access_token")
    expires_in = max(60, int(payload.get("expires_in") or 3600))
    _oauth_token_cache[cache_key] = (access_token, now + expires_in - 60)
    return access_token


async def send_email_gmail(
    config: dict[str, Any],
    secrets: dict[str, Any],
    *,
    channel_id: int | None = None,
    sender_override: str | None = None,
    recipients_override: list[str] | None = None,
    subject: str,
    body: str,
) -> DeliveryResult:
    client_id = str(config.get("client_id") or "").strip()
    client_secret = str(secrets.get("client_secret") or "").strip()
    refresh_token = str(secrets.get("refresh_token") or "").strip()
    if not client_id or not client_secret or not refresh_token:
        raise ValueError("Gmail API requires client_id, client_secret, and refresh_token (or OAuth2 connect)")

    sender = (sender_override or str(config.get("from_addr") or "") or "me").strip()
    to_addrs = recipients_override if recipients_override is not None else _split_emails(config.get("to"))
    cc_addrs = [] if recipients_override is not None else _split_emails(config.get("cc"))
    if not to_addrs:
        raise ValueError("At least one recipient email address is required")
    timeout_sec = max(3.0, min(60.0, float(config.get("timeout_sec") or DEFAULT_HTTP_TIMEOUT_SEC)))

    access_token = await _get_gmail_access_token(
        channel_id, client_id, client_secret, refresh_token, timeout_sec
    )
    msg = _build_mime_message(sender, to_addrs, cc_addrs, subject, body)
    raw_b64 = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")

    async with httpx.AsyncClient(timeout=timeout_sec) as client:
        resp = await client.post(
            GMAIL_SEND_URL,
            headers={"Authorization": f"Bearer {access_token}"},
            json={"raw": raw_b64},
        )
    ok = 200 <= resp.status_code < 300
    snippet = _truncate(resp.text)
    return DeliveryResult(
        ok=ok,
        http_status=resp.status_code,
        response_snippet=snippet,
        error_message=None if ok else f"Gmail API HTTP {resp.status_code}: {snippet}",
    )


# ---------------------------------------------------------------------------
# 4. Email — Outlook / Microsoft 365 Graph API (Client Credentials + Delegated OAuth2)
# ---------------------------------------------------------------------------


def _validate_tenant_id(tenant_id: str) -> str:
    cleaned = (tenant_id or "common").strip()
    if not _TENANT_RE.match(cleaned):
        raise ValueError("Invalid Azure AD / Entra tenant_id")
    return cleaned


def build_outlook_authorize_url(
    tenant_id: str,
    client_id: str,
    redirect_uri: str,
    state: str,
) -> str:
    tenant = _validate_tenant_id(tenant_id)
    params = {
        "client_id": client_id.strip(),
        "response_type": "code",
        "redirect_uri": redirect_uri.strip(),
        "response_mode": "query",
        "scope": OUTLOOK_DELEGATED_SCOPES,
        "state": state,
    }
    return f"{OUTLOOK_AUTH_URL_TMPL.format(tenant=tenant)}?{urlencode(params)}"


async def exchange_outlook_code(
    tenant_id: str,
    client_id: str,
    client_secret: str,
    code: str,
    redirect_uri: str,
) -> dict[str, Any]:
    tenant = _validate_tenant_id(tenant_id)
    token_url = OUTLOOK_TOKEN_URL_TMPL.format(tenant=tenant)
    async with httpx.AsyncClient(timeout=DEFAULT_HTTP_TIMEOUT_SEC) as client:
        resp = await client.post(
            token_url,
            data={
                "client_id": client_id.strip(),
                "client_secret": client_secret.strip(),
                "code": code,
                "redirect_uri": redirect_uri.strip(),
                "grant_type": "authorization_code",
                "scope": OUTLOOK_DELEGATED_SCOPES,
            },
        )
    if resp.status_code >= 400:
        raise ValueError(f"Microsoft token exchange failed (HTTP {resp.status_code}): {_truncate(resp.text)}")
    data = resp.json()
    if not data.get("refresh_token"):
        raise ValueError("Microsoft did not return a refresh_token (ensure offline_access scope is granted)")
    return data


async def _get_outlook_access_token(
    channel_id: int | None,
    tenant_id: str,
    client_id: str,
    client_secret: str,
    auth_mode: str,
    refresh_token: str,
    timeout_sec: float,
) -> str:
    tenant = _validate_tenant_id(tenant_id)
    fp = hashlib.sha256(f"{tenant}:{client_id}:{auth_mode}:{refresh_token}".encode("utf-8")).hexdigest()[:16]
    cache_key = f"outlook:{channel_id}:{fp}"
    cached = _oauth_token_cache.get(cache_key)
    now = time.monotonic()
    if cached and cached[1] > now:
        return cached[0]

    token_url = OUTLOOK_TOKEN_URL_TMPL.format(tenant=tenant)
    if auth_mode == "client_credentials":
        form_data = {
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": "https://graph.microsoft.com/.default",
            "grant_type": "client_credentials",
        }
    else:
        form_data = {
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
            "scope": OUTLOOK_DELEGATED_SCOPES,
            "grant_type": "refresh_token",
        }

    async with httpx.AsyncClient(timeout=timeout_sec) as client:
        resp = await client.post(token_url, data=form_data)
    if resp.status_code >= 400:
        raise ValueError(f"Outlook OAuth token error (HTTP {resp.status_code}): {_truncate(resp.text)}")
    payload = resp.json()
    access_token = str(payload.get("access_token") or "").strip()
    if not access_token:
        raise ValueError("Outlook OAuth response missing access_token")
    expires_in = max(60, int(payload.get("expires_in") or 3600))
    _oauth_token_cache[cache_key] = (access_token, now + expires_in - 60)
    return access_token


async def send_email_outlook(
    config: dict[str, Any],
    secrets: dict[str, Any],
    *,
    channel_id: int | None = None,
    recipients_override: list[str] | None = None,
    subject: str,
    body: str,
) -> DeliveryResult:
    auth_mode = str(config.get("auth_mode") or "client_credentials").strip().lower()
    if auth_mode not in ("client_credentials", "oauth_delegated"):
        raise ValueError("Outlook auth_mode must be 'client_credentials' or 'oauth_delegated'")

    tenant_id = _validate_tenant_id(str(config.get("tenant_id") or "common"))
    client_id = str(config.get("client_id") or "").strip()
    client_secret = str(secrets.get("client_secret") or "").strip()
    refresh_token = str(secrets.get("refresh_token") or "").strip()
    sender_mailbox = str(config.get("sender_mailbox") or "").strip()

    if not client_id or not client_secret:
        raise ValueError("Outlook Graph API requires client_id and client_secret")
    if auth_mode == "client_credentials" and not sender_mailbox:
        raise ValueError("Outlook client_credentials mode requires sender_mailbox (e.g. alerts@company.com)")
    if auth_mode == "oauth_delegated" and not refresh_token:
        raise ValueError("Outlook delegated mode requires refresh_token (use Connect with Microsoft)")

    to_addrs = recipients_override if recipients_override is not None else _split_emails(config.get("to"))
    cc_addrs = [] if recipients_override is not None else _split_emails(config.get("cc"))
    if not to_addrs:
        raise ValueError("At least one recipient email address is required")
    timeout_sec = max(3.0, min(60.0, float(config.get("timeout_sec") or DEFAULT_HTTP_TIMEOUT_SEC)))

    access_token = await _get_outlook_access_token(
        channel_id, tenant_id, client_id, client_secret, auth_mode, refresh_token, timeout_sec
    )
    if auth_mode == "client_credentials":
        send_url = f"{OUTLOOK_GRAPH_BASE}/users/{quote(sender_mailbox, safe='')}/sendMail"
    else:
        send_url = f"{OUTLOOK_GRAPH_BASE}/me/sendMail"

    message_obj: dict[str, Any] = {
        "subject": subject.replace("\r", " ").replace("\n", " ").strip(),
        "body": {"contentType": "Text", "content": body},
        "toRecipients": [{"emailAddress": {"address": addr}} for addr in to_addrs],
    }
    if cc_addrs:
        message_obj["ccRecipients"] = [{"emailAddress": {"address": addr}} for addr in cc_addrs]

    async with httpx.AsyncClient(timeout=timeout_sec) as client:
        resp = await client.post(
            send_url,
            headers={"Authorization": f"Bearer {access_token}"},
            json={"message": message_obj, "saveToSentItems": bool(config.get("save_to_sent_items", True))},
        )
    ok = 200 <= resp.status_code < 300
    snippet = _truncate(resp.text) or "Accepted"
    return DeliveryResult(
        ok=ok,
        http_status=resp.status_code,
        response_snippet=snippet,
        error_message=None if ok else f"Microsoft Graph HTTP {resp.status_code}: {snippet}",
    )


_LEGACY_PLACEHOLDER_SENDER = "SMS <noreply@example.com>"


async def deliver_email_event(
    channel_type: str,
    config: dict[str, Any],
    secrets: dict[str, Any],
    event: NotificationEvent,
    *,
    channel_id: int | None = None,
    sender_override: str | None = None,
    recipients_override: list[str] | None = None,
) -> DeliveryResult:
    ctx = event.to_context()
    subj_tmpl = str(config.get("subject_template") or "").strip()
    body_tmpl = str(config.get("body_template") or "").strip()
    subject = render_template(subj_tmpl, ctx) if subj_tmpl else ctx["title"]
    body = render_template(body_tmpl, ctx) if body_tmpl else format_default_body(ctx)

    cleaned_recipients = [r.strip() for r in (recipients_override or []) if r and r.strip()]
    eff_recipients = cleaned_recipients if cleaned_recipients else None

    clean_sender = (sender_override or "").strip()
    configured_from = str(config.get("from_addr") or "").strip()
    has_implicit_provider_sender = (
        channel_type in ("email_gmail", "email_outlook")
        or (channel_type == "email_smtp" and bool(str(config.get("smtp_username") or "").strip()))
    )
    if clean_sender and (
        clean_sender != _LEGACY_PLACEHOLDER_SENDER
        or (not configured_from and not has_implicit_provider_sender)
    ):
        eff_sender: str | None = clean_sender
    else:
        eff_sender = None

    if channel_type == "email_smtp":
        return await send_email_smtp(
            config,
            secrets,
            sender_override=eff_sender,
            recipients_override=eff_recipients,
            subject=subject,
            body=body,
        )
    if channel_type == "email_gmail":
        return await send_email_gmail(
            config,
            secrets,
            channel_id=channel_id,
            sender_override=eff_sender,
            recipients_override=eff_recipients,
            subject=subject,
            body=body,
        )
    if channel_type == "email_outlook":
        return await send_email_outlook(
            config,
            secrets,
            channel_id=channel_id,
            recipients_override=eff_recipients,
            subject=subject,
            body=body,
        )
    raise ValueError(f"Unsupported email channel type: {channel_type}")


# ---------------------------------------------------------------------------
# 5. Telegram Bot API
# ---------------------------------------------------------------------------


def _format_telegram_text(config: dict[str, Any], ctx: dict[str, Any], parse_mode: str) -> str:
    custom_tmpl = str(config.get("message_template") or "").strip()
    if custom_tmpl:
        if parse_mode == "HTML":
            safe_ctx = {k: html.escape(str(v)) for k, v in ctx.items()}
            return render_template(custom_tmpl, safe_ctx)[:4096]
        if parse_mode == "MarkdownV2":
            safe_ctx = {k: _escape_markdown_v2(str(v)) for k, v in ctx.items()}
            return render_template(custom_tmpl, safe_ctx)[:4096]
        return render_template(custom_tmpl, ctx)[:4096]

    if parse_mode == "HTML":
        parts = [f"<b>{html.escape(ctx['title'])}</b>"]
        if ctx["sim_label"]:
            parts.append(f"<b>SIM:</b> <code>{html.escape(ctx['sim_label'])}</code>")
        if ctx["sender"]:
            parts.append(f"<b>From:</b> <code>{html.escape(ctx['sender'])}</code>")
        if ctx["destination"]:
            parts.append(f"<b>To:</b> <code>{html.escape(ctx['destination'])}</code>")
        if ctx["status"]:
            parts.append(f"<b>Status:</b> {html.escape(ctx['status'])}")
        if ctx["text"]:
            parts.append("")
            parts.append(html.escape(ctx["text"]))
        parts.append("")
        parts.append(f"<i>{html.escape(ctx['event'])} · {html.escape(ctx['timestamp'])}</i>")
        return "\n".join(parts)[:4096]

    if parse_mode == "MarkdownV2":
        parts = [f"*{_escape_markdown_v2(ctx['title'])}*"]
        if ctx["sim_label"]:
            parts.append(f"*SIM:* `{_escape_markdown_v2(ctx['sim_label'])}`")
        if ctx["sender"]:
            parts.append(f"*From:* `{_escape_markdown_v2(ctx['sender'])}`")
        if ctx["destination"]:
            parts.append(f"*To:* `{_escape_markdown_v2(ctx['destination'])}`")
        if ctx["text"]:
            parts.append("")
            parts.append(_escape_markdown_v2(ctx["text"]))
        return "\n".join(parts)[:4096]

    return format_default_body(ctx)[:4096]


async def deliver_telegram(
    config: dict[str, Any],
    secrets: dict[str, Any],
    event: NotificationEvent,
) -> DeliveryResult:
    bot_token = str(secrets.get("bot_token") or "").strip()
    if not bot_token or ":" not in bot_token:
        raise ValueError("Valid Telegram bot_token is required (format: <bot_id>:<token>)")
    chat_id = str(config.get("chat_id") or "").strip()
    if not chat_id:
        raise ValueError("Telegram chat_id is required")

    parse_mode = str(config.get("parse_mode") if config.get("parse_mode") is not None else "HTML").strip()
    if parse_mode not in ("HTML", "MarkdownV2", ""):
        parse_mode = "HTML"
    timeout_sec = max(3.0, min(60.0, float(config.get("timeout_sec") or DEFAULT_HTTP_TIMEOUT_SEC)))

    ctx = event.to_context()
    body: dict[str, Any] = {
        "chat_id": chat_id,
        "text": _format_telegram_text(config, ctx, parse_mode),
        "disable_notification": bool(config.get("disable_notification", False)),
        "disable_web_page_preview": bool(config.get("disable_web_page_preview", True)),
    }
    if parse_mode:
        body["parse_mode"] = parse_mode
    thread_id = config.get("message_thread_id")
    if thread_id is not None and str(thread_id).strip():
        body["message_thread_id"] = int(str(thread_id).strip())

    # Note: Never include bot_token in logs or error messages.
    url = f"{TELEGRAM_API_BASE}/bot{quote(bot_token, safe=':')}/sendMessage"
    async with httpx.AsyncClient(timeout=timeout_sec) as client:
        resp = await client.post(url, json=body)

    # V2: Never store Telegram's raw response body (which echoes back the sent SMS text & sender).
    ok = 200 <= resp.status_code < 300
    msg_id: Any = None
    err_desc = ""
    try:
        data = resp.json()
        if isinstance(data, dict):
            if data.get("ok") is False:
                ok = False
            res_obj = data.get("result")
            if isinstance(res_obj, dict) and res_obj.get("message_id") is not None:
                msg_id = res_obj["message_id"]
            if not ok:
                ec = data.get("error_code")
                desc = str(data.get("description") or "").strip()
                err_desc = f"{ec}: {desc}" if (ec is not None and desc) else (desc or resp.reason_phrase or "")
    except Exception:
        if not ok:
            err_desc = resp.reason_phrase or "invalid response"

    if ok:
        snippet = f"Telegram OK (message_id={msg_id})" if msg_id is not None else "Telegram OK"
        err_msg = None
    else:
        snippet = _truncate(f"Telegram API error ({resp.status_code}): {err_desc}".strip(), 200)
        err_msg = f"Telegram API HTTP {resp.status_code}: {err_desc or 'request failed'}"
    return DeliveryResult(
        ok=ok,
        http_status=resp.status_code,
        response_snippet=snippet,
        error_message=err_msg,
    )


# ---------------------------------------------------------------------------
# 6. Jira (Cloud API v3 & Server/Data Center API v2 — Create Issue / Add Comment)
# ---------------------------------------------------------------------------


def _to_atlassian_adf(text: str) -> dict[str, Any]:
    """Convert plain multi-line text into Atlassian Document Format (ADF) for Jira Cloud v3."""
    paragraphs: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        if line.strip():
            paragraphs.append({"type": "paragraph", "content": [{"type": "text", "text": line}]})
        else:
            paragraphs.append({"type": "paragraph", "content": []})
    if not paragraphs:
        paragraphs.append({"type": "paragraph", "content": [{"type": "text", "text": "(empty)"}]})
    return {"type": "doc", "version": 1, "content": paragraphs}


async def deliver_jira(
    config: dict[str, Any],
    secrets: dict[str, Any],
    event: NotificationEvent,
) -> DeliveryResult:
    allow_private = bool(config.get("allow_private_networks", True))
    base_url = validate_external_url(str(config.get("base_url") or ""), allow_private=allow_private).rstrip("/")
    deployment = str(config.get("deployment") or "cloud").strip().lower()
    if deployment not in ("cloud", "server"):
        raise ValueError("Jira deployment must be 'cloud' or 'server'")
    mode = str(config.get("mode") or "create_issue").strip().lower()
    if mode not in ("create_issue", "add_comment"):
        raise ValueError("Jira mode must be 'create_issue' or 'add_comment'")
    timeout_sec = max(3.0, min(60.0, float(config.get("timeout_sec") or DEFAULT_HTTP_TIMEOUT_SEC)))

    headers: dict[str, str] = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": "RaspSMS-Notifier/2.0",
    }
    auth_mode = str(config.get("auth_mode") or ("basic" if deployment == "cloud" else "pat")).strip().lower()
    api_token = str(secrets.get("api_token") or "").strip()
    password = str(secrets.get("password") or "").strip()
    email_or_user = str(config.get("email") or config.get("username") or "").strip()

    if auth_mode == "pat":
        if not api_token:
            raise ValueError("Jira Personal Access Token (api_token) is required")
        headers["Authorization"] = f"Bearer {api_token}"
    else:
        secret_pw = api_token or password
        if not email_or_user or not secret_pw:
            raise ValueError("Jira Basic auth requires email/username and api_token/password")
        cred = base64.b64encode(f"{email_or_user}:{secret_pw}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {cred}"

    api_ver = "3" if deployment == "cloud" else "2"
    ctx = event.to_context()
    summary_tmpl = str(config.get("summary_template") or "").strip()
    desc_tmpl = str(config.get("description_template") or "").strip()
    summary = (render_template(summary_tmpl, ctx) if summary_tmpl else ctx["title"])[:255]
    description_text = render_template(desc_tmpl, ctx) if desc_tmpl else format_default_body(ctx)

    if mode == "create_issue":
        project_key = str(config.get("project_key") or "").strip().upper()
        if not project_key:
            raise ValueError("Jira project_key is required for create_issue mode")
        issue_type = str(config.get("issue_type") or "Task").strip()
        fields: dict[str, Any] = {
            "project": {"key": project_key},
            "summary": summary,
            "issuetype": {"name": issue_type},
            "description": _to_atlassian_adf(description_text) if deployment == "cloud" else description_text,
        }
        priority = str(config.get("priority") or "").strip()
        if priority:
            fields["priority"] = {"name": priority}
        raw_labels = config.get("labels") or []
        if isinstance(raw_labels, str):
            labels = [x.strip() for x in raw_labels.split(",") if x.strip()]
        else:
            labels = [str(x).strip() for x in raw_labels if str(x).strip()]
        if labels:
            fields["labels"] = labels

        url = f"{base_url}/rest/api/{api_ver}/issue"
        payload: dict[str, Any] = {"fields": fields}
    else:
        raw_issue_key = render_template(str(config.get("issue_key") or "").strip(), ctx).upper()
        if not _ISSUE_KEY_RE.match(raw_issue_key):
            raise ValueError("Valid Jira issue_key (e.g. OPS-123) is required for add_comment mode")
        url = f"{base_url}/rest/api/{api_ver}/issue/{quote(raw_issue_key, safe='-')}/comment"
        payload = {
            "body": _to_atlassian_adf(description_text) if deployment == "cloud" else description_text
        }

    async with httpx.AsyncClient(timeout=timeout_sec, follow_redirects=False) as client:
        resp = await client.post(url, headers=headers, json=payload)

    ok = 200 <= resp.status_code < 300
    snippet = _truncate(resp.text)
    return DeliveryResult(
        ok=ok,
        http_status=resp.status_code,
        response_snippet=snippet,
        error_message=None if ok else f"Jira API HTTP {resp.status_code}: {snippet}",
    )


# ---------------------------------------------------------------------------
# Unified Dispatch Switch
# ---------------------------------------------------------------------------


async def deliver_to_provider(
    channel_type: str,
    config: dict[str, Any],
    secrets: dict[str, Any],
    event: NotificationEvent,
    *,
    channel_id: int | None = None,
    delivery_id: int | None = None,
    sender_override: str | None = None,
    recipients_override: list[str] | None = None,
) -> DeliveryResult:
    if channel_type == "webhook":
        return await deliver_webhook(config, secrets, event, delivery_id=delivery_id)
    if channel_type in ("email_smtp", "email_gmail", "email_outlook"):
        return await deliver_email_event(
            channel_type,
            config,
            secrets,
            event,
            channel_id=channel_id,
            sender_override=sender_override,
            recipients_override=recipients_override,
        )
    if channel_type == "telegram":
        return await deliver_telegram(config, secrets, event)
    if channel_type == "jira":
        return await deliver_jira(config, secrets, event)
    raise ValueError(f"Unsupported notification channel type: {channel_type}")

"""Unit and API tests for the unified Notification & Webhook Engine."""
from __future__ import annotations

import asyncio
import base64
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import urlparse

os.environ.setdefault("DISABLE_MODEM_WORKERS", "1")

from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
import httpx
import pytest

from app.auth import CurrentUser, get_current_user, require_admin
from app.config import settings
from app.routers.notifications import router as notifications_router
from app.routers.sims import router as sims_router
from app.services.forward_service import _send_email_with_default_provider, process_pending_forwards
from app.services.notification_crypto import (
    decrypt_secrets,
    derive_fernet_key,
    encrypt_secrets,
    evaluate_channel_readiness,
    get_fernet,
    mask_secret,
    matches_channel_filters,
    provider_short_label,
    redact_channel_row,
    render_template,
    reset_cached_fernet_key,
    sanitize_log_value,
    validate_external_url,
)
from app.services.notification_providers import (
    DeliveryResult,
    NotificationEvent,
    build_gmail_authorize_url,
    build_outlook_authorize_url,
    build_webhook_payload,
    clear_oauth_token_cache,
    deliver_email_event,
    deliver_jira,
    deliver_telegram,
    deliver_to_provider,
    deliver_webhook,
    exchange_gmail_code,
    exchange_outlook_code,
    format_default_body,
    format_default_summary,
    format_default_title,
    send_email_gmail,
    send_email_outlook,
    send_email_smtp,
)
from app.services.notification_service import (
    NotificationService,
    validate_channel_payload,
)


def _mock_conn_ctx(cur: MagicMock):
    mock_conn = MagicMock()
    mock_conn.commit = AsyncMock()

    @asynccontextmanager
    async def _cursor():
        yield cur

    mock_conn.cursor = _cursor

    @asynccontextmanager
    async def _get_conn():
        yield mock_conn

    return _get_conn, mock_conn


# ---------------------------------------------------------------------------
# 1. Crypto, Redaction, URL Validation, Templates, and Filters
# ---------------------------------------------------------------------------


def test_crypto_key_derivation_and_encryption(monkeypatch: pytest.MonkeyPatch):
    reset_cached_fernet_key()
    raw_key = Fernet.generate_key().decode("ascii")
    assert derive_fernet_key(raw_key) == raw_key.encode("ascii")

    derived = derive_fernet_key("my-custom-passphrase")
    assert Fernet(derived) is not None

    with pytest.raises(ValueError, match="Empty"):
        derive_fernet_key("   ")

    async def _run():
        monkeypatch.setattr(settings, "notification_encryption_key", "unit-test-secret-key")
        token = await encrypt_secrets(
            {
                "signing_secret": "  whsec_12345  ",
                "empty_str": "   ",
                "none_val": None,
                "secret_headers": {"Authorization": "Bearer abc", "": "skip"},
                "num": 42,
            }
        )
        assert token
        dec = await decrypt_secrets(token)
        assert dec == {
            "signing_secret": "whsec_12345",
            "secret_headers": {"Authorization": "Bearer abc"},
            "num": 42,
        }
        assert await encrypt_secrets({}) == ""
        assert await decrypt_secrets("") == {}

        # Invalid token fails cleanly
        with pytest.raises(ValueError, match="Unable to decrypt"):
            await decrypt_secrets("not-a-valid-fernet-token")

        # DB keystore fallback when env key is blank
        monkeypatch.setattr(settings, "notification_encryption_key", "")
        reset_cached_fernet_key()
        cur = MagicMock()
        cur.execute = AsyncMock()
        generated_key = Fernet.generate_key().decode("ascii")
        cur.fetchone = AsyncMock(side_effect=[None, {"key_value": generated_key}])
        fake_conn, _ = _mock_conn_ctx(cur)
        with patch("app.services.notification_crypto.get_conn", fake_conn):
            f1 = await get_fernet()
            assert f1 is not None
            # Cached on second call
            f2 = await get_fernet()
            assert f2 is not None

        # Existing key path in DB keystore
        reset_cached_fernet_key()
        cur2 = MagicMock()
        cur2.execute = AsyncMock()
        cur2.fetchone = AsyncMock(return_value={"key_value": generated_key})
        fake_conn2, _ = _mock_conn_ctx(cur2)
        with patch("app.services.notification_crypto.get_conn", fake_conn2):
            f3 = await get_fernet()
            assert f3 is not None

    asyncio.run(_run())
    reset_cached_fernet_key()


def test_masking_redaction_sanitization_and_urls(monkeypatch: pytest.MonkeyPatch):
    assert mask_secret("") == ""
    assert mask_secret("123456") == "••••••"
    assert mask_secret("abcdefghij") == "ab••••ij"
    assert mask_secret({"Authorization": "x", "X-Key": "y"}) == "2 header(s): Authorization, X-Key"

    assert sanitize_log_value("hello\r\nworld\x00test") == "hello  world test"
    assert sanitize_log_value("a" * 50, max_len=10) == "aaaaaaa..."

    assert validate_external_url("https://hooks.example.com/sms") == "https://hooks.example.com/sms"
    assert validate_external_url("http://192.168.1.50:8123/api/webhook") == "http://192.168.1.50:8123/api/webhook"

    for bad_url in [
        "",
        "ftp://example.com/a",
        "file:///etc/passwd",
        "https://",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://169.254.10.10/test",
    ]:
        with pytest.raises(ValueError):
            validate_external_url(bad_url)

    with pytest.raises(ValueError, match="Private"):
        validate_external_url("http://127.0.0.1:8080/hook", allow_private=False)

    async def _run():
        monkeypatch.setattr(settings, "notification_encryption_key", "redact-test-key")
        enc = await encrypt_secrets({"refresh_token": "rt_secret_999", "client_secret": "cs_abc1234"})
        now = datetime.now(timezone.utc)
        redacted = await redact_channel_row(
            {
                "id": 7,
                "name": "Gmail",
                "channel_type": "email_gmail",
                "enabled": True,
                "is_default_email": True,
                "events": ["sms.received"],
                "sim_filter": ["1001"],
                "sender_filter": "+30",
                "keyword_filter": "OTP",
                "config": json.dumps({"client_id": "cid-1"}),
                "secret_config_enc": enc,
                "last_status": "sent",
                "last_error": None,
                "last_sent_at": now,
                "created_at": now,
                "updated_at": now,
            }
        )
        assert redacted["secret_fields_set"] == ["client_secret", "refresh_token"]
        assert redacted["oauth_connected"] is True
        assert "rt_secret_999" not in json.dumps(redacted)
        assert redacted["config"] == {"client_id": "cid-1"}

        # Corrupt ciphertext should surface secret_error without crashing list endpoint
        bad = await redact_channel_row(
            {
                "id": 8,
                "name": "Broken",
                "channel_type": "webhook",
                "enabled": True,
                "events": ["sms.received"],
                "config": "{bad-json",
                "secret_config_enc": "corrupt-token",
            }
        )
        assert bad["secret_error"] is not None
        assert bad["config"] == {}

    asyncio.run(_run())


def test_templates_and_filter_matching():
    ctx = {"sender": "+306900000000", "text": "Your OTP code is 123456", "phone_id": "1001", "none_key": None}
    rendered = render_template("From {{ sender }}: {{text}} {{unknown}} {{none_key}}", ctx)
    assert rendered == "From +306900000000: Your OTP code is 123456 {{unknown}} "
    assert render_template("", ctx) == ""

    base_ch = {
        "enabled": True,
        "events": ["sms.received"],
        "sim_filter": ["1001"],
        "sender_filter": "+3069, Bank",
        "keyword_filter": "/otp\\s+code/i",
    }
    # Note: regex uses /pattern/ without trailing flags (always case-insensitive)
    base_ch["keyword_filter"] = "/otp\\s+code/"
    assert matches_channel_filters(base_ch, "sms.received", "1001", ctx) is True
    assert matches_channel_filters({**base_ch, "enabled": False}, "sms.received", "1001", ctx) is False
    assert matches_channel_filters(base_ch, "sms.failed", "1001", ctx) is False
    assert matches_channel_filters({**base_ch, "events": ["*"]}, "sms.failed", "1001", ctx) is True
    assert matches_channel_filters(base_ch, "sms.received", "9999", ctx) is False
    assert matches_channel_filters(base_ch, "sms.received", None, ctx) is False
    assert matches_channel_filters({**base_ch, "sender_filter": "+44"}, "sms.received", "1001", ctx) is False
    assert matches_channel_filters({**base_ch, "keyword_filter": "missing"}, "sms.received", "1001", ctx) is False
    assert matches_channel_filters({**base_ch, "keyword_filter": "/[invalid/"}, "sms.received", "1001", ctx) is False


# ---------------------------------------------------------------------------
# 2. Provider Formatting & HTTP/SMTP Delivery Tests
# ---------------------------------------------------------------------------


def test_event_formatting_all_types():
    for ev_type in [
        "sms.received",
        "sms.sent",
        "sms.delivered",
        "sms.failed",
        "agent.online",
        "agent.offline",
        "modem.online",
        "modem.offline",
        "esp32.online",
        "esp32.offline",
        "custom.other",
    ]:
        ev = NotificationEvent(
            event_type=ev_type,
            phone_id="1001",
            sim_label="Work SIM",
            payload={
                "sender": "+306900000000",
                "destination": "+306911111111",
                "text": "Hello!",
                "status": "OK",
                "agent_id": "rpi-1",
                "modem_key": "imsi-1",
                "node_id": "esp32-1",
            },
        )
        ctx = ev.to_context()
        assert ctx["title"]
        assert ctx["summary"]
        body = format_default_body(ctx)
        assert "Timestamp:" in body
    assert format_default_title("other", "", "", "", "", "", "", "") == "RaspSMS Event: other"
    assert format_default_summary("other", "", "", "", "hi", "", "", "", "") == "hi"


def test_webhook_presets_and_hmac_delivery():
    ev = NotificationEvent(
        event_type="sms.received",
        phone_id="1001",
        sim_label="Primary SIM",
        payload={"sender": "+306900000000", "text": 'Code "1234"\nLine 2'},
    )
    generic = build_webhook_payload({"preset": "generic"}, ev, delivery_id=12)
    assert generic["event"] == "sms.received"
    assert generic["delivery_id"] == 12

    slack = build_webhook_payload({"preset": "slack"}, ev)
    assert "blocks" in slack and slack["text"]

    discord = build_webhook_payload({"preset": "discord"}, ev)
    assert discord["embeds"][0]["color"] == 0x10B981

    teams = build_webhook_payload({"preset": "teams"}, ev)
    assert teams["attachments"][0]["content"]["type"] == "AdaptiveCard"

    custom = build_webhook_payload(
        {"payload_template": '{"from":"{{sender}}","msg":"{{text}}"}'},
        ev,
    )
    assert custom == {"from": "+306900000000", "msg": 'Code "1234"\nLine 2'}

    captured: dict[str, Any] = {}

    def _handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["url"] = str(request.url)
        captured["headers"] = dict(request.headers)
        captured["body"] = request.content
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(_handler)

    async def _run():
        real_client = httpx.AsyncClient
        with patch(
            "app.services.notification_providers.httpx.AsyncClient",
            side_effect=lambda **kw: real_client(transport=transport, **kw),
        ):
            res = await deliver_webhook(
                {
                    "url": "https://hooks.example.com/events",
                    "method": "PUT",
                    "preset": "generic",
                    "headers": {"X-Custom": "1"},
                },
                {
                    "signing_secret": "supersecret",
                    "secret_headers": {"Authorization": "Bearer tok"},
                },
                ev,
                delivery_id=99,
            )
            assert res.ok is True
            assert res.http_status == 200
            assert captured["method"] == "PUT"
            assert captured["headers"]["x-custom"] == "1"
            assert captured["headers"]["authorization"] == "Bearer tok"
            assert captured["headers"]["x-raspsms-delivery"] == "99"
            expected_sig = hmac.new(b"supersecret", captured["body"], hashlib.sha256).hexdigest()
            assert captured["headers"]["x-raspsms-signature-256"] == f"sha256={expected_sig}"

    asyncio.run(_run())


def test_email_smtp_delivery():
    ev = NotificationEvent(
        event_type="sms.received",
        phone_id="1001",
        sim_label="SIM 1",
        payload={"sender": "+3069", "text": "Hello SMTP"},
    )

    async def _run():
        mock_smtp = MagicMock()
        mock_smtp.__enter__.return_value = mock_smtp
        with patch("app.services.notification_providers.smtplib.SMTP", return_value=mock_smtp):
            res = await deliver_email_event(
                "email_smtp",
                {
                    "smtp_host": "smtp.example.com",
                    "smtp_port": 587,
                    "security": "starttls",
                    "smtp_username": "user@example.com",
                    "from_addr": "alerts@example.com",
                    "to": ["ops@example.com"],
                    "cc": "audit@example.com",
                    "subject_template": "[SMS] {{sender}}",
                    "body_template": "Msg: {{text}}",
                },
                {"smtp_password": "pw"},
                ev,
            )
            assert res.ok is True
            mock_smtp.starttls.assert_called_once()
            mock_smtp.login.assert_called_once_with("user@example.com", "pw")
            mock_smtp.send_message.assert_called_once()

        mock_ssl = MagicMock()
        mock_ssl.__enter__.return_value = mock_ssl
        with patch("app.services.notification_providers.smtplib.SMTP_SSL", return_value=mock_ssl):
            res_ssl = await send_email_smtp(
                {
                    "smtp_host": "smtp.example.com",
                    "smtp_port": 465,
                    "security": "ssl",
                    "from_addr": "alerts@example.com",
                    "to": "ops@example.com",
                },
                {},
                subject="Hi",
                body="Body",
            )
            assert res_ssl.ok is True
            mock_ssl.send_message.assert_called_once()

        with pytest.raises(ValueError, match="SMTP host"):
            await send_email_smtp({}, {}, subject="x", body="y")
        with pytest.raises(ValueError, match="recipient"):
            await send_email_smtp({"smtp_host": "h", "from_addr": "a@b.com"}, {}, subject="x", body="y")

    asyncio.run(_run())


def test_email_gmail_and_outlook_oauth_and_send():
    clear_oauth_token_cache()
    g_url = build_gmail_authorize_url("gid", "https://app.example/cb", "st123")
    assert urlparse(g_url).hostname == "accounts.google.com" and "state=st123" in g_url

    o_url = build_outlook_authorize_url("common", "oid", "https://app.example/cb", "st456")
    assert urlparse(o_url).hostname == "login.microsoftonline.com" and "state=st456" in o_url

    calls: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        path = request.url.path
        calls.append(host)
        if host == "oauth2.googleapis.com" and path == "/token":
            body_txt = request.content.decode("utf-8")
            if "badcode" in body_txt:
                return httpx.Response(400, text="invalid_grant")
            if "norefresh" in body_txt:
                return httpx.Response(200, json={"access_token": "gtok"})
            return httpx.Response(200, json={"access_token": "gtok_1", "refresh_token": "gref_1", "expires_in": 3600})
        if host == "gmail.googleapis.com":
            payload = json.loads(request.content)
            assert base64.urlsafe_b64decode(payload["raw"]).startswith(b"From:")
            return httpx.Response(200, json={"id": "msg_1"})
        if host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "mtok_1", "refresh_token": "mref_1", "expires_in": 3600})
        if host == "graph.microsoft.com" and path.startswith("/v1.0/users/"):
            return httpx.Response(202, text="")
        if host == "graph.microsoft.com" and path == "/v1.0/me/sendMail":
            return httpx.Response(202, text="")
        return httpx.Response(404, text="not found")

    transport = httpx.MockTransport(_handler)
    real_client = httpx.AsyncClient

    async def _run():
        with patch(
            "app.services.notification_providers.httpx.AsyncClient",
            side_effect=lambda **kw: real_client(transport=transport, **kw),
        ):
            tok = await exchange_gmail_code("gid", "gsec", "okcode", "https://app/cb")
            assert tok["refresh_token"] == "gref_1"
            with pytest.raises(ValueError, match="token exchange failed"):
                await exchange_gmail_code("gid", "gsec", "badcode", "https://app/cb")
            with pytest.raises(ValueError, match="refresh_token"):
                await exchange_gmail_code("gid", "gsec", "norefresh", "https://app/cb")

            # Send via Gmail (token cached on second call)
            res1 = await send_email_gmail(
                {"client_id": "gid", "from_addr": "me@gmail.com", "to": ["dest@example.com"]},
                {"client_secret": "gsec", "refresh_token": "gref_1"},
                channel_id=10,
                subject="Test Gmail",
                body="Hello",
            )
            assert res1.ok is True
            token_calls_before = sum(1 for h in calls if h == "oauth2.googleapis.com")
            res2 = await send_email_gmail(
                {"client_id": "gid", "from_addr": "me@gmail.com", "to": ["dest@example.com"]},
                {"client_secret": "gsec", "refresh_token": "gref_1"},
                channel_id=10,
                subject="Test Gmail 2",
                body="Cached",
            )
            assert res2.ok is True
            assert sum(1 for h in calls if h == "oauth2.googleapis.com") == token_calls_before

            # Outlook code exchange + client_credentials + delegated
            otok = await exchange_outlook_code("common", "oid", "osec", "ocode", "https://app/cb")
            assert otok["refresh_token"] == "mref_1"

            res_cc = await send_email_outlook(
                {
                    "auth_mode": "client_credentials",
                    "tenant_id": "contoso.onmicrosoft.com",
                    "client_id": "oid",
                    "sender_mailbox": "alerts@contoso.com",
                    "to": ["ops@contoso.com"],
                    "cc": ["cc@contoso.com"],
                },
                {"client_secret": "osec"},
                channel_id=11,
                subject="Outlook CC",
                body="Hello App-only",
            )
            assert res_cc.ok is True
            assert res_cc.http_status == 202

            res_del = await send_email_outlook(
                {
                    "auth_mode": "oauth_delegated",
                    "tenant_id": "common",
                    "client_id": "oid",
                    "to": ["ops@contoso.com"],
                },
                {"client_secret": "osec", "refresh_token": "mref_1"},
                channel_id=12,
                subject="Outlook Delegated",
                body="Hello Delegated",
            )
            assert res_del.ok is True

    asyncio.run(_run())
    clear_oauth_token_cache()


def test_telegram_and_jira_delivery():
    ev = NotificationEvent(
        event_type="sms.received",
        phone_id="1001",
        sim_label="Alert SIM",
        payload={"sender": "+306900000000", "text": "<b>Alert</b> & _code_!"},
    )
    requests_seen: list[tuple[str, dict[str, Any], dict[str, str]]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        requests_seen.append((str(request.url), body, dict(request.headers)))
        if request.url.host == "api.telegram.org":
            if body.get("chat_id") == "fail_ok_false":
                return httpx.Response(200, json={"ok": False, "description": "Bad chat"})
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 55}})
        if request.url.path == "/rest/api/3/issue":
            return httpx.Response(201, json={"key": "OPS-42"})
        if request.url.path == "/rest/api/2/issue/OPS-42/comment":
            return httpx.Response(201, json={"id": "9001"})
        return httpx.Response(500, text="boom")

    transport = httpx.MockTransport(_handler)
    real_client = httpx.AsyncClient

    async def _run():
        with patch(
            "app.services.notification_providers.httpx.AsyncClient",
            side_effect=lambda **kw: real_client(transport=transport, **kw),
        ):
            # Telegram HTML escaping + topic thread (V2: response_snippet never echoes SMS body)
            tg_res = await deliver_telegram(
                {"chat_id": "-10012345", "message_thread_id": "77", "parse_mode": "HTML"},
                {"bot_token": "123456:ABCDEF_token"},
                ev,
            )
            assert tg_res.ok is True
            assert tg_res.response_snippet.startswith("Telegram OK")
            assert "Alert" not in tg_res.response_snippet
            url, body, _ = requests_seen[-1]
            assert url.endswith("/sendMessage")
            assert body["message_thread_id"] == 77
            assert "&lt;b&gt;Alert&lt;/b&gt;" in body["text"]

            # Telegram MarkdownV2 + custom template
            tg_md = await deliver_telegram(
                {"chat_id": "999", "parse_mode": "MarkdownV2", "message_template": "*{{sender}}*: {{text}}"},
                {"bot_token": "123456:ABCDEF_token"},
                ev,
            )
            assert tg_md.ok is True
            assert "\\_code\\_" in requests_seen[-1][1]["text"]

            # Telegram ok:false
            tg_fail = await deliver_telegram(
                {"chat_id": "fail_ok_false", "parse_mode": ""},
                {"bot_token": "123456:ABCDEF_token"},
                ev,
            )
            assert tg_fail.ok is False

            # Jira Cloud v3 create_issue (Basic auth + ADF)
            jira_cloud = await deliver_jira(
                {
                    "base_url": "https://acme.atlassian.net",
                    "deployment": "cloud",
                    "mode": "create_issue",
                    "email": "bot@acme.com",
                    "project_key": "ops",
                    "issue_type": "Incident",
                    "priority": "High",
                    "labels": "sms,alert",
                },
                {"api_token": "jira_tok_123"},
                ev,
            )
            assert jira_cloud.ok is True
            assert jira_cloud.http_status == 201
            j_url, j_body, j_hdrs = requests_seen[-1]
            assert j_url == "https://acme.atlassian.net/rest/api/3/issue"
            assert j_hdrs["authorization"].startswith("Basic ")
            assert j_body["fields"]["project"] == {"key": "OPS"}
            assert j_body["fields"]["description"]["type"] == "doc"
            assert j_body["fields"]["labels"] == ["sms", "alert"]

            # Jira Server/DC v2 add_comment (PAT Bearer auth)
            jira_srv = await deliver_jira(
                {
                    "base_url": "https://jira.internal.local",
                    "deployment": "server",
                    "mode": "add_comment",
                    "auth_mode": "pat",
                    "issue_key": "OPS-42",
                },
                {"api_token": "pat_secret"},
                ev,
            )
            assert jira_srv.ok is True
            s_url, s_body, s_hdrs = requests_seen[-1]
            assert s_url == "https://jira.internal.local/rest/api/2/issue/OPS-42/comment"
            assert s_hdrs["authorization"] == "Bearer pat_secret"
            assert isinstance(s_body["body"], str)

            # Invalid channel type switch
            with pytest.raises(ValueError, match="Unsupported"):
                await deliver_to_provider("carrier_pigeon", {}, {}, ev)

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Service Validation, Retries, OAuth2, Default Email Bridge & Router API
# ---------------------------------------------------------------------------


def test_validate_channel_payload_all_types():
    cfg, evs, def_em = validate_channel_payload(
        "webhook",
        {"url": "https://example.com/hook", "preset": "slack", "signing_secret": "strip_me"},
        [],
        True,
    )
    assert "signing_secret" not in cfg
    assert evs == ["sms.received"]
    assert def_em is False  # non-email cannot be default email

    cfg_smtp, _, def_smtp = validate_channel_payload(
        "email_smtp",
        {"smtp_host": "smtp.example.com", "smtp_port": 587, "security": "starttls"},
        ["sms.received", "agent.offline"],
        True,
    )
    assert cfg_smtp["smtp_port"] == 587
    assert def_smtp is True

    validate_channel_payload("email_gmail", {"client_id": "cid"}, ["*"], False)
    validate_channel_payload("email_outlook", {"client_id": "cid", "auth_mode": "client_credentials"}, ["*"], False)
    validate_channel_payload("telegram", {"chat_id": "12345"}, ["sms.received"], False)
    validate_channel_payload(
        "jira",
        {"base_url": "https://acme.atlassian.net", "deployment": "cloud", "mode": "create_issue", "project_key": "OPS"},
        ["sms.failed"],
        False,
    )

    for args in [
        ("unknown", {}, ["sms.received"], False),
        ("webhook", {"url": "https://a.com"}, ["bad.event"], False),
        ("webhook", {"url": "https://a.com", "preset": "nope"}, ["sms.received"], False),
        ("email_smtp", {}, ["sms.received"], False),
        ("email_gmail", {}, ["sms.received"], False),
        ("email_outlook", {"client_id": "c", "auth_mode": "bad"}, ["sms.received"], False),
        ("telegram", {}, ["sms.received"], False),
        ("jira", {"base_url": "https://j.com", "mode": "create_issue"}, ["sms.received"], False),
        ("jira", {"base_url": "https://j.com", "mode": "add_comment"}, ["sms.received"], False),
    ]:
        with pytest.raises(ValueError):
            validate_channel_payload(*args)


def test_service_emit_retry_and_default_email(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "notification_encryption_key", "svc-test-key")
    svc = NotificationService()

    async def _run():
        enc_secret = await encrypt_secrets({"signing_secret": "sec"})
        ch_row = {
            "id": 1,
            "name": "Ops Hook",
            "channel_type": "webhook",
            "enabled": True,
            "is_default_email": False,
            "events": ["sms.received"],
            "sim_filter": [],
            "sender_filter": "",
            "keyword_filter": "",
            "config": {"url": "https://hooks.example.com/in", "max_attempts": 3},
            "secret_config_enc": enc_secret,
        }

        cur = MagicMock()
        cur.execute = AsyncMock()
        cur.fetchall = AsyncMock(return_value=[ch_row])
        cur.fetchone = AsyncMock(return_value={"id": 501})
        fake_conn, mock_conn = _mock_conn_ctx(cur)

        with (
            patch("app.services.notification_service.get_conn", fake_conn),
            patch(
                "app.services.notification_service.deliver_to_provider",
                new_callable=AsyncMock,
                return_value=DeliveryResult(ok=False, http_status=503, error_message="HTTP 503"),
            ),
        ):
            count = await svc.emit_event(
                "sms.received",
                phone_id="1001",
                sim_label="SIM 1",
                payload={"sender": "+3069", "text": "hello"},
                wait=True,
            )
            assert count == 1
            # Verify delivery moved to 'retrying' (attempt 1 of 3)
            update_calls = [c for c in cur.execute.call_args_list if "UPDATE notification_delivery" in str(c.args[0])]
            assert update_calls
            assert update_calls[-1].args[1][0] == "retrying"
            assert update_calls[-1].args[1][1] == 1

        # Process due retries -> succeeds on attempt 2
        retry_row = {
            **ch_row,
            "delivery_id": 501,
            "attempts": 1,
            "max_attempts": 3,
            "event_type": "sms.received",
            "phone_id": "1001",
            "event_payload": json.dumps(
                {
                    "event_type": "sms.received",
                    "phone_id": "1001",
                    "sim_label": "SIM 1",
                    "timestamp": "2026-01-01T00:00:00+00:00",
                    "payload": {"sender": "+3069", "text": "hello"},
                }
            ),
        }
        cur_r = MagicMock()
        cur_r.execute = AsyncMock()
        cur_r.fetchall = AsyncMock(return_value=[retry_row])
        fake_conn_r, _ = _mock_conn_ctx(cur_r)
        with (
            patch("app.services.notification_service.get_conn", fake_conn_r),
            patch(
                "app.services.notification_service.deliver_to_provider",
                new_callable=AsyncMock,
                return_value=DeliveryResult(ok=True, http_status=200, response_snippet="ok"),
            ),
        ):
            processed = await svc.process_due_retries()
            assert processed == 1
            upd = [c for c in cur_r.execute.call_args_list if "UPDATE notification_delivery" in str(c.args[0])]
            assert upd[-1].args[1][0] == "sent"

        # Default email bridge: falls back to legacy SMTP when no default email channel exists
        cur_e = MagicMock()
        cur_e.execute = AsyncMock()
        cur_e.fetchone = AsyncMock(return_value=None)
        fake_conn_e, _ = _mock_conn_ctx(cur_e)
        with (
            patch("app.services.notification_service.get_conn", fake_conn_e),
            patch("app.services.forward_service._send_smtp_sync") as mock_legacy_smtp,
            patch("app.services.forward_service.notification_service", svc),
        ):
            await _send_email_with_default_provider("from@x.com", ["to@x.com"], "Subj", "Body")
            mock_legacy_smtp.assert_called_once()

        # Default email bridge: routes through configured default email_smtp channel
        enc_smtp = await encrypt_secrets({"smtp_password": "secret"})
        smtp_row = {
            "id": 9,
            "channel_type": "email_smtp",
            "config": {"smtp_host": "smtp.acme.com", "smtp_port": 587, "security": "starttls", "from_addr": "a@acme.com"},
            "secret_config_enc": enc_smtp,
        }
        cur_e2 = MagicMock()
        cur_e2.execute = AsyncMock()
        cur_e2.fetchone = AsyncMock(return_value=smtp_row)
        fake_conn_e2, _ = _mock_conn_ctx(cur_e2)
        with (
            patch("app.services.notification_service.get_conn", fake_conn_e2),
            patch(
                "app.services.notification_service.send_email_smtp",
                new_callable=AsyncMock,
                return_value=DeliveryResult(ok=True),
            ) as mock_ch_smtp,
            patch("app.services.forward_service.notification_service", svc),
        ):
            await _send_email_with_default_provider("from@x.com", ["to@x.com"], "Subj", "Body")
            mock_ch_smtp.assert_awaited_once()

        # Start & stop background retry loop cleanly
        await svc.start()
        await svc.stop()

    asyncio.run(_run())


def test_notifications_router_endpoints():
    test_app = FastAPI()
    test_app.include_router(notifications_router)
    admin_user = CurrentUser(id=1, username="admin", role="admin", allowed_sims=[])
    test_app.dependency_overrides[require_admin] = lambda: admin_user

    sample_ch = {
        "id": 42,
        "name": "Telegram Alerts",
        "channel_type": "telegram",
        "enabled": True,
        "is_default_email": False,
        "events": ["sms.received"],
        "sim_filter": [],
        "sender_filter": "",
        "keyword_filter": "",
        "config": {"chat_id": "-1001"},
        "secret_fields_set": ["bot_token"],
        "secret_hints": {"bot_token": "12••••99"},
        "secret_error": None,
        "oauth_connected": False,
        "last_status": "sent",
        "last_error": None,
        "last_sent_at": None,
        "created_at": None,
        "updated_at": None,
    }
    gmail_ch = {**sample_ch, "id": 43, "name": "Gmail", "channel_type": "email_gmail"}

    with (
        patch("app.routers.notifications.notification_service.list_channels", new_callable=AsyncMock, return_value=[sample_ch]),
        patch("app.routers.notifications.notification_service.create_channel", new_callable=AsyncMock, return_value=sample_ch),
        patch("app.routers.notifications.notification_service.get_channel", new_callable=AsyncMock, side_effect=[sample_ch, None, gmail_ch, sample_ch]),
        patch("app.routers.notifications.notification_service.update_channel", new_callable=AsyncMock, side_effect=[sample_ch, None]),
        patch("app.routers.notifications.notification_service.delete_channel", new_callable=AsyncMock, side_effect=[True, False]),
        patch("app.routers.notifications.notification_service.test_channel", new_callable=AsyncMock, return_value={"ok": True, "delivery_id": 7}),
        patch(
            "app.routers.notifications.notification_service.start_oauth_flow",
            new_callable=AsyncMock,
            return_value={"provider": "gmail", "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth?x=1", "redirect_uri": "http://testserver/api/notifications/oauth/gmail/callback"},
        ),
        patch(
            "app.routers.notifications.notification_service.complete_oauth_callback",
            new_callable=AsyncMock,
            side_effect=[{"ok": True, "provider": "gmail", "channel_id": 43, "channel_name": "Gmail"}, ValueError("Expired state")],
        ),
        patch(
            "app.routers.notifications.notification_service.list_deliveries",
            new_callable=AsyncMock,
            return_value={"total": 1, "limit": 50, "offset": 0, "items": [{"id": 7, "status": "sent"}]},
        ),
        patch("app.routers.notifications.notification_service.retry_delivery", new_callable=AsyncMock, side_effect=[{"ok": True, "delivery_id": 7}, ValueError("Not found")]),
        patch("app.routers.notifications.notification_service.prune_expired_states_and_logs", new_callable=AsyncMock, return_value=5),
    ):
        client = TestClient(test_app)

        r_meta = client.get("/api/notifications/meta")
        assert r_meta.status_code == 200
        assert "jira" in r_meta.json()["channel_types"]
        assert "slack" in r_meta.json()["webhook_presets"]

        assert client.get("/api/notifications/channels").status_code == 200
        assert client.post("/api/notifications/channels", json={"name": "TG", "channel_type": "telegram", "config": {"chat_id": "1"}}).status_code == 201
        assert client.get("/api/notifications/channels/42").status_code == 200
        assert client.get("/api/notifications/channels/999").status_code == 404
        assert client.patch("/api/notifications/channels/42", json={"enabled": False}).status_code == 200
        assert client.patch("/api/notifications/channels/999", json={"enabled": False}).status_code == 404
        assert client.delete("/api/notifications/channels/42").status_code == 200
        assert client.delete("/api/notifications/channels/999").status_code == 404

        r_test = client.post("/api/notifications/channels/42/test", json={"event_type": "sms.received"})
        assert r_test.status_code == 200 and r_test.json()["ok"] is True

        # OAuth start (Gmail -> 200, Telegram -> 400)
        r_oa = client.post("/api/notifications/channels/43/oauth/start")
        assert r_oa.status_code == 200 and "authorize_url" in r_oa.json()
        r_oa_bad = client.post("/api/notifications/channels/42/oauth/start")
        assert r_oa_bad.status_code == 400

        # OAuth callback: unsupported provider, error query, missing code, success, expired state
        assert client.get("/api/notifications/oauth/unknown/callback?code=a&state=b").status_code == 400
        assert client.get("/api/notifications/oauth/gmail/callback?error=access_denied").status_code == 400
        assert client.get("/api/notifications/oauth/gmail/callback").status_code == 400
        r_cb_ok = client.get("/api/notifications/oauth/gmail/callback?code=abc&state=xyz")
        assert r_cb_ok.status_code == 200 and "raspsms_oauth_complete" in r_cb_ok.text
        # The security headers in nginx allow scripts only from files, not inside the page
        assert '<script src="/api/notifications/oauth/result.js">' in r_cb_ok.text and "onclick" not in r_cb_ok.text
        r_js = client.get("/api/notifications/oauth/result.js")
        assert r_js.status_code == 200 and "postMessage" in r_js.text
        r_cb_exp = client.get("/api/notifications/oauth/gmail/callback?code=abc&state=bad")
        assert r_cb_exp.status_code == 400 and "failed or expired" in r_cb_exp.text

        # Deliveries list, retry, purge
        assert client.get("/api/notifications/deliveries?status=sent").json()["total"] == 1
        assert client.post("/api/notifications/deliveries/7/retry").status_code == 200
        assert client.post("/api/notifications/deliveries/999/retry").status_code == 404
        assert client.delete("/api/notifications/deliveries?older_than_days=7").json()["deleted"] == 5


def test_service_crud_oauth_test_retry_and_deliveries(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "notification_encryption_key", "crud-test-key")
    svc = NotificationService()
    now = datetime.now(timezone.utc)

    async def _run():
        # 1. ensure_notification_tables & prune_expired_states_and_logs
        cur_ddl = MagicMock()
        cur_ddl.execute = AsyncMock()
        cur_ddl.rowcount = 3
        fake_conn_ddl, _ = _mock_conn_ctx(cur_ddl)
        with patch("app.services.notification_service.get_conn", fake_conn_ddl):
            await svc.ensure_notification_tables()
            assert await svc.prune_expired_states_and_logs(14) == 3

        # 2. create_channel / list_channels / get_channel / update_channel / delete_channel
        enc_pw = await encrypt_secrets({"smtp_password": "oldpw"})
        created_row = {
            "id": 5,
            "name": "Primary SMTP",
            "channel_type": "email_smtp",
            "enabled": True,
            "is_default_email": True,
            "events": ["sms.received"],
            "sim_filter": ["1001"],
            "sender_filter": "",
            "keyword_filter": "",
            "config": {"smtp_host": "smtp.acme.com", "smtp_port": 587, "security": "starttls", "max_attempts": 3},
            "secret_config_enc": enc_pw,
            "last_status": "",
            "last_error": None,
            "last_sent_at": None,
            "created_at": now,
            "updated_at": now,
        }
        cur_crud = MagicMock()
        cur_crud.execute = AsyncMock()
        cur_crud.fetchone = AsyncMock(
            side_effect=[
                created_row,  # create_channel RETURNING *
                created_row,  # get_channel found
                None,  # get_channel not found
                created_row,  # update_channel SELECT existing
                {**created_row, "name": "Renamed SMTP"},  # update_channel RETURNING *
                None,  # update_channel not found
                {"id": 5},  # delete_channel found
                None,  # delete_channel not found
            ]
        )
        cur_crud.fetchall = AsyncMock(return_value=[created_row])
        fake_conn_crud, _ = _mock_conn_ctx(cur_crud)
        with patch("app.services.notification_service.get_conn", fake_conn_crud):
            with pytest.raises(ValueError, match="name is required"):
                await svc.create_channel(
                    name="  ",
                    channel_type="email_smtp",
                    enabled=True,
                    is_default_email=True,
                    events=["sms.received"],
                    sim_filter=[],
                    sender_filter="",
                    keyword_filter="",
                    config={"smtp_host": "smtp.acme.com"},
                    secrets={},
                    created_by=1,
                )

            ch = await svc.create_channel(
                name="Primary SMTP",
                channel_type="email_smtp",
                enabled=True,
                is_default_email=True,
                events=["sms.received"],
                sim_filter=["1001"],
                sender_filter="",
                keyword_filter="",
                config={"smtp_host": "smtp.acme.com", "smtp_port": 587, "security": "starttls"},
                secrets={"smtp_password": "oldpw"},
                created_by=1,
            )
            assert ch["id"] == 5 and ch["is_default_email"] is True
            assert len(await svc.list_channels()) == 1
            assert (await svc.get_channel(5))["id"] == 5
            assert await svc.get_channel(999) is None

            upd = await svc.update_channel(
                5,
                name="Renamed SMTP",
                enabled=True,
                is_default_email=True,
                events=["sms.received", "sms.failed"],
                sim_filter=["1001"],
                sender_filter="+30",
                keyword_filter="OTP",
                config={"smtp_host": "smtp.acme.com", "smtp_port": 587, "security": "starttls"},
                secrets={"smtp_password": "newpw"},
                clear_secrets=[],
            )
            assert upd is not None and upd["name"] == "Renamed SMTP"
            assert await svc.update_channel(999, name="X") is None
            assert await svc.delete_channel(5) is True
            assert await svc.delete_channel(999) is False

        # 3. OAuth2 start & complete for Gmail and Outlook
        enc_oauth = await encrypt_secrets({"client_secret": "cs_123"})
        gmail_row = {
            "id": 10,
            "name": "Gmail Ops",
            "channel_type": "email_gmail",
            "config": {"client_id": "g_cid"},
            "secret_config_enc": enc_oauth,
        }
        outlook_row = {
            "id": 11,
            "name": "Outlook Ops",
            "channel_type": "email_outlook",
            "config": {"client_id": "o_cid", "tenant_id": "common"},
            "secret_config_enc": enc_oauth,
        }
        cur_oa = MagicMock()
        cur_oa.execute = AsyncMock()
        cur_oa.fetchone = AsyncMock(
            side_effect=[
                gmail_row,  # start gmail
                outlook_row,  # start outlook
                {"channel_id": 10, "redirect_uri": "https://app/cb"},  # callback gmail state
                gmail_row,  # callback gmail channel
                {"channel_id": 11, "redirect_uri": "https://app/cb"},  # callback outlook state
                outlook_row,  # callback outlook channel
                None,  # expired state
            ]
        )
        fake_conn_oa, _ = _mock_conn_ctx(cur_oa)
        with (
            patch("app.services.notification_service.get_conn", fake_conn_oa),
            patch(
                "app.services.notification_service.exchange_gmail_code",
                new_callable=AsyncMock,
                return_value={"refresh_token": "g_ref_new"},
            ),
            patch(
                "app.services.notification_service.exchange_outlook_code",
                new_callable=AsyncMock,
                return_value={"refresh_token": "o_ref_new"},
            ),
        ):
            s_g = await svc.start_oauth_flow(10, 1, "https://app/cb")
            assert s_g["provider"] == "gmail" and urlparse(s_g["authorize_url"]).hostname == "accounts.google.com"
            s_o = await svc.start_oauth_flow(11, 1, "https://app/cb")
            assert s_o["provider"] == "outlook" and urlparse(s_o["authorize_url"]).hostname == "login.microsoftonline.com"

            c_g = await svc.complete_oauth_callback("gmail", "rawst1", "code1")
            assert c_g["ok"] is True and c_g["channel_id"] == 10
            c_o = await svc.complete_oauth_callback("outlook", "rawst2", "code2")
            assert c_o["ok"] is True and c_o["channel_id"] == 11

            with pytest.raises(ValueError, match="expired"):
                await svc.complete_oauth_callback("gmail", "badst", "code")
            with pytest.raises(ValueError, match="Unsupported"):
                await svc.complete_oauth_callback("yahoo", "st", "code")

        # 4. send_via_default_email for Gmail and Outlook + error handling
        cur_em = MagicMock()
        cur_em.execute = AsyncMock()
        cur_em.fetchone = AsyncMock(
            side_effect=[
                gmail_row,
                outlook_row,
                {**outlook_row, "id": 12},
            ]
        )
        fake_conn_em, _ = _mock_conn_ctx(cur_em)
        with (
            patch("app.services.notification_service.get_conn", fake_conn_em),
            patch("app.services.notification_service.send_email_gmail", new_callable=AsyncMock, return_value=DeliveryResult(ok=True)),
            patch(
                "app.services.notification_service.send_email_outlook",
                new_callable=AsyncMock,
                side_effect=[DeliveryResult(ok=True), DeliveryResult(ok=False, error_message="Graph 403")],
            ),
        ):
            assert await svc.send_via_default_email(sender="a@b.com", recipients=["c@d.com"], subject="s", body="b") is True
            assert await svc.send_via_default_email(sender="a@b.com", recipients=["c@d.com"], subject="s", body="b") is True
            with pytest.raises(RuntimeError, match="Graph 403"):
                await svc.send_via_default_email(sender="a@b.com", recipients=["c@d.com"], subject="s", body="b")

        # 5. test_channel, retry_delivery, list_deliveries, fire_event
        tg_row = {
            "id": 20,
            "name": "TG",
            "channel_type": "telegram",
            "enabled": True,
            "config": {"chat_id": "123"},
            "secret_config_enc": await encrypt_secrets({"bot_token": "1:abc"}),
        }
        cur_ops = MagicMock()
        cur_ops.execute = AsyncMock()
        cur_ops.fetchone = AsyncMock(
            side_effect=[
                tg_row,  # test_channel select ch
                {"label": "SIM One"},  # lookup sim label
                {"id": 700},  # insert delivery
                None,  # test_channel not found
                {
                    **tg_row,
                    "delivery_id": 700,
                    "attempts": 1,
                    "max_attempts": 1,
                    "event_type": "sms.received",
                    "phone_id": "1001",
                    "event_payload": {"event_type": "sms.received", "phone_id": "1001", "payload": {"text": "hi"}},
                },  # retry_delivery found
                None,  # retry_delivery not found
                {"total": 1},  # list_deliveries count
            ]
        )
        cur_ops.fetchall = AsyncMock(
            return_value=[
                {
                    "id": 700,
                    "channel_id": 20,
                    "channel_name": "TG",
                    "channel_type": "telegram",
                    "event_type": "sms.received",
                    "phone_id": "1001",
                    "status": "sent",
                    "attempts": 1,
                    "max_attempts": 1,
                    "http_status": 200,
                    "error_message": None,
                    "response_snippet": "ok",
                    "next_retry_at": None,
                    "created_at": now,
                    "sent_at": now,
                }
            ]
        )
        fake_conn_ops, _ = _mock_conn_ctx(cur_ops)
        with (
            patch("app.services.notification_service.get_conn", fake_conn_ops),
            patch(
                "app.services.notification_service.deliver_to_provider",
                new_callable=AsyncMock,
                return_value=DeliveryResult(ok=True, http_status=200, response_snippet="ok"),
            ),
        ):
            t_res = await svc.test_channel(20, event_type="sms.received", phone_id="1001", text="ping")
            assert t_res["ok"] is True and t_res["delivery_id"] == 700
            with pytest.raises(ValueError, match="not found"):
                await svc.test_channel(999)

            r_res = await svc.retry_delivery(700)
            assert r_res["ok"] is True
            with pytest.raises(ValueError, match="not found"):
                await svc.retry_delivery(999)

            dlist = await svc.list_deliveries(
                channel_id=20, status="sent", event_type="sms.received", phone_id="1001", limit=10, offset=0
            )
            assert dlist["total"] == 1 and dlist["items"][0]["id"] == 700

        # fire_event schedules async task cleanly
        with patch.object(svc, "emit_event", new_callable=AsyncMock, return_value=0) as mock_emit:
            svc.fire_event("agent.online", payload={"agent_id": "rpi-1"})
            await asyncio.sleep(0.05)
            mock_emit.assert_awaited_once()

    asyncio.run(_run())


def test_provider_edge_cases_and_router_errors():
    ev = NotificationEvent(
        event_type="sms.failed",
        phone_id="1001",
        sim_label="SIM 1",
        payload={"destination": "+3069", "status": "SendingError", "text": "fail"},
    )
    # Slack/Discord/Teams with destination + status fields
    assert build_webhook_payload({"preset": "slack"}, ev)["blocks"]
    assert build_webhook_payload({"preset": "discord"}, ev)["embeds"][0]["color"] == 0xEF4444
    assert build_webhook_payload({"preset": "teams"}, ev)["attachments"]
    # Non-dict custom JSON payload gets wrapped
    assert build_webhook_payload({"payload_template": '["{{event}}"]'}, ev) == {"payload": ["sms.failed"]}

    async def _run():
        with pytest.raises(ValueError, match="security"):
            await send_email_smtp({"smtp_host": "h", "security": "bad", "from_addr": "a@b", "to": ["c@d"]}, {}, subject="s", body="b")
        with pytest.raises(ValueError, match="Gmail API requires"):
            await send_email_gmail({"client_id": ""}, {}, subject="s", body="b")
        with pytest.raises(ValueError, match="auth_mode"):
            await send_email_outlook({"auth_mode": "invalid"}, {}, subject="s", body="b")
        with pytest.raises(ValueError, match="sender_mailbox"):
            await send_email_outlook({"auth_mode": "client_credentials", "client_id": "c", "to": ["a@b"]}, {"client_secret": "s"}, subject="s", body="b")
        with pytest.raises(ValueError, match="refresh_token"):
            await send_email_outlook({"auth_mode": "oauth_delegated", "client_id": "c", "to": ["a@b"]}, {"client_secret": "s"}, subject="s", body="b")
        with pytest.raises(ValueError, match="Unsupported email"):
            await deliver_email_event("email_other", {}, {}, ev)
        with pytest.raises(ValueError, match="bot_token"):
            await deliver_telegram({"chat_id": "1"}, {}, ev)
        with pytest.raises(ValueError, match="chat_id"):
            await deliver_telegram({}, {"bot_token": "1:abc"}, ev)
        with pytest.raises(ValueError, match="deployment"):
            await deliver_jira({"base_url": "https://j.example", "deployment": "bad"}, {}, ev)
        with pytest.raises(ValueError, match="mode"):
            await deliver_jira({"base_url": "https://j.example", "mode": "bad"}, {}, ev)
        with pytest.raises(ValueError, match="Personal Access Token"):
            await deliver_jira({"base_url": "https://j.example", "deployment": "server", "auth_mode": "pat"}, {}, ev)
        with pytest.raises(ValueError, match="Basic auth"):
            await deliver_jira({"base_url": "https://j.example", "deployment": "cloud"}, {}, ev)
        with pytest.raises(ValueError, match="project_key"):
            await deliver_jira({"base_url": "https://j.example", "deployment": "cloud", "email": "a@b"}, {"api_token": "t"}, ev)
        with pytest.raises(ValueError, match="issue_key"):
            await deliver_jira(
                {"base_url": "https://j.example", "deployment": "cloud", "mode": "add_comment", "email": "a@b", "issue_key": "bad"},
                {"api_token": "t"},
                ev,
            )

    asyncio.run(_run())

    # Router error status codes (400 / 404)
    test_app = FastAPI()
    test_app.include_router(notifications_router)
    admin_user = CurrentUser(id=1, username="admin", role="admin", allowed_sims=[])
    test_app.dependency_overrides[require_admin] = lambda: admin_user
    with (
        patch("app.routers.notifications.notification_service.create_channel", new_callable=AsyncMock, side_effect=ValueError("bad cfg")),
        patch("app.routers.notifications.notification_service.update_channel", new_callable=AsyncMock, side_effect=ValueError("bad upd")),
        patch("app.routers.notifications.notification_service.test_channel", new_callable=AsyncMock, side_effect=ValueError("Channel not found")),
        patch("app.routers.notifications.notification_service.get_channel", new_callable=AsyncMock, return_value=None),
    ):
        client = TestClient(test_app)
        assert client.post("/api/notifications/channels", json={"name": "x", "channel_type": "webhook"}).status_code == 400
        assert client.patch("/api/notifications/channels/1", json={"name": ""}).status_code == 400
        assert client.post("/api/notifications/channels/1/test").status_code == 404
        assert client.post("/api/notifications/channels/1/oauth/start").status_code == 404


def test_channel_readiness_and_forwarding_services_rbac(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "notification_encryption_key", "readiness-test-key")

    # 1. evaluate_channel_readiness & provider_short_label across all 6 channel types
    assert provider_short_label("webhook", {"preset": "slack"}) == "Slack Webhook"
    assert provider_short_label("webhook", {"preset": "discord"}) == "Discord Webhook"
    assert provider_short_label("webhook", {"preset": "teams"}) == "Teams Webhook"
    assert provider_short_label("webhook", {"preset": "generic"}) == "Webhook"
    assert provider_short_label("email_smtp", {}) == "Email (SMTP)"
    assert provider_short_label("email_gmail", {}) == "Gmail API"
    assert provider_short_label("email_outlook", {}) == "Outlook Graph"
    assert provider_short_label("telegram", {}) == "Telegram Bot"
    assert provider_short_label("jira", {"deployment": "cloud"}) == "Jira Cloud"
    assert provider_short_label("jira", {"deployment": "server"}) == "Jira Server/DC"
    assert provider_short_label("custom", {}) == "custom"

    assert evaluate_channel_readiness("webhook", {"url": ""}, [])[0] is False
    assert evaluate_channel_readiness("webhook", {"url": "https://h.example/a"}, []) == (True, None)
    assert evaluate_channel_readiness("webhook", {"url": "https://h.example/a"}, [], secret_error="bad key")[0] is False

    assert evaluate_channel_readiness("email_smtp", {}, [])[0] is False
    assert evaluate_channel_readiness("email_smtp", {"smtp_host": "smtp.example.com"}, []) == (True, None)

    assert evaluate_channel_readiness("email_gmail", {"client_id": ""}, [])[0] is False
    assert evaluate_channel_readiness("email_gmail", {"client_id": "cid"}, [])[0] is False
    assert evaluate_channel_readiness("email_gmail", {"client_id": "cid"}, ["client_secret"])[0] is False
    assert evaluate_channel_readiness("email_gmail", {"client_id": "cid"}, ["client_secret", "refresh_token"]) == (True, None)

    assert evaluate_channel_readiness("email_outlook", {"client_id": ""}, [])[0] is False
    assert evaluate_channel_readiness("email_outlook", {"client_id": "cid"}, [])[0] is False
    assert evaluate_channel_readiness("email_outlook", {"client_id": "cid", "auth_mode": "client_credentials"}, ["client_secret"])[0] is False
    assert evaluate_channel_readiness(
        "email_outlook",
        {"client_id": "cid", "auth_mode": "client_credentials", "sender_mailbox": "a@b.com"},
        ["client_secret"],
    ) == (True, None)
    assert evaluate_channel_readiness("email_outlook", {"client_id": "cid", "auth_mode": "oauth_delegated"}, ["client_secret"])[0] is False
    assert evaluate_channel_readiness(
        "email_outlook",
        {"client_id": "cid", "auth_mode": "oauth_delegated"},
        ["client_secret", "refresh_token"],
    ) == (True, None)

    assert evaluate_channel_readiness("telegram", {"chat_id": ""}, [])[0] is False
    assert evaluate_channel_readiness("telegram", {"chat_id": "-1001"}, [])[0] is False
    assert evaluate_channel_readiness("telegram", {"chat_id": "-1001"}, ["bot_token"]) == (True, None)

    assert evaluate_channel_readiness("jira", {"base_url": ""}, [])[0] is False
    assert evaluate_channel_readiness("jira", {"base_url": "https://j.example", "mode": "create_issue"}, ["api_token"])[0] is False
    assert evaluate_channel_readiness("jira", {"base_url": "https://j.example", "mode": "add_comment"}, ["api_token"])[0] is False
    assert evaluate_channel_readiness(
        "jira",
        {"base_url": "https://j.example", "deployment": "server", "auth_mode": "pat", "project_key": "OPS"},
        [],
    )[0] is False
    assert evaluate_channel_readiness(
        "jira",
        {"base_url": "https://j.example", "deployment": "server", "auth_mode": "pat", "project_key": "OPS"},
        ["api_token"],
    ) == (True, None)
    assert evaluate_channel_readiness(
        "jira",
        {"base_url": "https://j.example", "deployment": "cloud", "auth_mode": "basic", "project_key": "OPS", "email": ""},
        ["api_token"],
    )[0] is False
    assert evaluate_channel_readiness(
        "jira",
        {"base_url": "https://j.example", "deployment": "cloud", "auth_mode": "basic", "project_key": "OPS", "email": "bot@j.example"},
        ["api_token"],
    ) == (True, None)
    assert evaluate_channel_readiness("unknown", {}, [])[0] is False

    # 2. list_forwarding_services RBAC & non-sensitive redaction
    svc = NotificationService()

    async def _run():
        enc_tg = await encrypt_secrets({"bot_token": "12345:SECRET_BOT_TOKEN"})
        enc_gmail_partial = await encrypt_secrets({"client_secret": "GOCSPX-secret"})
        rows = [
            {
                "id": 1,
                "name": "On-Call Telegram",
                "channel_type": "telegram",
                "enabled": True,
                "is_default_email": False,
                "events": ["sms.received"],
                "sim_filter": [],
                "sender_filter": "",
                "keyword_filter": "",
                "config": {"chat_id": "-100999888"},
                "secret_config_enc": enc_tg,
                "last_status": "sent",
            },
            {
                "id": 2,
                "name": "Unconnected Gmail",
                "channel_type": "email_gmail",
                "enabled": True,
                "is_default_email": True,
                "events": ["sms.received"],
                "sim_filter": ["1001", "9999"],
                "sender_filter": "",
                "keyword_filter": "",
                "config": {"client_id": "google-cid", "to": ["ops@secret.org"]},
                "secret_config_enc": enc_gmail_partial,
                "last_status": "",
            },
            {
                "id": 3,
                "name": "Admin-Only Slack",
                "channel_type": "webhook",
                "enabled": True,
                "is_default_email": False,
                "events": ["sms.received"],
                "sim_filter": ["9999"],
                "sender_filter": "",
                "keyword_filter": "",
                "config": {"url": "https://hooks.slack.com/services/SECRET", "preset": "slack"},
                "secret_config_enc": "",
                "last_status": "",
            },
        ]
        cur = MagicMock()
        cur.execute = AsyncMock()
        cur.fetchall = AsyncMock(return_value=rows)
        fake_conn, _ = _mock_conn_ctx(cur)

        with patch("app.services.notification_service.get_conn", fake_conn):
            admin_summary = await svc.list_forwarding_services(is_admin=True, allowed_sims=[])
            user_summary = await svc.list_forwarding_services(is_admin=False, allowed_sims=["1001"])

        assert len(admin_summary["supported_services"]) == 6
        assert len(admin_summary["channels"]) == 3
        assert admin_summary["has_ready_channel"] is True
        assert admin_summary["has_ready_email"] is False  # Gmail missing refresh_token

        # Non-admin must NOT see channel #3 (only for SIM 9999), must NOT see SIM 9999 or secrets/URLs/chat_id/email
        assert [c["id"] for c in user_summary["channels"]] == [1, 2]
        gmail_for_user = next(c for c in user_summary["channels"] if c["id"] == 2)
        assert gmail_for_user["sim_filter"] == ["1001"]
        assert gmail_for_user["configured"] is False
        assert gmail_for_user["ready"] is False
        assert "OAuth2" in (gmail_for_user["config_issue"] or "")
        serialized_user = json.dumps(user_summary)
        for sensitive in ("SECRET_BOT_TOKEN", "-100999888", "ops@secret.org", "hooks.slack.com", "9999"):
            assert sensitive not in serialized_user

    asyncio.run(_run())

    # 3. GET /api/notifications/forwarding-services accessible to regular authenticated user
    test_app = FastAPI()
    test_app.include_router(notifications_router)
    regular_user = CurrentUser(id=2, username="operator", role="user", allowed_sims=["1001"])
    test_app.dependency_overrides[get_current_user] = lambda: regular_user
    with patch(
        "app.routers.notifications.notification_service.list_forwarding_services",
        new_callable=AsyncMock,
        return_value={"supported_services": [], "channels": [], "has_ready_channel": False, "has_ready_email": False},
    ) as mock_list_fwd:
        client = TestClient(test_app)
        resp = client.get("/api/notifications/forwarding-services")
        assert resp.status_code == 200
        assert resp.json()["has_ready_channel"] is False
        mock_list_fwd.assert_awaited_once_with(is_admin=False, allowed_sims=["1001"])


def test_multi_service_per_sim_forwarding_and_test_endpoint(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "notification_encryption_key", "multi-fwd-key")
    svc = NotificationService()

    async def _run():
        enc_tg = await encrypt_secrets({"bot_token": "123:TG_TOKEN"})
        tg_ch = {
            "id": 10,
            "name": "Ops Telegram",
            "channel_type": "telegram",
            "enabled": True,
            "is_default_email": False,
            "events": ["sms.received"],
            "sim_filter": [],
            "sender_filter": "",
            "keyword_filter": "",
            "config": {"chat_id": "-100123"},
            "secret_config_enc": enc_tg,
        }
        slack_ch = {
            "id": 11,
            "name": "Ops Slack",
            "channel_type": "webhook",
            "enabled": True,
            "is_default_email": False,
            "events": ["sms.received"],
            "sim_filter": [],
            "sender_filter": "",
            "keyword_filter": "",
            "config": {"url": "https://hooks.slack.com/services/T/B/C", "preset": "slack"},
            "secret_config_enc": "",
        }
        smtp_ch = {
            "id": 12,
            "name": "Office SMTP",
            "channel_type": "email_smtp",
            "enabled": True,
            "is_default_email": True,
            "events": ["sms.received"],
            "sim_filter": [],
            "sender_filter": "",
            "keyword_filter": "",
            "config": {"smtp_host": "smtp.example.com", "from_addr": "alerts@company.com"},
            "secret_config_enc": "",
        }

        # 1. emit_sms_received with explicit channel_ids=[10, 12] skips Slack (#11) and passes email override
        cur = MagicMock()
        cur.execute = AsyncMock()
        cur.fetchall = AsyncMock(return_value=[tg_ch, slack_ch, smtp_ch])
        cur.fetchone = AsyncMock(side_effect=[{"id": 901}, {"id": 902}])
        fake_conn, _ = _mock_conn_ctx(cur)

        with (
            patch("app.services.notification_service.get_conn", fake_conn),
            patch(
                "app.services.notification_service.deliver_to_provider",
                new_callable=AsyncMock,
                return_value=DeliveryResult(ok=True, http_status=200, response_snippet="OK"),
            ) as mock_deliver,
        ):
            cnt_empty, email_empty = await svc.emit_sms_received(
                phone_id="1001", sim_label="SIM 1", payload={"sender": "+3069", "text": "Hi"}, channel_ids=[], wait=True
            )
            assert cnt_empty == 0 and email_empty is False

            cnt, email_sent = await svc.emit_sms_received(
                phone_id="1001",
                sim_label="SIM 1",
                payload={"sender": "+3069", "text": "OTP 9988"},
                channel_ids=[10, 12],
                email_recipients_override=["sim1@example.com"],
                email_sender_override="SMS <noreply@example.com>",
                wait=True,
            )
            assert cnt == 2
            assert email_sent is True
            called_types = [c.args[0] for c in mock_deliver.await_args_list]
            assert called_types == ["telegram", "email_smtp"]
            smtp_call_kwargs = mock_deliver.await_args_list[1].kwargs
            assert smtp_call_kwargs["recipients_override"] == ["sim1@example.com"]

        # 2. deliver_email_event should NOT let legacy placeholder overwrite channel's real from_addr
        ev = NotificationEvent(event_type="sms.received", phone_id="1001", sim_label="SIM 1", payload={"sender": "+1", "text": "hi"})
        with patch("app.services.notification_providers.send_email_smtp", new_callable=AsyncMock, return_value=DeliveryResult(ok=True)) as mock_smtp:
            await deliver_email_event(
                "email_smtp",
                {"smtp_host": "smtp.example.com", "from_addr": "real@company.com"},
                {},
                ev,
                sender_override="SMS <noreply@example.com>",
                recipients_override=["custom@company.com"],
            )
            assert mock_smtp.await_args.kwargs["sender_override"] is None
            assert mock_smtp.await_args.kwargs["recipients_override"] == ["custom@company.com"]

        # 3. process_pending_forwards: disabled SIM does NOT dispatch channels; Telegram-only SIM increments count without SMTP
        now_utc = datetime.now(timezone.utc)
        inbox_rows = [
            {
                "ID": 201,
                "ReceivingDateTime": now_utc,
                "SenderNumber": "+3069111",
                "UDH": "",
                "TextDecoded": "Disabled SIM",
                "RecipientID": "sim_off",
                "read_at": None,
                "forwarded_at": None,
                "imported_from_spool": False,
                "created_at": now_utc,
            },
            {
                "ID": 202,
                "ReceivingDateTime": now_utc,
                "SenderNumber": "+3069222",
                "UDH": "",
                "TextDecoded": "Telegram only",
                "RecipientID": "sim_tg",
                "read_at": None,
                "forwarded_at": None,
                "imported_from_spool": False,
                "created_at": now_utc,
            },
        ]
        sim_rows = [
            {"phone_id": "sim_off", "label": "Off", "forward_enabled": False, "forward_emails": [], "forward_sender": "", "forward_channel_ids": [10]},
            {"phone_id": "sim_tg", "label": "TG", "forward_enabled": True, "forward_emails": ["old@example.com"], "forward_sender": "", "forward_channel_ids": [10]},
        ]
        f_cur = MagicMock()
        f_cur.execute = AsyncMock()
        f_cur.fetchall = AsyncMock(side_effect=[inbox_rows, sim_rows])
        f_conn, _ = _mock_conn_ctx(f_cur)
        with (
            patch("app.services.forward_service.get_conn", f_conn),
            patch("app.services.forward_service._send_smtp_sync") as mock_legacy,
            patch(
                "app.services.forward_service.notification_service.emit_sms_received",
                new_callable=AsyncMock,
                return_value=(1, False),
            ) as mock_emit_sms,
        ):
            fwd_cnt = await process_pending_forwards()
            assert fwd_cnt == 1
            mock_emit_sms.assert_awaited_once()
            assert mock_emit_sms.await_args.kwargs["phone_id"] == "sim_tg"
            assert mock_emit_sms.await_args.kwargs["channel_ids"] == [10]
            mock_legacy.assert_not_called()

        # 4. test_sim_forwarding_channels across Telegram + Slack
        t_cur = MagicMock()
        t_cur.execute = AsyncMock()
        t_cur.fetchall = AsyncMock(return_value=[tg_ch, slack_ch])
        t_cur.fetchone = AsyncMock(side_effect=[{"label": "SIM 1"}, {"id": 950}, {"id": 951}])
        t_conn, _ = _mock_conn_ctx(t_cur)
        with (
            patch("app.services.notification_service.get_conn", t_conn),
            patch(
                "app.services.notification_service.deliver_to_provider",
                new_callable=AsyncMock,
                return_value=DeliveryResult(ok=True, http_status=200, response_snippet="Sent"),
            ),
        ):
            res_list = await svc.test_sim_forwarding_channels("1001", channel_ids=[10, 11])
            assert len(res_list) == 2
            assert all(r["ok"] for r in res_list)
            assert [r["provider_label"] for r in res_list] == ["Telegram Bot", "Slack Webhook"]

    asyncio.run(_run())

    # 5. POST /api/sims/{phone_id}/forward/test router tests (multi-channel success, all-fail 400, no services 400)
    sim_app = FastAPI()
    sim_app.include_router(sims_router)
    admin_user = CurrentUser(id=1, username="admin", role="admin", allowed_sims=[])
    sim_app.dependency_overrides[get_current_user] = lambda: admin_user

    s_cur = MagicMock()
    s_cur.execute = AsyncMock()
    s_cur.fetchone = AsyncMock(
        return_value={"forward_sender": "", "forward_emails": [], "forward_channel_ids": [10]}
    )
    s_conn, _ = _mock_conn_ctx(s_cur)
    with (
        patch("app.routers.sims.get_conn", s_conn),
        patch(
            "app.routers.sims.notification_service.test_sim_forwarding_channels",
            new_callable=AsyncMock,
            side_effect=[
                [{"channel_id": 10, "channel_name": "Ops Telegram", "channel_type": "telegram", "ok": True}],
                [{"channel_id": 10, "channel_name": "Ops Telegram", "channel_type": "telegram", "ok": False, "error_message": "HTTP 401"}],
                [],
            ],
        ),
    ):
        client = TestClient(sim_app)
        r_ok = client.post("/api/sims/1001/forward/test", json={"channel_ids": [10]})
        assert r_ok.status_code == 200
        assert r_ok.json()["succeeded"] == 1
        assert r_ok.json()["channels"][0]["channel_name"] == "Ops Telegram"

        r_fail = client.post("/api/sims/1001/forward/test")
        assert r_fail.status_code == 400
        assert "HTTP 401" in r_fail.json()["detail"]

        r_none = client.post("/api/sims/1001/forward/test")
        assert r_none.status_code == 400
        assert "No enabled and configured notification services" in r_none.json()["detail"]


def test_pr23_copilot_review_regressions():
    """Regression tests covering all 6 review findings on PR #23."""
    from datetime import datetime, timezone
    from app.auth import CurrentUser, get_current_user
    from app.routers.sims import router as sims_router
    from app.services.forward_service import process_pending_forwards
    from app.services.notification_providers import build_webhook_payload, deliver_email_event

    async def _run():
        svc = NotificationService()

        # 1. Failed channel dispatch (DB error) raises on emit_sms_received and leaves inbox_meta retryable
        bad_cur = MagicMock()
        bad_cur.execute = AsyncMock(side_effect=RuntimeError("DB connection dropped"))
        bad_conn, _ = _mock_conn_ctx(bad_cur)
        with patch("app.services.notification_service.get_conn", bad_conn):
            with pytest.raises(RuntimeError, match="DB connection dropped"):
                await svc.emit_sms_received(
                    phone_id="1001",
                    payload={"sender": "+1", "text": "OTP 1234"},
                    channel_ids=[10],
                )

        now_utc = datetime.now(timezone.utc)
        fwd_cur = MagicMock()
        fwd_cur.execute = AsyncMock()
        fwd_cur.fetchall = AsyncMock(
            side_effect=[
                [
                    {
                        "ID": 701,
                        "ReceivingDateTime": datetime(2026, 12, 1, 10, 0, 0),
                        "SenderNumber": "+306911111111",
                        "UDH": "",
                        "TextDecoded": "Important OTP",
                        "RecipientID": "1001",
                        "read_at": None,
                        "forwarded_at": None,
                        "imported_from_spool": False,
                        "created_at": now_utc,
                    }
                ],
                [
                    {
                        "phone_id": "1001",
                        "label": "SIM 1",
                        "forward_enabled": True,
                        "forward_emails": [],
                        "forward_sender": "SMS <noreply@example.com>",
                        "forward_channel_ids": [10],
                    }
                ],
            ]
        )
        fwd_conn, fwd_conn_obj = _mock_conn_ctx(fwd_cur)
        with (
            patch("app.services.forward_service.get_conn", fwd_conn),
            patch(
                "app.services.forward_service.notification_service.emit_sms_received",
                new_callable=AsyncMock,
                side_effect=RuntimeError("temporary DB timeout"),
            ),
        ):
            cnt = await process_pending_forwards(wait_for_multipart_seconds=0)
            assert cnt == 0
            assert fwd_conn_obj.commit.await_count == 1
            sql_calls = [str(c.args[0]) for c in fwd_cur.execute.call_args_list]
            assert any("SET forward_error = %s" in s and "forwarded_at" not in s for s in sql_calls)
            assert not any("SET forwarded_at = now()" in s for s in sql_calls)

        # 2. Strip internal email override fields before delivering to webhooks (and in build_webhook_payload)
        ev_with_overrides = NotificationEvent(
            event_type="sms.received",
            phone_id="1001",
            sim_label="SIM 1",
            payload={
                "sender": "+306900000001",
                "text": "Hello",
                "_email_recipients_override": ["private@corp.test"],
                "_email_sender_override": "Alerts <alerts@corp.test>",
            },
        )
        wh_payload = build_webhook_payload({"preset": "generic"}, ev_with_overrides, delivery_id=1)
        assert "_email_recipients_override" not in wh_payload["data"]
        assert "_email_sender_override" not in wh_payload["data"]
        assert wh_payload["data"]["sender"] == "+306900000001"

        captured_events: list[NotificationEvent] = []

        async def _capture_provider(ctype, cfg, secrets_d, event, **kw):
            captured_events.append(event)
            return DeliveryResult(ok=True, http_status=200, response_snippet="OK")

        upd_cur = MagicMock()
        upd_cur.execute = AsyncMock()
        upd_conn, _ = _mock_conn_ctx(upd_cur)
        with (
            patch("app.services.notification_service.get_conn", upd_conn),
            patch("app.services.notification_service.deliver_to_provider", side_effect=_capture_provider),
        ):
            await svc._attempt_delivery(
                55,
                {"id": 11, "channel_type": "webhook", "config": {"preset": "generic", "url": "https://h.test"}, "secret_config_enc": ""},
                ev_with_overrides,
            )
        assert len(captured_events) == 1
        assert "_email_recipients_override" not in captured_events[0].payload
        assert "_email_sender_override" not in captured_events[0].payload

        # 6. Preserve implicit provider sender addresses (Gmail 'me', SMTP smtp_username) against placeholder default
        with patch(
            "app.services.notification_providers.send_email_gmail",
            new_callable=AsyncMock,
            return_value=DeliveryResult(ok=True),
        ) as mock_gmail:
            await deliver_email_event(
                "email_gmail",
                {"client_id": "cid", "from_addr": "", "to": ["a@b.com"]},
                {"client_secret": "s", "refresh_token": "r"},
                ev_with_overrides,
                sender_override="SMS <noreply@example.com>",
            )
            assert mock_gmail.await_args.kwargs["sender_override"] is None

            await deliver_email_event(
                "email_gmail",
                {"client_id": "cid", "from_addr": "", "to": ["a@b.com"]},
                {"client_secret": "s", "refresh_token": "r"},
                ev_with_overrides,
                sender_override="Custom <alerts@corp.test>",
            )
            assert mock_gmail.await_args.kwargs["sender_override"] == "Custom <alerts@corp.test>"

        with patch(
            "app.services.notification_providers.send_email_smtp",
            new_callable=AsyncMock,
            return_value=DeliveryResult(ok=True),
        ) as mock_smtp:
            # SMTP with smtp_username -> preserve implicit username instead of placeholder
            await deliver_email_event(
                "email_smtp",
                {"smtp_host": "smtp.corp.test", "smtp_username": "bot@corp.test", "from_addr": "", "to": ["a@b.com"]},
                {},
                ev_with_overrides,
                sender_override="SMS <noreply@example.com>",
            )
            assert mock_smtp.await_args.kwargs["sender_override"] is None

            # SMTP with neither from_addr nor smtp_username -> still allows placeholder fallback
            await deliver_email_event(
                "email_smtp",
                {"smtp_host": "127.0.0.1", "smtp_username": "", "from_addr": "", "to": ["a@b.com"]},
                {},
                ev_with_overrides,
                sender_override="SMS <noreply@example.com>",
            )
            assert mock_smtp.await_args.kwargs["sender_override"] == "SMS <noreply@example.com>"

    asyncio.run(_run())

    # 3, 4, 5. Router tests: audit forward_channel_ids (None vs []), redact non-admin errors, and test legacy email fallback
    sim_app = FastAPI()
    sim_app.include_router(sims_router)
    regular_user = CurrentUser(id=2, username="alice", role="user", allowed_sims=["1001"])
    sim_app.dependency_overrides[get_current_user] = lambda: regular_user
    client = TestClient(sim_app)

    # 3. PATCH /api/sims/1001 changing forward_channel_ids from None -> [] triggers sim_forwarding_updated audit event
    existing_sim = {
        "phone_id": "1001",
        "label": "SIM 1",
        "forward_enabled": True,
        "forward_emails": ["alice@example.com"],
        "forward_sender": "SMS <noreply@example.com>",
        "forward_channel_ids": None,
    }
    updated_sim = {**existing_sim, "forward_channel_ids": []}
    patch_cur = MagicMock()
    patch_cur.execute = AsyncMock()
    patch_cur.fetchone = AsyncMock(side_effect=[existing_sim, updated_sim])
    patch_conn, _ = _mock_conn_ctx(patch_cur)
    with (
        patch("app.routers.sims.get_conn", patch_conn),
        patch("app.routers.sims.record_security_event", new_callable=AsyncMock) as mock_audit,
    ):
        r_patch = client.patch("/api/sims/1001", json={"forward_channel_ids": []})
        assert r_patch.status_code == 200
        mock_audit.assert_awaited_once()
        assert mock_audit.await_args.args[0] == "sim_forwarding_updated"
        assert "forward_channel_ids" in mock_audit.await_args.kwargs["detail"]
        assert "channels=none" in mock_audit.await_args.kwargs["detail"]

    # 4. Non-admin test_sim_forwarding hides raw response_snippet / internal URLs on both 200 and 400
    t_cur = MagicMock()
    t_cur.execute = AsyncMock()
    t_cur.fetchone = AsyncMock(
        return_value={"forward_sender": "", "forward_emails": [], "forward_channel_ids": [10, 11]}
    )
    t_conn, _ = _mock_conn_ctx(t_cur)
    with (
        patch("app.routers.sims.get_conn", t_conn),
        patch(
            "app.routers.sims.notification_service.test_sim_forwarding_channels",
            new_callable=AsyncMock,
            side_effect=[
                [
                    {
                        "channel_id": 10,
                        "channel_name": "Ops Telegram",
                        "channel_type": "telegram",
                        "provider_label": "Telegram Bot",
                        "ok": True,
                        "delivery_id": 1,
                        "http_status": 200,
                        "response_snippet": "secret-chat-id-12345",
                        "error_message": None,
                    },
                    {
                        "channel_id": 11,
                        "channel_name": "Internal Jira",
                        "channel_type": "jira",
                        "provider_label": "Jira Server/DC",
                        "ok": False,
                        "delivery_id": 2,
                        "http_status": 500,
                        "response_snippet": "https://jira.internal.corp/secret",
                        "error_message": "HTTP 500 from https://jira.internal.corp/secret",
                    },
                ],
                [
                    {
                        "channel_id": 11,
                        "channel_name": "Internal Jira",
                        "channel_type": "jira",
                        "provider_label": "Jira Server/DC",
                        "ok": False,
                        "delivery_id": 3,
                        "http_status": 500,
                        "response_snippet": "https://jira.internal.corp/secret",
                        "error_message": "HTTP 500 from https://jira.internal.corp/secret",
                    }
                ],
            ],
        ),
    ):
        r_partial = client.post("/api/sims/1001/forward/test")
        assert r_partial.status_code == 200
        body_str = str(r_partial.json())
        assert "jira.internal.corp" not in body_str
        assert "secret-chat-id" not in body_str
        assert r_partial.json()["channels"][1]["error_message"] == "Delivery failed"
        assert "response_snippet" not in r_partial.json()["channels"][0]

        r_all_fail = client.post("/api/sims/1001/forward/test")
        assert r_all_fail.status_code == 400
        assert "jira.internal.corp" not in r_all_fail.json()["detail"]
        assert "Internal Jira" in r_all_fail.json()["detail"]

    # 5. Automatic selection (channel_ids=None) + recipients + non-email channel ALSO tests legacy email fallback
    admin_user = CurrentUser(id=1, username="admin", role="admin", allowed_sims=[])
    sim_app.dependency_overrides[get_current_user] = lambda: admin_user

    fb_cur = MagicMock()
    fb_cur.execute = AsyncMock()
    fb_cur.fetchone = AsyncMock(
        return_value={"forward_sender": "SMS <noreply@example.com>", "forward_emails": ["ops@example.com"], "forward_channel_ids": None}
    )
    fb_conn, _ = _mock_conn_ctx(fb_cur)
    with (
        patch("app.routers.sims.get_conn", fb_conn),
        patch(
            "app.routers.sims.notification_service.test_sim_forwarding_channels",
            new_callable=AsyncMock,
            return_value=[
                {
                    "channel_id": 10,
                    "channel_name": "Ops Telegram",
                    "channel_type": "telegram",
                    "provider_label": "Telegram Bot",
                    "ok": True,
                    "delivery_id": 4,
                    "http_status": 200,
                    "response_snippet": "OK",
                    "error_message": None,
                }
            ],
        ),
        patch(
            "app.routers.sims.send_test_forward_email",
            new_callable=AsyncMock,
            side_effect=[RuntimeError("SMTP relay refused"), None],
        ) as mock_legacy_mail,
    ):
        # Telegram succeeds, legacy email fallback fails -> reported as partial failure (failed=1) without leaking raw exception
        r_fb_fail = client.post("/api/sims/1001/forward/test")
        assert r_fb_fail.status_code == 200
        d1 = r_fb_fail.json()
        assert d1["tested"] == 2 and d1["succeeded"] == 1 and d1["failed"] == 1
        assert d1["channels"][1]["channel_name"] == "Default Email" and d1["channels"][1]["ok"] is False
        assert d1["channels"][1]["error_message"] == "Failed to send test email (check server logs)"
        assert "SMTP relay refused" not in str(d1)

        # Both Telegram and legacy email fallback succeed -> succeeded=2, failed=0
        r_fb_ok = client.post("/api/sims/1001/forward/test")
        assert r_fb_ok.status_code == 200
        d2 = r_fb_ok.json()
        assert d2["tested"] == 2 and d2["succeeded"] == 2 and d2["failed"] == 0
        assert d2["channels"][1]["channel_name"] == "Default Email" and d2["channels"][1]["ok"] is True
        assert mock_legacy_mail.await_count == 2

    # Legacy-only SMTP fallback failure (no notification channels) returns 400 without leaking raw exception
    with (
        patch("app.routers.sims.get_conn", fb_conn),
        patch(
            "app.routers.sims.notification_service.test_sim_forwarding_channels",
            new_callable=AsyncMock,
            return_value=[],
        ),
        patch(
            "app.routers.sims.send_test_forward_email",
            new_callable=AsyncMock,
            side_effect=RuntimeError("SMTP auth failed"),
        ),
    ):
        r_legacy_err = client.post("/api/sims/1001/forward/test")
        assert r_legacy_err.status_code == 400
        assert r_legacy_err.json()["detail"] == "Failed to send test email"
        assert "SMTP auth failed" not in r_legacy_err.json()["detail"]




"""REST & OAuth2 endpoints for managing notification channels, webhooks, and delivery logs."""
from __future__ import annotations

import html
import json
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from app.auth import CurrentUser, get_current_user, require_admin
from app.config import settings
from app.services.audit_service import extract_client_ip, record_security_event
from app.services.notification_crypto import (
    CHANNEL_TYPES,
    EVENT_TYPES,
    SECRET_FIELD_KEYS,
    TEMPLATE_VARIABLES,
    WEBHOOK_PRESETS,
    sanitize_log_value,
)
from app.services.notification_service import notification_service

logger = logging.getLogger("sms.notifications.router")
router = APIRouter(prefix="/api/notifications", tags=["notifications"])


class ChannelCreateRequest(BaseModel):
    name: str
    channel_type: str
    enabled: bool = True
    is_default_email: bool = False
    events: list[str] = Field(default_factory=lambda: ["sms.received"])
    sim_filter: list[str] = Field(default_factory=list)
    sender_filter: str = ""
    keyword_filter: str = ""
    config: dict[str, Any] = Field(default_factory=dict)
    secrets: dict[str, Any] = Field(default_factory=dict)


class ChannelUpdateRequest(BaseModel):
    name: str | None = None
    enabled: bool | None = None
    is_default_email: bool | None = None
    events: list[str] | None = None
    sim_filter: list[str] | None = None
    sender_filter: str | None = None
    keyword_filter: str | None = None
    config: dict[str, Any] | None = None
    secrets: dict[str, Any] | None = None
    clear_secrets: list[str] | None = None


class ChannelTestRequest(BaseModel):
    event_type: str = "sms.received"
    phone_id: str | None = None
    text: str | None = None


class OAuthStartRequest(BaseModel):
    redirect_uri: str | None = None


def _resolve_oauth_redirect_uri(request: Request, provider: str, override: str | None = None) -> str:
    if override and override.strip():
        return override.strip()
    if settings.public_base_url.strip():
        base = settings.public_base_url.strip().rstrip("/")
    else:
        proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "http").split(",")[0].strip()
        host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc).split(",")[0].strip()
        base = f"{proto}://{host}"
    return f"{base}/api/notifications/oauth/{provider}/callback"


# A file of its own, because the security headers in nginx block scripts inside a page
_OAUTH_RESULT_JS = """(function () {
  var data = JSON.parse(document.body.dataset.result);
  document.querySelector("button").addEventListener("click", function () { window.close(); });
  if (window.opener && !window.opener.closed) {
    window.opener.postMessage(data, window.location.origin);
  }
  if (data.ok) {
    setTimeout(function () { window.close(); }, 1500);
  }
})();
"""


def _render_oauth_result_html(ok: bool, message: str, channel_id: int | None = None, provider: str = "") -> str:
    safe_msg = html.escape(message)
    safe_title = "Connected" if ok else "Connection Failed"
    payload = json.dumps(
        {
            "type": "raspsms_oauth_complete",
            "ok": ok,
            "provider": provider,
            "channel_id": channel_id,
            "message": message,
        }
    )
    color = "#10b981" if ok else "#ef4444"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>RaspSMS OAuth2 — {safe_title}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 24px 28px; max-width: 440px; text-align: center; }}
  h1 {{ margin: 0 0 10px; font-size: 18px; color: {color}; }}
  p {{ margin: 0 0 16px; font-size: 14px; color: #cbd5e1; line-height: 1.5; }}
  button {{ background: #3b82f6; color: white; border: 0; border-radius: 8px; padding: 8px 16px; font-size: 13px; cursor: pointer; }}
</style>
</head>
<body data-result="{html.escape(payload)}">
  <div class="card">
    <h1>{safe_title}</h1>
    <p>{safe_msg}</p>
    <button type="button">Close Window</button>
  </div>
  <script src="/api/notifications/oauth/result.js"></script>
</body>
</html>"""


@router.get("/meta")
async def get_notification_metadata(_: CurrentUser = Depends(require_admin)):
    return {
        "channel_types": list(CHANNEL_TYPES),
        "webhook_presets": list(WEBHOOK_PRESETS),
        "events": list(EVENT_TYPES),
        "template_variables": list(TEMPLATE_VARIABLES),
        "secret_fields": {k: list(v) for k, v in SECRET_FIELD_KEYS.items()},
    }


@router.get("/forwarding-services")
async def list_forwarding_services(user: CurrentUser = Depends(get_current_user)):
    """Return safe availability & readiness summary of all notification services for SIM forwarding."""
    return await notification_service.list_forwarding_services(
        is_admin=user.is_admin,
        allowed_sims=user.allowed_sims,
    )


@router.get("/channels")
async def list_notification_channels(_: CurrentUser = Depends(require_admin)):
    return await notification_service.list_channels()


@router.post("/channels", status_code=status.HTTP_201_CREATED)
async def create_notification_channel(
    body: ChannelCreateRequest,
    request: Request,
    user: CurrentUser = Depends(require_admin),
):
    try:
        created = await notification_service.create_channel(
            name=body.name,
            channel_type=body.channel_type,
            enabled=body.enabled,
            is_default_email=body.is_default_email,
            events=body.events,
            sim_filter=body.sim_filter,
            sender_filter=body.sender_filter,
            keyword_filter=body.keyword_filter,
            config=body.config,
            secrets=body.secrets,
            created_by=user.id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    ch_id = created.get("id") if isinstance(created, dict) else None
    await record_security_event(
        "notification_channel_created",
        severity="warn",
        actor_user_id=user.id,
        actor_username=user.username,
        client_ip=extract_client_ip(request),
        target=str(ch_id if ch_id is not None else body.name),
        detail=f"Created notification channel '{body.name}' (type={body.channel_type}, enabled={body.enabled})",
        alert_event="security.admin_action",
    )
    return created


@router.get("/channels/{channel_id}")
async def get_notification_channel(
    channel_id: int,
    _: CurrentUser = Depends(require_admin),
):
    ch = await notification_service.get_channel(channel_id)
    if not ch:
        raise HTTPException(status_code=404, detail="Notification channel not found")
    return ch


@router.patch("/channels/{channel_id}")
async def update_notification_channel(
    channel_id: int,
    body: ChannelUpdateRequest,
    request: Request,
    admin: CurrentUser = Depends(require_admin),
):
    try:
        updated = await notification_service.update_channel(
            channel_id,
            name=body.name,
            enabled=body.enabled,
            is_default_email=body.is_default_email,
            events=body.events,
            sim_filter=body.sim_filter,
            sender_filter=body.sender_filter,
            keyword_filter=body.keyword_filter,
            config=body.config,
            secrets=body.secrets,
            clear_secrets=body.clear_secrets,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not updated:
        raise HTTPException(status_code=404, detail="Notification channel not found")
    await record_security_event(
        "notification_channel_updated",
        severity="warn",
        actor_user_id=admin.id,
        actor_username=admin.username,
        client_ip=extract_client_ip(request),
        target=str(channel_id),
        detail=(
            f"Updated notification channel #{channel_id} "
            f"(enabled={updated.get('enabled') if isinstance(updated, dict) else body.enabled}, "
            f"secrets_updated={bool(body.secrets)}, secrets_cleared={bool(body.clear_secrets)})"
        ),
        alert_event="security.admin_action",
    )
    return updated


@router.delete("/channels/{channel_id}")
async def delete_notification_channel(
    channel_id: int,
    request: Request,
    admin: CurrentUser = Depends(require_admin),
):
    deleted = await notification_service.delete_channel(channel_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Notification channel not found")
    await record_security_event(
        "notification_channel_deleted",
        severity="warn",
        actor_user_id=admin.id,
        actor_username=admin.username,
        client_ip=extract_client_ip(request),
        target=str(channel_id),
        detail=f"Deleted notification channel #{channel_id}",
        alert_event="security.admin_action",
    )
    return {"ok": True, "id": channel_id}


@router.post("/channels/{channel_id}/test")
async def test_notification_channel(
    channel_id: int,
    body: ChannelTestRequest | None = None,
    _: CurrentUser = Depends(require_admin),
):
    req = body or ChannelTestRequest()
    try:
        return await notification_service.test_channel(
            channel_id,
            event_type=req.event_type,
            phone_id=req.phone_id,
            text=req.text,
        )
    except ValueError as exc:
        code = 404 if "not found" in str(exc).lower() else 400
        raise HTTPException(status_code=code, detail=str(exc)) from exc


@router.post("/channels/{channel_id}/oauth/start")
async def start_channel_oauth(
    channel_id: int,
    request: Request,
    body: OAuthStartRequest | None = None,
    user: CurrentUser = Depends(require_admin),
):
    ch = await notification_service.get_channel(channel_id)
    if not ch:
        raise HTTPException(status_code=404, detail="Notification channel not found")
    if ch["channel_type"] == "email_gmail":
        provider = "gmail"
    elif ch["channel_type"] == "email_outlook":
        provider = "outlook"
    else:
        raise HTTPException(status_code=400, detail="OAuth2 connect is only supported for Gmail and Outlook channels")

    redirect_uri = _resolve_oauth_redirect_uri(request, provider, body.redirect_uri if body else None)
    try:
        return await notification_service.start_oauth_flow(channel_id, user.id, redirect_uri)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/oauth/result.js")
async def oauth_result_script():
    return Response(content=_OAUTH_RESULT_JS, media_type="text/javascript")


@router.get("/oauth/{provider}/callback", response_class=HTMLResponse)
async def oauth_callback(
    provider: str,
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    error_description: str | None = Query(default=None),
):
    safe_provider = "gmail" if provider == "gmail" else ("outlook" if provider == "outlook" else "unknown")
    if safe_provider == "unknown":
        return HTMLResponse(
            content=_render_oauth_result_html(False, "Unsupported OAuth2 provider.", provider="unknown"),
            status_code=400,
        )
    if error:
        logger.warning(
            "OAuth2 callback denied for %s: %s",
            safe_provider,
            sanitize_log_value(error_description or error),
        )
        return HTMLResponse(
            content=_render_oauth_result_html(
                False,
                "Authorization was denied by the OAuth2 provider.",
                provider=safe_provider,
            ),
            status_code=400,
        )
    if not code or not state:
        return HTMLResponse(
            content=_render_oauth_result_html(
                False,
                "Missing authorization code or state parameter.",
                provider=safe_provider,
            ),
            status_code=400,
        )
    try:
        res = await notification_service.complete_oauth_callback(safe_provider, state, code)
    except ValueError as exc:
        logger.warning(
            "OAuth2 callback failed for %s: %s",
            safe_provider,
            sanitize_log_value(exc),
        )
        return HTMLResponse(
            content=_render_oauth_result_html(
                False,
                "OAuth2 authorization failed or expired. Please try connecting again.",
                provider=safe_provider,
            ),
            status_code=400,
        )
    return HTMLResponse(
        content=_render_oauth_result_html(
            True,
            "OAuth2 authorization succeeded. You may close this window.",
            channel_id=int(res["channel_id"]),
            provider=safe_provider,
        ),
        status_code=200,
    )


@router.get("/deliveries")
async def list_notification_deliveries(
    channel_id: int | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    event_type: str | None = Query(default=None),
    phone_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _: CurrentUser = Depends(require_admin),
):
    return await notification_service.list_deliveries(
        channel_id=channel_id,
        status=status_filter,
        event_type=event_type,
        phone_id=phone_id,
        limit=limit,
        offset=offset,
    )


@router.post("/deliveries/{delivery_id}/retry")
async def retry_notification_delivery(
    delivery_id: int,
    _: CurrentUser = Depends(require_admin),
):
    try:
        return await notification_service.retry_delivery(delivery_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.delete("/deliveries")
async def purge_notification_deliveries(
    older_than_days: int = Query(default=30, ge=1, le=365),
    _: CurrentUser = Depends(require_admin),
):
    deleted = await notification_service.prune_expired_states_and_logs(older_than_days=older_than_days)
    return {"ok": True, "deleted": deleted, "older_than_days": older_than_days}

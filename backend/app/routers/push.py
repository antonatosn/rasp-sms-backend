from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app.auth import CurrentUser, get_current_user
from app.db import get_conn
from app.services.audit_service import extract_client_ip, record_security_event
from app.services.notification_crypto import validate_external_url
from app.services.push_service import (
    ensure_push_tables,
    get_or_create_vapid_keys,
    send_webpush_notification,
)

router = APIRouter(prefix="/api/push", tags=["push"])


class PushSubscribeRequest(BaseModel):
    endpoint: str = Field(min_length=10, max_length=2048)
    p256dh: str = Field(min_length=16, max_length=256)
    auth: str = Field(min_length=8, max_length=128)
    user_agent: str = Field(default="", max_length=512)


class PushUnsubscribeRequest(BaseModel):
    endpoint: str = Field(min_length=10, max_length=2048)


@router.get("/vapid-public-key")
async def get_vapid_public_key(_: CurrentUser = Depends(get_current_user)):
    keys = await get_or_create_vapid_keys()
    return {"public_key": keys["public_key"]}


@router.get("/status")
async def get_push_status(user: CurrentUser = Depends(get_current_user)):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await ensure_push_tables(cur)
            await cur.execute(
                "SELECT COUNT(*)::int AS cnt FROM push_subscription WHERE user_id = %s",
                (user.id,),
            )
            row = await cur.fetchone()
    count = int(row["cnt"]) if row else 0
    return {"subscribed": count > 0, "subscription_count": count}


@router.post("/subscribe")
async def subscribe_push(
    body: PushSubscribeRequest,
    request: Request,
    user: CurrentUser = Depends(get_current_user),
):
    try:
        safe_endpoint = validate_external_url(
            body.endpoint.strip(),
            allow_private=False,
            require_https=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    ua = (body.user_agent or request.headers.get("user-agent") or "")[:500]
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await ensure_push_tables(cur)
            await cur.execute(
                "SELECT user_id FROM push_subscription WHERE endpoint = %s",
                (safe_endpoint,),
            )
            existing_sub = await cur.fetchone()
            is_new_device = not existing_sub or int(existing_sub["user_id"]) != int(user.id)
            await cur.execute(
                """
                INSERT INTO push_subscription (user_id, endpoint, p256dh, auth, user_agent, updated_at)
                VALUES (%s, %s, %s, %s, %s, NOW())
                ON CONFLICT (endpoint)
                DO UPDATE SET
                    user_id = EXCLUDED.user_id,
                    p256dh = EXCLUDED.p256dh,
                    auth = EXCLUDED.auth,
                    user_agent = EXCLUDED.user_agent,
                    updated_at = NOW()
                RETURNING id
                """,
                (user.id, safe_endpoint, body.p256dh.strip(), body.auth.strip(), ua),
            )
            row = await cur.fetchone()
            await conn.commit()
    if is_new_device:
        endpoint_host = (urlparse(safe_endpoint).hostname or "").strip()
        await record_security_event(
            "push_subscription_added",
            severity="info",
            actor_user_id=user.id,
            actor_username=user.username,
            client_ip=extract_client_ip(request),
            target=endpoint_host or "push",
            detail=f"Enabled web push notifications for '{user.username}' (host={endpoint_host or 'unknown'})",
        )
    return {"ok": True, "id": row["id"] if row else None}


@router.post("/unsubscribe")
async def unsubscribe_push(
    body: PushUnsubscribeRequest,
    user: CurrentUser = Depends(get_current_user),
):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await ensure_push_tables(cur)
            await cur.execute(
                "DELETE FROM push_subscription WHERE user_id = %s AND endpoint = %s",
                (user.id, body.endpoint.strip()),
            )
            deleted = cur.rowcount
            await conn.commit()
    return {"ok": True, "deleted": deleted}


@router.post("/test")
async def test_push(user: CurrentUser = Depends(get_current_user)):
    keys = await get_or_create_vapid_keys()
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await ensure_push_tables(cur)
            await cur.execute(
                "SELECT id, endpoint, p256dh, auth FROM push_subscription WHERE user_id = %s",
                (user.id,),
            )
            subs = await cur.fetchall()

    if not subs:
        return {"ok": False, "sent": 0, "detail": "No active push subscriptions for this account."}

    payload = {
        "title": "Messages • Test Notification",
        "body": "Web Push notifications are working on your device!",
        "phone_id": "",
        "sender": "Gateway",
        "tag": "sms-test-push",
        "url": "/",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    sent = 0
    stale_ids: list[int] = []
    for sub in subs:
        status_code = await send_webpush_notification(
            endpoint=sub["endpoint"],
            p256dh=sub["p256dh"],
            auth=sub["auth"],
            payload=payload,
            vapid=keys,
        )
        if 200 <= status_code < 300:
            sent += 1
        elif status_code in (404, 410):
            stale_ids.append(int(sub["id"]))

    if stale_ids:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute("DELETE FROM push_subscription WHERE id = ANY(%s)", (stale_ids,))
                await conn.commit()

    return {"ok": sent > 0, "sent": sent, "total": len(subs)}


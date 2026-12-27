from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from app.auth import CurrentUser, require_admin
from app.services.agent_manager import agent_manager
from app.services.audit_service import extract_client_ip, raise_safe_http_error, record_security_event

logger = logging.getLogger("sms.agents_router")

router = APIRouter(prefix="/api/agents", tags=["agents"])


class CreateEnrollTokenBody(BaseModel):
    label: str = Field("", max_length=120)
    max_uses: int | None = Field(1, ge=1, le=1000)
    ttl_hours: int | None = Field(24, ge=1, le=8760)
    server_origin: str | None = Field(None, max_length=200)


class UpdateAgentBody(BaseModel):
    label: str | None = Field(None, max_length=120)
    enabled: bool | None = None


class RotateAgentKeyBody(BaseModel):
    server_origin: str | None = Field(None, max_length=200)


class AgentCommandBody(BaseModel):
    type: str = Field(..., min_length=2, max_length=32)
    payload: dict[str, Any] = Field(default_factory=dict)
    timeout: float = Field(30.0, ge=2.0, le=90.0)


class DiscoverAgentModemNumberBody(BaseModel):
    peer_phone_id: str | None = Field(None, max_length=32)
    target_number: str | None = Field(None, max_length=32)
    ussd_code: str | None = Field(None, max_length=32)
    allow_ussd: bool = True
    allow_call: bool = True
    allow_sms: bool = True
    write_to_sim: bool = False


def _infer_origin(request: Request, explicit_origin: str | None = None) -> str:
    if explicit_origin and explicit_origin.strip():
        return explicit_origin.strip().rstrip("/")
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme or "https"
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or "sms.example.com"
    return f"{proto}://{host}".rstrip("/")


def _extract_bearer(request: Request) -> str:
    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        return auth_hdr[7:].strip()
    return ""


def _extract_agent_credentials(request: Request, body: dict[str, Any] | None = None) -> tuple[str, str]:
    agent_id = (
        request.headers.get("x-agent-id")
        or request.query_params.get("agent_id")
        or (str(body.get("agent_id") or "") if body else "")
    ).strip()
    api_key = (
        _extract_bearer(request)
        or request.headers.get("x-agent-key")
        or request.query_params.get("token")
        or (str(body.get("api_key") or "") if body else "")
    ).strip()
    return agent_id, api_key


# ---------------------------------------------------------------------------
# Admin Endpoints (Enrollment Tokens, Agent Hosts, Modems, Commands)
# ---------------------------------------------------------------------------


@router.get("/tokens")
async def api_list_enrollment_tokens(_: CurrentUser = Depends(require_admin)):
    return await agent_manager.list_enrollment_tokens()


@router.post("/tokens")
async def api_create_enrollment_token(
    body: CreateEnrollTokenBody,
    request: Request,
    user: CurrentUser = Depends(require_admin),
):
    origin = _infer_origin(request, body.server_origin)
    res = await agent_manager.create_enrollment_token(
        label=body.label,
        max_uses=body.max_uses,
        ttl_hours=body.ttl_hours,
        created_by=user.id,
        server_origin=origin,
    )
    tok_id = res.get("id") if isinstance(res, dict) else None
    tok_prefix = res.get("token_prefix") if isinstance(res, dict) else ""
    await record_security_event(
        "agent_token_created",
        severity="warn",
        actor_user_id=user.id,
        actor_username=user.username,
        client_ip=extract_client_ip(request),
        target=str(tok_id if tok_id is not None else body.label or "token"),
        detail=(
            f"Created agent enrollment token"
            f"{f' #{tok_id}' if tok_id is not None else ''}"
            f" (label={body.label!r}, max_uses={body.max_uses}, ttl_hours={body.ttl_hours}"
            f"{f', prefix={tok_prefix}' if tok_prefix else ''})"
        ),
        alert_event="security.admin_action",
    )
    return res


@router.delete("/tokens/{token_id}")
async def api_revoke_enrollment_token(
    token_id: int,
    request: Request,
    admin: CurrentUser = Depends(require_admin),
):
    revoked = await agent_manager.revoke_enrollment_token(token_id)
    if not revoked:
        raise HTTPException(status_code=404, detail=f"Enrollment token #{token_id} not found")
    await record_security_event(
        "agent_token_deleted",
        severity="warn",
        actor_user_id=admin.id,
        actor_username=admin.username,
        client_ip=extract_client_ip(request),
        target=str(token_id),
        detail=f"Revoked agent enrollment token #{token_id}",
        alert_event="security.admin_action",
    )
    return {"ok": True, "revoked_id": token_id}


@router.get("")
async def api_list_agents(_: CurrentUser = Depends(require_admin)):
    return await agent_manager.list_agents()


@router.get("/modems")
async def api_list_agent_modems(_: CurrentUser = Depends(require_admin)):
    return await agent_manager.list_modems()


@router.patch("/{agent_id}")
async def api_update_agent(
    agent_id: str,
    body: UpdateAgentBody,
    _: CurrentUser = Depends(require_admin),
):
    try:
        return await agent_manager.update_agent(agent_id=agent_id, label=body.label, enabled=body.enabled)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/{agent_id}/rotate-key")
async def api_rotate_agent_key(
    agent_id: str,
    request: Request,
    body: RotateAgentKeyBody | None = None,
    admin: CurrentUser = Depends(require_admin),
):
    origin = _infer_origin(request, body.server_origin if body else None)
    try:
        res = await agent_manager.rotate_agent_key(agent_id=agent_id, server_origin=origin)
        await record_security_event(
            "agent_key_rotated",
            severity="warn",
            actor_user_id=admin.id,
            actor_username=admin.username,
            client_ip=extract_client_ip(request),
            target=agent_id,
            detail=f"Rotated API key for Go Agent '{agent_id}'",
            alert_event="security.admin_action",
        )
        return res
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found") from exc


@router.delete("/{agent_id}")
async def api_delete_agent(
    agent_id: str,
    request: Request,
    admin: CurrentUser = Depends(require_admin),
):
    deleted = await agent_manager.delete_agent(agent_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found")
    await record_security_event(
        "agent_deleted",
        severity="warn",
        actor_user_id=admin.id,
        actor_username=admin.username,
        client_ip=extract_client_ip(request),
        target=agent_id,
        detail=f"Deleted Go Agent '{agent_id}'",
        alert_event="security.admin_action",
    )
    return {"ok": True, "deleted": agent_id}


@router.post("/{agent_id}/scan")
async def api_scan_agent(agent_id: str, _: CurrentUser = Depends(require_admin)):
    try:
        return await agent_manager.scan_agent(agent_id)
    except Exception as exc:
        raise_safe_http_error(exc, f"Failed to scan agent '{agent_id}'", status_code=503, log=logger)


@router.post("/{agent_id}/modems/{modem_key}/command")
async def api_send_agent_modem_command(
    agent_id: str,
    modem_key: str,
    body: AgentCommandBody,
    _: CurrentUser = Depends(require_admin),
):
    allowed = {"at", "ussd", "send_ussd", "flush_sim", "reinit", "hard_reset", "reset_modem", "poll_sms", "send_sms"}
    cmd_type = body.type.strip().lower()
    if cmd_type not in allowed:
        raise HTTPException(status_code=400, detail=f"Unsupported command type: {cmd_type}")
    non_throwing = {"at", "ussd", "send_ussd", "poll_sms"}
    try:
        res = await agent_manager.dispatch_command(
            agent_id=agent_id,
            cmd_type=cmd_type,
            modem_key=modem_key,
            payload=body.payload,
            timeout=body.timeout,
            raise_on_error=(cmd_type not in non_throwing),
        )
        return {"ok": True, "agent_id": agent_id, "modem_key": modem_key, "command": cmd_type, "result": res}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/{agent_id}/modems/{modem_key}/discover-number")
async def api_discover_agent_modem_number(
    agent_id: str,
    modem_key: str,
    body: DiscoverAgentModemNumberBody | None = None,
    _: CurrentUser = Depends(require_admin),
):
    req = body or DiscoverAgentModemNumberBody()
    try:
        return await agent_manager.discover_phone_number(
            agent_id=agent_id,
            modem_key=modem_key,
            peer_phone_id=req.peer_phone_id,
            target_number=req.target_number,
            ussd_code=req.ussd_code,
            allow_ussd=req.allow_ussd,
            allow_call=req.allow_call,
            allow_sms=req.allow_sms,
            write_to_sim=req.write_to_sim,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# Agent-Facing Endpoints (Registration, HTTP Fallback, Bidirectional WebSocket)
# ---------------------------------------------------------------------------


@router.post("/register")
async def api_register_agent(request: Request):
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            payload = {}
    except Exception:
        payload = {}

    enroll_token = (
        _extract_bearer(request)
        or request.headers.get("x-enroll-token")
        or str(payload.get("enroll_token") or "")
    ).strip()

    origin = _infer_origin(request)
    try:
        return await agent_manager.register_agent(
            raw_enroll_token=enroll_token,
            payload=payload,
            server_origin=origin,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/heartbeat")
async def api_agent_heartbeat(request: Request):
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            payload = {}
    except Exception:
        payload = {}

    agent_id, api_key = _extract_agent_credentials(request, payload)
    auth_row = await agent_manager.authenticate_agent(agent_id, api_key)
    if not auth_row:
        raise HTTPException(status_code=401, detail="Invalid agent_id or api_key")

    sess = agent_manager.get_or_create_session(agent_id)
    ack = await agent_manager.handle_agent_event(agent_id, {"type": "heartbeat", **payload})

    commands: list[dict[str, Any]] = []
    while sess.pending_commands and len(commands) < 20:
        commands.append(sess.pending_commands.popleft())
    return {**ack, "commands": commands}


@router.post("/events")
async def api_agent_events(request: Request):
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise ValueError("Payload must be a JSON object")
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    agent_id, api_key = _extract_agent_credentials(request, payload)
    auth_row = await agent_manager.authenticate_agent(agent_id, api_key)
    if not auth_row:
        raise HTTPException(status_code=401, detail="Invalid agent_id or api_key")

    agent_manager.get_or_create_session(agent_id)
    return await agent_manager.handle_agent_event(agent_id, payload)


@router.websocket("/ws")
async def api_agent_websocket(ws: WebSocket):
    await ws.accept()

    auth_hdr = ws.headers.get("authorization") or ""
    bearer_key = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
    agent_id = (ws.headers.get("x-agent-id") or ws.query_params.get("agent_id") or "").strip()
    api_key = (bearer_key or ws.headers.get("x-agent-key") or ws.query_params.get("token") or "").strip()

    auth_row = await agent_manager.authenticate_agent(agent_id, api_key) if (agent_id and api_key) else None

    try:
        if not auth_row:
            first_msg = await ws.receive_json()
            if not isinstance(first_msg, dict):
                await ws.close(code=4400)
                return
            agent_id = str(first_msg.get("agent_id") or agent_id).strip()
            api_key = str(first_msg.get("api_key") or api_key).strip()
            auth_row = await agent_manager.authenticate_agent(agent_id, api_key)
            if not auth_row:
                await ws.send_json({"type": "error", "error": "Unauthorized Go agent"})
                await ws.close(code=4401)
                return
            await agent_manager.attach_websocket(agent_id, ws)
            res = await agent_manager.handle_agent_event(agent_id, first_msg)
            await ws.send_json({"type": "hello_ack", **res})
        else:
            await agent_manager.attach_websocket(agent_id, ws)
            await ws.send_json({"type": "hello_ack", "ok": True, "agent_id": agent_id})

        while True:
            msg = await ws.receive_json()
            if not isinstance(msg, dict):
                continue
            msg_type = str(msg.get("type") or "").strip().lower()
            if msg_type == "ping":
                await ws.send_json({"type": "pong"})
                continue
            res = await agent_manager.handle_agent_event(agent_id, msg)
            if msg_type in ("sms_received", "delivery_report") and isinstance(res, dict):
                await ws.send_json(res)
            elif msg_type != "cmd_result" and isinstance(res, dict):
                await ws.send_json({"type": "ack", **res})

    except WebSocketDisconnect:
        pass
    except Exception as exc:
        safe_id = str(agent_id or "").replace("\r", "").replace("\n", "")
        logger.debug("Agent WebSocket closed for %s: %s", safe_id, exc)
    finally:
        if agent_id:
            await agent_manager.detach_websocket(agent_id, ws)

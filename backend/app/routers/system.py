import asyncio
import re
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from app.auth import CurrentUser, require_admin
from app.config import settings
from app.db import get_conn
from app.services.agent_manager import agent_manager
from app.services.audit_service import extract_client_ip, list_security_events, record_security_event
from app.services.esp32_manager import esp32_manager
from app.services.modem_manager import modem_manager
from app.services.system_manager import (
    control_sim_service,
    get_sim_service_status,
    get_system_logs,
)

router = APIRouter(prefix="/api/system", tags=["system"])


class CreateSimRequest(BaseModel):
    phone_id: str
    label: str | None = None
    imsi: str | None = None
    color: str = "#3b82f6"
    active: bool = True
    device_type: Literal["none", "agent", "esp32"] | None = None
    agent_id: str | None = Field(None, max_length=64)
    modem_key: str | None = Field(None, max_length=64)
    esp32_node_id: str | None = Field(None, max_length=64)


class AttachProfileDeviceRequest(BaseModel):
    device_type: Literal["none", "agent", "esp32"]
    agent_id: str | None = Field(None, max_length=64)
    modem_key: str | None = Field(None, max_length=64)
    esp32_node_id: str | None = Field(None, max_length=64)
    create_new_node: bool = False
    board_revision: str = Field("auto", max_length=32)
    server_origin: str | None = Field(None, max_length=200)
    remove_empty_placeholder: bool = True
    imsi: str | None = Field(None, max_length=35)
    keep_esp32_node: bool = True


class RenamePhoneProfileRequest(BaseModel):
    new_phone_id: str = Field(..., min_length=2, max_length=32)


def _infer_origin(request: Request, explicit_origin: str | None = None) -> str:
    if explicit_origin and explicit_origin.strip():
        return explicit_origin.strip().rstrip("/")
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme or "https"
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or "sms.example.com"
    return f"{proto}://{host}".rstrip("/")


@router.get("/overview")
async def system_overview(_: CurrentUser = Depends(require_admin)):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT
                    s.phone_id,
                    s.label,
                    s.color,
                    s.imsi,
                    s.device_path,
                    s.active,
                    p."IMEI" AS imei,
                    p."NetName" AS net_name,
                    p."Signal" AS signal,
                    p."UpdatedInDB" AS last_seen,
                    (p."TimeOut" IS NOT NULL AND p."TimeOut" >= LOCALTIMESTAMP(0) - INTERVAL '60 seconds') AS online
                FROM sim s
                LEFT JOIN LATERAL (
                    SELECT *
                    FROM phones p
                    WHERE p."ID" = s.phone_id
                    ORDER BY p."UpdatedInDB" DESC
                    LIMIT 1
                ) p ON true
                ORDER BY s.active DESC, s.phone_id ASC
                """
            )
            sim_rows = [dict(r) for r in await cur.fetchall()]

    svc_statuses = await asyncio.gather(
        *(get_sim_service_status(r["phone_id"], r["device_path"]) for r in sim_rows)
    )
    sims_out = [{**r, **svc} for r, svc in zip(sim_rows, svc_statuses)]
    agents_list = await agent_manager.list_agents()
    modems_list = await agent_manager.list_modems()

    return {
        "app_version": settings.app_version,
        "git_sha": settings.app_git_sha or None,
        "sims": sims_out,
        "agents": agents_list,
        "modems": modems_list,
    }


@router.post("/sims")
async def create_sim(body: CreateSimRequest, request: Request, _: CurrentUser = Depends(require_admin)):
    phone_id = re.sub(r"[^0-9A-Za-z_\-+]", "", body.phone_id.strip())
    if not phone_id:
        raise HTTPException(status_code=400, detail="Valid phone_id is required")

    imsi = (body.imsi or "").strip() or ""
    dtype = body.device_type
    if dtype is None:
        if body.esp32_node_id:
            dtype = "esp32"
        elif body.agent_id and body.modem_key:
            dtype = "agent"
        else:
            dtype = "none"

    label = (body.label or "").strip() or f"Profile ({phone_id})"
    color = (body.color or "#3b82f6").strip()

    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT phone_id FROM sim WHERE phone_id = %s", (phone_id,))
            if await cur.fetchone():
                raise HTTPException(status_code=409, detail=f"Phone profile {phone_id} already exists")

            await cur.execute(
                """
                INSERT INTO sim (phone_id, label, color, imsi, device_path, active)
                VALUES (%s, %s, %s, %s, '', %s)
                """,
                (phone_id, label, color, imsi, body.active),
            )
            await conn.commit()

    if dtype == "esp32" and (body.esp32_node_id or "").strip():
        try:
            attached = await esp32_manager.attach_device_to_profile(
                phone_id=phone_id,
                device_type="esp32",
                esp32_node_id=body.esp32_node_id,
                server_origin=_infer_origin(request),
            )
            return {"ok": True, "phone_id": phone_id, "device_type": "esp32", "service": attached.get("service")}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    if dtype == "agent" and (body.agent_id or "").strip() and (body.modem_key or "").strip():
        try:
            attached = await esp32_manager.attach_device_to_profile(
                phone_id=phone_id,
                device_type="agent",
                agent_id=body.agent_id,
                modem_key=body.modem_key,
                imsi=imsi or None,
            )
            return {"ok": True, "phone_id": phone_id, "device_type": "agent", "service": attached.get("service")}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    svc_status = await get_sim_service_status(phone_id, "")
    return {"ok": True, "phone_id": phone_id, "device_type": dtype, "service": svc_status}


@router.delete("/sims/{phone_id}")
async def delete_sim(
    phone_id: str,
    request: Request,
    admin: CurrentUser = Depends(require_admin),
):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT * FROM sim WHERE phone_id = %s", (phone_id,))
            row = await cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="SIM not found")

    await modem_manager.remove_worker(phone_id)

    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute('DELETE FROM phones WHERE "ID" = %s', (phone_id,))
            await cur.execute("DELETE FROM sim WHERE phone_id = %s", (phone_id,))
            await conn.commit()

    # Clear in-memory bindings on agent/esp32 sessions
    for sess in agent_manager.sessions.values():
        for m in sess.modems.values():
            if m.phone_id == phone_id:
                m.phone_id = None
    for sess in esp32_manager.sessions.values():
        if sess.phone_id == phone_id:
            sess.phone_id = None

    await record_security_event(
        "sim_deleted",
        severity="warn",
        actor_user_id=admin.id,
        actor_username=admin.username,
        client_ip=extract_client_ip(request),
        target=phone_id,
        detail=f"Deleted SIM profile '{phone_id}'",
        alert_event="security.admin_action",
    )
    return {"ok": True, "deleted_phone_id": phone_id}


@router.put("/sims/{phone_id}/device")
async def attach_profile_device(
    phone_id: str,
    body: AttachProfileDeviceRequest,
    request: Request,
    _: CurrentUser = Depends(require_admin),
):
    origin = _infer_origin(request, body.server_origin)
    try:
        return await esp32_manager.attach_device_to_profile(
            phone_id=phone_id,
            device_type=body.device_type,
            agent_id=body.agent_id,
            modem_key=body.modem_key,
            esp32_node_id=body.esp32_node_id,
            create_new_node=body.create_new_node,
            board_revision=body.board_revision,
            server_origin=origin,
            remove_empty_placeholder=body.remove_empty_placeholder,
            imsi=body.imsi,
            keep_esp32_node=body.keep_esp32_node,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except FileExistsError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/sims/{phone_id}/rename")
async def rename_phone_profile(
    phone_id: str,
    body: RenamePhoneProfileRequest,
    _: CurrentUser = Depends(require_admin),
):
    try:
        return await esp32_manager.rename_phone_profile(phone_id, body.new_phone_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except FileExistsError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/sims/{phone_id}/service/{action}")
async def sim_service_action(
    phone_id: str,
    action: str,
    _: CurrentUser = Depends(require_admin),
):
    allowed = {"install", "uninstall", "start", "stop", "restart", "enable", "disable"}
    if action not in allowed:
        raise HTTPException(status_code=400, detail=f"Invalid service action '{action}'")

    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT * FROM sim WHERE phone_id = %s", (phone_id,))
            sim_row = await cur.fetchone()
            if not sim_row:
                raise HTTPException(status_code=404, detail="SIM not found")

    imsi = sim_row.get("imsi")
    device_path = str(sim_row.get("device_path") or "").strip()

    svc_status = await control_sim_service(phone_id, imsi, device_path, action)

    async with get_conn() as conn:
        async with conn.cursor() as cur:
            if action in ("install", "enable", "start"):
                await cur.execute(
                    "UPDATE sim SET active = true, updated_at = now() WHERE phone_id = %s",
                    (phone_id,),
                )
                await conn.commit()
            elif action in ("uninstall", "disable"):
                await cur.execute(
                    "UPDATE sim SET active = false, updated_at = now() WHERE phone_id = %s",
                    (phone_id,),
                )
                await conn.commit()

    return svc_status


@router.get("/logs")
async def read_logs(
    source: str = Query("all"),
    lines: int = Query(150, ge=20, le=500),
    _: CurrentUser = Depends(require_admin),
):
    try:
        return await get_system_logs(source=source, lines=lines)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/security-audit")
async def read_security_audit(
    limit: int = Query(100, ge=1, le=500),
    _: CurrentUser = Depends(require_admin),
):
    return {"items": await list_security_events(limit=limit)}

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.auth import CurrentUser, hash_password, require_admin, revoke_other_sessions
from app.db import get_conn
from app.services.audit_service import extract_client_ip, record_security_event
from app.services.totp_service import clear_totp_replay_guard

router = APIRouter(prefix="/api/users", tags=["users"])


class UserCreateRequest(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=10, max_length=128)
    role: str = Field(default="user", pattern="^(admin|user)$")
    allowed_sims: list[str] = Field(default_factory=list)


class UserUpdateRequest(BaseModel):
    password: str | None = Field(default=None, min_length=10, max_length=128)
    role: str | None = Field(default=None, pattern="^(admin|user)$")
    is_active: bool | None = None
    allowed_sims: list[str] | None = None


@router.get("")
async def list_users(_: CurrentUser = Depends(require_admin)):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT
                    u.id,
                    u.username,
                    u.role,
                    u.is_active,
                    COALESCE(u.totp_enabled, false) AS totp_enabled,
                    u.created_at,
                    COALESCE(
                        array_agg(us.phone_id ORDER BY us.phone_id) FILTER (WHERE us.phone_id IS NOT NULL),
                        '{}'::varchar[]
                    ) AS allowed_sims
                FROM app_user u
                LEFT JOIN user_sim us ON us.user_id = u.id
                GROUP BY u.id
                ORDER BY u.id
                """
            )
            return await cur.fetchall()


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_user(
    body: UserCreateRequest,
    request: Request,
    admin: CurrentUser = Depends(require_admin),
):
    username = body.username.strip()
    pw_hash = hash_password(body.password)
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT 1 FROM app_user WHERE username = %s", (username,))
            if await cur.fetchone():
                raise HTTPException(status_code=400, detail="Username already exists")

            await cur.execute(
                """
                INSERT INTO app_user (username, password_hash, role, is_active)
                VALUES (%s, %s, %s, true)
                RETURNING id, username, role, is_active, created_at
                """,
                (username, pw_hash, body.role),
            )
            user_row = await cur.fetchone()
            for phone_id in body.allowed_sims:
                await cur.execute(
                    "INSERT INTO user_sim (user_id, phone_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                    (user_row["id"], phone_id),
                )
            await conn.commit()

    await record_security_event(
        "user_created",
        severity="info",
        actor_user_id=admin.id,
        actor_username=admin.username,
        client_ip=extract_client_ip(request),
        target=username,
        detail=f"Created user '{username}' (role={body.role})",
        alert_event="security.admin_action",
    )
    return {**user_row, "totp_enabled": False, "allowed_sims": body.allowed_sims}


@router.patch("/{user_id}")
async def update_user(
    user_id: int,
    body: UserUpdateRequest,
    request: Request,
    admin: CurrentUser = Depends(require_admin),
):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT id, username, role, is_active FROM app_user WHERE id = %s", (user_id,))
            target = await cur.fetchone()
            if not target:
                raise HTTPException(status_code=404, detail="User not found")

            if user_id == admin.id and body.is_active is False:
                raise HTTPException(status_code=400, detail="Cannot deactivate your own account")
            if user_id == admin.id and body.role == "user":
                raise HTTPException(status_code=400, detail="Cannot remove your own admin role")

            if body.password is not None:
                await cur.execute(
                    "UPDATE app_user SET password_hash = %s WHERE id = %s",
                    (hash_password(body.password), user_id),
                )
            if body.role is not None:
                await cur.execute("UPDATE app_user SET role = %s WHERE id = %s", (body.role, user_id))
            if body.is_active is not None:
                await cur.execute("UPDATE app_user SET is_active = %s WHERE id = %s", (body.is_active, user_id))
            if body.allowed_sims is not None:
                await cur.execute("DELETE FROM user_sim WHERE user_id = %s", (user_id,))
                for phone_id in body.allowed_sims:
                    await cur.execute(
                        "INSERT INTO user_sim (user_id, phone_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                        (user_id, phone_id),
                    )
            await conn.commit()

    if body.password is not None or body.is_active is False:
        await revoke_other_sessions(user_id, keep_raw_token=None)

    await record_security_event(
        "user_updated",
        severity="warn" if (body.password is not None or body.role is not None or body.is_active is False) else "info",
        actor_user_id=admin.id,
        actor_username=admin.username,
        client_ip=extract_client_ip(request),
        target=str(target.get("username") or user_id),
        detail=f"Updated user '{target.get('username') or user_id}'",
        alert_event="security.admin_action" if (body.password is not None or body.role is not None) else None,
    )
    return {"ok": True}


@router.post("/{user_id}/reset-mfa")
async def admin_reset_user_mfa(
    user_id: int,
    request: Request,
    admin: CurrentUser = Depends(require_admin),
):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT id, username FROM app_user WHERE id = %s", (user_id,))
            target = await cur.fetchone()
            if not target:
                raise HTTPException(status_code=404, detail="User not found")
            await cur.execute(
                """
                UPDATE app_user
                SET totp_enabled = false,
                    totp_secret_enc = '',
                    totp_pending_secret_enc = '',
                    totp_backup_hashes = '[]'::jsonb
                WHERE id = %s
                """,
                (user_id,),
            )
            await conn.commit()
    clear_totp_replay_guard(user_id)
    await revoke_other_sessions(user_id, keep_raw_token=None)
    await record_security_event(
        "mfa_admin_reset",
        severity="warn",
        actor_user_id=admin.id,
        actor_username=admin.username,
        client_ip=extract_client_ip(request),
        target=str(target["username"]),
        detail=f"Admin reset 2FA and revoked sessions for '{target['username']}'",
        alert_event="security.mfa_changed",
    )
    return {"ok": True, "username": target["username"]}


@router.delete("/{user_id}")
async def delete_user(
    user_id: int,
    request: Request,
    admin: CurrentUser = Depends(require_admin),
):
    if user_id == admin.id:
        raise HTTPException(status_code=400, detail="Cannot delete your own account")
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("DELETE FROM app_user WHERE id = %s RETURNING username", (user_id,))
            deleted = await cur.fetchone()
            await conn.commit()
    await record_security_event(
        "user_deleted",
        severity="warn",
        actor_user_id=admin.id,
        actor_username=admin.username,
        client_ip=extract_client_ip(request),
        target=str((deleted or {}).get("username") or user_id),
        detail=f"Deleted user '{(deleted or {}).get('username') or user_id}'",
        alert_event="security.admin_action",
    )
    return {"ok": True}

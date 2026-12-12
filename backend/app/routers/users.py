from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.auth import CurrentUser, hash_password, require_admin
from app.db import get_conn

router = APIRouter(prefix="/api/users", tags=["users"])


class UserCreateRequest(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=6)
    role: str = Field(default="user", pattern="^(admin|user)$")
    allowed_sims: list[str] = Field(default_factory=list)


class UserUpdateRequest(BaseModel):
    password: str | None = Field(default=None, min_length=6)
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
async def create_user(body: UserCreateRequest, _: CurrentUser = Depends(require_admin)):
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
    return {**user_row, "allowed_sims": body.allowed_sims}


@router.patch("/{user_id}")
async def update_user(
    user_id: int,
    body: UserUpdateRequest,
    admin: CurrentUser = Depends(require_admin),
):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT id, role, is_active FROM app_user WHERE id = %s", (user_id,))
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
    return {"ok": True}


@router.delete("/{user_id}")
async def delete_user(user_id: int, admin: CurrentUser = Depends(require_admin)):
    if user_id == admin.id:
        raise HTTPException(status_code=400, detail="Cannot delete your own account")
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("DELETE FROM app_user WHERE id = %s", (user_id,))
            await conn.commit()
    return {"ok": True}

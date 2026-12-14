from fastapi import APIRouter, Cookie, Depends, HTTPException, Response, status
from pydantic import BaseModel, Field

from app.auth import (
    CurrentUser,
    create_session,
    delete_session,
    get_current_user,
    hash_password,
    verify_password,
    verify_password_and_rehash,
)
from app.config import settings
from app.db import get_conn

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=6)


@router.post("/login")
async def login(body: LoginRequest, response: Response):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                "SELECT id, username, password_hash, role, is_active FROM app_user WHERE username = %s",
                (body.username.strip(),),
            )
            user_row = await cur.fetchone()

    if not user_row or not user_row["is_active"]:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")

    ok, upgraded_hash = verify_password_and_rehash(user_row["password_hash"], body.password)
    if not ok:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")

    if upgraded_hash:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "UPDATE app_user SET password_hash = %s WHERE id = %s",
                    (upgraded_hash, user_row["id"]),
                )
                await conn.commit()

    token, expires = await create_session(user_row["id"])
    max_age = settings.session_ttl_hours * 3600
    response.set_cookie(
        key=settings.session_cookie_name,
        value=token,
        max_age=max_age,
        httponly=True,
        samesite="lax",
        path="/",
    )
    return {
        "id": user_row["id"],
        "username": user_row["username"],
        "role": user_row["role"],
    }


@router.post("/logout")
async def logout(
    response: Response,
    sms_session: str | None = Cookie(default=None, alias=settings.session_cookie_name),
):
    await delete_session(sms_session)
    response.delete_cookie(key=settings.session_cookie_name, path="/")
    return {"ok": True}


@router.get("/me")
async def me(user: CurrentUser = Depends(get_current_user)):
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "allowed_sims": user.allowed_sims,
    }


@router.post("/password")
async def change_password(body: PasswordChangeRequest, user: CurrentUser = Depends(get_current_user)):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT password_hash FROM app_user WHERE id = %s", (user.id,))
            row = await cur.fetchone()
            if not row or not verify_password(row["password_hash"], body.current_password):
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect")
            new_hash = hash_password(body.new_password)
            await cur.execute("UPDATE app_user SET password_hash = %s WHERE id = %s", (new_hash, user.id))
            await conn.commit()
    return {"ok": True}

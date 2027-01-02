import json

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from app.auth import (
    CurrentUser,
    check_login_lockout,
    clear_login_failures,
    create_session,
    delete_session,
    get_current_user,
    hash_password,
    record_login_failure,
    revoke_other_sessions,
    verify_dummy_password,
    verify_password,
    verify_password_and_rehash,
)
from app.config import settings
from app.csrf import generate_csrf_token
from app.db import get_conn
from app.services.audit_service import extract_client_ip, record_security_event
from app.services.sms_crypto import decrypt_sms_text, encrypt_sms_text
from app.services.totp_service import (
    TOTP_ISSUER,
    build_otpauth_uri,
    clear_totp_replay_guard,
    consume_backup_code,
    generate_backup_codes,
    generate_totp_secret,
    verify_totp_code,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _cookie_secure(request: Request) -> bool:
    if settings.session_cookie_secure is not None:
        return settings.session_cookie_secure
    forwarded_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    if forwarded_proto:
        return forwarded_proto == "https"
    scheme = (request.url.scheme or str(request.scope.get("scheme") or "")).lower()
    return scheme == "https"


def _set_csrf_cookie(response: Response, request: Request, max_age: int) -> str:
    csrf_token = generate_csrf_token()
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=csrf_token,
        max_age=max_age,
        httponly=False,
        secure=_cookie_secure(request),
        samesite=settings.session_cookie_samesite,
        path="/",
    )
    return csrf_token


class LoginRequest(BaseModel):
    username: str
    password: str
    totp_code: str | None = Field(default=None, max_length=32)


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=10, max_length=128)


class MfaEnableRequest(BaseModel):
    code: str = Field(min_length=6, max_length=16)


class MfaDisableRequest(BaseModel):
    current_password: str
    code: str = Field(min_length=6, max_length=32)


@router.post("/login")
async def login(body: LoginRequest, request: Request, response: Response):
    username = body.username.strip()
    client_ip = extract_client_ip(request)

    lock_remaining = check_login_lockout(username)
    if lock_remaining > 0:
        await record_security_event(
            "login_blocked_lockout",
            severity="warn",
            actor_username=username,
            client_ip=client_ip,
            detail=f"Login blocked due to active brute-force cooldown ({lock_remaining}s remaining)",
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed login attempts. Try again in {lock_remaining}s.",
            headers={"Retry-After": str(lock_remaining)},
        )

    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT id, username, password_hash, role, is_active,
                       COALESCE(totp_enabled, false) AS totp_enabled,
                       COALESCE(totp_secret_enc, '') AS totp_secret_enc,
                       COALESCE(totp_backup_hashes, '[]'::jsonb) AS totp_backup_hashes
                FROM app_user
                WHERE username = %s
                """,
                (username,),
            )
            user_row = await cur.fetchone()

    if not user_row or not user_row["is_active"]:
        verify_dummy_password(body.password)
        fails, lock_sec = record_login_failure(username)
        await record_security_event(
            "login_failed",
            severity="warn" if lock_sec else "info",
            actor_username=username,
            client_ip=client_ip,
            detail=f"Invalid username or inactive account (attempt {fails})",
            alert_event="security.login_lockout" if lock_sec else None,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")

    ok, upgraded_hash = verify_password_and_rehash(user_row["password_hash"], body.password)
    if not ok:
        fails, lock_sec = record_login_failure(username)
        await record_security_event(
            "login_failed",
            severity="warn" if lock_sec else "info",
            actor_user_id=user_row["id"],
            actor_username=user_row["username"],
            client_ip=client_ip,
            detail=f"Incorrect password (attempt {fails})" + (f"; locked for {lock_sec}s" if lock_sec else ""),
            alert_event="security.login_lockout" if lock_sec else None,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")

    # Optional TOTP 2FA verification (returns HTTP 200 mfa_required=True without session cookie when code not yet submitted)
    totp_enabled = bool(user_row.get("totp_enabled"))
    if totp_enabled:
        submitted_code = (body.totp_code or "").strip()
        if not submitted_code:
            return {
                "mfa_required": True,
                "username": user_row["username"],
            }
        raw_secret_enc = str(user_row.get("totp_secret_enc") or "")
        secret = decrypt_sms_text(raw_secret_enc, table="app_user_totp") if raw_secret_enc else ""
        mfa_ok = verify_totp_code(secret, submitted_code, user_id=int(user_row["id"]))
        used_backup = False
        remaining_backups: list[str] | None = None
        if not mfa_ok:
            stored_backups = user_row.get("totp_backup_hashes") or []
            if isinstance(stored_backups, str):
                try:
                    stored_backups = json.loads(stored_backups)
                except Exception:
                    stored_backups = []
            used_backup, remaining_backups = consume_backup_code(list(stored_backups), submitted_code)
            mfa_ok = used_backup
        if not mfa_ok:
            fails, lock_sec = record_login_failure(username)
            await record_security_event(
                "login_mfa_failed",
                severity="warn",
                actor_user_id=user_row["id"],
                actor_username=user_row["username"],
                client_ip=client_ip,
                detail=f"Invalid 2FA TOTP/backup code (attempt {fails})",
                alert_event="security.login_lockout" if lock_sec else None,
            )
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid 2FA verification code")
        if used_backup and remaining_backups is not None:
            async with get_conn() as conn:
                async with conn.cursor() as cur:
                    await cur.execute(
                        "UPDATE app_user SET totp_backup_hashes = %s::jsonb WHERE id = %s",
                        (json.dumps(remaining_backups), user_row["id"]),
                    )
                    await conn.commit()
            await record_security_event(
                "mfa_backup_code_used",
                severity="warn",
                actor_user_id=user_row["id"],
                actor_username=user_row["username"],
                client_ip=client_ip,
                detail=f"Single-use MFA backup code consumed ({len(remaining_backups)} remaining)",
                alert_event="security.mfa_changed",
            )

    clear_login_failures(username)

    if upgraded_hash:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "UPDATE app_user SET password_hash = %s WHERE id = %s",
                    (upgraded_hash, user_row["id"]),
                )
                await conn.commit()

    token, _expires = await create_session(user_row["id"])
    max_age = settings.session_ttl_hours * 3600
    is_secure = _cookie_secure(request)
    response.set_cookie(
        key=settings.session_cookie_name,
        value=token,
        max_age=max_age,
        httponly=True,
        secure=is_secure,
        samesite=settings.session_cookie_samesite,
        path="/",
    )
    _set_csrf_cookie(response, request, max_age=max_age)
    await record_security_event(
        "login_success",
        severity="info",
        actor_user_id=user_row["id"],
        actor_username=user_row["username"],
        client_ip=client_ip,
        detail="Authenticated via password" + (" + TOTP 2FA" if totp_enabled else ""),
    )
    return {
        "id": user_row["id"],
        "username": user_row["username"],
        "role": user_row["role"],
        "totp_enabled": totp_enabled,
    }


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    sms_session: str | None = Cookie(default=None, alias=settings.session_cookie_name),
):
    await delete_session(sms_session)
    is_secure = _cookie_secure(request)
    response.delete_cookie(
        key=settings.session_cookie_name,
        path="/",
        httponly=True,
        secure=is_secure,
        samesite=settings.session_cookie_samesite,
    )
    response.delete_cookie(
        key=settings.csrf_cookie_name,
        path="/",
        httponly=False,
        secure=is_secure,
        samesite=settings.session_cookie_samesite,
    )
    return {"ok": True}


@router.get("/me")
async def me(request: Request, response: Response, user: CurrentUser = Depends(get_current_user)):
    if not (request.cookies.get(settings.csrf_cookie_name) or "").strip():
        _set_csrf_cookie(response, request, max_age=settings.session_ttl_hours * 3600)
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "allowed_sims": user.allowed_sims,
        "totp_enabled": user.totp_enabled,
    }


@router.post("/password")
async def change_password(
    body: PasswordChangeRequest,
    request: Request,
    user: CurrentUser = Depends(get_current_user),
    sms_session: str | None = Cookie(default=None, alias=settings.session_cookie_name),
):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT password_hash FROM app_user WHERE id = %s", (user.id,))
            row = await cur.fetchone()
            if not row or not verify_password(row["password_hash"], body.current_password):
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect")
            new_hash = hash_password(body.new_password)
            await cur.execute("UPDATE app_user SET password_hash = %s WHERE id = %s", (new_hash, user.id))
            await conn.commit()

    revoked = await revoke_other_sessions(user.id, keep_raw_token=sms_session)
    await record_security_event(
        "password_changed",
        severity="warn",
        actor_user_id=user.id,
        actor_username=user.username,
        client_ip=extract_client_ip(request),
        detail=f"Password updated; revoked {revoked} other session(s)",
        alert_event="security.password_changed",
    )
    return {"ok": True, "revoked_sessions": revoked}


@router.get("/mfa/status")
async def mfa_status(user: CurrentUser = Depends(get_current_user)):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT COALESCE(totp_enabled, false) AS totp_enabled,
                       COALESCE(totp_backup_hashes, '[]'::jsonb) AS totp_backup_hashes
                FROM app_user WHERE id = %s
                """,
                (user.id,),
            )
            row = await cur.fetchone()
    backups = (row.get("totp_backup_hashes") if row else None) or []
    if isinstance(backups, str):
        try:
            backups = json.loads(backups)
        except Exception:
            backups = []
    return {
        "enabled": bool(row and row.get("totp_enabled")),
        "backup_codes_remaining": len(backups) if isinstance(backups, list) else 0,
    }


@router.post("/mfa/setup")
async def mfa_setup(user: CurrentUser = Depends(get_current_user)):
    secret = generate_totp_secret()
    enc_secret = encrypt_sms_text(secret, table="app_user_totp")
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                "UPDATE app_user SET totp_pending_secret_enc = %s WHERE id = %s",
                (enc_secret, user.id),
            )
            await conn.commit()
    return {
        "secret": secret,
        "otpauth_uri": build_otpauth_uri(secret, user.username, issuer=TOTP_ISSUER),
        "issuer": TOTP_ISSUER,
        "account": user.username,
    }


@router.post("/mfa/enable")
async def mfa_enable(
    body: MfaEnableRequest,
    request: Request,
    user: CurrentUser = Depends(get_current_user),
    sms_session: str | None = Cookie(default=None, alias=settings.session_cookie_name),
):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                "SELECT COALESCE(totp_pending_secret_enc, '') AS pending FROM app_user WHERE id = %s",
                (user.id,),
            )
            row = await cur.fetchone()
            pending_enc = str((row or {}).get("pending") or "")
            if not pending_enc:
                raise HTTPException(status_code=400, detail="No pending 2FA setup found. Start setup first.")
            secret = decrypt_sms_text(pending_enc, table="app_user_totp")
            if not verify_totp_code(secret, body.code, user_id=user.id):
                raise HTTPException(status_code=400, detail="Invalid 6-digit authenticator code")
            plain_backups, backup_hashes = generate_backup_codes()
            await cur.execute(
                """
                UPDATE app_user
                SET totp_secret_enc = %s,
                    totp_pending_secret_enc = '',
                    totp_enabled = true,
                    totp_backup_hashes = %s::jsonb
                WHERE id = %s
                """,
                (pending_enc, json.dumps(backup_hashes), user.id),
            )
            await conn.commit()

    revoked = await revoke_other_sessions(user.id, keep_raw_token=sms_session)
    await record_security_event(
        "mfa_enabled",
        severity="warn",
        actor_user_id=user.id,
        actor_username=user.username,
        client_ip=extract_client_ip(request),
        detail=f"TOTP 2FA enabled; revoked {revoked} other session(s)",
        alert_event="security.mfa_changed",
    )
    return {"ok": True, "enabled": True, "backup_codes": plain_backups, "revoked_sessions": revoked}


@router.post("/mfa/disable")
async def mfa_disable(
    body: MfaDisableRequest,
    request: Request,
    user: CurrentUser = Depends(get_current_user),
):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT password_hash,
                       COALESCE(totp_enabled, false) AS totp_enabled,
                       COALESCE(totp_secret_enc, '') AS totp_secret_enc,
                       COALESCE(totp_backup_hashes, '[]'::jsonb) AS totp_backup_hashes
                FROM app_user WHERE id = %s
                """,
                (user.id,),
            )
            row = await cur.fetchone()
            if not row or not verify_password(row["password_hash"], body.current_password):
                raise HTTPException(status_code=400, detail="Current password is incorrect")
            if not row.get("totp_enabled"):
                return {"ok": True, "enabled": False}
            secret = decrypt_sms_text(str(row.get("totp_secret_enc") or ""), table="app_user_totp")
            code_ok = verify_totp_code(secret, body.code, user_id=user.id)
            if not code_ok:
                stored_backups = row.get("totp_backup_hashes") or []
                if isinstance(stored_backups, str):
                    try:
                        stored_backups = json.loads(stored_backups)
                    except Exception:
                        stored_backups = []
                code_ok, _ = consume_backup_code(list(stored_backups), body.code)
            if not code_ok:
                raise HTTPException(status_code=400, detail="Invalid 2FA or backup code")
            await cur.execute(
                """
                UPDATE app_user
                SET totp_enabled = false,
                    totp_secret_enc = '',
                    totp_pending_secret_enc = '',
                    totp_backup_hashes = '[]'::jsonb
                WHERE id = %s
                """,
                (user.id,),
            )
            await conn.commit()

    clear_totp_replay_guard(user.id)
    await record_security_event(
        "mfa_disabled",
        severity="warn",
        actor_user_id=user.id,
        actor_username=user.username,
        client_ip=extract_client_ip(request),
        detail="TOTP 2FA disabled by account owner",
        alert_event="security.mfa_changed",
    )
    return {"ok": True, "enabled": False}

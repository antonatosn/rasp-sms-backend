from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import secrets

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Cookie, Depends, HTTPException, status

from app.config import settings
from app.db import get_conn

# Explicit OWASP Argon2id parameters (64 MiB memory, 3 iterations, 4 lanes)
ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


@dataclass
class CurrentUser:
    id: int
    username: str
    role: str
    allowed_sims: list[str]

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    def can_access_sim(self, phone_id: str) -> bool:
        return self.is_admin or phone_id in self.allowed_sims


def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return ph.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def verify_password_and_rehash(password_hash: str, password: str) -> tuple[bool, str | None]:
    """Verify password with Argon2id and return an upgraded hash when parameters have tightened."""
    if not verify_password(password_hash, password):
        return False, None
    try:
        if ph.check_needs_rehash(password_hash):
            return True, ph.hash(password)
    except Exception:
        pass
    return True, None


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


async def ensure_initial_admin() -> None:
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT id FROM app_user WHERE username = %s", (settings.initial_admin_user,))
            row = await cur.fetchone()
            if not row:
                pw_hash = hash_password(settings.initial_admin_password)
                await cur.execute(
                    "INSERT INTO app_user (username, password_hash, role, is_active) VALUES (%s, %s, 'admin', true)",
                    (settings.initial_admin_user, pw_hash),
                )
                await conn.commit()


async def create_session(user_id: int) -> tuple[str, datetime]:
    raw_token = secrets.token_urlsafe(32)
    token_h = hash_token(raw_token)
    expires = datetime.now(timezone.utc) + timedelta(hours=settings.session_ttl_hours)
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                "INSERT INTO app_session (token_hash, user_id, expires_at) VALUES (%s, %s, %s)",
                (token_h, user_id, expires),
            )
            await conn.commit()
    return raw_token, expires


async def delete_session(raw_token: str | None) -> None:
    if not raw_token:
        return
    token_h = hash_token(raw_token)
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("DELETE FROM app_session WHERE token_hash = %s", (token_h,))
            await conn.commit()


async def get_current_user(
    sms_session: str | None = Cookie(default=None, alias=settings.session_cookie_name),
) -> CurrentUser:
    if not sms_session:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    token_h = hash_token(sms_session)
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT u.id, u.username, u.role, u.is_active
                FROM app_session s
                JOIN app_user u ON u.id = s.user_id
                WHERE s.token_hash = %s AND s.expires_at > now()
                """,
                (token_h,),
            )
            user_row = await cur.fetchone()
            if not user_row or not user_row["is_active"]:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or inactive")

            if user_row["role"] == "admin":
                await cur.execute("SELECT phone_id FROM sim ORDER BY active DESC, phone_id")
                sim_rows = await cur.fetchall()
            else:
                await cur.execute(
                    "SELECT phone_id FROM user_sim WHERE user_id = %s ORDER BY phone_id",
                    (user_row["id"],),
                )
                sim_rows = await cur.fetchall()

    return CurrentUser(
        id=user_row["id"],
        username=user_row["username"],
        role=user_row["role"],
        allowed_sims=[r["phone_id"] for r in sim_rows],
    )


async def require_admin(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
    if not user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access required")
    return user

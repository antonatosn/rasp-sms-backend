from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import secrets
import time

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

# Pre-computed dummy hash for constant-time rejection of non-existent usernames
_DUMMY_ARGON2_HASH: str = ph.hash("raspsms-timing-equalization-dummy-value")

# Per-username sliding-window brute-force lockout state:
# username_lower -> (fail_count, window_start_mono, locked_until_mono)
_LOGIN_WINDOW_SEC = 900.0
_LOGIN_MAX_FAILS = 5
_LOCKOUT_STEPS_SEC: tuple[float, ...] = (60.0, 180.0, 600.0, 900.0)
_login_failures: dict[str, tuple[int, float, float]] = {}


@dataclass
class CurrentUser:
    id: int
    username: str
    role: str
    allowed_sims: list[str]
    totp_enabled: bool = False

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


def verify_dummy_password(password: str) -> None:
    """Equalize login response latency when a submitted username does not exist."""
    try:
        ph.verify(_DUMMY_ARGON2_HASH, password)
    except Exception:
        pass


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


def check_login_lockout(username: str) -> int:
    """Return remaining lockout seconds for `username` (0 if not locked)."""
    key = (username or "").strip().lower()
    if not key:
        return 0
    rec = _login_failures.get(key)
    if not rec:
        return 0
    _count, win_start, locked_until = rec
    now = time.monotonic()
    if locked_until > now:
        return int(locked_until - now) + 1
    if (now - win_start) > _LOGIN_WINDOW_SEC:
        _login_failures.pop(key, None)
    return 0


def record_login_failure(username: str) -> tuple[int, int]:
    """Record a failed login attempt. Returns (fail_count, lockout_seconds_triggered)."""
    key = (username or "").strip().lower()
    if not key:
        return 0, 0
    now = time.monotonic()
    count, win_start, _locked_until = _login_failures.get(key, (0, now, 0.0))
    if (now - win_start) > _LOGIN_WINDOW_SEC:
        count = 0
        win_start = now
    count += 1
    lock_sec = 0.0
    if count >= _LOGIN_MAX_FAILS:
        step_idx = min(count - _LOGIN_MAX_FAILS, len(_LOCKOUT_STEPS_SEC) - 1)
        lock_sec = _LOCKOUT_STEPS_SEC[step_idx]
    _login_failures[key] = (count, win_start, (now + lock_sec) if lock_sec > 0 else 0.0)
    return count, int(lock_sec)


def clear_login_failures(username: str) -> None:
    key = (username or "").strip().lower()
    if key:
        _login_failures.pop(key, None)


def reset_login_lockouts() -> None:
    _login_failures.clear()


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


async def ensure_auth_security_tables() -> None:
    """Ensure MFA/TOTP columns exist on `app_user` and prune stale expired sessions."""
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                ALTER TABLE app_user
                    ADD COLUMN IF NOT EXISTS totp_secret_enc text NOT NULL DEFAULT '',
                    ADD COLUMN IF NOT EXISTS totp_enabled boolean NOT NULL DEFAULT false,
                    ADD COLUMN IF NOT EXISTS totp_pending_secret_enc text NOT NULL DEFAULT '',
                    ADD COLUMN IF NOT EXISTS totp_backup_hashes jsonb NOT NULL DEFAULT '[]'::jsonb;
                DELETE FROM app_session WHERE expires_at <= now();
                """
            )
            await conn.commit()


async def ensure_initial_admin() -> None:
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT id FROM app_user WHERE username = %s", (settings.initial_admin_user,))
            row = await cur.fetchone()
            if row:
                return
            await cur.execute("SELECT id FROM app_user WHERE role = 'admin' AND is_active = true LIMIT 1")
            if await cur.fetchone():
                return
            raw_pw = (settings.initial_admin_password or "").strip()
            if not raw_pw:
                raise RuntimeError(
                    "INITIAL_ADMIN_PASSWORD must be configured in the environment to bootstrap the initial admin account."
                )
            pw_hash = hash_password(raw_pw)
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
            await cur.execute("DELETE FROM app_session WHERE expires_at <= now()")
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


async def session_is_valid(raw_token: str | None) -> bool:
    """Check a session again for long-lived connections such as /api/events."""
    if not raw_token:
        return False
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT 1 FROM app_session s JOIN app_user u ON u.id = s.user_id
                WHERE s.token_hash = %s AND s.expires_at > now() AND u.is_active
                """,
                (hash_token(raw_token),),
            )
            return await cur.fetchone() is not None


async def revoke_other_sessions(user_id: int, keep_raw_token: str | None = None) -> int:
    """Revoke all active sessions for `user_id`, optionally preserving the current session."""
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            if keep_raw_token:
                await cur.execute(
                    "DELETE FROM app_session WHERE user_id = %s AND token_hash <> %s",
                    (user_id, hash_token(keep_raw_token)),
                )
            else:
                await cur.execute("DELETE FROM app_session WHERE user_id = %s", (user_id,))
            revoked = cur.rowcount or 0
            await cur.execute("DELETE FROM push_subscription WHERE user_id = %s", (user_id,))
            await conn.commit()
    return int(revoked)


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
                SELECT u.id, u.username, u.role, u.is_active, COALESCE(u.totp_enabled, false) AS totp_enabled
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
        totp_enabled=bool(user_row.get("totp_enabled", False)),
    )


async def require_admin(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
    if not user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access required")
    return user

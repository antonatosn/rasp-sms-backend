from contextlib import asynccontextmanager
import logging
import re
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.auth import ensure_auth_security_tables, ensure_initial_admin
from app.config import settings
from app.db import close_db_pool, init_db_pool
from app.routers import agents, auth, esp32, events, messages, notifications, push, sims, system, users
from app.services.agent_manager import agent_manager
from app.services.audit_service import ensure_audit_table
from app.services.esp32_manager import esp32_manager
from app.services.events import hub
from app.services.modem_manager import modem_manager
from app.services.notification_service import notification_service

_SECRET_QS_RE = re.compile(r"([?&](?:token|api_key|key)=)[^&\s\"']+", flags=re.IGNORECASE)


class RedactTokenQueryFilter(logging.Filter):
    """Scrub query-string secrets (e.g. WebSocket ?token=...) from uvicorn & app logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str) and ("token=" in record.msg or "api_key=" in record.msg):
            record.msg = _SECRET_QS_RE.sub(r"\1REDACTED", record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    _SECRET_QS_RE.sub(r"\1REDACTED", a) if isinstance(a, str) else a for a in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: (_SECRET_QS_RE.sub(r"\1REDACTED", v) if isinstance(v, str) else v)
                    for k, v in record.args.items()
                }
        return True


def install_log_redaction_filter() -> None:
    flt = RedactTokenQueryFilter()
    for name in ("", "uvicorn", "uvicorn.error", "uvicorn.access", "uvicorn.asgi"):
        lgr = logging.getLogger(name)
        if not any(isinstance(f, RedactTokenQueryFilter) for f in lgr.filters):
            lgr.addFilter(flt)
        for handler in lgr.handlers:
            if not any(isinstance(f, RedactTokenQueryFilter) for f in handler.filters):
                handler.addFilter(flt)


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [%(name)s]: %(message)s")
install_log_redaction_filter()

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_CSRF_EXEMPT_PREFIXES = (
    "/api/esp32/heartbeat",
    "/api/esp32/events",
    "/api/agents/register",
    "/api/agents/heartbeat",
    "/api/agents/events",
)


def _normalize_origin_host(url_str: str) -> str:
    parsed = urlparse((url_str or "").strip())
    if not parsed.netloc:
        return ""
    return parsed.netloc.lower()


@asynccontextmanager
async def lifespan(_: FastAPI):
    install_log_redaction_filter()
    await init_db_pool()
    await ensure_auth_security_tables()
    await ensure_audit_table()
    await ensure_initial_admin()
    await esp32_manager.ensure_esp32_tables()
    await agent_manager.ensure_agent_tables()
    await notification_service.ensure_notification_tables()
    await notification_service.start()
    await hub.start()
    await modem_manager.start()
    try:
        yield
    finally:
        await modem_manager.stop()
        await hub.stop()
        await notification_service.stop()
        await close_db_pool()


app = FastAPI(
    title="Multi-SIM SMS Gateway Manager",
    version=settings.app_version,
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)


@app.middleware("http")
async def csrf_origin_guard(request: Request, call_next):
    """Defense-in-depth CSRF Origin / Sec-Fetch-Site verification for cookie-authenticated mutations."""
    if (
        request.method in _MUTATING_METHODS
        and settings.session_cookie_name in request.cookies
        and not any(request.url.path.startswith(p) for p in _CSRF_EXEMPT_PREFIXES)
    ):
        sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
        if sec_fetch_site == "cross-site":
            return JSONResponse(status_code=403, content={"detail": "Cross-site state-changing request blocked"})
        origin = (request.headers.get("origin") or "").strip()
        if origin:
            origin_host = _normalize_origin_host(origin)
            allowed_hosts = set()
            req_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").strip().lower()
            if req_host:
                allowed_hosts.add(req_host)
            if settings.public_base_url:
                pub_host = _normalize_origin_host(settings.public_base_url)
                if pub_host:
                    allowed_hosts.add(pub_host)
            if allowed_hosts and origin_host not in allowed_hosts:
                return JSONResponse(status_code=403, content={"detail": "Invalid request Origin header"})
    return await call_next(request)


app.include_router(auth.router)
app.include_router(users.router)
app.include_router(sims.router)
app.include_router(messages.router)
app.include_router(events.router)
app.include_router(system.router)
app.include_router(push.router)
app.include_router(esp32.router)
app.include_router(agents.router)
app.include_router(notifications.router)


@app.get("/api/health")
async def health():
    out = {"status": "ok", "version": settings.app_version}
    if settings.app_git_sha:
        out["git_sha"] = settings.app_git_sha
    return out

from __future__ import annotations

from collections.abc import Iterable
import logging
import secrets
from urllib.parse import urlsplit

from fastapi.responses import JSONResponse
from starlette.datastructures import Headers
from starlette.requests import cookie_parser
from starlette.types import ASGIApp, Receive, Scope, Send

from app.config import settings

logger = logging.getLogger("sms.csrf")

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
DEFAULT_EXEMPT_PREFIXES: tuple[str, ...] = (
    "/api/esp32/heartbeat",
    "/api/esp32/events",
    "/api/agents/register",
    "/api/agents/heartbeat",
    "/api/agents/events",
)


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def normalize_origin(raw: str | None, *, allow_path: bool = False) -> str | None:
    """Normalize an HTTP(S) origin string to ``scheme://host[:port]``.

    Default ports (80 for http, 443 for https) are stripped. Returns ``None``
    for missing, opaque (``null``), or malformed values.
    """
    if not raw:
        return None
    cleaned = raw.strip()
    if not cleaned or cleaned.lower() == "null":
        return None
    if not allow_path:
        cleaned = cleaned.rstrip("/")
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if not allow_path and (parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        return None
    hostname = parsed.hostname
    if not hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    host = f"[{hostname.lower()}]" if ":" in hostname else hostname.lower()
    default_port = 80 if scheme == "http" else 443
    if port is None or port == default_port:
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def expected_request_origin(scope: Scope, headers: Headers) -> str | None:
    forwarded_proto = (headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    scheme = forwarded_proto if forwarded_proto in ("http", "https") else str(scope.get("scheme") or "http").lower()
    forwarded_host = (headers.get("x-forwarded-host") or "").split(",")[0].strip()
    host = forwarded_host or (headers.get("host") or "").strip()
    if not host:
        return None
    return normalize_origin(f"{scheme}://{host}")


class CSRFProtectionMiddleware:
    """Pure ASGI defense-in-depth CSRF protection middleware.

    Layer 1 (Fetch Metadata + Origin/Referer):
    - Safe methods (GET, HEAD, OPTIONS, TRACE) and non-HTTP scopes (WebSocket, lifespan)
      pass straight through without buffering (safe for SSE streams).
    - Machine-to-machine agent/ESP32 endpoints pass through when no browser session
      cookie is present.
    - State-changing browser requests (including ``POST /api/auth/login``) are verified
      via ``Sec-Fetch-Site`` (allowing ``same-origin``/``none``; blocking ``cross-site``
      and sibling-subdomain/scheme-downgrade ``same-site`` requests unless listed in
      trusted origins), with strict scheme+host+port ``Origin`` and ``Referer`` fallbacks
      for plain-HTTP LAN deployments and older browsers. ``Origin: null`` is always blocked.

    Layer 2 (Double-Submit XSRF Cookie/Header):
    - For cookie-authenticated mutations outside ``/api/auth/login``, validates that the
      ``X-XSRF-TOKEN`` header matches the ``XSRF-TOKEN`` cookie in constant time whenever
      the header is provided or when a browser request carries the ``XSRF-TOKEN`` cookie
      (automatically handled by Angular's ``HttpClient``).
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        session_cookie_name: str | None = None,
        csrf_cookie_name: str | None = None,
        csrf_header_name: str | None = None,
        exempt_prefixes: Iterable[str] = DEFAULT_EXEMPT_PREFIXES,
        trusted_origins: Iterable[str] | None = None,
    ) -> None:
        self.app = app
        self.session_cookie_name = session_cookie_name or settings.session_cookie_name
        self.csrf_cookie_name = csrf_cookie_name or settings.csrf_cookie_name
        self.csrf_header_name = (csrf_header_name or settings.csrf_header_name).lower()
        self.exempt_prefixes = tuple(exempt_prefixes)
        self._static_trusted_origins: frozenset[str] | None = (
            frozenset(
                norm
                for origin in trusted_origins
                if (norm := normalize_origin(origin, allow_path=True)) is not None
            )
            if trusted_origins is not None
            else None
        )

    def _trusted_origins(self) -> frozenset[str]:
        if self._static_trusted_origins is not None:
            return self._static_trusted_origins
        return frozenset(
            norm
            for origin in settings.parsed_csrf_trusted_origins()
            if (norm := normalize_origin(origin, allow_path=True)) is not None
        )

    def _validate(self, scope: Scope) -> str | None:
        method = str(scope.get("method") or "GET").upper()
        if method in SAFE_METHODS:
            return None

        headers = Headers(scope=scope)
        cookies = cookie_parser(headers.get("cookie") or "")
        path = str(scope.get("path") or "")
        has_session_cookie = bool(cookies.get(self.session_cookie_name))
        is_exempt_path = any(path.startswith(prefix) for prefix in self.exempt_prefixes)

        if is_exempt_path and not has_session_cookie:
            return None

        sec_fetch_site = (headers.get("sec-fetch-site") or "").strip().lower()
        origin = headers.get("origin")
        referer = headers.get("referer")
        trusted = self._trusted_origins()

        if origin is not None and origin.strip().lower() == "null":
            return "Cross-origin request blocked (null Origin)"

        # Layer 1: Fetch Metadata / Origin / Referer same-origin verification
        if sec_fetch_site:
            if sec_fetch_site not in ("same-origin", "none"):
                norm_origin = normalize_origin(origin)
                if not (norm_origin and norm_origin in trusted):
                    return f"Cross-origin request blocked (Sec-Fetch-Site: {sec_fetch_site})"
        elif origin is not None:
            norm_origin = normalize_origin(origin)
            if norm_origin is None:
                return "Cross-origin request blocked (invalid Origin)"
            if norm_origin not in trusted:
                expected = expected_request_origin(scope, headers)
                if expected is None or norm_origin != expected:
                    return "Cross-origin request blocked (Origin mismatch)"
        elif referer is not None and referer.strip():
            norm_referer = normalize_origin(referer, allow_path=True)
            if norm_referer is None:
                return "Cross-origin request blocked (invalid Referer)"
            if norm_referer not in trusted:
                expected = expected_request_origin(scope, headers)
                if expected is None or norm_referer != expected:
                    return "Cross-origin request blocked (Referer mismatch)"

        # Layer 2: Double-submit XSRF cookie/header verification on cookie-authenticated mutations
        if has_session_cookie and not is_exempt_path and path != "/api/auth/login":
            xsrf_cookie = (cookies.get(self.csrf_cookie_name) or "").strip()
            xsrf_header = (headers.get(self.csrf_header_name) or "").strip()
            is_browser_request = bool(sec_fetch_site or origin is not None or (referer and referer.strip()))
            if xsrf_header:
                if not xsrf_cookie or not secrets.compare_digest(xsrf_header, xsrf_cookie):
                    return "Invalid CSRF token"
            elif xsrf_cookie and is_browser_request:
                return "Missing CSRF token header"

        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        reason = self._validate(scope)
        if reason is not None:
            headers = Headers(scope=scope)
            logger.warning(
                "CSRF blocked %s %s: %s (sec-fetch-site=%r, origin=%r)",
                scope.get("method"),
                scope.get("path"),
                reason,
                headers.get("sec-fetch-site"),
                headers.get("origin"),
            )
            response = JSONResponse({"detail": reason}, status_code=403)
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)

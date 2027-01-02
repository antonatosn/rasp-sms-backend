from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import os
from unittest.mock import AsyncMock, MagicMock, patch

os.environ.setdefault("DISABLE_MODEM_WORKERS", "1")

from fastapi import FastAPI, Request, WebSocket
from fastapi.testclient import TestClient
from starlette.datastructures import Headers

from app.auth import CurrentUser, get_current_user, hash_password
from app.config import Settings, settings
from app.csrf import CSRFProtectionMiddleware, expected_request_origin, generate_csrf_token, normalize_origin
from app.main import app as main_app
from app.routers import auth as auth_router_mod
from app.routers.auth import _cookie_secure


def _build_test_app(trusted_origins: tuple[str, ...] | None = ()) -> FastAPI:
    test_app = FastAPI()
    test_app.add_middleware(CSRFProtectionMiddleware, trusted_origins=trusted_origins)

    @test_app.get("/api/ping")
    async def ping():
        return {"ok": True}

    @test_app.post("/api/action")
    async def post_action():
        return {"ok": True}

    @test_app.put("/api/action")
    async def put_action():
        return {"ok": True}

    @test_app.patch("/api/action")
    async def patch_action():
        return {"ok": True}

    @test_app.delete("/api/action")
    async def delete_action():
        return {"ok": True}

    @test_app.post("/api/auth/login")
    async def fake_login():
        return {"ok": True}

    @test_app.post("/api/esp32/heartbeat")
    async def fake_esp32_hb():
        return {"ok": True}

    @test_app.websocket("/api/ws")
    async def ws_echo(ws: WebSocket):
        await ws.accept()
        await ws.send_json({"ok": True})
        await ws.close()

    return test_app


def test_normalize_origin_and_expected_origin_helpers():
    assert len(generate_csrf_token()) >= 32
    assert normalize_origin("https://SMS.Example.com:443/") == "https://sms.example.com"
    assert normalize_origin("http://192.168.1.50:80") == "http://192.168.1.50"
    assert normalize_origin("http://192.168.1.50:8080") == "http://192.168.1.50:8080"
    assert normalize_origin("http://[::1]:8000") == "http://[::1]:8000"
    assert normalize_origin("https://sms.example.com/threads/1?q=1", allow_path=True) == "https://sms.example.com"

    # Rejected / malformed values
    assert normalize_origin(None) is None
    assert normalize_origin("") is None
    assert normalize_origin("   ") is None
    assert normalize_origin("null") is None
    assert normalize_origin("NULL") is None
    assert normalize_origin("ftp://sms.example.com") is None
    assert normalize_origin("javascript:alert(1)") is None
    assert normalize_origin("https://user:pass@sms.example.com") is None
    assert normalize_origin("https://sms.example.com/path") is None
    assert normalize_origin("https://sms.example.com?a=1") is None
    assert normalize_origin("https://sms.example.com:99999") is None
    assert normalize_origin("https://") is None

    scope_http = {"type": "http", "scheme": "http"}
    assert (
        expected_request_origin(
            scope_http,
            Headers({"host": "sms.example.com", "x-forwarded-proto": "https"}),
        )
        == "https://sms.example.com"
    )
    assert (
        expected_request_origin(
            scope_http,
            Headers({"host": "127.0.0.1:8000", "x-forwarded-host": "sms.example.com:8443", "x-forwarded-proto": "https"}),
        )
        == "https://sms.example.com:8443"
    )
    assert expected_request_origin(scope_http, Headers({})) is None


def test_settings_parsed_csrf_trusted_origins():
    s = Settings(
        public_base_url="https://sms.example.com/",
        csrf_trusted_origins=" https://ui.example.com , , http://localhost:4200 ",
    )
    assert s.parsed_csrf_trusted_origins() == (
        "https://sms.example.com/",
        "https://ui.example.com",
        "http://localhost:4200",
    )
    assert Settings(public_base_url="", csrf_trusted_origins="").parsed_csrf_trusted_origins() == ()


def test_csrf_safe_methods_exempt_paths_and_non_browser_clients_pass():
    client = TestClient(_build_test_app())

    for method in ("GET", "HEAD", "OPTIONS"):
        r = client.request(
            method,
            "/api/ping",
            headers={"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.com"},
        )
        assert r.status_code in (200, 405)

    # Non-browser clients (no Sec-Fetch-Site, Origin, or Referer) pass
    assert client.post("/api/action").status_code == 200
    assert client.put("/api/action").status_code == 200
    assert client.patch("/api/action").status_code == 200
    assert client.delete("/api/action").status_code == 200

    # Machine-to-machine exempt endpoint without session cookie passes even with extra headers
    assert (
        client.post(
            "/api/esp32/heartbeat",
            headers={"Origin": "https://device.local"},
        ).status_code
        == 200
    )

    # WebSocket scope passes straight through
    with client.websocket_connect("/api/ws") as ws:
        assert ws.receive_json() == {"ok": True}


def test_csrf_blocks_cross_site_same_site_and_null_origin():
    client = TestClient(_build_test_app())

    for method in ("POST", "PUT", "PATCH", "DELETE"):
        r = client.request(
            method,
            "/api/action",
            headers={"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.com"},
        )
        assert r.status_code == 403
        assert "Sec-Fetch-Site" in r.json()["detail"]

    # Sibling subdomain / scheme downgrade (`same-site`) is blocked
    r_sub = client.post(
        "/api/action",
        headers={"Sec-Fetch-Site": "same-site", "Origin": "https://blog.example.com"},
    )
    assert r_sub.status_code == 403
    assert "same-site" in r_sub.json()["detail"]

    # Login CSRF (no session cookie yet) is also blocked
    r_login_csrf = client.post(
        "/api/auth/login",
        headers={"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.com"},
    )
    assert r_login_csrf.status_code == 403

    # `same-origin` and `none` pass Layer 1
    assert (
        client.post(
            "/api/action",
            headers={"Sec-Fetch-Site": "same-origin", "Origin": "http://testserver"},
        ).status_code
        == 200
    )
    assert client.post("/api/action", headers={"Sec-Fetch-Site": "none"}).status_code == 200

    # `Origin: null` (sandboxed iframe / data:) is always blocked
    r_null = client.post(
        "/api/action",
        headers={"Sec-Fetch-Site": "same-origin", "Origin": "null"},
    )
    assert r_null.status_code == 403
    assert "null Origin" in r_null.json()["detail"]


def test_csrf_origin_and_referer_fallbacks_when_sec_fetch_site_absent():
    client = TestClient(_build_test_app())

    # Exact scheme + host match passes
    assert (
        client.post(
            "/api/action",
            headers={
                "Host": "sms.example.com",
                "X-Forwarded-Proto": "https",
                "Origin": "https://sms.example.com",
            },
        ).status_code
        == 200
    )

    # Scheme mismatch (http -> https) is blocked
    r_scheme = client.post(
        "/api/action",
        headers={
            "Host": "sms.example.com",
            "X-Forwarded-Proto": "https",
            "Origin": "http://sms.example.com",
        },
    )
    assert r_scheme.status_code == 403
    assert "Origin mismatch" in r_scheme.json()["detail"]

    # Cross-origin Origin blocked
    assert (
        client.post(
            "/api/action",
            headers={"Host": "192.168.1.50", "Origin": "https://evil.com"},
        ).status_code
        == 403
    )

    # Invalid Origin blocked
    r_bad_origin = client.post("/api/action", headers={"Origin": "not-a-url"})
    assert r_bad_origin.status_code == 403
    assert "invalid Origin" in r_bad_origin.json()["detail"]

    # Referer fallback when Sec-Fetch-Site and Origin are absent
    assert (
        client.post(
            "/api/action",
            headers={
                "Host": "sms.example.com",
                "X-Forwarded-Proto": "https",
                "Referer": "https://sms.example.com/inbox?tab=1",
            },
        ).status_code
        == 200
    )
    r_ref_bad = client.post(
        "/api/action",
        headers={
            "Host": "sms.example.com",
            "X-Forwarded-Proto": "https",
            "Referer": "https://evil.com/phish",
        },
    )
    assert r_ref_bad.status_code == 403
    assert "Referer mismatch" in r_ref_bad.json()["detail"]

    r_ref_invalid = client.post("/api/action", headers={"Referer": "javascript:alert(1)"})
    assert r_ref_invalid.status_code == 403
    assert "invalid Referer" in r_ref_invalid.json()["detail"]


def test_csrf_trusted_origins_and_dynamic_public_base_url():
    # Static trusted origins
    client = TestClient(_build_test_app(trusted_origins=("https://ui.example.com",)))
    assert (
        client.post(
            "/api/action",
            headers={"Sec-Fetch-Site": "cross-site", "Origin": "https://ui.example.com"},
        ).status_code
        == 200
    )
    assert client.post("/api/action", headers={"Origin": "https://ui.example.com"}).status_code == 200
    assert client.post("/api/action", headers={"Referer": "https://ui.example.com/settings"}).status_code == 200
    assert (
        client.post(
            "/api/action",
            headers={"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.com"},
        ).status_code
        == 403
    )

    # Dynamic trusted origin via settings.public_base_url (trusted_origins=None)
    dyn_client = TestClient(_build_test_app(trusted_origins=None))
    with patch.object(settings, "public_base_url", "https://sms.example.com"):
        assert (
            dyn_client.post(
                "/api/action",
                headers={"Host": "127.0.0.1:8000", "Origin": "https://sms.example.com"},
            ).status_code
            == 200
        )


def test_csrf_double_submit_xsrf_token_layer():
    client = TestClient(_build_test_app())
    cookies = {
        settings.session_cookie_name: "sess-123",
        settings.csrf_cookie_name: "tok-valid-xyz",
    }

    # Same-origin browser request with matching X-XSRF-TOKEN passes
    r_ok = client.post(
        "/api/action",
        cookies=cookies,
        headers={
            "Sec-Fetch-Site": "same-origin",
            "Origin": "http://testserver",
            settings.csrf_header_name: "tok-valid-xyz",
        },
    )
    assert r_ok.status_code == 200

    # Browser request carrying XSRF-TOKEN cookie without X-XSRF-TOKEN header is blocked
    r_missing = client.post(
        "/api/action",
        cookies=cookies,
        headers={"Sec-Fetch-Site": "same-origin", "Origin": "http://testserver"},
    )
    assert r_missing.status_code == 403
    assert "Missing CSRF token" in r_missing.json()["detail"]

    # Mismatched X-XSRF-TOKEN header is blocked (even without browser headers)
    r_bad = client.post(
        "/api/action",
        cookies=cookies,
        headers={settings.csrf_header_name: "wrong-token"},
    )
    assert r_bad.status_code == 403
    assert "Invalid CSRF token" in r_bad.json()["detail"]

    # Non-browser client without browser headers or X-XSRF-TOKEN (e.g. pytest TestClient / curl) passes
    r_non_browser = client.post("/api/action", cookies=cookies)
    assert r_non_browser.status_code == 200

    # /api/auth/login with stale cookies is not deadlocked by Layer 2 when same-origin
    r_relogin = client.post(
        "/api/auth/login",
        cookies=cookies,
        headers={"Sec-Fetch-Site": "same-origin", "Origin": "http://testserver"},
    )
    assert r_relogin.status_code == 200


def test_main_app_blocks_csrf_before_route_handlers():
    client = TestClient(main_app)

    r_login_csrf = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "wrong"},
        headers={"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.com"},
    )
    assert r_login_csrf.status_code == 403

    r_ota_csrf = client.post(
        "/api/esp32/nodes/n1/ota-upload",
        content=b"fake-bin",
        headers={
            "Content-Type": "multipart/form-data; boundary=abc",
            "Sec-Fetch-Site": "same-site",
            "Origin": "https://sub.example.com",
        },
    )
    assert r_ota_csrf.status_code == 403


def test_cookie_secure_auto_detection_and_override():
    def _req(scheme: str = "http", forwarded_proto: str | None = None) -> Request:
        headers = []
        if forwarded_proto is not None:
            headers.append((b"x-forwarded-proto", forwarded_proto.encode()))
        scope = {
            "type": "http",
            "method": "POST",
            "path": "/api/auth/login",
            "scheme": scheme,
            "headers": headers,
        }
        return Request(scope)

    with patch.object(settings, "session_cookie_secure", None):
        assert _cookie_secure(_req(scheme="http")) is False
        assert _cookie_secure(_req(scheme="https")) is True
        assert _cookie_secure(_req(scheme="http", forwarded_proto="https")) is True
        assert _cookie_secure(_req(scheme="http", forwarded_proto="https, http")) is True
        assert _cookie_secure(_req(scheme="https", forwarded_proto="http")) is False

    with patch.object(settings, "session_cookie_secure", True):
        assert _cookie_secure(_req(scheme="http")) is True

    with patch.object(settings, "session_cookie_secure", False):
        assert _cookie_secure(_req(scheme="https", forwarded_proto="https")) is False


def test_auth_login_me_and_logout_issue_and_enforce_csrf_cookies():
    auth_app = FastAPI()
    auth_app.add_middleware(CSRFProtectionMiddleware, trusted_origins=())
    auth_app.include_router(auth_router_mod.router)
    admin_user = CurrentUser(id=1, username="admin", role="admin", allowed_sims=[], totp_enabled=False)
    auth_app.dependency_overrides[get_current_user] = lambda: admin_user
    client = TestClient(auth_app)

    pw_hash = hash_password("StrongPass#2027")
    mock_cur = MagicMock()
    mock_cur.execute = AsyncMock()
    mock_cur.fetchone = AsyncMock(
        return_value={
            "id": 1,
            "username": "admin",
            "password_hash": pw_hash,
            "role": "admin",
            "is_active": True,
            "totp_enabled": False,
            "totp_secret_enc": "",
            "totp_backup_hashes": [],
        }
    )

    @asynccontextmanager
    async def _cursor_cm():
        yield mock_cur

    mock_conn = MagicMock()
    mock_conn.cursor = _cursor_cm
    mock_conn.commit = AsyncMock()

    @asynccontextmanager
    async def _conn_cm():
        yield mock_conn

    expires = datetime.now(timezone.utc) + timedelta(hours=24)

    with (
        patch("app.routers.auth.get_conn", _conn_cm),
        patch("app.routers.auth.create_session", new_callable=AsyncMock, return_value=("tok_abc", expires)),
        patch("app.routers.auth.delete_session", new_callable=AsyncMock),
        patch("app.routers.auth.record_security_event", new_callable=AsyncMock),
    ):
        # 1. HTTPS login sets Secure + HttpOnly sms_session AND Secure non-HttpOnly XSRF-TOKEN
        r_https = client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "StrongPass#2027"},
            headers={
                "Host": "sms.example.com",
                "X-Forwarded-Proto": "https",
                "Sec-Fetch-Site": "same-origin",
                "Origin": "https://sms.example.com",
            },
        )
        assert r_https.status_code == 200
        set_cookies = [v.lower() for k, v in r_https.headers.multi_items() if k.lower() == "set-cookie"]
        sess_cookie_hdr = next(c for c in set_cookies if c.startswith(f"{settings.session_cookie_name.lower()}="))
        xsrf_cookie_hdr = next(c for c in set_cookies if c.startswith(f"{settings.csrf_cookie_name.lower()}="))
        assert "httponly" in sess_cookie_hdr and "secure" in sess_cookie_hdr and "samesite=lax" in sess_cookie_hdr
        assert "httponly" not in xsrf_cookie_hdr and "secure" in xsrf_cookie_hdr and "samesite=lax" in xsrf_cookie_hdr

        xsrf_token = r_https.cookies.get(settings.csrf_cookie_name)
        assert xsrf_token

        # 2. Browser logout without X-XSRF-TOKEN is rejected; with X-XSRF-TOKEN succeeds and clears both cookies
        r_logout_missing = client.post(
            "/api/auth/logout",
            cookies={settings.session_cookie_name: "tok_abc", settings.csrf_cookie_name: xsrf_token},
            headers={
                "Host": "sms.example.com",
                "X-Forwarded-Proto": "https",
                "Sec-Fetch-Site": "same-origin",
                "Origin": "https://sms.example.com",
            },
        )
        assert r_logout_missing.status_code == 403

        r_logout_ok = client.post(
            "/api/auth/logout",
            cookies={settings.session_cookie_name: "tok_abc", settings.csrf_cookie_name: xsrf_token},
            headers={
                "Host": "sms.example.com",
                "X-Forwarded-Proto": "https",
                "Sec-Fetch-Site": "same-origin",
                "Origin": "https://sms.example.com",
                settings.csrf_header_name: xsrf_token,
            },
        )
        assert r_logout_ok.status_code == 200
        del_cookies = [v.lower() for k, v in r_logout_ok.headers.multi_items() if k.lower() == "set-cookie"]
        assert any(c.startswith(f"{settings.session_cookie_name.lower()}=") and "secure" in c for c in del_cookies)
        assert any(c.startswith(f"{settings.csrf_cookie_name.lower()}=") and "secure" in c for c in del_cookies)

        # 3. GET /api/auth/me bootstraps XSRF-TOKEN for pre-existing sessions missing the cookie
        client.cookies.clear()
        r_me = client.get(
            "/api/auth/me",
            cookies={settings.session_cookie_name: "tok_abc"},
            headers={"Host": "192.168.1.50"},
        )
        assert r_me.status_code == 200
        me_cookies = [v.lower() for k, v in r_me.headers.multi_items() if k.lower() == "set-cookie"]
        assert any(
            c.startswith(f"{settings.csrf_cookie_name.lower()}=") and "secure" not in c
            for c in me_cookies
        )

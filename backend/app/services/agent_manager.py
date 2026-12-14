"""Go Modem Agent manager (enrollment, WebSocket + HTTP fallback, multi-modem routing & SIM-backed ACK)."""
from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import logging
import re
import secrets
import time
from typing import Any

from fastapi import WebSocket

from app.config import settings
from app.db import get_conn
from app.services.esp32_manager import (
    CARRIER_MSISDN_USSD_CODES,
    GSM_NETWORK_NAMES,
    _decode_ef_msisdn_hex,
    _extract_cnum_or_cpbr_number,
    _extract_ussd_number,
    _format_dial_target,
    esp32_manager,
)
from app.services.events import hub
from app.services.multipart import is_gsm7, split_multipart
from app.services.notification_service import notification_service
from app.services.sms_crypto import encrypt_sms_text

logger = logging.getLogger("sms.agent_manager")

AGENT_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{2,64}$")
MODEM_KEY_RE = re.compile(r"^[a-zA-Z0-9_:.-]{2,64}$")
HTTP_ONLINE_WINDOW_SEC = 45.0


def hash_secret(raw: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", raw.encode("utf-8"), b"rasp-sms-agent-secret-v1", 100_000
    ).hex()


def generate_enroll_token() -> tuple[str, str, str]:
    raw = f"agt_enroll_{secrets.token_urlsafe(24)}"
    return raw, hash_secret(raw), raw[:18]


def generate_agent_api_key() -> tuple[str, str, str]:
    raw = f"agt_{secrets.token_urlsafe(24)}"
    return raw, hash_secret(raw), raw[:14]


def sanitize_agent_id(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "-", (raw or "").strip()).strip("-_")
    return cleaned[:64]


def make_agent_uri(agent_id: str, modem_key: str) -> str:
    return f"agent://{agent_id.strip()}/{modem_key.strip()}"


def parse_agent_uri(device_path: str | None) -> tuple[str, str] | None:
    p = (device_path or "").strip()
    if not p.startswith("agent://"):
        return None
    rest = p[len("agent://") :].strip()
    if "/" not in rest:
        return None
    agent_id, modem_key = rest.split("/", 1)
    agent_id = agent_id.strip()
    modem_key = modem_key.strip()
    if not agent_id or not modem_key:
        return None
    return agent_id, modem_key


def _parse_iso_naive(raw: Any) -> datetime:
    if isinstance(raw, datetime):
        return raw.replace(tzinfo=None)
    if isinstance(raw, str) and raw.strip():
        try:
            s = raw.strip().replace("Z", "+00:00")
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is not None:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
            return dt.replace(microsecond=0)
        except Exception:
            pass
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


def _build_agent_urls(server_origin: str) -> tuple[str, str]:
    origin = (server_origin or "https://sms.example.com").strip().rstrip("/")
    if origin.startswith("https://"):
        ws_url = "wss://" + origin[len("https://") :] + "/api/agents/ws"
        http_base = origin + "/api/agents"
    elif origin.startswith("http://"):
        ws_url = "ws://" + origin[len("http://") :] + "/api/agents/ws"
        http_base = origin + "/api/agents"
    else:
        ws_url = f"wss://{origin}/api/agents/ws"
        http_base = f"https://{origin}/api/agents"
    return ws_url, http_base


@dataclass
class AgentModemRuntime:
    agent_id: str
    modem_key: str
    phone_id: str | None = None
    tty_path: str = ""
    usb_vid: str = ""
    usb_pid: str = ""
    usb_product: str = ""
    usb_path: str = ""
    imsi: str = ""
    imei: str = ""
    iccid: str = ""
    msisdn: str = ""
    cpin: str = ""
    net_code: str = ""
    net_name: str = ""
    network_state: str = "Searching..."
    csq_rssi: int | None = None
    signal: int | None = None
    signal_dbm: int | None = None
    sim_used: int = 0
    sim_size: int = 30
    modem_state: str = "Idle"
    ready: bool = False
    online: bool = False
    last_seen_iso: str | None = None


@dataclass
class AgentSession:
    agent_id: str
    ws: WebSocket | None = None
    transport: str = "offline"  # 'ws' | 'http' | 'offline'
    connected_at: str | None = None
    last_seen_mono: float = 0.0
    last_seen_iso: str | None = None
    hostname: str = ""
    os: str = ""
    arch: str = ""
    agent_version: str = ""
    local_ip: str = ""
    uptime_sec: int | None = None
    modems: dict[str, AgentModemRuntime] = field(default_factory=dict)
    pending_commands: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=200))
    pending_futures: dict[str, asyncio.Future[dict[str, Any]]] = field(default_factory=dict)
    logs: deque[str] = field(default_factory=lambda: deque(maxlen=400))

    def is_online(self) -> bool:
        if self.ws is not None:
            return True
        if (
            self.transport == "http"
            and self.last_seen_mono > 0
            and (time.monotonic() - self.last_seen_mono) <= HTTP_ONLINE_WINDOW_SEC
        ):
            return True
        return False


class AgentManager:
    """Manages decoupled Go modem agents (1 host -> N USB/serial modems)."""

    def __init__(self) -> None:
        self.sessions: dict[str, AgentSession] = {}
        self.all_logs: deque[str] = deque(maxlen=1000)
        self._cmd_seq: int = 0

    def _next_cmd_id(self, agent_id: str) -> str:
        self._cmd_seq += 1
        return f"agt-{agent_id}-{int(time.time() * 1000)}-{self._cmd_seq}"

    def get_or_create_session(self, agent_id: str) -> AgentSession:
        sess = self.sessions.get(agent_id)
        if sess is None:
            sess = AgentSession(agent_id=agent_id)
            self.sessions[agent_id] = sess
        return sess

    def is_agent_online(self, agent_id: str | None) -> bool:
        if not agent_id:
            return False
        sess = self.sessions.get(agent_id)
        return bool(sess and sess.is_online())

    def is_modem_online(self, agent_id: str | None, modem_key: str | None) -> bool:
        if not agent_id or not modem_key:
            return False
        sess = self.sessions.get(agent_id)
        if sess is None or not sess.is_online():
            return False
        m = sess.modems.get(modem_key)
        return bool(m and m.online)

    def get_modem_runtime(self, agent_id: str | None, modem_key: str | None) -> AgentModemRuntime | None:
        if not agent_id or not modem_key:
            return None
        sess = self.sessions.get(agent_id)
        if sess is None:
            return None
        return sess.modems.get(modem_key)

    def get_modem_endpoint_label(self, agent_id: str | None, modem_key: str | None) -> str | None:
        if not agent_id or not modem_key:
            return None
        sess = self.sessions.get(agent_id)
        if sess is None or not sess.is_online():
            return None
        proto = "WS" if sess.ws is not None else "HTTP"
        m = sess.modems.get(modem_key)
        tty = m.tty_path if (m and m.tty_path) else modem_key
        host = sess.local_ip or agent_id
        return f"{proto} {agent_id} ({tty} @ {host})"

    def get_modem_telemetry(self, agent_id: str, modem_key: str) -> dict[str, Any]:
        m = self.get_modem_runtime(agent_id, modem_key)
        if m is None:
            return {
                "imei": f"AGENT-{agent_id}-{modem_key}"[:35],
                "imsi": modem_key if modem_key.isdigit() else "",
                "iccid": "",
                "net_code": "",
                "net_name": "",
                "network_state": "Offline",
                "signal": -1,
                "signal_dbm": None,
                "csq_rssi": None,
                "sim_used": 0,
                "sim_size": 30,
                "battery": 100,
                "tty_path": "",
            }
        return {
            "imei": m.imei or f"AGENT-{agent_id}-{modem_key}"[:35],
            "imsi": m.imsi,
            "iccid": m.iccid,
            "msisdn": m.msisdn,
            "net_code": m.net_code[:10],
            "net_name": m.net_name[:35],
            "network_state": m.network_state,
            "signal": m.signal if m.signal is not None else -1,
            "signal_dbm": m.signal_dbm,
            "csq_rssi": m.csq_rssi,
            "sim_used": m.sim_used,
            "sim_size": m.sim_size or 30,
            "battery": 100,
            "tty_path": m.tty_path,
        }

    def get_agent_logs(self, agent_id: str | None = None, lines: int = 150) -> str:
        safe_lines = max(10, min(500, int(lines)))
        if agent_id:
            sess = self.sessions.get(agent_id)
            if sess is None:
                return f"No logs yet for agent '{agent_id}'."
            return "\n".join(list(sess.logs)[-safe_lines:]) or f"No logs yet for agent '{agent_id}'."
        return "\n".join(list(self.all_logs)[-safe_lines:]) or "No agent logs yet."

    def _log_agent(self, agent_id: str, msg: str) -> None:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"{ts} [agent@{agent_id}] {msg}"
        sess = self.get_or_create_session(agent_id)
        sess.logs.append(line)
        self.all_logs.append(line)

    async def ensure_agent_tables(self) -> None:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS agent_enrollment_token (
                        id serial PRIMARY KEY,
                        label varchar(120) NOT NULL DEFAULT '',
                        token_hash char(64) NOT NULL UNIQUE,
                        token_prefix varchar(20) NOT NULL DEFAULT '',
                        max_uses integer NULL,
                        uses_count integer NOT NULL DEFAULT 0,
                        expires_at timestamptz NULL,
                        revoked boolean NOT NULL DEFAULT false,
                        created_by integer NULL REFERENCES app_user(id) ON DELETE SET NULL,
                        created_at timestamptz NOT NULL DEFAULT now()
                    );
                    CREATE TABLE IF NOT EXISTS agent_host (
                        agent_id varchar(64) PRIMARY KEY,
                        label varchar(120) NOT NULL DEFAULT '',
                        hostname varchar(128) NOT NULL DEFAULT '',
                        machine_id varchar(64) NOT NULL DEFAULT '',
                        api_key_hash char(64) NOT NULL,
                        api_key_prefix varchar(20) NOT NULL DEFAULT '',
                        os varchar(32) NOT NULL DEFAULT '',
                        arch varchar(32) NOT NULL DEFAULT '',
                        agent_version varchar(32) NOT NULL DEFAULT '',
                        local_ip varchar(64) NOT NULL DEFAULT '',
                        enabled boolean NOT NULL DEFAULT true,
                        created_at timestamptz NOT NULL DEFAULT now(),
                        last_seen_at timestamptz
                    );
                    CREATE TABLE IF NOT EXISTS agent_modem (
                        agent_id varchar(64) NOT NULL REFERENCES agent_host(agent_id) ON DELETE CASCADE,
                        modem_key varchar(64) NOT NULL,
                        phone_id varchar(32) NULL REFERENCES sim(phone_id) ON DELETE SET NULL,
                        tty_path varchar(128) NOT NULL DEFAULT '',
                        usb_vid varchar(8) NOT NULL DEFAULT '',
                        usb_pid varchar(8) NOT NULL DEFAULT '',
                        usb_product varchar(128) NOT NULL DEFAULT '',
                        usb_path varchar(256) NOT NULL DEFAULT '',
                        imsi varchar(35) NOT NULL DEFAULT '',
                        imei varchar(32) NOT NULL DEFAULT '',
                        iccid varchar(32) NOT NULL DEFAULT '',
                        msisdn varchar(32) NOT NULL DEFAULT '',
                        net_code varchar(16) NOT NULL DEFAULT '',
                        net_name varchar(64) NOT NULL DEFAULT '',
                        network_state varchar(64) NOT NULL DEFAULT 'Offline',
                        signal integer NULL,
                        signal_dbm integer NULL,
                        csq_rssi integer NULL,
                        sim_used integer NOT NULL DEFAULT 0,
                        sim_size integer NOT NULL DEFAULT 30,
                        cpin varchar(32) NOT NULL DEFAULT '',
                        modem_state varchar(64) NOT NULL DEFAULT 'Offline',
                        online boolean NOT NULL DEFAULT false,
                        last_seen_at timestamptz,
                        PRIMARY KEY (agent_id, modem_key)
                    );
                    CREATE INDEX IF NOT EXISTS agent_modem_phone_idx ON agent_modem (phone_id);
                    CREATE INDEX IF NOT EXISTS agent_modem_imsi_idx ON agent_modem (imsi) WHERE imsi <> '';
                    ALTER TABLE inbox_meta ADD COLUMN IF NOT EXISTS source_event_id varchar(64) NULL;
                    CREATE UNIQUE INDEX IF NOT EXISTS inbox_meta_source_event_idx
                        ON inbox_meta (source_event_id)
                        WHERE source_event_id IS NOT NULL;
                    """
                )
                # Optional bootstrap enrollment token from environment for unattended installs
                bootstrap_tok = (settings.agent_enrollment_token or "").strip()
                if bootstrap_tok:
                    await cur.execute(
                        """
                        INSERT INTO agent_enrollment_token (label, token_hash, token_prefix, max_uses, expires_at)
                        VALUES ('Bootstrap Environment Token', %s, %s, NULL, NULL)
                        ON CONFLICT (token_hash) DO NOTHING
                        """,
                        (hash_secret(bootstrap_tok), bootstrap_tok[:18]),
                    )
                await conn.commit()

    # ------------------------------------------------------------------
    # Enrollment Tokens & Agent Registration / Auth
    # ------------------------------------------------------------------

    async def create_enrollment_token(
        self,
        label: str = "",
        max_uses: int | None = 1,
        ttl_hours: int | None = 24,
        created_by: int | None = None,
        server_origin: str = "https://sms.example.com",
    ) -> dict[str, Any]:
        raw_tok, tok_hash, tok_prefix = generate_enroll_token()
        clean_label = (label or "").strip() or "Agent Enrollment Token"
        expires_at = (
            datetime.now(timezone.utc) + timedelta(hours=ttl_hours)
            if (ttl_hours is not None and ttl_hours > 0)
            else None
        )
        eff_max = max_uses if (max_uses is not None and max_uses > 0) else None

        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO agent_enrollment_token (
                        label, token_hash, token_prefix, max_uses, expires_at, created_by
                    )
                    VALUES (%s, %s, %s, %s, %s, %s)
                    RETURNING id, label, token_prefix, max_uses, uses_count, expires_at, revoked, created_at
                    """,
                    (clean_label, tok_hash, tok_prefix, eff_max, expires_at, created_by),
                )
                row = await cur.fetchone()
                await conn.commit()

        origin = server_origin.rstrip("/")
        cli_cmd = f"rasp-sms-agent --server {origin} --enroll-token {raw_tok}"
        return {
            "ok": True,
            "id": row["id"],
            "label": row["label"],
            "token": raw_tok,
            "token_prefix": row["token_prefix"],
            "max_uses": row["max_uses"],
            "uses_count": row["uses_count"],
            "expires_at": row["expires_at"].isoformat() if row["expires_at"] else None,
            "revoked": row["revoked"],
            "created_at": row["created_at"].isoformat() if row["created_at"] else None,
            "install_command": cli_cmd,
        }

    async def list_enrollment_tokens(self) -> list[dict[str, Any]]:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT id, label, token_prefix, max_uses, uses_count, expires_at, revoked, created_at
                    FROM agent_enrollment_token
                    ORDER BY created_at DESC, id DESC
                    """
                )
                rows = await cur.fetchall()
        now = datetime.now(timezone.utc)
        out: list[dict[str, Any]] = []
        for r in rows:
            exp = r["expires_at"]
            expired = bool(exp is not None and exp <= now)
            exhausted = bool(r["max_uses"] is not None and r["uses_count"] >= r["max_uses"])
            out.append(
                {
                    "id": r["id"],
                    "label": r["label"],
                    "token_prefix": r["token_prefix"],
                    "max_uses": r["max_uses"],
                    "uses_count": r["uses_count"],
                    "expires_at": exp.isoformat() if exp else None,
                    "revoked": bool(r["revoked"]),
                    "expired": expired,
                    "exhausted": exhausted,
                    "usable": not bool(r["revoked"]) and not expired and not exhausted,
                    "created_at": r["created_at"].isoformat() if r["created_at"] else None,
                }
            )
        return out

    async def revoke_enrollment_token(self, token_id: int) -> bool:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "UPDATE agent_enrollment_token SET revoked = true WHERE id = %s RETURNING id",
                    (token_id,),
                )
                row = await cur.fetchone()
                await conn.commit()
        return row is not None

    async def register_agent(
        self,
        raw_enroll_token: str,
        payload: dict[str, Any],
        server_origin: str = "https://sms.example.com",
    ) -> dict[str, Any]:
        tok = (raw_enroll_token or "").strip()
        if not tok:
            raise PermissionError("Enrollment token is required")

        tok_hash = hash_secret(tok)
        hostname = str(payload.get("hostname") or "").strip()[:128]
        machine_id = str(payload.get("machine_id") or "").strip()[:64]
        os_name = str(payload.get("os") or "").strip()[:32]
        arch = str(payload.get("arch") or "").strip()[:32]
        version = str(payload.get("agent_version") or "").strip()[:32]
        local_ip = str(payload.get("local_ip") or "").strip()[:64]
        req_id = sanitize_agent_id(str(payload.get("agent_id") or ""))
        req_label = str(payload.get("label") or "").strip()[:120]

        now = datetime.now(timezone.utc)
        raw_key, key_hash, key_prefix = generate_agent_api_key()

        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT id, token_hash, max_uses, uses_count, expires_at, revoked
                    FROM agent_enrollment_token
                    WHERE token_hash = %s
                    FOR UPDATE
                    """,
                    (tok_hash,),
                )
                tok_row = await cur.fetchone()
                if not tok_row:
                    raise PermissionError("Invalid enrollment token")
                if not hmac.compare_digest(str(tok_row["token_hash"]).strip(), tok_hash):
                    raise PermissionError("Invalid enrollment token")
                if tok_row["revoked"]:
                    raise PermissionError("Enrollment token has been revoked")
                if tok_row["expires_at"] is not None and tok_row["expires_at"] <= now:
                    raise PermissionError("Enrollment token has expired")
                if tok_row["max_uses"] is not None and int(tok_row["uses_count"]) >= int(tok_row["max_uses"]):
                    raise PermissionError("Enrollment token usage limit reached")

                # Idempotent re-enrollment by machine_id if no explicit new agent_id was provided
                agent_id = req_id
                if not agent_id and machine_id:
                    await cur.execute(
                        "SELECT agent_id FROM agent_host WHERE machine_id = %s LIMIT 1",
                        (machine_id,),
                    )
                    existing = await cur.fetchone()
                    if existing:
                        agent_id = str(existing["agent_id"])

                if not agent_id:
                    base = sanitize_agent_id(hostname)
                    if len(base) < 2:
                        base = f"agent-{machine_id[:8] or secrets.token_hex(4)}"
                    # Avoid accidental collision with a different machine's agent_id
                    candidate = base
                    await cur.execute(
                        "SELECT machine_id FROM agent_host WHERE agent_id = %s",
                        (candidate,),
                    )
                    col = await cur.fetchone()
                    if col and machine_id and col["machine_id"] and col["machine_id"] != machine_id:
                        candidate = f"{base[:55]}-{machine_id[:6]}"
                    agent_id = candidate

                if not AGENT_ID_RE.match(agent_id):
                    agent_id = f"agent-{secrets.token_hex(4)}"

                clean_label = req_label or hostname or agent_id

                await cur.execute(
                    """
                    INSERT INTO agent_host (
                        agent_id, label, hostname, machine_id,
                        api_key_hash, api_key_prefix, os, arch, agent_version, local_ip,
                        enabled, last_seen_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, true, now())
                    ON CONFLICT (agent_id) DO UPDATE SET
                        label = CASE WHEN %s <> '' THEN %s ELSE agent_host.label END,
                        hostname = COALESCE(NULLIF(%s, ''), agent_host.hostname),
                        machine_id = COALESCE(NULLIF(%s, ''), agent_host.machine_id),
                        api_key_hash = EXCLUDED.api_key_hash,
                        api_key_prefix = EXCLUDED.api_key_prefix,
                        os = COALESCE(NULLIF(%s, ''), agent_host.os),
                        arch = COALESCE(NULLIF(%s, ''), agent_host.arch),
                        agent_version = COALESCE(NULLIF(%s, ''), agent_host.agent_version),
                        local_ip = COALESCE(NULLIF(%s, ''), agent_host.local_ip),
                        enabled = true,
                        last_seen_at = now()
                    """,
                    (
                        agent_id,
                        clean_label,
                        hostname,
                        machine_id,
                        key_hash,
                        key_prefix,
                        os_name,
                        arch,
                        version,
                        local_ip,
                        req_label,
                        req_label,
                        hostname,
                        machine_id,
                        os_name,
                        arch,
                        version,
                        local_ip,
                    ),
                )
                await cur.execute(
                    "UPDATE agent_enrollment_token SET uses_count = uses_count + 1 WHERE id = %s",
                    (tok_row["id"],),
                )
                await conn.commit()

        self.get_or_create_session(agent_id)
        self._log_agent(agent_id, f"Registered host (hostname={hostname}, os={os_name}/{arch}, ip={local_ip})")
        ws_url, http_base = _build_agent_urls(server_origin)
        try:
            hub.broadcast({"type": "agent_status", "agent_id": agent_id, "online": False, "registered": True})
        except Exception:
            pass
        return {
            "ok": True,
            "agent_id": agent_id,
            "label": clean_label,
            "api_key": raw_key,
            "api_key_prefix": key_prefix,
            "ws_url": ws_url,
            "http_base": http_base,
        }

    async def authenticate_agent(self, agent_id: str, raw_key: str) -> dict[str, Any] | None:
        if not agent_id or not raw_key:
            return None
        cand_hash = hash_secret(raw_key.strip())
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT agent_id, label, api_key_hash, enabled
                    FROM agent_host
                    WHERE agent_id = %s
                    """,
                    (agent_id.strip(),),
                )
                row = await cur.fetchone()
        if not row or not row["enabled"]:
            return None
        stored = str(row["api_key_hash"] or "").strip()
        if not hmac.compare_digest(stored, cand_hash):
            return None
        return dict(row)

    # ------------------------------------------------------------------
    # WebSocket & HTTP Session Lifecycle
    # ------------------------------------------------------------------

    async def attach_websocket(self, agent_id: str, ws: WebSocket) -> AgentSession:
        sess = self.get_or_create_session(agent_id)
        was_online = sess.is_online()
        if sess.ws is not None and sess.ws is not ws:
            try:
                await sess.ws.close(code=1001)
            except Exception:
                pass
        sess.ws = ws
        sess.transport = "ws"
        now_iso = datetime.now(timezone.utc).isoformat()
        sess.connected_at = now_iso
        sess.last_seen_mono = time.monotonic()
        sess.last_seen_iso = now_iso
        self._log_agent(agent_id, "WebSocket connected")

        while sess.pending_commands:
            cmd = sess.pending_commands.popleft()
            try:
                await ws.send_json(cmd)
            except Exception:
                sess.pending_commands.appendleft(cmd)
                break

        try:
            hub.broadcast({"type": "agent_status", "agent_id": agent_id, "online": True, "transport": "ws"})
        except Exception:
            pass
        if not was_online:
            notification_service.fire_event(
                "agent.online",
                payload={"agent_id": agent_id, "transport": "ws", "status": "online"},
            )
        return sess

    async def detach_websocket(self, agent_id: str, ws: WebSocket) -> None:
        sess = self.sessions.get(agent_id)
        if sess is None or sess.ws is not ws:
            return
        sess.ws = None
        sess.transport = "offline"
        self._log_agent(agent_id, "WebSocket disconnected")

        affected_phones: list[str] = []
        for m in sess.modems.values():
            m.online = False
            m.modem_state = "Agent Disconnected"
            if m.phone_id:
                affected_phones.append(m.phone_id)

        try:
            async with get_conn() as conn:
                async with conn.cursor() as cur:
                    await cur.execute(
                        "UPDATE agent_modem SET online = false, modem_state = 'Agent Disconnected' WHERE agent_id = %s",
                        (agent_id,),
                    )
                    await conn.commit()
        except Exception as exc:
            safe_id = str(agent_id or "").replace("\r", "").replace("\n", "")
            logger.debug("Failed marking agent_modem offline for %s: %s", safe_id, exc)

        from app.services.modem_manager import modem_manager

        for pid in affected_phones:
            w = modem_manager.workers.get(pid)
            if w is not None:
                w._connected = False
                w.active_state = "activating"
                w.sub_state = "waiting-device"
                w.modem_state = "Agent Disconnected"
                await w._mark_offline_db()
                w.wake_event.set()

        for fut in list(sess.pending_futures.values()):
            if not fut.done():
                fut.set_exception(RuntimeError(f"Agent '{agent_id}' disconnected"))
        sess.pending_futures.clear()

        try:
            hub.broadcast({"type": "agent_status", "agent_id": agent_id, "online": False, "transport": "offline"})
        except Exception:
            pass
        notification_service.fire_event(
            "agent.offline",
            payload={
                "agent_id": agent_id,
                "transport": "offline",
                "status": "offline",
                "affected_sims": affected_phones,
            },
        )

    # ------------------------------------------------------------------
    # Command Dispatch & SMS / SIM Operations
    # ------------------------------------------------------------------

    async def dispatch_command(
        self,
        agent_id: str,
        cmd_type: str,
        modem_key: str | None = None,
        payload: dict[str, Any] | None = None,
        timeout: float = 40.0,
        raise_on_error: bool = True,
    ) -> dict[str, Any]:
        sess = self.sessions.get(agent_id)
        if sess is None or not sess.is_online():
            raise RuntimeError(f"Agent '{agent_id}' is offline")

        cmd_id = self._next_cmd_id(agent_id)
        envelope: dict[str, Any] = {
            "type": cmd_type,
            "cmd_id": cmd_id,
            **(payload or {}),
        }
        if modem_key:
            envelope["modem_key"] = modem_key

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        sess.pending_futures[cmd_id] = fut

        try:
            if sess.ws is not None:
                await sess.ws.send_json(envelope)
            else:
                sess.pending_commands.append(envelope)

            res = await asyncio.wait_for(fut, timeout=timeout)
            if raise_on_error and not res.get("ok", True):
                err_msg = str(res.get("error") or f"Agent command '{cmd_type}' failed")
                raise RuntimeError(err_msg)
            return res
        finally:
            sess.pending_futures.pop(cmd_id, None)

    async def send_sms_via_agent(
        self,
        agent_id: str,
        modem_key: str,
        destination: str,
        text: str,
        unicode_flag: bool,
        timeout: float = 45.0,
    ) -> list[dict[str, Any]]:
        parts_text = split_multipart(text, unicode_flag=unicode_flag)
        coding = "Unicode_No_Compression" if unicode_flag else "Default_No_Compression"

        res = await self.dispatch_command(
            agent_id=agent_id,
            cmd_type="send_sms",
            modem_key=modem_key,
            payload={
                "destination": destination,
                "text": text,
                "unicode": unicode_flag,
                "request_delivery_report": True,
            },
            timeout=timeout,
        )

        raw_tpmrs = res.get("tpmrs")
        if isinstance(raw_tpmrs, list) and raw_tpmrs:
            tpmrs = [int(x) for x in raw_tpmrs]
        elif res.get("tpmr") is not None:
            tpmrs = [int(res["tpmr"])]
        else:
            tpmrs = [-1 for _ in parts_text]

        ref_byte = int(res.get("udh_ref", 0)) & 0xFF
        total = len(parts_text)
        results: list[dict[str, Any]] = []
        for idx, ptext in enumerate(parts_text, start=1):
            udh_hex = f"050003{ref_byte:02X}{total:02X}{idx:02X}" if total > 1 else ""
            tpmr_val = tpmrs[idx - 1] if (idx - 1) < len(tpmrs) else tpmrs[-1]
            results.append(
                {
                    "seq_pos": idx,
                    "tpmr": tpmr_val,
                    "coding": coding,
                    "udh": udh_hex,
                    "text": ptext,
                }
            )
        return results

    async def flush_sim_via_agent(
        self,
        agent_id: str,
        modem_key: str,
        worker: Any = None,
    ) -> dict[str, int]:
        res = await self.dispatch_command(
            agent_id=agent_id,
            cmd_type="flush_sim",
            modem_key=modem_key,
            timeout=25.0,
        )
        deleted = int(res.get("deleted", 0))
        sim_used = int(res.get("sim_used", 0))
        sim_size = int(res.get("sim_size", 30)) or 30
        m = self.get_modem_runtime(agent_id, modem_key)
        if m is not None:
            m.sim_used = sim_used
            m.sim_size = sim_size
        if worker is not None:
            worker.sim_used = sim_used
            worker.sim_size = sim_size
        return {"deleted": deleted, "sim_used": sim_used, "sim_size": sim_size}

    async def scan_agent(self, agent_id: str) -> dict[str, Any]:
        res = await self.dispatch_command(agent_id=agent_id, cmd_type="scan", timeout=25.0)
        modems = res.get("modems")
        if isinstance(modems, list):
            await self._sync_modems(self.get_or_create_session(agent_id), modems, full_snapshot=True)
        return {"ok": True, "agent_id": agent_id, "modems": modems or []}

    # ------------------------------------------------------------------
    # Event Ingestion (Inventory, Telemetry, SMS w/ ACK, Delivery Reports)
    # ------------------------------------------------------------------

    async def handle_agent_event(self, agent_id: str, data: dict[str, Any]) -> dict[str, Any]:
        sess = self.get_or_create_session(agent_id)
        now_iso = datetime.now(timezone.utc).isoformat()
        sess.last_seen_mono = time.monotonic()
        sess.last_seen_iso = now_iso
        if sess.ws is None:
            sess.transport = "http"

        ev_type = str(data.get("type") or "telemetry").strip().lower()

        if ev_type == "cmd_result":
            cmd_id = str(data.get("cmd_id") or "")
            fut = sess.pending_futures.get(cmd_id)
            if fut is not None and not fut.done():
                fut.set_result(data)
            return {"ok": True, "ack": cmd_id}

        if ev_type == "at_log":
            mk = str(data.get("modem_key") or "").strip()
            line = str(data.get("line") or "").strip()
            if line:
                self._log_agent(agent_id, f"[{mk or 'host'}] {line}")
                m = sess.modems.get(mk)
                if m and m.phone_id:
                    from app.services.modem_manager import modem_manager

                    w = modem_manager.workers.get(m.phone_id)
                    if w is not None:
                        w.log(f"[agent:{agent_id}] {line}")
            return {"ok": True}

        if ev_type == "call_ring":
            mk = str(data.get("modem_key") or "").strip()
            caller = str(data.get("caller") or "Unknown").strip()
            action = str(data.get("action") or "hangup").strip()
            m = sess.modems.get(mk)
            phone_id = m.phone_id if m else await self._lookup_modem_phone_id(agent_id, mk)
            if caller and caller != "Unknown":
                esp32_manager.notify_incoming_call(phone_id, caller)
            self._log_agent(agent_id, f"[{mk}] << RING / +CLIP from {caller} (action={action})")
            if phone_id:
                from app.services.modem_manager import modem_manager

                w = modem_manager.workers.get(phone_id)
                if w is not None:
                    w.log(f"<< RING / +CLIP from {caller} on agent {agent_id}/{mk} (action={action})")
            try:
                hub.broadcast(
                    {
                        "type": "call_ring",
                        "agent_id": agent_id,
                        "modem_key": mk,
                        "phone_id": phone_id,
                        "caller": caller,
                        "action": action,
                    }
                )
            except Exception:
                pass
            return {"ok": True}

        if ev_type == "sms_received":
            return await self._handle_sms_received(sess, data)

        if ev_type == "delivery_report":
            return await self._handle_delivery_report(sess, data)

        if ev_type == "modem_attached":
            modem_obj = data.get("modem") if isinstance(data.get("modem"), dict) else data
            await self._sync_modems(sess, [modem_obj], full_snapshot=False)
            return {"ok": True, "agent_id": agent_id}

        if ev_type == "modem_detached":
            mk = str(data.get("modem_key") or "").strip()
            reason = str(data.get("reason") or "detached").strip()
            await self._handle_modem_detached(sess, mk, reason)
            return {"ok": True, "agent_id": agent_id, "modem_key": mk}

        # hello / inventory / telemetry / heartbeat
        host_data = data.get("host") if isinstance(data.get("host"), dict) else data
        await self._update_host_info(sess, host_data)
        if isinstance(data.get("modems"), list):
            full_snap = ev_type in ("inventory", "heartbeat", "telemetry")
            await self._sync_modems(sess, data["modems"], full_snapshot=full_snap)

        return {
            "ok": True,
            "agent_id": agent_id,
            "server_time": now_iso,
        }

    async def _update_host_info(self, sess: AgentSession, host_data: dict[str, Any]) -> None:
        if host_data.get("hostname"):
            sess.hostname = str(host_data["hostname"]).strip()[:128]
        if host_data.get("os"):
            sess.os = str(host_data["os"]).strip()[:32]
        if host_data.get("arch"):
            sess.arch = str(host_data["arch"]).strip()[:32]
        if host_data.get("agent_version"):
            sess.agent_version = str(host_data["agent_version"]).strip()[:32]
        if host_data.get("local_ip"):
            sess.local_ip = str(host_data["local_ip"]).strip()[:64]
        if host_data.get("uptime_sec") is not None:
            sess.uptime_sec = int(host_data["uptime_sec"])

        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    UPDATE agent_host
                    SET hostname = CASE WHEN %s <> '' THEN %s ELSE hostname END,
                        os = CASE WHEN %s <> '' THEN %s ELSE os END,
                        arch = CASE WHEN %s <> '' THEN %s ELSE arch END,
                        agent_version = CASE WHEN %s <> '' THEN %s ELSE agent_version END,
                        local_ip = CASE WHEN %s <> '' THEN %s ELSE local_ip END,
                        last_seen_at = now()
                    WHERE agent_id = %s
                    """,
                    (
                        sess.hostname,
                        sess.hostname,
                        sess.os,
                        sess.os,
                        sess.arch,
                        sess.arch,
                        sess.agent_version,
                        sess.agent_version,
                        sess.local_ip,
                        sess.local_ip,
                        sess.agent_id,
                    ),
                )
                await conn.commit()

    async def _sync_modems(
        self,
        sess: AgentSession,
        modem_list: list[dict[str, Any]],
        full_snapshot: bool,
    ) -> None:
        from app.services.modem_manager import modem_manager

        now_iso = datetime.now(timezone.utc).isoformat()
        seen_keys: set[str] = set()
        reloaded_phones: set[str] = set()
        newly_online_modems: list[tuple[str, str | None]] = []
        newly_offline_modems: list[tuple[str, str | None]] = []

        async with get_conn() as conn:
            async with conn.cursor() as cur:
                for raw in modem_list:
                    if not isinstance(raw, dict):
                        continue
                    mk = str(raw.get("modem_key") or raw.get("imsi") or "").strip()[:64]
                    if not mk:
                        continue
                    seen_keys.add(mk)

                    m = sess.modems.get(mk)
                    if m is None:
                        m = AgentModemRuntime(agent_id=sess.agent_id, modem_key=mk)
                        sess.modems[mk] = m
                    was_modem_online = bool(m.online)

                    m.tty_path = str(raw.get("tty_path") or m.tty_path).strip()[:128]
                    m.usb_vid = str(raw.get("usb_vid") or m.usb_vid).strip()[:8]
                    m.usb_pid = str(raw.get("usb_pid") or m.usb_pid).strip()[:8]
                    m.usb_product = str(raw.get("usb_product") or m.usb_product).strip()[:128]
                    m.usb_path = str(raw.get("usb_path") or m.usb_path).strip()[:256]
                    m.imsi = str(raw.get("imsi") or m.imsi).strip()[:35]
                    m.imei = str(raw.get("imei") or m.imei).strip()[:32]
                    m.iccid = str(raw.get("iccid") or m.iccid).strip()[:32]
                    m.msisdn = str(raw.get("msisdn") or m.msisdn).strip()[:32]
                    m.cpin = str(raw.get("cpin") or m.cpin).strip()[:32]
                    m.net_code = str(raw.get("net_code") or m.net_code).strip()[:16]
                    m.net_name = str(raw.get("net_name") or m.net_name).strip()[:64]
                    if not m.net_name and m.net_code in GSM_NETWORK_NAMES:
                        m.net_name = GSM_NETWORK_NAMES[m.net_code]
                    if not m.net_name and len(m.imsi) >= 5 and m.imsi[:5] in GSM_NETWORK_NAMES:
                        m.net_name = GSM_NETWORK_NAMES[m.imsi[:5]]
                        if not m.net_code:
                            m.net_code = m.imsi[:5]
                    if raw.get("network_state"):
                        m.network_state = str(raw["network_state"]).strip()[:64]
                    if raw.get("csq_rssi") is not None:
                        csq = int(raw["csq_rssi"])
                        if 0 <= csq <= 31:
                            m.csq_rssi = csq
                            m.signal_dbm = -113 + 2 * csq
                            m.signal = round((csq / 31.0) * 100)
                        else:
                            m.csq_rssi = None
                            m.signal_dbm = None
                            m.signal = None
                    elif raw.get("signal") is not None:
                        m.signal = max(0, min(100, int(raw["signal"])))
                        if raw.get("signal_dbm") is not None:
                            m.signal_dbm = int(raw["signal_dbm"])
                    if raw.get("sim_used") is not None:
                        m.sim_used = int(raw["sim_used"])
                    if raw.get("sim_size") is not None:
                        m.sim_size = int(raw["sim_size"]) or 30
                    if raw.get("modem_state"):
                        m.modem_state = str(raw["modem_state"]).strip()[:64]
                    m.ready = bool(raw.get("ready", m.cpin == "READY"))
                    m.online = True
                    m.last_seen_iso = now_iso

                    await cur.execute(
                        """
                        INSERT INTO agent_modem (
                            agent_id, modem_key, tty_path, usb_vid, usb_pid, usb_product, usb_path,
                            imsi, imei, iccid, msisdn, net_code, net_name, network_state,
                            signal, signal_dbm, csq_rssi, sim_used, sim_size, cpin,
                            modem_state, online, last_seen_at
                        )
                        VALUES (
                            %s, %s, %s, %s, %s, %s, %s,
                            %s, %s, %s, %s, %s, %s, %s,
                            %s, %s, %s, %s, %s, %s,
                            %s, true, now()
                        )
                        ON CONFLICT (agent_id, modem_key) DO UPDATE SET
                            tty_path = EXCLUDED.tty_path,
                            usb_vid = CASE WHEN EXCLUDED.usb_vid <> '' THEN EXCLUDED.usb_vid ELSE agent_modem.usb_vid END,
                            usb_pid = CASE WHEN EXCLUDED.usb_pid <> '' THEN EXCLUDED.usb_pid ELSE agent_modem.usb_pid END,
                            usb_product = CASE WHEN EXCLUDED.usb_product <> '' THEN EXCLUDED.usb_product ELSE agent_modem.usb_product END,
                            usb_path = CASE WHEN EXCLUDED.usb_path <> '' THEN EXCLUDED.usb_path ELSE agent_modem.usb_path END,
                            imsi = CASE WHEN EXCLUDED.imsi <> '' THEN EXCLUDED.imsi ELSE agent_modem.imsi END,
                            imei = CASE WHEN EXCLUDED.imei <> '' THEN EXCLUDED.imei ELSE agent_modem.imei END,
                            iccid = CASE WHEN EXCLUDED.iccid <> '' THEN EXCLUDED.iccid ELSE agent_modem.iccid END,
                            msisdn = CASE WHEN EXCLUDED.msisdn <> '' THEN EXCLUDED.msisdn ELSE agent_modem.msisdn END,
                            net_code = EXCLUDED.net_code,
                            net_name = EXCLUDED.net_name,
                            network_state = EXCLUDED.network_state,
                            signal = EXCLUDED.signal,
                            signal_dbm = EXCLUDED.signal_dbm,
                            csq_rssi = EXCLUDED.csq_rssi,
                            sim_used = EXCLUDED.sim_used,
                            sim_size = EXCLUDED.sim_size,
                            cpin = EXCLUDED.cpin,
                            modem_state = EXCLUDED.modem_state,
                            online = true,
                            last_seen_at = now()
                        RETURNING phone_id
                        """,
                        (
                            sess.agent_id,
                            mk,
                            m.tty_path,
                            m.usb_vid,
                            m.usb_pid,
                            m.usb_product,
                            m.usb_path,
                            m.imsi,
                            m.imei,
                            m.iccid,
                            m.msisdn,
                            m.net_code,
                            m.net_name,
                            m.network_state,
                            m.signal,
                            m.signal_dbm,
                            m.csq_rssi,
                            m.sim_used,
                            m.sim_size,
                            m.cpin,
                            m.modem_state,
                        ),
                    )
                    row = await cur.fetchone()
                    bound_pid = str(row["phone_id"]) if (row and row.get("phone_id")) else None
                    target_uri = make_agent_uri(sess.agent_id, mk)

                    # Auto-bind / auto-roam by IMSI if not yet bound to a phone profile
                    if not bound_pid and m.imsi:
                        await cur.execute(
                            """
                            SELECT phone_id, device_path
                            FROM sim
                            WHERE device_path = %s
                               OR (
                                   imsi = %s AND imsi <> ''
                                   AND (
                                       COALESCE(device_path, '') = ''
                                       OR device_path LIKE '/dev/%%'
                                       OR device_path LIKE 'agent://%%'
                                   )
                               )
                            ORDER BY (device_path = %s) DESC
                            LIMIT 1
                            """,
                            (target_uri, m.imsi, target_uri),
                        )
                        sim_row = await cur.fetchone()
                        if sim_row:
                            cand_pid = str(sim_row["phone_id"])
                            cand_dev = str(sim_row.get("device_path") or "").strip()
                            can_roam = True
                            parsed_prev = parse_agent_uri(cand_dev)
                            if parsed_prev and parsed_prev != (sess.agent_id, mk):
                                # Only auto-roam if the previous agent/modem is not currently online
                                if self.is_modem_online(parsed_prev[0], parsed_prev[1]):
                                    can_roam = False
                            if can_roam:
                                bound_pid = cand_pid
                                await cur.execute(
                                    "UPDATE agent_modem SET phone_id = NULL WHERE phone_id = %s AND NOT (agent_id = %s AND modem_key = %s)",
                                    (bound_pid, sess.agent_id, mk),
                                )
                                await cur.execute(
                                    "UPDATE agent_modem SET phone_id = %s WHERE agent_id = %s AND modem_key = %s",
                                    (bound_pid, sess.agent_id, mk),
                                )
                                if cand_dev != target_uri:
                                    await cur.execute(
                                        "UPDATE sim SET device_path = %s, updated_at = now() WHERE phone_id = %s",
                                        (target_uri, bound_pid),
                                    )
                                    reloaded_phones.add(bound_pid)

                    m.phone_id = bound_pid
                    if not was_modem_online:
                        newly_online_modems.append((mk, bound_pid))

                # If this was a full snapshot, mark any previously-seen modems not in seen_keys as offline
                if full_snapshot:
                    for old_mk, old_m in list(sess.modems.items()):
                        if old_mk not in seen_keys and old_m.online:
                            old_m.online = False
                            old_m.modem_state = "Unplugged"
                            await cur.execute(
                                "UPDATE agent_modem SET online = false, modem_state = 'Unplugged' WHERE agent_id = %s AND modem_key = %s",
                                (sess.agent_id, old_mk),
                            )
                            newly_offline_modems.append((old_mk, old_m.phone_id))
                            if old_m.phone_id:
                                reloaded_phones.add(old_m.phone_id)

                await conn.commit()

        for mk_on, pid_on in newly_online_modems:
            notification_service.fire_event(
                "modem.online",
                phone_id=pid_on,
                payload={"agent_id": sess.agent_id, "modem_key": mk_on, "status": "online"},
            )
        for mk_off, pid_off in newly_offline_modems:
            notification_service.fire_event(
                "modem.offline",
                phone_id=pid_off,
                payload={"agent_id": sess.agent_id, "modem_key": mk_off, "status": "offline", "reason": "unplugged"},
            )

        for pid in reloaded_phones:
            await modem_manager.reload_sim(pid)

        # Push live telemetry into active bound workers & phones table
        for mk in seen_keys:
            m = sess.modems.get(mk)
            if not m or not m.phone_id:
                continue
            w = modem_manager.workers.get(m.phone_id)
            if w is not None and w.is_agent and w.agent_id == sess.agent_id and w.modem_key == mk:
                w.network_state = m.network_state
                w.signal_dbm = m.signal_dbm
                w.csq_rssi = m.csq_rssi
                w.sim_used = m.sim_used
                w.sim_size = m.sim_size
                w.modem_state = m.modem_state or "Idle"
                w._connected = True
                w.active_state = "active"
                w.sub_state = "running"
                if not w.started_at:
                    w.started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                await w._update_telemetry_db(self.get_modem_telemetry(sess.agent_id, mk))
                w.wake_event.set()

        try:
            hub.broadcast(
                {
                    "type": "agent_telemetry",
                    "agent_id": sess.agent_id,
                    "online": True,
                    "modem_count": sum(1 for x in sess.modems.values() if x.online),
                }
            )
        except Exception:
            pass

    async def _handle_modem_detached(self, sess: AgentSession, modem_key: str, reason: str) -> None:
        m = sess.modems.get(modem_key)
        phone_id = m.phone_id if m else None
        if m is not None:
            m.online = False
            m.modem_state = "Unplugged"

        self._log_agent(sess.agent_id, f"Modem detached: {modem_key} ({reason})")
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    UPDATE agent_modem
                    SET online = false, modem_state = 'Unplugged'
                    WHERE agent_id = %s AND modem_key = %s
                    RETURNING phone_id
                    """,
                    (sess.agent_id, modem_key),
                )
                row = await cur.fetchone()
                if row and row.get("phone_id"):
                    phone_id = str(row["phone_id"])
                await conn.commit()

        if phone_id:
            from app.services.modem_manager import modem_manager

            w = modem_manager.workers.get(phone_id)
            if w is not None and w.is_agent and w.agent_id == sess.agent_id and w.modem_key == modem_key:
                w._connected = False
                w.active_state = "activating"
                w.sub_state = "waiting-device"
                w.modem_state = "Modem Disconnected"
                await w._mark_offline_db()

        try:
            hub.broadcast(
                {
                    "type": "agent_status",
                    "agent_id": sess.agent_id,
                    "modem_key": modem_key,
                    "phone_id": phone_id,
                    "online": False,
                }
            )
        except Exception:
            pass
        notification_service.fire_event(
            "modem.offline",
            phone_id=phone_id,
            payload={
                "agent_id": sess.agent_id,
                "modem_key": modem_key,
                "status": "offline",
                "reason": reason,
            },
        )

    async def _lookup_modem_phone_id(self, agent_id: str, modem_key: str) -> str | None:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "SELECT phone_id FROM agent_modem WHERE agent_id = %s AND modem_key = %s",
                    (agent_id, modem_key),
                )
                row = await cur.fetchone()
                if row and row.get("phone_id"):
                    return str(row["phone_id"])
        return None

    async def _handle_sms_received(self, sess: AgentSession, data: dict[str, Any]) -> dict[str, Any]:
        event_id = str(data.get("event_id") or "").strip()[:64]
        mk = str(data.get("modem_key") or data.get("imsi") or "").strip()
        sender = str(data.get("sender") or "Unknown").strip()[:64]
        text = str(data.get("text") or "")
        smsc = str(data.get("smsc") or "")[:20]
        coding_in = str(data.get("coding") or "")
        if coding_in not in ("Default_No_Compression", "Unicode_No_Compression", "8bit"):
            coding = "Default_No_Compression" if is_gsm7(text) else "Unicode_No_Compression"
        else:
            coding = coding_in
        rx_dt = _parse_iso_naive(data.get("received_at"))
        class_code = int(data.get("class_code", -1))
        parts_count = max(1, int(data.get("parts_count", 1)))

        m = sess.modems.get(mk)
        phone_id = m.phone_id if (m and m.phone_id) else await self._lookup_modem_phone_id(sess.agent_id, mk)
        target_phone_id = phone_id or mk or sess.agent_id

        # Notify cross-SIM loopback number discovery waiters immediately
        esp32_manager.notify_incoming_sms(target_phone_id, sender, text)

        # Idempotent insert gated by inbox_meta.source_event_id so retried events after dropped ACK never duplicate!
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                if event_id:
                    await cur.execute(
                        "SELECT inbox_id FROM inbox_meta WHERE source_event_id = %s LIMIT 1",
                        (event_id,),
                    )
                    dup = await cur.fetchone()
                    if dup:
                        return {
                            "type": "event_ack",
                            "event_id": event_id,
                            "ok": True,
                            "inbox_id": int(dup["inbox_id"]),
                            "deduplicated": True,
                        }

                await cur.execute(
                    """
                    INSERT INTO inbox (
                        "ReceivingDateTime", "Text", "SenderNumber", "Coding",
                        "UDH", "SMSCNumber", "Class", "TextDecoded", "RecipientID", "Processed"
                    )
                    VALUES (%s, '', %s, %s, '', %s, %s, %s, %s, false)
                    RETURNING "ID"
                    """,
                    (rx_dt, sender, coding, smsc, class_code, encrypt_sms_text(text, table="inbox"), target_phone_id),
                )
                new_row = await cur.fetchone()
                inbox_id = int(new_row["ID"])
                if event_id:
                    await cur.execute(
                        "UPDATE inbox_meta SET source_event_id = %s WHERE inbox_id = %s",
                        (event_id, inbox_id),
                    )
                await cur.execute(
                    'UPDATE phones SET "Received" = "Received" + %s, "UpdatedInDB" = LOCALTIMESTAMP(0) WHERE "ID" = %s',
                    (parts_count, target_phone_id),
                )
                await conn.commit()

        preview = text.replace("\n", " ")[:60]
        self._log_agent(sess.agent_id, f"[{mk}] Received SMS id={inbox_id} from {sender}: {preview}")
        if phone_id:
            from app.services.modem_manager import modem_manager

            w = modem_manager.workers.get(phone_id)
            if w is not None:
                w.log(f"Received SMS id={inbox_id} from {sender} ({parts_count} part(s), {len(text)} chars): {preview}")

        return {
            "type": "event_ack",
            "event_id": event_id,
            "ok": True,
            "inbox_id": inbox_id,
            "deduplicated": False,
        }

    async def _handle_delivery_report(self, sess: AgentSession, data: dict[str, Any]) -> dict[str, Any]:
        event_id = str(data.get("event_id") or "").strip()[:64]
        mk = str(data.get("modem_key") or data.get("imsi") or "").strip()
        m = sess.modems.get(mk)
        phone_id = m.phone_id if (m and m.phone_id) else await self._lookup_modem_phone_id(sess.agent_id, mk)

        report = {
            "MessageReference": int(data.get("tpmr", data.get("MessageReference", -1))),
            "Number": str(data.get("destination") or data.get("Number") or "").strip(),
            "Text": str(data.get("status_text") or data.get("Text") or "Delivered").strip(),
            "DeliveryStatus": int(data.get("delivery_status", data.get("DeliveryStatus", 0))),
            "SMSCDateTime": _parse_iso_naive(data.get("smsc_datetime")),
        }

        if phone_id:
            from app.services.modem_manager import modem_manager

            w = modem_manager.workers.get(phone_id)
            if w is not None:
                await w._process_status_reports([report])

        return {
            "type": "event_ack",
            "event_id": event_id,
            "ok": True,
        }

    # ------------------------------------------------------------------
    # Admin Listing, Updates, Key Rotation, Deletion & Number Discovery
    # ------------------------------------------------------------------

    async def list_agents(self) -> list[dict[str, Any]]:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT agent_id, label, hostname, machine_id, api_key_prefix,
                           os, arch, agent_version, local_ip, enabled, created_at, last_seen_at
                    FROM agent_host
                    ORDER BY agent_id ASC
                    """
                )
                host_rows = await cur.fetchall()
                await cur.execute(
                    """
                    SELECT m.*, s.label AS sim_label, s.color AS sim_color, s.active AS sim_active
                    FROM agent_modem m
                    LEFT JOIN sim s ON s.phone_id = m.phone_id
                    ORDER BY m.agent_id ASC, m.modem_key ASC
                    """
                )
                modem_rows = await cur.fetchall()

        modems_by_agent: dict[str, list[dict[str, Any]]] = {}
        for mr in modem_rows:
            aid = str(mr["agent_id"])
            mk = str(mr["modem_key"])
            sess = self.sessions.get(aid)
            agent_online = bool(sess and sess.is_online())
            rt = sess.modems.get(mk) if sess else None
            m_online = bool(agent_online and rt and rt.online)
            modems_by_agent.setdefault(aid, []).append(
                {
                    "agent_id": aid,
                    "modem_key": mk,
                    "device_uri": make_agent_uri(aid, mk),
                    "phone_id": mr["phone_id"],
                    "sim_label": mr["sim_label"] or mr["phone_id"] or "",
                    "sim_color": mr["sim_color"] or "#3b82f6",
                    "sim_active": bool(mr["sim_active"]) if mr["sim_active"] is not None else False,
                    "tty_path": (rt.tty_path if rt and rt.tty_path else mr["tty_path"]) or "",
                    "usb_vid": (rt.usb_vid if rt and rt.usb_vid else mr["usb_vid"]) or "",
                    "usb_pid": (rt.usb_pid if rt and rt.usb_pid else mr["usb_pid"]) or "",
                    "usb_product": (rt.usb_product if rt and rt.usb_product else mr["usb_product"]) or "",
                    "usb_path": (rt.usb_path if rt and rt.usb_path else mr["usb_path"]) or "",
                    "imsi": (rt.imsi if rt and rt.imsi else mr["imsi"]) or "",
                    "imei": (rt.imei if rt and rt.imei else mr["imei"]) or "",
                    "iccid": (rt.iccid if rt and rt.iccid else mr["iccid"]) or "",
                    "msisdn": (rt.msisdn if rt and rt.msisdn else mr["msisdn"]) or "",
                    "cpin": (rt.cpin if (m_online and rt) else mr["cpin"]) or "",
                    "net_code": (rt.net_code if (m_online and rt) else mr["net_code"]) or "",
                    "net_name": (rt.net_name if (m_online and rt) else mr["net_name"]) or "",
                    "network_state": rt.network_state if (m_online and rt) else "Offline",
                    "signal": rt.signal if (m_online and rt) else None,
                    "signal_dbm": rt.signal_dbm if (m_online and rt) else None,
                    "csq_rssi": rt.csq_rssi if (m_online and rt) else None,
                    "sim_used": rt.sim_used if (m_online and rt) else int(mr["sim_used"] or 0),
                    "sim_size": rt.sim_size if (m_online and rt) else int(mr["sim_size"] or 30),
                    "modem_state": rt.modem_state if (m_online and rt) else "Offline",
                    "online": m_online,
                    "last_seen_at": (
                        rt.last_seen_iso
                        if (rt and rt.last_seen_iso)
                        else (mr["last_seen_at"].isoformat() if mr["last_seen_at"] else None)
                    ),
                }
            )

        out: list[dict[str, Any]] = []
        for hr in host_rows:
            aid = str(hr["agent_id"])
            sess = self.sessions.get(aid)
            online = bool(sess and sess.is_online())
            transport = "ws" if (sess and sess.ws is not None) else ("http" if online else "offline")
            agent_modems = modems_by_agent.get(aid, [])
            out.append(
                {
                    "agent_id": aid,
                    "label": hr["label"] or aid,
                    "hostname": (sess.hostname if sess and sess.hostname else hr["hostname"]) or "",
                    "machine_id": hr["machine_id"] or "",
                    "api_key_prefix": hr["api_key_prefix"] or "",
                    "os": (sess.os if sess and sess.os else hr["os"]) or "",
                    "arch": (sess.arch if sess and sess.arch else hr["arch"]) or "",
                    "agent_version": (sess.agent_version if sess and sess.agent_version else hr["agent_version"]) or "",
                    "local_ip": (sess.local_ip if sess and sess.local_ip else hr["local_ip"]) or "",
                    "uptime_sec": sess.uptime_sec if (online and sess) else None,
                    "enabled": bool(hr["enabled"]),
                    "online": online,
                    "transport": transport,
                    "modem_count": len(agent_modems),
                    "online_modem_count": sum(1 for x in agent_modems if x["online"]),
                    "modems": agent_modems,
                    "created_at": hr["created_at"].isoformat() if hr["created_at"] else None,
                    "last_seen_at": (
                        sess.last_seen_iso
                        if (sess and sess.last_seen_iso)
                        else (hr["last_seen_at"].isoformat() if hr["last_seen_at"] else None)
                    ),
                }
            )
        return out

    async def list_modems(self) -> list[dict[str, Any]]:
        agents = await self.list_agents()
        flat: list[dict[str, Any]] = []
        for a in agents:
            for m in a["modems"]:
                flat.append({**m, "agent_label": a["label"], "agent_online": a["online"]})
        return flat

    async def update_agent(
        self,
        agent_id: str,
        label: str | None = None,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        aid = agent_id.strip()
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT agent_id, label, enabled FROM agent_host WHERE agent_id = %s", (aid,))
                row = await cur.fetchone()
                if not row:
                    raise KeyError(f"Agent '{aid}' not found")
                new_label = label.strip()[:120] if label is not None else row["label"]
                new_enabled = bool(enabled) if enabled is not None else bool(row["enabled"])
                await cur.execute(
                    "UPDATE agent_host SET label = %s, enabled = %s WHERE agent_id = %s",
                    (new_label, new_enabled, aid),
                )
                await conn.commit()

        if enabled is False:
            sess = self.sessions.get(aid)
            if sess and sess.ws is not None:
                try:
                    await sess.ws.close(code=4403)
                except Exception:
                    pass
        return {"ok": True, "agent_id": aid, "label": new_label, "enabled": new_enabled}

    async def rotate_agent_key(
        self,
        agent_id: str,
        server_origin: str = "https://sms.example.com",
    ) -> dict[str, Any]:
        aid = agent_id.strip()
        raw_key, key_hash, key_prefix = generate_agent_api_key()
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    UPDATE agent_host
                    SET api_key_hash = %s, api_key_prefix = %s
                    WHERE agent_id = %s
                    RETURNING agent_id, label
                    """,
                    (key_hash, key_prefix, aid),
                )
                row = await cur.fetchone()
                if not row:
                    raise KeyError(f"Agent '{aid}' not found")
                await conn.commit()

        sess = self.sessions.get(aid)
        if sess and sess.ws is not None:
            try:
                await sess.ws.close(code=4401)
            except Exception:
                pass
        ws_url, http_base = _build_agent_urls(server_origin)
        origin = server_origin.rstrip("/")
        return {
            "ok": True,
            "agent_id": aid,
            "label": row["label"],
            "api_key": raw_key,
            "api_key_prefix": key_prefix,
            "ws_url": ws_url,
            "http_base": http_base,
            "run_command": f"rasp-sms-agent --server {origin} --agent-id {aid} --api-key {raw_key}",
        }

    async def delete_agent(self, agent_id: str) -> bool:
        aid = agent_id.strip()
        sess = self.sessions.pop(aid, None)
        if sess and sess.ws is not None:
            try:
                await sess.ws.close(code=1000)
            except Exception:
                pass

        detached_phones: list[str] = []
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT phone_id FROM agent_modem WHERE agent_id = %s AND phone_id IS NOT NULL", (aid,))
                detached_phones = [str(r["phone_id"]) for r in await cur.fetchall()]
                await cur.execute(
                    "UPDATE sim SET device_path = '', updated_at = now() WHERE device_path LIKE %s",
                    (f"agent://{aid}/%",),
                )
                await cur.execute("DELETE FROM agent_host WHERE agent_id = %s RETURNING agent_id", (aid,))
                row = await cur.fetchone()
                await conn.commit()

        from app.services.modem_manager import modem_manager

        for pid in detached_phones:
            await modem_manager.reload_sim(pid)
        return row is not None

    async def discover_phone_number(
        self,
        agent_id: str,
        modem_key: str,
        peer_phone_id: str | None = None,
        target_number: str | None = None,
        ussd_code: str | None = None,
        allow_ussd: bool = True,
        allow_call: bool = True,
        allow_sms: bool = True,
        write_to_sim: bool = False,
    ) -> dict[str, Any]:
        """5-stage MSISDN discovery waterfall for any Go-agent USB modem."""
        aid = agent_id.strip()
        mk = modem_key.strip()
        if not self.is_modem_online(aid, mk):
            raise RuntimeError(f"Agent modem '{aid}/{mk}' is offline")

        m = self.get_modem_runtime(aid, mk)
        assert m is not None

        steps: list[dict[str, Any]] = []
        discovered: str | None = None
        winning_method: str | None = None

        async def _send_at(cmd: str, timeout_ms: int = 4000, wait_s: float = 12.0) -> str:
            res = await self.dispatch_command(
                aid,
                "at",
                modem_key=mk,
                payload={"command": cmd, "timeout_ms": timeout_ms},
                timeout=wait_s,
                raise_on_error=False,
            )
            return str(res.get("response") or "").strip()

        # Stage 1: AT+CNUM
        t0 = time.monotonic()
        try:
            resp = await _send_at("AT+CNUM", 4000)
            num = _extract_cnum_or_cpbr_number(resp)
            steps.append(
                {
                    "method": "cnum",
                    "label": "1. SIM Own Number (AT+CNUM)",
                    "status": "found" if num else "empty",
                    "number": num,
                    "detail": resp or "(empty)",
                    "duration_ms": int((time.monotonic() - t0) * 1000),
                }
            )
            if num:
                discovered, winning_method = num, "cnum"
        except Exception as exc:
            steps.append(
                {
                    "method": "cnum",
                    "label": "1. SIM Own Number (AT+CNUM)",
                    "status": "error",
                    "number": None,
                    "detail": str(exc),
                    "duration_ms": int((time.monotonic() - t0) * 1000),
                }
            )

        # Stage 2: SIM ON phonebook + EF_MSISDN (0x6F40)
        if not discovered:
            t0 = time.monotonic()
            try:
                await _send_at('AT+CPBS="ON"', 2500)
                cpbr = await _send_at("AT+CPBR=1,4", 3500)
                await _send_at('AT+CPBS="SM"', 2500)
                num = _extract_cnum_or_cpbr_number(cpbr)
                method_tag = "cpbs_on"
                detail = cpbr or "(empty)"
                if not num:
                    crsm = await _send_at("AT+CRSM=178,28480,1,4,28", 3500)
                    num = _decode_ef_msisdn_hex(crsm)
                    if num:
                        method_tag = "ef_msisdn"
                    detail = f"CPBR: {cpbr or '(empty)'} | CRSM(0x6F40): {crsm or '(empty)'}"
                steps.append(
                    {
                        "method": method_tag,
                        "label": "2. SIM ON Phonebook & EF_MSISDN (AT+CPBR / AT+CRSM)",
                        "status": "found" if num else "empty",
                        "number": num,
                        "detail": detail,
                        "duration_ms": int((time.monotonic() - t0) * 1000),
                    }
                )
                if num:
                    discovered, winning_method = num, method_tag
            except Exception as exc:
                steps.append(
                    {
                        "method": "ef_msisdn",
                        "label": "2. SIM ON Phonebook & EF_MSISDN (AT+CPBR / AT+CRSM)",
                        "status": "error",
                        "number": None,
                        "detail": str(exc),
                        "duration_ms": int((time.monotonic() - t0) * 1000),
                    }
                )

        # Stage 3: Carrier USSD
        if not discovered and allow_ussd:
            codes = [ussd_code.strip()] if (ussd_code and ussd_code.strip()) else []
            if not codes:
                mcc_mnc = m.imsi[:5] if len(m.imsi) >= 5 else ""
                codes = list(CARRIER_MSISDN_USSD_CODES.get(mcc_mnc, ["*#100#", "*100#"]))
            t0 = time.monotonic()
            notes: list[str] = []
            for code in codes:
                try:
                    u_res = await self.dispatch_command(
                        aid,
                        "ussd",
                        modem_key=mk,
                        payload={"code": code, "timeout_ms": 18000},
                        timeout=22.0,
                        raise_on_error=False,
                    )
                    raw_u = str(u_res.get("response") or "").strip()
                    num, readable = _extract_ussd_number(raw_u)
                    notes.append(f"{code} -> {readable[:120] or '(no reply)'}")
                    if num:
                        discovered, winning_method = num, "ussd"
                        break
                except Exception as exc:
                    notes.append(f"{code} -> error: {exc}")
            steps.append(
                {
                    "method": "ussd",
                    "label": "3. Carrier USSD Query (AT+CUSD)",
                    "status": "found" if discovered else "empty",
                    "number": discovered,
                    "detail": " | ".join(notes) or "(no codes tried)",
                    "duration_ms": int((time.monotonic() - t0) * 1000),
                }
            )

        peer_pid, _ = await esp32_manager._select_discovery_peer(m.phone_id, explicit_peer=peer_phone_id)
        raw_target = (target_number or "").strip() or (peer_pid or "")
        dial_target = _format_dial_target(raw_target, caller_imsi=m.imsi) if raw_target else ""

        # Stage 4: Missed Call Loopback
        if not discovered and allow_call and dial_target and peer_pid:
            t0 = time.monotonic()
            loop = asyncio.get_running_loop()
            call_fut: asyncio.Future[str] = loop.create_future()
            esp32_manager._call_waiters.setdefault(peer_pid, []).append(call_fut)
            try:
                dial_resp = await _send_at(f"ATD{dial_target};", 6000, wait_s=12.0)
                if "ERROR" in dial_resp.upper() or "NO CARRIER" in dial_resp.upper():
                    steps.append(
                        {
                            "method": "missed_call",
                            "label": "4. Missed Call Loopback (ATD + Peer +CLIP)",
                            "status": "error",
                            "number": None,
                            "detail": f"Dial rejected: {dial_resp}",
                            "duration_ms": int((time.monotonic() - t0) * 1000),
                        }
                    )
                else:
                    try:
                        caller_num = await asyncio.wait_for(call_fut, timeout=11.0)
                        discovered, winning_method = caller_num, "missed_call"
                        steps.append(
                            {
                                "method": "missed_call",
                                "label": "4. Missed Call Loopback (ATD + Peer +CLIP)",
                                "status": "found",
                                "number": caller_num,
                                "detail": f"Captured +CLIP '{caller_num}' on peer SIM {peer_pid}",
                                "duration_ms": int((time.monotonic() - t0) * 1000),
                            }
                        )
                    except asyncio.TimeoutError:
                        steps.append(
                            {
                                "method": "missed_call",
                                "label": "4. Missed Call Loopback (ATD + Peer +CLIP)",
                                "status": "empty",
                                "number": None,
                                "detail": f"Timed out waiting for +CLIP on peer {peer_pid}",
                                "duration_ms": int((time.monotonic() - t0) * 1000),
                            }
                        )
            finally:
                try:
                    await _send_at("ATH", 2500, wait_s=6.0)
                except Exception:
                    pass
                waiters = esp32_manager._call_waiters.get(peer_pid, [])
                esp32_manager._call_waiters[peer_pid] = [f for f in waiters if f is not call_fut and not f.done()]

        # Stage 5: SMS Loopback
        if not discovered and allow_sms and dial_target and peer_pid:
            t0 = time.monotonic()
            token = f"DISCOVER-{secrets.token_hex(3).upper()}"
            loop = asyncio.get_running_loop()
            sms_fut: asyncio.Future[str] = loop.create_future()
            esp32_manager._sms_waiters.append((peer_pid, token, sms_fut))
            try:
                await self.send_sms_via_agent(aid, mk, dial_target, f"RaspSMS number check {token}", False, timeout=35.0)
                sender_num = await asyncio.wait_for(sms_fut, timeout=35.0)
                discovered, winning_method = sender_num, "sms_loopback"
                steps.append(
                    {
                        "method": "sms_loopback",
                        "label": "5. SMS Loopback Probe (Final Fallback)",
                        "status": "found",
                        "number": sender_num,
                        "detail": f"Received probe {token} on peer {peer_pid} from '{sender_num}'",
                        "duration_ms": int((time.monotonic() - t0) * 1000),
                    }
                )
            except Exception as exc:
                steps.append(
                    {
                        "method": "sms_loopback",
                        "label": "5. SMS Loopback Probe (Final Fallback)",
                        "status": "empty" if isinstance(exc, asyncio.TimeoutError) else "error",
                        "number": None,
                        "detail": str(exc) or "Timed out waiting for SMS loopback",
                        "duration_ms": int((time.monotonic() - t0) * 1000),
                    }
                )
            finally:
                esp32_manager._sms_waiters = [w for w in esp32_manager._sms_waiters if w[2] is not sms_fut and not w[2].done()]

        wrote_to_sim = False
        if discovered and write_to_sim:
            try:
                num_type = 145 if discovered.startswith("+") else 129
                await _send_at('AT+CSCS="GSM"', 2000)
                await _send_at('AT+CPBS="ON"', 2500)
                w_resp = await _send_at(f'AT+CPBW=1,"{discovered}",{num_type},"Own"', 3000)
                await _send_at('AT+CPBS="SM"', 2500)
                wrote_to_sim = "OK" in w_resp.upper()
            except Exception:
                wrote_to_sim = False

        if discovered:
            m.msisdn = discovered
            async with get_conn() as conn:
                async with conn.cursor() as cur:
                    await cur.execute(
                        "UPDATE agent_modem SET msisdn = %s WHERE agent_id = %s AND modem_key = %s",
                        (discovered, aid, mk),
                    )
                    await conn.commit()

        return {
            "ok": True,
            "found": bool(discovered),
            "agent_id": aid,
            "modem_key": mk,
            "phone_number": discovered,
            "method": winning_method,
            "peer_phone_id": peer_pid,
            "dial_target": dial_target or None,
            "wrote_to_sim": wrote_to_sim,
            "steps": steps,
        }


agent_manager = AgentManager()

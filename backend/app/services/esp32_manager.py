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

from app.db import get_conn
from app.services.events import hub
from app.services.notification_service import notification_service
from app.services.sms_crypto import decrypt_sms_text_safe, encrypt_sms_text
from app.services.multipart import (
    decode_deliver_pdu,
    is_gsm7,
    rescue_legacy_esp32_gsm7_text,
    rescue_legacy_esp32_sender,
    split_multipart,
)

logger = logging.getLogger("sms.esp32_manager")

NODE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{2,64}$")
PHONE_ID_RE = re.compile(r"^[0-9A-Za-z_+-]{2,32}$")
HTTP_ONLINE_WINDOW_SEC = 65.0
SIM_ARCHIVE_RETENTION_DAYS = 90


def _fnv1a32_hex(text: str) -> str:
    """Compute 32-bit FNV-1a lowercase 8-hex digest matching firmware pdu_core::fnv1a32 (U7)."""
    h = 2166136261
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return f"{h:08x}"

# Carrier "show my number" USSD codes by MCC+MNC or operator keyword
CARRIER_MSISDN_USSD_CODES: dict[str, list[str]] = {
    "20201": ["*133#", "*#100#"],
    "20202": ["*133#", "*#100#"],
    "20205": ["*#100#", "*100#"],
    "20209": ["*#100#", "*100#"],
    "20210": ["*#100#", "*100#"],
    "27205": ["*#100#", "*100#"],
    "27211": ["*#100#", "*100#"],
    "23415": ["*#100#"],
    "23410": ["*#100#"],
    "23430": ["*#100#"],
    "26201": ["*135#"],
    "26202": ["*#100#"],
}


def _decode_ucs2_hex_if_needed(text: str) -> str:
    """Decode SIM800 UCS-2 big-endian hex string (e.g. from +CUSD) if applicable."""
    s = (text or "").strip()
    if len(s) >= 8 and len(s) % 4 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", s):
        try:
            decoded = bytes.fromhex(s).decode("utf-16-be")
            if any(ch.isalnum() for ch in decoded):
                return decoded
        except Exception:
            pass
    return s


def _normalize_discovered_number(raw: str) -> str | None:
    """Normalize and validate an extracted MSISDN (returns E.164 or national digits)."""
    s = re.sub(r"[\s().-]", "", (raw or "").strip())
    if not s:
        return None
    if s.startswith("00") and len(s) >= 11:
        s = "+" + s[2:]
    m = re.fullmatch(r"\+?\d{9,15}", s)
    if not m:
        return None
    digits = s.lstrip("+")
    # Reject obvious timestamps (e.g. 20261211...) or 15-digit IMSIs with no '+'
    if not s.startswith("+") and len(digits) == 15 and digits[:3] in ("202", "234", "262", "272", "310"):
        return None
    if digits.startswith("2026") and len(digits) >= 12:
        return None
    return s


def _extract_cnum_or_cpbr_number(resp: str) -> str | None:
    """Extract phone number from AT+CNUM (+CNUM: ...) or AT+CPBR (+CPBR: ...) reply."""
    for line in (resp or "").splitlines():
        u = line.strip()
        if u.upper().startswith("+CNUM:") or u.upper().startswith("+CPBR:"):
            # Quoted fields: +CNUM: "alpha","number",type  or  +CPBR: 1,"number",type,"alpha"
            quoted = re.findall(r'"([^"]*)"', u)
            for q in quoted:
                cand = _normalize_discovered_number(_decode_ucs2_hex_if_needed(q))
                if cand:
                    return cand
    return None


def _decode_ef_msisdn_hex(crsm_resp: str) -> str | None:
    """Decode 3GPP TS 31.102 EF_MSISDN (0x6F40) BCD record from AT+CRSM response."""
    m = re.search(r'\+CRSM:\s*144\s*,\s*0\s*,\s*"?([0-9A-Fa-f]{28,})"?', crsm_resp or "")
    if not m:
        return None
    try:
        raw = bytes.fromhex(m.group(1))
    except ValueError:
        return None
    if len(raw) < 14:
        return None
    # Fixed trailing 14-byte structure in EF_MSISDN regardless of Alpha-ID length
    tail = raw[-14:]
    bcd_len = tail[0]
    if bcd_len == 0xFF or bcd_len < 2 or bcd_len > 11:
        return None
    ton_npi = tail[1]
    is_intl = (ton_npi & 0x70) == 0x10
    digits: list[str] = []
    for b in tail[2 : 1 + bcd_len]:
        lo = b & 0x0F
        hi = (b >> 4) & 0x0F
        if lo < 10:
            digits.append(str(lo))
        elif lo == 0x0F:
            break
        if hi < 10:
            digits.append(str(hi))
        elif hi == 0x0F:
            break
    candidate = ("+" if is_intl else "") + "".join(digits)
    return _normalize_discovered_number(candidate)


def _extract_ussd_number(resp: str) -> tuple[str | None, str]:
    """Extract readable text and any phone number from SIM800 +CUSD response."""
    text_out = (resp or "").strip()
    m = re.search(r'\+CUSD:\s*\d+\s*,\s*"([^"]+)"', resp or "")
    if m:
        text_out = _decode_ucs2_hex_if_needed(m.group(1))
    # Prefer international numbers (+CC...) first, then 10-12 digit mobile numbers
    for pat in (r"\+\d{9,15}", r"\b00\d{9,14}\b", r"\b69\d{8}\b", r"\b0[678]\d{8,9}\b", r"\b\d{10,13}\b"):
        for match in re.finditer(pat, text_out):
            cand = _normalize_discovered_number(match.group(0))
            if cand:
                return cand, text_out
    return None, text_out


def _format_dial_target(peer_number: str, caller_imsi: str = "") -> str:
    """Format a peer SIM number for reliable dialing/SMS (adds +30 for 10-digit Greek mobiles)."""
    clean = re.sub(r"[\s().-]", "", (peer_number or "").strip())
    if clean.startswith("+"):
        return clean
    if clean.startswith("00") and len(clean) >= 11:
        return "+" + clean[2:]
    if len(clean) == 10 and clean.startswith("69"):
        return "+30" + clean
    return clean

# GSM network lookup fallback for common MCC+MNC codes
GSM_NETWORK_NAMES: dict[str, str] = {
    "20201": "Cosmote",
    "20202": "Cosmote",
    "20205": "Vodafone GR",
    "20209": "Nova",
    "20210": "Nova",
    "23410": "O2",
    "23415": "Vodafone",
    "23430": "EE",
    "26201": "Telekom",
    "26202": "Vodafone",
    "310260": "T-Mobile",
}


def hash_api_key(raw_key: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", raw_key.encode("utf-8"), b"rasp-sms-esp32-key-v1", 100_000
    ).hex()


def generate_api_key() -> tuple[str, str, str]:
    """Return (raw_key, key_hash, key_prefix)."""
    raw = f"tcall_{secrets.token_urlsafe(24)}"
    return raw, hash_api_key(raw), raw[:12]


@dataclass
class Esp32Session:
    node_id: str
    phone_id: str | None = None
    ws: WebSocket | None = None
    transport: str = "offline"  # 'ws' | 'http' | 'offline'
    connected_at: str | None = None
    last_seen_mono: float = 0.0
    last_seen_iso: str | None = None
    board_revision: str = "auto"
    pmu_chip: str = ""
    firmware_version: str = ""
    fw_seq: int | None = None
    ota_pending_verify: bool | None = None
    signed_ota_enforced: bool | None = None
    ota_seq_cleared: bool = False
    mac_address: str = ""
    local_ip: str = ""
    wifi_ssid: str = ""
    wifi_rssi: int | None = None
    free_heap: int | None = None
    uptime_sec: int | None = None
    battery_mv: int | None = None
    battery_pct: int | None = None
    charging: bool = False
    usb_power: bool | None = None
    battery_full: bool = False
    battery_present: bool | None = None
    vbus_mv: int | None = None
    battery_ma: int | None = None
    sim_vbat_mv: int | None = None
    power_source: str = ""
    imei: str = ""
    imsi: str = ""
    iccid: str = ""
    net_code: str = ""
    net_name: str = ""
    network_state: str = "Searching..."
    signal: int = 0
    signal_dbm: int | None = None
    csq_rssi: int | None = None
    sim_used: int = 0
    sim_size: int = 30
    modem_state: str = "Idle"
    modem_ready: bool = False
    cpin: str = ""
    creg: str = ""
    gateway_ip: str = ""
    subnet_mask: str = ""
    dns1: str = ""
    dns2: str = ""
    cfg_static_ip: str = ""
    cfg_gateway: str = ""
    cfg_subnet: str = ""
    cfg_dns1: str = ""
    cfg_dns2: str = ""
    ap_ip: str = ""
    ws_url: str = ""
    http_base: str = ""
    tls_insecure: bool = True
    has_custom_ca: bool = False
    custom_ca_len: int = 0
    has_ap_pass: bool = False
    last_ws_error: str = ""
    ntp_synced: bool = False
    ntp_server_1: str = "pool.ntp.org"
    ntp_server_2: str = "time.cloudflare.com"
    ntp_tz: str = "UTC0"
    time_local: str = ""
    time_utc: str = ""
    boot_reason: str = ""
    stack_hwm_bytes: int | None = None
    nvs_used_entries: int | None = None
    nvs_available_entries: int | None = None
    offline_reboots: int = 0
    sms_quarantined_count: int = 0
    sms_config_error: str = ""
    last_power_urc: str = ""
    at_fail_streak: int = 0
    hard_resets: int = 0
    cell_resets: int = 0
    last_wdt_event: str = ""
    locating: bool = False
    locate_remaining_sec: int = 0
    modem_cooldown: bool = False
    modem_cooldown_remaining_sec: int = 0
    pending_commands: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=100))
    pending_futures: dict[str, asyncio.Future[dict[str, Any]]] = field(default_factory=dict)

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

    def endpoint_label(self) -> str | None:
        if not self.is_online():
            return None
        proto = "WS" if self.ws is not None else "HTTP"
        ip_part = self.local_ip or self.node_id
        rssi_part = f" ({self.wifi_rssi} dBm)" if self.wifi_rssi is not None else ""
        return f"{proto} {ip_part}{rssi_part}"


class Esp32Manager:
    """Manages LILYGO T-Call ESP32 SIM800L/C remote relay nodes (WebSocket + HTTP fallback)."""

    def __init__(self) -> None:
        self.sessions: dict[str, Esp32Session] = {}
        self._cmd_seq: int = 0
        self._call_waiters: dict[str, list[asyncio.Future[str]]] = {}
        self._sms_waiters: list[tuple[str | None, str, asyncio.Future[str]]] = []

    def notify_incoming_call(self, phone_id: str | None, caller: str) -> None:
        """Resolve any pending missed-call phone-number discovery waiters on `phone_id`."""
        clean_caller = _normalize_discovered_number(caller) or (caller or "").strip()
        if not clean_caller or sum(ch.isdigit() for ch in clean_caller) < 7:
            return
        keys = [k for k in (phone_id, "*") if k]
        for key in keys:
            waiters = self._call_waiters.get(key)
            if not waiters:
                continue
            remaining: list[asyncio.Future[str]] = []
            for fut in waiters:
                if not fut.done():
                    fut.set_result(clean_caller)
                else:
                    remaining.append(fut)
            if remaining:
                self._call_waiters[key] = remaining
            else:
                self._call_waiters.pop(key, None)

    def notify_incoming_sms(self, phone_id: str | None, sender: str, text: str) -> None:
        """Resolve any pending SMS-loopback phone-number discovery waiters matching `token`."""
        if not self._sms_waiters or not text:
            return
        clean_sender = _normalize_discovered_number(sender) or (sender or "").strip()
        if not clean_sender:
            return
        remaining: list[tuple[str | None, str, asyncio.Future[str]]] = []
        for target_pid, token, fut in self._sms_waiters:
            if fut.done():
                continue
            if token in text and (target_pid is None or target_pid == phone_id):
                fut.set_result(clean_sender)
            else:
                remaining.append((target_pid, token, fut))
        self._sms_waiters = remaining

    def _next_cmd_id(self, node_id: str) -> str:
        self._cmd_seq += 1
        return f"{node_id}-{int(time.time() * 1000)}-{self._cmd_seq}"

    def get_or_create_session(self, node_id: str, phone_id: str | None = None) -> Esp32Session:
        sess = self.sessions.get(node_id)
        if sess is None:
            sess = Esp32Session(node_id=node_id, phone_id=phone_id)
            self.sessions[node_id] = sess
        elif phone_id is not None:
            sess.phone_id = phone_id
        return sess

    def is_node_online(self, node_id: str | None) -> bool:
        if not node_id:
            return False
        sess = self.sessions.get(node_id)
        return bool(sess and sess.is_online())

    def get_node_endpoint_label(self, node_id: str | None) -> str | None:
        if not node_id:
            return None
        sess = self.sessions.get(node_id)
        return sess.endpoint_label() if sess else None

    def get_node_telemetry(self, node_id: str) -> dict[str, Any]:
        sess = self.get_or_create_session(node_id)
        return {
            "imei": sess.imei or f"ESP32-{node_id}",
            "imsi": sess.imsi,
            "iccid": sess.iccid,
            "net_code": sess.net_code,
            "net_name": sess.net_name,
            "network_state": sess.network_state,
            "signal": sess.signal,
            "signal_dbm": sess.signal_dbm,
            "csq_rssi": sess.csq_rssi,
            "sim_used": sess.sim_used,
            "sim_size": sess.sim_size,
            "battery": sess.battery_pct if sess.battery_pct is not None else 0,
            "battery_mv": sess.battery_mv,
            "battery_pct": sess.battery_pct,
            "charging": sess.charging,
            "usb_power": sess.usb_power,
            "battery_full": sess.battery_full,
            "battery_present": sess.battery_present,
            "vbus_mv": sess.vbus_mv,
            "battery_ma": sess.battery_ma,
            "sim_vbat_mv": sess.sim_vbat_mv,
            "power_source": sess.power_source,
            "wifi_rssi": sess.wifi_rssi,
            "pmu_chip": sess.pmu_chip,
        }

    async def ensure_esp32_tables(self) -> None:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS esp32_node (
                        node_id varchar(64) PRIMARY KEY,
                        label varchar(120) NOT NULL DEFAULT '',
                        phone_id varchar(32) REFERENCES sim(phone_id) ON DELETE SET NULL,
                        api_key_hash char(64) NOT NULL,
                        api_key_prefix varchar(16) NOT NULL DEFAULT '',
                        board_revision varchar(32) NOT NULL DEFAULT 'auto',
                        pmu_chip varchar(32) NOT NULL DEFAULT '',
                        firmware_version varchar(32) NOT NULL DEFAULT '',
                        mac_address varchar(32) NOT NULL DEFAULT '',
                        local_ip varchar(64) NOT NULL DEFAULT '',
                        wifi_ssid varchar(64) NOT NULL DEFAULT '',
                        wifi_rssi integer,
                        free_heap integer,
                        uptime_sec bigint,
                        battery_mv integer,
                        battery_pct integer,
                        charging boolean NOT NULL DEFAULT false,
                        imei varchar(32) NOT NULL DEFAULT '',
                        imsi varchar(35) NOT NULL DEFAULT '',
                        iccid varchar(32) NOT NULL DEFAULT '',
                        created_at timestamptz NOT NULL DEFAULT now(),
                        last_seen_at timestamptz
                    );
                    CREATE INDEX IF NOT EXISTS esp32_node_phone_idx ON esp32_node (phone_id);
                    ALTER TABLE esp32_node ADD COLUMN IF NOT EXISTS fw_seq integer;
                    ALTER TABLE esp32_node ADD COLUMN IF NOT EXISTS ota_pending_verify boolean;
                    ALTER TABLE esp32_node ADD COLUMN IF NOT EXISTS signed_ota_enforced boolean;
                    CREATE TABLE IF NOT EXISTS esp32_sim_archive (
                        id bigserial PRIMARY KEY,
                        node_id varchar(64) NOT NULL,
                        phone_id varchar(32) NULL,
                        sim_slot integer NOT NULL,
                        pdu_hash varchar(16) NOT NULL,
                        raw_pdu text NOT NULL,
                        sender varchar(64) NOT NULL DEFAULT '',
                        text_decoded text NOT NULL DEFAULT '',
                        source varchar(32) NOT NULL DEFAULT 'flush_sim_recovered',
                        archived_at timestamptz NOT NULL DEFAULT now()
                    );
                    CREATE UNIQUE INDEX IF NOT EXISTS esp32_sim_archive_node_slot_hash_idx
                        ON esp32_sim_archive (node_id, sim_slot, pdu_hash);
                    CREATE INDEX IF NOT EXISTS esp32_sim_archive_node_dt_idx
                        ON esp32_sim_archive (node_id, archived_at DESC);
                    """
                )
                await conn.commit()

    async def authenticate_node(self, node_id: str, raw_key: str) -> dict[str, Any] | None:
        if not node_id or not raw_key:
            return None
        candidate_hash = hash_api_key(raw_key.strip())
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT node_id, label, phone_id, api_key_hash, board_revision
                    FROM esp32_node
                    WHERE node_id = %s
                    """,
                    (node_id,),
                )
                row = await cur.fetchone()
        if not row:
            return None
        stored_hash = str(row["api_key_hash"] or "").strip()
        if not hmac.compare_digest(stored_hash, candidate_hash):
            return None
        return dict(row)

    async def list_nodes(self) -> list[dict[str, Any]]:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT
                        n.node_id, n.label, n.phone_id, n.api_key_prefix,
                        n.board_revision, n.pmu_chip, n.firmware_version,
                        n.fw_seq, n.ota_pending_verify, n.signed_ota_enforced,
                        n.mac_address, n.local_ip, n.wifi_ssid, n.wifi_rssi,
                        n.free_heap, n.uptime_sec, n.battery_mv, n.battery_pct,
                        n.charging, n.imei, n.imsi, n.iccid,
                        n.created_at, n.last_seen_at,
                        s.label AS sim_label, s.color AS sim_color, s.active AS sim_active
                    FROM esp32_node n
                    LEFT JOIN sim s ON s.phone_id = n.phone_id
                    ORDER BY n.node_id ASC
                    """
                )
                rows = await cur.fetchall()

        result: list[dict[str, Any]] = []
        for r in rows:
            nid = str(r["node_id"])
            sess = self.sessions.get(nid)
            online = bool(sess and sess.is_online())
            transport = "ws" if (sess and sess.ws is not None) else ("http" if online else "offline")
            result.append(
                {
                    "node_id": nid,
                    "label": r["label"] or nid,
                    "phone_id": r["phone_id"],
                    "sim_label": r["sim_label"] or r["phone_id"] or "",
                    "sim_color": r["sim_color"] or "#3b82f6",
                    "sim_active": bool(r["sim_active"]) if r["sim_active"] is not None else False,
                    "device_uri": f"esp32://{nid}",
                    "api_key_prefix": r["api_key_prefix"],
                    "board_revision": (sess.board_revision if sess and sess.board_revision != "auto" else r["board_revision"]) or "auto",
                    "pmu_chip": (sess.pmu_chip if sess and sess.pmu_chip else r["pmu_chip"]) or "",
                    "firmware_version": (sess.firmware_version if sess and sess.firmware_version else r["firmware_version"]) or "",
                    "fw_seq": (
                        None
                        if (sess and sess.ota_seq_cleared)
                        else (sess.fw_seq if (sess and sess.fw_seq is not None) else r.get("fw_seq"))
                    ),
                    "ota_pending_verify": (
                        None
                        if (sess and sess.ota_seq_cleared)
                        else (
                            sess.ota_pending_verify
                            if (sess and sess.ota_pending_verify is not None)
                            else r.get("ota_pending_verify")
                        )
                    ),
                    "signed_ota_enforced": sess.signed_ota_enforced if (sess and sess.signed_ota_enforced is not None) else r.get("signed_ota_enforced"),
                    "mac_address": (sess.mac_address if sess and sess.mac_address else r["mac_address"]) or "",
                    "local_ip": (sess.local_ip if sess and sess.local_ip else r["local_ip"]) or "",
                    "wifi_ssid": (sess.wifi_ssid if sess and sess.wifi_ssid else r["wifi_ssid"]) or "",
                    "wifi_rssi": sess.wifi_rssi if (sess and sess.wifi_rssi is not None) else r["wifi_rssi"],
                    "free_heap": sess.free_heap if (sess and sess.free_heap is not None) else r["free_heap"],
                    "uptime_sec": sess.uptime_sec if (sess and sess.uptime_sec is not None) else r["uptime_sec"],
                    "battery_mv": sess.battery_mv if (sess and sess.battery_mv is not None) else r["battery_mv"],
                    "battery_pct": sess.battery_pct if (sess and sess.battery_pct is not None) else r["battery_pct"],
                    "charging": sess.charging if (sess and sess.last_seen_mono > 0) else bool(r["charging"]),
                    "usb_power": sess.usb_power if sess else None,
                    "battery_full": sess.battery_full if sess else False,
                    "battery_present": sess.battery_present if sess else None,
                    "vbus_mv": sess.vbus_mv if sess else None,
                    "battery_ma": sess.battery_ma if sess else None,
                    "sim_vbat_mv": sess.sim_vbat_mv if sess else None,
                    "power_source": sess.power_source if sess else "",
                    "imei": (sess.imei if (online and sess) else (sess.imei if sess and sess.imei else r["imei"])) or "",
                    "imsi": (sess.imsi if (online and sess) else (sess.imsi if sess and sess.imsi else r["imsi"])) or "",
                    "iccid": (sess.iccid if (online and sess) else (sess.iccid if sess and sess.iccid else r["iccid"])) or "",
                    "net_name": sess.net_name if (online and sess) else "",
                    "network_state": sess.network_state if (online and sess) else "Offline",
                    "signal": sess.signal if (online and sess) else None,
                    "signal_dbm": sess.signal_dbm if (online and sess) else None,
                    "csq_rssi": sess.csq_rssi if (online and sess) else None,
                    "sim_used": sess.sim_used if (online and sess) else 0,
                    "sim_size": sess.sim_size if (online and sess) else 30,
                    "modem_state": sess.modem_state if (online and sess) else "Offline",
                    "modem_ready": sess.modem_ready if (online and sess) else False,
                    "cpin": sess.cpin if (online and sess) else "",
                    "creg": sess.creg if (online and sess) else "",
                    "gateway_ip": sess.gateway_ip if sess else "",
                    "subnet_mask": sess.subnet_mask if sess else "",
                    "dns1": sess.dns1 if sess else "",
                    "dns2": sess.dns2 if sess else "",
                    "cfg_static_ip": sess.cfg_static_ip if sess else "",
                    "cfg_gateway": sess.cfg_gateway if sess else "",
                    "cfg_subnet": sess.cfg_subnet if sess else "",
                    "cfg_dns1": sess.cfg_dns1 if sess else "",
                    "cfg_dns2": sess.cfg_dns2 if sess else "",
                    "ap_ip": sess.ap_ip if sess else "",
                    "ws_url": sess.ws_url if sess else "",
                    "http_base": sess.http_base if sess else "",
                    "tls_insecure": sess.tls_insecure if sess else True,
                    "has_custom_ca": sess.has_custom_ca if sess else False,
                    "custom_ca_len": sess.custom_ca_len if sess else 0,
                    "has_ap_pass": sess.has_ap_pass if sess else False,
                    "last_ws_error": sess.last_ws_error if sess else "",
                    "ntp_synced": sess.ntp_synced if (online and sess) else False,
                    "ntp_server_1": sess.ntp_server_1 if sess else "pool.ntp.org",
                    "ntp_server_2": sess.ntp_server_2 if sess else "time.cloudflare.com",
                    "ntp_tz": sess.ntp_tz if sess else "UTC0",
                    "time_local": sess.time_local if (online and sess) else "",
                    "time_utc": sess.time_utc if (online and sess) else "",
                    "boot_reason": sess.boot_reason if sess else "",
                    "stack_hwm_bytes": sess.stack_hwm_bytes if (online and sess) else None,
                    "nvs_used_entries": sess.nvs_used_entries if (online and sess) else None,
                    "nvs_available_entries": sess.nvs_available_entries if (online and sess) else None,
                    "offline_reboots": sess.offline_reboots if sess else 0,
                    "sms_quarantined_count": sess.sms_quarantined_count if (online and sess) else 0,
                    "sms_config_error": sess.sms_config_error if (online and sess) else "",
                    "last_power_urc": sess.last_power_urc if sess else "",
                    "at_fail_streak": sess.at_fail_streak if sess else 0,
                    "hard_resets": sess.hard_resets if sess else 0,
                    "cell_resets": sess.cell_resets if sess else 0,
                    "last_wdt_event": sess.last_wdt_event if sess else "",
                    "locating": sess.locating if (online and sess) else False,
                    "locate_remaining_sec": sess.locate_remaining_sec if (online and sess) else 0,
                    "modem_cooldown": sess.modem_cooldown if (online and sess) else False,
                    "modem_cooldown_remaining_sec": sess.modem_cooldown_remaining_sec if (online and sess) else 0,
                    "online": online,
                    "transport": transport,
                    "pending_commands": len(sess.pending_commands) if sess else 0,
                    "created_at": r["created_at"].isoformat() if r["created_at"] else None,
                    "last_seen_at": (
                        sess.last_seen_iso
                        if (sess and sess.last_seen_iso)
                        else (r["last_seen_at"].isoformat() if r["last_seen_at"] else None)
                    ),
                }
            )
        return result

    async def provision_node(
        self,
        node_id: str,
        label: str = "",
        phone_id: str | None = None,
        sim_label: str = "",
        sim_color: str = "#10b981",
        board_revision: str = "auto",
        server_origin: str = "https://sms.example.com",
        create_sim: bool = True,
    ) -> dict[str, Any]:
        nid = node_id.strip()
        if not NODE_ID_RE.match(nid):
            raise ValueError("node_id must be 2..64 chars (letters, digits, '-' or '_')")

        explicit_pid = (phone_id or "").strip()
        pid: str | None = explicit_pid if explicit_pid else (nid if create_sim else None)
        device_uri = f"esp32://{nid}"
        raw_key, key_hash, key_prefix = generate_api_key()
        clean_label = label.strip() or f"T-Call {nid}"
        clean_rev = board_revision.strip() if board_revision.strip() in ("auto", "v1.3", "v1.4") else "auto"

        async with get_conn() as conn:
            async with conn.cursor() as cur:
                if pid:
                    # Bind or upsert the Phone Profile to `esp32://<node_id>`
                    await cur.execute(
                        """
                        INSERT INTO sim (phone_id, label, color, device_path, active)
                        VALUES (%s, %s, %s, %s, true)
                        ON CONFLICT (phone_id) DO UPDATE SET
                            device_path = EXCLUDED.device_path,
                            active = true,
                            updated_at = now()
                        """,
                        (pid, sim_label.strip() or clean_label, sim_color or "#10b981", device_uri),
                    )
                await cur.execute(
                    """
                    INSERT INTO esp32_node (
                        node_id, label, phone_id, api_key_hash, api_key_prefix, board_revision
                    )
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (node_id) DO UPDATE SET
                        label = EXCLUDED.label,
                        phone_id = EXCLUDED.phone_id,
                        api_key_hash = EXCLUDED.api_key_hash,
                        api_key_prefix = EXCLUDED.api_key_prefix,
                        board_revision = EXCLUDED.board_revision
                    """,
                    (nid, clean_label, pid, key_hash, key_prefix, clean_rev),
                )
                await conn.commit()

        self.get_or_create_session(nid, pid)
        if pid:
            from app.services.modem_manager import modem_manager

            await modem_manager.reload_sim(pid)

        cfg_h = self.generate_config_h(
            node_id=nid,
            api_key=raw_key,
            board_revision=clean_rev,
            server_origin=server_origin,
        )
        return {
            "node_id": nid,
            "label": clean_label,
            "phone_id": pid,
            "device_uri": device_uri,
            "board_revision": clean_rev,
            "api_key": raw_key,
            "api_key_prefix": key_prefix,
            "config_h": cfg_h,
            "firmware_config_h": cfg_h,
        }

    async def rotate_node_key(self, node_id: str, server_origin: str = "https://sms.example.com") -> dict[str, Any]:
        nid = node_id.strip()
        raw_key, key_hash, key_prefix = generate_api_key()
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    UPDATE esp32_node
                    SET api_key_hash = %s, api_key_prefix = %s
                    WHERE node_id = %s
                    RETURNING node_id, label, phone_id, board_revision
                    """,
                    (key_hash, key_prefix, nid),
                )
                row = await cur.fetchone()
                if not row:
                    raise KeyError(f"ESP32 node '{nid}' not found")
                await conn.commit()

        cfg_h = self.generate_config_h(
            node_id=nid,
            api_key=raw_key,
            board_revision=str(row["board_revision"] or "auto"),
            server_origin=server_origin,
        )
        return {
            "node_id": nid,
            "label": row["label"],
            "phone_id": row["phone_id"],
            "board_revision": row["board_revision"],
            "api_key": raw_key,
            "api_key_prefix": key_prefix,
            "config_h": cfg_h,
            "firmware_config_h": cfg_h,
        }

    async def delete_node(self, node_id: str, delete_sim: bool = False) -> bool:
        nid = node_id.strip()
        sess = self.sessions.pop(nid, None)
        if sess and sess.ws is not None:
            try:
                await sess.ws.close(code=1000)
            except Exception:
                pass
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "DELETE FROM esp32_node WHERE node_id = %s RETURNING phone_id",
                    (nid,),
                )
                row = await cur.fetchone()
                if row and delete_sim and row.get("phone_id"):
                    pid = str(row["phone_id"])
                    await cur.execute(
                        """
                        SELECT phone_id, imsi, device_path
                        FROM sim
                        WHERE phone_id = %s AND (device_path = %s OR phone_id = %s)
                        """,
                        (pid, f"esp32://{nid}", nid),
                    )
                    sim_row = await cur.fetchone()
                    if sim_row:
                        await cur.execute('DELETE FROM phones WHERE "ID" = %s', (pid,))
                        await cur.execute("DELETE FROM sim WHERE phone_id = %s", (pid,))
                else:
                    sim_row = None
                await conn.commit()

        if sim_row:
            from app.services.modem_manager import modem_manager

            pid = str(sim_row["phone_id"])
            try:
                await modem_manager.remove_worker(pid)
            except Exception as exc:
                logger.warning("Cleanup after deleting ESP32 SIM '%s' failed: %s", pid, exc)
        return row is not None

    async def rename_node(
        self,
        node_id: str,
        new_node_id: str | None = None,
        label: str | None = None,
        phone_id: str | None = None,
        push_to_device: bool = True,
    ) -> dict[str, Any]:
        """Rename an ESP32 T-Call node's label, node_id (pushed to ESP32 NVS if online), and/or bound phone_id."""
        old_nid = node_id.strip()
        target_nid = (new_node_id or "").strip() or old_nid
        if not NODE_ID_RE.match(target_nid):
            raise ValueError("new_node_id must be 2..64 chars (letters, digits, '-' or '_')")

        target_pid_in = (phone_id or "").strip() if phone_id is not None else None
        if target_pid_in == "":
            target_pid_in = None
        if target_pid_in is not None and not PHONE_ID_RE.match(target_pid_in):
            raise ValueError("phone_id must be 2..32 chars (digits, letters, '+', '-', '_')")

        clean_label = label.strip() if label is not None else None

        old_pid: str | None = None
        effective_pid: str | None = None
        effective_label = ""

        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "SELECT node_id, label, phone_id, imsi FROM esp32_node WHERE node_id = %s",
                    (old_nid,),
                )
                node_row = await cur.fetchone()
                if not node_row:
                    raise KeyError(f"ESP32 node '{old_nid}' not found")

                old_pid = str(node_row["phone_id"]) if node_row.get("phone_id") else None
                effective_pid = target_pid_in if target_pid_in is not None else old_pid
                effective_label = clean_label if clean_label is not None else (str(node_row.get("label") or "") or target_nid)
                target_uri = f"esp32://{target_nid}"

                if target_nid != old_nid:
                    await cur.execute("SELECT 1 FROM esp32_node WHERE node_id = %s", (target_nid,))
                    if await cur.fetchone():
                        raise ValueError(f"ESP32 node '{target_nid}' already exists")

                # Handle bound SIM phone_id rename / creation safely around FK constraints
                if effective_pid and old_pid and effective_pid != old_pid:
                    await cur.execute("SELECT phone_id FROM sim WHERE phone_id = %s", (effective_pid,))
                    if await cur.fetchone():
                        raise ValueError(f"SIM phone_id '{effective_pid}' already exists")

                    await cur.execute("SELECT * FROM sim WHERE phone_id = %s", (old_pid,))
                    old_sim = await cur.fetchone()
                    if old_sim:
                        await cur.execute(
                            """
                            INSERT INTO sim (
                                phone_id, label, color, imsi, device_path, active,
                                forward_enabled, forward_emails, forward_sender, forward_channel_ids, created_at, updated_at
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now())
                            """,
                            (
                                effective_pid,
                                clean_label if clean_label is not None else (old_sim.get("label") or effective_label),
                                old_sim.get("color") or "#10b981",
                                old_sim.get("imsi") or str(node_row.get("imsi") or ""),
                                target_uri,
                                bool(old_sim.get("active", True)),
                                bool(old_sim.get("forward_enabled", True)),
                                old_sim.get("forward_emails") or [],
                                old_sim.get("forward_sender") or "SMS <noreply@example.com>",
                                old_sim.get("forward_channel_ids"),
                                old_sim.get("created_at") or datetime.now(timezone.utc),
                            ),
                        )
                        await cur.execute(
                            "UPDATE esp32_node SET phone_id = %s WHERE phone_id = %s",
                            (effective_pid, old_pid),
                        )
                        await cur.execute(
                            """
                            INSERT INTO user_sim (user_id, phone_id)
                            SELECT user_id, %s FROM user_sim WHERE phone_id = %s
                            ON CONFLICT DO NOTHING
                            """,
                            (effective_pid, old_pid),
                        )
                        await cur.execute('UPDATE inbox SET "RecipientID" = %s WHERE "RecipientID" = %s', (effective_pid, old_pid))
                        await cur.execute("UPDATE inbox_meta SET phone_id = %s WHERE phone_id = %s", (effective_pid, old_pid))
                        await cur.execute("UPDATE outbound_message SET phone_id = %s WHERE phone_id = %s", (effective_pid, old_pid))
                        await cur.execute('UPDATE sentitems SET "SenderID" = %s WHERE "SenderID" = %s', (effective_pid, old_pid))
                        await cur.execute('UPDATE phones SET "ID" = %s WHERE "ID" = %s', (effective_pid, old_pid))
                        await cur.execute("DELETE FROM sim WHERE phone_id = %s", (old_pid,))
                elif effective_pid and not old_pid:
                    await cur.execute(
                        """
                        INSERT INTO sim (phone_id, label, color, imsi, device_path, active)
                        VALUES (%s, %s, '#10b981', %s, %s, true)
                        ON CONFLICT (phone_id) DO UPDATE SET
                            device_path = EXCLUDED.device_path,
                            label = EXCLUDED.label,
                            updated_at = now()
                        """,
                        (effective_pid, effective_label, str(node_row.get("imsi") or ""), target_uri),
                    )
                elif effective_pid:
                    # Same phone_id: keep sim.label and sim.device_path in sync
                    if clean_label is not None:
                        await cur.execute(
                            "UPDATE sim SET label = %s, device_path = %s, updated_at = now() WHERE phone_id = %s",
                            (clean_label, target_uri, effective_pid),
                        )
                    elif target_nid != old_nid:
                        await cur.execute(
                            "UPDATE sim SET device_path = %s, updated_at = now() WHERE phone_id = %s",
                            (target_uri, effective_pid),
                        )

                await cur.execute(
                    """
                    UPDATE esp32_node
                    SET node_id = %s,
                        label = %s,
                        phone_id = %s
                    WHERE node_id = %s
                    """,
                    (target_nid, effective_label, effective_pid, old_nid),
                )
                await conn.commit()

        # Push new node_id to ESP32 NVS if online before updating in-memory session map
        pushed_to_device = False
        push_error: str | None = None
        sess = self.sessions.get(old_nid)
        if target_nid != old_nid and push_to_device and sess is not None and sess.is_online():
            try:
                set_res = await self.dispatch_command(
                    old_nid,
                    "set_config",
                    {"node_id": target_nid},
                    timeout=12.0,
                    raise_on_error=False,
                )
                if set_res.get("ok") is True:
                    pushed_to_device = True
                else:
                    push_error = str(
                        set_res.get("error")
                        or set_res.get("message")
                        or "Device rejected node_id update"
                    )
            except Exception as exc:
                push_error = str(exc)

        if sess is not None:
            if target_nid != old_nid:
                self.sessions.pop(old_nid, None)
                sess.node_id = target_nid
                self.sessions[target_nid] = sess
            sess.phone_id = effective_pid

        # Sync modem_manager workers for old and new phone_id
        from app.services.modem_manager import modem_manager

        if old_pid and effective_pid and old_pid != effective_pid:
            await modem_manager.remove_worker(old_pid)
        if effective_pid:
            await modem_manager.reload_sim(effective_pid)

        return {
            "ok": True,
            "old_node_id": old_nid,
            "node_id": target_nid,
            "label": effective_label,
            "old_phone_id": old_pid,
            "phone_id": effective_pid,
            "device_uri": f"esp32://{target_nid}",
            "pushed_to_device": pushed_to_device,
            "push_error": push_error,
        }

    async def attach_device_to_profile(
        self,
        phone_id: str,
        device_type: str,
        *,
        agent_id: str | None = None,
        modem_key: str | None = None,
        esp32_node_id: str | None = None,
        create_new_node: bool = False,
        board_revision: str = "auto",
        server_origin: str = "https://sms.example.com",
        remove_empty_placeholder: bool = True,
        imsi: str | None = None,
        keep_esp32_node: bool = True,
    ) -> dict[str, Any]:
        """
        Attach a hardware transport (`agent` Go modem or `esp32` relay) to a Phone Profile
        (`sim.phone_id`), or detach it (`none`) while keeping all messages and settings.
        """
        from app.services.agent_manager import (
            AGENT_ID_RE,
            MODEM_KEY_RE,
            agent_manager,
            make_agent_uri,
            parse_agent_uri,
        )
        from app.services.modem_manager import modem_manager
        from app.services.system_manager import get_sim_service_status

        pid = (phone_id or "").strip()
        if not pid:
            raise ValueError("Valid phone_id is required")

        dtype = (device_type or "").strip().lower()
        if dtype not in ("none", "agent", "esp32"):
            raise ValueError("device_type must be 'none', 'agent', or 'esp32'")

        def _classify_dev(path: str) -> str:
            p = (path or "").strip()
            if p.startswith("esp32://"):
                return "esp32"
            if parse_agent_uri(p) is not None:
                return "agent"
            return "none"

        # ------------------------------------------------------------------
        # Mode 1: Detach device (`none`) — keep profile, messages & settings
        # ------------------------------------------------------------------
        if dtype == "none":
            bound_node_ids: list[str] = []
            async with get_conn() as conn:
                async with conn.cursor() as cur:
                    await cur.execute("SELECT * FROM sim WHERE phone_id = %s", (pid,))
                    sim_row = await cur.fetchone()
                    if not sim_row:
                        raise KeyError(f"Phone profile '{pid}' not found")

                    old_device_path = str(sim_row.get("device_path") or "").strip()
                    old_device_type = _classify_dev(old_device_path)
                    old_node_id = (
                        old_device_path[len("esp32://") :].strip() if old_device_type == "esp32" else None
                    )

                    await cur.execute("SELECT node_id FROM esp32_node WHERE phone_id = %s", (pid,))
                    bound_rows = await cur.fetchall()
                    bound_node_ids = [str(r["node_id"]) for r in bound_rows]
                    if old_node_id and old_node_id not in bound_node_ids:
                        bound_node_ids.append(old_node_id)

                    if bound_rows:
                        if keep_esp32_node:
                            await cur.execute(
                                "UPDATE esp32_node SET phone_id = NULL WHERE phone_id = %s",
                                (pid,),
                            )
                        else:
                            await cur.execute(
                                "DELETE FROM esp32_node WHERE phone_id = %s",
                                (pid,),
                            )

                    await cur.execute(
                        "UPDATE agent_modem SET phone_id = NULL WHERE phone_id = %s",
                        (pid,),
                    )
                    await cur.execute(
                        """
                        UPDATE sim
                        SET device_path = '',
                            updated_at = now()
                        WHERE phone_id = %s
                        RETURNING *
                        """,
                        (pid,),
                    )
                    updated_sim = dict(await cur.fetchone() or sim_row)
                    await conn.commit()

            for sess in agent_manager.sessions.values():
                for m in sess.modems.values():
                    if m.phone_id == pid:
                        m.phone_id = None

            for nid in bound_node_ids:
                if keep_esp32_node:
                    sess = self.sessions.get(nid)
                    if sess is not None and sess.phone_id == pid:
                        sess.phone_id = None
                else:
                    sess = self.sessions.pop(nid, None)
                    if sess is not None and sess.ws is not None:
                        try:
                            await sess.ws.close(code=1000)
                        except Exception:
                            pass

            await modem_manager.reload_sim(pid)
            svc_status = await get_sim_service_status(pid, "")
            try:
                hub.broadcast(
                    {
                        "type": "esp32_status",
                        "node_id": bound_node_ids[0] if bound_node_ids else "",
                        "phone_id": pid,
                        "online": False,
                        "transport": "none",
                    }
                )
            except Exception:
                pass

            return {
                "ok": True,
                "phone_id": pid,
                "old_device_type": old_device_type,
                "device_type": "none",
                "old_device_path": old_device_path,
                "device_path": "",
                "unbound_esp32_nodes": bound_node_ids if keep_esp32_node else [],
                "deleted_esp32_nodes": [] if keep_esp32_node else bound_node_ids,
                "sim": updated_sim,
                "service": svc_status,
            }

        # ------------------------------------------------------------------
        # Mode 2: Attach ESP32 T-Call Relay (`esp32://<node_id>`)
        # ------------------------------------------------------------------
        if dtype == "esp32":
            nid = (esp32_node_id or "").strip()
            if not NODE_ID_RE.match(nid):
                raise ValueError("esp32_node_id must be 2..64 chars (letters, digits, '-' or '_')")
            target_uri = f"esp32://{nid}"
            clean_rev = (board_revision or "auto").strip()
            if clean_rev not in ("auto", "v1.3", "v1.4"):
                clean_rev = "auto"

            raw_key: str | None = None
            key_prefix: str | None = None
            removed_placeholder_pid: str | None = None
            detached_pids: list[str] = []
            previously_bound_nodes: list[str] = []

            async with get_conn() as conn:
                async with conn.cursor() as cur:
                    await cur.execute("SELECT * FROM sim WHERE phone_id = %s", (pid,))
                    sim_row = await cur.fetchone()
                    if not sim_row:
                        raise KeyError(f"Phone profile '{pid}' not found")

                    old_device_path = str(sim_row.get("device_path") or "").strip()
                    old_device_type = _classify_dev(old_device_path)
                    old_node_id = (
                        old_device_path[len("esp32://") :].strip() if old_device_type == "esp32" else None
                    )

                    await cur.execute(
                        "SELECT node_id, label, phone_id, board_revision, imsi FROM esp32_node WHERE node_id = %s",
                        (nid,),
                    )
                    existing_node = await cur.fetchone()

                    if create_new_node:
                        if existing_node:
                            raise FileExistsError(
                                f"ESP32 node '{nid}' already exists; select existing node instead"
                            )
                    else:
                        if not existing_node:
                            raise KeyError(f"ESP32 node '{nid}' not found")

                    await cur.execute("UPDATE agent_modem SET phone_id = NULL WHERE phone_id = %s", (pid,))

                    await cur.execute(
                        "SELECT node_id FROM esp32_node WHERE phone_id = %s AND node_id <> %s",
                        (pid, nid),
                    )
                    previously_bound_nodes = [str(r["node_id"]) for r in await cur.fetchall()]
                    if old_node_id and old_node_id != nid and old_node_id not in previously_bound_nodes:
                        previously_bound_nodes.append(old_node_id)
                    if previously_bound_nodes:
                        await cur.execute(
                            "UPDATE esp32_node SET phone_id = NULL WHERE phone_id = %s AND node_id <> %s",
                            (pid, nid),
                        )

                    backfill_imsi = ""
                    if create_new_node:
                        raw_key, key_hash, key_prefix = generate_api_key()
                        node_label = str(sim_row.get("label") or "").strip() or f"T-Call {nid}"
                        await cur.execute(
                            """
                            INSERT INTO esp32_node (
                                node_id, label, phone_id, api_key_hash, api_key_prefix, board_revision, imsi
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                nid,
                                node_label,
                                pid,
                                key_hash,
                                key_prefix,
                                clean_rev,
                                str(sim_row.get("imsi") or ""),
                            ),
                        )
                    else:
                        assert existing_node is not None
                        backfill_imsi = str(existing_node.get("imsi") or "").strip()
                        prev_pid = (
                            str(existing_node["phone_id"]).strip()
                            if existing_node.get("phone_id")
                            else None
                        )
                        await cur.execute(
                            "UPDATE esp32_node SET phone_id = %s WHERE node_id = %s",
                            (pid, nid),
                        )
                        if prev_pid and prev_pid != pid:
                            can_remove = False
                            if remove_empty_placeholder and prev_pid == nid:
                                await cur.execute(
                                    """
                                    SELECT
                                        (SELECT count(*) FROM inbox WHERE "RecipientID" = %s)
                                        + (SELECT count(*) FROM sentitems WHERE "SenderID" = %s)
                                        + (SELECT count(*) FROM outbox WHERE "SenderID" = %s)
                                        + (SELECT count(*) FROM outbound_message WHERE phone_id = %s)
                                        + (SELECT count(*) FROM sms_status_log WHERE phone_id = %s)
                                        AS total_refs
                                    """,
                                    (prev_pid, prev_pid, prev_pid, prev_pid, prev_pid),
                                )
                                cnt_row = await cur.fetchone()
                                total_refs = int(cnt_row["total_refs"]) if cnt_row else 1
                                can_remove = total_refs == 0

                            if can_remove:
                                await cur.execute('DELETE FROM phones WHERE "ID" = %s', (prev_pid,))
                                await cur.execute("DELETE FROM sim WHERE phone_id = %s", (prev_pid,))
                                removed_placeholder_pid = prev_pid
                            else:
                                await cur.execute(
                                    "UPDATE sim SET device_path = '', updated_at = now() WHERE phone_id = %s",
                                    (prev_pid,),
                                )
                                detached_pids.append(prev_pid)

                        await cur.execute(
                            """
                            UPDATE sim
                            SET device_path = '', updated_at = now()
                            WHERE device_path = %s AND phone_id <> %s
                            RETURNING phone_id
                            """,
                            (target_uri, pid),
                        )
                        for extra in await cur.fetchall():
                            epid = str(extra["phone_id"])
                            if epid not in detached_pids:
                                detached_pids.append(epid)

                    await cur.execute(
                        """
                        UPDATE sim
                        SET device_path = %s,
                            active = true,
                            imsi = CASE WHEN COALESCE(imsi, '') = '' AND %s <> '' THEN %s ELSE imsi END,
                            updated_at = now()
                        WHERE phone_id = %s
                        RETURNING *
                        """,
                        (target_uri, backfill_imsi, backfill_imsi, pid),
                    )
                    updated_sim = dict(await cur.fetchone() or sim_row)
                    await conn.commit()

            for asess in agent_manager.sessions.values():
                for m in asess.modems.values():
                    if m.phone_id == pid:
                        m.phone_id = None

            for old_nid in previously_bound_nodes:
                old_sess = self.sessions.get(old_nid)
                if old_sess is not None and old_sess.phone_id == pid:
                    old_sess.phone_id = None

            sess = self.get_or_create_session(nid, pid)
            if removed_placeholder_pid:
                await modem_manager.remove_worker(removed_placeholder_pid)
            for dpid in detached_pids:
                await modem_manager.reload_sim(dpid)
            await modem_manager.reload_sim(pid)

            if sess.is_online():
                w = modem_manager.workers.get(pid)
                if w is not None and w.is_esp32 and w.esp32_node_id == nid:
                    w.network_state = sess.network_state
                    w.signal_dbm = sess.signal_dbm
                    w.csq_rssi = sess.csq_rssi
                    w.sim_used = sess.sim_used
                    w.sim_size = sess.sim_size
                    w.modem_state = sess.modem_state or "Idle"
                    w.wake_event.set()

            try:
                hub.broadcast(
                    {
                        "type": "esp32_status",
                        "node_id": nid,
                        "phone_id": pid,
                        "online": sess.is_online(),
                        "transport": "ws" if sess.ws is not None else ("http" if sess.is_online() else "offline"),
                    }
                )
            except Exception:
                pass

            svc_status = await get_sim_service_status(pid, target_uri)
            result: dict[str, Any] = {
                "ok": True,
                "phone_id": pid,
                "old_device_type": old_device_type,
                "device_type": "esp32",
                "old_device_path": old_device_path,
                "device_path": target_uri,
                "esp32_node_id": nid,
                "created_node": create_new_node,
                "unbound_esp32_nodes": previously_bound_nodes,
                "detached_previous_phone_ids": detached_pids,
                "removed_placeholder_phone_id": removed_placeholder_pid,
                "sim": updated_sim,
                "service": svc_status,
            }
            if create_new_node and raw_key:
                cfg_h = self.generate_config_h(
                    node_id=nid,
                    api_key=raw_key,
                    board_revision=clean_rev,
                    server_origin=server_origin,
                )
                result.update(
                    {
                        "api_key": raw_key,
                        "api_key_prefix": key_prefix,
                        "config_h": cfg_h,
                        "firmware_config_h": cfg_h,
                    }
                )
            return result

        # ------------------------------------------------------------------
        # Mode 3: Attach Go Agent Modem (`agent://<agent_id>/<modem_key>`)
        # ------------------------------------------------------------------
        aid = (agent_id or "").strip()
        mkey = (modem_key or "").strip()
        if not AGENT_ID_RE.match(aid):
            raise ValueError("agent_id must be 2..64 chars (letters, digits, '-' or '_')")
        if not MODEM_KEY_RE.match(mkey):
            raise ValueError("modem_key (IMSI or imei:<IMEI>) is required")
        target_uri = make_agent_uri(aid, mkey)

        bound_node_ids = []
        detached_pids = []
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT * FROM sim WHERE phone_id = %s", (pid,))
                sim_row = await cur.fetchone()
                if not sim_row:
                    raise KeyError(f"Phone profile '{pid}' not found")

                await cur.execute(
                    "SELECT agent_id, modem_key, imsi, phone_id FROM agent_modem WHERE agent_id = %s AND modem_key = %s",
                    (aid, mkey),
                )
                modem_row = await cur.fetchone()
                if not modem_row:
                    raise KeyError(f"Agent modem '{aid}/{mkey}' not found")

                old_device_path = str(sim_row.get("device_path") or "").strip()
                old_device_type = _classify_dev(old_device_path)
                old_node_id = (
                    old_device_path[len("esp32://") :].strip() if old_device_type == "esp32" else None
                )

                await cur.execute("SELECT node_id FROM esp32_node WHERE phone_id = %s", (pid,))
                bound_rows = await cur.fetchall()
                bound_node_ids = [str(r["node_id"]) for r in bound_rows]
                if old_node_id and old_node_id not in bound_node_ids:
                    bound_node_ids.append(old_node_id)

                if bound_rows:
                    if keep_esp32_node:
                        await cur.execute("UPDATE esp32_node SET phone_id = NULL WHERE phone_id = %s", (pid,))
                    else:
                        await cur.execute("DELETE FROM esp32_node WHERE phone_id = %s", (pid,))

                explicit_imsi = (imsi or "").strip() if imsi is not None else ""
                modem_imsi = str(modem_row.get("imsi") or "").strip()
                existing_imsi = str(sim_row.get("imsi") or "").strip()
                effective_imsi = modem_imsi or explicit_imsi or existing_imsi

                # Unbind any previous agent_modem pointing to this profile or other profile pointing to this modem
                await cur.execute(
                    "UPDATE agent_modem SET phone_id = NULL WHERE phone_id = %s AND NOT (agent_id = %s AND modem_key = %s)",
                    (pid, aid, mkey),
                )
                prev_pid = str(modem_row["phone_id"]).strip() if modem_row.get("phone_id") else None
                if prev_pid and prev_pid != pid:
                    await cur.execute(
                        "UPDATE sim SET device_path = '', updated_at = now() WHERE phone_id = %s",
                        (prev_pid,),
                    )
                    detached_pids.append(prev_pid)

                await cur.execute(
                    """
                    UPDATE sim
                    SET device_path = '', updated_at = now()
                    WHERE device_path = %s AND phone_id <> %s
                    RETURNING phone_id
                    """,
                    (target_uri, pid),
                )
                for extra in await cur.fetchall():
                    epid = str(extra["phone_id"])
                    if epid not in detached_pids:
                        detached_pids.append(epid)

                await cur.execute(
                    "UPDATE agent_modem SET phone_id = %s WHERE agent_id = %s AND modem_key = %s",
                    (pid, aid, mkey),
                )
                await cur.execute(
                    """
                    UPDATE sim
                    SET device_path = %s,
                        imsi = %s,
                        active = true,
                        updated_at = now()
                    WHERE phone_id = %s
                    RETURNING *
                    """,
                    (target_uri, effective_imsi, pid),
                )
                updated_sim = dict(await cur.fetchone() or sim_row)
                await conn.commit()

        for nid in bound_node_ids:
            if keep_esp32_node:
                esess = self.sessions.get(nid)
                if esess is not None and esess.phone_id == pid:
                    esess.phone_id = None
            else:
                esess = self.sessions.pop(nid, None)
                if esess is not None and esess.ws is not None:
                    try:
                        await esess.ws.close(code=1000)
                    except Exception:
                        pass

        # Sync in-memory agent modem binding
        for asess in agent_manager.sessions.values():
            for am in asess.modems.values():
                if am.phone_id == pid and not (am.agent_id == aid and am.modem_key == mkey):
                    am.phone_id = None
        rt = agent_manager.get_modem_runtime(aid, mkey)
        if rt is not None:
            rt.phone_id = pid

        for dpid in detached_pids:
            await modem_manager.reload_sim(dpid)
        await modem_manager.reload_sim(pid)

        if agent_manager.is_modem_online(aid, mkey) and rt is not None:
            w = modem_manager.workers.get(pid)
            if w is not None and w.is_agent and w.agent_id == aid and w.modem_key == mkey:
                w.network_state = rt.network_state
                w.signal_dbm = rt.signal_dbm
                w.csq_rssi = rt.csq_rssi
                w.sim_used = rt.sim_used
                w.sim_size = rt.sim_size
                w.modem_state = rt.modem_state or "Idle"
                w.wake_event.set()

        svc_status = await get_sim_service_status(pid, target_uri)
        try:
            hub.broadcast(
                {
                    "type": "agent_status",
                    "agent_id": aid,
                    "modem_key": mkey,
                    "phone_id": pid,
                    "online": agent_manager.is_modem_online(aid, mkey),
                }
            )
        except Exception:
            pass

        return {
            "ok": True,
            "phone_id": pid,
            "old_device_type": old_device_type,
            "device_type": "agent",
            "old_device_path": old_device_path,
            "device_path": target_uri,
            "agent_id": aid,
            "modem_key": mkey,
            "imsi": effective_imsi,
            "unbound_esp32_nodes": bound_node_ids if keep_esp32_node else [],
            "deleted_esp32_nodes": [] if keep_esp32_node else bound_node_ids,
            "detached_previous_phone_ids": detached_pids,
            "sim": updated_sim,
            "service": svc_status,
        }

    async def rename_phone_profile(
        self,
        old_phone_id: str,
        new_phone_id: str,
    ) -> dict[str, Any]:
        """Rename a Phone Profile's `phone_id` while preserving all messages, RBAC, settings, and attached device."""
        from app.services.agent_manager import agent_manager
        from app.services.modem_manager import modem_manager

        old_pid = (old_phone_id or "").strip()
        new_pid = (new_phone_id or "").strip()
        if not old_pid:
            raise ValueError("Valid phone_id is required")
        if not PHONE_ID_RE.match(new_pid):
            raise ValueError("new_phone_id must be 2..32 chars (digits, letters, '+', '-', '_')")

        if old_pid == new_pid:
            return {"ok": True, "old_phone_id": old_pid, "phone_id": new_pid}

        old_dev_path = ""
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT * FROM sim WHERE phone_id = %s", (old_pid,))
                old_sim = await cur.fetchone()
                if not old_sim:
                    raise KeyError(f"Phone profile '{old_pid}' not found")

                await cur.execute("SELECT phone_id FROM sim WHERE phone_id = %s", (new_pid,))
                if await cur.fetchone():
                    raise FileExistsError(f"Phone profile '{new_pid}' already exists")

                old_dev_path = str(old_sim.get("device_path") or "").strip()
                await cur.execute(
                    """
                    INSERT INTO sim (
                        phone_id, label, color, imsi, device_path, active,
                        forward_enabled, forward_emails, forward_sender, forward_channel_ids, created_at, updated_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now())
                    """,
                    (
                        new_pid,
                        old_sim.get("label") or f"Profile ({new_pid})",
                        old_sim.get("color") or "#3b82f6",
                        old_sim.get("imsi") or "",
                        old_dev_path,
                        bool(old_sim.get("active", True)),
                        bool(old_sim.get("forward_enabled", True)),
                        old_sim.get("forward_emails") or [],
                        old_sim.get("forward_sender") or "SMS <noreply@example.com>",
                        old_sim.get("forward_channel_ids"),
                        old_sim.get("created_at") or datetime.now(timezone.utc),
                    ),
                )
                await cur.execute("UPDATE esp32_node SET phone_id = %s WHERE phone_id = %s", (new_pid, old_pid))
                await cur.execute("UPDATE agent_modem SET phone_id = %s WHERE phone_id = %s", (new_pid, old_pid))
                await cur.execute(
                    """
                    INSERT INTO user_sim (user_id, phone_id)
                    SELECT user_id, %s FROM user_sim WHERE phone_id = %s
                    ON CONFLICT DO NOTHING
                    """,
                    (new_pid, old_pid),
                )
                await cur.execute('UPDATE inbox SET "RecipientID" = %s WHERE "RecipientID" = %s', (new_pid, old_pid))
                await cur.execute("UPDATE inbox_meta SET phone_id = %s WHERE phone_id = %s", (new_pid, old_pid))
                await cur.execute('UPDATE outbox SET "SenderID" = %s WHERE "SenderID" = %s', (new_pid, old_pid))
                await cur.execute('UPDATE sentitems SET "SenderID" = %s WHERE "SenderID" = %s', (new_pid, old_pid))
                await cur.execute("UPDATE outbound_message SET phone_id = %s WHERE phone_id = %s", (new_pid, old_pid))
                await cur.execute('UPDATE phones SET "ID" = %s WHERE "ID" = %s', (new_pid, old_pid))
                await cur.execute("DELETE FROM sim WHERE phone_id = %s", (old_pid,))
                await conn.commit()

        for sess in self.sessions.values():
            if sess.phone_id == old_pid:
                sess.phone_id = new_pid
        for asess in agent_manager.sessions.values():
            for am in asess.modems.values():
                if am.phone_id == old_pid:
                    am.phone_id = new_pid

        await modem_manager.remove_worker(old_pid)
        await modem_manager.reload_sim(new_pid)

        return {
            "ok": True,
            "old_phone_id": old_pid,
            "phone_id": new_pid,
            "device_path": old_dev_path,
        }

    async def _select_discovery_peer(
        self,
        exclude_phone_id: str | None,
        explicit_peer: str | None = None,
    ) -> tuple[str | None, Any | None]:
        """Find an online peer SIM on the gateway suitable for Missed-Call / SMS loopback."""
        from app.services.agent_manager import agent_manager
        from app.services.modem_manager import modem_manager

        if explicit_peer:
            pid = explicit_peer.strip()
            w = modem_manager.workers.get(pid)
            return pid, w

        candidates: list[tuple[int, str, Any]] = []
        for pid, w in modem_manager.workers.items():
            if pid == exclude_phone_id:
                continue
            if not getattr(w, "enabled", False):
                continue
            is_online = False
            if getattr(w, "is_agent", False) and getattr(w, "agent_id", None) and getattr(w, "modem_key", None):
                is_online = agent_manager.is_modem_online(w.agent_id, w.modem_key)
            elif getattr(w, "is_esp32", False) and getattr(w, "esp32_node_id", None):
                is_online = self.is_node_online(w.esp32_node_id)
            else:
                is_online = bool(getattr(w, "_connected", False))
            if not is_online:
                continue
            digits = re.sub(r"\D", "", pid)
            if len(digits) < 9:
                continue
            priority = 0 if getattr(w, "is_agent", False) else 1
            candidates.append((priority, pid, w))

        candidates.sort(key=lambda item: (item[0], item[1]))
        if candidates:
            _, pid, w = candidates[0]
            return pid, w
        return None, None

    async def discover_phone_number(
        self,
        node_id: str,
        peer_phone_id: str | None = None,
        target_number: str | None = None,
        ussd_code: str | None = None,
        allow_ussd: bool = True,
        allow_call: bool = True,
        allow_sms: bool = True,
        apply_rename: bool = False,
        write_to_sim: bool = False,
    ) -> dict[str, Any]:
        """
        Discover an ESP32 T-Call SIM's phone number (MSISDN) via a 5-stage waterfall:
          1. AT+CNUM (SIM stored own number)
          2. SIM ON phonebook (AT+CPBS="ON" / AT+CPBR) + raw EF_MSISDN (AT+CRSM 0x6F40)
          3. Carrier USSD (AT+CUSD)
          4. Missed Call loopback (ATD -> peer +CLIP -> auto ATH hangup)
          5. SMS loopback probe to another online gateway SIM (final fallback)
        """
        nid = node_id.strip()
        sess = self.sessions.get(nid)
        if sess is None or not sess.is_online():
            raise RuntimeError(f"ESP32 node '{nid}' is offline")

        steps: list[dict[str, Any]] = []
        discovered: str | None = None
        winning_method: str | None = None

        async def _send_at(cmd: str, timeout_ms: int = 4000, wait_s: float = 12.0) -> str:
            res = await self.dispatch_command(
                nid,
                "at",
                {"cmd": cmd, "command": cmd, "timeout_ms": timeout_ms},
                timeout=wait_s,
                raise_on_error=False,
            )
            return str(res.get("response") or res.get("reply") or "").strip()

        # --- Stage 1: AT+CNUM ---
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
                discovered = num
                winning_method = "cnum"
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

        # --- Stage 2: SIM ON Phonebook (AT+CPBS="ON" / AT+CPBR) + Raw EF_MSISDN (AT+CRSM 0x6F40) ---
        if not discovered:
            t0 = time.monotonic()
            try:
                await _send_at('AT+CPBS="ON"', 2500)
                cpbr = await _send_at("AT+CPBR=1,4", 3500)
                await _send_at('AT+CPBS="SM"', 2500)
                num = _extract_cnum_or_cpbr_number(cpbr)
                detail = cpbr or "(empty)"
                method_tag = "cpbs_on"

                if not num:
                    # Query EF_MSISDN (0x6F40 = 28480) record length, then read Record 1
                    rec_len = 28
                    meta = await _send_at("AT+CRSM=192,28480,0,0,15", 3000)
                    m_meta = re.search(r'\+CRSM:\s*144\s*,\s*0\s*,\s*"?([0-9A-Fa-f]{28,})"?', meta)
                    if m_meta:
                        try:
                            mb = bytes.fromhex(m_meta.group(1))
                            if len(mb) >= 15 and 14 <= mb[14] <= 64:
                                rec_len = mb[14]
                        except ValueError:
                            pass
                    crsm = await _send_at(f"AT+CRSM=178,28480,1,4,{rec_len}", 3500)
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
                    discovered = num
                    winning_method = method_tag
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

        # --- Stage 3: Carrier USSD (AT+CUSD) ---
        if not discovered and allow_ussd:
            codes: list[str] = []
            if ussd_code and ussd_code.strip():
                codes = [ussd_code.strip()]
            else:
                mcc_mnc = sess.imsi[:5] if len(sess.imsi) >= 5 else ""
                if mcc_mnc in CARRIER_MSISDN_USSD_CODES:
                    codes = list(CARRIER_MSISDN_USSD_CODES[mcc_mnc])
                else:
                    net_low = (sess.net_name or "").lower()
                    if "cosmote" in net_low:
                        codes = ["*133#", "*#100#"]
                    elif "vodafone" in net_low or "nova" in net_low or "wind" in net_low:
                        codes = ["*#100#", "*100#"]
                    else:
                        codes = ["*#100#", "*100#"]

            t0 = time.monotonic()
            ussd_notes: list[str] = []
            for code in codes:
                try:
                    u_res = await self.dispatch_command(
                        nid,
                        "ussd",
                        {"code": code},
                        timeout=20.0,
                        raise_on_error=False,
                    )
                    raw_u = str(u_res.get("response") or u_res.get("reply") or "").strip()
                    num, readable = _extract_ussd_number(raw_u)
                    ussd_notes.append(f"{code} -> {readable[:120] or '(no reply)'}")
                    if num:
                        discovered = num
                        winning_method = "ussd"
                        break
                except Exception as exc:
                    ussd_notes.append(f"{code} -> error: {exc}")

            steps.append(
                {
                    "method": "ussd",
                    "label": "3. Carrier USSD Query (AT+CUSD)",
                    "status": "found" if discovered else "empty",
                    "number": discovered,
                    "detail": " | ".join(ussd_notes) or "(no codes tried)",
                    "duration_ms": int((time.monotonic() - t0) * 1000),
                }
            )
        elif not discovered:
            steps.append(
                {
                    "method": "ussd",
                    "label": "3. Carrier USSD Query (AT+CUSD)",
                    "status": "skipped",
                    "number": None,
                    "detail": "Disabled by caller",
                    "duration_ms": 0,
                }
            )

        # Resolve peer SIM / dial target for Stages 4 & 5 (Call + SMS last resort)
        peer_pid, peer_worker = await self._select_discovery_peer(sess.phone_id, explicit_peer=peer_phone_id)
        raw_target = (target_number or "").strip() or (peer_pid or "")
        dial_target = _format_dial_target(raw_target, caller_imsi=sess.imsi) if raw_target else ""

        # --- Stage 4: Missed Call Loopback (ATD -> peer +CLIP -> ATH) ---
        if not discovered and allow_call:
            t0 = time.monotonic()
            if not dial_target or not peer_pid:
                steps.append(
                    {
                        "method": "missed_call",
                        "label": "4. Missed Call Loopback (ATD + Peer +CLIP)",
                        "status": "skipped",
                        "number": None,
                        "detail": "No online peer gateway SIM available to receive caller ID (+CLIP)",
                        "duration_ms": 0,
                    }
                )
            else:
                loop = asyncio.get_running_loop()
                call_fut: asyncio.Future[str] = loop.create_future()
                self._call_waiters.setdefault(peer_pid, []).append(call_fut)
                stop_wake = asyncio.Event()

                async def _wake_peer_call() -> None:
                    while not stop_wake.is_set():
                        if peer_worker is not None and not getattr(peer_worker, "is_esp32", False):
                            peer_worker.wake_event.set()
                        try:
                            await asyncio.wait_for(stop_wake.wait(), timeout=0.45)
                        except asyncio.TimeoutError:
                            pass

                wake_task = asyncio.create_task(_wake_peer_call())
                try:
                    dial_resp = await _send_at(f"ATD{dial_target};", 6000, wait_s=12.0)
                    if "ERROR" in dial_resp.upper() or "NO CARRIER" in dial_resp.upper():
                        steps.append(
                            {
                                "method": "missed_call",
                                "label": "4. Missed Call Loopback (ATD + Peer +CLIP)",
                                "status": "error",
                                "number": None,
                                "detail": f"Dial to {dial_target} (peer {peer_pid}) rejected: {dial_resp}",
                                "duration_ms": int((time.monotonic() - t0) * 1000),
                            }
                        )
                    else:
                        try:
                            caller_num = await asyncio.wait_for(call_fut, timeout=11.0)
                            discovered = caller_num
                            winning_method = "missed_call"
                            steps.append(
                                {
                                    "method": "missed_call",
                                    "label": "4. Missed Call Loopback (ATD + Peer +CLIP)",
                                    "status": "found",
                                    "number": caller_num,
                                    "detail": f"Captured +CLIP '{caller_num}' on peer SIM {peer_pid} (dialed {dial_target}, auto-hung up)",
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
                                    "detail": f"Dialed {dial_target} (peer {peer_pid}) for 11s without receiving +CLIP",
                                    "duration_ms": int((time.monotonic() - t0) * 1000),
                                }
                            )
                except Exception as exc:
                    steps.append(
                        {
                            "method": "missed_call",
                            "label": "4. Missed Call Loopback (ATD + Peer +CLIP)",
                            "status": "error",
                            "number": None,
                            "detail": str(exc),
                            "duration_ms": int((time.monotonic() - t0) * 1000),
                        }
                    )
                finally:
                    stop_wake.set()
                    wake_task.cancel()
                    try:
                        await wake_task
                    except asyncio.CancelledError:
                        pass
                    # Always hang up the T-Call cleanly so no call stays open
                    try:
                        await _send_at("ATH", 2500, wait_s=6.0)
                    except Exception:
                        pass
                    waiters = self._call_waiters.get(peer_pid, [])
                    self._call_waiters[peer_pid] = [f for f in waiters if f is not call_fut and not f.done()]
                    if not self._call_waiters[peer_pid]:
                        self._call_waiters.pop(peer_pid, None)
                    if not discovered:
                        await asyncio.sleep(1.5)
        elif not discovered:
            steps.append(
                {
                    "method": "missed_call",
                    "label": "4. Missed Call Loopback (ATD + Peer +CLIP)",
                    "status": "skipped",
                    "number": None,
                    "detail": "Disabled by caller",
                    "duration_ms": 0,
                }
            )

        # --- Stage 5: SMS Loopback Probe (Final Guaranteed Fallback) ---
        if not discovered and allow_sms:
            t0 = time.monotonic()
            if not dial_target or not peer_pid:
                steps.append(
                    {
                        "method": "sms_loopback",
                        "label": "5. SMS Loopback Probe (Final Fallback)",
                        "status": "skipped",
                        "number": None,
                        "detail": "No online peer gateway SIM available to receive loopback SMS",
                        "duration_ms": 0,
                    }
                )
            else:
                token = f"DISCOVER-{secrets.token_hex(3).upper()}"
                loop = asyncio.get_running_loop()
                sms_fut: asyncio.Future[str] = loop.create_future()
                self._sms_waiters.append((peer_pid, token, sms_fut))
                stop_sms_wake = asyncio.Event()

                async def _wake_peer_sms() -> None:
                    while not stop_sms_wake.is_set():
                        if peer_worker is not None:
                            if getattr(peer_worker, "is_esp32", False) and getattr(peer_worker, "esp32_node_id", None):
                                try:
                                    await self.dispatch_command(
                                        peer_worker.esp32_node_id, "poll_sms", timeout=10.0, raise_on_error=False
                                    )
                                except Exception:
                                    pass
                            else:
                                peer_worker.wake_event.set()
                        try:
                            await asyncio.wait_for(stop_sms_wake.wait(), timeout=2.0)
                        except asyncio.TimeoutError:
                            pass

                wake_task = asyncio.create_task(_wake_peer_sms())
                try:
                    await self.send_sms_via_node(
                        nid,
                        dial_target,
                        f"RaspSMS number check {token}",
                        unicode_flag=False,
                        timeout=35.0,
                    )
                    sender_num = await asyncio.wait_for(sms_fut, timeout=35.0)
                    discovered = sender_num
                    winning_method = "sms_loopback"
                    steps.append(
                        {
                            "method": "sms_loopback",
                            "label": "5. SMS Loopback Probe (Final Fallback)",
                            "status": "found",
                            "number": sender_num,
                            "detail": f"Received probe {token} on peer SIM {peer_pid} from '{sender_num}'",
                            "duration_ms": int((time.monotonic() - t0) * 1000),
                        }
                    )
                except asyncio.TimeoutError:
                    steps.append(
                        {
                            "method": "sms_loopback",
                            "label": "5. SMS Loopback Probe (Final Fallback)",
                            "status": "empty",
                            "number": None,
                            "detail": f"Sent probe {token} to {dial_target} (peer {peer_pid}), timed out after 35s waiting for receipt",
                            "duration_ms": int((time.monotonic() - t0) * 1000),
                        }
                    )
                except Exception as exc:
                    steps.append(
                        {
                            "method": "sms_loopback",
                            "label": "5. SMS Loopback Probe (Final Fallback)",
                            "status": "error",
                            "number": None,
                            "detail": str(exc),
                            "duration_ms": int((time.monotonic() - t0) * 1000),
                        }
                    )
                finally:
                    stop_sms_wake.set()
                    wake_task.cancel()
                    try:
                        await wake_task
                    except asyncio.CancelledError:
                        pass
                    self._sms_waiters = [w for w in self._sms_waiters if w[2] is not sms_fut and not w[2].done()]
        elif not discovered:
            steps.append(
                {
                    "method": "sms_loopback",
                    "label": "5. SMS Loopback Probe (Final Fallback)",
                    "status": "skipped",
                    "number": None,
                    "detail": "Disabled by caller",
                    "duration_ms": 0,
                }
            )

        # Optional post-discovery: persist into SIM ON phonebook so future AT+CNUM is instant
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

        # Optional post-discovery: immediately bind/rename phone_id
        applied_rename = False
        rename_result: dict[str, Any] | None = None
        if discovered and apply_rename:
            # Strip +30 prefix for local Greek 10-digit convention if matching existing SIMs, else keep clean digits/+
            clean_pid = discovered[3:] if discovered.startswith("+30") and len(discovered) == 13 else discovered
            try:
                rename_result = await self.rename_node(nid, phone_id=clean_pid)
                applied_rename = True
            except Exception as exc:
                rename_result = {"ok": False, "error": str(exc)}

        return {
            "ok": True,
            "found": bool(discovered),
            "node_id": nid,
            "phone_number": discovered,
            "method": winning_method,
            "peer_phone_id": peer_pid,
            "dial_target": dial_target or None,
            "wrote_to_sim": wrote_to_sim,
            "applied_rename": applied_rename,
            "rename_result": rename_result,
            "steps": steps,
        }

    def generate_config_h(
        self,
        node_id: str,
        api_key: str,
        board_revision: str = "auto",
        server_origin: str = "https://sms.example.com",
    ) -> str:
        ws_origin = server_origin.rstrip("/")
        if ws_origin.startswith("https://"):
            ws_url = "wss://" + ws_origin[len("https://") :] + "/api/esp32/ws"
        elif ws_origin.startswith("http://"):
            ws_url = "ws://" + ws_origin[len("http://") :] + "/api/esp32/ws"
        else:
            ws_url = f"wss://{ws_origin}/api/esp32/ws"
            ws_origin = f"https://{ws_origin}"

        return (
            "// Auto-generated by rasp_sms for LILYGO TTGO T-Call ESP32 (4MB Flash + SIM800L/C)\n"
            "// Save as: firmware/lilygo_tcall_relay/include/config.h\n"
            "#pragma once\n\n"
            '#define WIFI_SSID           "YOUR_WIFI_SSID"\n'
            '#define WIFI_PASSWORD       "YOUR_WIFI_PASSWORD"\n\n'
            f'#define TCALL_NODE_ID       "{node_id}"\n'
            f'#define TCALL_API_KEY       "{api_key}"\n'
            f'#define TCALL_BOARD_REV     "{board_revision}"  // "auto" detects IP5306 (0x75 v1.3) & AXP192 (0x34 v1.4)\n\n'
            f'#define SERVER_WS_URL       "{ws_url}"\n'
            f'#define SERVER_HTTP_BASE    "{ws_origin}/api/esp32"\n\n'
            '// Optional SIM PIN (leave empty "" if SIM PIN is disabled)\n'
            '#define SIM_PIN_CODE        ""\n'
        )

    async def attach_websocket(self, node_id: str, phone_id: str | None, ws: WebSocket) -> Esp32Session:
        sess = self.get_or_create_session(node_id, phone_id)
        was_online = sess.is_online()
        if sess.ws is not None and sess.ws is not ws:
            safe_id = str(node_id or "").replace("\r", "").replace("\n", "")
            logger.warning(
                "ESP32 node '%s' replaced an active WebSocket session (possible duplicate node_id)",
                safe_id,
            )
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
        self._wake_bound_worker(sess.phone_id, f"ESP32 node '{node_id}' connected via WebSocket")

        # Flush any queued pending commands over the newly established WebSocket
        while sess.pending_commands:
            cmd = sess.pending_commands.popleft()
            try:
                await ws.send_json(cmd)
            except Exception:
                sess.pending_commands.appendleft(cmd)
                break
        if not was_online:
            notification_service.fire_event(
                "esp32.online",
                phone_id=sess.phone_id,
                payload={"node_id": node_id, "transport": "ws", "status": "online"},
            )
        return sess

    async def detach_websocket(self, node_id: str, ws: WebSocket) -> None:
        sess = self.sessions.get(node_id)
        if sess is not None and sess.ws is ws:
            sess.ws = None
            sess.transport = "offline"
            if sess.phone_id:
                from app.services.modem_manager import modem_manager

                w = modem_manager.workers.get(sess.phone_id)
                if w is not None:
                    w._connected = False
                    w.active_state = "activating"
                    w.sub_state = "waiting-device"
                    w.modem_state = "ESP32 Disconnected"
                    await w._mark_offline_db()
            self._wake_bound_worker(sess.phone_id, f"ESP32 node '{node_id}' WebSocket disconnected")
            try:
                hub.broadcast(
                    {
                        "type": "esp32_status",
                        "node_id": node_id,
                        "phone_id": sess.phone_id,
                        "online": sess.is_online(),
                    }
                )
            except Exception:
                pass
            if not sess.is_online():
                notification_service.fire_event(
                    "esp32.offline",
                    phone_id=sess.phone_id,
                    payload={"node_id": node_id, "transport": "offline", "status": "offline"},
                )

    def _wake_bound_worker(self, phone_id: str | None, log_line: str | None = None) -> None:
        if not phone_id:
            return
        from app.services.modem_manager import modem_manager

        w = modem_manager.workers.get(phone_id)
        if w is not None:
            if log_line:
                w.log(log_line)
            w.wake_event.set()

    async def dispatch_command(
        self,
        node_id: str,
        cmd_type: str,
        payload: dict[str, Any] | None = None,
        timeout: float = 40.0,
        raise_on_error: bool = True,
        cmd_id: str | None = None,
    ) -> dict[str, Any]:
        sess = self.sessions.get(node_id)
        if sess is None or not sess.is_online():
            raise RuntimeError(f"ESP32 node '{node_id}' is offline")

        cmd_id = cmd_id or self._next_cmd_id(node_id)
        envelope: dict[str, Any] = {
            "type": cmd_type,
            "cmd_id": cmd_id,
            **(payload or {}),
        }

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        sess.pending_futures[cmd_id] = fut

        try:
            if sess.ws is not None:
                await sess.ws.send_json(envelope)
            else:
                sess.pending_commands.append(envelope)

            res = await asyncio.wait_for(fut, timeout=timeout)
            if res.get("result_unknown"):
                err_msg = str(
                    res.get("error")
                    or f"ESP32 command '{cmd_type}' duplicate reply had unknown outcome (evicted from device cache)"
                )
                res = {**res, "ok": False, "error": err_msg}
                if raise_on_error:
                    raise RuntimeError(err_msg)
                return res
            if raise_on_error and not res.get("ok", True):
                err_msg = str(res.get("error") or f"ESP32 command '{cmd_type}' failed")
                raise RuntimeError(err_msg)
            return res
        finally:
            sess.pending_futures.pop(cmd_id, None)

    async def send_sms_via_node(
        self,
        node_id: str,
        destination: str,
        text: str,
        unicode_flag: bool,
        timeout: float = 45.0,
        cmd_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Dispatch `send_sms` to an ESP32 T-Call node and return Gammu-compatible `sent_parts`."""
        parts_text = split_multipart(text, unicode_flag=unicode_flag)
        coding = "Unicode_No_Compression" if unicode_flag else "Default_No_Compression"

        timeout = max(timeout, 15.0 + 10.0 * len(parts_text))
        res = await self.dispatch_command(
            node_id=node_id,
            cmd_type="send_sms",
            payload={
                "destination": destination,
                "text": text,
                "parts": parts_text,
                "unicode": unicode_flag,
                "request_delivery_report": True,
            },
            timeout=timeout,
            cmd_id=cmd_id,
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

    async def archive_sim_pdus(
        self,
        node_id: str,
        remaining: list[dict[str, Any]],
        *,
        phone_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Persist undelivered SIM PDUs (encrypted when SMS_ENCRYPTION_KEY is set) after verifying FNV-1a hash (U1, U7)."""
        safe_id = str(node_id or "").replace("\r", "").replace("\n", "").strip()[:64]
        sess = self.sessions.get(node_id)
        eff_pid = phone_id or (sess.phone_id if sess is not None else None)
        rows_to_store: list[tuple[str, str | None, int, str, str, str, str]] = []
        confirm: list[dict[str, Any]] = []

        for item in remaining:
            if not isinstance(item, dict):
                continue
            idx = item.get("index")
            pdu_hash = str(item.get("pdu_hash") or "").strip().lower()[:16]
            pdu_hex = str(item.get("pdu") or "").replace("\r", "").replace("\n", "").strip()[:512]
            if idx is None or not pdu_hash or not pdu_hex:
                continue
            slot_i = int(idx)
            # U7: Verify stored PDU actually hashes to pdu_hash before confirming deletion
            computed_hash = _fnv1a32_hex(pdu_hex)
            if computed_hash != pdu_hash:
                logger.warning(
                    "ESP32 %s flush_sim skipped confirm for slot=%d: PDU hash mismatch (claimed=%s computed=%s)",
                    safe_id,
                    slot_i,
                    pdu_hash,
                    computed_hash,
                )
                continue
            sender = ""
            text_decoded = ""
            try:
                decoded = decode_deliver_pdu(pdu_hex)
                if decoded:
                    sender = str(decoded.get("sender") or "").strip()[:64]
                    text_decoded = str(decoded.get("text") or "")
            except Exception:
                pass
            # U1: Encrypt both raw_pdu and text_decoded at rest when SMS_ENCRYPTION_KEY is configured
            enc_pdu = encrypt_sms_text(pdu_hex, table="esp32_sim_archive")
            enc_text = encrypt_sms_text(text_decoded, table="esp32_sim_archive")
            rows_to_store.append((safe_id, eff_pid, slot_i, pdu_hash, enc_pdu, sender, enc_text))
            confirm.append({"index": slot_i, "pdu_hash": pdu_hash})

        if not rows_to_store:
            return []

        async with get_conn() as conn:
            async with conn.cursor() as cur:
                for row in rows_to_store:
                    await cur.execute(
                        """
                        INSERT INTO esp32_sim_archive (
                            node_id, phone_id, sim_slot, pdu_hash, raw_pdu, sender, text_decoded
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (node_id, sim_slot, pdu_hash) DO NOTHING
                        """,
                        row,
                    )
                await cur.execute(
                    "DELETE FROM esp32_sim_archive WHERE archived_at < now() - (%s || ' days')::interval",
                    (str(SIM_ARCHIVE_RETENTION_DAYS),),
                )
            await conn.commit()

        logger.warning(
            "ESP32 %s flush_sim archived %d undelivered SMS in esp32_sim_archive: %s",
            safe_id,
            len(confirm),
            ", ".join(f"slot={c['index']} hash={c['pdu_hash']}" for c in confirm),
        )
        return confirm

    async def list_sim_archive(
        self,
        node_id: str | None = None,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List & decrypt recovered SIM PDUs from esp32_sim_archive (U2) and prune rows past retention."""
        lim = max(1, min(500, int(limit)))
        off = max(0, int(offset))
        nid = str(node_id).strip() if node_id else None
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "DELETE FROM esp32_sim_archive WHERE archived_at < now() - (%s || ' days')::interval",
                    (str(SIM_ARCHIVE_RETENTION_DAYS),),
                )
                await cur.execute(
                    """
                    SELECT count(*) AS total
                    FROM esp32_sim_archive
                    WHERE (%s::text IS NULL OR node_id = %s)
                    """,
                    (nid, nid),
                )
                total = int((await cur.fetchone())["total"])
                await cur.execute(
                    """
                    SELECT id, node_id, phone_id, sim_slot, pdu_hash, raw_pdu, sender, text_decoded, source, archived_at
                    FROM esp32_sim_archive
                    WHERE (%s::text IS NULL OR node_id = %s)
                    ORDER BY archived_at DESC, id DESC
                    LIMIT %s OFFSET %s
                    """,
                    (nid, nid, lim, off),
                )
                rows = await cur.fetchall()
            await conn.commit()

        items: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["raw_pdu"] = decrypt_sms_text_safe(item.get("raw_pdu"), table="esp32_sim_archive")
            item["text_decoded"] = decrypt_sms_text_safe(item.get("text_decoded"), table="esp32_sim_archive")
            if item.get("archived_at"):
                item["archived_at"] = item["archived_at"].isoformat()
            items.append(item)
        return {"total": total, "limit": lim, "offset": off, "retention_days": SIM_ARCHIVE_RETENTION_DAYS, "items": items}

    async def delete_sim_archive_entry(self, node_id: str, archive_id: int) -> bool:
        """Delete a single archived SIM PDU row by node_id + id (U2)."""
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "DELETE FROM esp32_sim_archive WHERE id = %s AND node_id = %s RETURNING id",
                    (int(archive_id), str(node_id).strip()),
                )
                row = await cur.fetchone()
            await conn.commit()
        return row is not None

    async def flush_sim_via_node(
        self,
        node_id: str,
        worker: Any = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Drain SIM SMS via ESP32 node; when force=True, persist remaining[] to DB then send hash-confirmed delete."""
        res = await self.dispatch_command(
            node_id=node_id,
            cmd_type="flush_sim",
            timeout=65.0,
            raise_on_error=False,
        )
        deleted = int(res.get("deleted", 0))
        sim_used = int(res.get("sim_used", 0))
        sim_size = int(res.get("sim_size", 30)) or 30
        remaining = res.get("remaining") if isinstance(res.get("remaining"), list) else []

        archived_count = 0
        phase2_ran = False
        deleted_indexes: list[int] = []
        kept_indexes: list[int] | None = None
        mismatched_indexes: list[int] = []

        if not res.get("ok", True) and remaining:
            sess = self.sessions.get(node_id)
            eff_pid = getattr(worker, "phone_id", None) or (sess.phone_id if sess is not None else None)
            confirm = await self.archive_sim_pdus(node_id, remaining, phone_id=eff_pid)
            archived_count = len(confirm)

            if force and confirm:
                phase2_ran = True
                res2 = await self.dispatch_command(
                    node_id=node_id,
                    cmd_type="flush_sim",
                    payload={"force": True, "confirm": confirm},
                    timeout=65.0,
                    raise_on_error=False,
                )
                deleted += int(res2.get("undelivered_deleted", 0))
                sim_used = int(res2.get("sim_used", sim_used))
                sim_size = int(res2.get("sim_size", sim_size)) or 30
                if isinstance(res2.get("deleted_indexes"), list):
                    deleted_indexes = [int(x) for x in res2["deleted_indexes"]]
                if isinstance(res2.get("kept_indexes"), list):
                    kept_indexes = [int(x) for x in res2["kept_indexes"]]
                if isinstance(res2.get("mismatched_indexes"), list):
                    mismatched_indexes = [int(x) for x in res2["mismatched_indexes"]]
                res = res2

        sess = self.sessions.get(node_id)
        if sess is not None:
            sess.sim_used = sim_used
            sess.sim_size = sim_size
        if worker is not None:
            worker.sim_used = sim_used
            worker.sim_size = sim_size

        out: dict[str, Any] = {"deleted": deleted, "sim_used": sim_used, "sim_size": sim_size}
        if phase2_ran:
            rem_left = max(len(kept_indexes), sim_used) if kept_indexes is not None else sim_used
        else:
            rem_left = max(len(remaining), sim_used) if not res.get("ok", True) else 0
        if rem_left > 0:
            out["remaining"] = rem_left
        if archived_count > 0:
            out["archived"] = archived_count
        if deleted_indexes:
            out["deleted_indexes"] = deleted_indexes
        if kept_indexes:
            out["kept_indexes"] = kept_indexes
        if mismatched_indexes:
            out["mismatched_indexes"] = mismatched_indexes
        if res.get("partial"):
            out["partial"] = True
        return out

    async def handle_node_event(self, node_id: str, data: dict[str, Any]) -> dict[str, Any]:
        """Process an incoming event from an ESP32 node (via WebSocket or HTTP POST)."""
        from app.services.modem_manager import modem_manager

        sess = self.get_or_create_session(node_id)
        now_mono = time.monotonic()
        now_iso = datetime.now(timezone.utc).isoformat()
        sess.last_seen_mono = now_mono
        sess.last_seen_iso = now_iso
        if sess.ws is None:
            sess.transport = "http"

        ev_type = str(data.get("type") or "telemetry").strip().lower()

        if ev_type == "cmd_queued":
            # Firmware 2.8.2+: command accepted and queued behind an active SMS batch;
            # leave pending_futures unresolved until the real cmd_result arrives.
            return {"ok": True, "queued": True}

        if ev_type == "pong":
            # Reply to server-initiated JSON keepalive ping; last_seen was already updated above.
            return {"ok": True}

        if ev_type == "cmd_result":
            if data.get("fw_version") or data.get("firmware_version"):
                await self._update_session_telemetry(sess, data, modem_manager)
            cmd_id = str(data.get("cmd_id") or "")
            fut = sess.pending_futures.get(cmd_id)
            if fut is not None and not fut.done():
                fut.set_result(data)
            if data.get("at_log") and sess.phone_id:
                self._wake_bound_worker(sess.phone_id, str(data["at_log"]))
            return {"ok": True, "ack": cmd_id}

        if ev_type == "at_log":
            line = str(data.get("line") or data.get("message") or "").strip()
            if line and sess.phone_id:
                self._wake_bound_worker(sess.phone_id, f"[ESP32:{node_id}] {line}")
            return {"ok": True}

        if ev_type == "call_ring":
            caller = str(data.get("caller") or "Unknown").strip()
            action = str(data.get("action") or "hangup").strip()
            if caller and caller != "Unknown":
                self.notify_incoming_call(sess.phone_id, caller)
            if sess.phone_id:
                self._wake_bound_worker(
                    sess.phone_id,
                    f"<< RING / +CLIP from {caller} on ESP32 {node_id} (action={action})",
                )
            try:
                hub.broadcast(
                    {
                        "type": "call_ring",
                        "node_id": node_id,
                        "phone_id": sess.phone_id,
                        "caller": caller,
                        "action": action,
                    }
                )
            except Exception:
                pass
            return {"ok": True}

        if ev_type == "sms_received":
            res = await self._handle_sms_received(sess, data, modem_manager)
            return res if isinstance(res, dict) else {"ok": True}

        if ev_type == "sms_undecodable":
            raw_pdu = str(data.get("raw_pdu") or "").replace("\r", "").replace("\n", "").strip()[:512]
            reason = str(data.get("reason") or "decode_failed").replace("\r", "").replace("\n", "").strip()[:120]
            raw_slot = data.get("sim_index")
            safe_slot = int(raw_slot) if isinstance(raw_slot, int) and not isinstance(raw_slot, bool) else -1
            safe_id = str(node_id or "").replace("\r", "").replace("\n", "")
            logger.warning(
                "ESP32 %s reported undecodable SMS slot=%d reason=%s pdu=%s",
                safe_id,
                safe_slot,
                reason,
                raw_pdu,
            )
            if sess.phone_id:
                self._wake_bound_worker(
                    sess.phone_id,
                    f"[ESP32:{safe_id}] Undecodable SMS slot={safe_slot} ({reason}) raw_pdu={raw_pdu}",
                )
            return {"ok": True, "logged": True}

        if ev_type == "modem_event":
            ev_name = str(data.get("event") or "modem_event").replace("\r", "").replace("\n", "").strip()[:64]
            detail = str(data.get("detail") or "").replace("\r", "").replace("\n", "").strip()[:240]
            if data.get("cpin"):
                sess.cpin = str(data["cpin"]).replace("\r", "").replace("\n", "").strip()[:32]
            safe_id = str(node_id or "").replace("\r", "").replace("\n", "")
            logger.warning("ESP32 %s modem_event '%s': %s", safe_id, ev_name, detail)
            if sess.phone_id:
                self._wake_bound_worker(
                    sess.phone_id,
                    f"[ESP32:{safe_id}] {ev_name}: {detail}",
                )
            return {"ok": True}

        if ev_type == "delivery_report":
            await self._handle_delivery_report(sess, data, modem_manager)
            return {"ok": True}

        # Default: 'hello' or 'telemetry' or 'heartbeat'
        await self._update_session_telemetry(sess, data, modem_manager)
        return {
            "ok": True,
            "node_id": node_id,
            "phone_id": sess.phone_id,
            "server_time": now_iso,
        }

    async def _update_session_telemetry(
        self,
        sess: Esp32Session,
        data: dict[str, Any],
        modem_manager: Any,
    ) -> None:
        # AD1: Log board start/restart before any session field is overwritten so
        # boot_reason and pre-restart watchdog/power context survive reboots.
        new_uptime: int | None = None
        raw_uptime = data.get("uptime_sec")
        if raw_uptime is not None and not isinstance(raw_uptime, bool):
            try:
                new_uptime = int(raw_uptime)
            except (TypeError, ValueError):
                new_uptime = None
        if new_uptime is not None and (sess.uptime_sec is None or new_uptime < sess.uptime_sec):
            safe_id = str(sess.node_id or "").replace("\r", "").replace("\n", "").strip()[:64]
            safe_boot_reason = (
                str(data.get("boot_reason") or "").replace("\r", "").replace("\n", "").strip()[:80]
                or "unknown"
            )
            safe_fw = (
                str(data.get("firmware_version") or data.get("fw_version") or "")
                .replace("\r", "")
                .replace("\n", "")
                .strip()[:32]
                or "unknown"
            )
            prev_uptime_str = str(sess.uptime_sec) if sess.uptime_sec is not None else "none"
            safe_prev_wdt = (
                str(sess.last_wdt_event or "").replace("\r", "").replace("\n", "").strip()[:120]
                or "none"
            )
            safe_prev_power_urc = (
                str(sess.last_power_urc or "").replace("\r", "").replace("\n", "").strip()[:80]
                or "none"
            )
            logger.warning(
                "ESP32 %s boot/restart: boot_reason='%s' fw=%s uptime_sec=%d prev_uptime_sec=%s prev_last_wdt_event='%s' prev_last_power_urc='%s'",
                safe_id,
                safe_boot_reason,
                safe_fw,
                new_uptime,
                prev_uptime_str,
                safe_prev_wdt,
                safe_prev_power_urc,
            )

        if data.get("board_revision"):
            sess.board_revision = str(data["board_revision"])[:32]
        if data.get("pmu_chip") is not None:
            sess.pmu_chip = str(data["pmu_chip"])[:32]
        if data.get("firmware_version") is not None:
            sess.firmware_version = str(data["firmware_version"])[:32]
        clear_ota_seq_state = False
        if data.get("fw_seq") is not None:
            try:
                sess.fw_seq = int(data["fw_seq"])
                sess.ota_seq_cleared = False
            except (TypeError, ValueError):
                pass
        elif str(data.get("firmware_version") or "").strip():
            # W5: Heartbeat carries firmware_version without fw_seq (<=2.9.3 after rollback) -> clear stale 2.9.4+ state
            clear_ota_seq_state = True
            sess.fw_seq = None
            sess.ota_pending_verify = None
            sess.ota_seq_cleared = True
        if data.get("ota_pending_verify") is not None:
            sess.ota_pending_verify = bool(data["ota_pending_verify"])
            sess.ota_seq_cleared = False
        if data.get("signed_ota_enforced") is not None:
            sess.signed_ota_enforced = bool(data["signed_ota_enforced"])
        if data.get("mac_address") is not None:
            sess.mac_address = str(data["mac_address"])[:32]
        if data.get("local_ip") is not None:
            sess.local_ip = str(data["local_ip"])[:64]
        if data.get("wifi_ssid") is not None:
            sess.wifi_ssid = str(data["wifi_ssid"])[:64]
        if data.get("wifi_rssi") is not None:
            sess.wifi_rssi = int(data["wifi_rssi"])
        if data.get("free_heap") is not None:
            sess.free_heap = int(data["free_heap"])
        if new_uptime is not None:
            sess.uptime_sec = new_uptime
        if data.get("battery_mv") is not None:
            mv_val = int(data["battery_mv"])
            sess.battery_mv = mv_val if mv_val > 0 else None
        if data.get("battery_pct") is not None:
            sess.battery_pct = max(0, min(100, int(data["battery_pct"])))
        elif data.get("battery") is not None:
            sess.battery_pct = max(0, min(100, int(data["battery"])))
        if data.get("charging") is not None:
            sess.charging = bool(data["charging"])
        if data.get("usb_power") is not None:
            sess.usb_power = bool(data["usb_power"])
        if data.get("battery_full") is not None:
            sess.battery_full = bool(data["battery_full"])
        if data.get("battery_present") is not None:
            sess.battery_present = bool(data["battery_present"])
        if data.get("vbus_mv") is not None:
            vbus_val = int(data["vbus_mv"])
            sess.vbus_mv = vbus_val if vbus_val > 0 else None
        if data.get("battery_ma") is not None:
            sess.battery_ma = int(data["battery_ma"])
        if data.get("sim_vbat_mv") is not None:
            sv_val = int(data["sim_vbat_mv"])
            sess.sim_vbat_mv = sv_val if sv_val > 0 else None
        if data.get("power_source") is not None:
            sess.power_source = str(data["power_source"]).strip()[:48]
        if data.get("imei"):
            new_imei = str(data["imei"]).strip()[:32]
            if sess.imei and new_imei != sess.imei:
                # Physical modem/board changed for this node_id — clear prior SIM/network state
                sess.imsi = ""
                sess.iccid = ""
                sess.net_name = ""
                sess.net_code = ""
                sess.csq_rssi = None
                sess.signal_dbm = None
                sess.signal = 0
                sess.sim_used = 0
            sess.imei = new_imei

        if data.get("modem_ready") is not None:
            sess.modem_ready = bool(data["modem_ready"])
        if data.get("cpin") is not None:
            sess.cpin = str(data["cpin"]).strip()[:32]

        cpin_upper = sess.cpin.upper()
        if data.get("modem_cooldown") is not None:
            sess.modem_cooldown = bool(data["modem_cooldown"])
        if data.get("modem_cooldown_remaining_sec") is not None:
            sess.modem_cooldown_remaining_sec = max(0, int(data["modem_cooldown_remaining_sec"]))
        elif data.get("modem_cooldown") is False:
            sess.modem_cooldown_remaining_sec = 0

        in_cooldown = bool(sess.modem_cooldown or "COOLDOWN" in cpin_upper)
        sim_missing_or_locked = bool(
            cpin_upper
            and cpin_upper != "READY"
            and (
                "NO_SIM" in cpin_upper
                or "NOT INSERTED" in cpin_upper
                or "ERROR" in cpin_upper
                or "SIM PIN" in cpin_upper
                or "SIM PUK" in cpin_upper
                or "MODEM_NO_RESPONSE" in cpin_upper
            )
        )
        modem_down = data.get("modem_ready") is not None and not sess.modem_ready

        if "imsi" in data and str(data.get("imsi") or "").strip():
            sess.imsi = str(data.get("imsi") or "").strip()[:35]
        elif "imsi" in data and not in_cooldown:
            sess.imsi = ""
        if "iccid" in data and str(data.get("iccid") or "").strip():
            sess.iccid = str(data.get("iccid") or "").strip()[:32]
        elif "iccid" in data and not in_cooldown:
            sess.iccid = ""

        if in_cooldown:
            sess.net_name = ""
            sess.net_code = ""
            sess.csq_rssi = None
            sess.signal_dbm = None
            sess.signal = 0
            if data.get("creg") is not None:
                sess.creg = str(data["creg"]).strip()[:32]
            rem = sess.modem_cooldown_remaining_sec
            sess.modem_state = f"Cool-down ({rem // 60}m {rem % 60:02d}s)" if rem > 0 else "Cool-down"
            sess.network_state = "Paused (Cool-down)"
        elif sim_missing_or_locked or modem_down:
            sess.imsi = ""
            sess.iccid = ""
            sess.net_name = ""
            sess.net_code = ""
            sess.csq_rssi = None
            sess.signal_dbm = None
            sess.signal = 0
            sess.sim_used = 0
            sess.sim_size = 0
            if data.get("creg") is not None:
                sess.creg = str(data["creg"]).strip()[:32]
            if modem_down or "MODEM_NO_RESPONSE" in cpin_upper:
                sess.modem_state = "No UART"
                sess.network_state = "No Modem"
            elif "SIM PIN" in cpin_upper or "SIM PUK" in cpin_upper:
                sess.modem_state = sess.cpin
                sess.network_state = sess.cpin
            else:
                sess.modem_state = "No SIM"
                sess.network_state = "No SIM"
        else:
            if data.get("csq_rssi") is not None:
                csq = int(data["csq_rssi"])
                if 0 <= csq <= 31:
                    sess.csq_rssi = csq
                    sess.signal_dbm = -113 + (2 * csq)
                    sess.signal = round((csq / 31.0) * 100)
                else:
                    sess.csq_rssi = None
                    sess.signal_dbm = None
                    sess.signal = 0
            elif data.get("signal") is not None:
                sess.signal = max(0, min(100, int(data["signal"])))
                if data.get("signal_dbm") is not None:
                    sess.signal_dbm = int(data["signal_dbm"])

            if data.get("network_state"):
                sess.network_state = str(data["network_state"])[:64]
            elif data.get("creg_stat") is not None:
                creg_map = {
                    0: "Not Registered",
                    1: "Registered (Home)",
                    2: "Searching...",
                    3: "Registration Denied",
                    4: "Unknown",
                    5: "Roaming",
                }
                sess.network_state = creg_map.get(int(data["creg_stat"]), "Searching...")
            elif data.get("creg") is not None:
                creg_raw = str(data["creg"]).strip()
                sess.creg = creg_raw[:32]
                if data.get("cell_registered"):
                    sess.network_state = "Roaming" if creg_raw.endswith(",5") else "Registered (Home)"
                elif creg_raw.endswith(",2"):
                    sess.network_state = "Searching..."
                elif creg_raw.endswith(",3"):
                    sess.network_state = "Registration Denied"
                elif creg_raw.endswith(",4"):
                    sess.network_state = "Unknown"
                else:
                    sess.network_state = "Not Registered"

            has_reg_info = any(k in data for k in ("cell_registered", "creg", "creg_stat", "network_state"))
            explicitly_unregistered = (
                data.get("cell_registered") is False
                or (has_reg_info and sess.network_state not in ("Registered (Home)", "Roaming"))
            )

            if data.get("net_code") is not None:
                sess.net_code = str(data["net_code"]).strip()[:16]
            if data.get("net_name") is not None:
                sess.net_name = str(data["net_name"]).strip()[:64]
            if not explicitly_unregistered:
                if not sess.net_name and sess.net_code in GSM_NETWORK_NAMES:
                    sess.net_name = GSM_NETWORK_NAMES[sess.net_code]
                if not sess.net_name and sess.imsi and len(sess.imsi) >= 5:
                    mcc_mnc = sess.imsi[:5]
                    if mcc_mnc in GSM_NETWORK_NAMES:
                        sess.net_name = GSM_NETWORK_NAMES[mcc_mnc]
                        if not sess.net_code:
                            sess.net_code = mcc_mnc
            else:
                # Never display a fabricated carrier name when the modem is unregistered / denied
                sess.net_name = ""
                sess.net_code = ""

            if data.get("sim_used") is not None:
                sess.sim_used = int(data["sim_used"])
            if data.get("sim_size") is not None:
                sess.sim_size = int(data["sim_size"]) or 30
            if data.get("modem_state"):
                sess.modem_state = str(data["modem_state"])[:64]
            elif data.get("modem_ready") is not None:
                if not sess.modem_ready:
                    sess.modem_state = "No UART"
                elif explicitly_unregistered and sess.network_state:
                    sess.modem_state = sess.network_state
                else:
                    sess.modem_state = "Ready"

        clear_sim_identity = bool(
            sim_missing_or_locked
            or modem_down
            or ("imsi" in data and not sess.imsi)
        )
        clear_iccid_identity = bool(
            sim_missing_or_locked
            or modem_down
            or ("iccid" in data and not sess.iccid)
        )
        if data.get("gateway_ip") is not None:
            sess.gateway_ip = str(data["gateway_ip"])[:64]
        if data.get("subnet_mask") is not None:
            sess.subnet_mask = str(data["subnet_mask"])[:64]
        if data.get("dns1") is not None:
            sess.dns1 = str(data["dns1"])[:64]
        if data.get("dns2") is not None:
            sess.dns2 = str(data["dns2"])[:64]
        if data.get("cfg_static_ip") is not None:
            sess.cfg_static_ip = str(data["cfg_static_ip"])[:64]
        if data.get("cfg_gateway") is not None:
            sess.cfg_gateway = str(data["cfg_gateway"])[:64]
        if data.get("cfg_subnet") is not None:
            sess.cfg_subnet = str(data["cfg_subnet"])[:64]
        if data.get("cfg_dns1") is not None:
            sess.cfg_dns1 = str(data["cfg_dns1"])[:64]
        if data.get("cfg_dns2") is not None:
            sess.cfg_dns2 = str(data["cfg_dns2"])[:64]
        if data.get("ap_ip") is not None:
            sess.ap_ip = str(data["ap_ip"])[:64]
        if data.get("ws_url") is not None:
            sess.ws_url = str(data["ws_url"])[:200]
        if data.get("http_base") is not None:
            sess.http_base = str(data["http_base"])[:200]
        if data.get("tls_insecure") is not None:
            sess.tls_insecure = bool(data["tls_insecure"])
        if data.get("has_custom_ca") is not None:
            sess.has_custom_ca = bool(data["has_custom_ca"])
        if data.get("custom_ca_len") is not None:
            sess.custom_ca_len = max(0, int(data["custom_ca_len"]))
        if data.get("has_ap_pass") is not None:
            sess.has_ap_pass = bool(data["has_ap_pass"])
        if data.get("last_ws_error") is not None:
            sess.last_ws_error = str(data["last_ws_error"])[:200]
        if data.get("ntp_synced") is not None:
            sess.ntp_synced = bool(data["ntp_synced"])
        if data.get("ntp_server_1") is not None:
            sess.ntp_server_1 = str(data["ntp_server_1"])[:120]
        if data.get("ntp_server_2") is not None:
            sess.ntp_server_2 = str(data["ntp_server_2"])[:120]
        if data.get("ntp_tz") is not None:
            sess.ntp_tz = str(data["ntp_tz"])[:80]
        if data.get("time_local") is not None:
            sess.time_local = str(data["time_local"])[:64]
        if data.get("time_utc") is not None:
            sess.time_utc = str(data["time_utc"])[:64]
        if data.get("boot_reason") is not None:
            sess.boot_reason = str(data["boot_reason"])[:80]
        if data.get("stack_hwm_bytes") is not None:
            sess.stack_hwm_bytes = max(0, int(data["stack_hwm_bytes"]))
        if data.get("nvs_used_entries") is not None:
            sess.nvs_used_entries = max(0, int(data["nvs_used_entries"]))
        if data.get("nvs_available_entries") is not None:
            sess.nvs_available_entries = max(0, int(data["nvs_available_entries"]))
        if data.get("offline_reboots") is not None:
            sess.offline_reboots = max(0, int(data["offline_reboots"]))
        if data.get("sms_quarantined_count") is not None:
            sess.sms_quarantined_count = max(0, int(data["sms_quarantined_count"]))
        if "sms_config_error" in data:
            sess.sms_config_error = str(data.get("sms_config_error") or "")[:64]
        elif data.get("sms_quarantined_count") is not None:
            # Field omitted by 2.9.1 when no config error is active
            sess.sms_config_error = ""
        if data.get("last_power_urc") is not None:
            sess.last_power_urc = str(data["last_power_urc"])[:80]
        elif data.get("sms_quarantined_count") is not None:
            sess.last_power_urc = ""
        if data.get("at_fail_streak") is not None:
            sess.at_fail_streak = int(data["at_fail_streak"])
        if data.get("hard_resets") is not None:
            sess.hard_resets = int(data["hard_resets"])
        if data.get("cell_resets") is not None:
            sess.cell_resets = int(data["cell_resets"])
        if data.get("last_wdt_event") is not None:
            sess.last_wdt_event = str(data["last_wdt_event"])[:120]
        if data.get("locating") is not None:
            sess.locating = bool(data["locating"])
        if data.get("locate_remaining_sec") is not None:
            sess.locate_remaining_sec = max(0, int(data["locate_remaining_sec"]))

        # Persist telemetry snapshot in `esp32_node` and resolve `phone_id`
        rebound_phone_ids: list[str] = []
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    UPDATE esp32_node n
                    SET board_revision = COALESCE(NULLIF(%s, 'auto'), n.board_revision),
                        pmu_chip = CASE WHEN %s <> '' THEN %s ELSE n.pmu_chip END,
                        firmware_version = CASE WHEN %s <> '' THEN %s ELSE n.firmware_version END,
                        fw_seq = CASE WHEN %s THEN NULL ELSE COALESCE(%s, n.fw_seq) END,
                        ota_pending_verify = CASE WHEN %s THEN NULL ELSE COALESCE(%s, n.ota_pending_verify) END,
                        signed_ota_enforced = COALESCE(%s, n.signed_ota_enforced),
                        mac_address = CASE WHEN %s <> '' THEN %s ELSE n.mac_address END,
                        local_ip = CASE WHEN %s <> '' THEN %s ELSE n.local_ip END,
                        wifi_ssid = CASE WHEN %s <> '' THEN %s ELSE n.wifi_ssid END,
                        wifi_rssi = COALESCE(%s, n.wifi_rssi),
                        free_heap = COALESCE(%s, n.free_heap),
                        uptime_sec = COALESCE(%s, n.uptime_sec),
                        battery_mv = COALESCE(%s, n.battery_mv),
                        battery_pct = COALESCE(%s, n.battery_pct),
                        charging = %s,
                        imei = CASE WHEN %s <> '' THEN %s ELSE n.imei END,
                        imsi = CASE WHEN %s OR %s <> '' THEN %s ELSE n.imsi END,
                        iccid = CASE WHEN %s OR %s <> '' THEN %s ELSE n.iccid END,
                        last_seen_at = now()
                    WHERE n.node_id = %s
                    RETURNING n.phone_id, (SELECT s.imsi FROM sim s WHERE s.phone_id = n.phone_id) AS bound_sim_imsi
                    """,
                    (
                        sess.board_revision,
                        sess.pmu_chip,
                        sess.pmu_chip,
                        sess.firmware_version,
                        sess.firmware_version,
                        clear_ota_seq_state,
                        sess.fw_seq,
                        clear_ota_seq_state,
                        sess.ota_pending_verify,
                        sess.signed_ota_enforced,
                        sess.mac_address,
                        sess.mac_address,
                        sess.local_ip,
                        sess.local_ip,
                        sess.wifi_ssid,
                        sess.wifi_ssid,
                        sess.wifi_rssi,
                        sess.free_heap,
                        sess.uptime_sec,
                        sess.battery_mv,
                        sess.battery_pct,
                        sess.charging,
                        sess.imei,
                        sess.imei,
                        clear_sim_identity,
                        sess.imsi,
                        sess.imsi,
                        clear_iccid_identity,
                        sess.iccid,
                        sess.iccid,
                        sess.node_id,
                    ),
                )
                row = await cur.fetchone()
                current_pid = str(row["phone_id"]) if (row and row.get("phone_id")) else None
                bound_sim_imsi = str(row.get("bound_sim_imsi") or "").strip() if row else ""

                # If a different SIM card was swapped into this board (or SIM removed), detach the stale phone_id first
                if current_pid and bound_sim_imsi and (clear_sim_identity or (sess.imsi and sess.imsi != bound_sim_imsi)):
                    await cur.execute(
                        "UPDATE esp32_node SET phone_id = NULL WHERE node_id = %s",
                        (sess.node_id,),
                    )
                    await cur.execute(
                        "UPDATE sim SET device_path = '', updated_at = now() WHERE phone_id = %s AND device_path = %s",
                        (current_pid, f"esp32://{sess.node_id}"),
                    )
                    rebound_phone_ids.append(current_pid)
                    current_pid = None

                if current_pid:
                    sess.phone_id = current_pid
                else:
                    sess.phone_id = None
                    if sess.imsi:
                        # Auto-match by IMSI only for SIMs not explicitly bound to a local USB device
                        await cur.execute(
                            """
                            SELECT phone_id FROM sim
                            WHERE device_path = %s
                               OR (imsi = %s AND imsi <> '' AND (COALESCE(device_path, '') = '' OR device_path LIKE 'esp32://%%'))
                            ORDER BY (imsi = %s) DESC, (device_path = %s) DESC
                            LIMIT 1
                            """,
                            (f"esp32://{sess.node_id}", sess.imsi, sess.imsi, f"esp32://{sess.node_id}"),
                        )
                        sim_row = await cur.fetchone()
                        if sim_row:
                            sess.phone_id = str(sim_row["phone_id"])
                            # Ensure at most ONE ESP32 node owns a given phone_id (handles physical SIM swaps)
                            await cur.execute(
                                "UPDATE esp32_node SET phone_id = NULL WHERE phone_id = %s AND node_id <> %s",
                                (sess.phone_id, sess.node_id),
                            )
                            for other_id, other_sess in self.sessions.items():
                                if other_id != sess.node_id and other_sess.phone_id == sess.phone_id:
                                    other_sess.phone_id = None
                            await cur.execute(
                                "UPDATE esp32_node SET phone_id = %s WHERE node_id = %s",
                                (sess.phone_id, sess.node_id),
                            )
                            await cur.execute(
                                """
                                UPDATE sim
                                SET device_path = %s, updated_at = now()
                                WHERE phone_id = %s
                                  AND (COALESCE(device_path, '') = '' OR device_path LIKE 'esp32://%%')
                                """,
                                (f"esp32://{sess.node_id}", sess.phone_id),
                            )
                            rebound_phone_ids.append(sess.phone_id)
                await conn.commit()

        if rebound_phone_ids and callable(getattr(modem_manager, "reload_sim", None)):
            for rpid in dict.fromkeys(rebound_phone_ids):
                try:
                    reload_res = modem_manager.reload_sim(rpid)
                    if asyncio.iscoroutine(reload_res):
                        await reload_res
                except Exception as exc:
                    logger.warning("Failed to reload worker after ESP32 SIM swap for '%s': %s", rpid, exc)

        # Sync worker telemetry only if that worker is not bound to USB or another ESP32 node
        if sess.phone_id:
            w = modem_manager.workers.get(sess.phone_id)
            mismatched_worker = w is not None and (
                w.is_esp32 is False
                or (isinstance(w.esp32_node_id, str) and w.esp32_node_id != sess.node_id)
            )
            if w is not None and not mismatched_worker:
                w.network_state = sess.network_state
                w.signal_dbm = sess.signal_dbm
                w.csq_rssi = sess.csq_rssi
                w.sim_used = sess.sim_used
                w.sim_size = sess.sim_size
                w.modem_state = sess.modem_state or "Idle"
                w._connected = True
                w.active_state = "active"
                w.sub_state = "running"
                if not w.started_at:
                    w.started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                await w._update_telemetry_db(self.get_node_telemetry(sess.node_id))
                w.wake_event.set()

        try:
            hub.broadcast(
                {
                    "type": "esp32_telemetry",
                    "node_id": sess.node_id,
                    "phone_id": sess.phone_id,
                    "online": True,
                    "signal": sess.signal,
                    "signal_dbm": sess.signal_dbm,
                    "battery_mv": sess.battery_mv,
                    "battery_pct": sess.battery_pct,
                    "charging": sess.charging,
                    "usb_power": sess.usb_power,
                    "battery_full": sess.battery_full,
                    "power_source": sess.power_source,
                    "sim_vbat_mv": sess.sim_vbat_mv,
                    "wifi_rssi": sess.wifi_rssi,
                    "network_state": sess.network_state,
                }
            )
        except Exception:
            pass

    async def _handle_sms_received(
        self,
        sess: Esp32Session,
        data: dict[str, Any],
        modem_manager: Any,
    ) -> dict[str, Any]:
        event_id = str(data.get("event_id") or "").strip()[:64] or None
        raw_pdu = str(data.get("pdu") or "").strip()
        decoded_pdu = decode_deliver_pdu(raw_pdu) if raw_pdu else None
        if decoded_pdu:
            sender = str(decoded_pdu["sender"] or "Unknown").strip()[:40]
            text = str(decoded_pdu["text"] or "")
            smsc = str(decoded_pdu["smsc"] or data.get("smsc") or "")[:20]
            udh = str(decoded_pdu["udh"] or data.get("udh") or "").strip().upper()[:40]
            coding = str(decoded_pdu["coding"] or "")
            class_code = int(decoded_pdu.get("class_code", data.get("class_code", -1)))
        else:
            raw_sender = str(data.get("sender") or "Unknown").strip()
            sender = rescue_legacy_esp32_sender(raw_sender).replace("\x00", "")[:40] or "Unknown"
            text = rescue_legacy_esp32_gsm7_text(str(data.get("text") or ""))
            smsc = str(data.get("smsc") or "").replace("\x00", "")[:20]
            udh = str(data.get("udh") or "").strip().upper()[:40]
            coding_in = str(data.get("coding") or "")
            if coding_in not in ("Default_No_Compression", "Unicode_No_Compression", "8bit"):
                coding = "Default_No_Compression" if is_gsm7(text) else "Unicode_No_Compression"
            else:
                coding = coding_in
            class_code = int(data.get("class_code", -1))

        self.notify_incoming_sms(sess.phone_id, sender, text)

        now_utc = datetime.now(timezone.utc)
        msg_dt = now_utc.replace(tzinfo=None)
        raw_sent_at = str(
            (decoded_pdu.get("sent_at") if decoded_pdu else "") or data.get("sent_at") or ""
        ).strip()
        if raw_sent_at:
            try:
                parsed = datetime.fromisoformat(raw_sent_at.replace("Z", "+00:00"))
                if parsed.tzinfo is not None:
                    parsed_utc = parsed.astimezone(timezone.utc)
                else:
                    parsed_utc = parsed.replace(tzinfo=timezone.utc)
                if 2020 <= parsed_utc.year <= 2099 and parsed_utc <= now_utc + timedelta(hours=24):
                    msg_dt = parsed_utc.replace(tzinfo=None)
            except ValueError:
                pass

        msg_obj = {
            "sender": sender,
            "text": text,
            "dt": msg_dt,
            "coding": coding,
            "udh": udh,
            "smsc": smsc,
            "class": class_code,
            "locations": [],
            "parts_count": max(1, int(data.get("parts_count", 1))),
            "source_event_id": event_id,
        }

        if sess.phone_id and sess.phone_id in modem_manager.workers:
            w = modem_manager.workers[sess.phone_id]
            await w._process_incoming_messages([msg_obj])
            return {"ok": True}

        # Fallback: insert directly into `inbox` if worker is not active (idempotent on event_id)
        target_phone_id = sess.phone_id or sess.node_id
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                if event_id:
                    await cur.execute(
                        "SELECT inbox_id FROM inbox_meta WHERE source_event_id = %s LIMIT 1",
                        (event_id,),
                    )
                    dup = await cur.fetchone()
                    if dup:
                        return {"ok": True, "inbox_id": int(dup["inbox_id"]), "deduplicated": True}
                try:
                    await cur.execute(
                        """
                        INSERT INTO inbox (
                            "ReceivingDateTime", "Text", "SenderNumber", "Coding",
                            "UDH", "SMSCNumber", "Class", "TextDecoded", "RecipientID", "Processed"
                        )
                        VALUES (%s, '', %s, %s, %s, %s, %s, %s, %s, false)
                        RETURNING "ID"
                        """,
                        (
                            msg_obj["dt"],
                            msg_obj["sender"],
                            msg_obj["coding"],
                            msg_obj["udh"],
                            msg_obj["smsc"],
                            msg_obj["class"],
                            encrypt_sms_text(msg_obj["text"], table="inbox"),
                            target_phone_id,
                        ),
                    )
                    if event_id:
                        new_row = await cur.fetchone()
                        if new_row and new_row.get("ID") is not None:
                            await cur.execute(
                                "UPDATE inbox_meta SET source_event_id = %s WHERE inbox_id = %s",
                                (event_id, int(new_row["ID"])),
                            )
                    await conn.commit()
                except Exception as exc:
                    if event_id and (
                        "UniqueViolation" in type(exc).__name__
                        or "inbox_meta_source_event_idx" in str(exc)
                    ):
                        await conn.rollback()
                        return {"ok": True, "deduplicated": True}
                    raise
        return {"ok": True}

    async def _handle_delivery_report(
        self,
        sess: Esp32Session,
        data: dict[str, Any],
        modem_manager: Any,
    ) -> None:
        report = {
            "MessageReference": int(data.get("tpmr", data.get("MessageReference", -1))),
            "Number": str(data.get("destination") or data.get("Number") or "").strip(),
            "Text": str(data.get("status_text") or data.get("Text") or "Delivered").strip(),
            "DeliveryStatus": int(data.get("delivery_status", data.get("DeliveryStatus", 0))),
            "SMSCDateTime": datetime.now(timezone.utc).replace(tzinfo=None),
        }
        if sess.phone_id and sess.phone_id in modem_manager.workers:
            w = modem_manager.workers[sess.phone_id]
            await w._process_status_reports([report])


esp32_manager = Esp32Manager()

from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.auth import CurrentUser, get_current_user, require_admin
from app.db import get_conn
from app.services.events import hub
from app.services.multipart import (
    assemble_inbox_rows,
    build_fuzzy_search_params,
    estimate_sms_parts,
    is_gsm7,
    score_text_search,
)
from app.services.send_service import queue_sms
from app.services.sms_crypto import decrypt_sms_text_safe

router = APIRouter(prefix="/api", tags=["messages"])


class SendSmsRequest(BaseModel):
    to: str = Field(min_length=1, max_length=64)
    text: str = Field(min_length=1, max_length=1600)
    gsm7_translit: bool = True


def _to_iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        local_tz = datetime.now().astimezone().tzinfo or timezone.utc
        dt = dt.replace(tzinfo=local_tz)
    return dt.isoformat()


@router.get("/sms/estimate")
async def estimate_parts(
    text: str = Query(default=""),
    gsm7_translit: bool = Query(default=True),
):
    return estimate_sms_parts(text, gsm7_translit=gsm7_translit)


@router.get("/sims/{phone_id}/threads")
async def list_threads(
    phone_id: str,
    q: str | None = Query(default=None),
    user: CurrentUser = Depends(get_current_user),
):
    if not user.can_access_sim(phone_id):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied for this SIM")

    q_norm, _like_pat, threshold = build_fuzzy_search_params(q)
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            if q_norm is None:
                # Fast path: aggregate in SQL and decrypt only the single latest message per thread
                await cur.execute(
                    """
                    WITH raw_events AS (
                        SELECT
                            i."SenderNumber" AS peer,
                            i."TextDecoded" AS text,
                            (i."ReceivingDateTime" AT TIME ZONE 'UTC') AS ts,
                            'in'::text AS direction,
                            (m.read_at IS NULL) AS unread,
                            NULL::text AS out_status
                        FROM inbox i
                        JOIN inbox_meta m ON m.inbox_id = i."ID"
                        WHERE i."RecipientID" = %s
                          AND m.deleted_in_ui = false
                          AND (i."TextDecoded" <> '' OR i."UDH" = '')
                        UNION ALL
                        SELECT
                            o.destination AS peer,
                            o.text_decoded AS text,
                            o.queued_at AS ts,
                            'out'::text AS direction,
                            false AS unread,
                            o.current_status AS out_status
                        FROM outbound_message o
                        WHERE o.phone_id = %s
                          AND o.deleted_in_ui = false
                    ),
                    latest AS (
                        SELECT DISTINCT ON (peer)
                            peer,
                            text AS last_text,
                            ts AS last_at,
                            direction AS last_direction,
                            out_status AS last_status
                        FROM raw_events
                        ORDER BY peer, ts DESC
                    ),
                    counts AS (
                        SELECT
                            peer,
                            count(*) AS message_count,
                            count(*) FILTER (WHERE unread) AS unread_count
                        FROM raw_events
                        GROUP BY peer
                    )
                    SELECT
                        l.peer,
                        l.last_text,
                        l.last_at,
                        l.last_direction,
                        l.last_status,
                        c.message_count,
                        c.unread_count
                    FROM latest l
                    JOIN counts c USING (peer)
                    ORDER BY l.last_at DESC
                    """,
                    (phone_id, phone_id),
                )
                rows = await cur.fetchall()
                for row in rows:
                    tbl = "inbox" if row["last_direction"] == "in" else "outbound_message"
                    row["last_text"] = decrypt_sms_text_safe(row.get("last_text"), table=tbl)
                return rows

            # Search path: decrypt messages in Python so encrypted bodies remain fully searchable
            await cur.execute(
                """
                SELECT
                    i."SenderNumber" AS peer,
                    i."TextDecoded" AS text,
                    (i."ReceivingDateTime" AT TIME ZONE 'UTC') AS ts,
                    'in'::text AS direction,
                    (m.read_at IS NULL) AS unread,
                    NULL::text AS out_status
                FROM inbox i
                JOIN inbox_meta m ON m.inbox_id = i."ID"
                WHERE i."RecipientID" = %s
                  AND m.deleted_in_ui = false
                  AND (i."TextDecoded" <> '' OR i."UDH" = '')
                UNION ALL
                SELECT
                    o.destination AS peer,
                    o.text_decoded AS text,
                    o.queued_at AS ts,
                    'out'::text AS direction,
                    false AS unread,
                    o.current_status AS out_status
                FROM outbound_message o
                WHERE o.phone_id = %s
                  AND o.deleted_in_ui = false
                """,
                (phone_id, phone_id),
            )
            raw_rows = await cur.fetchall()

    threads: dict[str, dict[str, Any]] = {}
    for r in raw_rows:
        direction = r["direction"]
        tbl = "inbox" if direction == "in" else "outbound_message"
        plain = decrypt_sms_text_safe(r.get("text"), table=tbl)
        peer = r["peer"]
        matched, is_exact, sim_score = score_text_search(q_norm, threshold, f"{peer} {plain}")
        if not matched:
            continue
        ts = r["ts"]
        rank = (1 if is_exact else 0, sim_score, ts.timestamp() if ts else 0.0)
        entry = threads.get(peer)
        if entry is None:
            threads[peer] = {
                "peer": peer,
                "last_text": plain,
                "last_at": ts,
                "last_direction": direction,
                "last_status": r["out_status"],
                "message_count": 1,
                "unread_count": 1 if r["unread"] else 0,
                "_rank": rank,
            }
        else:
            entry["message_count"] += 1
            if r["unread"]:
                entry["unread_count"] += 1
            if rank > entry["_rank"]:
                entry["last_text"] = plain
                entry["last_at"] = ts
                entry["last_direction"] = direction
                entry["last_status"] = r["out_status"]
                entry["_rank"] = rank

    ranked = sorted(threads.values(), key=lambda x: x["_rank"], reverse=True)
    for item in ranked:
        item.pop("_rank", None)
    return ranked



def _peer_candidates(peer: str) -> list[str]:
    decoded = unquote(peer)
    if decoded.startswith(" ") and decoded.strip().isdigit():
        decoded = "+" + decoded.strip()
    candidates = [decoded]
    stripped = decoded.strip()
    if stripped and stripped not in candidates:
        candidates.append(stripped)
    if stripped.startswith("+") and stripped[1:].isdigit():
        if stripped[1:] not in candidates:
            candidates.append(stripped[1:])
    elif stripped.isdigit():
        plus_form = "+" + stripped
        if plus_form not in candidates:
            candidates.append(plus_form)
    return candidates


@router.get("/sims/{phone_id}/threads/{peer:path}")
async def get_thread_messages(
    phone_id: str,
    peer: str,
    user: CurrentUser = Depends(get_current_user),
):
    if not user.can_access_sim(phone_id):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied for this SIM")

    peer_cands = _peer_candidates(peer)
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT
                    i."ID",
                    i."ReceivingDateTime",
                    i."SenderNumber",
                    i."UDH",
                    i."TextDecoded",
                    i."RecipientID",
                    i."SMSCNumber",
                    i."Coding",
                    m.read_at,
                    m.forwarded_at,
                    m.imported_from_spool
                FROM inbox i
                JOIN inbox_meta m ON m.inbox_id = i."ID"
                WHERE i."RecipientID" = %s
                  AND i."SenderNumber" = ANY(%s)
                  AND m.deleted_in_ui = false
                ORDER BY i."ReceivingDateTime" ASC, i."ID" ASC
                """,
                (phone_id, peer_cands),
            )
            in_rows = await cur.fetchall()

            await cur.execute(
                """
                SELECT
                    o.id,
                    o.gammu_id,
                    o.phone_id,
                    o.destination,
                    o.text_decoded,
                    o.text_sha256,
                    o.parts_count,
                    o.created_by_username,
                    o.queued_at,
                    o.sent_at,
                    o.delivered_at,
                    o.carrier_delivery_at,
                    o.current_status,
                    o.status_error,
                    (SELECT count(*) FROM outbox ob WHERE ob."ID" = o.gammu_id) AS still_in_outbox
                FROM outbound_message o
                WHERE o.phone_id = %s
                  AND o.destination = ANY(%s)
                  AND o.deleted_in_ui = false
                ORDER BY o.queued_at ASC, o.id ASC
                """,
                (phone_id, peer_cands),
            )
            out_rows = await cur.fetchall()

    for r in in_rows:
        r["TextDecoded"] = decrypt_sms_text_safe(r.get("TextDecoded"), table="inbox")

    assembled_in = assemble_inbox_rows(in_rows)
    timeline: list[dict[str, Any]] = []

    for m in assembled_in:
        timeline.append(
            {
                "id": m.id,
                "part_ids": m.part_ids,
                "direction": "in",
                "phone_id": m.phone_id,
                "peer": m.sender_number,
                "text": m.text,
                "timestamp": _to_iso(m.received_at),
                "parts_total": m.parts_total,
                "parts_received": m.parts_received,
                "is_read": m.is_read,
                "forwarded_at": _to_iso(m.forwarded_at),
                "status": "Received",
                "smsc": m.smsc,
                "coding": m.coding,
            }
        )

    for o in out_rows:
        text_val = decrypt_sms_text_safe(o.get("text_decoded"), table="outbound_message")
        timeline.append(
            {
                "id": o["id"],
                "gammu_id": o["gammu_id"],
                "direction": "out",
                "phone_id": o["phone_id"],
                "peer": o["destination"],
                "text": text_val,
                "text_sha256": o["text_sha256"],
                "timestamp": _to_iso(o["queued_at"]),
                "queued_at": _to_iso(o["queued_at"]),
                "sent_at": _to_iso(o["sent_at"]),
                "delivered_at": _to_iso(o["delivered_at"]),
                "carrier_delivery_at": _to_iso(o["carrier_delivery_at"]),
                "parts_total": o["parts_count"],
                "parts_received": o["parts_count"],
                "is_read": True,
                "status": o["current_status"],
                "status_error": o["status_error"],
                "created_by": o["created_by_username"],
                "coding": "GSM-7" if is_gsm7(text_val) else "UCS-2",
            }
        )

    timeline.sort(key=lambda item: (item["timestamp"] or "", item["id"]))
    return timeline


@router.post("/sims/{phone_id}/threads/{peer:path}/read")
async def mark_thread_read(
    phone_id: str,
    peer: str,
    user: CurrentUser = Depends(get_current_user),
):
    if not user.can_access_sim(phone_id):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied for this SIM")
    peer_cands = _peer_candidates(peer)
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                UPDATE inbox_meta
                SET read_at = now()
                WHERE phone_id = %s
                  AND sender_number = ANY(%s)
                  AND read_at IS NULL
                """,
                (phone_id, peer_cands),
            )
            updated = cur.rowcount
            await conn.commit()
    return {"ok": True, "updated": updated}


@router.post("/sims/{phone_id}/read-all")
async def mark_all_read(
    phone_id: str,
    user: CurrentUser = Depends(get_current_user),
):
    if not user.can_access_sim(phone_id):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied for this SIM")
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                "UPDATE inbox_meta SET read_at = now() WHERE phone_id = %s AND read_at IS NULL",
                (phone_id,),
            )
            updated = cur.rowcount
            await conn.commit()
    return {"ok": True, "updated": updated}


@router.post("/sims/{phone_id}/messages", status_code=status.HTTP_201_CREATED)
async def send_message(
    phone_id: str,
    body: SendSmsRequest,
    user: CurrentUser = Depends(get_current_user),
):
    if not user.can_access_sim(phone_id):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied for this SIM")

    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT active, device_path FROM sim WHERE phone_id = %s", (phone_id,))
            sim_row = await cur.fetchone()
            if not sim_row:
                raise HTTPException(status_code=404, detail="SIM not found")
            if not sim_row["active"]:
                raise HTTPException(status_code=400, detail="This SIM is inactive and cannot send SMS")
            if not str(sim_row.get("device_path") or "").strip():
                raise HTTPException(
                    status_code=400,
                    detail="No device attached to this phone profile. Attach a Go Agent modem or ESP32 node to send SMS.",
                )

    try:
        queued = await queue_sms(phone_id, body.to, body.text, user, gsm7_translit=body.gsm7_translit)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    hub.broadcast(
        {
            "type": "outbound_queued",
            "phone_id": phone_id,
            "destination": queued["destination"],
            "gammu_id": queued["gammu_id"],
            "status": queued["current_status"],
        }
    )
    return queued


@router.delete("/messages/in/{inbox_id}")
async def delete_incoming_message(inbox_id: int, user: CurrentUser = Depends(get_current_user)):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT m.phone_id, i."SenderNumber", i."UDH", i."ReceivingDateTime"
                FROM inbox_meta m
                JOIN inbox i ON i."ID" = m.inbox_id
                WHERE m.inbox_id = %s
                """,
                (inbox_id,),
            )
            row = await cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Message not found")
            if not user.can_access_sim(row["phone_id"]):
                raise HTTPException(status_code=403, detail="Access denied")
            udh = (row["UDH"] or "").strip()
            if len(udh) >= 12:
                udh_prefix = udh[:-2]
                await cur.execute(
                    """
                    UPDATE inbox_meta m
                    SET deleted_in_ui = true
                    FROM inbox i
                    WHERE m.inbox_id = i."ID"
                      AND m.phone_id = %s
                      AND i."SenderNumber" = %s
                      AND left(i."UDH", length(i."UDH") - 2) = %s
                      AND abs(extract(epoch from (i."ReceivingDateTime" - %s))) <= 900
                    """,
                    (row["phone_id"], row["SenderNumber"], udh_prefix, row["ReceivingDateTime"]),
                )
            else:
                await cur.execute("UPDATE inbox_meta SET deleted_in_ui = true WHERE inbox_id = %s", (inbox_id,))
            await conn.commit()
    return {"ok": True}


@router.delete("/messages/out/{outbound_id}")
async def delete_outgoing_message(outbound_id: int, user: CurrentUser = Depends(get_current_user)):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT phone_id FROM outbound_message WHERE id = %s", (outbound_id,))
            row = await cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Message not found")
            if not user.can_access_sim(row["phone_id"]):
                raise HTTPException(status_code=403, detail="Access denied")
            await cur.execute("UPDATE outbound_message SET deleted_in_ui = true WHERE id = %s", (outbound_id,))
            await conn.commit()
    return {"ok": True}


class BulkDeleteMessagesRequest(BaseModel):
    in_ids: list[int] = Field(default_factory=list)
    out_ids: list[int] = Field(default_factory=list)


class BulkDeleteThreadsRequest(BaseModel):
    peers: list[str] = Field(default_factory=list)


@router.post("/messages/bulk-delete")
async def bulk_delete_messages(
    body: BulkDeleteMessagesRequest,
    user: CurrentUser = Depends(get_current_user),
):
    deleted_in = 0
    deleted_out = 0
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            if body.in_ids:
                await cur.execute(
                    """
                    UPDATE inbox_meta
                    SET deleted_in_ui = true
                    WHERE inbox_id = ANY(%s)
                      AND (%s OR phone_id = ANY(%s))
                      AND deleted_in_ui = false
                    """,
                    (body.in_ids, user.is_admin, user.allowed_sims),
                )
                deleted_in = cur.rowcount

            if body.out_ids:
                await cur.execute(
                    """
                    UPDATE outbound_message
                    SET deleted_in_ui = true
                    WHERE id = ANY(%s)
                      AND (%s OR phone_id = ANY(%s))
                      AND deleted_in_ui = false
                    """,
                    (body.out_ids, user.is_admin, user.allowed_sims),
                )
                deleted_out = cur.rowcount

            await conn.commit()
    return {"ok": True, "deleted_in": deleted_in, "deleted_out": deleted_out}


@router.delete("/sims/{phone_id}/threads/{peer:path}")
async def delete_thread(
    phone_id: str,
    peer: str,
    user: CurrentUser = Depends(get_current_user),
):
    if not user.can_access_sim(phone_id):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied for this SIM")
    peer_decoded = unquote(peer)
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                UPDATE inbox_meta
                SET deleted_in_ui = true
                WHERE phone_id = %s
                  AND sender_number = %s
                  AND deleted_in_ui = false
                """,
                (phone_id, peer_decoded),
            )
            deleted_in = cur.rowcount

            await cur.execute(
                """
                UPDATE outbound_message
                SET deleted_in_ui = true
                WHERE phone_id = %s
                  AND destination = %s
                  AND deleted_in_ui = false
                """,
                (phone_id, peer_decoded),
            )
            deleted_out = cur.rowcount
            await conn.commit()
    return {"ok": True, "deleted_in": deleted_in, "deleted_out": deleted_out}


@router.post("/sims/{phone_id}/threads-bulk-delete")
async def bulk_delete_threads(
    phone_id: str,
    body: BulkDeleteThreadsRequest,
    user: CurrentUser = Depends(get_current_user),
):
    if not user.can_access_sim(phone_id):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied for this SIM")
    peers = [p.strip() for p in body.peers if p and p.strip()]
    if not peers:
        return {"ok": True, "deleted_in": 0, "deleted_out": 0}
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                UPDATE inbox_meta
                SET deleted_in_ui = true
                WHERE phone_id = %s
                  AND sender_number = ANY(%s)
                  AND deleted_in_ui = false
                """,
                (phone_id, peers),
            )
            deleted_in = cur.rowcount

            await cur.execute(
                """
                UPDATE outbound_message
                SET deleted_in_ui = true
                WHERE phone_id = %s
                  AND destination = ANY(%s)
                  AND deleted_in_ui = false
                """,
                (phone_id, peers),
            )
            deleted_out = cur.rowcount
            await conn.commit()
    return {"ok": True, "deleted_in": deleted_in, "deleted_out": deleted_out, "threads": len(peers)}



@router.get("/compliance/logs")
async def list_compliance_logs(
    phone_id: str | None = Query(default=None),
    q: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    user: CurrentUser = Depends(get_current_user),
):
    if phone_id and not user.can_access_sim(phone_id):
        raise HTTPException(status_code=403, detail="Access denied for this SIM")

    q_norm, _like_pat, threshold = build_fuzzy_search_params(q)
    base_sql = """
                SELECT
                    o.id,
                    o.gammu_id,
                    o.phone_id,
                    o.destination,
                    o.text_decoded,
                    o.text_sha256,
                    o.parts_count,
                    o.created_by_username,
                    o.queued_at,
                    o.sent_at,
                    o.delivered_at,
                    o.carrier_delivery_at,
                    o.current_status,
                    o.status_error,
                    COALESCE(
                        (
                            SELECT json_agg(
                                json_build_object(
                                    'id', l.id,
                                    'logged_at', l.logged_at,
                                    'sequence_position', l.sequence_position,
                                    'event_type', l.event_type,
                                    'old_status', l.old_status,
                                    'new_status', l.new_status,
                                    'tpmr', l.tpmr,
                                    'sending_datetime', l.sending_datetime,
                                    'carrier_delivery_datetime', l.carrier_delivery_datetime
                                )
                                ORDER BY l.logged_at ASC, l.id ASC
                            )
                            FROM sms_status_log l
                            WHERE l.gammu_id = o.gammu_id
                        ),
                        '[]'::json
                    ) AS audit_trail
                FROM outbound_message o
                WHERE (%s OR o.phone_id = ANY(%s))
                  AND (%s::text IS NULL OR o.phone_id = %s)
                ORDER BY o.queued_at DESC, o.id DESC
    """
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            if q_norm is None:
                await cur.execute(
                    base_sql + " LIMIT %s",
                    (user.is_admin, user.allowed_sims, phone_id, phone_id, limit),
                )
                rows = await cur.fetchall()
                for row in rows:
                    row["text_decoded"] = decrypt_sms_text_safe(row.get("text_decoded"), table="outbound_message")
                return rows

            await cur.execute(
                base_sql,
                (user.is_admin, user.allowed_sims, phone_id, phone_id),
            )
            all_rows = await cur.fetchall()

    matched_rows: list[tuple[tuple[int, float, float, int], dict[str, Any]]] = []
    for row in all_rows:
        plain = decrypt_sms_text_safe(row.get("text_decoded"), table="outbound_message")
        hay = f"{row['destination']} {plain} {row['created_by_username']} {row['current_status']}"
        matched, is_exact, sim_score = score_text_search(q_norm, threshold, hay)
        if not matched:
            continue
        row["text_decoded"] = plain
        ts = row["queued_at"].timestamp() if row.get("queued_at") else 0.0
        matched_rows.append(((1 if is_exact else 0, sim_score, ts, int(row["id"])), row))

    matched_rows.sort(key=lambda pair: pair[0], reverse=True)
    return [row for _, row in matched_rows[:limit]]


class SmsTemplatePayload(BaseModel):
    label: str = Field(min_length=1, max_length=120)
    carrier: str = Field(default="", max_length=64)
    destination: str = Field(default="", max_length=64)
    body: str = Field(min_length=1, max_length=1600)
    sort_order: int = 100


async def _ensure_sms_template_table(cur) -> None:
    await cur.execute(
        """
        CREATE TABLE IF NOT EXISTS sms_template (
            id serial PRIMARY KEY,
            label varchar(120) NOT NULL,
            carrier varchar(64) NOT NULL DEFAULT '',
            destination varchar(64) NOT NULL DEFAULT '',
            body text NOT NULL,
            sort_order integer NOT NULL DEFAULT 100,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        INSERT INTO sms_template (label, carrier, destination, body, sort_order)
        SELECT v.label, v.carrier, v.destination, v.body, v.sort_order
        FROM (
            VALUES
                ('Vodafone — Check Balance', 'Vodafone', '1252', 'BAL', 10),
                ('Vodafone — Remaining Bundles', 'Vodafone', '1252', 'INFO', 20),
                ('T-Mobile — Check Balance', 'T-Mobile', '150', 'BAL', 30),
                ('T-Mobile — Data Bundles', 'T-Mobile', '150', 'DATA', 40),
                ('O2 — Check Balance', 'O2', '20202', 'BALANCE', 50)
        ) AS v(label, carrier, destination, body, sort_order)
        WHERE NOT EXISTS (SELECT 1 FROM sms_template);
        """
    )


@router.get("/sms-templates")
async def list_sms_templates(
    _: CurrentUser = Depends(get_current_user),
):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await _ensure_sms_template_table(cur)
            await conn.commit()
            await cur.execute(
                """
                SELECT id, label, carrier, destination, body, sort_order, created_at, updated_at
                FROM sms_template
                ORDER BY sort_order ASC, id ASC
                """
            )
            rows = await cur.fetchall()
            return [
                {
                    **r,
                    "created_at": _to_iso(r["created_at"]),
                    "updated_at": _to_iso(r["updated_at"]),
                }
                for r in rows
            ]


@router.post("/sms-templates", status_code=status.HTTP_201_CREATED)
async def create_sms_template(
    body: SmsTemplatePayload,
    _: CurrentUser = Depends(require_admin),
):
    if not body.label.strip() or not body.body.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Template label and SMS body are required",
        )
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await _ensure_sms_template_table(cur)
            await cur.execute(
                """
                INSERT INTO sms_template (label, carrier, destination, body, sort_order)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id, label, carrier, destination, body, sort_order, created_at, updated_at
                """,
                (
                    body.label.strip(),
                    body.carrier.strip(),
                    body.destination.strip(),
                    body.body,
                    body.sort_order,
                ),
            )
            row = await cur.fetchone()
            await conn.commit()
            return {
                **row,
                "created_at": _to_iso(row["created_at"]),
                "updated_at": _to_iso(row["updated_at"]),
            }


@router.put("/sms-templates/{template_id}")
async def update_sms_template(
    template_id: int,
    body: SmsTemplatePayload,
    _: CurrentUser = Depends(require_admin),
):
    if not body.label.strip() or not body.body.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Template label and SMS body are required",
        )
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await _ensure_sms_template_table(cur)
            await cur.execute(
                """
                UPDATE sms_template
                SET label = %s,
                    carrier = %s,
                    destination = %s,
                    body = %s,
                    sort_order = %s,
                    updated_at = now()
                WHERE id = %s
                RETURNING id, label, carrier, destination, body, sort_order, created_at, updated_at
                """,
                (
                    body.label.strip(),
                    body.carrier.strip(),
                    body.destination.strip(),
                    body.body,
                    body.sort_order,
                    template_id,
                ),
            )
            row = await cur.fetchone()
            if not row:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Premade SMS template not found")
            await conn.commit()
            return {
                **row,
                "created_at": _to_iso(row["created_at"]),
                "updated_at": _to_iso(row["updated_at"]),
            }


@router.delete("/sms-templates/{template_id}")
async def delete_sms_template(
    template_id: int,
    _: CurrentUser = Depends(require_admin),
):
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await _ensure_sms_template_table(cur)
            await cur.execute("DELETE FROM sms_template WHERE id = %s RETURNING id", (template_id,))
            row = await cur.fetchone()
            if not row:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Premade SMS template not found")
            await conn.commit()
            return {"ok": True, "deleted_id": template_id}



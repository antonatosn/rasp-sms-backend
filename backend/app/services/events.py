"""Postgres LISTEN/NOTIFY listener and SSE event broadcaster."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
import json
import logging
from typing import Any

import psycopg

from app.config import settings
from app.services.forward_service import process_pending_forwards
from app.services.notification_service import notification_service
from app.services.push_service import dispatch_push_for_inbox_event

logger = logging.getLogger("sms.events")


@dataclass(eq=False)
class Subscriber:
    queue: asyncio.Queue[dict[str, Any]]
    is_admin: bool
    allowed_sims: set[str]


class EventHub:
    def __init__(self) -> None:
        self._subscribers: set[Subscriber] = set()
        self._task: asyncio.Task[None] | None = None
        self._stop = asyncio.Event()

    def subscribe(self, is_admin: bool, allowed_sims: list[str]) -> Subscriber:
        sub = Subscriber(queue=asyncio.Queue(maxsize=100), is_admin=is_admin, allowed_sims=set(allowed_sims))
        self._subscribers.add(sub)
        return sub

    def unsubscribe(self, sub: Subscriber) -> None:
        self._subscribers.discard(sub)

    def broadcast(self, event: dict[str, Any]) -> None:
        phone_id = event.get("phone_id")
        for sub in list(self._subscribers):
            if not sub.is_admin and phone_id and phone_id not in sub.allowed_sims:
                continue
            try:
                sub.queue.put_nowait(event)
            except asyncio.QueueFull:
                pass

    async def start(self) -> None:
        self._stop.clear()
        self._task = asyncio.create_task(self._run_loop())

    async def stop(self) -> None:
        self._stop.set()
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    async def _run_loop(self) -> None:
        while not self._stop.is_set():
            try:
                await process_pending_forwards(wait_for_multipart_seconds=0.0)
            except Exception as exc:
                logger.warning("Initial forward sweep error: %s", exc)

            try:
                async with await psycopg.AsyncConnection.connect(
                    settings.database_url, autocommit=True
                ) as conn:
                    await conn.execute("LISTEN sms_events")
                    logger.info("Listening on Postgres channel sms_events")
                    while not self._stop.is_set():
                        gen = conn.notifies(timeout=5.0)
                        had_inbox = False
                        async for notify in gen:
                            try:
                                payload = json.loads(notify.payload)
                            except Exception:
                                payload = {"type": "raw", "data": notify.payload}
                            self.broadcast(payload)
                            if payload.get("type") == "inbox_new":
                                had_inbox = True
                                try:
                                    await dispatch_push_for_inbox_event(payload)
                                except Exception as exc:
                                    logger.warning("Web push dispatch error: %s", exc)
                            elif payload.get("type") == "sent_status":
                                st = str(payload.get("status") or "")
                                if st == "DeliveryOK":
                                    ev_name = "sms.delivered"
                                elif st in ("DeliveryFailed", "SendingError", "Error"):
                                    ev_name = "sms.failed"
                                elif st in ("SendingOK", "SendingOKNoReport"):
                                    ev_name = "sms.sent"
                                else:
                                    ev_name = ""
                                if ev_name:
                                    notification_service.fire_event(
                                        ev_name,
                                        phone_id=payload.get("phone_id"),
                                        payload={
                                            "gammu_id": payload.get("gammu_id"),
                                            "destination": payload.get("destination") or "",
                                            "status": st,
                                            "delivery_dt": payload.get("delivery_dt"),
                                        },
                                    )
                        if had_inbox:
                            await asyncio.sleep(1.5)
                        await process_pending_forwards()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Event listener connection error (%s), retrying in 3s...", exc)
                await asyncio.sleep(3.0)


hub = EventHub()

import asyncio
import json
import time

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse

from app.auth import CurrentUser, get_current_user, session_is_valid
from app.config import settings
from app.services.events import hub

router = APIRouter(prefix="/api", tags=["events"])
SESSION_CHECK_SEC = 30.0


@router.get("/events")
async def sse_events(request: Request, user: CurrentUser = Depends(get_current_user)):
    sub = hub.subscribe(is_admin=user.is_admin, allowed_sims=user.allowed_sims)
    token = request.cookies.get(settings.session_cookie_name)

    async def event_generator():
        next_check = time.monotonic() + SESSION_CHECK_SEC
        try:
            yield f"data: {json.dumps({'type': 'connected', 'username': user.username})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                if time.monotonic() >= next_check:
                    next_check = time.monotonic() + SESSION_CHECK_SEC
                    try:
                        if not await session_is_valid(token):
                            break
                    except Exception:
                        pass  # database not reachable: keep the stream and check again later
                try:
                    evt = await asyncio.wait_for(sub.queue.get(), timeout=20.0)
                    yield f"data: {json.dumps(evt, default=str)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            hub.unsubscribe(sub)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )

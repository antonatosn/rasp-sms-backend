import asyncio
import json

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse

from app.auth import CurrentUser, get_current_user
from app.services.events import hub

router = APIRouter(prefix="/api", tags=["events"])


@router.get("/events")
async def sse_events(request: Request, user: CurrentUser = Depends(get_current_user)):
    sub = hub.subscribe(is_admin=user.is_admin, allowed_sims=user.allowed_sims)

    async def event_generator():
        try:
            yield f"data: {json.dumps({'type': 'connected', 'username': user.username})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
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

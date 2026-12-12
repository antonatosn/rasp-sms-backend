from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI

from app.auth import ensure_initial_admin
from app.db import close_db_pool, init_db_pool
from app.routers import agents, auth, esp32, events, messages, push, sims, system, users
from app.services.agent_manager import agent_manager
from app.services.esp32_manager import esp32_manager
from app.services.events import hub
from app.services.modem_manager import modem_manager

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [%(name)s]: %(message)s")


@asynccontextmanager
async def lifespan(_: FastAPI):
    await init_db_pool()
    await ensure_initial_admin()
    await esp32_manager.ensure_esp32_tables()
    await agent_manager.ensure_agent_tables()
    await hub.start()
    await modem_manager.start()
    try:
        yield
    finally:
        await modem_manager.stop()
        await hub.stop()
        await close_db_pool()


app = FastAPI(
    title="Multi-SIM SMS Gateway Manager",
    version="2.0.0",
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)

app.include_router(auth.router)
app.include_router(users.router)
app.include_router(sims.router)
app.include_router(messages.router)
app.include_router(events.router)
app.include_router(system.router)
app.include_router(push.router)
app.include_router(esp32.router)
app.include_router(agents.router)


@app.get("/api/health")
async def health():
    return {"status": "ok"}

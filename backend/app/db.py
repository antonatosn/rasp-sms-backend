from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

from app.config import settings

pool: AsyncConnectionPool | None = None


async def init_db_pool() -> AsyncConnectionPool:
    global pool
    pool = AsyncConnectionPool(
        conninfo=settings.database_url,
        min_size=settings.db_pool_min_size,
        max_size=settings.db_pool_max_size,
        max_idle=settings.db_pool_max_idle,
        kwargs={"row_factory": dict_row, "autocommit": False},
        open=False,
    )
    await pool.open()
    return pool


async def close_db_pool() -> None:
    global pool
    if pool is not None:
        await pool.close()
        pool = None


@asynccontextmanager
async def get_conn() -> AsyncIterator:
    assert pool is not None, "DB pool not initialized"
    async with pool.connection() as conn:
        yield conn

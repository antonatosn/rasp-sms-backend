"""One-shot idempotent migration to encrypt all plaintext SMS bodies in PostgreSQL with AES-256-GCM."""
from __future__ import annotations

import asyncio
import sys

import psycopg
from psycopg.rows import dict_row

from app.config import settings
from app.services.sms_crypto import encrypt_existing_sms_rows, is_sms_encryption_enabled


async def main() -> int:
    if not is_sms_encryption_enabled():
        print("ERROR: SMS_ENCRYPTION_KEY is not set in environment / /etc/sms-app/env.", file=sys.stderr)
        return 1

    async with await psycopg.AsyncConnection.connect(
        settings.database_url,
        row_factory=dict_row,
        autocommit=False,
    ) as conn:
        stats = await encrypt_existing_sms_rows(conn)
        print("Encrypted SMS rows:", stats)

    # Reclaim old plaintext heap pages via VACUUM FULL (requires autocommit)
    async with await psycopg.AsyncConnection.connect(
        settings.database_url,
        autocommit=True,
    ) as conn_vac:
        async with conn_vac.cursor() as cur:
            for tbl in ("inbox", "sentitems", "outbound_message", "outbox", "outbox_multipart"):
                await cur.execute(f"VACUUM FULL {tbl}")
            print("VACUUM FULL completed on inbox, sentitems, outbound_message, outbox, outbox_multipart.")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

#!/usr/bin/env python3
"""
Idempotent importer for Gammu 'files' spool inbox files (/var/spool/<phone>/inbox/IN*.txt)
into the PostgreSQL `inbox` and `inbox_meta` tables.

Marks imported rows with Processed=true, imported_from_spool=true, read_at=now(), forwarded_at=now()
so no historical messages trigger duplicate email forwarding.
Synthesizes UDH headers for multi-part spool sequences (_00, _01, _02...) so the UI joins them cleanly.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import os
import re
import sys

import psycopg
from psycopg.rows import dict_row

FILENAME_RE = re.compile(r"^IN(\d{8})_(\d{6})_(\d{2})_(.+)_(\d{2})\.txt$")


@dataclass
class SpoolItem:
    filename: str
    filepath: str
    dt: datetime
    serial: str
    sender: str
    part_idx: int
    text: str
    udh: str = ""


def parse_spool_dir(spool_dir: str) -> list[SpoolItem]:
    if not os.path.isdir(spool_dir):
        return []
    items: list[SpoolItem] = []
    for fname in sorted(os.listdir(spool_dir)):
        m = FILENAME_RE.match(fname)
        if not m:
            continue
        date_s, time_s, serial_s, sender, part_s = m.groups()
        try:
            dt = datetime.strptime(f"{date_s}_{time_s}", "%Y%m%d_%H%M%S")
        except ValueError:
            continue
        fpath = os.path.join(spool_dir, fname)
        if not os.path.isfile(fpath):
            continue
        with open(fpath, "rb") as f:
            raw = f.read()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("iso-8859-7", errors="replace")
        items.append(
            SpoolItem(
                filename=fname,
                filepath=fpath,
                dt=dt,
                serial=serial_s,
                sender=sender,
                part_idx=int(part_s),
                text=text,
            )
        )

    # Group consecutive multi-part sequences (_00, _01, _02...) from the same sender within 30s
    items.sort(key=lambda x: (x.sender, x.dt, x.part_idx, x.filename))
    ref_counter = 1
    i = 0
    n = len(items)
    while i < n:
        if items[i].part_idx == 0:
            group = [items[i]]
            j = i + 1
            while (
                j < n
                and items[j].sender == items[i].sender
                and items[j].part_idx == len(group)
                and abs((items[j].dt - group[-1].dt).total_seconds()) <= 30
            ):
                group.append(items[j])
                j += 1
            if len(group) > 1:
                total = len(group)
                ref = ref_counter & 0xFF
                ref_counter += 1
                for idx, it in enumerate(group, start=1):
                    it.udh = f"050003{ref:02X}{total:02X}{idx:02X}"
            i = j
        else:
            i += 1

    items.sort(key=lambda x: (x.dt, x.part_idx, x.filename))
    return items


def import_all_spools(database_url: str, spool_base: str = "/var/spool") -> dict[str, int]:
    stats: dict[str, int] = {}
    with psycopg.connect(database_url, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT phone_id FROM sim ORDER BY phone_id")
            phones = [r["phone_id"] for r in cur.fetchall()]

            for phone_id in phones:
                inbox_dir = os.path.join(spool_base, phone_id, "inbox")
                items = parse_spool_dir(inbox_dir)
                cur.execute(
                    "SELECT spool_filename FROM inbox_meta WHERE phone_id = %s AND spool_filename IS NOT NULL",
                    (phone_id,),
                )
                existing = {r["spool_filename"] for r in cur.fetchall()}

                inserted = 0
                for it in items:
                    if it.filename in existing:
                        continue
                    cur.execute(
                        """
                        INSERT INTO inbox (
                            "ReceivingDateTime", "Text", "SenderNumber", "Coding",
                            "UDH", "SMSCNumber", "Class", "TextDecoded", "RecipientID", "Processed"
                        )
                        VALUES (%s, '', %s, 'Unicode_No_Compression', %s, '', -1, %s, %s, true)
                        RETURNING "ID"
                        """,
                        (it.dt, it.sender[:64], it.udh, it.text, phone_id),
                    )
                    new_id = cur.fetchone()["ID"]
                    cur.execute(
                        """
                        UPDATE inbox_meta
                        SET imported_from_spool = true,
                            spool_filename = %s,
                            read_at = COALESCE(read_at, now()),
                            forwarded_at = COALESCE(forwarded_at, now())
                        WHERE inbox_id = %s
                        """,
                        (it.filename, new_id),
                    )
                    inserted += 1
                conn.commit()
                stats[phone_id] = inserted
    return stats


if __name__ == "__main__":
    db_url = os.environ.get("DATABASE_URL")
    if not db_url and os.path.isfile("/etc/sms-app/env"):
        with open("/etc/sms-app/env", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("DATABASE_URL="):
                    db_url = line.split("=", 1)[1].strip()
                    break
    if not db_url:
        print("DATABASE_URL not set", file=sys.stderr)
        sys.exit(1)
    result = import_all_spools(db_url)
    for k, v in result.items():
        print(f"{k}: imported {v} files")

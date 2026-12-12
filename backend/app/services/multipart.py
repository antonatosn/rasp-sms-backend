"""Multi-part SMS UDH parsing, inbox concatenation, and GSM-7/UCS-2 part calculation."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

# Standard GSM 03.38 basic character set + extension table
GSM7_BASIC = set(
    "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
    "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà"
)
GSM7_EXT = set("^{}\\[~]|€\f")

# Mapping from extended Unicode characters (lowercase, accented, dialytika, uppercase) to GSM 03.38 7-bit capitals
GSM7_TRANSLIT_TABLE = str.maketrans(
    {
        "α": "A", "ά": "A", "Α": "A", "Ά": "A",
        "β": "B", "Β": "B",
        "γ": "Γ", "Γ": "Γ",
        "δ": "Δ", "Δ": "Δ",
        "ε": "E", "έ": "E", "Ε": "E", "Έ": "E",
        "ζ": "Z", "Ζ": "Z",
        "η": "H", "ή": "H", "Η": "H", "Ή": "H",
        "θ": "Θ", "Θ": "Θ",
        "ι": "I", "ί": "I", "ϊ": "I", "ΐ": "I", "Ι": "I", "Ί": "I", "Ϊ": "I",
        "κ": "K", "Κ": "K",
        "λ": "Λ", "Λ": "Λ",
        "μ": "M", "Μ": "M",
        "ν": "N", "Ν": "N",
        "ξ": "Ξ", "Ξ": "Ξ",
        "ο": "O", "ό": "O", "Ο": "O", "Ό": "O",
        "π": "Π", "Π": "Π",
        "ρ": "P", "Ρ": "P",
        "σ": "Σ", "ς": "Σ", "Σ": "Σ",
        "τ": "T", "Τ": "T",
        "υ": "Y", "ύ": "Y", "ϋ": "Y", "ΰ": "Y", "Υ": "Y", "Ύ": "Y", "Ϋ": "Y",
        "φ": "Φ", "Φ": "Φ",
        "χ": "X", "Χ": "X",
        "ψ": "Ψ", "Ψ": "Ψ",
        "ω": "Ω", "ώ": "Ω", "Ω": "Ω", "Ώ": "Ω",
        "‘": "'", "’": "'", "“": '"', "”": '"', "«": '"', "»": '"',
        "–": "-", "—": "-", "\u00a0": " ",
    }
)

# SQL translate() character tables for accent- and homoglyph-friendly search
SQL_SEARCH_FROM = "αβγδεζηθικλμνξοπρστυφχψωάέήίόύώϊϋΐΰςΑΒΓΔΕΖΗΘΙΚΛΜΝΞΟΠΡΣΤΥΦΧΨΩΆΈΉΊΌΎΏΪΫ"
SQL_SEARCH_TO   = "ABGDEZHΘIKLMNΞOPPSTYFXΨOAEHIOYOIYIYSABGDEZHΘIKLMNΞOPPSTYFXΨOAEHIOYOIY"
_SEARCH_TRANS = str.maketrans(SQL_SEARCH_FROM, SQL_SEARCH_TO)


def to_gsm7_translit(text: str) -> str:
    """
    Convert extended characters (lowercase, accented, uppercase) into GSM 03.38 7-bit capitals
    so messages can be sent using 160-character GSM-7 encoding.
    """
    return text.translate(GSM7_TRANSLIT_TABLE)


def normalize_search_query(q: str) -> str:
    """Normalize a search string for Unicode/Latin homoglyph and accent-insensitive matching."""
    return q.strip().upper().translate(_SEARCH_TRANS)


def build_fuzzy_search_params(q: str | None) -> tuple[str | None, str | None, float]:
    """
    Return (q_norm, like_pattern, similarity_threshold) for combined substring + pg_trgm fuzzy search.
    - Multi-word queries match subsequence via '%WORD1%WORD2%' as well as trigram word_similarity.
    - Queries < 3 chars use substring matching only (threshold > 1.0) to avoid short-trigram noise.
    """
    if not q or not q.strip():
        return None, None, 1.1
    q_norm = " ".join(normalize_search_query(q).split())
    if not q_norm:
        return None, None, 1.1
    like_pattern = "%" + "%".join(q_norm.split(" ")) + "%"
    if len(q_norm) >= 4:
        threshold = 0.40
    elif len(q_norm) == 3:
        threshold = 0.50
    else:
        threshold = 1.1
    return q_norm, like_pattern, threshold



def is_gsm7(text: str) -> bool:
    for ch in text:
        if ch not in GSM7_BASIC and ch not in GSM7_EXT:
            return False
    return True


def gsm7_Septet_len(text: str) -> int:
    total = 0
    for ch in text:
        total += 2 if ch in GSM7_EXT else 1
    return total


def estimate_sms_parts(text: str, gsm7_translit: bool = True) -> dict[str, Any]:
    """Return encoding ('GSM-7' or 'UCS-2'), septet/char count, and number of SMS parts."""
    if not text:
        return {
            "encoding": "GSM-7",
            "length": 0,
            "parts": 1,
            "per_part": 160,
            "remaining": 160,
            "effective_text": "",
            "transliterated": False,
        }
    candidate = to_gsm7_translit(text) if gsm7_translit else text
    if is_gsm7(candidate):
        length = gsm7_Septet_len(candidate)
        if length <= 160:
            return {
                "encoding": "GSM-7",
                "length": length,
                "parts": 1,
                "per_part": 160,
                "remaining": 160 - length,
                "effective_text": candidate,
                "transliterated": candidate != text,
            }
        parts = (length + 152) // 153
        rem = parts * 153 - length
        return {
            "encoding": "GSM-7",
            "length": length,
            "parts": parts,
            "per_part": 153,
            "remaining": rem,
            "effective_text": candidate,
            "transliterated": candidate != text,
        }
    else:
        length = len(text)
        if length <= 70:
            return {
                "encoding": "UCS-2",
                "length": length,
                "parts": 1,
                "per_part": 70,
                "remaining": 70 - length,
                "effective_text": text,
                "transliterated": False,
            }
        parts = (length + 66) // 67
        rem = parts * 67 - length
        return {
            "encoding": "UCS-2",
            "length": length,
            "parts": parts,
            "per_part": 67,
            "remaining": rem,
            "effective_text": text,
            "transliterated": False,
        }


def split_multipart(text: str, unicode_flag: bool | None = None) -> list[str]:
    """Split an SMS message into 1..N part strings for GSM-7 (160/153 septets) or UCS-2 (70/67 chars)."""
    if not text:
        return [""]
    if unicode_flag is None:
        unicode_flag = not is_gsm7(text)
    if unicode_flag:
        if len(text) <= 70:
            return [text]
        return [text[i : i + 67] for i in range(0, len(text), 67)]
    if gsm7_Septet_len(text) <= 160:
        return [text]
    parts: list[str] = []
    cur: list[str] = []
    cur_len = 0
    for ch in text:
        ch_len = 2 if ch in GSM7_EXT else 1
        if cur_len + ch_len > 153 and cur:
            parts.append("".join(cur))
            cur = [ch]
            cur_len = ch_len
        else:
            cur.append(ch)
            cur_len += ch_len
    if cur:
        parts.append("".join(cur))
    return parts



def parse_udh(udh_hex: str | None) -> tuple[int, int, int] | None:
    """
    Parse a hex UDH header from Gammu's inbox.UDH column.
    Supports 8-bit CSMS (05 00 03 RR TT PP) and 16-bit CSMS (06 08 04 RRRR TT PP).
    Returns (ref, total_parts, part_num) or None if not a concatenated SMS header.
    """
    if not udh_hex:
        return None
    h = udh_hex.strip().upper()
    if len(h) < 12:
        return None
    try:
        raw = bytes.fromhex(h)
    except ValueError:
        return None
    if len(raw) >= 6 and raw[1] == 0x00 and raw[2] == 0x03:
        ref = raw[3]
        total = raw[4]
        part = raw[5]
        if total >= 1 and 1 <= part <= total:
            return (ref, total, part)
    if len(raw) >= 7 and raw[1] == 0x08 and raw[2] == 0x04:
        ref = (raw[3] << 8) | raw[4]
        total = raw[5]
        part = raw[6]
        if total >= 1 and 1 <= part <= total:
            return (ref, total, part)
    return None


@dataclass
class AssembledInboxMessage:
    id: int
    part_ids: list[int]
    phone_id: str
    sender_number: str
    received_at: datetime
    text: str
    parts_total: int
    parts_received: int
    is_read: bool
    forwarded_at: datetime | None
    imported_from_spool: bool = False
    smsc: str = ""
    coding: str = "GSM-7"


def assemble_inbox_rows(rows: list[dict[str, Any]], max_gap_seconds: int = 900) -> list[AssembledInboxMessage]:
    """
    Given rows from `inbox` joined with `inbox_meta` ordered by ("ReceivingDateTime" ASC, "ID" ASC),
    join multi-part messages sharing the same (RecipientID, SenderNumber, UDH ref, total_parts)
    within `max_gap_seconds`.
    """
    pending: dict[tuple[str, str, int, int], list[tuple[int, dict[str, Any]]]] = {}
    output: list[AssembledInboxMessage] = []

    def _fmt_coding(raw_coding: str | None) -> str:
        if raw_coding and "Unicode" in raw_coding:
            return "UCS-2"
        return "GSM-7"

    def flush_group(key: tuple[str, str, int, int]) -> None:
        items = pending.pop(key, [])
        if not items:
            return
        items.sort(key=lambda x: (x[0], x[1]["ID"]))
        first_row = items[0][1]
        last_row = items[-1][1]
        combined_text = "".join(r["TextDecoded"] or "" for _, r in items)
        part_ids = [r["ID"] for _, r in items]
        is_read = all(r.get("read_at") is not None for _, r in items)
        fwd_dates = [r.get("forwarded_at") for _, r in items if r.get("forwarded_at") is not None]
        output.append(
            AssembledInboxMessage(
                id=first_row["ID"],
                part_ids=part_ids,
                phone_id=first_row["RecipientID"],
                sender_number=first_row["SenderNumber"],
                received_at=last_row["ReceivingDateTime"],
                text=combined_text,
                parts_total=key[3],
                parts_received=len(items),
                is_read=is_read,
                forwarded_at=max(fwd_dates) if fwd_dates else None,
                imported_from_spool=bool(first_row.get("imported_from_spool")),
                smsc=str(first_row.get("SMSCNumber") or ""),
                coding=_fmt_coding(first_row.get("Coding")),
            )
        )

    for row in rows:
        parsed = parse_udh(row.get("UDH"))
        if not parsed or parsed[1] <= 1:
            output.append(
                AssembledInboxMessage(
                    id=row["ID"],
                    part_ids=[row["ID"]],
                    phone_id=row["RecipientID"],
                    sender_number=row["SenderNumber"],
                    received_at=row["ReceivingDateTime"],
                    text=row.get("TextDecoded") or "",
                    parts_total=1,
                    parts_received=1,
                    is_read=row.get("read_at") is not None,
                    forwarded_at=row.get("forwarded_at"),
                    imported_from_spool=bool(row.get("imported_from_spool")),
                    smsc=str(row.get("SMSCNumber") or ""),
                    coding=_fmt_coding(row.get("Coding")),
                )
            )
            continue

        ref, total, part = parsed
        key = (row["RecipientID"], row["SenderNumber"], ref, total)
        if key in pending:
            prev_dt = pending[key][-1][1]["ReceivingDateTime"]
            cur_dt = row["ReceivingDateTime"]
            existing_parts = {p for p, _ in pending[key]}
            if abs((cur_dt - prev_dt).total_seconds()) > max_gap_seconds or part in existing_parts:
                flush_group(key)

        pending.setdefault(key, []).append((part, row))
        if len(pending[key]) >= total:
            flush_group(key)

    for key in list(pending.keys()):
        flush_group(key)

    output.sort(key=lambda m: (m.received_at, m.id))
    return output

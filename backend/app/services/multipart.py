"""Multi-part SMS UDH parsing, inbox concatenation, and GSM-7/UCS-2 part calculation."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

# Standard GSM 03.38 basic character set + extension table
GSM7_BASIC_TABLE = (
    "@£$¥èéùìòÇ\nØø\rÅå"
    "Δ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ"
    " !\"#¤%&'()*+,-./"
    "0123456789:;<=>?"
    "¡ABCDEFGHIJKLMNO"
    "PQRSTUVWXYZÄÖÑÜ§"
    "¿abcdefghijklmno"
    "pqrstuvwxyzäöñüà"
)
GSM7_EXT_MAP: dict[int, str] = {
    0x0A: "\f",
    0x14: "^",
    0x28: "{",
    0x29: "}",
    0x2F: "\\",
    0x3C: "[",
    0x3D: "~",
    0x3E: "]",
    0x40: "|",
    0x65: "€",
}
GSM7_BASIC = set(GSM7_BASIC_TABLE)
GSM7_EXT = set(GSM7_EXT_MAP.values())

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


def _trigrams(token: str) -> set[str]:
    padded = f"  {token} "
    return {padded[i : i + 3] for i in range(len(padded) - 2)}


def score_text_search(q_norm: str | None, threshold: float, haystack: str) -> tuple[bool, bool, float]:
    """
    Match `q_norm` (from `build_fuzzy_search_params`) against `haystack` using the same
    accent-/homoglyph-insensitive subsequence + trigram word-similarity semantics as SQL pg_trgm,
    so encrypted SMS bodies remain fully searchable after decryption.
    Returns (matched, is_exact, sim_score).
    """
    if q_norm is None:
        return True, True, 1.0
    norm_hay = normalize_search_query(haystack or "")
    if not norm_hay:
        return False, False, 0.0

    # Multi-word ordered subsequence check (equivalent to SQL LIKE '%W1%W2%')
    pos = 0
    all_found = True
    for word in q_norm.split(" "):
        idx = norm_hay.find(word, pos)
        if idx < 0:
            all_found = False
            break
        pos = idx + len(word)
    if all_found:
        return True, True, 1.0

    if threshold > 1.0:
        return False, False, 0.0

    q_tri = _trigrams(q_norm)
    if not q_tri:
        return False, False, 0.0

    best_sim = 0.0
    # Split haystack into tokens plus sliding word pairs for multi-word fuzzy queries
    tokens = norm_hay.split()
    for tok in tokens:
        if len(tok) < 2:
            continue
        t_tri = _trigrams(tok)
        overlap = len(q_tri & t_tri)
        if overlap:
            sim = overlap / len(q_tri)
            if sim > best_sim:
                best_sim = sim
                if best_sim >= 1.0:
                    break
    if best_sim >= threshold:
        return True, False, best_sim
    return False, False, best_sim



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


def decode_gsm7_septets(septets: list[int]) -> str:
    """Decode a list of GSM 03.38 7-bit septets (including 0x1B extension sequences) into Unicode."""
    out: list[str] = []
    i = 0
    n = len(septets)
    while i < n:
        s = septets[i] & 0x7F
        if s == 0x1B and i + 1 < n:
            ext = septets[i + 1] & 0x7F
            out.append(GSM7_EXT_MAP.get(ext, GSM7_BASIC_TABLE[ext]))
            i += 2
        else:
            out.append(GSM7_BASIC_TABLE[s] if s != 0x1B else "")
            i += 1
    return "".join(out)


def _unpack_gsm7_bytes(raw: bytes, total_septets: int, skip_septets: int = 0) -> list[int]:
    septets: list[int] = []
    n_bytes = len(raw)
    for s in range(skip_septets, total_septets):
        bit_idx = s * 7
        byte_idx = bit_idx // 8
        shift = bit_idx % 8
        if byte_idx >= n_bytes:
            break
        b0 = raw[byte_idx]
        b1 = raw[byte_idx + 1] if (byte_idx + 1) < n_bytes else 0
        septets.append(((b0 >> shift) | (b1 << (8 - shift))) & 0x7F)
    return septets


def _decode_bcd_address(raw: bytes, toa: int) -> str:
    prefix = "+" if (toa & 0x70) == 0x10 else ""
    digits: list[str] = []
    for b in raw:
        lo = b & 0x0F
        hi = (b >> 4) & 0x0F
        if lo < 10:
            digits.append(str(lo))
        elif lo != 0x0F:
            digits.append(f"{lo:X}")
        if hi < 10:
            digits.append(str(hi))
        elif hi != 0x0F:
            digits.append(f"{hi:X}")
    return prefix + "".join(digits)


def _decode_scts(scts_bytes: bytes) -> str:
    """Decode 7-octet swapped-nibble BCD TP-SCTS into ISO-8601 string (or '' if invalid)."""
    if len(scts_bytes) != 7:
        return ""
    vals: list[int] = []
    for b in scts_bytes[:6]:
        lo = b & 0x0F
        hi = (b >> 4) & 0x0F
        if lo > 9 or hi > 9:
            return ""
        vals.append(lo * 10 + hi)
    yy, mo, dd, hh, mi, ss = vals
    if not (1 <= mo <= 12 and 1 <= dd <= 31 and 0 <= hh <= 23 and 0 <= mi <= 59 and 0 <= ss <= 59):
        return ""
    tz_b = scts_bytes[6]
    tz_lo = tz_b & 0x07
    tz_hi = (tz_b >> 4) & 0x0F
    quarters = (tz_lo * 10 + tz_hi) if (tz_lo <= 9 and tz_hi <= 9) else 0
    off_min = quarters * 15 * (-1 if (tz_b & 0x08) else 1)
    sign = "-" if off_min < 0 else "+"
    ah, am = divmod(abs(off_min), 60)
    return f"20{yy:02d}-{mo:02d}-{dd:02d}T{hh:02d}:{mi:02d}:{ss:02d}{sign}{ah:02d}:{am:02d}"


def decode_deliver_pdu(pdu_hex: str) -> dict[str, Any] | None:
    """
    Decode a 3GPP TS 23.040 SMS-DELIVER PDU hex string.
    Returns dict with sender, smsc, text, udh, coding, class_code, or None if invalid.
    """
    h = (pdu_hex or "").strip().upper()
    if len(h) < 20 or len(h) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(h)
    except ValueError:
        return None

    idx = 0
    if idx >= len(raw):
        return None
    smsc_len = raw[idx]
    idx += 1
    if idx + smsc_len > len(raw):
        return None
    smsc = ""
    if smsc_len >= 2:
        smsc_toa = raw[idx]
        smsc = _decode_bcd_address(raw[idx + 1 : idx + smsc_len], smsc_toa)
    idx += smsc_len

    if idx + 3 > len(raw):
        return None
    first_octet = raw[idx]
    idx += 1
    has_udhi = bool(first_octet & 0x40)

    oa_digits = raw[idx]
    idx += 1
    oa_toa = raw[idx]
    idx += 1
    oa_bytes_len = (oa_digits + 1) // 2
    if idx + oa_bytes_len > len(raw):
        return None
    oa_raw = raw[idx : idx + oa_bytes_len]
    idx += oa_bytes_len

    if (oa_toa & 0x70) == 0x50:
        # Alphanumeric sender ID (GSM-7 packed inside oa_digits semi-octets = oa_digits*4 bits)
        septet_count = (oa_digits * 4) // 7
        septets = _unpack_gsm7_bytes(oa_raw, septet_count)
        # Strip trailing 0x00 (@) padding septet if 7-bit boundary produced one
        if septets and septets[-1] == 0x00 and (oa_digits * 4) % 7 == 0 and len(oa_raw) % 7 == 0:
            septets.pop()
        sender = decode_gsm7_septets(septets).strip()
    else:
        sender = _decode_bcd_address(oa_raw, oa_toa)

    if idx + 10 > len(raw):
        return None
    idx += 1  # TP-PID
    dcs = raw[idx]
    idx += 1
    sent_at = _decode_scts(raw[idx : idx + 7])
    idx += 7  # TP-SCTS
    udl = raw[idx]
    idx += 1

    ud = raw[idx:]
    udh_hex = ""
    ud_skip_bytes = 0
    if has_udhi and len(ud) >= 1:
        udhl = ud[0]
        if 1 + udhl <= len(ud):
            ud_skip_bytes = 1 + udhl
            udh_hex = ud[:ud_skip_bytes].hex().upper()

    # Determine DCS coding & class (3GPP TS 23.038, incl. message-waiting 0xC0-0xEF)
    dcs_high = dcs >> 4
    dcs_group = dcs & 0xF0
    class_code = (dcs & 0x03) if ((dcs & 0x10) and dcs_group in (0x00, 0x10, 0x20, 0x30, 0xF0)) else -1
    if dcs_high <= 0x7:
        alphabet = (dcs >> 2) & 0x03
        is_8bit = alphabet == 1
        is_ucs2 = alphabet == 2
    elif dcs_high in (0xC, 0xD):
        is_8bit = False
        is_ucs2 = False
    elif dcs_high == 0xE:
        is_8bit = False
        is_ucs2 = True
    elif dcs_high == 0xF:
        is_8bit = bool(dcs & 0x04)
        is_ucs2 = False
    else:
        # 0x8-0xB reserved -> treat as GSM-7
        is_8bit = False
        is_ucs2 = False

    if is_ucs2:
        payload = ud[ud_skip_bytes : min(len(ud), udl)]
        # Ensure even byte count for UTF-16-BE
        if len(payload) % 2 == 1:
            payload = payload[:-1]
        text = payload.decode("utf-16-be", errors="replace").replace("\x00", "")
        coding = "Unicode_No_Compression"
    elif is_8bit:
        payload = ud[ud_skip_bytes : min(len(ud), udl)]
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError:
            text = payload.decode("latin-1", errors="replace")
        text = text.replace("\x00", "")
        coding = "8bit"
    else:
        skip_septets = ((ud_skip_bytes * 8) + 6) // 7 if ud_skip_bytes > 0 else 0
        septets = _unpack_gsm7_bytes(ud, udl, skip_septets=skip_septets)
        text = decode_gsm7_septets(septets).replace("\x00", "")
        coding = "Default_No_Compression"

    return {
        "sender": sender or "Unknown",
        "smsc": smsc,
        "text": text,
        "udh": udh_hex,
        "coding": coding,
        "class_code": class_code,
        "sent_at": sent_at,
    }


def rescue_legacy_esp32_gsm7_text(text: str) -> str:
    """
    Rescue raw GSM 03.38 control bytes (0x01..0x1F) emitted by pre-2.7.1 ESP32 firmware
    where GSM-7 septets (Greek Δ Φ Γ Λ Ω Π Ψ Σ Θ Ξ at 0x10..0x1A and 0x1B escapes like €)
    were written verbatim as ASCII control characters.
    """
    if not text:
        return ""
    cleaned = text.replace("\x00", "")
    # Only engage if raw GSM-7 control chars (excluding standard \t, \n, \r) are present
    has_raw_gsm7_ctrl = any(
        (0x01 <= ord(ch) <= 0x1F) and ch not in ("\t", "\n", "\r")
        for ch in cleaned
    )
    if not has_raw_gsm7_ctrl:
        return cleaned

    out: list[str] = []
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        code = ord(ch)
        if code == 0x1B and i + 1 < n:
            nxt = ord(cleaned[i + 1])
            if nxt in GSM7_EXT_MAP:
                out.append(GSM7_EXT_MAP[nxt])
                i += 2
                continue
            if nxt < 128:
                out.append(GSM7_BASIC_TABLE[nxt])
                i += 2
                continue
        if (0x01 <= code <= 0x1F) and ch not in ("\t", "\n", "\r"):
            out.append(GSM7_BASIC_TABLE[code] if code != 0x1B else "")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def rescue_legacy_esp32_sender(sender: str) -> str:
    """
    Rescue alphanumeric sender IDs that pre-2.7.1 ESP32 firmware decoded via nibble-swapped BCD
    (e.g. '6D4BD3C0' -> raw bytes D6 B4 3D 0C -> GSM-7 'Viva').
    """
    s = (sender or "").strip()
    if len(s) < 4 or len(s) % 2 != 0:
        return s
    if not all(c in "0123456789ABCDEFabcdef" for c in s):
        return s
    # Must contain at least one hex letter A-F (never touch numeric shortcodes like '1252')
    if not any(c in "ABCDEFabcdef" for c in s):
        return s
    try:
        # Undo decodeBcdPhone's nibble swap
        unswapped_hex = "".join(s[i + 1] + s[i] for i in range(0, len(s), 2))
        raw = bytes.fromhex(unswapped_hex)
    except ValueError:
        return s
    septet_count = (len(raw) * 8) // 7
    septets = _unpack_gsm7_bytes(raw, septet_count)
    if septets and septets[-1] == 0x00 and len(raw) % 7 == 0:
        septets.pop()
    decoded = decode_gsm7_septets(septets).strip()
    if decoded and all((0x20 <= ord(c) <= 0x7E) or c in GSM7_BASIC for c in decoded):
        return decoded
    return s

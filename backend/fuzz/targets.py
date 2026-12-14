"""Pure Python fuzz entrypoints for SMS PDU decoding and multipart helpers."""
from __future__ import annotations

from app.services.multipart import (
    decode_deliver_pdu,
    is_gsm7,
    rescue_legacy_esp32_gsm7_text,
    rescue_legacy_esp32_sender,
    split_multipart,
)


def fuzz_pdu_bytes(data: bytes) -> None:
    """Exercise SMS PDU decoding, GSM-7 rescue, and multipart splitting on arbitrary bytes."""
    if not data:
        return

    # 1. Raw bytes interpreted as hex PDU
    hex_pdu = data.hex().upper()
    decoded = decode_deliver_pdu(hex_pdu)
    if decoded is not None:
        assert isinstance(decoded["sender"], str)
        assert isinstance(decoded["text"], str)
        assert isinstance(decoded["sent_at"], str)

    # 2. UTF-8 / arbitrary text fed directly to PDU decoder (malformed hex, odd length, etc.)
    text = data.decode("utf-8", errors="replace")
    decode_deliver_pdu(text)

    # 3. Legacy ESP32 GSM-7 & sender rescue helpers
    rescue_legacy_esp32_gsm7_text(text)
    rescue_legacy_esp32_sender(text)

    # 4. GSM-7 check + multipart segmentation (bounded length for fast fuzzing)
    bounded = text[:512]
    gsm7_ok = is_gsm7(bounded)
    parts = split_multipart(bounded, unicode_flag=not gsm7_ok)
    assert isinstance(parts, list) and len(parts) >= 1

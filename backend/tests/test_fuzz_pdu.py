"""Deterministic corpus & pseudo-random fuzz tests for backend PDU/SMS parsers."""
from __future__ import annotations

import random

from fuzz.targets import fuzz_pdu_bytes


def test_fuzz_pdu_structured_and_random_inputs():
    seed_corpus = [
        b"",
        b"\x00",
        b"\x00\x04\x0a\x91\x03\x96\x00\x00\x00\x00\x00\x62\x21\x41\x81\x01\x50\x80\x0a\xe8\x32\x9b\xfd\x46\x97\xd9\xec\x37",
        b"\x00\x44\x0a\xd0\x56\x74\x98\x0e\x00\xc8\x62\x21\x41\x81\x01\x50\x80\x0a\x05\x00\x03\x11\x02\x01\xe8\x32\x9b",
        b"\x07\x91\x03\x96\x44\x00\x00\xf0\x04\x0c\x91\x03\x96\x11\x22\x33\x44\x00\x08\x62\x21\x41\x81\x01\x50\x0a\x04\x03\x91\x03\xa9",
        b"\xff" * 64,
        "00040A91039600000000E8622141810150800400410042".encode("ascii"),
        "NotHex!@#\r\n\x00\x1b\x10\x1a".encode("utf-8"),
    ]
    for sample in seed_corpus:
        fuzz_pdu_bytes(sample)

    rng = random.Random(20261214)
    for _ in range(500):
        size = rng.randint(1, 180)
        blob = rng.randbytes(size)
        fuzz_pdu_bytes(blob)

#!/usr/bin/env python3
"""Coverage-guided Atheris fuzz harness for RaspSMS PDU & multipart parsers.

Run locally on Linux/macOS with Atheris installed:
    PYTHONPATH=backend python3 backend/fuzz/fuzz_pdu.py -max_total_time=30
"""
from __future__ import annotations

import sys
from pathlib import Path

import atheris

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

with atheris.instrument_imports():
    from fuzz.targets import fuzz_pdu_bytes


def TestOneInput(data: bytes) -> None:
    fuzz_pdu_bytes(data)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()

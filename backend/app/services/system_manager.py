"""System service status and log inspection (hardware-free, cloud-ready)."""
from __future__ import annotations

import asyncio
import logging
import re
from typing import Any

from app.services.agent_manager import agent_manager
from app.services.modem_manager import modem_manager

logger = logging.getLogger(__name__)


async def run_cmd(args: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return (
            proc.returncode or 0,
            stdout.decode("utf-8", errors="replace"),
            stderr.decode("utf-8", errors="replace"),
        )
    except asyncio.TimeoutError:
        return (124, "", f"Command timed out after {timeout}s: {' '.join(args)}")
    except Exception as exc:
        return (1, "", str(exc))


async def get_sim_service_status(phone_id: str, device_path: str | None = None) -> dict[str, Any]:
    return modem_manager.get_worker_status(phone_id, device_path)


async def control_sim_service(
    phone_id: str,
    imsi: str | None,
    device_path: str | None,
    action: str,
) -> dict[str, Any]:
    return await modem_manager.control_worker(phone_id, imsi, device_path, action)


async def get_system_logs(source: str, lines: int = 150) -> dict[str, Any]:
    safe_lines = max(20, min(500, int(lines)))

    if source == "backend":
        _, out, err = await run_cmd(
            ["/usr/bin/journalctl", "-u", "sms-api.service", "-n", str(safe_lines), "--no-pager"]
        )
        return {"source": source, "lines": safe_lines, "content": out or err}

    if source in ("all", "workers", "gammu-all"):
        content = modem_manager.get_logs(phone_id=None, lines=safe_lines)
        return {"source": source, "lines": safe_lines, "content": content}

    if source == "agent-all":
        content = agent_manager.get_agent_logs(agent_id=None, lines=safe_lines)
        return {"source": source, "lines": safe_lines, "content": content}

    if source.startswith("agent:"):
        agent_id = re.sub(r"[^0-9A-Za-z_\-]", "", source.split(":", 1)[1])
        content = agent_manager.get_agent_logs(agent_id=agent_id, lines=safe_lines)
        return {"source": source, "unit": f"agent@{agent_id}", "lines": safe_lines, "content": content}

    if source.startswith("sim:") or source.startswith("gammu:"):
        phone_id = re.sub(r"[^0-9A-Za-z_\-+]", "", source.split(":", 1)[1])
        st = modem_manager.get_worker_status(phone_id)
        content = modem_manager.get_logs(phone_id=phone_id, lines=safe_lines)
        return {"source": source, "unit": st["unit"], "lines": safe_lines, "content": content}

    raise ValueError(f"Unknown log source: {source}")

"""Read-only observations from the machine running the gateway."""

import asyncio
import json
import platform
import socket
import subprocess
import sys
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import perf_counter
from typing import Any, Literal
from uuid import uuid4

from .journal import read_journal

Reader = Literal["system", "network", "events"]
READERS: tuple[Reader, ...] = ("system", "network", "events")


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def command(args: list[str]) -> str:
    return subprocess.run(
        args, capture_output=True, encoding="utf-8", errors="replace", timeout=8, check=True,
    ).stdout


def powershell(script: str) -> Any:
    return json.loads(command([
        "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
        "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); " + script,
    ]))


def read_system() -> dict[str, Any]:
    operating_system = platform.system()
    details: dict[str, Any] = {"os": operating_system, "release": platform.release()}
    if sys.platform == "win32":
        import ctypes

        uptime = ctypes.windll.kernel32.GetTickCount64
        uptime.restype = ctypes.c_ulonglong
        details["boot_at"] = (datetime.now(timezone.utc) - timedelta(milliseconds=uptime())).isoformat()
        details.update(powershell(
            "$services = @(Get-Service -ErrorAction SilentlyContinue | Where-Object Status -eq Running); "
            "@{running_services=$services.Count; processes=@(Get-Process).Count} | ConvertTo-Json -Compress"
        ))
    elif operating_system == "Linux":
        stats = Path("/proc/stat").read_text(encoding="utf-8").splitlines()
        boot = next(line.split()[1] for line in stats if line.startswith("btime "))
        details.update(
            boot_at=datetime.fromtimestamp(int(boot), timezone.utc).isoformat(),
            processes=sum(path.name.isdecimal() for path in Path("/proc").iterdir()),
        )
    else:
        raise RuntimeError("Sistema sin recolector de estado")
    return details


def read_listeners() -> dict[str, Any]:
    operating_system = platform.system()
    if operating_system == "Windows":
        output = command(["netstat.exe", "-ano"])
        processes = powershell("ConvertTo-Json -InputObject @(Get-Process | Select-Object Id,ProcessName) -Compress")
        names = {item["Id"]: item["ProcessName"] for item in processes}
        rows = []
        for line in output.splitlines():
            columns = line.split()
            if len(columns) != 5 or columns[0] != "TCP" or columns[3] not in ("LISTENING", "ESCUCHANDO"):
                continue
            address, port = columns[1].rsplit(":", 1)
            pid = int(columns[4])
            rows.append({"address": address.strip("[]"), "port": int(port), "pid": pid, "process": names.get(pid)})
    elif operating_system == "Linux":
        rows = []
        for line in command(["ss", "-H", "-ltnp"]).splitlines():
            columns = line.split(maxsplit=5)
            address, port = columns[3].rsplit(":", 1)
            rows.append({
                "address": address.strip("[]"), "port": int(port),
                "process": columns[5] if len(columns) == 6 else None,
            })
    else:
        raise RuntimeError("Sistema sin recolector de puertos")
    return {"protocol": "TCP", "listeners": rows[:100], "total": len(rows), "internet_exposure": "unverified"}


def read_recent_events() -> dict[str, Any]:
    journal = read_journal()
    return {"source": journal["source"], "events": journal["entries"][:5]}


class HostStatus:
    def __init__(self) -> None:
        self.latest: dict[str, dict[str, Any]] = {}

    async def run(self, readers: tuple[Reader, ...] = READERS) -> dict[str, Any]:
        started = perf_counter()

        async def observe(name: Reader, read: Callable[[], dict[str, Any]]) -> dict[str, Any]:
            start = perf_counter()
            try:
                data = await asyncio.to_thread(read)
                result: dict[str, Any] = {"agent": name, "state": "current", "observed_at": now(), "data": data}
                self.latest[name] = result
            except Exception:  # noqa: BLE001 - Each reader can fail independently.
                previous = self.latest.get(name)
                result = {
                    "agent": name, "state": "stale" if previous else "unavailable",
                    "observed_at": previous["observed_at"] if previous else None,
                    "data": previous["data"] if previous else None,
                }
            return {**result, "duration_ms": round((perf_counter() - start) * 1000)}

        functions = {"system": read_system, "network": read_listeners, "events": read_recent_events}
        observations = await asyncio.gather(*(observe(name, functions[name]) for name in readers))
        return {
            "task_id": uuid4().hex,
            "host": socket.gethostname(), "scope": "local", "observations": observations,
            "completed_at": now(), "duration_ms": round((perf_counter() - started) * 1000),
        }

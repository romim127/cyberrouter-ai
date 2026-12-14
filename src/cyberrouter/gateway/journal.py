"""Read recent local operating-system events for the Journal view."""

import json
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

router = APIRouter()
LIMIT = 100
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
LOCAL_ORIGINS = {
    f"http://{host}:{port}"
    for host in ("localhost", "127.0.0.1", "[::1]")
    for port in (1420, 4173)
}
LOCAL_ORIGINS.update({"http://tauri.localhost", "https://tauri.localhost", "tauri://localhost"})


def read_journal() -> dict[str, Any]:
    if sys.platform == "win32":
        source = "Windows Event Log · System y Application"
        script = (
            "$ErrorActionPreference = 'Stop'; "
            "$query = @{LogName = @('System', 'Application'); StartTime = [datetime]::Today}; "
            "try { $events = @(Get-WinEvent -FilterHashtable $query -MaxEvents 100) } "
            "catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw }; $events = @() }; "
            "$rows = @($events | ForEach-Object { @{ "
            "id = \"$($_.LogName):$($_.RecordId)\"; "
            "timestamp = $_.TimeCreated.ToUniversalTime().ToString('o'); "
            "service = $_.ProviderName; level = $_.LevelDisplayName; "
            "message = ([string]$_.Message) -replace '(?s)^(.{2048}).+$', '$1' } }); "
            "[Console]::OutputEncoding = [Text.Encoding]::UTF8; "
            "ConvertTo-Json -InputObject $rows -Compress"
        )
        command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script]
    elif sys.platform == "linux":
        source = "systemd journal"
        command = [
            "journalctl", "--since=today", f"--lines={LIMIT}", "--reverse",
            "--no-pager", "--output=json",
            "--output-fields=MESSAGE,PRIORITY,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER",
        ]
    else:
        raise HTTPException(status_code=503, detail="Journal disponible en Windows y Linux con systemd.")

    try:
        result = subprocess.run(command, capture_output=True, encoding="utf-8", errors="replace", timeout=10, check=True)
        if sys.platform == "win32":
            entries = json.loads(result.stdout)
        else:
            entries = []
            levels = ("Emergencia", "Alerta", "Crítico", "Error", "Aviso", "Notificación", "Información", "Depuración")
            for line in result.stdout.splitlines():
                event = json.loads(line)
                timestamp = datetime.fromtimestamp(int(event["__REALTIME_TIMESTAMP"]) / 1_000_000, timezone.utc)
                priority = str(event.get("PRIORITY", ""))
                message = event.get("MESSAGE")
                entries.append({
                    "id": event["__CURSOR"],
                    "timestamp": timestamp.isoformat(),
                    "service": event.get("_SYSTEMD_UNIT") or event.get("SYSLOG_IDENTIFIER") or "systemd",
                    "level": levels[int(priority)] if len(priority) == 1 and priority in "01234567" else None,
                    "message": message[:2048] if isinstance(message, str) else "",
                })
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(status_code=504, detail="El registro local tardó demasiado en responder.") from exc
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError) as exc:
        raise HTTPException(status_code=503, detail="No se pudo leer el registro local. Revisá la fuente y los permisos del gateway.") from exc

    return {"source": source, "limit": LIMIT, "entries": entries}


@router.get("/v1/cyberrouter/journal")
def journal(request: Request) -> JSONResponse:
    origin = request.headers.get("origin")
    if (
        request.client is None
        or request.client.host not in LOCAL_HOSTS
        or request.url.hostname not in LOCAL_HOSTS
        or (origin is not None and origin not in LOCAL_ORIGINS)
    ):
        raise HTTPException(status_code=403, detail="Journal solo está disponible desde el equipo local.")
    return JSONResponse(read_journal(), headers={"Cache-Control": "no-store"})

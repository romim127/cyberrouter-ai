"""Build and serve the local web app alongside the existing gateway."""

import os
import shutil
import subprocess
import webbrowser
from pathlib import Path
from socket import socket
from threading import Thread

import uvicorn
from fastapi.staticfiles import StaticFiles


class LocalServer(uvicorn.Server):
    def __init__(self, config: uvicorn.Config, *, open_browser: bool) -> None:
        super().__init__(config)
        self.open_browser = open_browser

    async def startup(self, sockets: list[socket] | None = None) -> None:
        await super().startup(sockets=sockets)
        if self.started and self.open_browser:
            url = f"http://127.0.0.1:{self.config.port}"
            Thread(target=webbrowser.open_new_tab, args=(url,), daemon=True).start()


def run_local(port: int, *, open_browser: bool = True) -> None:
    current = Path.cwd()
    roots = (current, *current.parents, Path(__file__).resolve().parents[2])
    frontend = next(
        (root / "frontend" for root in roots if (root / "frontend" / "package-lock.json").is_file()),
        None,
    )
    if frontend is None:
        raise RuntimeError("Ejecutá cyberrouter run dentro de la carpeta que clonaste o descomprimiste.")

    npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
    if npm is None:
        raise RuntimeError("Instalá Node.js con npm y volvé a ejecutar cyberrouter run.")

    dependencies = frontend / "node_modules" / ".package-lock.json"
    lockfile = frontend / "package-lock.json"
    output = frontend / "dist-local"
    build_env = {key: value for key, value in os.environ.items() if key.upper() not in {"NVIDIA_API_KEY", "CYBERROUTER_KEY"}}
    build_env["VITE_GATEWAY_URL"] = "/"
    try:
        if not dependencies.exists() or dependencies.stat().st_mtime < lockfile.stat().st_mtime:
            subprocess.run([npm, "ci", "--no-audit", "--no-fund"], cwd=frontend, env=build_env, check=True)
        subprocess.run(
            [npm, "run", "build", "--", "--outDir", output.name],
            cwd=frontend,
            env=build_env,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise RuntimeError("No se pudo preparar el frontend. Revisá el error de npm arriba.") from exc

    from .gateway.main import app

    app.mount("/", StaticFiles(directory=output, html=True), name="local-web")
    print(f"CyberRouter está disponible en http://127.0.0.1:{port}", flush=True)
    config = uvicorn.Config(app, host="127.0.0.1", port=port)
    LocalServer(config, open_browser=open_browser).run()

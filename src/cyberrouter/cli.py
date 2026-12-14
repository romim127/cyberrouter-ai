"""Local operational commands for SIEM and knowledge feeds."""

from __future__ import annotations

import argparse
import asyncio
import json

import httpx

from .connectors.siem import get_available_connectors
from .knowledge.sync import KnowledgeSyncer


async def sync_knowledge(args: argparse.Namespace) -> None:
    syncer = KnowledgeSyncer(store_path=args.store)
    if syncer.store_path.exists():
        syncer.load()
    if args.source in ("mitre", "all"):
        print(f"MITRE: {await syncer.sync_mitre_attack(force=True)} técnicas")
    if args.source in ("nvd", "all"):
        print(f"NVD: {await syncer.sync_nvd_cves(days_back=args.days)} CVE")
    print(f"Archivo: {syncer.store_path}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="cyberrouter")
    commands = parser.add_subparsers(dest="command", required=True)
    launch = commands.add_parser("run", help="Levantar la app web y el gateway locales")
    launch.add_argument("--port", type=int, default=8080, help="Puerto local (8080 por defecto)")
    launch.add_argument("--no-browser", action="store_true", help="Arrancar sin abrir el navegador")
    siem = commands.add_parser("siem", help="Leer eventos SIEM en JSON")
    siem.add_argument("source", choices=("suricata", "wazuh", "zeek"))
    siem.add_argument("--limit", type=int, choices=range(1, 1001), default=100, metavar="1..1000")
    knowledge = commands.add_parser("sync", help="Actualizar el almacén de conocimiento")
    knowledge.add_argument("source", choices=("mitre", "nvd", "all"))
    knowledge.add_argument("--days", type=int, choices=range(1, 121), default=30, metavar="1..120")
    knowledge.add_argument("--store", help="Ruta al archivo de conocimiento")
    search = commands.add_parser("search", help="Buscar en el conocimiento sincronizado")
    search.add_argument("query")
    search.add_argument("--store", help="Ruta al archivo de conocimiento")
    args = parser.parse_args()

    if args.command == "run":
        from .local_app import run_local

        if not 1 <= args.port <= 65535:
            parser.error("--port debe estar entre 1 y 65535")
        try:
            run_local(args.port, open_browser=not args.no_browser)
        except RuntimeError as exc:
            parser.exit(1, f"{exc}\n")
        return

    try:
        if args.command == "sync":
            asyncio.run(sync_knowledge(args))
        elif args.command == "siem":
            connector = get_available_connectors()[args.source]
            events = connector.read_events(limit=args.limit)
            print(json.dumps([event.to_router_payload() for event in events]))
        else:
            syncer = KnowledgeSyncer(store_path=args.store)
            syncer.load()
            print(json.dumps([doc.model_dump() for doc in syncer.search(args.query)]))
    except httpx.HTTPStatusError as exc:
        parser.exit(1, f"El servicio devolvió HTTP {exc.response.status_code}.\n")
    except (httpx.RequestError, OSError, ValueError) as exc:
        parser.exit(1, f"No se pudo completar la operación ({type(exc).__name__}).\n")


if __name__ == "__main__":
    main()

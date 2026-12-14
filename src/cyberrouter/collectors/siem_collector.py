"""SIEM collector: poll connectors, run cascade router, record events."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import sqlite3
from pathlib import Path
from typing import Any

from ..connectors.siem import SIEMConnector, SIEMEvent, get_available_connectors
from ..core.registry import ModelRegistry
from ..core.types import RouteDecision
from ..router.enhanced_router import EnhancedCascadeRouter
from .siem_store import SIEMStore

logger = logging.getLogger(__name__)


class CollectedEvent:
    """Evento SIEM procesado + decisión de routing asociada."""

    def __init__(
        self,
        event: SIEMEvent,
        decision: RouteDecision,
        collected_at: str,
    ) -> None:
        self.event = event
        self.decision = decision
        self.collected_at = collected_at

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.event.source,
            "timestamp": self.event.timestamp,
            "severity": self.event.severity,
            "message": self.event.message,
            "src_ip": self.event.src_ip,
            "dst_ip": self.event.dst_ip,
            "src_port": self.event.src_port,
            "dst_port": self.event.dst_port,
            "proto": self.event.proto,
            "rule_id": self.event.rule_id,
            "task_type": self.decision.task_type,
            "primary_model": self.decision.primary_model.nim_id,
            "escalation_model": self.decision.escalation_model.nim_id if self.decision.escalation_model else None,
            "should_escalate": self.decision.should_escalate,
            "technique_ids": self.decision.technique_ids,
            "kill_chain_phase": self.decision.kill_chain_phase,
            "collected_at": self.collected_at,
        }


class SIEMCollector:
    """Recolecta eventos de los conectores SIEM y los enruta."""

    def __init__(
        self,
        router: EnhancedCascadeRouter,
        registry: ModelRegistry,
        connectors: dict[str, SIEMConnector] | None = None,
        store_path: Path | None = None,
    ) -> None:
        self.router = router
        self.registry = registry
        self.connectors = connectors if connectors is not None else get_available_connectors(strict=True)
        self.store = SIEMStore(store_path if store_path is not None else Path(
            os.getenv("CYBERROUTER_SIEM_DB", "data/siem.sqlite3")
        ))
        self._cycle_lock = asyncio.Lock()

    async def run_cycle(
        self, sources: list[str] | None = None, limit: int = 100
    ) -> list[CollectedEvent]:
        async with self._cycle_lock:
            events = await asyncio.to_thread(self.collect, sources, limit)
            return await self.process(events)

    async def poll(self, interval: float, sources: list[str] | None) -> None:
        while True:
            try:
                await self.run_cycle(sources)
            except (OSError, sqlite3.Error):
                logger.exception("SIEM collection could not access local storage")
            await asyncio.sleep(interval)

    def collect(self, sources: list[str] | None = None, limit: int = 100) -> list[SIEMEvent]:
        """Lee eventos recientes desde los conectores especificados."""
        events: list[SIEMEvent] = []
        source_names = list(self.connectors) if sources is None else list(dict.fromkeys(sources))
        for source_name in source_names:
            if source_name not in self.connectors:
                continue
            connector = self.connectors[source_name]
            try:
                batch = connector.read_events(limit=limit)
            except Exception as exc:  # noqa: BLE001 - Isolate failures within the batch.
                logger.warning("SIEM source %s failed (%s)", source_name, type(exc).__name__)
                self.store.record_source(source_name, self._now(), None, type(exc).__name__)
            else:
                events.extend(batch)
                self.store.record_source(source_name, self._now(), len(batch), None)
        # Ordenar por timestamp desc
        events.sort(key=lambda e: e.timestamp, reverse=True)
        return events[:limit]

    async def process(self, events: list[SIEMEvent]) -> list[CollectedEvent]:
        """Procesa eventos via router de cascada y registra en historial."""
        processed: list[CollectedEvent] = []
        for event in reversed(events):
            key = self._event_key(event)
            if await asyncio.to_thread(self.store.contains, key):
                continue
            try:
                decision = await self.router.decide_route(
                    task_type=self._task_type_for_event(event),
                    user_query=event.message,
                    severity=event.severity,
                )
                collected = CollectedEvent(
                    event=event,
                    decision=decision,
                    collected_at=self._now(),
                )
            except Exception as exc:  # noqa: BLE001 - Isolate failures within the batch.
                logger.warning("SIEM routing failed for %s (%s)", event.source, type(exc).__name__)
                continue
            if await asyncio.to_thread(self.store.save, key, collected.to_dict()):
                processed.append(collected)

        return list(reversed(processed))

    def _task_type_for_event(self, event: SIEMEvent) -> str:
        if event.source in ("suricata", "zeek") and event.severity in ("ALERTA", "CRITICA"):
            return "correlation"
        if event.source == "suricata":
            return "log_triage"
        if event.source == "zeek":
            return "correlation"
        if event.source == "wazuh":
            return "log_triage"
        return "log_triage"

    @staticmethod
    def _event_key(event: SIEMEvent) -> bytes:
        identity = {"source": event.source, "raw": event.raw} if event.raw else event.to_router_payload()
        payload = json.dumps(identity, sort_keys=True, default=str)
        return hashlib.sha256(payload.encode("utf-8")).digest()

    @staticmethod
    def _now() -> str:
        from datetime import datetime, timezone

        return datetime.now(timezone.utc).isoformat()


__all__ = ["CollectedEvent", "SIEMCollector"]

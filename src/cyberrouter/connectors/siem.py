"""Conectores SIEM reales: lectores normalizados para Suricata EVE, Wazuh y Zeek."""

from __future__ import annotations

import json
import os
import ssl
from collections import deque

import httpx
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit


@dataclass
class SIEMEvent:
    """Evento normalizado de cualquier fuente SIEM."""

    source: str          # "suricata" | "wazuh" | "zeek" | "syslog"
    timestamp: str       # ISO 8601 UTC
    severity: str        # "BAJA" | "MEDIA" | "ALERTA" | "CRITICA"
    message: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    proto: Optional[str] = None
    rule_id: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)

    def to_router_payload(self) -> Dict[str, Any]:
        """Convierte este evento al payload normalizado del gateway."""
        return {
            "source": self.source,
            "timestamp": self.timestamp,
            "severity": self.severity,
            "message": self.message,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "proto": self.proto,
            "rule_id": self.rule_id,
            "raw": self.raw,
        }


class SIEMConnector(ABC):
    """Interfaz común para todos los lectores SIEM."""

    def __init__(self, source_name: str) -> None:
        self.source_name = source_name

    @abstractmethod
    def read_events(self, limit: int = 100, since: Optional[str] = None) -> List[SIEMEvent]:
        """Lee eventos recientes desde la fuente."""
        ...


# ──────────────────────────────────────────────────────────────────────
# Suricata EVE JSON reader
# ──────────────────────────────────────────────────────────────────────

class SuricataConnector(SIEMConnector):
    """Lee /var/log/suricata/eve.json (formato EVE JSON línea por línea)."""

    def __init__(self, eve_path: str = "/var/log/suricata/eve.json", *, strict: bool = False) -> None:
        super().__init__("suricata")
        self.eve_path = eve_path
        self.strict = strict

    def read_events(self, limit: int = 100, since: Optional[str] = None) -> List[SIEMEvent]:
        events: List[SIEMEvent] = []
        try:
            with open(self.eve_path, "r", encoding="utf-8", errors="replace") as f:
                # Ir al final y leer las últimas líneas
                recent = deque(f, maxlen=limit or None)

                for line in recent:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        raw = json.loads(line)
                    except json.JSONDecodeError:
                        continue

                    # Solo eventos tipo alert
                    if raw.get("event_type") != "alert":
                        continue

                    alert = raw.get("alert", {}) or {}
                    severity = self._map_severity(alert.get("severity", 3))
                    timestamp = raw.get("timestamp") or datetime.now(timezone.utc).isoformat()

                    events.append(
                        SIEMEvent(
                            source=self.source_name,
                            timestamp=timestamp,
                            severity=severity,
                            message=alert.get("signature", "Suricata alert"),
                            src_ip=raw.get("src_ip"),
                            dst_ip=raw.get("dest_ip"),
                            src_port=raw.get("src_port"),
                            dst_port=raw.get("dest_port"),
                            proto=raw.get("proto"),
                            rule_id=str(alert.get("signature_id", "")),
                            raw=raw,
                        )
                    )
        except OSError:
            if self.strict:
                raise
            return events

        return events[-limit:]

    @staticmethod
    def _map_severity(sev: Any) -> str:
        try:
            level = int(sev)
        except (TypeError, ValueError):
            return "MEDIA"
        if level == 1:
            return "CRITICA"
        if level == 2:
            return "ALERTA"
        if level == 3:
            return "MEDIA"
        return "BAJA"


# ──────────────────────────────────────────────────────────────────────
# Wazuh API reader
# ──────────────────────────────────────────────────────────────────────

class WazuhConnector(SIEMConnector):
    """Lee alertas de Wazuh vía su API REST."""

    def __init__(
        self,
        api_url: str = "https://localhost:9200",
        username: str = "wazuh-api",
        password: str = "",
        verify_ssl: bool | ssl.SSLContext = True,
    ) -> None:
        super().__init__("wazuh")
        self.api_url = api_url.rstrip("/")
        self.username = username
        self.password = password
        self.verify_ssl = verify_ssl

    def read_events(self, limit: int = 100, since: Optional[str] = None) -> List[SIEMEvent]:
        """Read alerts from the Wazuh Indexer using a read-only search."""
        endpoint = urlsplit(self.api_url)
        if endpoint.scheme != "https" or not endpoint.hostname or endpoint.username is not None:
            raise ValueError("WAZUH_INDEXER_URL must be an HTTPS URL without credentials")
        query = {"size": limit, "sort": [{"timestamp": "desc"}]}
        if since:
            query["query"] = {"range": {"timestamp": {"gte": since}}}

        with httpx.Client(verify=self.verify_ssl, timeout=10) as client:
            response = client.post(
                f"{self.api_url}/wazuh-alerts-*/_search",
                json=query,
                auth=(self.username, self.password),
            )
            response.raise_for_status()
            hits = response.json()["hits"]["hits"]

        events: List[SIEMEvent] = []
        for hit in hits:
            item = hit["_source"]
            rule = item.get("rule", {}) or {}
            timestamp = item.get("timestamp") or datetime.now(timezone.utc).isoformat()

            events.append(
                SIEMEvent(
                    source=self.source_name,
                    timestamp=timestamp,
                    severity=self._map_wazuh_level(rule.get("level", 5)),
                    message=rule.get("description", "Wazuh alert"),
                    rule_id=str(rule.get("id", "")),
                    raw=item,
                )
            )

        return events[-limit:]

    @staticmethod
    def _map_wazuh_level(level: Any) -> str:
        try:
            lvl = int(level)
        except (TypeError, ValueError):
            return "MEDIA"
        if lvl >= 12:
            return "CRITICA"
        if lvl >= 9:
            return "ALERTA"
        if lvl >= 6:
            return "MEDIA"
        return "BAJA"


# ──────────────────────────────────────────────────────────────────────
# Zeek log reader
# ──────────────────────────────────────────────────────────────────────

class ZeekConnector(SIEMConnector):
    """Lee logs de Zeek (conn.log, http.log, dns.log) en formato TSV."""

    def __init__(self, log_dir: str = "/opt/zeek/logs/current", *, strict: bool = False) -> None:
        super().__init__("zeek")
        self.log_dir = log_dir
        self.files = ["conn.log", "http.log", "dns.log"]
        self.strict = strict

    def read_events(self, limit: int = 100, since: Optional[str] = None) -> List[SIEMEvent]:
        events: List[SIEMEvent] = []
        opened = False

        for fname in self.files:
            path = os.path.join(self.log_dir, fname)
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    recent = deque((line for line in f if line.strip() and not line.startswith("#")), maxlen=limit or None)
                    opened = True
            except FileNotFoundError:
                continue
            except OSError:
                if self.strict:
                    raise
                continue

            for line in recent:
                event = self._parse_zeek_line(fname, line)
                if event:
                    events.append(event)

        if self.strict and not opened:
            raise FileNotFoundError("No Zeek logs found")

        # Ordenar por timestamp y limitar
        events.sort(key=lambda e: e.timestamp, reverse=True)
        return events[:limit]

    def _parse_zeek_line(self, fname: str, line: str) -> Optional[SIEMEvent]:
        # Zeek usa TSV real, pero aceptamos cualquier whitespace como separador
        # para tolerar archivos generados con espacios.
        parts = line.rstrip("\n").split()
        if len(parts) < 3:
            return None

        # conn.log: ts, uid, id.orig_h, id.orig_p, id.resp_h, id.resp_p, proto, ...
        # http.log: ts, uid, id.orig_h, ..., method, host, uri, ...
        # dns.log:  ts, uid, id.orig_h, ..., query, qtype, ...

        try:
            ts = parts[0]
            timestamp = datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()
        except (ValueError, IndexError):
            timestamp = datetime.now(timezone.utc).isoformat()

        src_ip = parts[2] if len(parts) > 2 else None
        dst_ip = parts[4] if len(parts) > 4 else None
        src_port = int(parts[3]) if len(parts) > 3 and parts[3] not in ("-", "") else None
        dst_port = int(parts[5]) if len(parts) > 5 and parts[5] not in ("-", "") else None
        proto = parts[6] if len(parts) > 6 else None

        message_parts: List[str] = [fname.replace(".log", "")]
        if len(parts) > 7:
            # Intentar extraer campos semánticos según el log
            if fname == "http.log" and len(parts) > 10:
                message_parts.append(f"{parts[8]} {parts[10]}")  # method + uri
            elif fname == "dns.log" and len(parts) > 11:
                message_parts.append(f"query={parts[10]}")  # query
            elif fname == "conn.log":
                message_parts.append(f"conn {src_ip}:{src_port} -> {dst_ip}:{dst_port}")

        return SIEMEvent(
            source=self.source_name,
            timestamp=timestamp,
            severity="BAJA",  # Zeek por defecto bajo, el router decide
            message=" | ".join(message_parts),
            src_ip=src_ip if src_ip not in ("-", "") else None,
            dst_ip=dst_ip if dst_ip not in ("-", "") else None,
            src_port=src_port,
            dst_port=dst_port,
            proto=proto,
            raw={"log_file": fname, "fields": parts},
        )


# ──────────────────────────────────────────────────────────────────────
# Registry de conectores disponibles
# ──────────────────────────────────────────────────────────────────────

def get_available_connectors(*, strict: bool = False) -> Dict[str, SIEMConnector]:
    """Retorna todos los conectores configurados."""
    return {
        "suricata": SuricataConnector(os.getenv("SURICATA_EVE_PATH", "/var/log/suricata/eve.json"), strict=strict),
        "wazuh": WazuhConnector(
            api_url=os.getenv("WAZUH_INDEXER_URL", "https://localhost:9200"),
            username=os.getenv("WAZUH_INDEXER_USER", "wazuh-api"),
            password=os.getenv("WAZUH_INDEXER_PASSWORD", ""),
            verify_ssl=ssl.create_default_context(cafile=ca_file) if (ca_file := os.getenv("WAZUH_INDEXER_CA")) else True,
        ),
        "zeek": ZeekConnector(os.getenv("ZEEK_LOG_DIR", "/opt/zeek/logs/current"), strict=strict),
    }

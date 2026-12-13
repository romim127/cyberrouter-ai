#!/usr/bin/env python3
"""
CyberRouter AI - Correlador Multi-Fuente (Suricata + Wazuh + Zeek)
Usa Mistral NeMo 12B para correlacionar eventos dispersos en ventana de 128K tokens.
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Dict, List

import httpx


class CyberCorrelator:
    def __init__(
        self,
        base_url: str = "http://localhost:8080/v1",
        api_key: str = "cyberrouter-local-key",
        model: str = "mistralai/mistral-nemo-instruct-2407",
        window_seconds: int = 300,
        max_events: int = 100,
    ) -> None:
        self.client = httpx.Client(
            base_url=base_url,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            timeout=60.0,
        )
        self.model = model
        self.window_seconds = window_seconds
        self.max_events = max_events
        self.event_buffer: List[Dict] = []

    def add_suricata_event(self, event: Dict) -> None:
        """Add Suricata EVE JSON event to buffer."""
        if event.get("event_type") == "alert":
            self.event_buffer.append(
                {
                    "source": "suricata",
                    "timestamp": event.get("timestamp"),
                    "alert": event.get("alert", {}),
                    "src_ip": event.get("src_ip"),
                    "dest_ip": event.get("dest_ip"),
                    "proto": event.get("proto"),
                }
            )

    def add_wazuh_event(self, event: Dict) -> None:
        """Add Wazuh alert to buffer."""
        self.event_buffer.append(
            {
                "source": "wazuh",
                "timestamp": event.get("timestamp"),
                "rule": event.get("rule", {}),
                "agent": event.get("agent", {}),
                "data": event.get("data", {}),
            }
        )

    def add_zeek_event(self, event: Dict) -> None:
        """Add Zeek conn/http/dns log entry."""
        self.event_buffer.append(
            {
                "source": "zeek",
                "timestamp": event.get("ts"),
                "uid": event.get("uid"),
                "type": event.get("proto") or event.get("service") or "conn",
                "data": event,
            }
        )

    def correlate_window(self) -> Dict:
        """Send buffered events to correlator model."""
        if not self.event_buffer:
            return {"correlation": "NO_EVENTS"}

        events_json = json.dumps(self.event_buffer[-self.max_events :], indent=2)
        self.event_buffer.clear()

        resp = self.client.post(
            "/chat/completions",
            json={
                "model": self.model,
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "Eres un correlador SOC experto. Recibes eventos de Suricata, Wazuh y Zeek. "
                            "Identifica movimiento lateral, C2, exfiltración, escalada de privilegios. "
                            'Responde JSON: {"threat": true/false, "type": "...", "mitre": ["TXXXX"], "summary": "...", "action": "..."}'
                        ),
                    },
                    {"role": "user", "content": f"Eventos en ventana:\n{events_json}"},
                ],
                "temperature": 0.1,
                "max_tokens": 1024,
            },
        )
        resp.raise_for_status()
        try:
            content = resp.json()["choices"][0]["message"]["content"]
            return json.loads(content)
        except Exception:
            return {"threat": False, "summary": "Parse error"}


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberRouter AI - Multi-Source Correlator")
    parser.add_argument("--url", default=os.getenv("CYBERROUTER_URL", "http://localhost:8080/v1"))
    parser.add_argument("--key", default=os.getenv("CYBERROUTER_KEY", "cyberrouter-local-key"))
    parser.add_argument("--model", default="mistralai/mistral-nemo-instruct-2407")
    parser.add_argument("--window", type=int, default=300)
    args = parser.parse_args()

    print(f"[*] Correlador multi-fuente iniciado ({args.model})")
    # This is a skeleton - in production you'd tail multiple files / Kafka / Redis streams
    # Example: tail /var/log/suricata/eve.json, /var/ossec/logs/alerts/alerts.json, /var/log/zeek/conn.log
    print("[*] En producción conectarías colas de eventos reales (Kafka/Redis/Filebeat)")
    print("[*] Demo: simulando evento SSH brute force + Suricata scan...")

    correlator = CyberCorrelator(base_url=args.url, api_key=args.key, model=args.model, window_seconds=args.window)

    # Simulated demo
    correlator.add_suricata_event(
        {
            "timestamp": "2024-11-26T02:14:15.123Z",
            "event_type": "alert",
            "src_ip": "185.220.101.44",
            "dest_ip": "10.0.0.5",
            "proto": "TCP",
            "alert": {"signature": "ET SCAN Potential SSH Scan", "severity": 2},
        }
    )
    correlator.add_wazuh_event(
        {
            "timestamp": "2024-11-26T02:14:16.001Z",
            "rule": {"id": "5716", "level": 10, "description": "Multiple authentication failures"},
            "agent": {"id": "001", "name": "web-server-01"},
        }
    )

    result = correlator.correlate_window()
    print("\n=== CORRELACIÓN ===")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
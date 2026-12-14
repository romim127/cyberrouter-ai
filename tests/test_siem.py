"""Tests para los conectores SIEM."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx

from cyberrouter.connectors.siem import (
    SIEMEvent,
    SuricataConnector,
    WazuhConnector,
    ZeekConnector,
)


def test_suricata_reads_eve_json():
    with TemporaryDirectory() as tmp:
        eve_path = Path(tmp) / "eve.json"
        records = [
            {
                "event_type": "alert",
                "timestamp": "2024-11-26T02:14:15.123Z",
                "src_ip": "198.51.100.44",
                "dest_ip": "10.0.0.5",
                "src_port": 12345,
                "dest_port": 22,
                "proto": "TCP",
                "alert": {"signature": "ET SCAN Potential SSH Scan", "signature_id": 1001, "severity": 1},
            },
            {
                "event_type": "flow",
                "timestamp": "2024-11-26T02:14:16.000Z",
                "src_ip": "10.0.0.5",
                "dest_ip": "203.0.113.4",
                "src_port": 22,
                "dest_port": 443,
                "proto": "TCP",
                "alert": {},
            },
        ]
        eve_path.write_text("\n".join(json.dumps(r) for r in records), encoding="utf-8")

        conn = SuricataConnector(eve_path=str(eve_path))
        events = conn.read_events(limit=10)

        assert len(events) == 1  # Solo el alert
        assert events[0].source == "suricata"
        assert events[0].severity == "CRITICA"
        assert events[0].src_ip == "198.51.100.44"
        assert events[0].rule_id == "1001"


def test_suricata_missing_file_returns_empty():
    conn = SuricataConnector(eve_path="/nonexistent/path/eve.json")
    events = conn.read_events(limit=10)
    assert events == []


def test_wazuh_maps_levels():
    conn = WazuhConnector()
    # Severidad 12 -> CRITICA, 9 -> ALERTA, 6 -> MEDIA, 5 -> BAJA
    assert conn._map_wazuh_level(12) == "CRITICA"
    assert conn._map_wazuh_level(9) == "ALERTA"
    assert conn._map_wazuh_level(6) == "MEDIA"
    assert conn._map_wazuh_level(5) == "BAJA"


def test_wazuh_reads_indexer_alerts(monkeypatch):
    def search(self, url, *, json, auth):
        assert url == "https://localhost:9200/wazuh-alerts-*/_search"
        assert json["size"] == 1
        assert auth == ("reader", "test-password")
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={"hits": {"hits": [{"_source": {"rule": {"id": 1, "description": "Test alert"}}}]}},
        )

    monkeypatch.setattr(httpx.Client, "post", search)
    connector = WazuhConnector(username="reader", password="test-password")
    assert connector.verify_ssl is True
    assert connector.read_events(limit=1)[0].message == "Test alert"


def test_zeek_parses_conn_log():
    with TemporaryDirectory() as tmp:
        log_dir = Path(tmp) / "current"
        log_dir.mkdir()
        conn_log = log_dir / "conn.log"
        conn_log.write_text(
            "#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto\n"
            "1760000000.000000 C1 10.0.0.5 12345 198.51.100.44 22 tcp\n"
            "1760000001.000000 C2 10.0.0.6 80 203.0.113.4 443 tcp\n",
            encoding="utf-8",
        )

        conn = ZeekConnector(log_dir=str(log_dir))
        events = conn.read_events(limit=10)

        assert len(events) == 2
        assert events[0].source == "zeek"
        # read_events devuelve más reciente primero (timestamp descendente)
        assert events[0].src_ip == "10.0.0.6"
        assert events[0].dst_ip == "203.0.113.4"
        assert events[0].dst_port == 443
        assert events[0].proto == "tcp"

        assert events[1].src_ip == "10.0.0.5"
        assert events[1].dst_ip == "198.51.100.44"
        assert events[1].dst_port == 22
        assert events[1].proto == "tcp"


def test_zeek_missing_dir_returns_empty():
    conn = ZeekConnector(log_dir="/nonexistent/zeek/logs/current")
    events = conn.read_events(limit=10)
    assert events == []


def test_siem_event_to_router_payload():
    evt = SIEMEvent(
        source="suricata",
        timestamp="2024-11-26T02:14:15Z",
        severity="CRITICA",
        message="ET SCAN Potential SSH Scan",
        src_ip="198.51.100.44",
        dst_ip="10.0.0.5",
        rule_id="1001",
        raw={"foo": "bar"},
    )
    payload = evt.to_router_payload()
    assert payload["source"] == "suricata"
    assert payload["severity"] == "CRITICA"
    assert payload["src_ip"] == "198.51.100.44"
    assert payload["raw"] == {"foo": "bar"}

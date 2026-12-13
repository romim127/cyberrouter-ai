"""Tests para el recolector SIEM y endpoints del gateway."""

from threading import Event

from fastapi.testclient import TestClient

from cyberrouter.collectors.siem_collector import SIEMCollector
from cyberrouter.connectors.siem import SIEMEvent, SuricataConnector
from cyberrouter.gateway import main


def test_collect_endpoint_returns_normalized_events(monkeypatch, tmp_path):
    """POST /v1/cyberrouter/collect poll-ea conectores y enruta."""
    # Injectar un conector con eventos mockeados (sin leer filesystem real)
    class FakeConnector:
        def __init__(self, events):
            self._events = events

        def read_events(self, limit=100, since=None):
            return self._events[:limit]

    fake_event = SIEMEvent(
        source="suricata",
        timestamp="2024-11-26T02:14:15Z",
        severity="CRITICA",
        message="ET SCAN Potential SSH Scan from 198.51.100.44",
        src_ip="198.51.100.44",
        dst_ip="10.0.0.5",
        dst_port=22,
        proto="TCP",
        rule_id="1001",
    )

    connectors = {"suricata": FakeConnector([fake_event])}
    path = tmp_path / "siem.sqlite3"
    collector = SIEMCollector(main.router, main.registry, connectors, store_path=path)
    monkeypatch.setattr(main, "collector", collector)
    with TestClient(main.app, base_url="http://localhost:8080", client=("127.0.0.1", 50000)) as client:
        response = client.post("/v1/cyberrouter/collect", json={"limit": 10})
        duplicate = client.post("/v1/cyberrouter/collect", json={"limit": 10})
        history = client.get("/v1/cyberrouter/events")

    restarted = SIEMCollector(main.router, main.registry, connectors, store_path=path)
    monkeypatch.setattr(main, "collector", restarted)
    with TestClient(main.app, base_url="http://localhost:8080", client=("127.0.0.1", 50000)) as client:
        assert client.get("/v1/cyberrouter/events").json() == history.json()
        assert client.post("/v1/cyberrouter/collect", json={}).json()["collected"] == 0

    assert response.status_code == 200
    data = response.json()
    assert data["collected"] == 1
    evt = data["events"][0]
    assert evt["source"] == "suricata"
    assert evt["src_ip"] == "198.51.100.44"
    assert evt["severity"] == "CRITICA"
    assert evt["primary_model"] is not None
    assert evt["technique_ids"] == []
    assert duplicate.json()["collected"] == 0
    snapshot = history.json()
    assert snapshot["total"] == 1
    assert snapshot["events"] == [{"id": 1, **evt}]
    assert snapshot["sources"][0]["event_count"] == 1
    assert snapshot["sources"][0]["error"] is None


def test_list_events_returns_history(monkeypatch, tmp_path):
    """GET /v1/cyberrouter/events lista eventos procesados."""
    collector = SIEMCollector(main.router, main.registry, {}, store_path=tmp_path / "siem.sqlite3")
    monkeypatch.setattr(main, "collector", collector)
    with TestClient(main.app, base_url="http://localhost:8080", client=("127.0.0.1", 50000)) as client:
        response = client.get("/v1/cyberrouter/events", params={"limit": 5})

    assert response.status_code == 200
    data = response.json()
    assert "events" in data
    assert "total" in data
    assert isinstance(data["events"], list)
    assert isinstance(data["total"], int)


def test_siem_blocks_remote_clients_and_cross_origin_pages():
    with TestClient(main.app, base_url="http://localhost:8080", client=("192.0.2.1", 50000)) as client:
        assert client.get("/v1/cyberrouter/events").status_code == 403
    with TestClient(main.app, base_url="http://localhost:8080", client=("127.0.0.1", 50000)) as client:
        response = client.post("/v1/cyberrouter/collect", json={}, headers={"Origin": "https://example.org"})
        assert response.status_code == 403


def test_siem_distinguishes_idle_source_from_failed_read(monkeypatch, tmp_path):
    log = tmp_path / "eve.json"
    log.touch()
    connector = SuricataConnector(str(log), strict=True)
    collector = SIEMCollector(
        main.router, main.registry, {"suricata": connector}, store_path=tmp_path / "siem.sqlite3",
    )
    monkeypatch.setattr(main, "collector", collector)

    with TestClient(main.app, base_url="http://localhost:8080", client=("127.0.0.1", 50000)) as client:
        assert client.post("/v1/cyberrouter/collect", json={}).status_code == 200
        idle = client.get("/v1/cyberrouter/events").json()["sources"][0]
        log.unlink()
        assert client.post("/v1/cyberrouter/collect", json={}).status_code == 200
        failed = client.get("/v1/cyberrouter/events").json()["sources"][0]

    assert idle["event_count"] == 0 and idle["error"] is None
    assert failed["event_count"] is None and failed["error"] == "FileNotFoundError"
    assert failed["last_success_at"] == idle["last_success_at"]


def test_poll_runs_at_startup_when_enabled(monkeypatch, tmp_path):
    polled = Event()

    class Connector:
        def read_events(self, limit=100):
            polled.set()
            return []

    collector = SIEMCollector(main.router, main.registry, {"suricata": Connector()}, store_path=tmp_path / "siem.sqlite3")
    monkeypatch.setattr(main, "collector", collector)
    monkeypatch.setenv("CYBERROUTER_SIEM_POLL_SECONDS", "5")
    monkeypatch.setenv("CYBERROUTER_SIEM_SOURCES", "suricata")
    with TestClient(main.app):
        assert polled.wait(timeout=2)

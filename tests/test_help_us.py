import json
from time import perf_counter

from fastapi.testclient import TestClient

from cyberrouter.collectors.siem_collector import SIEMCollector
from cyberrouter.connectors.siem import SuricataConnector
from cyberrouter.gateway import host_status, main


def test_senior_delegates_only_supported_local_readers(monkeypatch):
    class Host:
        async def run(self, readers):
            return {"observations": [{"agent": name} for name in readers]}

    monkeypatch.setattr(main, "host_status", Host())
    monkeypatch.setenv("CYBERROUTER_KEY", "test-gateway")
    monkeypatch.setenv("NVIDIA_API_KEY", "test")
    planned = []

    async def plan(_model, messages, _temperature, _max_tokens, _key):
        planned.append(messages[-1]["content"])
        readers = ["network", "events"] if len(planned) == 1 else ["shell"]
        return {"choices": [{"message": {"content": json.dumps({"readers": readers})}}]}

    monkeypatch.setattr(main, "call_upstream_model", plan)
    with TestClient(main.app, base_url="http://127.0.0.1:8080", client=("127.0.0.1", 50000)) as client:
        path = "/v1/cyberrouter/help-us/task"
        local = client.post(path, json={"question": "puertos"})
        assert local.json()["observations"] == [{"agent": "network"}]
        body = {"question": "Revisá las escuchas y el Journal local", "model": next(iter(main.help_us_models()))}
        assert client.post(path, json=body).status_code == 422
        assert planned == []
        assert client.post(path, json={**body, "consent": True}).status_code == 401
        assert planned == []
        client.headers["Authorization"] = "Bearer test-gateway"
        result = client.post(path, json={**body, "consent": True})
        assert result.json()["observations"] == [{"agent": "network"}, {"agent": "events"}]
        assert result.json()["planner"]["name"] == "Help Us Senior"
        assert planned == [body["question"]]
        assert client.post(path, json={**body, "consent": True}).status_code == 502
        assert client.post(path, json={"question": "activar firewall"}).status_code == 422


def test_host_status_preserves_observation_time_when_a_reader_fails(monkeypatch):
    monkeypatch.setattr(main, "host_status", host_status.HostStatus())
    monkeypatch.setattr(host_status, "read_system", lambda: {"os": "test"})
    monkeypatch.setattr(host_status, "read_recent_events", lambda: {"events": []})
    monkeypatch.setattr(host_status, "read_listeners", lambda: {
        "listeners": [{"port": 443}], "internet_exposure": "unverified",
    })
    path = "/v1/cyberrouter/help-us/host-status"
    with TestClient(main.app, base_url="http://127.0.0.1:8080", client=("127.0.0.1", 50000)) as client:
        before = {row["agent"]: row for row in client.post(path).json()["observations"]}

        def unavailable():
            raise OSError("test")

        monkeypatch.setattr(host_status, "read_listeners", unavailable)
        after = {row["agent"]: row for row in client.post(path).json()["observations"]}
        assert client.post(path, headers={"Origin": "https://example.org"}).status_code == 403

    assert before["network"]["state"] == "current"
    assert after["network"]["state"] == "stale"
    assert after["network"]["observed_at"] == before["network"]["observed_at"]
    assert after["network"]["data"]["internet_exposure"] == "unverified"
    assert after["system"]["state"] == "current"


def test_help_us_incident_feedback_and_explicit_analysis(monkeypatch, tmp_path):
    log = tmp_path / "eve.json"
    store = tmp_path / "siem.sqlite3"
    connectors = {"suricata": SuricataConnector(str(log), strict=True)}
    collector = SIEMCollector(main.router, main.registry, connectors, store_path=store)
    monkeypatch.setattr(main, "collector", collector)
    monkeypatch.setenv("CYBERROUTER_KEY", "test-gateway")
    monkeypatch.setenv("NVIDIA_API_KEY", "test-placeholder")
    sent = []

    async def nvidia(model, messages, temperature, max_tokens, key):
        sent.append((model.nim_id, messages[-1]["content"], key))
        return {"choices": [{"message": {"content": "Confirmar con el operador."}}]}

    monkeypatch.setattr(main, "call_upstream_model", nvidia)
    board = "/v1/cyberrouter/help-us"
    collect = "/v1/cyberrouter/collect"
    options = {"base_url": "http://127.0.0.1:8080", "client": ("127.0.0.1", 50000)}

    def append(timestamp):
        with log.open("a", encoding="utf-8") as file:
            file.write(json.dumps({
                "timestamp": timestamp, "event_type": "alert",
                "alert": {"severity": 1, "signature_id": 7, "signature": "Synthetic event"},
            }) + "\n")

    with TestClient(main.app, **options) as client:
        started = perf_counter()
        append("2026-12-03T12:00:00Z")
        assert client.post(collect, json={}).json()["collected"] == 1
        response = client.get(board).json()
        first = response["incidents"][0]
        print(f"Help Us local fixture write to incident API: {(perf_counter() - started) * 1000:.1f} ms")
        assert first["decision"] is None
        assert sent == []
        assert client.post(f"{board}/{first['id']}/decision", json={
            "status": "esperado", "note": "Mantenimiento programado",
        }).status_code == 200

    restarted = SIEMCollector(main.router, main.registry, connectors, store_path=store)
    monkeypatch.setattr(main, "collector", restarted)
    with TestClient(main.app, **options) as client:
        append("2026-12-03T12:01:00Z")
        assert client.post(collect, json={}).json()["collected"] == 1
        response = client.get(board).json()
        second, previous = response["incidents"]
        assert previous["decision"]["status"] == "esperado"
        path = f"{board}/{second['id']}"
        assert client.get(path + "/precedents").json() == [{
            "id": first["id"], "status": "esperado", "note": "Mantenimiento programado",
        }]
        model = response["models"][0]
        payload = {"model": model, "agent": "triaje", "evidence": "Extracto elegido"}
        assert client.post(path + "/analysis", json={**payload, "consent": False}).status_code == 422
        assert client.post(path + "/analysis", json={
            **payload, "model": "zysec/securityllm", "consent": True,
        }).status_code == 400
        assert client.get(board, headers={"Origin": "https://example.org"}).status_code == 403
        assert sent == []
        assert client.post(path + "/analysis", json={**payload, "consent": True}).status_code == 401
        assert sent == []
        client.headers["Authorization"] = "Bearer test-gateway"
        result = client.post(path + "/analysis", json={**payload, "consent": True})
        assert result.status_code == 200
        assert result.json()["model"] == model
        assert sent == [(model, "Extracto elegido", "test-placeholder")]


def test_incident_check_requires_approval_and_persists_locally(monkeypatch, tmp_path):
    db_path = tmp_path / "siem.sqlite3"
    collector = SIEMCollector(main.router, main.registry, {}, store_path=db_path)
    monkeypatch.setattr(main, "collector", collector)
    collector.store.save(b"alert", {"severity": "ALERTA"})
    collector.store.save(b"low", {"severity": "BAJA"})
    calls = []
    report = {
        "task_id": "test-check", "scope": "local", "host": "gateway",
        "completed_at": "2026-12-04T12:00:00Z",
        "observations": [{"agent": "network", "state": "current", "data": {"listeners": []}}],
    }

    async def read(readers):
        calls.append(readers)
        if readers == main.READERS:
            return {**report, "task_id": "test-playbook", "observations": [
                {"agent": reader, "state": "current", "data": {}} for reader in readers
            ]}
        return report

    monkeypatch.setattr(main.host_status, "run", read)
    options = {"base_url": "http://127.0.0.1:8080", "client": ("127.0.0.1", 50000)}
    root = "/v1/cyberrouter/help-us"
    path = f"{root}/1/checks"
    body = {"reader": "network", "approved": True}

    with TestClient(main.app, **options) as client:
        assert client.get(path).json() == []
        assert client.post(path, json={"reader": "network"}).status_code == 422
        assert client.post(path, json={**body, "reader": "shell"}).status_code == 422
        assert client.post(f"{root}/2/checks", json=body).status_code == 404
        assert client.post(path, json=body, headers={"Origin": "https://example.org"}).status_code == 403
        assert calls == []
        assert client.post(path, json=body).json() == [report]
        assert calls == [("network",)]

    restarted = SIEMCollector(main.router, main.registry, {}, store_path=db_path)
    monkeypatch.setattr(main, "collector", restarted)
    with TestClient(main.app, **options) as client:
        assert client.get(path).json() == [report]
        assert calls == [("network",)]
        response = client.post(path, json={**body, "reader": "local_investigation"})
        assert response.status_code == 200
        playbook, single = response.json()
        assert single == report
        assert [item["agent"] for item in playbook["observations"]] == list(main.READERS)
        assert client.get(path).json() == [playbook, report]
        assert calls == [("network",), main.READERS]

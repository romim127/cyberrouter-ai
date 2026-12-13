import json
from subprocess import CompletedProcess

from fastapi.testclient import TestClient

from cyberrouter.gateway import journal, main


def test_journal_uses_recent_systemd_events(monkeypatch):
    monkeypatch.setattr(journal.sys, "platform", "linux")
    event = {
        "__CURSOR": "event-1",
        "__REALTIME_TIMESTAMP": "1760000000000000",
        "_SYSTEMD_UNIT": "example.service",
        "PRIORITY": "4",
        "MESSAGE": "Example warning",
    }

    def run(command, **kwargs):
        assert command[0] == "journalctl"
        assert "--since=today" in command
        assert "--lines=100" in command
        assert kwargs["timeout"] == 10
        return CompletedProcess(command, 0, stdout=json.dumps(event))

    monkeypatch.setattr(journal.subprocess, "run", run)
    with TestClient(main.app, base_url="http://localhost:8080", client=("127.0.0.1", 12345)) as client:
        response = client.get("/v1/cyberrouter/journal", headers={"Origin": "http://localhost:1420"})

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["entries"][0]["message"] == "Example warning"


def test_journal_rejects_remote_requests(monkeypatch):
    def unexpected_read():
        raise AssertionError("The request must be rejected before reading the journal")

    monkeypatch.setattr(journal, "read_journal", unexpected_read)
    path = "/v1/cyberrouter/journal"
    with TestClient(main.app, base_url="http://localhost:8080", client=("192.0.2.1", 12345)) as client:
        assert client.get(path).status_code == 403
    with TestClient(main.app, base_url="http://localhost:8080", client=("127.0.0.1", 12345)) as client:
        assert client.get(path, headers={"Origin": "https://example.org"}).status_code == 403
        assert client.get(path, headers={"Host": "example.org"}).status_code == 403

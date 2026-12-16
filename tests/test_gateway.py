import json

import httpx
import pytest
from fastapi.testclient import TestClient

from cyberrouter.core.config import TRIAGE_ESCALATION_MODEL_ID, TRIAGE_MODEL_ID
from cyberrouter.gateway import main


@pytest.mark.parametrize("stream", [False, True])
def test_gateway_chat_routes_single_upstream_request(monkeypatch, stream):
    monkeypatch.setenv("CYBERROUTER_PRIMARY_MODEL", "nvidia/test-model")
    monkeypatch.setenv("CYBERROUTER_KEY", "gateway-test")
    monkeypatch.setenv("NVIDIA_API_KEY", "test-key")
    calls = []
    events = 'data: {"choices":[{"delta":{"content":"OK"}}]}\n\ndata: [DONE]\n\n'

    def upstream(request):
        calls.append(json.loads(request.content))
        assert request.headers["authorization"] == "Bearer test-key"
        if stream:
            return httpx.Response(200, text=events, headers={"Content-Type": "text/event-stream"})
        return httpx.Response(200, json={"model": "test", "choices": [{"message": {"content": "OK"}}]})

    transport = httpx.MockTransport(upstream)
    monkeypatch.setattr(main, "HTTP_CLIENT", httpx.AsyncClient(transport=transport))
    with TestClient(main.app) as client:
        response = client.post(
            "/v1/chat/completions",
            headers={"Authorization": "Bearer gateway-test"},
            json={
                "model": "cyberrouter",
                "messages": [{"role": "user", "content": "hola"}],
                "temperature": 0,
                "stream": stream,
            },
        )

    assert response.status_code == 200
    assert len(calls) == 1
    assert calls[0]["model"] == "nvidia/test-model"
    assert calls[0]["stream"] is stream
    assert calls[0]["temperature"] == 0
    if stream:
        assert response.text == events
    else:
        assert response.json()["choices"][0]["message"]["content"] == "OK"


def test_gateway_advisor_and_catalog_use_same_model_ids():
    with TestClient(main.app) as client:
        catalog = client.get("/v1/models")
        recommendation = client.post("/v1/cyberrouter/recommend", json={"task": "logs SSH"})

    assert catalog.status_code == recommendation.status_code == 200
    models = {model["id"]: model for model in catalog.json()["data"]}
    zysec = models["zysec/securityllm"]
    assert zysec["tier"] == "complex"
    assert zysec["catalog_only"] is True
    for key in ("primary_model", "escalation_model"):
        model = recommendation.json()[key]
        assert models[model["nim_id"]]["name"] == model["name"]
        assert not models[model["nim_id"]]["catalog_only"]


@pytest.mark.parametrize(("alert", "expected_models"), [
    ("Wazuh INFO: successful backup", [TRIAGE_MODEL_ID]),
    ("Wazuh CRITICAL: unexpected change to an integrity-monitored file",
     [TRIAGE_MODEL_ID, TRIAGE_ESCALATION_MODEL_ID]),
])
def test_gateway_nemotron_cascade_for_synthetic_alerts(monkeypatch, alert, expected_models):
    monkeypatch.delenv("CYBERROUTER_PRIMARY_MODEL", raising=False)
    monkeypatch.setenv("CYBERROUTER_KEY", "gateway-test")
    monkeypatch.setenv("NVIDIA_API_KEY", "test-key")
    calls = []

    def upstream(request):
        model = json.loads(request.content)["model"]
        calls.append(model)
        return httpx.Response(200, json={
            "model": model, "choices": [{"message": {"content": "Revisión SOC"}}],
        })

    transport = httpx.MockTransport(upstream)
    monkeypatch.setattr(main, "HTTP_CLIENT", httpx.AsyncClient(transport=transport))
    with TestClient(main.app) as client:
        response = client.post(
            "/v1/chat/completions",
            headers={"Authorization": "Bearer gateway-test"},
            json={"model": "cyberrouter", "messages": [{"role": "user", "content": alert}]},
        )

    assert response.status_code == 200
    assert calls == expected_models
    assert response.json()["model"] == expected_models[-1]


def test_gateway_rejects_untrusted_requests_before_inference(monkeypatch):
    monkeypatch.setenv("CYBERROUTER_KEY", "gateway-test")
    monkeypatch.setenv("NVIDIA_API_KEY", "provider-test")

    def unexpected_upstream(_request):
        pytest.fail("Rejected requests must not reach NVIDIA")

    monkeypatch.setattr(main, "HTTP_CLIENT", httpx.AsyncClient(
        transport=httpx.MockTransport(unexpected_upstream),
    ))
    with TestClient(main.app, base_url="http://127.0.0.1:8080", client=("127.0.0.1", 50000)) as client:
        path = "/v1/chat/completions"
        body = {"model": "cyberrouter", "messages": [{"role": "user", "content": "ping"}]}
        assert client.post(path, json=body).status_code == 401
        assert client.post(path, json=body, headers={"Authorization": "Bearer provider-test"}).status_code == 401
        assert client.post(path, json=body, headers={
            "Origin": "https://example.org", "Authorization": "Bearer gateway-test",
        }).status_code == 403
        preflight = {"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization"}
        assert client.options(path, headers={**preflight, "Origin": "https://example.org"}).status_code == 400
        allowed = client.options(path, headers={**preflight, "Origin": "http://localhost:1420"})
        assert allowed.headers["access-control-allow-origin"] == "http://localhost:1420"


def test_browser_session_is_bound_to_local_gateway(monkeypatch):
    monkeypatch.delenv("CYBERROUTER_KEY", raising=False)
    monkeypatch.setenv("NVIDIA_API_KEY", "provider-test")
    called = []

    def upstream(request):
        called.append(request.headers["authorization"])
        return httpx.Response(200, json={"choices": [{"message": {"content": "OK"}}]})

    monkeypatch.setattr(main, "HTTP_CLIENT", httpx.AsyncClient(transport=httpx.MockTransport(upstream)))
    local = {"base_url": "http://127.0.0.1:8080", "client": ("127.0.0.1", 50000)}
    session_path = "/v1/cyberrouter/session"
    session_headers = {"X-CyberRouter-Local": "1", "Origin": local["base_url"]}
    payload = {"model": "cyberrouter", "messages": [{"role": "user", "content": "ping"}]}
    with TestClient(main.app, **local) as client:
        assert client.post(session_path).status_code == 403
        assert client.post(session_path, headers={**session_headers, "Origin": "https://example.org"}).status_code == 403
        session = client.post(session_path, headers=session_headers)
        assert session.status_code == 200
        assert session.headers["cache-control"] == "no-store"
        headers = {"Authorization": f"Bearer {session.json()['token']}"}
        assert client.post("/v1/chat/completions", json=payload, headers=headers).status_code == 200

    with TestClient(main.app, base_url=local["base_url"], client=("192.0.2.8", 50000)) as client:
        assert client.post(session_path, headers={"X-CyberRouter-Local": "1"}).status_code == 403
        assert client.post("/v1/chat/completions", json=payload, headers=headers).status_code == 401

    assert called == ["Bearer provider-test"]

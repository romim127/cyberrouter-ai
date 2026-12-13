import json

import httpx
import pytest
from fastapi.testclient import TestClient

from cyberrouter.core.config import TRIAGE_ESCALATION_MODEL_ID, TRIAGE_MODEL_ID
from cyberrouter.gateway import main


@pytest.mark.parametrize("stream", [False, True])
def test_gateway_chat_routes_single_upstream_request(monkeypatch, stream):
    monkeypatch.setenv("CYBERROUTER_PRIMARY_MODEL", "nvidia/test-model")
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
            headers={"Authorization": "Bearer test-key"},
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
            headers={"Authorization": "Bearer test-key"},
            json={"model": "cyberrouter", "messages": [{"role": "user", "content": alert}]},
        )

    assert response.status_code == 200
    assert calls == expected_models
    assert response.json()["model"] == expected_models[-1]

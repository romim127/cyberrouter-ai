"""Tests unitarios para CyberRouter AI."""
import json
from pathlib import Path

import pytest

from cyberrouter.core.types import (
    CyberModel,
    EscalationPolicy,
    KnowledgeDocument,
    RecommendationResult,
    RouteDecision,
)
from cyberrouter.core.registry import ModelRegistry
from cyberrouter.core.config import get_config
from cyberrouter.router.router_engine import CascadeRouter


def test_cybermodel_can_be_serialized():
    model = CyberModel(
        id="llama-3.2-3b",
        nim_id="meta/llama-3.2-3b-instruct",
        name="Llama 3.2 3B Instruct",
        params="3B",
        tier="ultra-light",
        tier_label="Ultra-Liviano (3B - 8B)",
        soc_role="Filtro L1",
        vram_local="4 GB",
        nim_mode="NVIDIA NIM Cloud",
        latency_ms=45.0,
        context_window="128K",
        description="Test model",
    )
    data = model.model_dump()
    assert data["id"] == "llama-3.2-3b"


def test_registry_returns_model():
    registry = ModelRegistry()
    m = registry.get("llama-3.3-70b")
    assert m.id == "llama-3.3-70b"
    assert m.params == "70B"


def test_registry_recommend_for_triage():
    registry = ModelRegistry()
    candidates = registry.recommend(
        task_type="log_triage",
        required_capabilities=["triages_logs"],
        tier="ultra-light",
    )
    assert len(candidates) > 0
    assert candidates[0].tier == "ultra-light"


def test_cascade_router_decisions():
    config = get_config()
    router = CascadeRouter(config)
    decision = router.decide_route(
        task_type="log_triage",
        user_query="18 intentos fallidos SSH para root desde 198.51.100.44 en 10s",
    )
    assert decision.primary_model.tier == "ultra-light"
    assert decision.should_escalate is True  # contiene palabras clave críticas


def test_route_decision_has_required_fields():
    model = ModelRegistry().get("llama-3.1-8b")
    decision = RouteDecision(
        task_type="log_triage",
        primary_model=model,
    )
    assert decision.task_type == "log_triage"
    assert decision.primary_model.id == "llama-3.1-8b"
    assert decision.should_escalate is False
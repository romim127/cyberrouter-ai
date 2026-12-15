"""Core domain types for CyberRouter AI."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

ModelTier = Literal["ultra-light", "intermediate", "complex"]


class CyberModel(BaseModel):
    id: str
    nim_id: str
    name: str
    params: str
    tier: ModelTier
    tier_label: str
    soc_role: str
    vram_local: str
    nim_mode: str
    latency_ms: float
    context_window: str
    description: str
    ideal_for: list[str] = Field(default_factory=list)
    capabilities: list[str] = Field(default_factory=list)
    catalog_only: bool = Field(default=False, exclude=True)

    @property
    def is_local_friendly(self) -> bool:
        return self.nim_mode == "NVIDIA NIM Local"


class EscalationPolicy(BaseModel):
    task_type: str
    primary_model_id: str
    escalation_model_id: str | None = None
    escalation_threshold: str = "CRITICA"
    auto_generate_playbook: bool = True


class RecommendationResult(BaseModel):
    title: str
    primary_model: CyberModel
    escalation_model: CyberModel
    architecture_pattern: str
    reasoning: list[str] = Field(default_factory=list)
    estimated_cost_savings: str = ""
    suggested_script_key: str = "monitor_ssh"


class TerminalLine(BaseModel):
    id: str
    type: Literal["cmd", "info", "success", "warn", "alert", "ai"]
    timestamp: str
    text: str


class RouteDecision(BaseModel):
    task_type: str
    primary_model: CyberModel
    escalation_model: CyberModel | None = None
    should_escalate: bool = False
    severity: str | None = None
    technique_ids: list[str] = Field(default_factory=list)
    kill_chain_phase: str | None = None


class ChatCompletionResponse(BaseModel):
    """OpenAI-compatible response shape returned by the gateway."""

    id: str = "chatcmpl-cyberrouter"
    object: str = "chat.completion"
    model: str = "cyberrouter-router"
    choices: list[dict[str, Any]] = Field(default_factory=list)
    usage: dict[str, Any] = Field(default_factory=dict)


class KnowledgeDocument(BaseModel):
    """A piece of security knowledge pulled from MITRE / NVD / STIX feeds."""

    source: str
    source_id: str
    technique_id: str | None = None
    cve_id: str | None = None
    title: str
    description: str
    kill_chain_phase: str | None = None
    tactics: list[str] = Field(default_factory=list)
    techniques: list[str] = Field(default_factory=list)
    severity: str | None = None
    tags: list[str] = Field(default_factory=list)
    payload: dict[str, Any] = Field(default_factory=dict)

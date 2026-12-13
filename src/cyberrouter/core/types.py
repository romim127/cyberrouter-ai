"""Core domain types for CyberRouter AI."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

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
    ideal_for: List[str] = Field(default_factory=list)
    capabilities: List[str] = Field(default_factory=list)
    catalog_only: bool = Field(default=False, exclude=True)

    @property
    def is_local_friendly(self) -> bool:
        return self.nim_mode == "NVIDIA NIM Local"


class EscalationPolicy(BaseModel):
    task_type: str
    primary_model_id: str
    escalation_model_id: Optional[str] = None
    escalation_threshold: str = "CRITICA"
    auto_generate_playbook: bool = True


class RecommendationResult(BaseModel):
    title: str
    primary_model: CyberModel
    escalation_model: CyberModel
    architecture_pattern: str
    reasoning: List[str] = Field(default_factory=list)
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
    escalation_model: Optional[CyberModel] = None
    should_escalate: bool = False
    severity: Optional[str] = None
    technique_ids: List[str] = Field(default_factory=list)
    kill_chain_phase: Optional[str] = None


class ChatCompletionResponse(BaseModel):
    """OpenAI-compatible response shape returned by the gateway."""

    id: str = "chatcmpl-cyberrouter"
    object: str = "chat.completion"
    model: str = "cyberrouter-router"
    choices: List[Dict[str, Any]] = Field(default_factory=list)
    usage: Dict[str, Any] = Field(default_factory=dict)


class KnowledgeDocument(BaseModel):
    """A piece of security knowledge pulled from MITRE / NVD / STIX feeds."""

    source: str
    source_id: str
    technique_id: Optional[str] = None
    cve_id: Optional[str] = None
    title: str
    description: str
    kill_chain_phase: Optional[str] = None
    tactics: List[str] = Field(default_factory=list)
    techniques: List[str] = Field(default_factory=list)
    severity: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    payload: Dict[str, Any] = Field(default_factory=dict)

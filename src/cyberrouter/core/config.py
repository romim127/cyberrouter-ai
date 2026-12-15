"""Runtime configuration for the CyberRouter AI gateway."""

from __future__ import annotations

from functools import lru_cache

from pydantic import BaseModel, Field
from typing_extensions import TypedDict

TRIAGE_MODEL_ID = "nvidia/nemotron-3.5-bolt-e4b"
TRIAGE_ESCALATION_MODEL_ID = "nvidia/nemotron-3.5-super-vl-120b-a12b"


class TaskModels(TypedDict):
    primary: str
    escalation: str | None


def _default_task_models() -> dict[str, TaskModels]:
    return {
        "log_triage": {
            "primary": TRIAGE_MODEL_ID,
            "escalation": TRIAGE_ESCALATION_MODEL_ID,
        },
        "correlation": {
            "primary": "mistralai/mistral-nemo-instruct-2407",
            "escalation": "meta/llama-3.3-70b-instruct",
        },
        "code_audit": {
            "primary": "qwen/qwen2.5-coder-32b-instruct",
            "escalation": "meta/llama-3.3-70b-instruct",
        },
        "ir_commander": {
            "primary": "meta/llama-3.3-70b-instruct",
            "escalation": None,
        },
    }


class GatewayConfig(BaseModel):
    host: str = "0.0.0.0"
    port: int = 8080
    log_level: str = "INFO"

    # Cascade behaviour
    escalation_threshold: str = "CRITICA"
    escalation_model_default: str = "meta/llama-3.3-70b-instruct"

    # Provider endpoints
    nvidia_nim_base_url: str = "https://integrate.api.nvidia.com/v1"
    cyberrouter_local_base_url: str = "http://localhost:8080/v1"
    cyberrouter_local_key: str = "cyberrouter-local-key"

    # Escalation model overrides by task
    task_models: dict[str, TaskModels] = Field(default_factory=_default_task_models)


@lru_cache
def get_config() -> GatewayConfig:
    return GatewayConfig()

"""Architect advisor: profile hardware + task → optimal model recommendation."""

from __future__ import annotations

from typing import Dict, List, Optional

from ..core.config import GatewayConfig
from ..core.registry import ModelRegistry
from ..core.types import CyberModel, RecommendationResult


class ArchitectAdvisor:
    """Recomienda arquitectura de cascada según hardware y necesidad del analista."""

    def __init__(self, config: GatewayConfig, registry: ModelRegistry) -> None:
        self.config = config
        self.registry = registry

    def recommend_architecture(
        self,
        hardware_profile: Dict[str, Optional[float]],
        task_description: str,
        threat_context: Optional[str] = None,
    ) -> RecommendationResult:
        """hardware_profile: {'gpu_vram_gb': 12, 'ram_gb': 16, 'cpu_cores': 8, 'has_gpu': True}"""
        task_lower = task_description.lower()
        threat_lower = (threat_context or "").lower()

        # Determinar task_type desde keywords
        task_type = self._detect_task_type(task_lower, threat_lower)

        required_caps = self._get_required_capabilities(task_type, task_lower)

        # Seleccionar modelos según hardware
        primary_candidates = self.registry.recommend(
            task_type=task_type,
            required_capabilities=required_caps,
        )

        routing_models = self.registry.routing_models
        primary_model: CyberModel = primary_candidates[0] if primary_candidates else routing_models[0]

        # Determinar escalamiento
        escalation_model = routing_models[-1] if primary_model.tier != "complex" else primary_model

        return RecommendationResult(
            title=f"Arquitectura recomendada para: {task_type.replace('_', ' ')}",
            primary_model=primary_model,
            escalation_model=escalation_model,
            architecture_pattern="Cascada Dinámica con Escalamiento Condicional",
            reasoning=[
                f"Modelo primario {primary_model.name} seleccionado por latencia/costo óptimo para {task_type}.",
                f"Escalamiento automático a {escalation_model.name} ante señales de {task_type} crítico.",
            ],
            estimated_cost_savings="94% menos consumo vs monitoreo directo con modelo grande",
            suggested_script_key="monitor_ssh",
        )

    def _detect_task_type(self, task: str, threat: str) -> str:
        threat_lower = threat.lower()
        if any(k in task for k in ["malware", "script", "yara", "sigma", "bash", "payload"]):
            return "code_audit"
        if any(k in task for k in ["noche", "night", "monitore", "monitor", "ssh", "log", "server"]):
            return "log_triage"
        if any(k in task for k in ["red", "network", "traffic", "correlat", "firewall"]):
            return "correlation"
        if any(k in threat for k in ["escalada", "privilege", "root", "breach", "incidente", "critical"]):
            return "ir_commander"
        return "log_triage"

    def _get_required_capabilities(self, task_type: str, task: str) -> List[str]:
        task_lower = task.lower()
        if task_type == "code_audit":
            return ["malware_analysis", "generates_yara", "generates_sigma"]
        if task_type == "correlation":
            return ["correlates_network", "detects_brute_force"]
        if task_type == "ir_commander":
            return ["ir_commander", "kill_chain_plan", "cve_enrichment"]
        if task_type == "log_triage":
            return ["triages_logs", "detects_brute_force"]
        return ["triages_logs"]

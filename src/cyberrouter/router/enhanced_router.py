"""Enhanced cascade router: integrates knowledge base, MITRE mapping and alert dispatch."""

from __future__ import annotations

import asyncio
from typing import Dict, List, Optional

from ..core.config import GatewayConfig
from ..core.registry import ModelRegistry
from ..core.types import (
    CyberModel,
    EscalationPolicy,
    KnowledgeDocument,
    RouteDecision,
)
from ..knowledge.base_knowledge import BaseKnowledge
from ..security.alerts import AlertDispatcher


class EnhancedCascadeRouter:
    """Router en cascada con integración de conocimiento y alertas.

    Extiende CascadeRouter base con:
    - Enriquecimiento MITRE ATT&CK automático
    - Detección de técnicas en queries
    - Dispatch de alertas por Telegram/Slack/Webhook
    """

    def __init__(self, config: GatewayConfig) -> None:
        self.config = config
        self.registry = ModelRegistry.from_config(config)
        self.knowledge = BaseKnowledge()
        self.alerts = AlertDispatcher()

    async def decide_route(
        self,
        task_type: str,
        user_query: str,
        known_techniques: Optional[List[str]] = None,
        severity: Optional[str] = None,
        auto_alert: bool = False,
        alert_ip: Optional[str] = None,
    ) -> RouteDecision:
        """Decide ruta y, si se solicita, dispara alertas en paralelo."""
        # 1. Obtener política por task_type
        policy = self._get_policy(task_type)
        if not policy:
            primary = self._default_for(task_type)
            return RouteDecision(
                task_type=task_type,
                primary_model=primary,
                should_escalate=False,
                severity=severity,
            )

        primary_model = self.registry.get(policy.primary_model_id)

        # 2. Enriquecer con conocimiento MITRE
        enriched_techniques = list(known_techniques or [])
        for tech_id in list(self.knowledge._techniques.keys()):
            if tech_id.lower() in user_query.lower():
                enriched_techniques.append(tech_id)

        # 3. Heurística de escalamiento
        requires_escalation = self._fast_escalation_heuristic(
            user_query,
            policy.escalation_threshold,
            severity,
            enriched_techniques,
        )

        escalation_model: Optional[CyberModel] = None
        if requires_escalation and policy.escalation_model_id:
            escalation_model = self.registry.get(policy.escalation_model_id)

        # 4. Si es crítico, disparar alerta async (no bloqueante)
        if auto_alert and (requires_escalation or (severity and severity.upper() in ("CRITICA", "CRITICAL"))):
            asyncio.create_task(
                self.alerts.broadcast(
                    severity=severity or "CRITICA",
                    summary=user_query[:500],
                    ip=alert_ip,
                )
            )

        return RouteDecision(
            task_type=task_type,
            primary_model=primary_model,
            escalation_model=escalation_model,
            should_escalate=requires_escalation,
            severity=severity,
            technique_ids=enriched_techniques,
        )

    # ── Helpers privados ──────────────────────────────────────────

    def _get_policy(self, task_type: str) -> Optional[EscalationPolicy]:
        policies: Dict[str, EscalationPolicy] = {
            "log_triage": EscalationPolicy(
                task_type="log_triage",
                primary_model_id=self.config.task_models["log_triage"]["primary"],
                escalation_model_id=self.config.task_models["log_triage"]["escalation"],
                escalation_threshold="CRITICA",
                auto_generate_playbook=True,
            ),
            "correlation": EscalationPolicy(
                task_type="correlation",
                primary_model_id="mistralai/mistral-nemo-instruct-2407",
                escalation_model_id="meta/llama-3.3-70b-instruct",
                escalation_threshold="ALERTA",
                auto_generate_playbook=True,
            ),
            "code_audit": EscalationPolicy(
                task_type="code_audit",
                primary_model_id="qwen/qwen2.5-coder-32b-instruct",
                escalation_model_id="meta/llama-3.3-70b-instruct",
                escalation_threshold="ALERTA",
                auto_generate_playbook=True,
            ),
            "ir_commander": EscalationPolicy(
                task_type="ir_commander",
                primary_model_id="meta/llama-3.3-70b-instruct",
                escalation_model_id=None,
                escalation_threshold="CRITICA",
                auto_generate_playbook=True,
            ),
        }
        return policies.get(task_type)

    def _default_for(self, task_type: str) -> CyberModel:
        """Modelo por defecto si no hay política."""
        candidates = self.registry.recommend(
            task_type=task_type,
            required_capabilities=["triages_logs"],
            tier="ultra-light",
        )
        return candidates[0] if candidates else self.registry.routing_models[0]

    @staticmethod
    def _fast_escalation_heuristic(
        query: str,
        threshold: str,
        severity: Optional[str],
        known_techniques: List[str],
    ) -> bool:
        triggers = {
            "escalation": [
                "escalada",
                "privilege escalation",
                "root access",
                "sudo",
                "modify.*system",
                "movimiento lateral",
                "lateral",
                "persistence",
            ],
            "kill_chain": [
                "reconnaissance",
                "weaponization",
                "delivery",
                "exploitation",
                "installation",
                "command",
                "actions on objectives",
            ],
            "critical_phrases": [
                "critico",
                "critical",
                "urgent",
                "incidente",
                "breach",
                "comprometido",
            ],
        }

        query_lower = query.lower()

        if severity and severity.upper() in ("CRITICA", "CRITICAL", "ALERTA", "HIGH"):
            return True

        for phrase in triggers["critical_phrases"]:
            if phrase in query_lower:
                return True

        if any(tech.lower() in query_lower for tech in known_techniques):
            return True

        for category, words in triggers.items():
            for word in words:
                if word in query_lower:
                    if category in ("escalation", "kill_chain"):
                        return True

        return False

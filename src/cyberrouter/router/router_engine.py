"""Core router engine: cascade logic, policy evaluation and decision making."""

from __future__ import annotations

from typing import Dict, List, Optional

from ..core.config import GatewayConfig
from ..core.registry import ModelRegistry
from ..core.types import (
    CyberModel,
    EscalationPolicy,
    RecommendationResult,
    RouteDecision,
    KnowledgeDocument,
)


class CascadeRouter:
    """Router en cascada: filtro rápido → escalamiento condicional profundo.

    La lógica es:
    1. Ejecutar modelo primario (lightweight, streaming).
    2. Evaluar si la respuesta requiere escalamiento usando `policy`.
    3. Si aplica, re-enviar al modelo complejo con el contexto truncado.
    """

    def __init__(self, config: GatewayConfig) -> None:
        self.config = config
        self.registry = ModelRegistry.from_config(config)

    def decide_route(
        self,
        task_type: str,
        user_query: str,
        known_techniques: Optional[List[str]] = None,
        severity: Optional[str] = None,
    ) -> RouteDecision:
        """Decide qué modelo(s) invocar para este request."""
        # 1. Obtener política por task_type
        policy = self._get_policy(task_type)
        if not policy:
            # Default a ultra-light triage
            primary = self.registry.recommend(
                task_type="log_triage",
                required_capabilities=["triages_logs"],
                tier="ultra-light",
            )[0]
            return RouteDecision(
                task_type=task_type,
                primary_model=primary,
                should_escalate=False,
                severity=severity,
            )

        primary_model = self.registry.get(policy.primary_model_id)

        # 2. Heurística rápida: ¿el query contiene palabras-clave de alerta?
        # Se evalúa directamente aquí (en producción usaría el modelo primario).
        requires_escalation = self._fast_escalation_heuristic(
            user_query,
            policy.escalation_threshold,
            severity,
            known_techniques or [],
        )

        escalation_model: Optional[CyberModel] = None
        if requires_escalation and policy.escalation_model_id:
            escalation_model = self.registry.get(policy.escalation_model_id)

        return RouteDecision(
            task_type=task_type,
            primary_model=primary_model,
            escalation_model=escalation_model,
            should_escalate=requires_escalation,
            severity=severity,
        )

    # ── Helpers privados ──────────────────────────────────────────────

    def _get_policy(self, task_type: str) -> Optional[EscalationPolicy]:
        # Simulación: consultaríamos un store de políticas. Por ahora hardcodeado.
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
        }
        return policies.get(task_type)

    @staticmethod
    def _fast_escalation_heuristic(
        query: str,
        threshold: str,
        severity: Optional[str],
        known_techniques: List[str],
    ) -> bool:
        """Decisión determinista sin llamar al modelo."""
        # Palabras clave fuertes que despiertan escalamiento inmediato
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

        # Chequeo 1: severity explícito
        if severity and severity.upper() in ("CRITICA", "CRITICAL", "ALERTA", "HIGH"):
            return True

        # Chequeo 2: phrases críticas
        for phrase in triggers["critical_phrases"]:
            if phrase in query_lower:
                return True

        # Chequeo 3: técnicas MITRE conocidas
        if any(tech in query_lower for tech in known_techniques):
            return True

        # Chequeo 4: patrón de fuerza bruta / ataque explícito
        brute_force_patterns = [
            "brute",
            "fuerza bruta",
            "intentos fallidos",
            "failed.*attempts",
            "brute_force",
            "brute force",
        ]
        if any(CascadeRouter._match_pattern(bp, query_lower) for bp in brute_force_patterns):
            return True

        # Chequeo 5: palabras clave fuertes
        for category, words in triggers.items():
            for word in words:
                if word in query_lower:
                    # Solo escalamos en categorías sensibles, no ruido
                    if category in ("escalation", "kill_chain"):
                        return True

        return False

    @staticmethod
    def _match_pattern(pattern: str, text: str) -> bool:
        import re

        if re.search(pattern, text, re.IGNORECASE):
            return True
        return pattern in text.lower()


# ── Exports ──────────────────────────────────────────────────────────
__all__ = ["CascadeRouter", "RouteDecision"]

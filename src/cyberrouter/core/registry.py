"""Model registry: curated cyber security models with capability tags."""

from __future__ import annotations

from typing import Dict, List, Optional

from ..core.config import GatewayConfig, TRIAGE_ESCALATION_MODEL_ID, TRIAGE_MODEL_ID
from ..core.types import CyberModel

# Capability vocabulary used across the SOC stack.
CAPABILITY_TRIAGE_LOGS = "triages_logs"
CAPABILITY_DETECTS_BRUTE_FORCE = "detects_ssh_brute_force"
CAPABILITY_NET_CORRELATION = "correlates_network"
CAPABILITY_MALWARE_ANALYSIS = "malware_analysis"
CAPABILITY_GENERATES_YARA = "generates_yara"
CAPABILITY_GENERATES_SIGMA = "generates_sigma"
CAPABILITY_IR_COMMANDER = "ir_commander"
CAPABILITY_KILL_CHAIN_PLAN = "kill_chain_plan"
CAPABILITY_CVE_ENRICHMENT = "cve_enrichment"

BUILTIN_MODELS: List[CyberModel] = [
    CyberModel(
        id="nemotron-3.5-bolt-e4b",
        nim_id=TRIAGE_MODEL_ID,
        name="Nemotron 3.5 Bolt E4B",
        params="E4B",
        tier="ultra-light",
        tier_label="Ultra-Liviano",
        soc_role="Triaje de alertas",
        vram_local="No requerida con NVIDIA NIM",
        nim_mode="NVIDIA NIM API",
        latency_ms=640.0,
        context_window="Según NVIDIA NIM",
        description="Modelo primario para resumir y clasificar alertas SOC.",
        capabilities=[CAPABILITY_TRIAGE_LOGS],
    ),
    CyberModel(
        id="nemotron-3.5-super-vl",
        nim_id=TRIAGE_ESCALATION_MODEL_ID,
        name="Nemotron 3.5 Super VL",
        params="120B / 12B activos",
        tier="complex",
        tier_label="Complejos / Razonamiento Profundo",
        soc_role="Revisión de incidentes escalados",
        vram_local="No requerida con NVIDIA NIM",
        nim_mode="NVIDIA NIM API",
        latency_ms=2680.0,
        context_window="Según NVIDIA NIM",
        description="Modelo de escalamiento para revisión defensiva de alertas.",
        capabilities=[CAPABILITY_IR_COMMANDER, CAPABILITY_NET_CORRELATION],
    ),
    CyberModel(
        id="llama-3.2-3b",
        nim_id="meta/llama-3.2-3b-instruct",
        name="Llama 3.2 3B Instruct",
        params="3B",
        tier="ultra-light",
        tier_label="Ultra-Liviano (3B - 8B)",
        soc_role="Filtro L1 / Triaje de Syslog en Tiempo Real",
        vram_local="4 GB VRAM (FP16) / 2.5 GB (INT4)",
        nim_mode="NVIDIA NIM Cloud",
        latency_ms=45.0,
        context_window="128K tokens",
        description="Motor de altísima velocidad para ingerir flujos masivos de logs y descartar ruido normal sin consumir recursos.",
        ideal_for=[
            "Filtrado continuo de miles de líneas de syslog por minuto",
            "Extracción rápida de IPs, puertos y hashes",
            "Equipos con bajos recursos o ejecución en borde (Edge)",
        ],
        capabilities=[CAPABILITY_TRIAGE_LOGS, CAPABILITY_CVE_ENRICHMENT],
    ),
    CyberModel(
        id="llama-3.1-8b",
        nim_id="meta/llama-3.1-8b-instruct",
        name="Llama 3.1 8B Instruct",
        params="8B",
        tier="ultra-light",
        tier_label="Ultra-Liviano (3B - 8B)",
        soc_role="Centinela Nocturno 24/7 & Detección SSH/Red",
        vram_local="8 - 10 GB VRAM (Cabe en RTX 3060 12GB)",
        nim_mode="NVIDIA NIM API",
        latency_ms=85.0,
        context_window="128K tokens",
        description="Punto óptimo entre velocidad, precisión y bajo consumo. Ideal para guardias nocturnos automatizadas.",
        ideal_for=[
            "Monitoreo nocturno autónomo de servidores Linux",
            "Detección de fuerza bruta SSH, sudo abusivo y cron sospechosos",
            "Corre perfectamente en una RTX 3060 (12GB) o vía NIM API",
        ],
        capabilities=[
            CAPABILITY_TRIAGE_LOGS,
            CAPABILITY_DETECTS_BRUTE_FORCE,
            CAPABILITY_MALWARE_ANALYSIS,
            CAPABILITY_KILL_CHAIN_PLAN,
        ],
    ),
    CyberModel(
        id="mistral-nemo-12b",
        nim_id="mistralai/mistral-nemo-instruct-2407",
        name="Mistral NeMo 12B",
        params="12B",
        tier="intermediate",
        tier_label="Intermedios / Código (12B - 32B)",
        soc_role="Correlación Multi-Fuente & Tráfico de Red",
        vram_local="12 - 16 GB VRAM (Cuantizado FP8/INT4)",
        nim_mode="NVIDIA NIM API (Recomendado)",
        latency_ms=140.0,
        context_window="128K tokens",
        description="Excelente capacidad para correlacionar eventos dispersos (firewall + auth.log + Nginx) en una sola ventana de contexto amplia.",
        ideal_for=[
            "Correlación de múltiples archivos de log simultáneos",
            "Análisis de capturas de red (tshark / Zeek / Suricata JSON)",
            "Reducción de falsos positivos en alertas intermedias",
        ],
        capabilities=[
            CAPABILITY_NET_CORRELATION,
            CAPABILITY_DETECTS_BRUTE_FORCE,
            CAPABILITY_CVE_ENRICHMENT,
            CAPABILITY_IR_COMMANDER,
        ],
    ),
    CyberModel(
        id="qwen-2.5-coder-32b",
        nim_id="qwen/qwen2.5-coder-32b-instruct",
        name="Qwen 2.5 Coder 32B",
        params="32B",
        tier="intermediate",
        tier_label="Intermedios / Código (12B - 32B)",
        soc_role="Auditoría de Scripts, Payloads & Reglas Sigma/YARA",
        vram_local="24+ GB VRAM (Recomendado vía NVIDIA NIM)",
        nim_mode="NVIDIA NIM API",
        latency_ms=260.0,
        context_window="32K tokens",
        description="Especialista en código y reverse engineering ligero. Analiza payloads sospechosos y genera reglas de bloqueo automáticamente.",
        ideal_for=[
            "Deobfuscación de payloads en Base64 / Bash / PowerShell",
            "Generación automática de reglas YARA, Sigma e iptables",
            "Auditoría rápida de vulnerabilidades en código fuente",
        ],
        capabilities=[
            CAPABILITY_MALWARE_ANALYSIS,
            CAPABILITY_GENERATES_YARA,
            CAPABILITY_GENERATES_SIGMA,
            CAPABILITY_IR_COMMANDER,
        ],
    ),
    CyberModel(
        id="llama-3.3-70b",
        nim_id="meta/llama-3.3-70b-instruct",
        name="Llama 3.3 70B Instruct",
        params="70B",
        tier="complex",
        tier_label="Complejos / Razonamiento Profundo (70B+)",
        soc_role="Comandante de Incidentes (IR) & Forense Avanzado",
        vram_local="48 - 80 GB VRAM (Ejecutar en NVIDIA NIM Cloud)",
        nim_mode="NVIDIA NIM Cloud API (Sin VRAM local requerida)",
        latency_ms=480.0,
        context_window="128K tokens",
        description="Máxima capacidad de razonamiento táctico (MITRE ATT&CK). Se usa como cerebro de escalamiento cuando ocurre un incidente crítico.",
        ideal_for=[
            "Mapeo completo de intrusiones a matriz MITRE ATT&CK",
            "Generación de playbooks de contención y remediación paso a paso",
            "Informes ejecutivos post-incidente listos para auditoría",
        ],
        capabilities=[
            CAPABILITY_IR_COMMANDER,
            CAPABILITY_KILL_CHAIN_PLAN,
            CAPABILITY_MALWARE_ANALYSIS,
            CAPABILITY_CVE_ENRICHMENT,
        ],
    ),
    CyberModel(
        id="zysec-securityllm",
        nim_id="zysec/securityllm",
        name="ZySec SecurityLLM",
        catalog_only=True,
        params="7B",
        tier="complex",
        tier_label="Complejos / Seguridad / Defensa de Red",
        soc_role="Defensa Autónoma de Red & Respuesta de Seguridad Local",
        vram_local="5 GB VRAM (Ollama Local / llama.cpp)",
        nim_mode="Ollama Local (LLaMA / Llama.cpp)",
        latency_ms=380.0,
        context_window="32K tokens",
        description="Modelo local especializado en ciberseguridad: análisis de tráfico, detección de malware, generación de playbooks de respuesta y fusión de MITRE ATT&CK / CVE. Se levanta via Ollama local, sin cuotas de API ni GPU dedicada.",
        ideal_for=[
            "Defensa autónoma de red: análisis de tráfico en borde",
            "Respuesta a incidentes locales sin cloud",
            "Fusión de conocimiento MITRE/CVE sobre tráfico detectado",
        ],
        capabilities=[
            CAPABILITY_IR_COMMANDER,
            CAPABILITY_KILL_CHAIN_PLAN,
            CAPABILITY_MALWARE_ANALYSIS,
            CAPABILITY_CVE_ENRICHMENT,
            "security_llm",
        ],
    ),
]


class ModelRegistry:
    def __init__(self, models: Optional[List[CyberModel]] = None) -> None:
        self.models: List[CyberModel] = models or list(BUILTIN_MODELS)
        self._by_id: Dict[str, CyberModel] = {m.id: m for m in self.models}

    @property
    def routing_models(self) -> List[CyberModel]:
        return [model for model in self.models if not model.catalog_only]

    def get(self, model_id: str) -> CyberModel:
        if model_id in self._by_id:
            return self._by_id[model_id]
        # Allow lookup by nim_id as well (policies use nim_id)
        for m in self.models:
            if m.nim_id == model_id:
                return m
        raise KeyError(f"Unknown CyberModel: {model_id}")

    def get_by_capability(self, capability: str, tier: Optional[str] = None) -> List[CyberModel]:
        results = [
            m
            for m in self.models
            if capability in m.capabilities and (tier is None or m.tier == tier)
        ]
        return sorted(results, key=lambda m: m.latency_ms)

    def recommend(
        self,
        task_type: str,
        required_capabilities: List[str],
        tier: Optional[str] = None,
    ) -> List[CyberModel]:
        """Pick the cheapest capable model(s) for a task, ordered by cost/latency."""
        candidates = [
            m
            for m in self.routing_models
            if any(c in m.capabilities for c in required_capabilities)
            and (tier is None or m.tier == tier)
        ]
        candidates.sort(key=lambda m: m.latency_ms)
        return candidates

    @classmethod
    def from_config(cls, config: GatewayConfig) -> "ModelRegistry":
        return cls()

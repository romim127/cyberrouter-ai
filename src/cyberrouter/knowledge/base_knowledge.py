"""Knowledge base: MITRE ATT&CK, CVE/NVD and Cyber Kill Chain loaders."""

from __future__ import annotations

from typing import Dict, List, Optional

from ..core.types import CyberModel, KnowledgeDocument, RouteDecision


class BaseKnowledge:
    """Carga y consulta de conocimiento de seguridad.

    En producción: base vectorial (Qdrant/Chroma) con embeddings de:
    - MITRE ATT&CK STIX 2.1 (tácticas, técnicas, mitigations)
    - NVD CVEs (CVSS, CPE)
    - Cyber Kill Chain (Lockheed Martin / MITRE mapping)
    """

    def __init__(self, models_index: Optional[Dict[str, List[str]]] = None) -> None:
        self.models_index = models_index or {}

    # ── MITRE ATT&CK ──────────────────────────────────────────────

    def get_technique(self, technique_id: str) -> Optional[KnowledgeDocument]:
        # e.g. T1059.001 (PowerShell), T1110.001 (Brute Force)
        if technique_id not in self._techniques:
            return None
        return self._techniques[technique_id]

    _techniques: Dict[str, KnowledgeDocument] = {
        "T1059.001": KnowledgeDocument(
            source="mitre-attack",
            source_id="T1059.001",
            title="PowerShell",
            description="Adversary-in-the-Middle: uso de PowerShell para post-exploitation.",
            kill_chain_phase="Actions on Objectives",
            tactics=["Execution", "Defense Evasion"],
            techniques=["T1059.001"],
            severity="MEDIUM",
            tags=["T1059", "PWSH", "EXEC-01"],
        ),
        "T1110.001": KnowledgeDocument(
            source="mitre-attack",
            source_id="T1110.001",
            title="Brute Force: Password Guessing",
            description="Adversaries attempting password guessing via multiple accounts.",
            kill_chain_phase="Delivery / Exploitation",
            tactics=["Credential Access"],
            techniques=["T1110.001"],
            severity="HIGH",
            tags=["T1110", "T1110.001", "BF-01"],
        ),
        "T1078": KnowledgeDocument(
            source="mitre-attack",
            source_id="T1078",
            title="Valid Accounts",
            description="Adversaries obtaining and abusing credentials obtained from prior phases.",
            kill_chain_phase="Actions on Objectives",
            tactics=["Initial Access", "Persistence"],
            techniques=["T1078"],
            severity="HIGH",
            tags=["T1078", "TA-INTRO"],
        ),
    }

    # ── CVE / NVD enrichment ─────────────────────────────────────

    def get_cve_knowledge(self, cve_id: str) -> Optional[KnowledgeDocument]:
        # Mock lookup: CVE-XXXX-XXXX
        if cve_id.startswith("CVE-") and cve_id not in self._cves:
            return None
        return self._cves.get(cve_id)

    _cves: Dict[str, KnowledgeDocument] = {
        "CVE-2024-3400": KnowledgeDocument(
            source="nvd",
            source_id="CVE-2024-3400",
            cve_id="CVE-2024-3400",
            title="Palo Alto PAN-OS GlobalProtect RCE",
            description="Remote code execution in PAN-OS via unauthenticated packet handling.",
            kill_chain_phase="Exploitation",
            tactics=["Exploitation", "Initial Access"],
            techniques=["T1190"],
            severity="CRITICAL",
            tags=["CVE-2024-3400", "PAN-OS", "RCE", "GPD"],
        ),
        "CVE-2023-4863": KnowledgeDocument(
            source="nvd",
            source_id="CVE-2023-4863",
            cve_id="CVE-2023-4863",
            title="FreeBSD httpd HTTP pipelining overflow",
            description="HTTP request smuggling / overflow leading to RCE in FreeBSD.",
            kill_chain_phase="Exploitation",
            tactics=["Exploitation", "Command and Control"],
            techniques=["T1190"],
            severity="CRITICAL",
            tags=["CVE-2023-4863", "FREEBSD", "HTTP"],
        ),
    }

    # ── Kill Chain mapping ───────────────────────────────────────

    def map_to_kill_chain(self, phase: str) -> List[KnowledgeDocument]:
        phase_map = {
            "reconnaissance": ["T1595", "T1599"],
            "weaponization": ["T1582", "T1588"],
            "delivery": ["T1190", "T1566"],
            "exploitation": ["T1190", "T1210"],
            "installation": ["T1059", "T1543"],
            "command-and-control": ["T1071", "T1078"],
            "actions-on-objectives": ["T1078", "T1486"],
        }
        return [
            self._techniques[tech]
            for tech in phase_map.get(phase, [])
            if tech in self._techniques
        ]

    # ── Routing enrichment ───────────────────────────────────────

    def enrich_route(
        self,
        primary: CyberModel,
        user_query: str,
        known_techniques: Optional[List[str]] = None,
    ) -> RouteDecision:
        """Deterministically enrich the routing decision with knowledge."""
        # Map query keywords → MITRE techniques → escalate if critical phase
        kill_phase = self._detect_kill_phase(user_query)

        if kill_phase:
            decision = RouteDecision(
                task_type="ir_commander",
                primary_model=primary,
                should_escalate=True,
                severity="CRITICA",
                kill_chain_phase=kill_phase,
                technique_ids=[f"T{len(kill_phase)}"],
            )
            return decision

        return RouteDecision(
            task_type="log_triage",
            primary_model=primary,
            should_escalate=False,
        )

    def _detect_kill_phase(self, query: str) -> Optional[str]:
        phases = ["reconnaissance", "weaponization", "delivery", "exploitation", "installation", "command", "actions"]
        query_lower = query.lower()
        for phase in phases:
            if phase in query_lower or phase.replace("-", " ") in query_lower:
                return phase
        return None

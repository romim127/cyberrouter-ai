"""Knowledge sync: MITRE ATT&CK STIX 2.1 + NVD CVE feeds."""

from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import re
from collections import Counter
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

import httpx

from ..core.types import KnowledgeDocument

logger = logging.getLogger(__name__)

MITRE_ATTACK_STIX_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class KnowledgeSyncer:
    """Sincroniza feeds de conocimiento de seguridad y los almacena localmente."""

    def __init__(
        self,
        store_path: str | Path | None = None,
        nvd_api_key: str | None = None,
    ) -> None:
        self.store_path = Path(
            store_path or os.environ.get("CYBERROUTER_KNOWLEDGE_STORE") or "./data/knowledge.json"
        )
        self.nvd_api_key = nvd_api_key or os.getenv("NVD_API_KEY")
        self.documents: dict[str, KnowledgeDocument] = {}

    # ── MITRE ATT&CK ──────────────────────────────────────────────

    async def sync_mitre_attack(self, force: bool = False) -> int:
        """Descarga enterprise-attack.json de MITRE y extrae técnicas."""
        if self.store_path.exists() and not force:
            try:
                self.documents = self._load_store()
                if self.documents:
                    return len(self.documents)
            except (AttributeError, OSError, TypeError, ValueError) as exc:
                logger.warning("Knowledge cache unavailable (%s); fetching MITRE", type(exc).__name__)

        async with httpx.AsyncClient(timeout=120.0) as client:
            resp = await client.get(MITRE_ATTACK_STIX_URL)
            resp.raise_for_status()
            bundle = resp.json()

        count = 0
        for obj in bundle.get("objects", []):
            if obj.get("type") != "attack-pattern":
                continue
            technique_id = None
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    technique_id = ref.get("external_id")
                    break
            if not technique_id:
                continue

            kill_chain = obj.get("kill_chain_phases", [])
            phase = kill_chain[0].get("phase_name") if kill_chain else None

            doc = KnowledgeDocument(
                source="mitre-attack",
                source_id=technique_id,
                technique_id=technique_id,
                title=obj.get("name", "Unknown technique"),
                description=obj.get("description", ""),
                kill_chain_phase=phase,
                tactics=obj.get("tactic_refs", []),
                tags=[technique_id, obj.get("name", "").lower().replace(" ", "_")],
                severity=self._estimate_mitre_severity(obj),
            )
            self.documents[technique_id] = doc
            count += 1

        self._save_store()
        return count

    # ── NVD CVE ───────────────────────────────────────────────────

    async def sync_nvd_cves(self, days_back: int = 30) -> int:
        """Sincroniza CVEs recientes del NVD (requiere API key para rate limit alto)."""
        from datetime import datetime, timedelta, timezone

        if not 1 <= days_back <= 120:
            raise ValueError("days_back must be between 1 and 120")
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=days_back)
        start_str = start.strftime("%Y-%m-%dT%H:%M:%S.000")
        end_str = end.strftime("%Y-%m-%dT%H:%M:%S.000")

        headers = {}
        if self.nvd_api_key:
            headers["apiKey"] = self.nvd_api_key

        params: dict[str, str | int] = {"pubStartDate": start_str, "pubEndDate": end_str, "startIndex": 0}
        vulnerabilities = []
        async with httpx.AsyncClient(timeout=120.0) as client:
            while True:
                resp = await client.get(NVD_CVE_URL, headers=headers, params=params)
                resp.raise_for_status()
                data = resp.json()
                page = data["vulnerabilities"]
                vulnerabilities.extend(page)
                if len(vulnerabilities) >= data["totalResults"]:
                    break
                if not page:
                    raise ValueError("NVD returned an incomplete result set")
                params["startIndex"] = len(vulnerabilities)
                await asyncio.sleep(0.6 if self.nvd_api_key else 6)

        count = 0
        for item in vulnerabilities:
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            descriptions = cve.get("descriptions", [])
            desc_en = next(
                (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
                "",
            )
            # CVSS v3.1
            metrics = cve.get("metrics", {})
            cvss_v3 = (
                metrics.get("cvssMetricV31", [{}])[0]
                .get("cvssData", {})
                if metrics.get("cvssMetricV31")
                else {}
            )
            severity = cvss_v3.get("baseSeverity", "UNKNOWN")

            doc = KnowledgeDocument(
                source="nvd",
                source_id=cve_id,
                cve_id=cve_id,
                title=cve_id,
                description=desc_en,
                kill_chain_phase="Exploitation",
                severity=severity,
                tags=[cve_id, "cve", "vulnerability"],
                payload={"cvss_v3": cvss_v3},
            )
            self.documents[cve_id] = doc
            count += 1

        self._save_store()
        return count

    # ── Store ─────────────────────────────────────────────────────

    def _save_store(self) -> None:
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        data = {k: v.model_dump() for k, v in self.documents.items()}
        temp_path = None
        try:
            with NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=self.store_path.parent, delete=False
            ) as file:
                temp_path = Path(file.name)
                json.dump(data, file, indent=2, ensure_ascii=False)
            temp_path.replace(self.store_path)
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)

    def _load_store(self) -> dict[str, KnowledgeDocument]:
        raw = json.loads(self.store_path.read_text(encoding="utf-8"))
        return {k: KnowledgeDocument(**v) for k, v in raw.items()}

    def load(self) -> int:
        self.documents = self._load_store()
        return len(self.documents)

    def search(self, query: str, limit: int = 10) -> list[KnowledgeDocument]:
        """Rank documents by cosine similarity of sparse term-frequency vectors."""
        query_terms = Counter(re.findall(r"[\w]+(?:[.-][\w]+)*", query.casefold()))
        query_norm = math.sqrt(sum(value * value for value in query_terms.values()))
        if not query_norm:
            return []

        scored = []
        for doc in self.documents.values():
            text = f"{doc.source_id} {doc.title} {doc.description} {' '.join(doc.tags)}"
            terms = Counter(re.findall(r"[\w]+(?:[.-][\w]+)*", text.casefold()))
            dot = sum(value * terms[term] for term, value in query_terms.items())
            if dot:
                norm = math.sqrt(sum(value * value for value in terms.values()))
                scored.append((dot / (query_norm * norm), doc))
        scored.sort(key=lambda item: item[0], reverse=True)
        return [doc for _, doc in scored[:limit]]

    def lookup(self, query: str) -> list[KnowledgeDocument]:
        """Búsqueda simple por texto (en producción sería vectorial)."""
        q = query.lower()
        results = []
        for doc in self.documents.values():
            haystack = f"{doc.title} {doc.description} {doc.source_id} {' '.join(doc.tags)}".lower()
            if q in haystack:
                results.append(doc)
        return results

    @staticmethod
    def _estimate_mitre_severity(obj: dict[str, Any]) -> str:
        name = obj.get("name", "").lower()
        if any(w in name for w in ["privilege escalation", "credential", "auth"]):
            return "HIGH"
        if any(w in name for w in ["brute force", "scan", "recon"]):
            return "MEDIUM"
        return "LOW"

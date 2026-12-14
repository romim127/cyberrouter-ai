"""Tests para KnowledgeSyncer."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
import pytest

from cyberrouter.knowledge.sync import MITRE_ATTACK_STIX_URL, KnowledgeSyncer


@pytest.mark.asyncio
async def test_knowledge_syncer_loads_stix_bundle(monkeypatch):
    """Verifica que parsea un STIX bundle real de MITRE."""
    bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "attack-pattern",
                "name": "PowerShell",
                "description": "Adversary use of PowerShell\u202ffor execution.",
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": "T1059.001"},
                ],
                "tactic_refs": ["ta0002"],
            },
            {
                "type": "intrusion-set",
                "name": "APT28",
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": "G0007"},
                ],
            },
        ],
    }

    async def get_bundle(self, url):
        assert url == MITRE_ATTACK_STIX_URL
        return httpx.Response(200, json=bundle, request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx.AsyncClient, "get", get_bundle)

    with TemporaryDirectory() as tmp:
        store_path = Path(tmp) / "knowledge.json"

        sync = KnowledgeSyncer(store_path=store_path)
        count = await sync.sync_mitre_attack(force=True)

        # Should only process attack-pattern, not intrusion-set
        assert count == 1
        assert "T1059.001" in sync.documents
        doc = sync.documents["T1059.001"]
        assert doc.title == "PowerShell"
        assert doc.kill_chain_phase == "execution"
        assert doc.severity == "LOW"
        assert json.loads(store_path.read_text(encoding="utf-8"))["T1059.001"]["description"] == doc.description


def test_knowledge_syncer_store_persistence():
    """Verifica que guarda y carga desde archivo."""
    with TemporaryDirectory() as tmp:
        store_path = Path(tmp) / "knowledge.json"

        sync = KnowledgeSyncer(store_path=store_path)
        # Simulate loaded doc
        from cyberrouter.core.types import KnowledgeDocument
        sync.documents["T1110.001"] = KnowledgeDocument(
            source="mitre-attack",
            source_id="T1110.001",
            technique_id="T1110.001",
            title="Brute Force",
            description="Password guessing attacks",
            kill_chain_phase="delivery",
            tactics=["TA0006"],
            tags=["T1110"],
            severity="HIGH",
        )
        sync._save_store()

        # New instance should load it
        sync2 = KnowledgeSyncer(store_path=store_path)
        loaded = sync2._load_store()
        assert "T1110.001" in loaded
        assert loaded["T1110.001"].title == "Brute Force"


def test_knowledge_syncer_lookup():
    """Verifica búsqueda simple por texto."""
    from cyberrouter.core.types import KnowledgeDocument

    sync = KnowledgeSyncer()
    sync.documents["T1059.001"] = KnowledgeDocument(
        source="mitre-attack",
        source_id="T1059.001",
        technique_id="T1059.001",
        title="PowerShell",
        description="Adversary PowerShell execution",
        tags=["T1059", "PWSH"],
    )
    sync.documents["T1110.001"] = KnowledgeDocument(
        source="mitre-attack",
        source_id="T1110.001",
        technique_id="T1110.001",
        title="Brute Force",
        description="Password guessing",
        tags=["T1110"],
    )

    results = sync.lookup("powershell")
    assert len(results) == 1
    assert results[0].technique_id == "T1059.001"

    results = sync.lookup("T1110")
    assert len(results) == 1
    assert results[0].technique_id == "T1110.001"

    results = sync.search("execution PowerShell")
    assert [doc.technique_id for doc in results] == ["T1059.001"]


def test_knowledge_syncer_estimate_mitre_severity():
    """Verifica heurística de severidad MITRE."""
    from cyberrouter.knowledge.sync import KnowledgeSyncer

    # Privilege escalation -> HIGH
    obj = {"name": "Privilege Escalation via SUID"}
    assert KnowledgeSyncer._estimate_mitre_severity(obj) == "HIGH"

    # Brute force -> MEDIUM
    obj = {"name": "Brute Force SSH"}
    assert KnowledgeSyncer._estimate_mitre_severity(obj) == "MEDIUM"

    # Recon -> MEDIUM
    obj = {"name": "Active Scanning"}
    assert KnowledgeSyncer._estimate_mitre_severity(obj) == "MEDIUM"

    # Otro -> LOW
    obj = {"name": "Data Exfiltration"}
    assert KnowledgeSyncer._estimate_mitre_severity(obj) == "LOW"

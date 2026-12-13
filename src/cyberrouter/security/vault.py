"""Credential vault for BYOK (Bring Your Own Key) NVIDIA NIM API keys."""

from __future__ import annotations

import json
import os
import base64
import time
from pathlib import Path
from typing import Optional, Dict

try:
    from cryptography.fernet import Fernet
except ImportError:
    Fernet = None  # type: ignore


class VaultError(Exception):
    pass


class LocalKeyVault:
    """Vault local cifrado para credenciales BYOK.

    - Clave maestra derivada de una variable de entorno `CYBERROUTER_VAULT_KEY`
      o generada y almacenada en `~/.cyberrouter/vault.key`.
    - Las credenciales se cifran con Fernet (AES-128 en CBC con HMAC-SHA256).
    - Cada entrada tiene timestamp y fuente (user / env / default).
    """

    def __init__(self, vault_path: Optional[str | Path] = None) -> None:
        self.vault_path = Path(vault_path or os.getenv(
            "CYBERROUTER_VAULT_PATH", os.path.expanduser("~/.cyberrouter/vault.json")
        ))
        self.key_path = Path(os.getenv(
            "CYBERROUTER_VAULT_KEY_PATH", os.path.expanduser("~/.cyberrouter/vault.key")
        ))
        self._fernet: Optional[Fernet] = None
        self._entries: Dict[str, dict] = {}
        self._loaded = False

    def _ensure_fernet(self) -> Fernet:
        if self._fernet is not None:
            return self._fernet
        if Fernet is None:
            raise VaultError(
                "cryptography no instalada. Ejecuta: pip install cryptography"
            )
        master_key = self._get_or_create_master_key()
        self._fernet = Fernet(master_key)
        return self._fernet

    def _get_or_create_master_key(self) -> bytes:
        env_key = os.getenv("CYBERROUTER_VAULT_KEY")
        if env_key:
            return base64.urlsafe_b64encode(env_key.encode().ljust(32)[:32])

        if self.key_path.exists():
            return self.key_path.read_bytes()

        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        new_key = Fernet.generate_key()
        self.key_path.write_bytes(new_key)
        os.chmod(self.key_path, 0o600)
        return new_key

    def load(self) -> Dict[str, dict]:
        self._ensure_fernet()
        if not self.vault_path.exists():
            self._entries = {}
            self._loaded = True
            return {}
        try:
            raw = self.vault_path.read_bytes()
            decrypted = self._fernet.decrypt(raw)
            self._entries = json.loads(decrypted.decode("utf-8"))
        except Exception:
            # Si falla el descifrado, empezar vacío para no bloquear el sistema
            self._entries = {}
        self._loaded = True
        return self._entries

    def save(self) -> None:
        if not self._loaded:
            self.load()
        fernet = self._ensure_fernet()
        payload = json.dumps(self._entries).encode("utf-8")
        encrypted = fernet.encrypt(payload)
        self.vault_path.parent.mkdir(parents=True, exist_ok=True)
        self.vault_path.write_bytes(encrypted)
        os.chmod(self.vault_path, 0o600)

    def set(self, key_id: str, api_key: str, source: str = "user") -> None:
        self.load()
        self._entries[key_id] = {
            "key": api_key,
            "source": source,
            "updated_at": int(time.time()),
        }
        self.save()

    def get(self, key_id: str) -> Optional[str]:
        self.load()
        entry = self._entries.get(key_id)
        if not entry:
            return None
        return entry.get("key")

    def list_keys(self) -> list[str]:
        self.load()
        return list(self._entries.keys())

    def delete(self, key_id: str) -> bool:
        self.load()
        if key_id in self._entries:
            del self._entries[key_id]
            self.save()
            return True
        return False


# Singleton global para el runtime
_global_vault: Optional[LocalKeyVault] = None


def get_vault() -> LocalKeyVault:
    global _global_vault
    if _global_vault is None:
        _global_vault = LocalKeyVault()
    return _global_vault

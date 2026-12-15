"""Alert webhooks: Telegram, Slack, Email (generic SMTP placeholder)."""

from __future__ import annotations

import os
from typing import Any

import httpx


class AlertDispatcher:
    """Envía alertas a canales externos (Telegram, Slack, webhook genérico)."""

    def __init__(self) -> None:
        self.telegram_token = os.getenv("TELEGRAM_BOT_TOKEN", "")
        self.telegram_chat_id = os.getenv("TELEGRAM_CHAT_ID", "")
        self.slack_webhook = os.getenv("SLACK_WEBHOOK_URL", "")
        self.generic_webhook = os.getenv("CYBERROUTER_ALERT_WEBHOOK", "")

    async def send_telegram(self, severity: str, summary: str, ip: str | None = None) -> bool:
        if not self.telegram_token or not self.telegram_chat_id:
            return False
        icon = {"CRITICA": "🚨", "ALERTA": "⚠️", "MEDIA": "⚠️", "BAJA": "ℹ️"}.get(severity.upper(), "ℹ️")
        text = (
            f"{icon} *CYBERROUTER SOC — ALERTA {severity.upper()}*\n"
            f"• *Resumen:* {summary}\n"
            + (f"• *IP:* `{ip}`\n" if ip else "")
        )
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    f"https://api.telegram.org/bot{self.telegram_token}/sendMessage",
                    json={
                        "chat_id": self.telegram_chat_id,
                        "text": text,
                        "parse_mode": "Markdown",
                    },
                )
                return resp.status_code == 200
        except (httpx.RequestError, httpx.InvalidURL, TypeError, ValueError):
            return False

    async def send_slack(self, severity: str, summary: str, ip: str | None = None) -> bool:
        if not self.slack_webhook:
            return False
        color = {"CRITICA": "#d23f3f", "ALERTA": "#eab308", "MEDIA": "#ca8a04", "BAJA": "#059669"}.get(
            severity.upper(), "#6b7280"
        )
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    self.slack_webhook,
                    json={
                        "attachments": [
                            {
                                "color": color,
                                "title": f"CYBERROUTER — ALERTA {severity.upper()}",
                                "text": summary,
                                "fields": [{"title": "IP", "value": ip or "N/A", "short": True}],
                            }
                        ]
                    },
                )
                return resp.status_code == 200
        except (httpx.RequestError, httpx.InvalidURL, TypeError, ValueError):
            return False

    async def send_webhook(self, payload: dict[str, Any]) -> bool:
        if not self.generic_webhook:
            return False
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(self.generic_webhook, json=payload)
                return resp.status_code < 400
        except (httpx.RequestError, httpx.InvalidURL, TypeError, ValueError):
            return False

    async def broadcast(
        self,
        severity: str,
        summary: str,
        ip: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, bool]:
        """Envía a todos los canales configurados."""
        results: dict[str, bool] = {}

        # Fire-and-forget en paralelo (sin asyncio.gather para no bloquear si uno falla)
        try:
            results["telegram"] = await self.send_telegram(severity, summary, ip)
        except Exception:  # noqa: BLE001 - Isolate each delivery channel.
            results["telegram"] = False

        try:
            results["slack"] = await self.send_slack(severity, summary, ip)
        except Exception:  # noqa: BLE001 - Isolate each delivery channel.
            results["slack"] = False

        if extra:
            try:
                results["webhook"] = await self.send_webhook({**extra, "severity": severity, "summary": summary})
            except Exception:  # noqa: BLE001 - Isolate each delivery channel.
                results["webhook"] = False

        return results

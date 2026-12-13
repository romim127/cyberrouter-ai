#!/usr/bin/env python3
"""
CyberRouter AI - Centinela Nocturno de Servidores Linux
Arquitectura en cascada:
  1. Llama 3.1 8B (rápido/económico) -> Filtra logs cada 5s
  2. Llama 3.3 70B (profundo) -> Solo si se detecta amenaza real
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path

import httpx


class CyberRouterMonitor:
    def __init__(
        self,
        base_url: str = "http://localhost:8080/v1",
        api_key: str = "cyberrouter-local-key",
        fast_model: str = "meta/llama-3.1-8b-instruct",
        deep_model: str = "meta/llama-3.3-70b-instruct",
        log_file: str = "/var/log/auth.log",
        batch_size: int = 10,
        interval: float = 0.5,
    ) -> None:
        self.client = httpx.Client(
            base_url=base_url,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            timeout=30.0,
        )
        self.fast_model = fast_model
        self.deep_model = deep_model
        self.log_file = Path(log_file)
        self.batch_size = batch_size
        self.interval = interval
        self.buffer: list[str] = []

    def _call_model(self, model: str, messages: list[dict], max_tokens: int = 150) -> dict:
        resp = self.client.post(
            "/chat/completions",
            json={
                "model": model,
                "messages": messages,
                "temperature": 0.05,
                "max_tokens": max_tokens,
            },
        )
        resp.raise_for_status()
        return resp.json()

    def evaluate_batch(self, lines: list[str]) -> dict:
        bloque = "\n".join(lines)
        resp = self._call_model(
            self.fast_model,
            [
                {
                    "role": "system",
                    "content": (
                        "Eres un sensor SOC nocturno. Analiza logs de Linux. "
                        'Responde SOLO JSON válido: '
                        '{"amenaza": true/false, "severidad": "BAJA|MEDIA|CRITICA", "resumen": "..."}'
                    ),
                },
                {"role": "user", "content": bloque},
            ],
        )
        try:
            return json.loads(resp["choices"][0]["message"]["content"])
        except Exception:
            return {"amenaza": False, "severidad": "BAJA", "resumen": "Parse error"}

    def escalate_incident(self, evento: dict, logs_crudos: str) -> str:
        print(f"[!] ESCALANDO A {self.deep_model} POR ALERTA {evento['severidad']}...")
        analisis = self._call_model(
            self.deep_model,
            [
                {
                    "role": "system",
                    "content": "Eres Comandante DFIR. Da comandos exactos de contención en Linux y mapeo MITRE ATT&CK.",
                },
                {
                    "role": "user",
                    "content": f"Alerta detectada: {evento['resumen']}\nEvidencia:\n{logs_crudos}",
                },
            ],
            max_tokens=2048,
        )
        return analisis["choices"][0]["message"]["content"]

    def run(self) -> None:
        if not self.log_file.exists():
            print(f"[ERROR] Log file {self.log_file} does not exist")
            sys.exit(1)

        print(f"[*] Iniciando guardia nocturna CyberRouter AI...")
        print(f"[*] Modelo primario: {self.fast_model}")
        print(f"[*] Modelo escalamiento: {self.deep_model}")
        print(f"[*] Fuente: {self.log_file}")

        try:
            with self.log_file.open("r") as f:
                f.seek(0, 2)  # Ir al final
                while True:
                    linea = f.readline()
                    if linea:
                        self.buffer.append(linea.strip())
                    if len(self.buffer) >= self.batch_size:
                        resultado = self.evaluate_batch(self.buffer)
                        if resultado.get("amenaza"):
                            plan = self.escalate_incident(resultado, "\n".join(self.buffer))
                            print("=== PLAN DE CONTENCIÓN GENERADO ===")
                            print(plan)
                            # TODO: send webhook Telegram/Slack/Email
                        self.buffer.clear()
                    time.sleep(self.interval)
        except KeyboardInterrupt:
            print("\n[*] Guardia nocturna detenida por el usuario")
        except Exception as e:
            print(f"[ERROR] {e}")
            sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberRouter AI - Monitor Nocturno SOC")
    parser.add_argument("--url", default=os.getenv("CYBERROUTER_URL", "http://localhost:8080/v1"))
    parser.add_argument("--key", default=os.getenv("CYBERROUTER_KEY", "cyberrouter-local-key"))
    parser.add_argument("--fast-model", default="meta/llama-3.1-8b-instruct")
    parser.add_argument("--deep-model", default="meta/llama-3.3-70b-instruct")
    parser.add_argument("--log-file", default="/var/log/auth.log")
    parser.add_argument("--batch-size", type=int, default=10)
    parser.add_argument("--interval", type=float, default=0.5)
    args = parser.parse_args()

    monitor = CyberRouterMonitor(
        base_url=args.url,
        api_key=args.key,
        fast_model=args.fast_model,
        deep_model=args.deep_model,
        log_file=args.log_file,
        batch_size=args.batch_size,
        interval=args.interval,
    )
    monitor.run()


if __name__ == "__main__":
    main()
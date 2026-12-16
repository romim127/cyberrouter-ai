<div align="center">

**NEXTGENAI LABS**

# CYBERROUTER AI

**Cybersecurity Intelligence Orchestration**

---

**Route intelligently. Detect continuously. Decide responsibly.**

AI assists. Human verifies. Human decides.

**∞**

THERE IS NO FINAL VERSION. THERE IS ONLY EVOLUTION.

</div>

Self-hosted AI router for cybersecurity SOC operations — the **9router of cyber security**.

> Enruta peticiones OpenAI-compatible entre múltiples modelos de IA especializados (3B → 70B+) con escalamiento condicional en cascada, integración con Suricata/Wazuh/Zeek, y conocimiento embebido de MITRE ATT&CK / CVE / Cyber Kill Chain.

## Instalación local

### 1. Descargá el proyecto

Necesitás **Python 3.10 o posterior** y **Node.js con npm**. Cloná el repositorio o descargá el ZIP desde **Code → Download ZIP** en GitHub. Si usás el ZIP, extraelo y abrí una terminal en la carpeta que contiene este README.

```bash
git clone https://github.com/romim127/cyberrouter-ai.git
cd ./cyberrouter-ai
```

### 2. Instalá las dependencias de Python

**Windows · PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
```

**Linux y macOS**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
```

### 3. Configurá tu clave NVIDIA para usar el chat

> Cada persona que use el chat en su propia instalación debe generar su clave de NVIDIA y cargarla en la computadora que ejecuta el gateway. El catálogo, el asesor, Journal y la recolección SIEM local funcionan sin clave.

1. Iniciá sesión en el [catálogo de NVIDIA](https://build.nvidia.com/explore/discover) y abrí la ficha de un modelo.
2. Seleccioná **Get API Key → Generate Key** y copiá la clave completa.
3. Cargala como variable de entorno `NVIDIA_API_KEY` con los pasos de tu sistema. Usá la clave tal como la copiaste, sin comillas ni el prefijo `Bearer`.

**Windows**

1. Buscá **Editar las variables de entorno de tu cuenta** en el menú Inicio.
2. En **Variables de usuario**, elegí **Nueva**. Si `NVIDIA_API_KEY` ya existe, seleccionala y elegí **Editar**.
3. Poné `NVIDIA_API_KEY` en **Nombre de la variable** y pegá la clave en **Valor de la variable**.
4. Aceptá los cambios y abrí una terminal PowerShell nueva en la carpeta del proyecto.

**Linux y macOS · Bash o Zsh**

Ejecutá estos comandos uno por uno y pegá la clave cuando aparezca el aviso. La entrada está oculta. La variable queda disponible en esa terminal hasta que la cierres.

```bash
printf 'Clave de NVIDIA: '
read -rs NVIDIA_API_KEY
printf '\n'
export NVIDIA_API_KEY
```

Guardá la clave fuera del repositorio y usá la terminal donde cargaste la variable para iniciar CiberRouter.

### 4. Iniciá CiberRouter

**Windows · PowerShell**

```powershell
.\.venv\Scripts\python.exe -m cyberrouter.cli run
```

**Linux y macOS**

```bash
.venv/bin/python -m cyberrouter.cli run
```

Abrí **http://127.0.0.1:8080**. El primer arranque necesita conexión a Internet para instalar las dependencias web. El frontend y la API se sirven desde el mismo puerto. Si está ocupado, agregá `--port 8081` al comando de arranque y usá ese puerto en el navegador. **Ctrl+C** detiene el servidor.

En la pantalla de acceso, confirmá el endpoint que muestra la app y seleccioná **Acceder a CyberRouter AI**. La app verifica que el gateway responda antes de abrir el panel.

Con el entorno virtual activado también podés usar `cyberrouter run` o `ciberrouter run`. El navegador predeterminado se abre cuando el servidor está listo. Agregá `--no-browser` si preferís abrirlo manualmente. Para la instalación en otra computadora, repetí los pasos desde su propio clon o ZIP.

Journal lee Windows Event Log o systemd en el equipo donde corre el gateway. ZySec aparece como modelo local en el catálogo.

### Acceso al gateway desde clientes y daemons

La interfaz local inicia su sesi?n autom?ticamente. Para usar el chat desde un cliente OpenAI-compatible o un daemon, configur? un valor aleatorio para `CYBERROUTER_KEY` en el gateway y envi? ese mismo valor como `Authorization: Bearer <token>`. La clave de NVIDIA se configura por separado como `NVIDIA_API_KEY` en el proceso del gateway. Guard? ambos valores fuera del repositorio.

Para generar un token, ejecut? `python -c "import secrets; print(secrets.token_urlsafe(32))"` en tu terminal y guard? el resultado. Los daemons leen `CYBERROUTER_KEY` del entorno y tambi?n aceptan `--key`.

### Pruebas y servicios separados

Con el entorno virtual activado:

```bash
python -m pytest -q
python -m uvicorn cyberrouter.gateway.main:app --host 127.0.0.1 --port 8080
# Monitor nocturno en Linux, con acceso a /var/log/auth.log
python daemons/monitor_nocturno_ssh.py --url http://localhost:8080/v1
python daemons/correlator_multi_source.py
```

## Lectura SIEM y sincronización

```bash
python -m cyberrouter.cli siem suricata --limit 20
python -m cyberrouter.cli siem zeek --limit 20
python -m cyberrouter.cli siem wazuh --limit 20
python -m cyberrouter.cli sync all --days 7
python -m cyberrouter.cli search "T1110 fuerza bruta"
```

Configurá `SURICATA_EVE_PATH` y `ZEEK_LOG_DIR` si tus logs están en otra ubicación. Para Wazuh usá `WAZUH_INDEXER_URL` (HTTPS, puerto habitual 9200), `WAZUH_INDEXER_USER` y `WAZUH_INDEXER_PASSWORD` de una cuenta de solo lectura para `wazuh-alerts-*`. Si el indexador usa una CA privada, indicá su archivo con `WAZUH_INDEXER_CA`.

La sincronización usa `NVD_API_KEY` si está configurada y guarda los documentos en `data/knowledge.json`. La búsqueda calcula similitud de coseno con vectores de frecuencia de términos sobre ese archivo local.

## Escritorio (Tauri 2)

Desde `frontend`, ejecutá `npm ci` y después `npm run tauri -- build --bundles nsis` en Windows o `npm run tauri -- build --bundles appimage` en Linux. El workflow **Desktop installers** genera ambos artefactos en sus sistemas respectivos. El cliente de escritorio se conecta al gateway local en el puerto 8080, que se inicia por separado.

## Arquitectura

```
┌─────────────────────────────────────────────────────────────────────┐
│                        CYBERROUTER AI (Core)                        │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌───────────┐  │
│  │  OpenAI-    │  │  Router     │  │  Knowledge  │  │  Creds    │  │
│  │  Compatible │──│  Engine     │──│  Base       │──│  Vault    │  │
│  │  API Gateway│  │  (Cascade)  │  │  (MITRE/    │  │  (BYOK)   │  │
│  └─────────────┘  └─────────────┘  │   CVE/Kill  │  └───────────┘  │
│         │                │         │   Chain)    │        │        │
│         ▼                ▼         └─────────────┘        ▼        │
│  ┌─────────────────────────────────────────────────────────────┐  │
│  │              MODEL REGISTRY (NVIDIA NIM + Local)            │  │
│  │  ultra-light (3B-8B)  │  intermediate (12B-32B)  │ complex │  │
│  │  Triaje logs 24/7     │  Correlación/Code        │  IR/DFIR│  │
│  └─────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

## Endpoints (OpenAI-compatible)

| Method | Path | Description |
|--------|------|-------------|
| `GET`  | `/health` | Health check + model count |
| `GET`  | `/v1/models` | List available models with tier/role metadata |
| `POST` | `/v1/chat/completions` | Main gateway — auto-routes cascade + escalation |
| `POST` | `/v1/cyberrouter/recommend` | Hardware + task → architecture recommendation |
| `GET`  | `/v1/cyberrouter/knowledge/mitre/{technique_id}` | MITRE ATT&CK lookup |
| `GET`  | `/v1/cyberrouter/journal` | Local OS events (System/Application or systemd), local-only |
| `POST` | `/v1/cyberrouter/collect` | Poll SIEM connectors → cascade router → registra eventos |
| `GET`  | `/v1/cyberrouter/events` | Eventos SIEM procesados recientes con decisión de routing |

### Recolección SIEM

`POST /v1/cyberrouter/collect` consulta Suricata, Wazuh y Zeek y registra la decisión
local del enrutador para cada evento nuevo. La decisión incluye severidad, modelos
seleccionados, escalamiento y referencias MITRE cuando el enrutador las reconoce.
`GET /v1/cyberrouter/events` devuelve hasta 1.000 resultados recientes por consulta
y el estado de cada fuente. La pestaña **SIEM** muestra los 100 resultados más
recientes y permite filtrarlos por fuente y severidad. Ambas rutas son locales.

El historial, la deduplicación y la última lectura de cada fuente se guardan en
`data/siem.sqlite3` y sobreviven al reinicio. Podés cambiar la ubicación con
`CYBERROUTER_SIEM_DB`. El colector reconsulta una ventana reciente y omite lo que
ya registró. Una ráfaga que supere esa ventana todavía puede dejar eventos fuera.
Este flujo registra decisiones sin enviar eventos a NVIDIA ni disparar alertas externas.

Para activar la recolección automática, configurá `CYBERROUTER_SIEM_POLL_SECONDS`
con un intervalo de al menos 5 segundos antes de ejecutar `cyberrouter run`. El valor
predeterminado es `0` y permite recolección manual. Opcionalmente, configurá
`CYBERROUTER_SIEM_SOURCES` con las fuentes separadas por comas (por ejemplo,
`suricata,zeek`). Para una recolección manual y consulta del historial:

```bash
curl -X POST http://127.0.0.1:8080/v1/cyberrouter/collect \
  -H 'Content-Type: application/json' \
  -d '{"sources": ["suricata", "zeek"], "limit": 50}'

curl http://127.0.0.1:8080/v1/cyberrouter/events?limit=20
```

## Help Us

<div align="center">

**Human-Centered SOC Assistance**

---

**No analyst should face uncertainty alone.**

Ningún analista debería enfrentar la incertidumbre en soledad.

---

**AI assists. Human verifies. Human decides.**

**∞**

NEXTGENAI LABS · CYBERROUTER AI

</div>


**La IA ayuda, pero el humano decide.** Help Us es una pestaña independiente
que muestra eventos SIEM de severidad alerta o crítica y decisiones que sugieren
escalamiento. Configurá las fuentes y `CYBERROUTER_SIEM_POLL_SECONDS` para detectar
eventos automáticamente. El tablero se refresca cada 3 segundos y distingue
fuentes atrasadas, fallos de lectura y fuentes todavía sin datos.

La consola de Help Us acepta `estado`, `puertos` y `eventos`. Con un modelo NVIDIA
seleccionado también acepta preguntas en lenguaje natural. Al enviar la pregunta,
NVIDIA propone cuáles de las tres lecturas locales ejecutar. El gateway valida la
selección y ejecuta los recolectores en paralelo. La consola identifica al senior
y a cada agente de lectura, y muestra la hora y duración de cada observación. Si una lectura
falla, puede mostrar la última observación válida durante la vida del gateway.
La escucha TCP es local. Confirmar exposición pública requiere evidencia del
borde. En Linux, el inventario de escuchas usa `ss` y la vista de eventos usa
systemd. Los recolectores conservan los resultados en el equipo local, incluso
cuando NVIDIA se usa para planificar.

El operador puede guardar una decisión. Help Us la recupera como antecedente
para otros eventos de la misma fuente y regla. El análisis con NVIDIA se inicia
al elegir un agente, un modelo y enviar un extracto escrito por el operador.
Las decisiones y la evidencia del tablero permanecen locales en SQLite.

## CASCADE ARCHITECTURE

- **Triaje primario**: Nemotron 3.5 Bolt E4B.
- **Escalamiento de triaje**: Nemotron 3.5 Super VL, cuando las reglas del enrutador detectan una alerta que requiere revisión adicional.
- El colector SIEM registra la decisión localmente. El endpoint de chat ejecuta la inferencia cuando el operador o un cliente envía una consulta.
- **Knowledge fusion**: MITRE ATT&CK (STIX 2.1), CVE/NVD, Cyber Kill Chain stages embedded for RAG

## Model Tiers

| Tier | Models | Use Case | VRAM |
|------|--------|----------|------|
| **ultra-light** | Llama 3.2 3B, Llama 3.1 8B | 24/7 log triage, SSH brute force, edge | 4-10GB |
| **intermediate** | Mistral NeMo 12B, Qwen 2.5 Coder 32B | Correlation, code audit, Sigma/YARA gen | 12-24GB |
| **complex** | Llama 3.3 70B | IR commander, DFIR, MITRE ATT&CK mapping | 48-80GB (Cloud) |
| **catalogo** | ZySec SecurityLLM | Defensa autónoma local vía Ollama, sin API key | 5 GB VRAM (local) |

## Connectors (Daemons)

- `monitor_nocturno_ssh.py` — tail auth.log → cascade router → Telegram/webhook alert
- `correlator_multi_source.py` — multi-source event correlation (Suricata/Wazuh/Zeek) via Mistral NeMo 12B

## License

MIT — see LICENSE file.

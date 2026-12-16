# CyberRouter AI — Configuration

Para habilitar el chat en una instalación local, seguí la [guía de configuración de NVIDIA_API_KEY para Windows, Linux y macOS](../README.md#3-configurá-tu-clave-nvidia-para-usar-el-chat).

# See src/cyberrouter/core/config.py for defaults.

# Environment variables (can be overridden at runtime):
#   NVIDIA_API_KEY:          Your NVIDIA NIM API key (starts with nvapi-)
#   CYBERROUTER_URL:         Gateway endpoint (default: http://localhost:8080/v1)
#   CYBERROUTER_KEY:         Token propio del gateway para clientes API y daemons. Gener? uno aleatorio.
#   TELEGRAM_BOT_TOKEN:      Telegram bot token for alerts
#   TELEGRAM_CHAT_ID:        Telegram chat ID for alerts
#   LOG_LEVEL:               DEBUG | INFO | WARNING | ERROR

# Model routing policies are defined in GatewayConfig.task_models.
# Edit the dict in core/config.py to change primary/escalation models per task.

# Knowledge base: MITRE ATT&CK, CVE/NVD, Cyber Kill Chain loaders are in
# src/cyberrouter/knowledge/base_knowledge.py. In production, connect to
# a vector DB (Qdrant/Chroma) for semantic search over STIX 2.1 feeds.

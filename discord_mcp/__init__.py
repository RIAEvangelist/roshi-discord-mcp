"""Roshi's Discord MCP — 100% Local-First Discord Integration (TWiN's Bridge Web, Bot/OAuth2 API, Webhooks & GDPR Importer)."""

from __future__ import annotations

__version__ = "0.1.0"
SERVICE_ID = "roshi-discord-mcp"
SERVICE_NAME = "Roshi's Discord MCP"
CANONICAL_HOSTNAME = "roshi.discord.local"
CANONICAL_URL = f"https://{CANONICAL_HOSTNAME}"
DEFAULT_DASHBOARD_PORT = 8823
DEFAULT_MCP_HTTP_PORT = 8923

SUPPORTED_MODES: tuple[str, ...] = (
    "web",
    "bot_api",
    "oauth2",
    "webhook",
    "gdpr_export",
)

CHANNEL_TYPES: tuple[str, ...] = (
    "text",
    "dm",
    "group_dm",
    "thread",
    "forum",
    "forum_post",
    "announcement",
    "voice_text",
)

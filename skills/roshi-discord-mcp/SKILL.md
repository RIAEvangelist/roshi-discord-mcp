---
name: roshi-discord-mcp
description: >-
  100% local-first Discord MCP covering Discord Web (TWiN's Bridge MV3), official Bot &
  OAuth2 REST APIs, DPAPI-encrypted Webhooks, and offline Discord GDPR ZIP/JSON/CSV package
  imports — with servers/guilds, channels, threads, forum posts, DMs, attachments, reactions,
  watch rules, SHA-256 SQLite FTS5 vault, and dry-run-safe Studio dashboard (`https://roshi.discord.local/`).
  Use when connecting Discord, syncing servers/channels/DMs/forums, searching Discord archives,
  importing Discord GDPR exports, or safely staging/sending Discord messages or webhooks.
---

# Roshi's Discord MCP

Roshi's Discord MCP connects **Hermes, OpenClaw, Antigravity, Claude Code, Codex, VS Code / Copilot, and local CLI scripts** to Discord while keeping 100% of your data, tokens, and SHA-256 archives strictly on hardware you control.

## Hybrid Connection Modes
- **Discord Web (`web`)** — Connects via **TWiN's Bridge MV3** (`connect_discord_browser`) with zero CDP prompts.
- **Official Bot & OAuth2 REST API (`bot_api` / `oauth2`)** — Encrypts tokens locally via DPAPI/PBKDF2 (`store_discord_api_credentials`) to sync guilds, channels, active threads, forum posts, and messages.
- **Webhooks (`webhook`)** — Stores webhook URLs encrypted (`register_discord_webhook`) and sends dry-run-gated webhook payloads (`send_discord_webhook`).
- **Offline GDPR Package Importer (`gdpr_export`)** — Imports official Discord "Request all of my Data" `.zip` packages, folders, `.json`, and `.csv` logs (`import_discord_gdpr_package`).

## Core Workflows
1. **Diagnostics**: Call `discord_doctor()` to inspect TWiN's Bridge readiness, vault counts, policy, and Roshi ecosystem status.
2. **Connect & Sync**: Call `connect_discord_browser()` or `store_discord_api_credentials(...)`, then `sync_discord(...)`.
3. **Search & Browse**: Call `list_guilds()`, `list_channels()`, `get_channel_messages()`, and `search_discord_vault(query=...)`.
4. **Dry-Run-Gated Outbound Actions**: Always call `send_discord_message`, `create_forum_post_or_thread`, `send_discord_webhook`, or `manage_reaction` with `dry_run=True` first; confirm exact target and text with the user before passing `dry_run=False, confirm=True`.
5. **Studio Dashboard**: Call `open_dashboard()` to open `https://roshi.discord.local/` in a chromeless desktop app window (with resizable/collapsible rails, Theater & Fullscreen modes, and opt-in Intranet QR sharing via `manage_hosting`).

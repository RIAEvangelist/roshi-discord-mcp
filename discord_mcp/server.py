"""Roshi's Discord MCP — FastMCP Server (stdio & Streamable HTTP).

100% local-first Discord integration covering TWiN's Bridge Web sessions,
official Discord Bot / OAuth2 REST API, DPAPI-encrypted Webhooks, and offline
Discord GDPR ZIP/JSON/CSV package imports into a SHA-256 SQLite FTS5 vault.
"""

from __future__ import annotations

import json
import sys
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:  # pragma: no cover - mcp 1.x fallback
    from mcp.server.fastmcp import FastMCP

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, SUPPORTED_MODES, __version__
from .config import get_service_root
from .desktop_app import open_dashboard_window
from .discord_api import (
    DiscordRestClient,
    store_discord_credentials,
    store_webhook_credentials,
)
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .importers import import_discord_export
from .live_browser import DiscordBrowserController, get_browser_diagnostics
from .policy import load_policy, save_policy
from .process_identity import apply_current_process_identity
from .roshi_ecosystem import ensure_service_started_via_server_manager, get_ecosystem_status
from .vault import DiscordVault

mcp = FastMCP(
    name=SERVICE_ID,
    instructions=(
        "Roshi's Discord MCP — 100% local-first Discord integration (TWiN's Bridge Web, "
        "Bot/OAuth2 REST API, Webhooks, and Offline GDPR ZIP/JSON/CSV Importer). "
        "Always preview outbound messages, threads, forum posts, reactions, edits/deletes, "
        "and webhook posts with dry_run=True first, and confirm exact target and text with the "
        "user before passing dry_run=False, confirm=True. Never leak tokens or webhook URLs."
    ),
)

_VAULT = DiscordVault()
_REST = DiscordRestClient(vault=_VAULT)
_BROWSER = DiscordBrowserController(vault=_VAULT)


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str)


@mcp.tool()
def discord_doctor() -> str:
    """Inspect Roshi's Discord MCP health, storage paths, TWiN's Bridge readiness, vault counts, policy, and ecosystem status."""
    return _json(
        {
            "service_id": SERVICE_ID,
            "service_name": SERVICE_NAME,
            "version": __version__,
            "canonical_url": f"{CANONICAL_URL}/",
            "supported_modes": list(SUPPORTED_MODES),
            "storage_root": str(get_service_root()),
            "vault": _VAULT.get_stats(),
            "hosting": get_hosting_status(),
            "browser": get_browser_diagnostics(),
            "ecosystem": get_ecosystem_status(),
            "policy": load_policy().to_dict(),
        }
    )


@mcp.tool()
def list_accounts(auth_mode: str | None = None) -> str:
    """List connected Discord accounts across TWiN's Bridge web sessions, Bot API, OAuth2, and GDPR exports."""
    return _json({"accounts": _VAULT.list_accounts(auth_mode=auth_mode)})


@mcp.tool()
def connect_discord_browser(
    browser_id: str | None = None,
    profile_directory: str | None = None,
    account_hint: str | None = None,
) -> str:
    """Connect to Discord Web (discord.com/app) via TWiN's Bridge MV3 first with zero CDP prompts."""
    return _json(
        _BROWSER.connect_discord_browser(
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
    )


@mcp.tool()
def store_discord_api_credentials(
    account_id: str,
    auth_mode: str,
    token: str,
    client_id: str = "",
    client_secret: str = "",
    display_name: str = "",
    handle: str = "",
) -> str:
    """Encrypt (DPAPI/PBKDF2) and store official Discord Bot ('bot_api') or OAuth2 ('oauth2') credentials locally."""
    return _json(
        store_discord_credentials(
            account_id=account_id,
            auth_mode=auth_mode,
            token=token,
            client_id=client_id,
            client_secret=client_secret,
            display_name=display_name,
            handle=handle,
            vault=_VAULT,
        )
    )


@mcp.tool()
def verify_discord_api_account(account_id: str) -> str:
    """Verify stored Discord Bot or OAuth2 token against Discord REST API v10 (/users/@me & /users/@me/guilds)."""
    return _json(_REST.verify_account(account_id))


@mcp.tool()
def register_discord_webhook(
    webhook_id: str,
    name: str,
    webhook_url: str,
    guild_id: str = "",
    channel_id: str = "",
    channel_name: str = "",
) -> str:
    """Encrypt and register a Discord Webhook URL locally (never exposes raw webhook secret in vault or logs)."""
    return _json(
        store_webhook_credentials(
            webhook_id=webhook_id,
            name=name,
            webhook_url=webhook_url,
            guild_id=guild_id,
            channel_id=channel_id,
            channel_name=channel_name,
            vault=_VAULT,
        )
    )


@mcp.tool()
def sync_discord(
    mode: str = "web",
    account_id: str = "",
    guild_id: str | None = None,
    channel_id: str | None = None,
    limit: int = 30,
) -> str:
    """Sync Discord servers, channels, threads, forum posts, DMs & messages into the local FTS5 vault ('web' or 'api')."""
    if mode.strip().lower() in ("api", "bot_api", "oauth2"):
        if not account_id:
            raise ValueError("account_id is required for mode='api'.")
        if channel_id:
            return _json(_REST.sync_channel_messages(account_id, channel_id, limit=limit))
        return _json(_REST.sync_guilds_and_channels(account_id, guild_id=guild_id, message_limit=limit))
    return _json(_BROWSER.sync_browser_discord(limit=limit))


@mcp.tool()
def list_guilds(account_id: str | None = None) -> str:
    """List vaulted Discord servers (guilds)."""
    return _json({"guilds": _VAULT.list_guilds(account_id=account_id)})


@mcp.tool()
def list_channels(
    guild_id: str | None = None,
    channel_type: str | None = None,
    is_dm: bool | None = None,
    limit: int = 100,
) -> str:
    """List vaulted Discord channels, DMs, group DMs, threads, forums, and forum posts."""
    return _json({"channels": _VAULT.list_channels(guild_id=guild_id, channel_type=channel_type, is_dm=is_dm, limit=limit)})


@mcp.tool()
def get_channel_messages(channel_id: str, limit: int = 100) -> str:
    """Read messages inside a vaulted Discord channel, DM, thread, or forum post."""
    return _json({"channel_id": channel_id, "messages": _VAULT.get_messages(channel_id, limit=limit)})


@mcp.tool()
def search_discord_vault(
    query: str,
    guild_id: str | None = None,
    channel_id: str | None = None,
    item_type: str | None = None,
    limit: int = 30,
) -> str:
    """Full-text FTS5 search across all locally vaulted Discord messages, threads, and forum posts."""
    return _json(
        {
            "query": query,
            "results": _VAULT.search(query, guild_id=guild_id, channel_id=channel_id, item_type=item_type, limit=limit),
        }
    )


@mcp.tool()
def send_discord_message(
    channel_id: str,
    body: str,
    account_id: str = "",
    mode: str = "auto",
    reply_to_message_id: str = "",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Send a Discord channel or DM message (Bot/OAuth2 API or TWiN's Bridge Web). ALWAYS defaults to dry_run=True; requires dry_run=False, confirm=True."""
    eff_mode = mode.strip().lower()
    use_api = eff_mode in ("api", "bot_api", "oauth2") or (eff_mode == "auto" and bool(account_id))
    if use_api:
        return _json(
            _REST.send_message(
                account_id=account_id,
                channel_id=channel_id,
                body=body,
                reply_to_message_id=reply_to_message_id,
                dry_run=dry_run,
                confirm=confirm,
            )
        )
    return _json(
        _BROWSER.send_browser_message(
            channel_url_or_id=channel_id,
            body=body,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def create_forum_post_or_thread(
    account_id: str,
    channel_id: str,
    title: str,
    body: str,
    applied_tags: list[str] | None = None,
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Create a Discord thread or Forum post. ALWAYS defaults to dry_run=True; requires dry_run=False, confirm=True."""
    return _json(
        _REST.create_thread_or_forum_post(
            account_id=account_id,
            channel_id=channel_id,
            title=title,
            body=body,
            applied_tags=applied_tags,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def send_discord_webhook(
    webhook_id: str,
    body: str,
    username: str = "",
    thread_id: str = "",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Send a message via a locally encrypted Discord Webhook. ALWAYS defaults to dry_run=True; requires dry_run=False, confirm=True."""
    return _json(
        _REST.send_webhook(
            webhook_id=webhook_id,
            body=body,
            username=username,
            thread_id=thread_id,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def manage_reaction(
    account_id: str,
    channel_id: str,
    message_id: str,
    emoji: str,
    action: str = "add",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Add or remove a Discord reaction. ALWAYS defaults to dry_run=True; requires dry_run=False, confirm=True."""
    return _json(
        _REST.manage_reaction(
            account_id=account_id,
            channel_id=channel_id,
            message_id=message_id,
            emoji=emoji,
            action=action,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def import_discord_gdpr_package(source_path: str, account_id: str = "") -> str:
    """Import an official Discord GDPR Data Package (.zip or folder) or JSON/CSV export into the local SHA-256 FTS5 vault."""
    return _json(import_discord_export(_VAULT, source_path, account_id=account_id))


@mcp.tool()
def export_discord_archive(
    guild_id: str | None = None,
    channel_id: str | None = None,
    label: str = "discord-archive",
) -> str:
    """Export a SHA-256 verified archive bundle (JSON, CSV, Markdown + manifest.json) to `<TWiN/Roshi-MCP>/discord/exports/`."""
    return _json(_VAULT.export_archive_bundle(guild_id=guild_id, channel_id=channel_id, label=label))


@mcp.tool()
def manage_watch_rules(
    action: str = "list",
    rule_id: str | None = None,
    name: str = "",
    guild_id: str = "",
    channel_id: str = "",
    keyword: str = "",
    author_filter: str = "",
    enabled: bool = True,
) -> str:
    """Manage local watch rules for Discord messages (action='list' | 'add' | 'toggle' | 'delete')."""
    act = action.strip().lower()
    if act == "add":
        return _json(
            {
                "rule": _VAULT.add_watch_rule(
                    name=name or f"Watch {keyword or author_filter}",
                    guild_id=guild_id,
                    channel_id=channel_id,
                    keyword=keyword,
                    author_filter=author_filter,
                )
            }
        )
    if act == "toggle" and rule_id:
        return _json({"updated": _VAULT.toggle_watch_rule(rule_id, enabled), "rule_id": rule_id})
    if act == "delete" and rule_id:
        return _json({"deleted": _VAULT.delete_watch_rule(rule_id), "rule_id": rule_id})
    return _json({"rules": _VAULT.list_watch_rules()})


@mcp.tool()
def manage_privacy_policy(
    action: str = "get",
    read_only_mode: bool | None = None,
    add_ignored_guild: str = "",
    add_ignored_channel: str = "",
    add_ignored_user: str = "",
    add_ignored_keyword: str = "",
) -> str:
    """Inspect or tighten the local Discord privacy & safety policy (cannot weaken a CLI-locked policy)."""
    pol = load_policy()
    if action.strip().lower() == "update":
        if read_only_mode is not None:
            pol.read_only_mode = bool(read_only_mode)
        if add_ignored_guild and add_ignored_guild not in pol.ignored_guilds:
            pol.ignored_guilds.append(add_ignored_guild)
        if add_ignored_channel and add_ignored_channel not in pol.ignored_channels:
            pol.ignored_channels.append(add_ignored_channel)
        if add_ignored_user and add_ignored_user not in pol.ignored_users:
            pol.ignored_users.append(add_ignored_user)
        if add_ignored_keyword and add_ignored_keyword not in pol.ignored_keywords:
            pol.ignored_keywords.append(add_ignored_keyword)
        pol = save_policy(pol, from_cli=False)
    return _json(pol.to_dict())


@mcp.tool()
def manage_hosting(action: str = "status", require_auth: bool = True, port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Manage Local-Only vs opt-in Intranet (LAN) hosting for Roshi's Discord Studio (action='status'|'enable_intranet'|'disable_intranet'|'rotate_token'|'start')."""
    act = action.strip().lower()
    if act == "enable_intranet":
        return _json(enable_intranet(require_auth=require_auth, port=port))
    if act == "disable_intranet":
        return _json(disable_intranet(port=port))
    if act == "rotate_token":
        return _json(rotate_token(port=port))
    if act == "start":
        return _json(ensure_service_started_via_server_manager(port=port))
    return _json(get_hosting_status(port=port))


@mcp.tool()
def open_dashboard(url_path: str = "/", port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Start Roshi's Discord Studio daemon (via Server Manager when online) and open `https://roshi.discord.local/` in a chromeless desktop app window."""
    return _json(open_dashboard_window(port=port, url_path=url_path))


def main() -> None:
    apply_current_process_identity(SERVICE_ID, SERVICE_NAME)
    transport = "streamable-http" if "--http" in sys.argv else "stdio"
    mcp.run(transport=transport)


if __name__ == "__main__":
    main()

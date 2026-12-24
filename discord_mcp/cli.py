"""Standalone CLI for Roshi's Discord MCP (`roshi-discord-cli`).

Supports Hermes, OpenClaw, scripts, headless automations, hosting control, and CLI-locked
privacy policy management (`policy lock` / `policy unlock`).
"""

from __future__ import annotations

import argparse
import json
from typing import Any

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, __version__
from .dashboard import serve_dashboard
from .desktop_app import open_dashboard_window
from .discord_api import DiscordRestClient
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .importers import import_discord_export
from .live_browser import DiscordBrowserController, get_browser_diagnostics
from .policy import load_policy, save_policy
from .process_identity import apply_current_process_identity
from .roshi_ecosystem import get_ecosystem_status, register_with_server_manager
from .vault import DiscordVault


def _out(data: Any) -> int:
    print(json.dumps(data, indent=2, default=str))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="roshi-discord-cli", description=f"{SERVICE_NAME} v{__version__} CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="Show system, vault, browser, and Roshi ecosystem diagnostics")
    sub.add_parser("accounts", help="List connected Discord accounts")
    sub.add_parser("guilds", help="List vaulted Discord servers (guilds)")

    p_ch = sub.add_parser("channels", help="List vaulted channels, threads, forums, and DMs")
    p_ch.add_argument("--guild-id", default=None)
    p_ch.add_argument("--type", dest="channel_type", default=None)

    p_search = sub.add_parser("search", help="Full-text FTS5 search across the local Discord vault")
    p_search.add_argument("query", help="Search query")
    p_search.add_argument("--guild-id", default=None)
    p_search.add_argument("--channel-id", default=None)
    p_search.add_argument("--limit", type=int, default=30)

    p_sync = sub.add_parser("sync", help="Sync Discord into the local vault")
    p_sync.add_argument("--mode", choices=["web", "api"], default="web")
    p_sync.add_argument("--account-id", default="")
    p_sync.add_argument("--guild-id", default=None)
    p_sync.add_argument("--limit", type=int, default=30)

    p_imp = sub.add_parser("import", help="Import an offline Discord GDPR ZIP/folder/JSON/CSV package")
    p_imp.add_argument("source_path")
    p_imp.add_argument("--account-id", default="")

    p_exp = sub.add_parser("export", help="Export a SHA-256 verified archive bundle")
    p_exp.add_argument("--guild-id", default=None)
    p_exp.add_argument("--channel-id", default=None)
    p_exp.add_argument("--label", default="discord-archive")

    p_pol = sub.add_parser("policy", help="Inspect or lock/unlock the local Discord privacy policy")
    p_pol.add_argument("action", choices=["show", "lock", "unlock", "read-only-on", "read-only-off"])

    p_host = sub.add_parser("hosting", help="Manage Local-Only / Intranet hosting and Studio dashboard")
    p_host.add_argument(
        "action",
        choices=["status", "start", "enable-intranet", "disable-intranet", "rotate-token", "open-dashboard", "register"],
    )
    p_host.add_argument("--port", type=int, default=DEFAULT_DASHBOARD_PORT)

    return p


def main(argv: list[str] | None = None) -> int:
    apply_current_process_identity(SERVICE_ID, SERVICE_NAME)
    args = build_parser().parse_args(argv)
    vault = DiscordVault()

    if args.cmd == "doctor":
        return _out(
            {
                "service_id": SERVICE_ID,
                "version": __version__,
                "canonical_url": f"{CANONICAL_URL}/",
                "vault": vault.get_stats(),
                "hosting": get_hosting_status(),
                "browser": get_browser_diagnostics(),
                "ecosystem": get_ecosystem_status(),
                "policy": load_policy().to_dict(),
            }
        )

    if args.cmd == "accounts":
        return _out({"accounts": vault.list_accounts()})

    if args.cmd == "guilds":
        return _out({"guilds": vault.list_guilds()})

    if args.cmd == "channels":
        return _out({"channels": vault.list_channels(guild_id=args.guild_id, channel_type=args.channel_type)})

    if args.cmd == "search":
        return _out(
            {
                "results": vault.search(
                    args.query,
                    guild_id=args.guild_id,
                    channel_id=args.channel_id,
                    limit=args.limit,
                )
            }
        )

    if args.cmd == "sync":
        if args.mode == "api":
            return _out(DiscordRestClient(vault=vault).sync_guilds_and_channels(args.account_id, guild_id=args.guild_id, message_limit=args.limit))
        return _out(DiscordBrowserController(vault=vault).sync_browser_discord(limit=args.limit))

    if args.cmd == "import":
        return _out(import_discord_export(vault, args.source_path, account_id=args.account_id))

    if args.cmd == "export":
        return _out(vault.export_archive_bundle(guild_id=args.guild_id, channel_id=args.channel_id, label=args.label))

    if args.cmd == "policy":
        pol = load_policy()
        if args.action == "lock":
            pol.locked = True
            pol = save_policy(pol, from_cli=True)
        elif args.action == "unlock":
            pol.locked = False
            pol = save_policy(pol, from_cli=True)
        elif args.action == "read-only-on":
            pol.read_only_mode = True
            pol = save_policy(pol, from_cli=True)
        elif args.action == "read-only-off":
            pol.read_only_mode = False
            pol = save_policy(pol, from_cli=True)
        return _out(pol.to_dict())

    if args.cmd == "hosting":
        if args.action == "status":
            return _out(get_hosting_status(port=args.port))
        if args.action == "enable-intranet":
            return _out(enable_intranet(port=args.port))
        if args.action == "disable-intranet":
            return _out(disable_intranet(port=args.port))
        if args.action == "rotate-token":
            return _out(rotate_token(port=args.port))
        if args.action == "register":
            return _out(register_with_server_manager(port=args.port))
        if args.action == "open-dashboard":
            return _out(open_dashboard_window(port=args.port))
        if args.action == "start":
            serve_dashboard(port=args.port, blocking=True)
            return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

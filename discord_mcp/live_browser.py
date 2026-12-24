"""Live Discord Web Browser Controller — TWiN's Bridge MV3 first.

Follows Roshi's `roshi-google-web-signin.md` & `mcp-auth-attention.md` standards:
  1. Always tries **TWiN's Bridge MV3 extension** (`ensure_twin_bridge_session(..., raise_if_installed=True)`)
     first so there are ZERO "Allow remote debugging?" prompts and ZERO browser freezes.
  2. Extracts guilds, channels/DMs, forum posts, and messages (including attachment-only
     and embed-only messages!) into `DiscordVault`.
  3. Injects Roshi's "Under Agent Control" indicator while driving a tab and clears cleanly.
  4. Never collects passwords or bypasses 2FA/CAPTCHAs — reports honest `needs_user_login`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from . import SERVICE_ID, SERVICE_NAME
from .browser_profiles import (
    discover_browser_profiles,
    find_browser_executable,
    resolve_profile_for_account,
)
from .config import DISCORD_WEB_URL, ensure_private_dir, get_default_config_dir, get_shared_dir
from .policy import DiscordPolicy, load_policy
from .roshi_ecosystem import notify_speech
from .twin_bridge_client import (
    TwinBridgeClient,
    TwinBridgeInstalledButUnavailableError,
    ensure_twin_bridge_session,
    get_twin_bridge_status,
)
from .vault import DiscordVault

AUTH_PREFS_FILENAME = "auth_preferences.json"
_DISCORD_MATCH_PREFIXES = [
    "https://discord.com/",
    "https://ptb.discord.com/",
    "https://canary.discord.com/",
]
_LOGIN_URL_HINTS = ("/login", "/register")


def get_preferred_browser(config_dir: Path | None = None) -> dict[str, Any]:
    for base in (Path(config_dir or get_default_config_dir()), get_shared_dir()):
        p = base / AUTH_PREFS_FILENAME
        if p.is_file():
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    return raw
            except Exception:
                pass
    return {"preferred_browser": "chrome", "profile_directory": ""}


def set_preferred_browser(
    browser_id: str,
    *,
    profile_directory: str = "",
    config_dir: Path | None = None,
) -> dict[str, Any]:
    data = get_preferred_browser(config_dir)
    data["preferred_browser"] = str(browser_id or "chrome").strip().lower()
    if profile_directory:
        data["profile_directory"] = profile_directory
    path = ensure_private_dir(Path(config_dir or get_default_config_dir())) / AUTH_PREFS_FILENAME
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data


def get_browser_diagnostics(
    *,
    browser_id: str | None = None,
    profile_directory: str | None = None,
    config_dir: Path | None = None,
) -> dict[str, Any]:
    prefs = get_preferred_browser(config_dir)
    eff_browser = (browser_id or prefs.get("preferred_browser") or "chrome").strip().lower()
    eff_profile = (profile_directory or prefs.get("profile_directory") or "").strip()
    browsers = [
        {"id": bid, "name": label, "installed": bool(find_browser_executable(bid))}
        for bid, label in (("chrome", "Google Chrome"), ("msedge", "Microsoft Edge"), ("brave", "Brave"), ("chromium", "Chromium"))
        if find_browser_executable(bid)
    ] or [{"id": "chrome", "name": "Google Chrome", "installed": False}]
    profiles = discover_browser_profiles(eff_browser)
    bridge = get_twin_bridge_status(
        browser_id=eff_browser,
        profile_directory=eff_profile or None,
        mcp_id=SERVICE_ID,
    )
    return {
        "preferred_browser": eff_browser,
        "preferred_profile": eff_profile,
        "installed_browsers": browsers,
        "profiles": profiles,
        "twin_bridge": {
            "server_manager_online": bool(bridge.get("server_manager_online")),
            "extension_installed": bool(bridge.get("extension_installed")),
            "connected": bool(bridge.get("connected")),
            "active_session_count": int(bridge.get("active_session_count") or 0),
        },
        "cdp_idle_detach_sec": int(os.environ.get("ROSHI_CDP_IDLE_DETACH_SEC") or 20),
    }


class DiscordBrowserController:
    """Live Discord Web session manager powered by TWiN's Bridge MV3."""

    def __init__(
        self,
        *,
        vault: DiscordVault | None = None,
        config_dir: Path | None = None,
        policy: DiscordPolicy | None = None,
    ) -> None:
        self.config_dir = config_dir
        self.vault = vault or DiscordVault(config_dir=config_dir)
        self._policy_override = policy

    def _policy(self) -> DiscordPolicy:
        return self._policy_override if self._policy_override is not None else load_policy(self.config_dir)

    def _resolve_target(
        self,
        *,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> tuple[str, str]:
        prefs = get_preferred_browser(self.config_dir)
        bid = (browser_id or prefs.get("preferred_browser") or "chrome").strip().lower()
        pdir = (profile_directory or prefs.get("profile_directory") or "").strip()
        if not pdir and account_hint:
            resolved = resolve_profile_for_account(browser_id=bid, account_hint=account_hint, mcp_id=SERVICE_ID)
            if isinstance(resolved, dict) and resolved.get("profile_directory"):
                pdir = str(resolved["profile_directory"])
        return bid, pdir

    def _open_bridge_page(
        self,
        *,
        target_url: str = DISCORD_WEB_URL,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        status_text: str = "Syncing Discord…",
        activate: bool = False,
    ) -> tuple[TwinBridgeClient, Any, dict[str, Any]]:
        bid, pdir = self._resolve_target(
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
        session = ensure_twin_bridge_session(
            target_url,
            browser_id=bid,
            profile_directory=pdir or None,
            account_hint=account_hint,
            mcp_id=SERVICE_ID,
            wait_seconds=18.0,
            wake_if_closed=True,
            raise_if_installed=True,
        )
        if session is None:
            raise RuntimeError(
                f"TWiN's Bridge is not active for {bid} ({pdir or 'Default'}). "
                "Install/enable TWiN's Bridge or open your browser signed into Discord."
            )
        client = TwinBridgeClient(
            mcp_id=SERVICE_ID,
            session_id=str(session.get("session_id") or ""),
            browser_id=bid,
            profile_directory=pdir,
            account_hint=account_hint or "",
        )
        _ctx, page, _opened = client.open_context_and_page(
            target_url,
            match_prefixes=_DISCORD_MATCH_PREFIXES,
            activate=activate,
            service_name=SERVICE_NAME,
            status_text=status_text,
        )
        return client, page, session

    def connect_discord_browser(
        self,
        *,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        activate_tab: bool = False,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mode_allowed("web")
        bid, pdir = self._resolve_target(
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
        try:
            _client, page, session = self._open_bridge_page(
                browser_id=bid,
                profile_directory=pdir,
                account_hint=account_hint,
                status_text="Checking Discord Session…",
                activate=activate_tab,
            )
        except TwinBridgeInstalledButUnavailableError as exc:
            notify_speech(
                f"Roshi, Discord MCP needs {bid} open with TWiN's Bridge active to connect.",
                priority="high",
            )
            return {
                "status": "needs_bridge_attention",
                "browser": bid,
                "profile_directory": pdir,
                "error": str(exc),
            }
        except Exception as exc:
            return {
                "status": "browser_unavailable",
                "browser": bid,
                "profile_directory": pdir,
                "error": str(exc),
                "web_url": DISCORD_WEB_URL,
            }

        cur_url = page.url
        if any(h in cur_url.lower() for h in _LOGIN_URL_HINTS):
            notify_speech(f"Roshi, Discord Web needs you to sign in inside {bid}.", priority="high")
            return {
                "status": "needs_user_login",
                "browser": bid,
                "profile_directory": pdir,
                "current_url": cur_url,
                "message": f"Please finish signing into Discord in your open {bid} window, then retry.",
            }

        profile_name = str(session.get("profile_email") or session.get("profile_name") or pdir or "default")
        account = self.vault.upsert_account(
            auth_mode="web",
            handle=profile_name,
            display_name=f"Discord Web ({profile_name})",
            connection_mode="twin_bridge",
            profile_directory=pdir,
            browser_id=bid,
            status="connected",
            metadata={"last_url": cur_url},
        )
        return {
            "status": "connected",
            "connection_mode": "twin_bridge",
            "account": account,
            "current_url": cur_url,
        }

    def sync_browser_discord(
        self,
        *,
        target_url: str = DISCORD_WEB_URL,
        limit: int = 30,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> dict[str, Any]:
        """Extract visible Discord servers, channels/DMs, and messages (including media-only) via TWiN's Bridge."""
        pol = self._policy()
        pol.assert_mode_allowed("web")
        try:
            _client, page, session = self._open_bridge_page(
                target_url=target_url,
                browser_id=browser_id,
                profile_directory=profile_directory,
                account_hint=account_hint,
                status_text="Syncing Discord Web…",
                activate=False,
            )
        except Exception as exc:
            return {"status": "sync_unavailable", "error": str(exc)}

        cur_url = page.url
        if any(h in cur_url.lower() for h in _LOGIN_URL_HINTS):
            return {"status": "needs_user_login", "current_url": cur_url}

        account_id = f"web:{str(session.get('profile_directory') or 'default').lower().replace(' ', '_')}"
        self.vault.upsert_account(
            account_id=account_id,
            auth_mode="web",
            display_name="Discord Web (Live Browser)",
            connection_mode="twin_bridge",
            profile_directory=str(session.get("profile_directory") or ""),
            browser_id=str(session.get("browser") or "chrome"),
            status="connected",
        )

        js_extract = """
        (arg) => {
          const lim = arg.limit || 30;
          const guilds = [];
          document.querySelectorAll('[data-list-item-id^="guildsnav___"]').forEach((el) => {
            const name = (el.getAttribute('aria-label') || el.innerText || '').trim();
            const rawId = (el.getAttribute('data-list-item-id') || '').replace('guildsnav___', '');
            if (name && rawId && !['home', 'create-join-button', 'guild-discover-button'].includes(rawId)) {
              guilds.push({ id: rawId, name });
            }
          });
          const channels = [];
          document.querySelectorAll('[data-list-item-id^="channels___"]').forEach((el) => {
            const name = (el.getAttribute('aria-label') || el.innerText || '').trim();
            const rawId = (el.getAttribute('data-list-item-id') || '').replace('channels___', '');
            if (name && rawId) channels.push({ id: rawId, name });
          });
          const messages = [];
          const rows = document.querySelectorAll('li[id^="chat-messages-"]');
          for (const el of rows) {
            const bodyEl = el.querySelector('[id^="message-content-"]');
            const authorEl = el.querySelector('h3 span[class*="username"], [class*="username_"]');
            const timeEl = el.querySelector('time');
            const attachments = [];
            el.querySelectorAll('a[href*="cdn.discordapp.com"], img[src*="media.discordapp.net"]').forEach((a) => {
              const u = a.href || a.src || '';
              if (u) attachments.push({ url: u });
            });
            const body = bodyEl ? (bodyEl.innerText || '').trim() : '';
            if (!body && attachments.length === 0) continue;
            messages.push({
              id: (el.id || '').replace('chat-messages-', ''),
              author: authorEl ? (authorEl.innerText || '').trim() : 'Discord User',
              body,
              attachments,
              timestamp: timeEl ? (timeEl.getAttribute('datetime') || '') : ''
            });
            if (messages.length >= lim) break;
          }
          return { url: window.location.href, title: document.title, guilds: guilds.slice(0, 50), channels: channels.slice(0, 50), messages };
        }
        """
        extracted = page.evaluate(js_extract, {"limit": int(limit)}) or {}
        try:
            page.clear_indicator()
        except Exception:
            pass

        parts = str(extracted.get("url") or "").split("/channels/")
        seg = parts[1].split("/") if len(parts) > 1 else []
        ext_gid = seg[0] if len(seg) >= 1 and seg[0] != "@me" else ""
        ext_cid = seg[1] if len(seg) >= 2 else "active"
        v_gid = ""
        if ext_gid:
            vg = self.vault.upsert_guild(name=f"Server {ext_gid}", external_guild_id=ext_gid, account_id=account_id, source="web")
            v_gid = vg["guild_id"]

        synced = {"guilds": 0, "channels": 0, "messages": 0}
        for g in extracted.get("guilds") or []:
            self.vault.upsert_guild(name=str(g["name"]), external_guild_id=str(g["id"]), account_id=account_id, source="web")
            synced["guilds"] += 1
        for c in extracted.get("channels") or []:
            self.vault.upsert_channel(
                name=str(c["name"]),
                channel_type="text",
                guild_id=v_gid,
                account_id=account_id,
                external_channel_id=str(c["id"]),
            )
            synced["channels"] += 1

        v_ch = self.vault.upsert_channel(
            name=str(extracted.get("title") or ext_cid),
            channel_type="dm" if not ext_gid else "text",
            guild_id=v_gid,
            account_id=account_id,
            external_channel_id=ext_cid,
        )
        for m in extracted.get("messages") or []:
            self.vault.upsert_message(
                channel_id=v_ch["channel_id"],
                guild_id=v_gid,
                account_id=account_id,
                external_message_id=str(m.get("id") or ""),
                author_name=str(m.get("author") or "Discord User"),
                body=str(m.get("body") or ""),
                attachments=list(m.get("attachments") or []),
                sent_at=str(m.get("timestamp") or ""),
                source="web",
            )
            synced["messages"] += 1

        self.vault.mark_account_synced(account_id)
        self.vault.record_audit(
            action="sync_browser_discord",
            mode="web",
            account_id=account_id,
            dry_run=False,
            status="ok",
            summary=f"Live Discord Web sync complete: {synced}",
            details=synced,
        )
        return {"status": "synced", "account_id": account_id, "synced": synced}

    def send_browser_message(
        self,
        *,
        channel_url_or_id: str,
        body: str,
        dry_run: bool = True,
        confirm: bool = False,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed(
            "send_browser_message",
            mode="web",
            dry_run=dry_run,
            confirm=confirm,
            channel_id=channel_url_or_id,
        )
        preview = {"target": channel_url_or_id, "body": body}
        if dry_run:
            draft = self.vault.save_draft(
                kind="message",
                channel_id=channel_url_or_id,
                target_label=channel_url_or_id,
                body=body,
                status="previewed",
            )
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "draft_id": draft["draft_id"],
                "preview": preview,
                "instruction": "Review the staged draft preview and re-call with dry_run=False, confirm=True to send.",
            }

        target = channel_url_or_id if channel_url_or_id.startswith("https://") else f"https://discord.com/channels/@me/{channel_url_or_id.removeprefix('ch_')}"
        _client, page, _session = self._open_bridge_page(
            target_url=target,
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
            status_text="Sending Message…",
            activate=True,
        )
        box = page.locator('[role="textbox"][data-slate-editor="true"]').first
        box.wait_for(state="visible", timeout=15_000)
        box.fill(body)
        page.keyboard.press("Enter")
        try:
            page.clear_indicator()
        except Exception:
            pass
        self.vault.record_audit(
            action="send_browser_message",
            mode="web",
            dry_run=False,
            status="sent",
            summary=f"Sent Discord Web message to {channel_url_or_id}",
        )
        return {"status": "sent", "target": channel_url_or_id, "mode": "web"}

"""Official Discord REST API v10 (Bot / OAuth2 Bearer) & Webhook client.

Supports:
  - DPAPI / PBKDF2-HMAC-SHA256 encrypted token storage under
    `<TWiN/Roshi-MCP>/discord/state/tokens/<slug>.enc.json`.
  - Encrypted Webhook URL storage under `tokens/wh_<slug>.enc.json` (never logs raw webhook tokens).
  - Guilds (servers), channels (text, forum, announcement, voice-text), active threads,
    forum posts, messages (with attachments, embeds, reactions), and DMs.

Safety Invariants:
  - NEVER logs or returns raw Bot/OAuth2 tokens or Webhook URLs; scrubs tokens from HTTP errors.
  - All outbound mutations (`send_message`, `create_thread_or_forum_post`, `manage_reaction`,
    `edit_or_delete_message`, `send_webhook`) ALWAYS default to `dry_run=True` preview and
    require `dry_run=False, confirm=True` while enforcing `DiscordPolicy`.
"""

from __future__ import annotations

import datetime as dt
import re
import urllib.parse
from pathlib import Path
from typing import Any

import httpx

from .config import DISCORD_API_BASE_URL, ensure_private_dir, get_default_config_dir, mask_secret
from .crypto import read_encrypted_json, write_encrypted_json
from .policy import DiscordPolicy, load_policy
from .vault import DiscordVault

_TOKEN_SCRUB_RE = re.compile(
    r"(?:Bot|Bearer)\s+[A-Za-z0-9_.\-]{16,}"
    r"|https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"
    r"|\b(?:mfa\.[A-Za-z0-9_-]{20,}|[A-Za-z0-9_-]{24,34}\.[A-Za-z0-9_-]{6,8}\.[A-Za-z0-9_-]{24,})\b"
)

_CHANNEL_TYPE_MAP: dict[int, str] = {
    0: "text",
    1: "dm",
    2: "voice_text",
    3: "group_dm",
    5: "announcement",
    10: "announcement",
    11: "thread",
    12: "thread",
    15: "forum",
    16: "forum",
}


def _scrub_tokens(text: str) -> str:
    return _TOKEN_SCRUB_RE.sub("[REDACTED-DISCORD-SECRET]", str(text or ""))


def _slug(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in (value or "default").strip().lower())[:64]


def _token_path(account_id: str, config_dir: Path | None = None) -> Path:
    base = ensure_private_dir(Path(config_dir or get_default_config_dir()) / "tokens")
    return base / f"{_slug(account_id)}.enc.json"


def _webhook_path(webhook_id: str, config_dir: Path | None = None) -> Path:
    base = ensure_private_dir(Path(config_dir or get_default_config_dir()) / "tokens")
    return base / f"wh_{_slug(webhook_id)}.enc.json"


def store_discord_credentials(
    *,
    account_id: str,
    auth_mode: str,
    token: str,
    client_id: str = "",
    client_secret: str = "",
    display_name: str = "",
    handle: str = "",
    vault: DiscordVault | None = None,
    config_dir: Path | None = None,
) -> dict[str, Any]:
    """Encrypt and store Discord Bot or OAuth2 Bearer credentials locally."""
    mode = auth_mode.strip().lower()
    if mode not in ("bot_api", "oauth2", "bot"):
        raise ValueError("auth_mode must be 'bot_api' or 'oauth2'.")
    norm_mode = "bot_api" if mode == "bot" else mode
    tok = str(token or "").strip()
    if not tok:
        raise ValueError("token is required.")

    payload = {
        "account_id": account_id,
        "auth_mode": norm_mode,
        "token": tok,
        "client_id": str(client_id or "").strip(),
        "client_secret": str(client_secret or "").strip(),
        "saved_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    path = _token_path(account_id, config_dir)
    write_encrypted_json(path, payload, config_dir=config_dir)

    if vault is not None:
        vault.upsert_account(
            account_id=account_id,
            auth_mode=norm_mode,
            handle=handle,
            display_name=display_name or handle or account_id,
            connection_mode=norm_mode,
            token_configured=True,
            token_preview=tok,
            status="connected",
            metadata={"client_id": client_id},
        )
    return {
        "status": "stored_encrypted",
        "account_id": account_id,
        "auth_mode": norm_mode,
        "token_configured": True,
        "token_preview": mask_secret(tok),
        "storage_path": str(path),
    }


def load_discord_credentials(account_id: str, config_dir: Path | None = None) -> dict[str, Any]:
    path = _token_path(account_id, config_dir)
    if not path.is_file():
        raise FileNotFoundError(f"No encrypted Discord API credentials found for account {account_id!r}.")
    return read_encrypted_json(path, config_dir=config_dir)


def store_webhook_credentials(
    *,
    webhook_id: str,
    name: str,
    webhook_url: str,
    guild_id: str = "",
    channel_id: str = "",
    channel_name: str = "",
    avatar_url: str = "",
    vault: DiscordVault | None = None,
    config_dir: Path | None = None,
) -> dict[str, Any]:
    """Encrypt and store a Discord Webhook URL locally (never returns raw URL/token)."""
    url = str(webhook_url or "").strip()
    if not url.startswith("https://") or "/api/webhooks/" not in url:
        raise ValueError("webhook_url must be a valid https://discord.com/api/webhooks/... URL.")
    wid = (webhook_id or f"wh_{_slug(name)}").strip()
    masked_url = _scrub_tokens(url)
    payload = {
        "webhook_id": wid,
        "name": name,
        "webhook_url": url,
        "guild_id": guild_id,
        "channel_id": channel_id,
        "saved_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    path = _webhook_path(wid, config_dir)
    write_encrypted_json(path, payload, config_dir=config_dir)
    if vault is not None:
        vault.upsert_webhook(
            webhook_id=wid,
            name=name,
            guild_id=guild_id,
            channel_id=channel_id,
            channel_name=channel_name,
            url_preview=masked_url,
            avatar_url=avatar_url,
            status="configured",
        )
    return {
        "status": "stored_encrypted",
        "webhook_id": wid,
        "name": name,
        "url_configured": True,
        "url_preview": masked_url,
        "storage_path": str(path),
    }


def load_webhook_credentials(webhook_id: str, config_dir: Path | None = None) -> dict[str, Any]:
    path = _webhook_path(webhook_id, config_dir)
    if not path.is_file():
        raise FileNotFoundError(f"No encrypted Webhook credentials found for {webhook_id!r}.")
    return read_encrypted_json(path, config_dir=config_dir)


class DiscordRestClient:
    """HTTP client for Discord REST API v10 (Bot / OAuth2 Bearer) and Discord Webhooks."""

    def __init__(
        self,
        *,
        vault: DiscordVault | None = None,
        config_dir: Path | None = None,
        policy: DiscordPolicy | None = None,
        timeout: float = 20.0,
        client_factory: Any = None,
    ) -> None:
        self.config_dir = config_dir
        self.vault = vault or DiscordVault(config_dir=config_dir)
        self._policy_override = policy
        self.timeout = float(timeout)
        self._client_factory = client_factory

    def _policy(self) -> DiscordPolicy:
        return self._policy_override if self._policy_override is not None else load_policy(self.config_dir)

    def _auth_header(self, creds: dict[str, Any]) -> str:
        tok = str(creds["token"]).strip()
        if creds.get("auth_mode") == "oauth2":
            return f"Bearer {tok}"
        return tok if tok.startswith("Bot ") else f"Bot {tok}"

    def _request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        req_headers = {"User-Agent": "RoshiDiscordMCP/0.1.0", **(headers or {})}
        try:
            ctx_mgr = (
                self._client_factory(timeout=self.timeout)
                if self._client_factory is not None
                else httpx.Client(timeout=self.timeout)
            )
            with ctx_mgr as client:
                resp = client.request(method, url, params=params, json=json_body, headers=req_headers)
            if resp.status_code == 204 or not resp.content:
                data: Any = {}
            else:
                data = resp.json()
            if resp.status_code >= 400:
                msg = (data.get("message") if isinstance(data, dict) else None) or resp.text or f"HTTP {resp.status_code}"
                raise RuntimeError(f"Discord API error ({resp.status_code}): {_scrub_tokens(str(msg))}")
            return data
        except httpx.HTTPError as exc:
            raise RuntimeError(f"Discord API request failed: {_scrub_tokens(str(exc))}") from exc

    def _api(
        self,
        method: str,
        endpoint: str,
        creds: dict[str, Any],
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{DISCORD_API_BASE_URL}/{endpoint.lstrip('/')}"
        return self._request(
            method,
            url,
            headers={"Authorization": self._auth_header(creds)},
            params=params,
            json_body=json_body,
        )

    def verify_account(self, account_id: str) -> dict[str, Any]:
        creds = load_discord_credentials(account_id, self.config_dir)
        me = self._api("GET", "/users/@me", creds)
        guilds = self._api("GET", "/users/@me/guilds", creds) or []
        uname = str(me.get("username") or "")
        disp = str(me.get("global_name") or uname)
        self.vault.upsert_account(
            account_id=account_id,
            auth_mode=str(creds.get("auth_mode") or "bot_api"),
            handle=uname,
            display_name=disp,
            user_id=str(me.get("id") or ""),
            connection_mode=str(creds.get("auth_mode") or "bot_api"),
            status="connected",
            metadata={"guilds_count": len(guilds) if isinstance(guilds, list) else 0, "bot": bool(me.get("bot"))},
        )
        return {
            "status": "verified",
            "account_id": account_id,
            "auth_mode": creds.get("auth_mode"),
            "user": me,
            "guilds_count": len(guilds) if isinstance(guilds, list) else 0,
        }

    def sync_guilds_and_channels(
        self,
        account_id: str,
        *,
        guild_id: str | None = None,
        include_messages: bool = True,
        message_limit: int = 25,
    ) -> dict[str, Any]:
        creds = load_discord_credentials(account_id, self.config_dir)
        mode = str(creds.get("auth_mode") or "bot_api")
        pol = self._policy()
        pol.assert_allowed(mode=mode, account_id=account_id)

        guilds_raw = self._api("GET", "/users/@me/guilds", creds) or []
        if guild_id:
            clean_gid = guild_id.removeprefix("gld_")
            guilds_raw = [g for g in guilds_raw if str(g.get("id")) == clean_gid]

        synced = {"guilds": 0, "channels": 0, "threads": 0, "messages": 0}
        for g in guilds_raw:
            ext_gid = str(g.get("id") or "")
            g_name = str(g.get("name") or ext_gid)
            if pol.is_ignored(guild_id=ext_gid, guild_name=g_name):
                continue
            v_guild = self.vault.upsert_guild(
                name=g_name,
                external_guild_id=ext_gid,
                account_id=account_id,
                icon_url=str(g.get("icon") or ""),
                source=mode,
                metadata={"owner": bool(g.get("owner"))},
            )
            synced["guilds"] += 1

            channels_raw = self._api("GET", f"/guilds/{ext_gid}/channels", creds) or []
            for ch in channels_raw:
                ext_cid = str(ch.get("id") or "")
                cname = str(ch.get("name") or ext_cid)
                if pol.is_ignored(channel_id=ext_cid, channel_name=cname):
                    continue
                ctype = _CHANNEL_TYPE_MAP.get(int(ch.get("type") or 0), "text")
                v_ch = self.vault.upsert_channel(
                    name=cname,
                    channel_type=ctype,
                    guild_id=v_guild["guild_id"],
                    account_id=account_id,
                    external_channel_id=ext_cid,
                    parent_id=str(ch.get("parent_id") or ""),
                    topic=str(ch.get("topic") or ""),
                    metadata={"position": ch.get("position"), "nsfw": bool(ch.get("nsfw"))},
                )
                synced["channels"] += 1
                if include_messages and ctype in ("text", "announcement", "voice_text"):
                    res = self.sync_channel_messages(
                        account_id,
                        ext_cid,
                        limit=message_limit,
                        vault_guild_id=v_guild["guild_id"],
                        vault_channel_id=v_ch["channel_id"],
                        _creds=creds,
                    )
                    synced["messages"] += int(res.get("messages", 0))

            try:
                thr_data = self._api("GET", f"/guilds/{ext_gid}/threads/active", creds) or {}
                for th in thr_data.get("threads") or []:
                    ext_tid = str(th.get("id") or "")
                    parent = str(th.get("parent_id") or "")
                    tname = str(th.get("name") or ext_tid)
                    is_fp = bool(th.get("applied_tags"))
                    v_th = self.vault.upsert_channel(
                        name=tname,
                        channel_type="forum_post" if is_fp else "thread",
                        guild_id=v_guild["guild_id"],
                        account_id=account_id,
                        external_channel_id=ext_tid,
                        parent_id=parent,
                        applied_tags=[str(x) for x in (th.get("applied_tags") or [])],
                        archived=bool((th.get("thread_metadata") or {}).get("archived")),
                    )
                    synced["threads"] += 1
                    if include_messages:
                        res = self.sync_channel_messages(
                            account_id,
                            ext_tid,
                            limit=message_limit,
                            vault_guild_id=v_guild["guild_id"],
                            vault_channel_id=v_th["channel_id"],
                            _creds=creds,
                        )
                        synced["messages"] += int(res.get("messages", 0))
            except Exception:
                pass

        self.vault.mark_account_synced(account_id)
        self.vault.record_audit(
            action="sync_guilds_and_channels",
            mode=mode,
            account_id=account_id,
            dry_run=False,
            status="ok",
            summary=f"Synced Discord guilds/channels: {synced}",
            details=synced,
        )
        return {"status": "synced", "account_id": account_id, "mode": mode, "synced": synced}

    def sync_channel_messages(
        self,
        account_id: str,
        channel_id: str,
        *,
        limit: int = 50,
        vault_guild_id: str = "",
        vault_channel_id: str = "",
        _creds: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        creds = _creds or load_discord_credentials(account_id, self.config_dir)
        mode = str(creds.get("auth_mode") or "bot_api")
        ext_cid = channel_id.removeprefix("ch_")
        target_vcid = vault_channel_id or f"ch_{ext_cid}"
        if not self.vault.get_channel(target_vcid):
            self.vault.upsert_channel(
                channel_id=target_vcid,
                name=ext_cid,
                channel_type="text",
                guild_id=vault_guild_id,
                account_id=account_id,
                external_channel_id=ext_cid,
            )

        msgs = self._api(
            "GET",
            f"/channels/{ext_cid}/messages",
            creds,
            params={"limit": max(1, min(int(limit), 100))},
        ) or []
        count = 0
        for m in msgs:
            author = m.get("author") or {}
            attachments = [
                {
                    "id": str(a.get("id") or ""),
                    "filename": str(a.get("filename") or ""),
                    "url": str(a.get("url") or ""),
                    "content_type": str(a.get("content_type") or ""),
                    "size": int(a.get("size") or 0),
                }
                for a in (m.get("attachments") or [])
            ]
            reactions = [
                {
                    "emoji": (r.get("emoji") or {}).get("name") or "",
                    "count": int(r.get("count") or 1),
                    "me": bool(r.get("me")),
                }
                for r in (m.get("reactions") or [])
            ]
            ref = (m.get("message_reference") or {}).get("message_id") or ""
            self.vault.upsert_message(
                channel_id=target_vcid,
                guild_id=vault_guild_id,
                account_id=account_id,
                external_message_id=str(m.get("id") or ""),
                author_name=str(author.get("global_name") or author.get("username") or "user"),
                author_id=str(author.get("id") or ""),
                body=str(m.get("content") or ""),
                attachments=attachments,
                embeds=list(m.get("embeds") or []),
                reactions=reactions,
                reply_to_id=str(ref),
                pinned=bool(m.get("pinned")),
                sent_at=str(m.get("timestamp") or ""),
                source=mode,
                raw=m,
            )
            count += 1
        return {"status": "synced", "channel_id": target_vcid, "messages": count}

    # ── Dry-Run-Gated Outbound Mutations ─────────────────────────────────────

    def send_message(
        self,
        *,
        account_id: str,
        channel_id: str,
        body: str,
        reply_to_message_id: str = "",
        embeds: list[dict[str, Any]] | None = None,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed(
            "send_message",
            mode="bot_api",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            channel_id=channel_id,
        )
        ext_cid = channel_id.removeprefix("ch_")
        preview = {
            "account_id": account_id,
            "channel_id": ext_cid,
            "body": body,
            "reply_to_message_id": reply_to_message_id,
            "embeds_count": len(embeds or []),
        }
        if dry_run:
            draft = self.vault.save_draft(
                account_id=account_id,
                kind="reply" if reply_to_message_id else "message",
                channel_id=ext_cid,
                body=body,
                status="previewed",
                metadata={"reply_to_message_id": reply_to_message_id},
            )
            self.vault.record_audit(
                action="send_message",
                mode="bot_api",
                account_id=account_id,
                dry_run=True,
                status="preview",
                summary=f"Dry-run preview staged as draft {draft['draft_id']} for channel {ext_cid}",
                details=preview,
            )
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "draft_id": draft["draft_id"],
                "preview": preview,
                "instruction": "Review the staged message preview and re-call with dry_run=False, confirm=True to send.",
            }

        creds = load_discord_credentials(account_id, self.config_dir)
        payload: dict[str, Any] = {"content": body}
        if embeds:
            payload["embeds"] = embeds
        if reply_to_message_id:
            payload["message_reference"] = {"message_id": reply_to_message_id.removeprefix("msg_")}
        res = self._api("POST", f"/channels/{ext_cid}/messages", creds, json_body=payload)
        self.vault.upsert_message(
            channel_id=f"ch_{ext_cid}",
            account_id=account_id,
            external_message_id=str(res.get("id") or ""),
            author_name=(res.get("author") or {}).get("username") or account_id,
            direction="outbound",
            body=body,
            embeds=embeds or [],
            reply_to_id=reply_to_message_id,
            sent_at=str(res.get("timestamp") or ""),
            source=str(creds.get("auth_mode") or "bot_api"),
            raw=res,
        )
        self.vault.record_audit(
            action="send_message",
            mode=str(creds.get("auth_mode") or "bot_api"),
            account_id=account_id,
            dry_run=False,
            status="sent",
            summary=f"Sent Discord message {res.get('id')} to channel {ext_cid}",
            details={"channel_id": ext_cid, "message_id": res.get("id")},
        )
        return {"status": "sent", "channel_id": ext_cid, "message_id": res.get("id"), "response": res}

    def create_thread_or_forum_post(
        self,
        *,
        account_id: str,
        channel_id: str,
        title: str,
        body: str,
        applied_tags: list[str] | None = None,
        auto_archive_duration: int = 1440,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Create a Discord thread or Forum post (`POST /channels/{channel_id}/threads`)."""
        pol = self._policy()
        pol.assert_mutation_allowed(
            "create_thread_or_forum_post",
            mode="bot_api",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            channel_id=channel_id,
        )
        ext_cid = channel_id.removeprefix("ch_")
        preview = {
            "account_id": account_id,
            "parent_channel_id": ext_cid,
            "title": title,
            "body": body,
            "applied_tags": list(applied_tags or []),
        }
        if dry_run:
            draft = self.vault.save_draft(
                account_id=account_id,
                kind="forum_post",
                channel_id=ext_cid,
                title=title,
                body=body,
                tags=applied_tags or [],
                status="previewed",
            )
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "draft_id": draft["draft_id"],
                "preview": preview,
                "instruction": "Review the staged thread/forum post preview and re-call with dry_run=False, confirm=True.",
            }

        creds = load_discord_credentials(account_id, self.config_dir)
        payload: dict[str, Any] = {
            "name": title[:100],
            "auto_archive_duration": int(auto_archive_duration),
            "message": {"content": body},
        }
        if applied_tags:
            payload["applied_tags"] = list(applied_tags)
        res = self._api("POST", f"/channels/{ext_cid}/threads", creds, json_body=payload)
        ext_tid = str(res.get("id") or "")
        self.vault.upsert_channel(
            name=title,
            channel_type="forum_post" if applied_tags else "thread",
            account_id=account_id,
            external_channel_id=ext_tid,
            parent_id=ext_cid,
            applied_tags=applied_tags or [],
            topic=body[:200],
        )
        self.vault.record_audit(
            action="create_thread_or_forum_post",
            mode=str(creds.get("auth_mode") or "bot_api"),
            account_id=account_id,
            dry_run=False,
            status="created",
            summary=f"Created thread/forum post {ext_tid} under {ext_cid}",
            details={"thread_id": ext_tid, "parent_channel_id": ext_cid},
        )
        return {"status": "created", "thread_id": ext_tid, "response": res}

    def manage_reaction(
        self,
        *,
        account_id: str,
        channel_id: str,
        message_id: str,
        emoji: str,
        action: str = "add",
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed(
            f"reaction_{action}",
            mode="bot_api",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            channel_id=channel_id,
        )
        ext_cid = channel_id.removeprefix("ch_")
        ext_mid = message_id.removeprefix("msg_")
        act = action.strip().lower()
        if act not in ("add", "remove"):
            raise ValueError("action must be 'add' or 'remove'.")
        if dry_run:
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "preview": {
                    "action": act,
                    "channel_id": ext_cid,
                    "message_id": ext_mid,
                    "emoji": emoji,
                },
                "instruction": "Re-call with dry_run=False, confirm=True to apply the reaction.",
            }
        creds = load_discord_credentials(account_id, self.config_dir)
        encoded = urllib.parse.quote(emoji, safe="")
        method = "PUT" if act == "add" else "DELETE"
        self._api(method, f"/channels/{ext_cid}/messages/{ext_mid}/reactions/{encoded}/@me", creds)
        self.vault.record_audit(
            action=f"reaction_{act}",
            mode=str(creds.get("auth_mode") or "bot_api"),
            account_id=account_id,
            dry_run=False,
            status="ok",
            summary=f"{act} reaction {emoji} on {ext_mid}",
        )
        return {"status": "applied", "action": act, "channel_id": ext_cid, "message_id": ext_mid, "emoji": emoji}

    def edit_or_delete_message(
        self,
        *,
        account_id: str,
        channel_id: str,
        message_id: str,
        action: str = "edit",
        new_body: str = "",
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed(
            f"message_{action}",
            mode="bot_api",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            channel_id=channel_id,
        )
        ext_cid = channel_id.removeprefix("ch_")
        ext_mid = message_id.removeprefix("msg_")
        act = action.strip().lower()
        if act not in ("edit", "delete"):
            raise ValueError("action must be 'edit' or 'delete'.")
        if dry_run:
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "preview": {"action": act, "channel_id": ext_cid, "message_id": ext_mid, "new_body": new_body},
            }
        creds = load_discord_credentials(account_id, self.config_dir)
        if act == "edit":
            res = self._api("PATCH", f"/channels/{ext_cid}/messages/{ext_mid}", creds, json_body={"content": new_body})
            self.vault.upsert_message(
                channel_id=f"ch_{ext_cid}",
                account_id=account_id,
                external_message_id=ext_mid,
                body=new_body,
                raw=res,
            )
            return {"status": "edited", "channel_id": ext_cid, "message_id": ext_mid}
        self._api("DELETE", f"/channels/{ext_cid}/messages/{ext_mid}", creds)
        self.vault.mark_message_deleted_remotely(ext_mid)
        return {"status": "deleted_remotely_preserved_in_vault", "channel_id": ext_cid, "message_id": ext_mid}

    def send_webhook(
        self,
        *,
        webhook_id: str,
        body: str,
        username: str = "",
        avatar_url: str = "",
        thread_id: str = "",
        embeds: list[dict[str, Any]] | None = None,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed(
            "send_webhook",
            mode="webhook",
            dry_run=dry_run,
            confirm=confirm,
            account_id=webhook_id,
            channel_id=thread_id,
        )
        preview = {
            "webhook_id": webhook_id,
            "body": body,
            "username": username,
            "thread_id": thread_id,
            "embeds_count": len(embeds or []),
        }
        if dry_run:
            draft = self.vault.save_draft(
                account_id=webhook_id,
                kind="webhook",
                channel_id=thread_id,
                body=body,
                status="previewed",
                metadata={"username": username},
            )
            self.vault.record_audit(
                action="send_webhook",
                mode="webhook",
                account_id=webhook_id,
                dry_run=True,
                status="preview",
                summary=f"Dry-run webhook preview staged as {draft['draft_id']}",
                details=preview,
            )
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "draft_id": draft["draft_id"],
                "preview": preview,
            }

        creds = load_webhook_credentials(webhook_id, self.config_dir)
        url = str(creds["webhook_url"])
        params = {"wait": "true"}
        if thread_id:
            params["thread_id"] = thread_id.removeprefix("ch_")
        payload: dict[str, Any] = {"content": body}
        if username:
            payload["username"] = username
        if avatar_url:
            payload["avatar_url"] = avatar_url
        if embeds:
            payload["embeds"] = embeds
        res = self._request("POST", url, params=params, json_body=payload)
        self.vault.mark_webhook_used(webhook_id)
        self.vault.record_audit(
            action="send_webhook",
            mode="webhook",
            account_id=webhook_id,
            dry_run=False,
            status="sent",
            summary=f"Posted Discord webhook {webhook_id}",
            details={"message_id": (res or {}).get("id", "") if isinstance(res, dict) else ""},
        )
        return {"status": "sent", "webhook_id": webhook_id, "message_id": (res or {}).get("id", "") if isinstance(res, dict) else ""}

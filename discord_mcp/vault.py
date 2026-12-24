"""Non-destructive SHA-256 SQLite FTS5 local vault for Roshi's Discord MCP.

Stores accounts, guilds (servers), channels (text, DMs, group DMs, threads, forums,
forum posts), messages (with attachments, embeds, reactions, edit histories, and
remote deletion timestamps), webhooks (metadata only; URLs/tokens encrypted separately),
staged drafts, watch rules, and immutable audit logs under
`<TWiN/Roshi-MCP>/discord/vault/discord_vault.db`.

Chain-of-Custody Invariants:
  - Never deletes historical vaulted messages if edited or deleted remotely; preserves
    `original_text`, `edit_history_json`, `deleted_remotely_at`, and `sha256`.
  - All read/search/export methods enforce `DiscordPolicy` ignore lists and redaction rules.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from . import CHANNEL_TYPES, SUPPORTED_MODES
from .config import ensure_private_dir, get_default_exports_dir, get_default_vault_dir, mask_secret
from .policy import DiscordPolicy, load_policy


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class DiscordVault:
    """SQLite FTS5 vault spanning Discord Web, Bot/OAuth2 REST API, Webhooks, and GDPR Exports."""

    def __init__(self, db_path: Path | None = None, *, config_dir: Path | None = None) -> None:
        vault_dir = ensure_private_dir(db_path.parent if db_path else get_default_vault_dir())
        self.db_path = (db_path or (vault_dir / "discord_vault.db")).resolve()
        self.config_dir = config_dir
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    account_id TEXT PRIMARY KEY,
                    auth_mode TEXT NOT NULL DEFAULT 'web',
                    handle TEXT DEFAULT '',
                    display_name TEXT DEFAULT '',
                    user_id TEXT DEFAULT '',
                    connection_mode TEXT DEFAULT 'twin_bridge',
                    profile_directory TEXT DEFAULT '',
                    browser_id TEXT DEFAULT 'chrome',
                    token_configured INTEGER DEFAULT 0,
                    token_preview TEXT DEFAULT '',
                    status TEXT DEFAULT 'configured',
                    last_synced_at TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS guilds (
                    guild_id TEXT PRIMARY KEY,
                    account_id TEXT DEFAULT '',
                    external_guild_id TEXT DEFAULT '',
                    name TEXT NOT NULL,
                    icon_url TEXT DEFAULT '',
                    owner_id TEXT DEFAULT '',
                    member_count INTEGER DEFAULT 0,
                    description TEXT DEFAULT '',
                    source TEXT DEFAULT 'live_sync',
                    metadata_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS channels (
                    channel_id TEXT PRIMARY KEY,
                    guild_id TEXT DEFAULT '',
                    account_id TEXT DEFAULT '',
                    external_channel_id TEXT DEFAULT '',
                    parent_id TEXT DEFAULT '',
                    channel_type TEXT NOT NULL DEFAULT 'text',
                    name TEXT DEFAULT '',
                    topic TEXT DEFAULT '',
                    is_dm INTEGER DEFAULT 0,
                    is_thread INTEGER DEFAULT 0,
                    is_forum_post INTEGER DEFAULT 0,
                    archived INTEGER DEFAULT 0,
                    unread_count INTEGER DEFAULT 0,
                    last_message_at TEXT DEFAULT '',
                    last_snippet TEXT DEFAULT '',
                    participants_json TEXT DEFAULT '[]',
                    applied_tags_json TEXT DEFAULT '[]',
                    metadata_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS messages (
                    message_id TEXT PRIMARY KEY,
                    channel_id TEXT NOT NULL,
                    guild_id TEXT DEFAULT '',
                    account_id TEXT DEFAULT '',
                    external_message_id TEXT DEFAULT '',
                    author_name TEXT DEFAULT '',
                    author_id TEXT DEFAULT '',
                    direction TEXT DEFAULT 'inbound',
                    body TEXT DEFAULT '',
                    original_text TEXT DEFAULT '',
                    edit_history_json TEXT DEFAULT '[]',
                    attachments_json TEXT DEFAULT '[]',
                    embeds_json TEXT DEFAULT '[]',
                    reactions_json TEXT DEFAULT '[]',
                    reply_to_id TEXT DEFAULT '',
                    pinned INTEGER DEFAULT 0,
                    sent_at TEXT DEFAULT '',
                    deleted_remotely_at TEXT DEFAULT '',
                    source TEXT DEFAULT 'live_sync',
                    sha256 TEXT NOT NULL,
                    raw_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS webhooks (
                    webhook_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    guild_id TEXT DEFAULT '',
                    channel_id TEXT DEFAULT '',
                    channel_name TEXT DEFAULT '',
                    url_configured INTEGER DEFAULT 1,
                    url_preview TEXT DEFAULT '',
                    avatar_url TEXT DEFAULT '',
                    status TEXT DEFAULT 'configured',
                    last_used_at TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS drafts (
                    draft_id TEXT PRIMARY KEY,
                    account_id TEXT DEFAULT '',
                    kind TEXT NOT NULL DEFAULT 'message',
                    guild_id TEXT DEFAULT '',
                    channel_id TEXT DEFAULT '',
                    target_label TEXT DEFAULT '',
                    title TEXT DEFAULT '',
                    body TEXT DEFAULT '',
                    tags_json TEXT DEFAULT '[]',
                    media_paths_json TEXT DEFAULT '[]',
                    scheduled_for TEXT DEFAULT '',
                    status TEXT DEFAULT 'draft',
                    last_preview_at TEXT DEFAULT '',
                    published_external_id TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS watch_rules (
                    rule_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    guild_id TEXT DEFAULT '',
                    channel_id TEXT DEFAULT '',
                    keyword TEXT DEFAULT '',
                    author_filter TEXT DEFAULT '',
                    action TEXT DEFAULT 'notify_agent_board',
                    enabled INTEGER DEFAULT 1,
                    hits_count INTEGER DEFAULT 0,
                    last_hit_at TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    audit_id TEXT PRIMARY KEY,
                    action TEXT NOT NULL,
                    mode TEXT DEFAULT '',
                    account_id TEXT DEFAULT '',
                    dry_run INTEGER DEFAULT 1,
                    status TEXT DEFAULT 'ok',
                    summary TEXT DEFAULT '',
                    sha256 TEXT DEFAULT '',
                    details_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS vault_fts USING fts5(
                    item_type,
                    item_id UNINDEXED,
                    guild_id UNINDEXED,
                    channel_id UNINDEXED,
                    account_id UNINDEXED,
                    author,
                    title,
                    body,
                    timestamp UNINDEXED
                );

                CREATE INDEX IF NOT EXISTS idx_channels_guild ON channels(guild_id, updated_at DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_chan ON messages(channel_id, sent_at DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_guild ON messages(guild_id, sent_at DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_ext ON messages(external_message_id);
                """
            )

    def _policy(self, policy: DiscordPolicy | None = None) -> DiscordPolicy:
        return policy if policy is not None else load_policy(self.config_dir)

    def _upsert_fts(
        self,
        conn: sqlite3.Connection,
        *,
        item_type: str,
        item_id: str,
        guild_id: str,
        channel_id: str,
        account_id: str,
        author: str,
        title: str,
        body: str,
        timestamp: str,
    ) -> None:
        conn.execute(
            "DELETE FROM vault_fts WHERE item_type = ? AND item_id = ?",
            (item_type, item_id),
        )
        conn.execute(
            """
            INSERT INTO vault_fts (item_type, item_id, guild_id, channel_id, account_id, author, title, body, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (item_type, item_id, guild_id, channel_id, account_id, author, title, body, timestamp),
        )

    # ── Accounts ─────────────────────────────────────────────────────────────

    def upsert_account(
        self,
        *,
        auth_mode: str = "web",
        account_id: str | None = None,
        handle: str = "",
        display_name: str = "",
        user_id: str = "",
        connection_mode: str = "twin_bridge",
        profile_directory: str = "",
        browser_id: str = "chrome",
        token_configured: bool | None = None,
        token_preview: str | None = None,
        status: str = "connected",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        mode = auth_mode.strip().lower()
        if mode not in SUPPORTED_MODES:
            raise ValueError(f"Unsupported Discord mode {auth_mode!r}. Expected one of {SUPPORTED_MODES}.")
        now = _utc_now()
        slug = (handle or user_id or display_name or "default").strip().lower().replace("@", "").replace(" ", "_")
        aid = (account_id or f"{mode}:{slug}").strip()
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (aid,)).fetchone()
            if existing:
                meta_merged = json.loads(existing["metadata_json"] or "{}")
                if metadata:
                    meta_merged.update(metadata)
                tok_cfg = existing["token_configured"] if token_configured is None else (1 if token_configured else 0)
                tok_prev = existing["token_preview"] if token_preview is None else mask_secret(token_preview)
                conn.execute(
                    """
                    UPDATE accounts
                    SET auth_mode=?, handle=?, display_name=?, user_id=?, connection_mode=?,
                        profile_directory=?, browser_id=?, token_configured=?, token_preview=?,
                        status=?, metadata_json=?, updated_at=?
                    WHERE account_id=?
                    """,
                    (
                        mode or existing["auth_mode"],
                        handle or existing["handle"],
                        display_name or existing["display_name"],
                        user_id or existing["user_id"],
                        connection_mode or existing["connection_mode"],
                        profile_directory or existing["profile_directory"],
                        browser_id or existing["browser_id"],
                        tok_cfg,
                        tok_prev,
                        status or existing["status"],
                        json.dumps(meta_merged),
                        now,
                        aid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO accounts (
                        account_id, auth_mode, handle, display_name, user_id, connection_mode,
                        profile_directory, browser_id, token_configured, token_preview, status,
                        metadata_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        aid,
                        mode,
                        handle,
                        display_name or handle or mode,
                        user_id,
                        connection_mode,
                        profile_directory,
                        browser_id,
                        1 if token_configured else 0,
                        mask_secret(token_preview) if token_preview else "",
                        status,
                        json.dumps(metadata or {}),
                        now,
                        now,
                    ),
                )
            row = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (aid,)).fetchone()
        return self._account_row(row)

    def get_account(self, account_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (account_id,)).fetchone()
        return self._account_row(row) if row else None

    def mark_account_synced(self, account_id: str) -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE accounts SET last_synced_at = ?, updated_at = ? WHERE account_id = ?",
                (now, now, account_id),
            )

    def list_accounts(self, *, auth_mode: str | None = None, policy: DiscordPolicy | None = None) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        sql = "SELECT * FROM accounts"
        params: list[Any] = []
        if auth_mode:
            sql += " WHERE auth_mode = ?"
            params.append(auth_mode.strip().lower())
        sql += " ORDER BY updated_at DESC"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if not pol.is_mode_allowed(r["auth_mode"]):
                continue
            if pol.is_ignored(account_id=r["account_id"]):
                continue
            out.append(self._account_row(r))
        return out

    def remove_account(self, account_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM accounts WHERE account_id = ?", (account_id,))
            return cur.rowcount > 0

    def _account_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "account_id": r["account_id"],
            "auth_mode": r["auth_mode"],
            "handle": r["handle"],
            "display_name": r["display_name"],
            "user_id": r["user_id"],
            "connection_mode": r["connection_mode"],
            "profile_directory": r["profile_directory"],
            "browser_id": r["browser_id"],
            "token_configured": bool(r["token_configured"]),
            "token_preview": r["token_preview"],
            "status": r["status"],
            "last_synced_at": r["last_synced_at"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    # ── Guilds (Servers) ─────────────────────────────────────────────────────

    def upsert_guild(
        self,
        *,
        name: str,
        guild_id: str | None = None,
        external_guild_id: str = "",
        account_id: str = "",
        icon_url: str = "",
        owner_id: str = "",
        member_count: int = 0,
        description: str = "",
        source: str = "live_sync",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ext = str(external_guild_id or "").strip()
        gid = (guild_id or (f"gld_{ext}" if ext else f"gld_{_sha256_text(name)[:14]}")).strip()
        now = _utc_now()
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM guilds WHERE guild_id = ?", (gid,)).fetchone()
            if existing:
                meta = json.loads(existing["metadata_json"] or "{}")
                if metadata:
                    meta.update(metadata)
                conn.execute(
                    """
                    UPDATE guilds
                    SET account_id=?, external_guild_id=?, name=?, icon_url=?, owner_id=?,
                        member_count=?, description=?, source=?, metadata_json=?, updated_at=?
                    WHERE guild_id=?
                    """,
                    (
                        account_id or existing["account_id"],
                        ext or existing["external_guild_id"],
                        name or existing["name"],
                        icon_url or existing["icon_url"],
                        owner_id or existing["owner_id"],
                        int(member_count or existing["member_count"] or 0),
                        description or existing["description"],
                        source or existing["source"],
                        json.dumps(meta),
                        now,
                        gid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO guilds (
                        guild_id, account_id, external_guild_id, name, icon_url, owner_id,
                        member_count, description, source, metadata_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        gid,
                        account_id,
                        ext,
                        name,
                        icon_url,
                        owner_id,
                        int(member_count or 0),
                        description,
                        source,
                        json.dumps(metadata or {}),
                        now,
                    ),
                )
            row = conn.execute("SELECT * FROM guilds WHERE guild_id = ?", (gid,)).fetchone()
        return self._guild_row(row)

    def list_guilds(self, *, account_id: str | None = None, policy: DiscordPolicy | None = None) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        sql = "SELECT * FROM guilds"
        params: list[Any] = []
        if account_id:
            sql += " WHERE account_id = ?"
            params.append(account_id)
        sql += " ORDER BY updated_at DESC"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if pol.is_ignored(account_id=r["account_id"], guild_id=r["guild_id"], guild_name=r["name"]):
                continue
            out.append(self._guild_row(r))
        return out

    def _guild_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "guild_id": r["guild_id"],
            "account_id": r["account_id"],
            "external_guild_id": r["external_guild_id"],
            "name": r["name"],
            "icon_url": r["icon_url"],
            "owner_id": r["owner_id"],
            "member_count": int(r["member_count"] or 0),
            "description": r["description"],
            "source": r["source"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "updated_at": r["updated_at"],
        }

    # ── Channels, Threads, Forum Posts & DMs ─────────────────────────────────

    def upsert_channel(
        self,
        *,
        name: str,
        channel_type: str = "text",
        channel_id: str | None = None,
        guild_id: str = "",
        account_id: str = "",
        external_channel_id: str = "",
        parent_id: str = "",
        topic: str = "",
        is_dm: bool | None = None,
        is_thread: bool | None = None,
        is_forum_post: bool | None = None,
        archived: bool = False,
        unread_count: int = 0,
        last_message_at: str = "",
        last_snippet: str = "",
        participants: list[str] | None = None,
        applied_tags: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ctype = channel_type.strip().lower()
        if ctype not in CHANNEL_TYPES:
            ctype = "text"
        ext = str(external_channel_id or "").strip()
        cid = (channel_id or (f"ch_{ext}" if ext else f"ch_{_sha256_text(f'{guild_id}|{ctype}|{name}')[:14]}")).strip()
        now = _utc_now()
        dm_flag = int(is_dm) if is_dm is not None else (1 if ctype in ("dm", "group_dm") else 0)
        thr_flag = int(is_thread) if is_thread is not None else (1 if ctype in ("thread", "forum_post") else 0)
        fp_flag = int(is_forum_post) if is_forum_post is not None else (1 if ctype == "forum_post" else 0)
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
            if existing:
                meta = json.loads(existing["metadata_json"] or "{}")
                if metadata:
                    meta.update(metadata)
                parts = participants if participants is not None else json.loads(existing["participants_json"] or "[]")
                tags = applied_tags if applied_tags is not None else json.loads(existing["applied_tags_json"] or "[]")
                conn.execute(
                    """
                    UPDATE channels
                    SET guild_id=?, account_id=?, external_channel_id=?, parent_id=?, channel_type=?,
                        name=?, topic=?, is_dm=?, is_thread=?, is_forum_post=?, archived=?,
                        unread_count=?, last_message_at=?, last_snippet=?, participants_json=?,
                        applied_tags_json=?, metadata_json=?, updated_at=?
                    WHERE channel_id=?
                    """,
                    (
                        guild_id or existing["guild_id"],
                        account_id or existing["account_id"],
                        ext or existing["external_channel_id"],
                        parent_id or existing["parent_id"],
                        ctype or existing["channel_type"],
                        name or existing["name"],
                        topic or existing["topic"],
                        dm_flag,
                        thr_flag,
                        fp_flag,
                        1 if archived else 0,
                        int(unread_count or 0),
                        last_message_at or existing["last_message_at"],
                        last_snippet or existing["last_snippet"],
                        json.dumps(parts),
                        json.dumps(tags),
                        json.dumps(meta),
                        now,
                        cid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO channels (
                        channel_id, guild_id, account_id, external_channel_id, parent_id, channel_type,
                        name, topic, is_dm, is_thread, is_forum_post, archived, unread_count,
                        last_message_at, last_snippet, participants_json, applied_tags_json,
                        metadata_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cid,
                        guild_id,
                        account_id,
                        ext,
                        parent_id,
                        ctype,
                        name,
                        topic,
                        dm_flag,
                        thr_flag,
                        fp_flag,
                        1 if archived else 0,
                        int(unread_count or 0),
                        last_message_at or now,
                        last_snippet,
                        json.dumps(participants or []),
                        json.dumps(applied_tags or []),
                        json.dumps(metadata or {}),
                        now,
                    ),
                )
            if ctype in ("forum", "forum_post", "thread") and (name or topic):
                self._upsert_fts(
                    conn,
                    item_type=ctype,
                    item_id=cid,
                    guild_id=guild_id,
                    channel_id=cid,
                    account_id=account_id,
                    author="",
                    title=name,
                    body=topic or name,
                    timestamp=last_message_at or now,
                )
            row = conn.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
        return self._channel_row(row)

    def get_channel(self, channel_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM channels WHERE channel_id = ?", (channel_id,)).fetchone()
        return self._channel_row(row) if row else None

    def list_channels(
        self,
        *,
        guild_id: str | None = None,
        channel_type: str | None = None,
        parent_id: str | None = None,
        is_dm: bool | None = None,
        limit: int = 100,
        policy: DiscordPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        clauses: list[str] = []
        params: list[Any] = []
        if guild_id:
            clauses.append("guild_id = ?")
            params.append(guild_id)
        if channel_type:
            clauses.append("channel_type = ?")
            params.append(channel_type.strip().lower())
        if parent_id:
            clauses.append("parent_id = ?")
            params.append(parent_id)
        if is_dm is not None:
            clauses.append("is_dm = ?")
            params.append(1 if is_dm else 0)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM channels {where} ORDER BY last_message_at DESC, updated_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if pol.is_ignored(
                account_id=r["account_id"],
                guild_id=r["guild_id"],
                channel_id=r["channel_id"],
                channel_name=r["name"],
            ):
                continue
            row = self._channel_row(r)
            row["name"] = pol.redact_text(row["name"])
            row["topic"] = pol.redact_text(row["topic"])
            row["last_snippet"] = pol.redact_text(row["last_snippet"])
            out.append(row)
        return out

    def _channel_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "channel_id": r["channel_id"],
            "guild_id": r["guild_id"],
            "account_id": r["account_id"],
            "external_channel_id": r["external_channel_id"],
            "parent_id": r["parent_id"],
            "channel_type": r["channel_type"],
            "name": r["name"],
            "topic": r["topic"],
            "is_dm": bool(r["is_dm"]),
            "is_thread": bool(r["is_thread"]),
            "is_forum_post": bool(r["is_forum_post"]),
            "archived": bool(r["archived"]),
            "unread_count": int(r["unread_count"] or 0),
            "last_message_at": r["last_message_at"],
            "last_snippet": r["last_snippet"],
            "participants": json.loads(r["participants_json"] or "[]"),
            "applied_tags": json.loads(r["applied_tags_json"] or "[]"),
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "updated_at": r["updated_at"],
        }

    # ── Messages (Non-Destructive SHA-256 Chain-of-Custody) ──────────────────

    def upsert_message(
        self,
        *,
        channel_id: str,
        guild_id: str = "",
        account_id: str = "",
        external_message_id: str = "",
        author_name: str = "",
        author_id: str = "",
        direction: str = "inbound",
        body: str = "",
        attachments: list[dict[str, Any]] | None = None,
        embeds: list[dict[str, Any]] | None = None,
        reactions: list[dict[str, Any]] | None = None,
        reply_to_id: str = "",
        pinned: bool = False,
        sent_at: str = "",
        deleted_remotely: bool = False,
        source: str = "live_sync",
        raw: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        ts = sent_at or now
        ext = str(external_message_id or "").strip()
        mid = (
            f"msg_{ext}"
            if ext
            else f"msg_{_sha256_text(f'{channel_id}|{author_name}|{ts}|{body}')[:16]}"
        )
        att_list = attachments or []
        emb_list = embeds or []
        rxn_list = reactions or []
        body_text = str(body or "")
        if not body_text and att_list:
            body_text = f"[{len(att_list)} attachment(s)]"
        elif not body_text and emb_list:
            body_text = f"[{len(emb_list)} embed(s)]"

        digest = _sha256_text(f"{channel_id}|{author_name}|{ts}|{body_text}|{json.dumps(att_list, sort_keys=True)}")
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM messages WHERE message_id = ?", (mid,)).fetchone()
            if existing:
                orig = existing["original_text"] or existing["body"]
                hist = json.loads(existing["edit_history_json"] or "[]")
                if body_text and body_text != existing["body"]:
                    hist.append({"previous_text": existing["body"], "edited_at": now})
                del_at = existing["deleted_remotely_at"] or (now if deleted_remotely else "")
                conn.execute(
                    """
                    UPDATE messages
                    SET body=?, original_text=?, edit_history_json=?, attachments_json=?, embeds_json=?,
                        reactions_json=?, pinned=?, deleted_remotely_at=?, sha256=?, raw_json=?, updated_at=?
                    WHERE message_id=?
                    """,
                    (
                        body_text or existing["body"],
                        orig,
                        json.dumps(hist),
                        json.dumps(att_list or json.loads(existing["attachments_json"] or "[]")),
                        json.dumps(emb_list or json.loads(existing["embeds_json"] or "[]")),
                        json.dumps(rxn_list or json.loads(existing["reactions_json"] or "[]")),
                        1 if (pinned or existing["pinned"]) else 0,
                        del_at,
                        digest,
                        json.dumps(raw or {}),
                        now,
                        mid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO messages (
                        message_id, channel_id, guild_id, account_id, external_message_id,
                        author_name, author_id, direction, body, original_text, edit_history_json,
                        attachments_json, embeds_json, reactions_json, reply_to_id, pinned,
                        sent_at, deleted_remotely_at, source, sha256, raw_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        mid,
                        channel_id,
                        guild_id,
                        account_id,
                        ext,
                        author_name,
                        author_id,
                        direction,
                        body_text,
                        body_text,
                        json.dumps(att_list),
                        json.dumps(emb_list),
                        json.dumps(rxn_list),
                        reply_to_id,
                        1 if pinned else 0,
                        ts,
                        now if deleted_remotely else "",
                        source,
                        digest,
                        json.dumps(raw or {}),
                        now,
                        now,
                    ),
                )
            conn.execute(
                "UPDATE channels SET last_message_at=?, last_snippet=?, updated_at=? WHERE channel_id=?",
                (ts, body_text[:140], now, channel_id),
            )
            ch_row = conn.execute("SELECT name FROM channels WHERE channel_id = ?", (channel_id,)).fetchone()
            ch_title = ch_row["name"] if ch_row else channel_id
            self._upsert_fts(
                conn,
                item_type="message",
                item_id=mid,
                guild_id=guild_id,
                channel_id=channel_id,
                account_id=account_id,
                author=author_name,
                title=ch_title,
                body=body_text,
                timestamp=ts,
            )
            row = conn.execute("SELECT * FROM messages WHERE message_id = ?", (mid,)).fetchone()
        self._evaluate_watch_rules(
            guild_id=guild_id,
            channel_id=channel_id,
            author=author_name,
            text=body_text,
            item_ref=mid,
        )
        return self._message_row(row)

    def mark_message_deleted_remotely(self, message_id_or_ext: str) -> dict[str, Any] | None:
        """Preserve message row + `original_text` while recording `deleted_remotely_at`."""
        now = _utc_now()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM messages WHERE message_id = ? OR external_message_id = ?",
                (message_id_or_ext, message_id_or_ext),
            ).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE messages SET deleted_remotely_at = ?, updated_at = ? WHERE message_id = ?",
                (row["deleted_remotely_at"] or now, now, row["message_id"]),
            )
            updated = conn.execute("SELECT * FROM messages WHERE message_id = ?", (row["message_id"],)).fetchone()
        return self._message_row(updated)

    def get_messages(
        self,
        channel_id: str,
        *,
        limit: int = 100,
        policy: DiscordPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        with self._connect() as conn:
            ch = conn.execute("SELECT * FROM channels WHERE channel_id = ?", (channel_id,)).fetchone()
            if ch and pol.is_ignored(
                account_id=ch["account_id"],
                guild_id=ch["guild_id"],
                channel_id=ch["channel_id"],
                channel_name=ch["name"],
            ):
                from .policy import PolicyViolationError

                raise PolicyViolationError("Channel access blocked by local Discord privacy policy.")
            rows = conn.execute(
                "SELECT * FROM messages WHERE channel_id = ? ORDER BY sent_at DESC LIMIT ?",
                (channel_id, max(1, min(int(limit), 500))),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if pol.is_ignored(
                account_id=r["account_id"],
                guild_id=r["guild_id"],
                channel_id=r["channel_id"],
                user=r["author_name"],
                text=r["body"],
            ):
                continue
            item = self._message_row(r)
            item["body"] = pol.redact_text(item["body"])
            item["original_text"] = pol.redact_text(item["original_text"])
            out.append(item)
        return out

    def _message_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "message_id": r["message_id"],
            "channel_id": r["channel_id"],
            "guild_id": r["guild_id"],
            "account_id": r["account_id"],
            "external_message_id": r["external_message_id"],
            "author_name": r["author_name"],
            "author_id": r["author_id"],
            "direction": r["direction"],
            "body": r["body"],
            "original_text": r["original_text"],
            "edit_history": json.loads(r["edit_history_json"] or "[]"),
            "attachments": json.loads(r["attachments_json"] or "[]"),
            "embeds": json.loads(r["embeds_json"] or "[]"),
            "reactions": json.loads(r["reactions_json"] or "[]"),
            "reply_to_id": r["reply_to_id"],
            "pinned": bool(r["pinned"]),
            "sent_at": r["sent_at"],
            "deleted_remotely_at": r["deleted_remotely_at"],
            "source": r["source"],
            "sha256": r["sha256"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    # ── Webhooks (Metadata Only; Secrets Stored Encrypted) ───────────────────

    def upsert_webhook(
        self,
        *,
        webhook_id: str,
        name: str,
        guild_id: str = "",
        channel_id: str = "",
        channel_name: str = "",
        url_preview: str = "",
        avatar_url: str = "",
        status: str = "configured",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO webhooks (
                    webhook_id, name, guild_id, channel_id, channel_name,
                    url_configured, url_preview, avatar_url, status, metadata_json,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(webhook_id) DO UPDATE SET
                    name=excluded.name, guild_id=excluded.guild_id, channel_id=excluded.channel_id,
                    channel_name=excluded.channel_name, url_preview=excluded.url_preview,
                    avatar_url=excluded.avatar_url, status=excluded.status,
                    metadata_json=excluded.metadata_json, updated_at=excluded.updated_at
                """,
                (
                    webhook_id,
                    name,
                    guild_id,
                    channel_id,
                    channel_name,
                    url_preview,
                    avatar_url,
                    status,
                    json.dumps(metadata or {}),
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM webhooks WHERE webhook_id = ?", (webhook_id,)).fetchone()
        return {
            "webhook_id": row["webhook_id"],
            "name": row["name"],
            "guild_id": row["guild_id"],
            "channel_id": row["channel_id"],
            "channel_name": row["channel_name"],
            "url_configured": bool(row["url_configured"]),
            "url_preview": row["url_preview"],
            "avatar_url": row["avatar_url"],
            "status": row["status"],
            "last_used_at": row["last_used_at"],
            "updated_at": row["updated_at"],
        }

    def mark_webhook_used(self, webhook_id: str) -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE webhooks SET last_used_at = ?, updated_at = ? WHERE webhook_id = ?",
                (now, now, webhook_id),
            )

    def list_webhooks(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM webhooks ORDER BY updated_at DESC").fetchall()
        return [
            {
                "webhook_id": r["webhook_id"],
                "name": r["name"],
                "guild_id": r["guild_id"],
                "channel_id": r["channel_id"],
                "channel_name": r["channel_name"],
                "url_configured": bool(r["url_configured"]),
                "url_preview": r["url_preview"],
                "avatar_url": r["avatar_url"],
                "status": r["status"],
                "last_used_at": r["last_used_at"],
                "updated_at": r["updated_at"],
            }
            for r in rows
        ]

    # ── Drafts ───────────────────────────────────────────────────────────────

    def save_draft(
        self,
        *,
        kind: str,
        body: str,
        account_id: str = "",
        guild_id: str = "",
        channel_id: str = "",
        target_label: str = "",
        title: str = "",
        tags: list[str] | None = None,
        media_paths: list[str] | None = None,
        scheduled_for: str = "",
        status: str = "draft",
        metadata: dict[str, Any] | None = None,
        draft_id: str | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        did = draft_id or f"drf_{uuid.uuid4().hex[:12]}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO drafts (
                    draft_id, account_id, kind, guild_id, channel_id, target_label, title,
                    body, tags_json, media_paths_json, scheduled_for, status, last_preview_at,
                    metadata_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(draft_id) DO UPDATE SET
                    guild_id=excluded.guild_id, channel_id=excluded.channel_id,
                    target_label=excluded.target_label, title=excluded.title, body=excluded.body,
                    tags_json=excluded.tags_json, media_paths_json=excluded.media_paths_json,
                    scheduled_for=excluded.scheduled_for, status=excluded.status,
                    last_preview_at=excluded.last_preview_at, metadata_json=excluded.metadata_json,
                    updated_at=excluded.updated_at
                """,
                (
                    did,
                    account_id,
                    kind,
                    guild_id,
                    channel_id,
                    target_label,
                    title,
                    body,
                    json.dumps(tags or []),
                    json.dumps(media_paths or []),
                    scheduled_for,
                    status,
                    now,
                    json.dumps(metadata or {}),
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (did,)).fetchone()
        return self._draft_row(row)

    def list_drafts(self, *, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        where = "WHERE status = ?" if status else ""
        params: list[Any] = [status.strip().lower()] if status else []
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM drafts {where} ORDER BY updated_at DESC LIMIT ?",
                (*params, max(1, min(int(limit), 200))),
            ).fetchall()
        return [self._draft_row(r) for r in rows]

    def delete_draft(self, draft_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM drafts WHERE draft_id = ?", (draft_id,))
            return cur.rowcount > 0

    def _draft_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "draft_id": r["draft_id"],
            "account_id": r["account_id"],
            "kind": r["kind"],
            "guild_id": r["guild_id"],
            "channel_id": r["channel_id"],
            "target_label": r["target_label"],
            "title": r["title"],
            "body": r["body"],
            "tags": json.loads(r["tags_json"] or "[]"),
            "media_paths": json.loads(r["media_paths_json"] or "[]"),
            "scheduled_for": r["scheduled_for"],
            "status": r["status"],
            "last_preview_at": r["last_preview_at"],
            "published_external_id": r["published_external_id"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    # ── Watch Rules & Audit Log ───────────────────────────────────────────────

    def add_watch_rule(
        self,
        *,
        name: str,
        guild_id: str = "",
        channel_id: str = "",
        keyword: str = "",
        author_filter: str = "",
        action: str = "notify_agent_board",
    ) -> dict[str, Any]:
        rid = f"wch_{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO watch_rules (rule_id, name, guild_id, channel_id, keyword, author_filter, action, enabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (rid, name, guild_id, channel_id, keyword, author_filter, action, now),
            )
        return {
            "rule_id": rid,
            "name": name,
            "guild_id": guild_id,
            "channel_id": channel_id,
            "keyword": keyword,
            "author_filter": author_filter,
            "action": action,
            "enabled": True,
            "hits_count": 0,
            "created_at": now,
        }

    def list_watch_rules(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM watch_rules ORDER BY created_at DESC").fetchall()
        return [
            {
                "rule_id": r["rule_id"],
                "name": r["name"],
                "guild_id": r["guild_id"],
                "channel_id": r["channel_id"],
                "keyword": r["keyword"],
                "author_filter": r["author_filter"],
                "action": r["action"],
                "enabled": bool(r["enabled"]),
                "hits_count": int(r["hits_count"] or 0),
                "last_hit_at": r["last_hit_at"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def toggle_watch_rule(self, rule_id: str, enabled: bool) -> bool:
        with self._connect() as conn:
            cur = conn.execute("UPDATE watch_rules SET enabled=? WHERE rule_id=?", (1 if enabled else 0, rule_id))
            return cur.rowcount > 0

    def delete_watch_rule(self, rule_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM watch_rules WHERE rule_id = ?", (rule_id,))
            return cur.rowcount > 0

    def _evaluate_watch_rules(
        self,
        *,
        guild_id: str,
        channel_id: str,
        author: str,
        text: str,
        item_ref: str,
    ) -> None:
        _ = item_ref
        now = _utc_now()
        with self._connect() as conn:
            rules = conn.execute("SELECT * FROM watch_rules WHERE enabled = 1").fetchall()
            matched_ids: list[str] = []
            for r in rules:
                rg = str(r["guild_id"] or "").strip()
                rc = str(r["channel_id"] or "").strip()
                if rg and rg != guild_id:
                    continue
                if rc and rc != channel_id:
                    continue
                kw = str(r["keyword"] or "").strip().lower()
                af = str(r["author_filter"] or "").strip().lower()
                if kw and kw not in text.lower():
                    continue
                if af and af not in author.lower():
                    continue
                if kw or af:
                    matched_ids.append(r["rule_id"])
            for rid in matched_ids:
                conn.execute(
                    "UPDATE watch_rules SET hits_count = hits_count + 1, last_hit_at = ? WHERE rule_id = ?",
                    (now, rid),
                )

    def record_audit(
        self,
        *,
        action: str,
        mode: str = "",
        account_id: str = "",
        dry_run: bool = True,
        status: str = "ok",
        summary: str = "",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        aid = f"aud_{uuid.uuid4().hex[:14]}"
        now = _utc_now()
        payload_str = json.dumps(details or {}, sort_keys=True)
        digest = _sha256_text(f"{aid}|{action}|{mode}|{now}|{payload_str}")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_log (audit_id, action, mode, account_id, dry_run, status, summary, sha256, details_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (aid, action, mode, account_id, 1 if dry_run else 0, status, summary, digest, payload_str, now),
            )
        return {
            "audit_id": aid,
            "action": action,
            "mode": mode,
            "dry_run": bool(dry_run),
            "status": status,
            "summary": summary,
            "sha256": digest,
            "created_at": now,
        }

    def list_audit_log(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?",
                (max(1, min(int(limit), 500)),),
            ).fetchall()
        return [
            {
                "audit_id": r["audit_id"],
                "action": r["action"],
                "mode": r["mode"],
                "account_id": r["account_id"],
                "dry_run": bool(r["dry_run"]),
                "status": r["status"],
                "summary": r["summary"],
                "sha256": r["sha256"],
                "details": json.loads(r["details_json"] or "{}"),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # ── FTS5 Search & Stats ──────────────────────────────────────────────────

    def search(
        self,
        query: str,
        *,
        guild_id: str | None = None,
        channel_id: str | None = None,
        item_type: str | None = None,
        limit: int = 30,
        policy: DiscordPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        clean_q = (query or "").strip()
        if not clean_q:
            return []
        safe_q = " ".join(f'"{tok.replace(chr(34), "")}"' for tok in clean_q.split() if tok.strip())
        clauses = ["vault_fts MATCH ?"]
        params: list[Any] = [safe_q]
        if guild_id:
            clauses.append("guild_id = ?")
            params.append(guild_id)
        if channel_id:
            clauses.append("channel_id = ?")
            params.append(channel_id)
        if item_type:
            clauses.append("item_type = ?")
            params.append(item_type.strip().lower())
        sql = f"""
            SELECT item_type, item_id, guild_id, channel_id, account_id, author, title, body, timestamp,
                   bm25(vault_fts) AS rank
            FROM vault_fts
            WHERE {' AND '.join(clauses)}
            ORDER BY rank ASC
            LIMIT ?
        """
        with self._connect() as conn:
            rows = conn.execute(sql, (*params, max(1, min(int(limit) * 2, 400)))).fetchall()
        results: list[dict[str, Any]] = []
        for r in rows:
            if pol.is_ignored(
                account_id=r["account_id"],
                guild_id=r["guild_id"],
                channel_id=r["channel_id"],
                channel_name=r["title"],
                user=r["author"],
                text=r["body"],
            ):
                continue
            results.append(
                {
                    "item_type": r["item_type"],
                    "item_id": r["item_id"],
                    "guild_id": r["guild_id"],
                    "channel_id": r["channel_id"],
                    "account_id": r["account_id"],
                    "author": r["author"],
                    "title": pol.redact_text(r["title"]),
                    "snippet": pol.redact_text(r["body"])[:360],
                    "timestamp": r["timestamp"],
                }
            )
            if len(results) >= limit:
                break
        return results

    def get_stats(self, *, policy: DiscordPolicy | None = None) -> dict[str, Any]:
        pol = self._policy(policy)
        with self._connect() as conn:
            counts = {
                "accounts": conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0],
                "guilds": conn.execute("SELECT COUNT(*) FROM guilds").fetchone()[0],
                "channels": conn.execute("SELECT COUNT(*) FROM channels").fetchone()[0],
                "dms": conn.execute("SELECT COUNT(*) FROM channels WHERE is_dm = 1").fetchone()[0],
                "threads": conn.execute("SELECT COUNT(*) FROM channels WHERE is_thread = 1").fetchone()[0],
                "forum_posts": conn.execute("SELECT COUNT(*) FROM channels WHERE is_forum_post = 1").fetchone()[0],
                "messages": conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
                "webhooks": conn.execute("SELECT COUNT(*) FROM webhooks").fetchone()[0],
                "drafts": conn.execute("SELECT COUNT(*) FROM drafts WHERE status != 'published'").fetchone()[0],
                "watch_rules": conn.execute("SELECT COUNT(*) FROM watch_rules WHERE enabled = 1").fetchone()[0],
            }
        return {
            "db_path": str(self.db_path),
            "counts": counts,
            "policy_locked": pol.locked,
            "read_only_mode": pol.read_only_mode,
        }

    # ── SHA-256 Verified Export Bundle ────────────────────────────────────────

    def export_archive_bundle(
        self,
        *,
        guild_id: str | None = None,
        channel_id: str | None = None,
        output_dir: Path | None = None,
        label: str = "discord-archive",
        policy: DiscordPolicy | None = None,
    ) -> dict[str, Any]:
        pol = self._policy(policy)
        base_out = ensure_private_dir(output_dir or get_default_exports_dir())
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_label = "".join(c if c.isalnum() or c in "-_" else "_" for c in (label or "discord-archive"))[:48]
        bundle_dir = ensure_private_dir(base_out / f"{safe_label}_{stamp}")

        guilds = self.list_guilds(policy=pol)
        if guild_id:
            guilds = [g for g in guilds if g["guild_id"] == guild_id]
        channels = self.list_channels(guild_id=guild_id, limit=500, policy=pol)
        if channel_id:
            channels = [c for c in channels if c["channel_id"] == channel_id]
        messages: list[dict[str, Any]] = []
        for ch in channels:
            messages.extend(self.get_messages(ch["channel_id"], limit=500, policy=pol))

        json_path = bundle_dir / "archive.json"
        json_path.write_text(
            json.dumps(
                {
                    "exported_at": _utc_now(),
                    "guild_filter": guild_id or "all",
                    "channel_filter": channel_id or "all",
                    "guilds": guilds,
                    "channels": channels,
                    "messages": messages,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        csv_path = bundle_dir / "messages.csv"
        with csv_path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["message_id", "guild_id", "channel_id", "sent_at", "author", "body", "attachments", "sha256"])
            for m in messages:
                w.writerow([
                    m["message_id"],
                    m["guild_id"],
                    m["channel_id"],
                    m["sent_at"],
                    m["author_name"],
                    m["body"],
                    len(m["attachments"]),
                    m["sha256"],
                ])

        md_lines = [
            f"# Roshi's Discord MCP — Verified Local Archive ({guild_id or 'All Servers'})",
            f"- Exported: `{_utc_now()}`",
            f"- Guilds: `{len(guilds)}` | Channels/Threads/DMs: `{len(channels)}` | Messages: `{len(messages)}`",
            "",
            "## Messages",
        ]
        for m in messages[:300]:
            md_lines.append(
                f"- **[{m['channel_id']}] {m['sent_at']} — {m['author_name']}**: {m['body'][:300]} (`{m['sha256'][:12]}`)"
            )
        md_path = bundle_dir / "archive.md"
        md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

        files = [json_path, csv_path, md_path]
        manifest = {
            "service": "roshi-discord-mcp",
            "exported_at": _utc_now(),
            "guild_filter": guild_id or "all",
            "channel_filter": channel_id or "all",
            "counts": {
                "guilds": len(guilds),
                "channels": len(channels),
                "messages": len(messages),
            },
            "files": [{"name": f.name, "bytes": f.stat().st_size, "sha256": _sha256_file(f)} for f in files],
        }
        manifest_path = bundle_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        manifest_sha = _sha256_file(manifest_path)

        self.record_audit(
            action="export_archive_bundle",
            mode="vault",
            dry_run=False,
            status="ok",
            summary=f"Exported {len(guilds)} guilds, {len(channels)} channels, {len(messages)} messages to {bundle_dir}",
            details={"manifest_sha256": manifest_sha, "bundle_dir": str(bundle_dir)},
        )
        return {
            "status": "exported",
            "bundle_dir": str(bundle_dir),
            "manifest_path": str(manifest_path),
            "manifest_sha256": manifest_sha,
            "counts": manifest["counts"],
            "files": manifest["files"],
        }

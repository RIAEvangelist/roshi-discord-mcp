"""Offline Discord GDPR Data Package ZIP / Folder / JSON / CSV Importer.

Supports Discord's official "Request all of my Data" export package:
  - `account/user.json` (account profile)
  - `servers/index.json` + `servers/<guild_id>/guild.json` (joined guilds/servers)
  - `messages/index.json` (channel ID -> friendly channel/DM name map)
  - `messages/c<channel_id>/channel.json` (channel type, guild info, recipients)
  - `messages/c<channel_id>/messages.json` OR `messages/c<channel_id>/messages.csv`
    (Discord uses both formats across export generations; handles attachments!)
  - Also supports standalone JSON/CSV message export files.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import zipfile
from pathlib import Path
from typing import Any

from .vault import DiscordVault

_DISCORD_GDPR_CHANNEL_TYPES: dict[Any, str] = {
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
    "DM": "dm",
    "GROUP_DM": "group_dm",
    "GUILD_TEXT": "text",
    "GUILD_FORUM": "forum",
    "GUILD_ANNOUNCEMENT": "announcement",
    "PUBLIC_THREAD": "thread",
    "PRIVATE_THREAD": "thread",
}


def _parse_attachments_field(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, list):
        out: list[dict[str, Any]] = []
        for item in raw:
            if isinstance(item, dict):
                out.append({"url": str(item.get("url") or ""), "filename": str(item.get("filename") or "")})
            elif isinstance(item, str) and item.strip():
                out.append({"url": item.strip()})
        return out
    if isinstance(raw, str) and raw.strip():
        return [{"url": u.strip()} for u in raw.split() if u.strip()]
    return []


def _import_message_records(
    vault: DiscordVault,
    records: list[dict[str, Any]],
    *,
    channel_id: str,
    guild_id: str,
    account_id: str,
    default_author: str,
) -> int:
    count = 0
    for rec in records:
        if not isinstance(rec, dict):
            continue
        ext_mid = str(rec.get("ID") or rec.get("id") or "").strip()
        ts = str(rec.get("Timestamp") or rec.get("timestamp") or dt.datetime.now(dt.timezone.utc).isoformat()).strip()
        body = str(rec.get("Contents") or rec.get("content") or rec.get("body") or "").strip()
        attachments = _parse_attachments_field(rec.get("Attachments") or rec.get("attachments"))
        author = str(
            rec.get("Author")
            or (rec.get("author") or {}).get("username")
            if isinstance(rec.get("author"), dict)
            else (rec.get("author") or default_author)
        ).strip() or default_author
        if not body and not attachments:
            continue
        vault.upsert_message(
            channel_id=channel_id,
            guild_id=guild_id,
            account_id=account_id,
            external_message_id=ext_mid,
            author_name=author,
            body=body,
            attachments=attachments,
            sent_at=ts,
            source="gdpr_export",
            raw=rec,
        )
        count += 1
    return count


def import_discord_export(
    vault: DiscordVault,
    source_path: str | Path,
    *,
    account_id: str = "",
) -> dict[str, Any]:
    """Import an official Discord GDPR Data Package (.zip or directory) or JSON/CSV file."""
    src = Path(source_path).expanduser().resolve()
    if not src.exists():
        raise FileNotFoundError(f"Discord export source not found: {src}")

    totals = {"files_processed": 0, "guilds": 0, "channels": 0, "messages": 0}
    errors: list[str] = []
    files_map: dict[str, bytes] = {}

    if src.is_file() and src.suffix.lower() == ".zip":
        with zipfile.ZipFile(src, "r") as zf:
            for info in zf.infolist():
                if not info.is_dir():
                    files_map[info.filename.replace("\\", "/").lstrip("./")] = zf.read(info)
    elif src.is_dir():
        for p in sorted(src.rglob("*")):
            if p.is_file():
                rel = str(p.relative_to(src)).replace("\\", "/")
                files_map[rel] = p.read_bytes()
    elif src.is_file() and src.suffix.lower() in (".json", ".csv"):
        files_map[src.name] = src.read_bytes()
    else:
        raise ValueError(f"Unsupported Discord import format: {src.name} (expected .zip, folder, .json, or .csv)")

    def _find_json(suffix: str) -> Any | None:
        for k, raw in files_map.items():
            if k.lower().endswith(suffix.lower()):
                return json.loads(raw.decode("utf-8", errors="replace"))
        return None

    # 1. Account user profile
    eff_account_id = account_id or "gdpr_export:local"
    default_author = "Discord User"
    user_obj = _find_json("account/user.json")
    if isinstance(user_obj, dict):
        uname = str(user_obj.get("username") or user_obj.get("global_name") or "discord_user")
        default_author = str(user_obj.get("global_name") or uname)
        eff_account_id = account_id or f"gdpr_export:{uname}"
        vault.upsert_account(
            account_id=eff_account_id,
            auth_mode="gdpr_export",
            handle=uname,
            display_name=default_author,
            user_id=str(user_obj.get("id") or ""),
            connection_mode="gdpr_export",
            status="imported",
        )
        totals["files_processed"] += 1

    # 2. Servers / Guilds
    servers_idx = _find_json("servers/index.json")
    if isinstance(servers_idx, dict):
        for gid_raw, gname in servers_idx.items():
            if gname:
                vault.upsert_guild(
                    name=str(gname),
                    external_guild_id=str(gid_raw),
                    account_id=eff_account_id,
                    source="gdpr_export",
                )
                totals["guilds"] += 1
        totals["files_processed"] += 1

    for rel, raw in files_map.items():
        low = rel.lower()
        if low.endswith("/guild.json") or low == "guild.json":
            try:
                gobj = json.loads(raw.decode("utf-8", errors="replace"))
                if isinstance(gobj, dict) and gobj.get("name"):
                    vault.upsert_guild(
                        name=str(gobj["name"]),
                        external_guild_id=str(gobj.get("id") or ""),
                        account_id=eff_account_id,
                        source="gdpr_export",
                    )
                    totals["guilds"] += 1
                    totals["files_processed"] += 1
            except Exception as exc:
                errors.append(f"{rel}: {exc}")

    # 3. Messages index + per-channel folders
    msg_idx = _find_json("messages/index.json")
    channel_names: dict[str, str] = msg_idx if isinstance(msg_idx, dict) else {}
    if isinstance(msg_idx, dict):
        totals["files_processed"] += 1

    # Group per-channel artifacts by folder prefix
    channel_dirs: dict[str, dict[str, bytes]] = {}
    standalone_files: list[tuple[str, bytes]] = []
    for rel, raw in files_map.items():
        low = rel.lower()
        if low.endswith(("/channel.json", "/messages.json", "/messages.csv")):
            parent = rel.rsplit("/", 1)[0]
            channel_dirs.setdefault(parent, {})[rel.rsplit("/", 1)[1].lower()] = raw
        elif "/" not in rel and low.endswith((".json", ".csv")) and low not in ("index.json", "user.json", "guild.json"):
            standalone_files.append((rel, raw))

    for parent, bundle in sorted(channel_dirs.items()):
        try:
            folder_id = parent.rsplit("/", 1)[-1].lstrip("c")
            ch_meta: dict[str, Any] = {}
            if "channel.json" in bundle:
                loaded = json.loads(bundle["channel.json"].decode("utf-8", errors="replace"))
                if isinstance(loaded, dict):
                    ch_meta = loaded
                totals["files_processed"] += 1

            ext_cid = str(ch_meta.get("id") or folder_id)
            raw_type = ch_meta.get("type", 0)
            ctype = _DISCORD_GDPR_CHANNEL_TYPES.get(raw_type, "text")
            guild_info = ch_meta.get("guild") if isinstance(ch_meta.get("guild"), dict) else {}
            ext_gid = str(guild_info.get("id") or "")
            g_name = str(guild_info.get("name") or "")
            vault_gid = ""
            if ext_gid or g_name:
                vg = vault.upsert_guild(
                    name=g_name or ext_gid,
                    external_guild_id=ext_gid,
                    account_id=eff_account_id,
                    source="gdpr_export",
                )
                vault_gid = vg["guild_id"]

            recipients = [str(r) for r in (ch_meta.get("recipients") or []) if r]
            friendly = (
                str(ch_meta.get("name") or "")
                or str(channel_names.get(ext_cid) or "")
                or (", ".join(recipients) if recipients else f"channel-{ext_cid}")
            )
            v_ch = vault.upsert_channel(
                name=friendly,
                channel_type=ctype,
                guild_id=vault_gid,
                account_id=eff_account_id,
                external_channel_id=ext_cid,
                participants=recipients,
            )
            totals["channels"] += 1

            records: list[dict[str, Any]] = []
            if "messages.json" in bundle:
                parsed = json.loads(bundle["messages.json"].decode("utf-8", errors="replace"))
                if isinstance(parsed, list):
                    records = [r for r in parsed if isinstance(r, dict)]
                totals["files_processed"] += 1
            elif "messages.csv" in bundle:
                txt = bundle["messages.csv"].decode("utf-8", errors="replace")
                records = list(csv.DictReader(io.StringIO(txt)))
                totals["files_processed"] += 1

            totals["messages"] += _import_message_records(
                vault,
                records,
                channel_id=v_ch["channel_id"],
                guild_id=vault_gid,
                account_id=eff_account_id,
                default_author=default_author,
            )
        except Exception as exc:
            errors.append(f"{parent}: {exc}")

    for rel, raw in standalone_files:
        try:
            stem = Path(rel).stem
            v_ch = vault.upsert_channel(name=stem, channel_type="text", account_id=eff_account_id, external_channel_id=stem)
            totals["channels"] += 1
            if rel.lower().endswith(".csv"):
                records = list(csv.DictReader(io.StringIO(raw.decode("utf-8", errors="replace"))))
            else:
                parsed = json.loads(raw.decode("utf-8", errors="replace"))
                records = parsed if isinstance(parsed, list) else (parsed.get("messages") or [] if isinstance(parsed, dict) else [])
            totals["messages"] += _import_message_records(
                vault,
                records,
                channel_id=v_ch["channel_id"],
                guild_id="",
                account_id=eff_account_id,
                default_author=default_author,
            )
            totals["files_processed"] += 1
        except Exception as exc:
            errors.append(f"{rel}: {exc}")

    vault.record_audit(
        action="import_discord_export",
        mode="gdpr_export",
        account_id=eff_account_id,
        dry_run=False,
        status="ok" if not errors else "partial",
        summary=f"Imported {totals['guilds']} guilds, {totals['channels']} channels, {totals['messages']} messages from {src.name}",
        details={"source": str(src), "totals": totals, "error_count": len(errors)},
    )
    return {
        "status": "imported",
        "account_id": eff_account_id,
        "source": str(src),
        "totals": totals,
        "errors": errors[:20],
    }

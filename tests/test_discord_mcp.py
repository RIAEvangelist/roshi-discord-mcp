"""Comprehensive test suite for Roshi's Discord MCP (100% synthetic fixtures, zero PII)."""

from __future__ import annotations

import hashlib
import io
import json
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import httpx
import pytest

from discord_mcp import CANONICAL_HOSTNAME, DEFAULT_DASHBOARD_PORT, SERVICE_ID
from discord_mcp.cli import main as cli_main
from discord_mcp.config import get_service_root
from discord_mcp.crypto import read_encrypted_json, write_encrypted_json
from discord_mcp.dashboard import serve_dashboard
from discord_mcp.discord_api import (
    DiscordRestClient,
    _scrub_tokens,
    load_discord_credentials,
    load_webhook_credentials,
    store_discord_credentials,
    store_webhook_credentials,
)
from discord_mcp.hosting import authorize_request, disable_intranet, enable_intranet, get_hosting_status, rotate_token
from discord_mcp.importers import import_discord_export
from discord_mcp.live_browser import DiscordBrowserController
from discord_mcp.policy import DiscordPolicy, PolicyLockedError, PolicyViolationError, load_policy, save_policy
from discord_mcp.process_identity import apply_current_process_identity, ensure_branded_launcher
from discord_mcp.roshi_ecosystem import build_server_manager_payload
from discord_mcp.server import mcp as discord_mcp_server
from discord_mcp.vault import DiscordVault


def test_mcp_server_import_and_tools() -> None:
    assert discord_mcp_server is not None
    assert discord_mcp_server.name == SERVICE_ID


def test_smart_app_control_safe_process_identity(tmp_path: Path) -> None:
    pi_source = (Path(__file__).resolve().parent.parent / "discord_mcp" / "process_identity.py").read_text(encoding="utf-8")
    for forbidden in ("BeginUpdateResource", "UpdateResourceW", "EndUpdateResource", "RT_GROUP_ICON"):
        assert forbidden not in pi_source

    res = apply_current_process_identity(SERVICE_ID, "Roshi's Discord MCP")
    assert res["pe_patching"] is False
    exe, extra_env = ensure_branded_launcher(
        plugin_id=SERVICE_ID,
        display_name="Roshi's Discord MCP",
        venv_dir=tmp_path / "venv",
    )
    assert isinstance(exe, Path)
    assert isinstance(extra_env, dict)


def test_server_manager_registration_contract() -> None:
    payload = build_server_manager_payload()
    assert payload["server_id"] == "roshi-discord-mcp"
    assert payload["port"] == 8823
    assert DEFAULT_DASHBOARD_PORT == 8823
    assert payload["local_hostname"] == "roshi.discord.local"
    assert CANONICAL_HOSTNAME == "roshi.discord.local"
    assert payload["auto_start"] is False
    assert payload["expected_exposure"] == "local_only"


def test_storage_root_outside_repo(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin-root"))
    root = get_service_root()
    assert root == (tmp_path / "twin-root" / "discord").resolve()


def test_encrypted_tokens_and_webhook_roundtrip(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = DiscordVault(db_path=tmp_path / "vault" / "discord.db", config_dir=cfg)

    fake_bot_tok = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA1Ng.GaBcDe.exampleSyntheticTokenValue1234567890"
    res = store_discord_credentials(
        account_id="bot_api:demo_bot",
        auth_mode="bot_api",
        token=fake_bot_tok,
        display_name="Demo Bot",
        handle="demo_bot",
        vault=vault,
        config_dir=cfg,
    )
    assert res["token_configured"] is True
    assert fake_bot_tok not in json.dumps(res)
    assert fake_bot_tok not in Path(res["storage_path"]).read_text(encoding="utf-8")
    loaded = load_discord_credentials("bot_api:demo_bot", cfg)
    assert loaded["token"] == fake_bot_tok

    fake_wh_url = "https://discord.com/api/webhooks/100000000000000001/SyntheticWebhookSecretTokenAbCdEf12345"
    wh_res = store_webhook_credentials(
        webhook_id="wh_build_alerts",
        name="Build Alerts",
        webhook_url=fake_wh_url,
        guild_id="gld_101",
        channel_id="ch_202",
        channel_name="deployments",
        vault=vault,
        config_dir=cfg,
    )
    assert wh_res["url_configured"] is True
    assert "SyntheticWebhookSecretToken" not in json.dumps(wh_res)
    assert "SyntheticWebhookSecretToken" not in Path(wh_res["storage_path"]).read_text(encoding="utf-8")
    assert load_webhook_credentials("wh_build_alerts", cfg)["webhook_url"] == fake_wh_url
    assert "[REDACTED-DISCORD-SECRET]" in _scrub_tokens(f"Bot {fake_bot_tok} url={fake_wh_url}")


def test_encrypted_json_helper(tmp_path: Path) -> None:
    p = tmp_path / "secret.enc.json"
    write_encrypted_json(p, {"secret_key": "super_secret_discord_xyz", "num": 7}, config_dir=tmp_path)
    assert "super_secret_discord_xyz" not in p.read_text(encoding="utf-8")
    assert read_encrypted_json(p, config_dir=tmp_path) == {"secret_key": "super_secret_discord_xyz", "num": 7}


def test_policy_lock_redaction_and_mutation_guards(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    pol = DiscordPolicy(
        locked=True,
        read_only_mode=False,
        require_dry_run_confirmation=True,
        ignored_channels=["private-ops"],
        ignored_users=["Hidden User"],
        ignored_keywords=["classified"],
    )
    save_policy(pol, cfg, from_cli=True)

    loaded = load_policy(cfg)
    assert loaded.locked is True
    with pytest.raises(PolicyLockedError):
        save_policy(DiscordPolicy(locked=False), cfg, from_cli=False)

    loaded.assert_mutation_allowed("send_message", mode="bot_api", dry_run=True, confirm=False)
    with pytest.raises(PolicyViolationError):
        loaded.assert_mutation_allowed("send_message", mode="bot_api", dry_run=False, confirm=False)
    loaded.assert_mutation_allowed("send_message", mode="bot_api", dry_run=False, confirm=True)

    fake_tok = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA1Ng.GaBcDe.exampleSyntheticTokenValue1234567890"
    fake_wh = "https://discord.com/api/webhooks/100000000000000001/SyntheticWebhookSecretTokenAbCdEf12345"
    sample = f"Your 2FA code is 918273 token={fake_tok} webhook={fake_wh}"
    redacted = loaded.redact_text(sample)
    assert "918273" not in redacted
    assert fake_tok not in redacted
    assert "SyntheticWebhookSecretToken" not in redacted


def test_vault_guilds_channels_forums_dms_fts5_and_export(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = DiscordVault(db_path=tmp_path / "vault" / "discord.db", config_dir=cfg)

    vault.upsert_account(auth_mode="web", handle="demo_user", display_name="Demo User")
    vault.add_watch_rule(name="Release Watch", keyword="release")

    guild = vault.upsert_guild(name="TWiN Engineering", external_guild_id="9001")
    ch_text = vault.upsert_channel(
        name="engineering",
        channel_type="text",
        guild_id=guild["guild_id"],
        external_channel_id="3001",
    )
    ch_forum = vault.upsert_channel(
        name="rfc-proposals",
        channel_type="forum",
        guild_id=guild["guild_id"],
        external_channel_id="3002",
        topic="Architecture RFC forum",
    )
    ch_fpost = vault.upsert_channel(
        name="Local FTS5 Indexing RFC",
        channel_type="forum_post",
        guild_id=guild["guild_id"],
        parent_id="3002",
        external_channel_id="3003",
        applied_tags=["tag_arch", "tag_sqlite"],
        topic="Proposal for SHA-256 verified release archiving",
    )
    ch_dm = vault.upsert_channel(
        name="Jane Doe",
        channel_type="dm",
        external_channel_id="4001",
        participants=["Jane Doe", "John Smith"],
    )

    m1 = vault.upsert_message(
        channel_id=ch_text["channel_id"],
        guild_id=guild["guild_id"],
        external_message_id="msg_10",
        author_name="Jane Doe",
        body="Drafting the v0.1 release checklist",
        attachments=[{"filename": "spec.png", "url": "https://example.com/spec.png"}],
        reactions=[{"emoji": "🚀", "count": 3}],
        sent_at="2026-12-20T10:00:00Z",
    )
    # Edit preserves original_text + edit_history
    m2 = vault.upsert_message(
        channel_id=ch_text["channel_id"],
        guild_id=guild["guild_id"],
        external_message_id="msg_10",
        author_name="Jane Doe",
        body="Updated release checklist with Peer QA sign-off",
        sent_at="2026-12-20T10:00:00Z",
    )
    assert m1["message_id"] == m2["message_id"]
    assert m2["original_text"] == "Drafting the v0.1 release checklist"
    assert len(m2["edit_history"]) == 1

    # Remote deletion preserves message & original_text
    del_m = vault.mark_message_deleted_remotely("msg_10")
    assert del_m is not None
    assert del_m["deleted_remotely_at"] != ""
    assert del_m["original_text"] == "Drafting the v0.1 release checklist"

    # Attachment-only message in DM is preserved cleanly
    dm_m = vault.upsert_message(
        channel_id=ch_dm["channel_id"],
        external_message_id="msg_dm_1",
        author_name="John Smith",
        body="",
        attachments=[{"filename": "diagram.png", "url": "https://example.com/diagram.png"}],
        sent_at="2026-12-20T11:00:00Z",
    )
    assert "[1 attachment(s)]" in dm_m["body"]

    hits = vault.search("release")
    assert len(hits) >= 2
    assert any(h["item_type"] == "forum_post" for h in hits)
    assert any(h["item_type"] == "message" for h in hits)

    stats = vault.get_stats()
    assert stats["counts"]["guilds"] == 1
    assert stats["counts"]["forum_posts"] == 1
    assert stats["counts"]["dms"] == 1
    assert ch_forum["channel_type"] == "forum"
    assert ch_fpost["is_forum_post"] is True

    rules = vault.list_watch_rules()
    assert rules[0]["hits_count"] >= 1

    bundle = vault.export_archive_bundle(output_dir=tmp_path / "exports", label="discord-unit")
    assert bundle["status"] == "exported"
    manifest = json.loads(Path(bundle["manifest_path"]).read_text(encoding="utf-8"))
    assert manifest["counts"]["messages"] == 2
    for fentry in manifest["files"]:
        fp = Path(bundle["bundle_dir"]) / fentry["name"]
        assert hashlib.sha256(fp.read_bytes()).hexdigest() == fentry["sha256"]


def test_rest_api_mocked_sync_and_dry_run_mutations(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = DiscordVault(db_path=tmp_path / "vault" / "discord.db", config_dir=cfg)
    fake_tok = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA1Ng.GaBcDe.exampleSyntheticTokenValue1234567890"
    store_discord_credentials(
        account_id="bot_api:testbot",
        auth_mode="bot_api",
        token=fake_tok,
        vault=vault,
        config_dir=cfg,
    )
    store_webhook_credentials(
        webhook_id="wh_demo",
        name="Demo Webhook",
        webhook_url="https://discord.com/api/webhooks/100000000000000002/SyntheticWebhookSecretTokenAbCdEf67890",
        vault=vault,
        config_dir=cfg,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/users/@me"):
            return httpx.Response(200, json={"id": "999", "username": "roshi_bot", "bot": True})
        if path.endswith("/users/@me/guilds"):
            return httpx.Response(200, json=[{"id": "111", "name": "Synthetic Guild", "owner": True}])
        if path.endswith("/guilds/111/channels"):
            return httpx.Response(
                200,
                json=[
                    {"id": "222", "type": 0, "name": "general", "topic": "General chat"},
                    {"id": "223", "type": 15, "name": "ideas-forum", "topic": "Forum"},
                ],
            )
        if path.endswith("/guilds/111/threads/active"):
            return httpx.Response(
                200,
                json={
                    "threads": [
                        {
                            "id": "224",
                            "parent_id": "223",
                            "name": "MCP Ideas Thread",
                            "applied_tags": ["tag1"],
                            "thread_metadata": {"archived": False},
                        }
                    ]
                },
            )
        if path.endswith("/channels/222/messages") and request.method == "GET":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "501",
                        "content": "Hello from mocked Discord API!",
                        "timestamp": "2026-12-21T12:00:00Z",
                        "author": {"id": "77", "username": "alice"},
                        "attachments": [],
                        "reactions": [{"emoji": {"name": "✅"}, "count": 2, "me": False}],
                    }
                ],
            )
        if path.endswith("/channels/224/messages") and request.method == "GET":
            return httpx.Response(200, json=[])
        if path.endswith("/channels/222/messages") and request.method == "POST":
            return httpx.Response(
                200,
                json={"id": "502", "content": "Confirmed message", "timestamp": "2026-12-21T12:05:00Z", "author": {"username": "roshi_bot"}},
            )
        if path.endswith("/channels/223/threads") and request.method == "POST":
            return httpx.Response(200, json={"id": "225", "name": "New Forum Post"})
        if "/reactions/" in path:
            return httpx.Response(204)
        if "/api/webhooks/" in path and request.method == "POST":
            return httpx.Response(200, json={"id": "601"})
        return httpx.Response(404, json={"message": "Not mocked"})

    transport = httpx.MockTransport(handler)
    rest = DiscordRestClient(
        vault=vault,
        config_dir=cfg,
        client_factory=lambda timeout=20.0: httpx.Client(transport=transport, timeout=timeout),
    )

    ver = rest.verify_account("bot_api:testbot")
    assert ver["status"] == "verified"
    assert ver["guilds_count"] == 1

    syn = rest.sync_guilds_and_channels("bot_api:testbot")
    assert syn["synced"]["guilds"] == 1
    assert syn["synced"]["channels"] == 2
    assert syn["synced"]["threads"] == 1
    assert syn["synced"]["messages"] == 1

    # Dry-run defaults + confirm=True enforcement
    prev = rest.send_message(account_id="bot_api:testbot", channel_id="222", body="Preview msg", dry_run=True)
    assert prev["status"] == "dry_run_preview"
    with pytest.raises(PolicyViolationError):
        rest.send_message(account_id="bot_api:testbot", channel_id="222", body="Unconfirmed", dry_run=False, confirm=False)
    sent = rest.send_message(account_id="bot_api:testbot", channel_id="222", body="Confirmed message", dry_run=False, confirm=True)
    assert sent["status"] == "sent"

    fp_prev = rest.create_thread_or_forum_post(
        account_id="bot_api:testbot",
        channel_id="223",
        title="New Forum Post",
        body="Forum body",
        applied_tags=["tag1"],
        dry_run=True,
    )
    assert fp_prev["status"] == "dry_run_preview"
    fp_live = rest.create_thread_or_forum_post(
        account_id="bot_api:testbot",
        channel_id="223",
        title="New Forum Post",
        body="Forum body",
        applied_tags=["tag1"],
        dry_run=False,
        confirm=True,
    )
    assert fp_live["status"] == "created"

    rx_live = rest.manage_reaction(
        account_id="bot_api:testbot",
        channel_id="222",
        message_id="501",
        emoji="🔥",
        action="add",
        dry_run=False,
        confirm=True,
    )
    assert rx_live["status"] == "applied"

    wh_prev = rest.send_webhook(webhook_id="wh_demo", body="Deploy alert", dry_run=True)
    assert wh_prev["status"] == "dry_run_preview"
    wh_sent = rest.send_webhook(webhook_id="wh_demo", body="Deploy alert", dry_run=False, confirm=True)
    assert wh_sent["status"] == "sent"
    assert wh_sent["message_id"] == "601"

    # Strict read-only blocks confirmed mutations
    save_policy(DiscordPolicy(read_only_mode=True), cfg, from_cli=True)
    with pytest.raises(PolicyViolationError):
        rest.send_webhook(webhook_id="wh_demo", body="Blocked", dry_run=False, confirm=True)

    # Browser dry-run safety
    browser = DiscordBrowserController(vault=vault, config_dir=cfg)
    b_prev = browser.send_browser_message(channel_url_or_id="222", body="Browser draft", dry_run=True)
    assert b_prev["status"] == "dry_run_preview"


def test_offline_discord_gdpr_package_zip_json_and_csv(tmp_path: Path) -> None:
    vault = DiscordVault(db_path=tmp_path / "vault" / "discord.db", config_dir=tmp_path / "state")
    zip_path = tmp_path / "discord_gdpr_package.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("account/user.json", json.dumps({"id": "555", "username": "demo_archiver", "global_name": "Demo Archiver"}))
        zf.writestr("servers/index.json", json.dumps({"700": "Demo Community"}))
        zf.writestr("messages/index.json", json.dumps({"801": "general", "802": "Jane Doe"}))
        zf.writestr(
            "messages/c801/channel.json",
            json.dumps({"id": "801", "type": 0, "name": "general", "guild": {"id": "700", "name": "Demo Community"}}),
        )
        zf.writestr(
            "messages/c801/messages.json",
            json.dumps(
                [
                    {
                        "ID": "9001",
                        "Timestamp": "2026-11-01 10:00:00+00:00",
                        "Contents": "Welcome to the Discord GDPR JSON import test!",
                        "Attachments": "https://example.com/welcome.png",
                    }
                ]
            ),
        )
        zf.writestr(
            "messages/c802/channel.json",
            json.dumps({"id": "802", "type": 1, "recipients": ["555", "Jane Doe"]}),
        )
        zf.writestr(
            "messages/c802/messages.csv",
            "ID,Timestamp,Contents,Attachments\n9002,2026-11-02 11:00:00+00:00,Checking in via CSV GDPR export,\n",
        )

    res = import_discord_export(vault, zip_path)
    assert res["status"] == "imported"
    assert res["totals"]["guilds"] >= 1
    assert res["totals"]["channels"] == 2
    assert res["totals"]["messages"] == 2
    assert len(vault.search("welcome")) == 1
    assert len(vault.search("CSV")) == 1


def test_hosting_lan_qr_auth_and_live_dashboard_endpoints(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    st = get_hosting_status(cfg)
    assert st["mode"] == "local_only"
    assert st["port"] == 8823
    assert st["canonical_url"] == "https://roshi.discord.local/"

    lan = enable_intranet(cfg)
    assert lan["mode"] == "intranet"
    assert lan["token_configured"] is True
    ok_lan, _ = authorize_request("192.168.1.50", {}, cfg)
    assert ok_lan is False

    rot = rotate_token(cfg)
    assert rot["token_preview"] != lan["token_preview"]
    off = disable_intranet(cfg)
    assert off["mode"] == "local_only"

    httpd, actual_port = serve_dashboard(
        port=0,
        state_dir=cfg,
        vault_path=tmp_path / "vault" / "discord.db",
        blocking=False,
    )
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{actual_port}/api/v1/health", timeout=3) as resp:
            health = json.loads(resp.read().decode("utf-8"))
            assert health["status"] == "ok"
            assert health["service"] == "roshi-discord-mcp"
            assert health["canonical_url"] == "https://roshi.discord.local/"

        with opener.open(f"http://127.0.0.1:{actual_port}/api/v1/status", timeout=8) as resp:
            status = json.loads(resp.read().decode("utf-8"))
            assert "bot_api" in status["supported_modes"]
            assert "gdpr_export" in status["supported_modes"]

        with opener.open(f"http://127.0.0.1:{actual_port}/", timeout=3) as resp:
            html_body = resp.read().decode("utf-8")
            assert "Roshi's Discord Studio" in html_body
            assert "toggleTheater()" in html_body
            assert "toggleFullscreen()" in html_body
            assert "mokugyo.png" in html_body

        with opener.open(f"http://127.0.0.1:{actual_port}/manifest.webmanifest", timeout=3) as resp:
            manifest = json.loads(resp.read().decode("utf-8"))
            assert manifest["name"] == "Roshi's Discord Studio"

        for asset in ("logo.png", "mokugyo.png", "mokugyo-mallet.png"):
            with opener.open(f"http://127.0.0.1:{actual_port}/assets/{asset}", timeout=3) as resp:
                assert resp.status == 200
                assert len(resp.read()) > 1000

        # Non-loopback X-Forwarded-For is treated as remote LAN client and blocked in local_only mode
        req = urllib.request.Request(
            f"http://127.0.0.1:{actual_port}/api/v1/status",
            headers={"X-Forwarded-For": "192.168.1.99"},
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            opener.open(req, timeout=3)
        assert exc_info.value.code == 403
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_cli_doctor_and_policy_commands(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin-cli"))
    rc = cli_main(["doctor"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["service_id"] == "roshi-discord-mcp"
    assert out["canonical_url"] == "https://roshi.discord.local/"

    rc2 = cli_main(["policy", "lock"])
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["locked"] is True

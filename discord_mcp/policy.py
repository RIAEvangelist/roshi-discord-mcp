"""CLI-lockable privacy, mode scope, ignore lists, redaction & outbound-mutation safety policy.

Stored strictly outside source repositories under `<TWiN/Roshi-MCP>/discord/state/policy.json`.

Security invariants:
  - Outbound mutations (sending messages, creating threads/forum posts, posting webhooks,
    adding/removing reactions, editing/deleting messages) ALWAYS default to `dry_run=True`
    and require explicit `dry_run=False, confirm=True` — AND are completely blocked if
    `read_only_mode=True`.
  - When locked from the CLI (`roshi-discord-cli policy lock`), no AI agent can weaken
    ignore lists, redaction rules, `read_only_mode`, or allowed modes.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import SUPPORTED_MODES
from .config import ensure_private_dir, get_default_config_dir, get_shared_dir, tighten_file_permissions


class PolicyLockedError(PermissionError):
    """Raised when an MCP tool attempts to modify a CLI-locked Discord privacy policy."""


class PolicyViolationError(PermissionError):
    """Raised when an operation is blocked by the local Discord safety or privacy policy."""


def _load_shared_privacy_patterns() -> list[dict[str, str]]:
    """Load optional cross-MCP user redaction patterns from `<TWiN/Roshi-MCP>/shared/privacy_patterns.json`."""
    path = get_shared_dir() / "privacy_patterns.json"
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            return [r for r in raw if isinstance(r, dict) and r.get("pattern")]
        if isinstance(raw, dict) and isinstance(raw.get("patterns"), list):
            return [r for r in raw["patterns"] if isinstance(r, dict) and r.get("pattern")]
    except Exception:
        pass
    return []


DEFAULT_REDACTION_PATTERNS: list[dict[str, str]] = [
    {
        "name": "discord_token",
        "pattern": r"\b(?:mfa\.[A-Za-z0-9_-]{20,}|[A-Za-z0-9_-]{24,34}\.[A-Za-z0-9_-]{6,8}\.[A-Za-z0-9_-]{24,})\b",
        "replacement": "[REDACTED-DISCORD-TOKEN]",
    },
    {
        "name": "discord_webhook_url",
        "pattern": r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+",
        "replacement": "[REDACTED-DISCORD-WEBHOOK]",
    },
    {
        "name": "otp_code",
        "pattern": r"(?i)\b(?:confirmation|verification|security|login|2fa|backup)\s+code(?:\s+is)?[:\s]+(\d{4,8})\b",
        "replacement": "[REDACTED-2FA-CODE]",
    },
    {"name": "ssn", "pattern": r"\b\d{3}-\d{2}-\d{4}\b", "replacement": "[REDACTED-SSN]"},
    {"name": "card_number", "pattern": r"\b(?:\d[ -]*?){13,16}\b", "replacement": "[REDACTED-CARD]"},
]


@dataclass
class DiscordPolicy:
    locked: bool = False
    read_only_mode: bool = False
    require_dry_run_confirmation: bool = True
    max_batch_mutations: int = 10
    allowed_modes: list[str] = field(default_factory=lambda: list(SUPPORTED_MODES))
    ignored_accounts: list[str] = field(default_factory=list)
    ignored_guilds: list[str] = field(default_factory=list)
    ignored_channels: list[str] = field(default_factory=list)
    ignored_users: list[str] = field(default_factory=list)
    ignored_keywords: list[str] = field(default_factory=list)
    redaction_patterns: list[dict[str, str]] = field(
        default_factory=lambda: [dict(p) for p in DEFAULT_REDACTION_PATTERNS]
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "locked": bool(self.locked),
            "read_only_mode": bool(self.read_only_mode),
            "require_dry_run_confirmation": bool(self.require_dry_run_confirmation),
            "max_batch_mutations": int(max(1, self.max_batch_mutations)),
            "allowed_modes": [m for m in self.allowed_modes if m in SUPPORTED_MODES] or list(SUPPORTED_MODES),
            "ignored_accounts": list(self.ignored_accounts),
            "ignored_guilds": list(self.ignored_guilds),
            "ignored_channels": list(self.ignored_channels),
            "ignored_users": list(self.ignored_users),
            "ignored_keywords": list(self.ignored_keywords),
            "redaction_patterns": list(self.redaction_patterns),
        }

    def is_mode_allowed(self, mode: str) -> bool:
        m = str(mode or "").strip().lower()
        if not m:
            return True
        return m in {x.strip().lower() for x in self.allowed_modes}

    def assert_mode_allowed(self, mode: str) -> None:
        if mode and not self.is_mode_allowed(mode):
            raise PolicyViolationError(
                f"Mode {mode!r} is disabled in Roshi's Discord MCP privacy policy."
            )

    def is_ignored(
        self,
        *,
        account_id: str = "",
        guild_id: str = "",
        guild_name: str = "",
        channel_id: str = "",
        channel_name: str = "",
        user: str = "",
        text: str = "",
    ) -> bool:
        if account_id and account_id.strip().lower() in {a.strip().lower() for a in self.ignored_accounts}:
            return True
        if guild_id or guild_name:
            g_cands = {guild_id.strip().lower(), guild_name.strip().lower()} - {""}
            for pat in self.ignored_guilds:
                clean = pat.strip().lower()
                if clean and any(clean == c or clean in c for c in g_cands):
                    return True
        if channel_id or channel_name:
            c_cands = {channel_id.strip().lower(), channel_name.strip().lower()} - {""}
            for pat in self.ignored_channels:
                clean = pat.strip().lower()
                if clean and any(clean == c or clean in c for c in c_cands):
                    return True
        if user:
            low_u = user.strip().lower()
            for pat in self.ignored_users:
                clean = pat.strip().lower()
                if clean and clean in low_u:
                    return True
        if text:
            low_t = text.lower()
            for kw in self.ignored_keywords:
                clean = kw.strip().lower()
                if clean and clean in low_t:
                    return True
        return False

    def assert_allowed(
        self,
        *,
        mode: str = "",
        account_id: str = "",
        guild_id: str = "",
        guild_name: str = "",
        channel_id: str = "",
        channel_name: str = "",
        user: str = "",
        text: str = "",
    ) -> None:
        if mode:
            self.assert_mode_allowed(mode)
        if self.is_ignored(
            account_id=account_id,
            guild_id=guild_id,
            guild_name=guild_name,
            channel_id=channel_id,
            channel_name=channel_name,
            user=user,
            text=text,
        ):
            raise PolicyViolationError(
                "Access blocked by local Roshi Discord MCP privacy/ignore policy."
            )

    def assert_mutation_allowed(
        self,
        operation: str,
        *,
        mode: str = "",
        dry_run: bool = True,
        confirm: bool = False,
        account_id: str = "",
        guild_id: str = "",
        channel_id: str = "",
        user: str = "",
    ) -> None:
        self.assert_allowed(
            mode=mode,
            account_id=account_id,
            guild_id=guild_id,
            channel_id=channel_id,
            user=user,
        )
        if not dry_run:
            if self.read_only_mode:
                raise PolicyViolationError(
                    f"Mutation {operation!r} blocked: Roshi's Discord MCP is currently in read_only_mode."
                )
            if self.require_dry_run_confirmation and not confirm:
                raise PolicyViolationError(
                    f"Mutation {operation!r} requires explicit confirmation (dry_run=False, confirm=True) "
                    "after reviewing a dry_run preview."
                )

    def redact_text(self, text: str) -> str:
        out = str(text or "")
        if not out:
            return out
        patterns = list(self.redaction_patterns) + _load_shared_privacy_patterns()
        for rule in patterns:
            pat = str(rule.get("pattern") or "")
            rep = str(rule.get("replacement") or "[REDACTED]")
            if not pat:
                continue
            try:
                out = re.sub(pat, rep, out)
            except re.error:
                continue
        return out


def policy_path(config_dir: Path | None = None) -> Path:
    base = Path(config_dir or get_default_config_dir()).expanduser().resolve()
    return base / "policy.json"


def load_policy(config_dir: Path | None = None) -> DiscordPolicy:
    path = policy_path(config_dir)
    if not path.is_file():
        return DiscordPolicy()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return DiscordPolicy()
        allowed = [
            str(m).strip().lower()
            for m in raw.get("allowed_modes", list(SUPPORTED_MODES))
            if str(m).strip().lower() in SUPPORTED_MODES
        ]
        return DiscordPolicy(
            locked=bool(raw.get("locked", False)),
            read_only_mode=bool(raw.get("read_only_mode", False)),
            require_dry_run_confirmation=bool(raw.get("require_dry_run_confirmation", True)),
            max_batch_mutations=int(max(1, raw.get("max_batch_mutations", 10))),
            allowed_modes=allowed or list(SUPPORTED_MODES),
            ignored_accounts=[str(x) for x in raw.get("ignored_accounts", []) if str(x).strip()],
            ignored_guilds=[str(x) for x in raw.get("ignored_guilds", []) if str(x).strip()],
            ignored_channels=[str(x) for x in raw.get("ignored_channels", []) if str(x).strip()],
            ignored_users=[str(x) for x in raw.get("ignored_users", []) if str(x).strip()],
            ignored_keywords=[str(x) for x in raw.get("ignored_keywords", []) if str(x).strip()],
            redaction_patterns=(
                [r for r in raw.get("redaction_patterns", []) if isinstance(r, dict) and r.get("pattern")]
                or [dict(p) for p in DEFAULT_REDACTION_PATTERNS]
            ),
        )
    except Exception:
        return DiscordPolicy()


def save_policy(policy: DiscordPolicy, config_dir: Path | None = None, *, from_cli: bool = False) -> DiscordPolicy:
    current = load_policy(config_dir)
    if current.locked and not from_cli:
        raise PolicyLockedError(
            "Discord privacy policy is locked via CLI. Unlock it explicitly from `roshi-discord-cli policy unlock`."
        )
    path = policy_path(config_dir)
    ensure_private_dir(path.parent)
    data = policy.to_dict()
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    tighten_file_permissions(tmp)
    tmp.replace(path)
    tighten_file_permissions(path)
    return load_policy(config_dir)

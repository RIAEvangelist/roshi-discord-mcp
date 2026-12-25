<!-- mcp-name: io.github.RIAEvangelist/roshi-discord-mcp -->

<p align="center">
  <a href="site/index.html">
    <img src="assets/roshi-discord-mcp-header.png" alt="Roshi's Discord MCP — Servers, Channels, Forums, DMs, Webhooks & FTS5 Vault" width="100%" />
  </a>
</p>

<h1 align="center">Roshi's Discord MCP</h1>

<p align="center">
  <strong>100% Local-First Discord MCP — TWiN's Bridge Web · Official Bot &amp; OAuth2 REST API · Encrypted Webhooks · Offline GDPR ZIP/JSON/CSV Importer · SHA-256 FTS5 Vault</strong>
</p>

<p align="center">
  <a href="site/index.html"><strong>Docs Source</strong></a> ·
  <a href="site/modes.html">Connection Modes</a> ·
  <a href="site/tools.html">MCP Tools &amp; CLI</a> ·
  <a href="site/security.html">Privacy &amp; Safety</a> ·
  <a href="https://roshi.thewizardnexus.com/"><strong>Roshi Storefront</strong></a> ·
  <a href="https://thewizardnexus.com/"><strong>The Wizard Nexus</strong></a> ·
  <a href="https://github.com/RIAEvangelist/roshi-discord-mcp"><strong>GitHub Repository</strong></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.1.0-d4a853?style=flat-square" alt="Version 0.1.0" />
  <img src="https://img.shields.io/badge/python-%3E%3D3.10-38bdf8?style=flat-square" alt="Python >=3.10" />
  <img src="https://img.shields.io/badge/MCP-2.x-d4a853?style=flat-square" alt="MCP 2.x" />
  <img src="https://img.shields.io/badge/AI%20Hosts-Hermes%20%7C%20Antigravity%20%7C%20Claude%20%7C%20Codex%20%7C%20OpenClaw%20%7C%20VS%20Code-0e192c?style=flat-square" alt="Multi-AI Hosts" />
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-34d399?style=flat-square" alt="Windows | macOS | Linux" />
  <img src="https://img.shields.io/badge/license-MIT-94a3b8?style=flat-square" alt="MIT License" />
</p>

<p align="center">
  <strong>Available On:</strong>
  <a href="https://github.com/RIAEvangelist/roshi-discord-mcp">GitHub</a> ·
  <a href="https://pypi.org/project/roshi-discord-mcp/">PyPI</a> ·
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.RIAEvangelist/roshi-discord-mcp">Official MCP Registry</a> ·
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-discord-mcp">Glama Directory</a>
</p>

<p align="center">
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-discord-mcp">
    <img width="380" height="200" src="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-discord-mcp/badge" alt="Roshi's Discord MCP on Glama" />
  </a>
</p>

> **100% Local-First Notice:** `roshi-discord-mcp` is designed to be **installed and run locally on your own machine, device, or private server** — never a cloud SaaS. All encrypted Bot/OAuth2 tokens, Webhook URLs, SQLite FTS5 vaults, watch rules, and SHA-256 export bundles stay strictly on hardware you control (`%LOCALAPPDATA%\TWiN\Roshi-MCP\discord\` on Windows, `~/Library/Application Support/TWiN/Roshi-MCP/discord/` on macOS, `~/.local/share/TWiN/Roshi-MCP/discord/` on Linux). Optional Intranet (LAN) Studio access is strictly opt-in with Bearer authentication and offline QR pairing.

---

## Hybrid Discord Coverage

| Mode | Capabilities | Local Vault &amp; Search | Dry-Run-Safe Outbound |
|---|---|---|---|
| **TWiN's Bridge Web (`web`)** | Live `discord.com/app` servers, channels, DMs &amp; attachments (zero CDP prompts) | Full SQLite FTS5 indexing + SHA-256 digests | Dry-run staged message preview |
| **Bot &amp; OAuth2 API (`bot_api` / `oauth2`)** | REST v10 guilds, channels, active threads, forum posts, embeds &amp; reactions | DPAPI / PBKDF2 encrypted tokens (`0600`) | Dry-run-gated sends, threads, forum posts &amp; reactions |
| **Webhooks (`webhook`)** | Encrypted Webhook URL registration (`state/tokens/`) | Masked previews + audit log | Dry-run-gated webhook payload delivery |
| **Offline GDPR Importer (`gdpr_export`)** | Official Discord "Request all of my Data" `.zip` / folder / JSON / CSV | Preserves servers, channels, DMs &amp; attachments | Read-only archive + SHA-256 bundle export |

---

## Key Capabilities

- **First-Class Multi-AI & Open-Source Support**: Built for **Hermes, OpenClaw, goose, Cline, Continue, Ollama/local agents, VS Code / GitHub Copilot, Antigravity, Claude Code, and Codex** via standard MCP (`stdio` + Streamable HTTP), standalone `roshi-discord-cli`, and a local REST API (`https://roshi.discord.local/`).
- **Non-Destructive SHA-256 SQLite FTS5 Vault**: Indexes guilds, channels, threads, forum posts, DMs, attachments, and reactions while preserving `original_text`, `edit_history`, and `deleted_remotely_at`.
- **Dry-Run-Gated Mutations & CLI-Locked Privacy Policy**: Every outbound send, forum post, webhook, reaction, or edit/delete defaults to `dry_run=True` preview and requires `dry_run=False, confirm=True`. Lock ignore lists, redaction rules, or strict `read_only_mode` from the CLI (`roshi-discord-cli policy lock`).
- **Smart App Control / Avast Safe Process Identity**: Zero runtime PE `.exe` patching on Windows — preserves original signed Python binaries cleanly.
- **Roshi's Discord Studio (`https://roshi.discord.local/`)**: Port `8823` (`auto_start=False`), resizable/collapsible side rails, Theater (`T`) and Fullscreen (`F`) modes, Zen Mokugyo loader, offline QR Intranet sharing, and native chromeless desktop app launch (`open_dashboard`).

---

## Quick Start

### 1. Install

```bash
git clone https://github.com/RIAEvangelist/roshi-discord-mcp.git
cd roshi-discord-mcp
pip install -e .
```

### 2. Connect to Any AI Host (Hermes, Antigravity, Claude Code, Codex, VS Code, OpenClaw)

```json
{
  "mcpServers": {
    "roshi-discord-mcp": {
      "command": "python",
      "args": ["/path/to/roshi-discord-mcp/bootstrap_mcp.py"]
    }
  }
}
```

### 3. Standalone CLI & Studio Dashboard

```bash
roshi-discord-cli doctor
roshi-discord-cli import ~/Downloads/discord-package.zip
roshi-discord-cli search "deployment notes"
roshi-discord-cli hosting open-dashboard
roshi-discord-cli policy lock
```

---

## Accessibility & Internationalization (WAI-ARIA 1.2 + 10 Locales)

Both the documentation site ([`site/i18n.js`](site/i18n.js)) and the local Discord Studio & Intranet sign-in experience ([`discord_mcp/dashboard.py`](discord_mcp/dashboard.py), [`discord_mcp/hosting.py`](discord_mcp/hosting.py), [`discord_mcp/lan_share.py`](discord_mcp/lan_share.py)) support standards-based accessibility and browser locale detection:

- **WAI-ARIA 1.2 & Keyboard Ergonomics:** Semantic landmarks, skip-to-content navigation, accessible labels/live status regions, responsive mobile navigation, and keyboard focus management.
- **10 Languages with RTL Support (`Intl.Locale`):** Browser auto-detection and switcher support for `en`, `es`, `fr`, `de`, `ja`, `ko`, `zh`, `ar` (RTL `dir="rtl"`), `pt`, and `hi`.

---

## The Wizard Nexus & Roshi Ecosystem

**Roshi's Discord MCP** (`v0.1.0`) is built by **RIAEvangelist (Roshi)** as part of **The Wizard Nexus (TWiN)** local-first AI & evidence preservation ecosystem:

- **The Wizard Nexus:** [https://thewizardnexus.com/](https://thewizardnexus.com/) · **Technology & Architecture:** [https://thewizardnexus.com/technology.html](https://thewizardnexus.com/technology.html)
- **Roshi MCP Environment & Storefront:** [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/)
- **Companion TWiN Platforms:** **Redress** ([https://redress.thewizardnexus.com/](https://redress.thewizardnexus.com/)) · **Sentinel** ([https://sentinel.thewizardnexus.com/](https://sentinel.thewizardnexus.com/)) · **PreCrisis** ([https://precrisis.ai/](https://precrisis.ai/))
- **Local Documentation Site Source:** [site/index.html](site/index.html) (`https://roshi.discord.local/` Studio)

---

## License

MIT © [RIAEvangelist (Roshi)](https://github.com/RIAEvangelist) — see [LICENSE](LICENSE). Commercial storefront & ecosystem information: [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/).

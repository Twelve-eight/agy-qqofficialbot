# agy-qqofficialbot

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20.0-339933.svg)](https://nodejs.org/)

A lightweight, production-hardened, sandboxed MCP bridge connecting the official **Google Antigravity CLI (`agy`)** to the **Tencent QQ Official Bot SDK (`@tencent-connect/qqbot-nodejs`)**.

> [中文文档](README.md)

## Key Features

- **Official CLI & Standard 1× Quota Hygiene**
  - Invokes the official `agy` CLI (`--sandbox --output-format json --disable-slash-commands`) without unofficial protocol proxies or automated multi-account rotation.
  - Never passes `--agent` or relies on custom agent definitions, keeping quota usage at the standard 1× rate while managing persona and rules via `system-prompt.txt` and MCP tools.
- **`@`-Triggered Replies with Full Backlog by Default (Optional Idle-Chat Pruning)**
  - **Default mode (`PRUNE_IDLE_CHAT=0`)**: Buffers all non-`@` group messages in the backlog without dropping older messages or omitting attachment paths, delivering the full context alongside trailing `@` mentions on debounce (`2.5s`, max `10s`).
  - **Optional busy-group compaction (`PRUNE_IDLE_CHAT=1`)**: Enables periodic send-disabled background digests every `IDLE_DIGEST_COUNT` messages (default `20`), backlog cap (`60`), per-turn idle context cap (`12`), and attachment path folding for older unrelated messages (each knob can also be overridden individually).
  - **Bare `@` Prior-Message Association**: Supports the common pattern of sending an image/message first and a bare `@Bot` message immediately after (3-minute per-sender window, survives digest flushes).
  - **Persistent Quoted-Message Resolution (`ref-index.json`)**: Indexes the latest 2,000 inbound/outbound messages by `msgIdx` and `messageId`, merged with QQ `msgElements[0]` fallback and automatic attachment download.
- **Global Single Session, Cross-Channel Identity & Long-Term Memory**
  - One shared Antigravity session across all groups and C2C chats with unified person IDs (`p_XX`), automatic `union_openid` merging, and `/whoami`, `/nick`, `/link` self-service commands.
  - **Idle Context Rotation (`100k` tokens + `90s` idle by default)**: Saves `memory.md` and rotates to a fresh session without interrupting active multi-turn tasks, backed by `480k / 500k` hard safety caps.
- **11 Local Streamable HTTP MCP Tools (`http://127.0.0.1:18791/mcp`)**
  - Messaging: `qq_send_text`, `qq_send_image`, `qq_send_file`, `qq_recall_message`, `qq_send_typing`, `qq_get_recent_messages`
  - Sticker vault: `qq_save_sticker`, `qq_list_stickers` (magic-byte format detection, SHA-256 deduplication, LRU eviction)
  - Optional external image API: `qq_generate_image` (OpenAI-compatible `/v1/images/generations`; API key never enters the `agy` sandbox)
  - Safe web reader: `web_fetch` (per-hop DNS resolution + IPv4/IPv6 private-range blocking + direct `--resolve` IP pinning against DNS rebinding, HTML readability extraction, GitHub repo/README/raw-file extraction; when using `AGY_PROXY`, also block private egress at the proxy layer)
  - Long-term memory: `mw` (atomic full-file replacement of `memory.md`)
- **Defense-in-Depth Security**
  - Case-insensitively strips `QQBOT_*`, `IMAGE_API_*`, `OWNER_OPENIDS`, `ENV_FILE`, `MCP_AUTH_TOKEN`, and internal path env vars before spawning `agy` or `curl`.
  - Enforces `realpath` boundary checks on local uploads and blocks exporting `memory.md`, `people.md`, and `history/` archives via `qq_send_file`.
  - Fail-closed access control: `/reset` and `/new` are disabled when `OWNER_OPENIDS` is empty; invalid `C2C_LLM_MODE` values fall back to `off`; local MCP server validates `Host`/`Origin` against DNS rebinding and supports optional `MCP_AUTH_TOKEN`.
  - Sliding-window per-chat rate limiting (`3 / 10s`, `20 / min`, max `5` sends/turn) and automatic session recovery on timeouts.

## Quick Start

### Prerequisites

- **Node.js** `>= 20.0.0` (required by `@tencent-connect/qqbot-nodejs`)
- **curl** (used by `web_fetch`)
- **Official Antigravity CLI (`agy`)**, authenticated for the OS user running the bot (`agy models` should list your available models)
- **Tencent QQ Official Bot credentials** (`QQBOT_APP_ID` and `QQBOT_APP_SECRET`)

### Setup

```bash
git clone https://github.com/Twelve-eight/agy-qqofficialbot.git
cd agy-qqofficialbot
npm install

cp .env.example .env
chmod 600 .env
# Edit .env with your QQBOT_APP_ID, QQBOT_APP_SECRET, BOT_NAME, AGY_MODEL, etc.

mkdir -p data
cp config/system-prompt.example.txt data/system-prompt.txt
```

Register the local MCP server with `agy`:

```bash
bash config/mcp-register.example.sh
```

Configure `~/.gemini/antigravity-cli/settings.json` following [config/agy-settings.example.json](config/agy-settings.example.json) (keeps terminal sandbox enabled while denying loopback/metadata URLs and credential files).

Run offline checks and start:

```bash
npm run check
npm start
```

For production systemd deployment, see [deploy/agy-qqofficialbot.service.example](deploy/agy-qqofficialbot.service.example).

## License

Released under the [MIT License](LICENSE). Runtime dependencies (`@tencent-connect/qqbot-nodejs` and `ws`) are also MIT-licensed.

# agy-qqofficialbot

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20.0-339933.svg)](https://nodejs.org/)

A lightweight MCP bridge connecting the official **Google Antigravity CLI (`agy`)** to the **Tencent QQ Official Bot SDK (`@tencent-connect/qqbot-nodejs`)**, featuring per-channel isolation by default, fail-closed access control, file-backed prompts, authenticated MCP tools, and SSRF protection.

> [中文文档](README.md)

## Key Features

- **Official CLI & 1× Standard Quota Hygiene**
  - Invokes the official `agy` CLI (`--sandbox --output-format json --disable-slash-commands`) with strict whitelist validation for `AGY_MODE` and `AGY_EFFORT`.
  - Never passes `--agent`, keeping quota consumption at the standard 1× rate.
- **Per-Channel Isolation by Default (`SESSION_SCOPE=channel`)**
  - Every group and C2C chat runs with its own conversation state (`channel-sessions.json`), isolated workspace subdirectory (`workspace/channels/<slug>/`), `inbox/`, per-channel `stickers/`, and bridge-managed long-term memory stored **outside** the workspace (`BOT_DATA_DIR/memories/<slug>.md`).
  - Persistent chat archives live outside the model workspace (`BOT_DATA_DIR/history/` with 5 MiB rotation). `qq_get_recent_messages` enforces active-turn channel authorization (`chat: "all"` removed); `qq_recall_message` enforces single-segment ID format and channel bot-ownership checks against REST path traversal; `ALLOW_BRAIN_IMAGES` defaults to `0` in `channel` mode.
  - Opt-in `SESSION_SCOPE=global` remains available for mutually trusted private circles with an explicit startup warning.
- **`@`-Triggered Replies, File-Backed Prompts & Prompt-Injection Fences**
  - **Default (`PRUNE_IDLE_CHAT=0`)**: Retains full non-`@` backlog and attachment paths bounded by `MAX_PROMPT_BYTES` (default `64 KiB`) and `MAX_GLOBAL_PENDING` (`5000`); optional `PRUNE_IDLE_CHAT=1` enables busy-group compaction.
  - **Zero `E2BIG` & Zero `ps` Leakage**: Writes full turn prompts (including `turn_id` and sanitized user text wrapped in a per-turn random nonce fence `<<<UNTRUSTED_CHAT_DATA_...>>>`) to a `0600` workspace file `.turns/prompt-<rand>.txt` and passes only a tiny fixed pointer to `-p`. Temp files are deleted immediately after each turn; failures notify both groups and C2C chats instead of silently dropping mentions.
  - **Bare `@` Prior Association & Same-Channel Quoted-Message Resolution**: Resolves `ref-index.json` strictly within the same channel, verifies inbound attachment URLs against SSRF, and protects active/quoted files during inbox pruning.
- **11 Authenticated Local MCP Tools (`http://127.0.0.1:18791/mcp`)**
  - **HTTP Security & Crash Resilience**: Requires valid `Host` header, validates `Origin` when present, enforces constant-time Bearer token auth (auto-generates a persistent `0600` token in `data/mcp-auth.token` on loopback; refuses to bind non-loopback without explicit `MCP_AUTH_TOKEN`), and handles `null`/malformed JSON-RPC bodies and aborted streams (`ECONNRESET`) without crashing.
  - **Tool Authorization**: All 11 tools require an active `turn_id` and per-turn capability whitelists (`digest` turns disable all tools; `memory-save` turns allow only `mw`, blocking `web_fetch` and stickers/send tools).
  - **`mw` Guardrails**: Memory files live outside the model workspace (`BOT_DATA_DIR/memories/`) so built-in `write_file` cannot bypass `mw`; creates `.bak` backups; rejects >50% shrink without `confirm_shrink=true`; supports `MEMORY_WRITE_POLICY=owner` (requires all direct senders in batch to be owners); injects memory inside a per-turn random nonce fence (`<<<UNTRUSTED_MEMORY_DATA_...>>>`).
  - **`qq_send_image` & `qq_send_file`**: Both enforce active-workspace `realpath` checks and block internal files (`memory.md`, `memory.md.bak`, `people.md`, `.turns/`, `BOT_DATA_DIR`). `qq_send_image` additionally verifies image magic bytes (jpg/png/gif/webp).
  - **`qq_generate_image`**: Enforces per-turn (default `1`) and daily (default `20`) caps regardless of `send_to_qq`, plus `IMAGE_API_ALLOWED_MODELS` and `IMAGE_API_ALLOWED_SIZES` whitelists.
  - **`qq_send_text`**: Surrogate-pair-safe chunking (never splits emoji) and explicit truncation notice (`truncated`, `dropped_chunks`) when exceeding max chunks.
  - **`web_fetch`**: Per-hop DNS + IPv4/IPv6 private-range blocking, direct `--resolve` IP pinning, `curl -q --max-filesize`, stdin proxy config (`--config -`, never in `ps`), and query-stripped logs.
- **Fail-Closed Access Control & Hardened `/link`**
  - `ALLOWED_GROUPS` defaults to fail-closed (requires explicit group IDs or `ALLOW_ALL_GROUPS=1`); supports `BLOCKED_OPENIDS` and per-`(chat, sender)` inbound rate limiting.
  - `OWNER_OPENIDS` checks raw incoming QQ author IDs directly (never inherits mutable `person.identities`); owner identities cannot participate in `/link` merges.
  - `/link` is strictly one-way **C2C create → group consume** (never broadcasts codes in groups), using 8-char 40-bit codes with 90s TTL and 5-fail/hour per-sender lockout (mistyped `/link <arg>` messages are intercepted by the command layer and never enter LLM or history).
  - Fail-closed startup `SANDBOX_PREFLIGHT=1` verifies Linux unprivileged user namespaces and audits `settings.json`; child env uses a strict **allowlist** (`buildSafeChildEnv`) that always preserves loopback exemptions in `NO_PROXY`/`no_proxy`; secrets can be supplied via systemd `LoadCredential=`.

## Security Model & Boundaries

- **Terminal Sandbox**: `agy --sandbox` relies on Linux unprivileged user namespaces. `SANDBOX_PREFLIGHT=1` fails closed at startup if userns is unavailable or `settings.json` is missing/unsafe; run `npm run probe:sandbox` for an active positive-controlled check.
- **Built-in File Tools & Single-UID Scope**: `read_file` / `write_file` / `read_url` are governed by absolute-path `settings.json` `permissions.deny` rules (covering `BOT_DATA_DIR`, `/run/credentials`, `~/.gemini/antigravity-cli`, etc., ideally with root-owned read-only `settings.json`), not the OS terminal sandbox. When sharing a single OS UID across groups, `SESSION_SCOPE=channel` isolates sessions, MCP channel authorization, out-of-workspace `memories/` and `history/`, and `cwd`, but cannot prevent built-in `read_file` from traversing `../<other_channel>` inbox files; use separate containers/UIDs for strong multi-tenant isolation.
- **Accidental-Export Guard vs Hard Isolation**: Blocking `.turns/` / internal files inside `qq_send_image` and `qq_send_file` prevents accidental attachment leaks; confidentiality of `.env`, OAuth tokens, `BOT_DATA_DIR/history`, and `BOT_DATA_DIR/memories` comes from keeping them outside the workspace, combined with absolute-path `deny` rules, systemd hardening, and `LoadCredential=`.

## Quick Start

```bash
git clone https://github.com/Twelve-eight/agy-qqofficialbot.git
cd agy-qqofficialbot
npm ci

cp .env.example .env
chmod 600 .env
# Fill QQBOT_APP_ID, QQBOT_APP_SECRET, OWNER_OPENIDS, and ALLOWED_GROUPS (or ALLOW_ALL_GROUPS=1).

mkdir -p data workspace && chmod 700 data workspace
cp config/system-prompt.example.txt data/system-prompt.txt
```

Configure `~/.gemini/antigravity-cli/settings.json` with **absolute-path** deny rules based on [config/agy-settings.example.json](config/agy-settings.example.json), then register the authenticated local MCP server (`--type` and `--header` must precede `<name>` in `agy` 1.5.x):

```bash
MCP_TOKEN_FILE=./data/mcp-auth.token bash config/mcp-register.example.sh
```

Verify and start:

```bash
npm run check
npm test
# Optional active sandbox probe (uses 1 short agy turn):
npm run probe:sandbox
npm start
```

See [deploy/agy-qqofficialbot.service.example](deploy/agy-qqofficialbot.service.example) for the hardened systemd unit (`RestartPreventExitStatus=1 2`, `ProtectSystem=strict`, `UMask=0077`, `LoadCredential=`).

## License

Released under the [MIT License](LICENSE). Runtime dependencies (`@tencent-connect/qqbot-nodejs` and `ws`) are MIT-licensed.

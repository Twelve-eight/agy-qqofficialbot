# agy-qqofficialbot

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20.0-339933.svg)](https://nodejs.org/)
[![Antigravity Plugin](https://img.shields.io/badge/Antigravity_Plugin-v1.3.0-1D4ED8.svg)](plugin.json)

A sandboxed MCP bridge connecting the official **Google Antigravity CLI (`agy`)** to the **Tencent QQ Official Bot SDK (`@tencent-connect/qqbot-nodejs`)**, featuring per-channel isolation by default, fail-closed access control, strict `settings.json` allowlist preflight, file-backed prompts, authenticated MCP tools, and SSRF protection.

> [中文文档](README.md) · [Plugin Manifest](plugin.json) · [Setup Skill](skills/agy-qqofficialbot-setup/SKILL.md)
>
> **Antigravity Plugin (for your personal operator OS user)**: Ships an official root `plugin.json`, `assets/logo.svg`, and `skills/agy-qqofficialbot-setup/SKILL.md` (with no custom `agents/` directory to preserve 1× quota). Install from a clean source using the official CLI under your **personal development OS user**: `agy plugin install https://github.com/Twelve-eight/agy-qqofficialbot` (or clone a **separate clean copy** without `.env`/`data/` and run `agy plugin validate --strict <clean-dir> && agy plugin install <clean-dir>`). **Never run `agy plugin install` against or symlink a live runtime deployment directory containing `.env`/`data/`/`workspace/`**, and do not install this plugin on the dedicated OS user running the headless bot.

## Key Features

- **Official CLI & 1× Standard Quota Hygiene**
  - Invokes the official `agy` CLI (`--sandbox --output-format json --disable-slash-commands`) with strict whitelist validation for `AGY_MODE` and `AGY_EFFORT`.
  - Never passes `--agent`, keeping quota consumption at the standard 1× rate.
- **Per-Channel Isolation by Default (`SESSION_SCOPE=channel`)**
  - Every group and C2C chat runs with its own conversation state (`channel-sessions.json`), isolated workspace subdirectory (`workspace/channels/<slug>/`), `inbox/`, per-channel `stickers/`, and bridge-managed long-term memory stored **outside** the workspace (`BOT_DATA_DIR/memories/<slug>.md`).
  - Persistent chat archives live outside the model workspace (`BOT_DATA_DIR/history/` with 5 MiB rotation). `qq_get_recent_messages` enforces active-turn channel authorization (`chat: "all"` removed); `qq_recall_message` enforces single-segment ID format and channel bot-ownership checks against REST path traversal; `ALLOW_BRAIN_IMAGES` defaults to `0` in `channel` mode.
  - Opt-in `SESSION_SCOPE=global` remains available for mutually trusted private circles with an explicit startup warning.
- **`@`-Triggered Replies, File-Backed Prompts & Prompt-Injection Fences**
  - **Default (`PRUNE_IDLE_CHAT=0`)**: Retains full non-`@` backlog and attachment paths bounded by `MAX_PROMPT_BYTES` (default `64 KiB`) and `MAX_GLOBAL_PENDING` (`5000`); optional `PRUNE_IDLE_CHAT=1` enables busy-group compaction. When multiple queued `@` messages exceed the per-turn byte budget, the newest `@` message is guaranteed (safely UTF-8 truncated if oversized alone) and earlier overflowed `@` messages are requeued for the next turn under retry/queue caps (notifying discarded senders if capped instead of dropping silently).
  - **Zero `E2BIG` & Zero `ps` Leakage**: Writes full turn prompts (including `turn_id` and sanitized user text wrapped in a per-turn random nonce fence `<<<UNTRUSTED_CHAT_DATA_...>>>`) to a `0600` workspace file `.turns/prompt-<rand>.txt` and passes only a tiny fixed pointer to `-p`. Temp files are deleted immediately after each turn; failures notify both groups and C2C chats instead of silently dropping mentions.
  - **Bare `@` Prior Association & Same-Channel Quoted-Message Resolution**: Resolves `ref-index.json` strictly within the same channel, verifies inbound attachment URLs against SSRF, and protects active/quoted files during inbox pruning.
- **13 Authenticated Local MCP Tools (`http://127.0.0.1:18791/mcp`)**
  - **HTTP Security & Crash Resilience**: Requires valid `Host` header, validates `Origin` when present, enforces constant-time Bearer token auth (auto-generates a persistent `0600` token in `data/mcp-auth.token` on loopback; refuses to bind non-loopback without explicit `MCP_AUTH_TOKEN`), and handles `null`/malformed JSON-RPC bodies and aborted streams (`ECONNRESET`) without crashing.
  - **Tool Authorization**: All 13 tools require an active `turn_id` and per-turn capability whitelists (`digest` turns disable all tools; `memory-save` turns allow only `mw`, blocking `web_fetch` and stickers/send/card tools).
  - **`mw` Guardrails**: Memory files live outside the model workspace (`BOT_DATA_DIR/memories/`) so built-in `write_file` cannot bypass `mw`; creates `.bak` backups; rejects >50% shrink without `confirm_shrink=true`; supports `MEMORY_WRITE_POLICY=owner` (requires all direct senders in batch to be owners); injects memory inside a per-turn random nonce fence (`<<<UNTRUSTED_MEMORY_DATA_...>>>`).
  - **`qq_send_image` & `qq_send_file`**: Both enforce active-workspace `realpath` checks and block internal files (`memory.md`, `memory.md.bak`, `people.md`, `.turns/`, `BOT_DATA_DIR`). `qq_send_image` additionally verifies image magic bytes (jpg/png/gif/webp).
  - **`qq_generate_image`**: Enforces per-turn (default `1`) and daily (default `20`) caps regardless of `send_to_qq`, plus `IMAGE_API_ALLOWED_MODELS` and `IMAGE_API_ALLOWED_SIZES` whitelists.
  - **`qq_send_text`**: Surrogate-pair-safe chunking (never splits emoji) and explicit truncation notice (`truncated`, `dropped_chunks`) when exceeding max chunks.
  - **`web_fetch`**: Per-hop DNS + IPv4/IPv6 private-range blocking, direct `--resolve` IP pinning, `curl -q --max-filesize`, stdin proxy config (`--config -`, never in `ps`), and query-stripped logs.
  - **`sts_search_cards` & `sts_send_card`** (optional, active when `STS_MEME_ENABLED=1`): Search StS1/StS2 cards (including historical versions) and send a card image directly in one call (omit `caption` to send a pure card image like a sticker); logs concise text-only notes (`files: []`) into history/ref-index so card images never enter LLM context.
- **Fail-Closed Access Control & Hardened `/link`**
  - Subscribes strictly to QQ Group + C2C events (`intents: GROUP_AND_C2C`) and fails closed on `guild` / `dm` events at both the inbound handler and `checkGroupAccess`.
  - `ALLOWED_GROUPS` defaults to fail-closed (requires explicit group IDs or `ALLOW_ALL_GROUPS=1`); supports `BLOCKED_OPENIDS` and per-`(chat, sender)` inbound rate limiting enforced **before** downloading attachments or writing history for LLM-triggering messages (unmentioned group attachments have a separate lightweight per-minute cap).
  - `OWNER_OPENIDS` checks raw incoming QQ author IDs directly (never inherits mutable `person.identities`); owner identities cannot participate in `/link` merges; `/myid` helps operators bootstrap IDs (group chat shows only `member_openid` + `group_openid` without exposing `union_openid`; C2C shows `user_openid`/`union_openid` privately).
  - `/link` is strictly one-way **C2C create → group consume** (never broadcasts codes in groups), using 8-char 40-bit codes with 90s TTL and 5-fail/hour per-sender lockout. Unmentioned or throttled group `/link <code>` posts automatically revoke the code and alert the creator via C2C; successful merges also send a C2C confirmation.
  - Fail-closed startup preflight (independently configurable via `SANDBOX_PREFLIGHT_USERNS` and `SANDBOX_PREFLIGHT_SETTINGS`) verifies Linux unprivileged user namespaces and audits `settings.json` (`enableTerminalSandbox=true`, strict `toolPermission` whitelist `proceed-in-sandbox|request-review|strict`, unconditional strict `permissions.allow` allowlist limited to the 13 registered `mcp(qqbot/<tool>)` entries with warnings if any are missing, mandatory `permissions.deny` rules covering `BOT_DATA_DIR`, `ENV_FILE`, OAuth token, `AGY_CLI_HOME`, `~/.gemini/config`, `~/.ssh`, `~/.bashrc`, `~/.bash_profile`, `~/.bash_login`, `~/.profile`, `~/.zshrc`, `~/.config`, and `~/.local`, plus warnings when Linux `read_file(/proc)` or loopback/metadata `read_url(...)` deny rules are omitted); child env uses a strict **allowlist** (`buildSafeChildEnv`) preserving loopback `NO_PROXY`/`no_proxy`; secrets can be supplied via systemd `LoadCredential=`.

## Security Model & Boundaries

- **Terminal Sandbox**: `agy --sandbox` relies on Linux unprivileged user namespaces. Startup preflight fails closed if userns is unavailable or `settings.json` is unsafe (set `SANDBOX_PREFLIGHT_USERNS=0` if only userns is isolated externally while keeping `settings.json` auditing); run `npm run probe:sandbox` for an active check with real `execve` `/proc/$PPID/environ` and `BOT_DATA_DIR` canaries plus a `.turns/` `read_file` positive control (note its inherent LLM probe boundary: canary non-leak and `.turns/` positive read are directly observed by the host, whereas per-check `blocked` outcomes are model self-reported).
- **Built-in File Tools & Single-UID Scope**: `read_file` / `write_file` / `read_url` are governed by absolute-path `settings.json` `permissions.deny` rules (covering `BOT_DATA_DIR`, `/run/credentials`, `~/.gemini/antigravity-cli`, `~/.gemini/config`, and sensitive shell/PATH home paths), not the OS terminal sandbox. When sharing a single OS UID across groups, `SESSION_SCOPE=channel` isolates sessions, MCP channel authorization, out-of-workspace `memories/` and `history/`, and `cwd`, but cannot prevent built-in `read_file` from traversing `../<other_channel>` inbox files, `stickers/`, `generated/`, or transient in-flight `.turns/prompt-*.txt` files; use separate containers/UIDs for strong multi-tenant isolation.
- **Shared Serial Runner**: Even with per-channel sessions, the single bridge process and underlying `agy` quota are shared serially across allowed groups; inbound rate limits reduce abuse velocity rather than providing hard per-tenant quota isolation.
- **Accidental-Export Guard vs Hard Isolation**: Blocking `.turns/` / internal files inside `qq_send_image` and `qq_send_file` prevents accidental attachment leaks; confidentiality of `.env`, OAuth tokens, `BOT_DATA_DIR/history`, and `BOT_DATA_DIR/memories` comes from keeping them outside the workspace, combined with absolute-path `deny` rules, systemd hardening, and `LoadCredential=`.
- **Proxy SSRF & IP Pinning**: With `AGY_PROXY`, direct `--resolve` pinning cannot govern proxy-side DNS; enforce private-IP egress blocks on the proxy itself. Inbound attachments and external image URLs use Node >=20 compatible (`{ all: true }`) native `lookup` IP pinning (`src/pinned-fetch.mjs`) across redirects.
- **Prompt-File Delivery Assumption**: File-backed prompts rely on `agy` permitting workspace-local `read_file` under headless `proceed-in-sandbox` (key rules & `turn_id` appear at both top and bottom of `.turns/prompt-*.txt`); verify on your host with `npm run probe:sandbox`.

## Quick Start

```bash
git clone https://github.com/Twelve-eight/agy-qqofficialbot.git
cd agy-qqofficialbot
npm ci

cp .env.example .env
chmod 600 .env
# Fill QQBOT_APP_ID and QQBOT_APP_SECRET.
# Bootstrap IDs: send `/myid` in C2C for user_openid, send a group message and copy `group=<ID>` from
# `[ACCESS_DENY]` into ALLOWED_GROUPS, then send `@Bot /myid` in the group for member_openid.

mkdir -p data workspace && chmod 700 data workspace
cp config/system-prompt.example.txt data/system-prompt.txt
```

**Upgrading from `v1.0.x`:** Re-run `MCP_TOKEN_FILE=./data/mcp-auth.token bash config/mcp-register.example.sh` so `agy` sends the mandatory Bearer header (unauthenticated calls now return HTTP 401 with an `[MCP AUTH 401]` hint). Under the default `SESSION_SCOPE=channel`, legacy workspace artifacts are automatically moved out of the model-readable workspace (refusing symlinks/junctions, preserving existing files on collision, with `0700`/`0600` permissions and `[UPGRADE NOTICE]` logs): `workspace/memory.md(.bak)` -> `data/memories/legacy-workspace-memory.md(.bak)`, `workspace/people.md` -> `data/legacy-workspace-people.md`, `workspace/history/` -> `data/history/legacy-v1/`, and `workspace/inbox/` -> `data/legacy-inbox/`. Set `STICKERS_SCOPE=global` if you want to keep sharing a legacy sticker vault.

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

## Optional Slay the Spire Meme Plugin (`sts-meme`)

Disabled by default (`STS_MEME_ENABLED=0`). Supports 0-token reverse-Trie detection of `"<CardName>了"` memes with everyday-word blacklists, per-group cooldown/probability/whitelists, rankings (`/sts rank`), multi-version card lookup (`/sts <card> --version v0.xxx.x`, `/sts versions`), text-only history/context replacement (no card images injected into LLM context), and one-call MCP card sending (`sts_search_cards`, `sts_send_card`). This MIT repository ships only code and a 3-card schema example ([config/sts-cards.example.json](config/sts-cards.example.json)) with zero proprietary game art; use [scripts/build-sts-cards.mjs](scripts/build-sts-cards.mjs) to generate full local catalogs and 1:1 native-style PNG renders from your own local game copies into gitignored `data/sts-meme/`.

## License

Released under the [MIT License](LICENSE). Runtime dependencies (`@tencent-connect/qqbot-nodejs` and `ws`) are MIT-licensed.

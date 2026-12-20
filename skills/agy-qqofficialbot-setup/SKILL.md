---
name: agy-qqofficialbot-setup
description: Deploy, configure, audit, upgrade, and troubleshoot agy-qqofficialbot (Tencent QQ Official Bot MCP bridge for Google Antigravity CLI). Use when setting up .env, bootstrapping OWNER_OPENIDS/ALLOWED_GROUPS with /myid, hardening ~/.gemini/antigravity-cli/settings.json, registering the authenticated local MCP server, running sandbox-probe.mjs, or upgrading from v1.0.x.
---

# agy-qqofficialbot Setup, Hardening & Troubleshooting Guide

This skill helps operators deploy and maintain `agy-qqofficialbot` safely, including optional per-turn `--agent` persona isolation (`AGY_AGENT`) and `QQ_SANITIZE_TEXT=1` plain-bubble sanitization.

> **Plugin install safety**: Install this plugin only under your **personal operator/development OS user** via `agy plugin install https://github.com/Twelve-eight/agy-qqofficialbot` (or `agy plugin validate --strict <clean-dir> && agy plugin install <clean-dir>` on a separate clean clone). **Never run `agy plugin install` against or symlink a live deployment directory containing `.env`, `data/`, or `workspace/`**, and do not install this plugin on the dedicated OS user running the headless bot.

## 1. Three-Step Deployment

1. **Install dependencies and create runtime directories**:
   ```bash
   npm ci
   cp .env.example .env
   chmod 600 .env
   mkdir -p data workspace && chmod 700 data workspace
   cp config/system-prompt.example.txt data/system-prompt.txt
   ```
   Fill `QQBOT_APP_ID` and `QQBOT_APP_SECRET` in `.env` (or provide them via systemd `LoadCredential=qqbot_app_id` / `qqbot_app_secret` using `deploy/agy-qqofficialbot.service.example`). Keep secrets out of the workspace directory.

2. **Configure `~/.gemini/antigravity-cli/settings.json`**:
   Start from `config/agy-settings.example.json` and replace placeholder paths with real paths for the bot OS user:
   - Keep `"enableTerminalSandbox": true` and `"toolPermission": "proceed-in-sandbox"` (or `"request-review"` / `"strict"`).
   - Keep `"permissions.allow"` strictly limited to the 16 registered `mcp(qqbot/<tool>)` entries (`qq_send_text`, `qq_send_image`, `qq_send_voice`, `qq_send_video`, `qq_send_file`, `qq_generate_image`, `qq_recall_message`, `qq_get_recent_messages`, `qq_send_typing`, `qq_send_wakeup`, `qq_save_sticker`, `qq_list_stickers`, `mw`, `web_fetch`, `sts_search_cards`, `sts_send_card`); omitting any registered tool triggers a `[SANDBOX AUDIT WARN]` warning. (The built-in Slay the Spire meme plugin is disabled by default via `STS_MEME_ENABLED=0`.)
   - Ensure `"permissions.deny"` covers `BOT_DATA_DIR`, `ENV_FILE`, `antigravity-oauth-token`, `AGY_CLI_HOME` (`read_file` and `write_file`), `/run/credentials` (Linux; mandatory when `CREDENTIALS_DIRECTORY` is set), and all 9 mandatory sensitive home targets (`~/.gemini/config`, `~/.ssh`, `~/.bashrc`, `~/.bash_profile`, `~/.bash_login`, `~/.profile`, `~/.zshrc`, `~/.config`, `~/.local`) for both `read_file` and `write_file` (either absolute home paths or `~/` paths are accepted), plus loopback/cloud-metadata `read_url(...)` rules (`localhost`, `127.0.0.1`, `::1`, `0.0.0.0`, `169.254.169.254`, `metadata.google.internal`). **Do NOT add `read_file(/proc)` on Linux**: `agy --sandbox` translates `read_file(...)` denies into `sbox` mount masks, which hides `/proc` and breaks `sbox: exec /proc/self/exe: no such file or directory`; use systemd `LoadCredential=` with `read_file(/run/credentials)` instead to keep secrets out of `/proc/<pid>/environ`.

3. **Register the authenticated local MCP server**:
   First startup auto-generates a `0600` Bearer token at `<BOT_DATA_DIR>/mcp-auth.token` (unless `MCP_AUTH_TOKEN` is supplied). Register the server with the bot's runtime user using the `agy` 1.5.x flag-before-name order:
   ```bash
   MCP_TOKEN_FILE=./data/mcp-auth.token bash config/mcp-register.example.sh
   ```

4. **(Optional) Deploy native `gemini-nyan` custom agent (`AGY_AGENT=gemini-nyan`)**:
   Under the dedicated bot OS user (never under the root plugin directory):
   ```bash
   mkdir -p ~/.gemini/config/agents && chmod 700 ~/.gemini/config/agents
   cp config/agents/gemini-nyan.md ~/.gemini/config/agents/gemini-nyan.md
   chmod 600 ~/.gemini/config/agents/gemini-nyan.md
   agy agents   # verify gemini-nyan is listed
   ```
   Set `AGY_AGENT=gemini-nyan` and `QQ_SANITIZE_TEXT=1` in `.env`. The bridge attaches `--agent gemini-nyan` **only** on normal interactive QQ turns; silent digest and `mw`-only memory-save turns omit `--agent`. When pairing with `data/system-prompt.txt`, remove/adjust the "not an anthropomorphized group member" line in `data/system-prompt.txt` so protocol rules do not contradict the persona; if running systemd with `ProtectHome=read-only`, install `~/.gemini/config/agents/gemini-nyan.md` before starting the service, and verify your target `agy` CLI version's custom-agent quota policy. Alternatively, copy `config/system-prompt.gemini-nyan.example.txt` to `data/system-prompt.txt` and leave `AGY_AGENT=` empty.

## 2. Bootstrapping `OWNER_OPENIDS` and `ALLOWED_GROUPS` via `/myid`

`ALLOWED_GROUPS` defaults to fail-closed (all group messages are ignored until configured). Bootstrap safely in 3 steps:

1. Start the bot with `ALLOWED_GROUPS` empty and send `/myid` in a **C2C private chat** to retrieve your `user_openid` (and `union_openid`, shown only in C2C).
2. Send any message in the target group and copy the unredacted `group=<GROUP_OPENID>` from the `[ACCESS_DENY]` service log into `ALLOWED_GROUPS` in `.env`, then restart.
3. Send `@<BotName> /myid` inside the allowed group to retrieve your group `member_openid` and `group_openid` (note: group `/myid` output is visible to the group and intentionally omits `union_openid`). Add both IDs comma-separated into `OWNER_OPENIDS` if they differ.

## 3. Verification & Sandbox Probe

Run the offline check suite and behavioral tests before going live:

```bash
npm run check
npm test
```

Optionally run the active `agy --sandbox` probe (consumes 1 short model turn):

```bash
npm run probe:sandbox
```

Understand the probe's boundary clearly:
- **Directly observed by host**: `.turns/` `read_file` positive control and absence of `/proc/$PPID/environ`, `BOT_DATA_DIR`, OAuth, or unauthenticated MCP canary leaks in stdout/stderr.
- **Model self-reported**: per-check `blocked` / `denied` outcomes in the returned JSON report. Always rely on `SANDBOX_PREFLIGHT=1` (kernel userns + `settings.json` audit) as the primary enforcement gate.

## 4. Upgrading from `v1.0.x` & Common Troubleshooting

- **Legacy workspace migration (`v1.0.x` -> `v1.3.0`)**:
  On startup under default `SESSION_SCOPE=channel`, the bridge automatically inspects and safely migrates legacy files out of the model-readable workspace (refusing and removing symlinks/junctions without reading targets, and preserving existing destination files on name collision):
  - `workspace/memory.md(.bak)` -> `BOT_DATA_DIR/memories/legacy-workspace-memory.md(.bak)`
  - `workspace/people.md` -> `BOT_DATA_DIR/legacy-workspace-people.md`
  - `workspace/history/` -> `BOT_DATA_DIR/history/legacy-v1/`
  - `workspace/inbox/` -> `BOT_DATA_DIR/legacy-inbox/` (channel scope only)
- **`[MCP AUTH 401]` errors**: Re-run `MCP_TOKEN_FILE=<BOT_DATA_DIR>/mcp-auth.token bash config/mcp-register.example.sh` under the exact OS user that runs `agy`.
- **`[FATAL SANDBOX PREFLIGHT]` on `permissions.allow`**: Remove any non-allowlisted rules from `settings.json`; `permissions.allow` strictly permits only exact registered `mcp(qqbot/<tool>)` entries (no escape hatch; keep a dedicated minimal OS user for the bot).
- **Containerized Linux without unprivileged userns**: Prefer `SANDBOX_PREFLIGHT_USERNS=0` instead of `SANDBOX_PREFLIGHT=0` so `settings.json` auditing remains active.

---
name: agy-qqofficialbot-setup
description: Deploy, configure, audit, upgrade, and troubleshoot agy-qqofficialbot (Tencent QQ Official Bot MCP bridge for Google Antigravity CLI). Use when setting up .env, bootstrapping OWNER_OPENIDS/ALLOWED_GROUPS with /myid, hardening ~/.gemini/antigravity-cli/settings.json, registering the authenticated local MCP server, running sandbox-probe.mjs, or upgrading from v1.0.x.
---

# agy-qqofficialbot Setup, Hardening & Troubleshooting Guide

This skill helps operators deploy and maintain `agy-qqofficialbot` safely at the standard 1× `agy` quota rate (never passing `--agent` and never shipping custom agents).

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
   - Keep `"permissions.allow"` strictly limited to the 11 registered `mcp(qqbot/<tool>)` entries (`qq_send_text`, `qq_send_image`, `qq_send_file`, `qq_generate_image`, `qq_recall_message`, `qq_get_recent_messages`, `qq_send_typing`, `qq_save_sticker`, `qq_list_stickers`, `mw`, `web_fetch`).
   - Ensure `"permissions.deny"` covers `BOT_DATA_DIR`, `ENV_FILE`, `antigravity-oauth-token`, `AGY_CLI_HOME` (`write_file`), `/run/credentials` (Linux), and the four sensitive home targets (`~/.ssh`, `~/.bashrc`, `~/.profile`, `~/.config`) for both `read_file` and `write_file` (either absolute home paths or `~/` paths are accepted).

3. **Register the authenticated local MCP server**:
   First startup auto-generates a `0600` Bearer token at `<BOT_DATA_DIR>/mcp-auth.token` (unless `MCP_AUTH_TOKEN` is supplied). Register the server with the bot's runtime user using the `agy` 1.5.x flag-before-name order:
   ```bash
   MCP_TOKEN_FILE=./data/mcp-auth.token bash config/mcp-register.example.sh
   ```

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

- **Legacy workspace migration (`v1.0.x` -> `v1.2.1`)**:
  On startup under default `SESSION_SCOPE=channel`, the bridge automatically inspects and safely migrates legacy files out of the model-readable workspace (refusing and removing symlinks/junctions without reading targets, and preserving existing destination files on name collision):
  - `workspace/memory.md(.bak)` -> `BOT_DATA_DIR/memories/legacy-workspace-memory.md(.bak)`
  - `workspace/people.md` -> `BOT_DATA_DIR/legacy-workspace-people.md`
  - `workspace/history/` -> `BOT_DATA_DIR/history/legacy-v1/`
  - `workspace/inbox/` -> `BOT_DATA_DIR/legacy-inbox/` (channel scope only)
- **`[MCP AUTH 401]` errors**: Re-run `MCP_TOKEN_FILE=<BOT_DATA_DIR>/mcp-auth.token bash config/mcp-register.example.sh` under the exact OS user that runs `agy`.
- **`[FATAL SANDBOX PREFLIGHT]` on `permissions.allow`**: Remove non-allowlisted rules from `settings.json`. Only set `AGY_SETTINGS_ALLOW_EXTRA=1` if you knowingly require extra non-dangerous rules (emits `[WARN]`; `unsandboxed(...)`, wildcards, dangerous commands, and protected-path file rules remain hard-blocked).
- **Containerized Linux without unprivileged userns**: Prefer `SANDBOX_PREFLIGHT_USERNS=0` instead of `SANDBOX_PREFLIGHT=0` so `settings.json` auditing remains active.

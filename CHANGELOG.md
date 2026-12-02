# Changelog

All notable changes to `agy-qqofficialbot` will be documented in this file.

## [1.0.0] - 2026-12-02

### Added
- Initial MIT open-source release of the official Antigravity CLI (`agy`) to Tencent QQ Official Bot MCP bridge (`src/bot.mjs`).
- Local Streamable HTTP MCP server exposing 11 tools (`qq_send_text`, `qq_send_image`, `qq_send_file`, `qq_generate_image`, `qq_recall_message`, `qq_get_recent_messages`, `qq_send_typing`, `qq_save_sticker`, `qq_list_stickers`, `web_fetch`, `mw`).
- Full message-backlog preservation by default (`PRUNE_IDLE_CHAT=0`, no dropped messages or omitted attachment paths) with optional busy-group idle pruning (`PRUNE_IDLE_CHAT=1` or per-knob overrides), bare `@` prior-message association, and persistent quoted-message resolution (`ref-index.json` + `msgElements[0]`).
- Cross-channel identity tracking (`/whoami`, `/nick`, `/link`), global single-session smart idle rotation (`memory.md`), and per-channel text archives.
- Environment-driven configuration (`.env.example` + lightweight `.env` auto-loader), template placeholders (`{{WORKSPACE_DIR}}`, `{{BOT_NAME}}`) in `system-prompt.txt`, systemd unit template, `agy` sandbox settings template, and offline smoke-check script (`scripts/smoke-check.mjs`).

### Security & Reliability
- Added `src/security.mjs` with per-hop DNS resolution + full IPv4/IPv6 private/mapped/NAT64/6to4 blocking, direct `curl --resolve` IP pinning, `-g` globoff, and binary-truncation detection for `web_fetch`.
- Enforced fail-closed access control: `/reset` and `/new` require matching `OWNER_OPENIDS` (disabled when empty); invalid `C2C_LLM_MODE` values fall back to `off`.
- Enforced case-insensitive secret env stripping for child processes, local MCP `Host`/`Origin` DNS-rebinding checks with optional `MCP_AUTH_TOKEN`, private workspace archive export blocking (`memory.md`, `people.md`, `history/`), per-file serialized atomic persistence, session epoch guards against `/reset` races, and in-flight `GROUP_AT` upgrade deduplication.
- Eliminated concurrent rename `ENOENT` races in atomic JSON/text persistence and made `AGY_PROXY` strictly optional.

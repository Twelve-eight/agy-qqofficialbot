# Changelog

All notable changes to `agy-qqofficialbot` are documented in this file.

## [1.1.0] - 2026-12-02

Comprehensive security, isolation, and reliability hardening addressing all 20 findings from security review issue #1:

### Security & Isolation (Breaking Defaults / Fail-Closed)
- **Fixed `/link` privilege escalation (S1)**:
  - `OWNER_OPENIDS` now checks raw incoming QQ author IDs directly (`isDirectOwner`), never trusting mutable merged `person.identities`.
  - Owner person records are strictly prohibited from participating in `/link` merges.
  - `/link` is now one-way **C2C private chat creation → group chat consumption** (never broadcasts codes in groups), upgraded to 8-char 40-bit alphanumeric codes with 90s TTL, 5-fail/hour per-sender lockout, and full command-layer interception of mistyped `/link <arg>` inputs.
- **Sandbox preflight, allowlisted child env & systemd credentials (S2)**:
  - Added fail-closed startup `SANDBOX_PREFLIGHT=1` (checks Linux unprivileged user namespaces and strictly audits `~/.gemini/antigravity-cli/settings.json`) plus positive-controlled `npm run probe:sandbox` (`scripts/sandbox-probe.mjs`).
  - Converted `buildSafeChildEnv` from a blocklist to a strict minimal allowlist that unconditionally merges loopback/MCP hosts into `NO_PROXY`/`no_proxy`.
  - Updated `config/agy-settings.example.json` to absolute-path `read_file` + `write_file` deny rules covering `.env`, `BOT_DATA_DIR`, `/run/credentials`, `~/.gemini/antigravity-cli`, `~/.ssh`, and `/proc`.
  - Added `AGY_MODE` / `AGY_EFFORT` whitelist validation, loud `AGY_SKIP_PERMISSIONS=1` warning, and systemd `LoadCredential=` support (`CREDENTIALS_DIRECTORY`).
- **Default per-channel isolation, out-of-workspace memories & protected `mw` (S3)**:
  - Changed default `SESSION_SCOPE` to `channel` (isolated session, workspace subdir, `inbox/`, per-channel `stickers/`, and `ALLOW_BRAIN_IMAGES=0`; `global` remains opt-in).
  - Moved BOTH `history/` and `memories/` outside the model-readable workspace (`BOT_DATA_DIR/history/` and `BOT_DATA_DIR/memories/`), preventing built-in `write_file` from bypassing `mw`.
  - Enforced per-turn tool capability whitelists (`digest` turns disable all tools; `memory-save` turns allow only `mw`), active-turn channel checks in `qq_get_recent_messages` (removed `chat: "all"`), single-segment ID + channel ownership checks in `qq_recall_message` (prevents REST `DELETE` path traversal), and same-channel isolation in quoted-message lookup.
  - Added `.bak` backups, >50% shrink guard (`confirm_shrink`), `MEMORY_WRITE_POLICY=owner`, and per-turn random nonce framing (`<<<UNTRUSTED_MEMORY_DATA_...>>>`) for injected memory.
- **Authenticated crash-safe MCP HTTP server (M1, M2)**:
  - Mandatory `Host` validation, constant-time `Authorization: Bearer` auth (auto-generates persistent `0600` `data/mcp-auth.token` on loopback; refuses non-loopback without explicit `MCP_AUTH_TOKEN`), and `turn_id` required across all 11 MCP tools.
  - Fixed `config/mcp-register.example.sh` to use real `agy` 1.5.x syntax (`--type http --header "Authorization: Bearer ..."` before `<name>`).
  - Extracted `src/mcp-server.mjs` with full stream/JSON-RPC error guards (`null` body, `ECONNRESET`, oversized payloads) and process-level rejection handlers.
- **File-backed prompts & bounded context (M3, M4)**:
  - Prompts are now written to `0600` `.turns/prompt-<rand>.txt` files and referenced via a short fixed `-p` pointer (eliminates Linux 128 KiB `E2BIG` and prevents chat/`turn_id` exposure in `ps`), cleaned up immediately after each turn.
  - Added `MAX_PROMPT_BYTES` (default 64 KiB) background byte trimming, `MAX_MESSAGE_CHARS`, and error replies for both groups and C2C chats so `@` mentions are never silently dropped.
  - Sanitized nicknames and prompt text against newlines/control/BiDi characters and wrapped untrusted chat content in per-turn random nonce fences.
- **Fail-closed group allowlist, inbound throttling & image-gen quotas (M5)**:
  - Added `ALLOWED_GROUPS` (fail-closed unless populated or `ALLOW_ALL_GROUPS=1`), `BLOCKED_OPENIDS`, and per-`(chat, sender)` inbound rate limiting (`INBOUND_MIN_INTERVAL_SEC`, `INBOUND_MAX_PER_HOUR`).
  - Added `MAX_IMAGE_GEN_PER_TURN`, `MAX_IMAGE_GEN_PER_DAY`, `IMAGE_API_ALLOWED_MODELS`, and `IMAGE_API_ALLOWED_SIZES` enforced regardless of `send_to_qq`.
- **Hardened systemd unit, upload guards, tests & hygiene (M6, M7, M8, Minor #1–#9)**:
  - Updated systemd unit with `Restart=on-failure`, `RestartPreventExitStatus=1 2`, `StartLimitBurst`, `UMask=0077`, `ProtectSystem=strict`, `ProtectHome=read-only`, `ReadWritePaths=`, and `LoadCredential=` examples.
  - Enforced internal-file blocking and magic-byte image verification on `qq_send_image` as well as `qq_send_file`, and clarified README security boundaries accurately.
  - Fixed `isPathInsideDir` to use `path.win32` / `path.posix` so cross-platform tests pass identically on Linux and Windows.
  - Added `npm test` (`tests/*.test.mjs`) covering behavioral regression tests for all security fixes.
  - Applied `0700`/`0600` permissions (`umask 0077`), redacted IDs/URL queries in logs, minimized `/status` for non-owners, surrogate-pair-safe `chunkTextSafe` with explicit truncation reporting, SSRF-validated inbound attachment downloads, active-attachment protection in `pruneInboxFiles`, POSIX process-group timeout termination, `curl -q --max-filesize --config -` stdin proxy passing, and `npm ci` in docs.

## [1.0.0] - 2026-12-02

Initial MIT open-source release.

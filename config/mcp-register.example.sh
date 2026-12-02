#!/usr/bin/env bash
# Register the local agy-qqofficialbot Streamable HTTP MCP server with Antigravity CLI (`agy`).
# Run this as the same OS user that runs agy-qqofficialbot (e.g. qqbot).
# Note: in `agy` 1.5.x, flags (--type, --header) MUST appear BEFORE the server <name>.

set -euo pipefail

MCP_HOST="${MCP_HOST:-127.0.0.1}"
MCP_PORT="${MCP_PORT:-18791}"
AGY_BIN="${AGY_BIN:-agy}"
MCP_TOKEN_FILE="${MCP_TOKEN_FILE:-./data/mcp-auth.token}"
TOKEN="${MCP_AUTH_TOKEN:-}"

if [[ -z "$TOKEN" && -f "$MCP_TOKEN_FILE" ]]; then
  TOKEN="$(tr -d '\r\n' < "$MCP_TOKEN_FILE")"
fi

HOST_FOR_URL="$MCP_HOST"
if [[ "$HOST_FOR_URL" == *:* && "$HOST_FOR_URL" != \[*\] ]]; then
  HOST_FOR_URL="[${HOST_FOR_URL}]"
fi

URL="http://${HOST_FOR_URL}:${MCP_PORT}/mcp"

if [[ -n "$TOKEN" ]]; then
  "$AGY_BIN" mcp add --type http --header "Authorization: Bearer ${TOKEN}" qqbot "$URL"
else
  echo "[WARN] Neither MCP_AUTH_TOKEN nor ${MCP_TOKEN_FILE} found; registering without Authorization header." >&2
  echo "[WARN] Start the bot once to auto-generate data/mcp-auth.token, or export MCP_AUTH_TOKEN and re-run." >&2
  "$AGY_BIN" mcp add --type http qqbot "$URL"
fi

"$AGY_BIN" mcp list

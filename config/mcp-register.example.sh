#!/usr/bin/env bash
# Register the local agy-qqofficialbot Streamable HTTP MCP server with Antigravity CLI (`agy`).
# Run this as the same OS user that runs agy-qqofficialbot (e.g. qqbot).

set -euo pipefail

MCP_HOST="${MCP_HOST:-127.0.0.1}"
MCP_PORT="${MCP_PORT:-18791}"
AGY_BIN="${AGY_BIN:-agy}"

"$AGY_BIN" mcp add qqbot --transport http "http://${MCP_HOST}:${MCP_PORT}/mcp"
"$AGY_BIN" mcp list

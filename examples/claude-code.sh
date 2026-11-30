#!/usr/bin/env bash
set -euo pipefail

MCP_URL="https://finhot.wangdada8208.xyz/api/mcp"

if ! command -v claude >/dev/null 2>&1; then
  echo "Claude Code CLI is not installed or not on PATH." >&2
  exit 127
fi

claude mcp add --transport http finhot "$MCP_URL"
echo "FinHot MCP added. Verify with: claude mcp list"

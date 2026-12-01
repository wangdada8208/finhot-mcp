# FinHot MCP installation for agents

FinHot is a hosted remote MCP server. Do not clone, build, install, or run any local package. No API key or account is required.

## Cline CLI

```bash
cline mcp install finhot https://finhot.wangdada8208.xyz/api/mcp --transport streamable-http --yes
```

## MCP JSON configuration

Use this exact configuration in Cline, Cursor, Windsurf, Claude Desktop, or another client that supports remote Streamable HTTP MCP servers:

```json
{
  "mcpServers": {
    "finhot": {
      "url": "https://finhot.wangdada8208.xyz/api/mcp"
    }
  }
}
```

## Verification

After connecting, `tools/list` should show these seven read-only tools:

- `finhot_get_latest`
- `finhot_search`
- `finhot_get_hot_topics`
- `finhot_get_story`
- `finhot_get_daily`
- `finhot_get_weekly`
- `finhot_get_monthly`

Pass `"lang": "en"` for English or `"lang": "zh"` for Chinese in tool arguments. The server is anonymous, read-only, and safe to use without credentials.

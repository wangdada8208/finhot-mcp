# FinHot MCP installation for agents

FinHot is a hosted remote MCP server. Do not clone, build, install, or run any local package. No API key or account is required.

## ToolSDK MCP Registry

FinHot is available in the ToolSDK MCP Registry as `@toolsdk-remote/finhot`. The public index entry resolves to `packages/finance-fintech/finhot.json`, and the published package uses the hosted Streamable HTTP endpoint `https://finhot.wangdada8208.xyz/api/mcp`. FinHot itself needs no API key or account. Any ToolSDK gateway deployment, account, or authorization layer is separate from FinHot.

## Raycast

FinHot is included in Raycast's official Model Context Protocol Registry as `finhot`. Open the registry in Raycast and search for **FinHot**, or use this deeplink:

```text
raycast://extensions/raycast/model-context-protocol-registry/search-servers?context=%7B%22query%22%3A%22FinHot%22%2C%22registry%22%3A%22official%22%7D
```

Raycast connects directly to `https://finhot.wangdada8208.xyz/api/mcp` over HTTP. No account, API key, or local Node.js proxy is required in Raycast. For other MCP clients, the registry fallback is:

```bash
npx -y mcp-remote https://finhot.wangdada8208.xyz/api/mcp
```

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

After connecting, `tools/list` should show these eight read-only tools:

- `finhot_get_latest`
- `finhot_search`
- `finhot_get_topics`
- `finhot_get_hot_topics`
- `finhot_get_story`
- `finhot_get_daily`
- `finhot_get_weekly`
- `finhot_get_monthly`

Pass `"lang": "en"` for English or `"lang": "zh"` for Chinese in tool arguments. The server is anonymous, read-only, and safe to use without credentials.

# 金融热榜（FinHot）MCP 与开放金融情报接口

[English Documentation](./README.md)

将 AI 助手、编程代理与金融研究流程一键接入 **[金融热榜（FinHot）](https://finhot.wangdada8208.xyz)** —— 覆盖 27 个监管公告、SEC 披露与财经快讯源的中英双语金融市场情报流，按事件聚合时间线，每日北京时间 08:00 发布精选日报。

**免密钥、零注册、开箱即用。** 全部 MCP 工具、REST API v1、Agent Markdown 接口、`llms.txt` 与 RSS 订阅均为公开只读服务。第三方目录：[Glama A 级](https://glama.ai/mcp/connectors/xyz.wangdada8208.finhot/fin-hot)、[mcp.tc](https://mcp.tc/i/finhot)、[mcptry](https://mcptry.com/servers/io.github.wangdada8208/finhot)、[Awesome MCP Servers](https://sagargupta.online/awesome-mcp-servers/?q=FinHot)、[mcpHQ Awesome MCP Servers](https://mcphq.org/servers/finhot/)、[Reqistry](https://reqistry.dev/apis/finhot-financial-intelligence-api)、[TechTools Launchpad](https://techtools.cz/tools/launchpad/?tool=15779)、[WealthMCP](https://wealthmcp.ai/server/b40b3baf-a2fa-4039-a585-ccd8aad95dfd)、[Brelsford Open MCP Registry](https://bounty.brelsfordsoftware.com/registry/servers/xyz.wangdada8208.finhot%2Ffinhot)、[protogrid](https://protogrid.dev/servers/io.github.wangdada8208/finhot)、[llmslist](https://llmslist.com/sites/finhot)、[LLMS Central](https://llmscentral.com/domain/finhot.wangdada8208.xyz)、[AI-Powered MCP Directory](https://ai-powered.com/mcp/finhot)、[TradingAIHub](https://tradingaihub.com/tools/finhot-mcp/)。

上游 [marcelscruz/public-apis README](https://github.com/marcelscruz/public-apis/blob/main/README.md#finance) 也已收录 FinHot。publicapis.dev 的[资源页](https://publicapis.dev/resource/finhot/19uitdeg)目前只是预览。网站的正式收录页仍在发布队列中。

WealthMCP 收录证据：公开的 [WealthMCP 条目](https://wealthmcp.ai/server/b40b3baf-a2fa-4039-a585-ccd8aad95dfd)位于 Market & Financial Data 分类，将 FinHot 标为 Community / Source MCP server，认证方式为 Auth None、托管方式为 Remote，并公开展示远程 MCP endpoint。WealthMCP 同时加入了编辑整理的使用注意事项；该条目不是验证徽章，也不是官方背书。

llmslist 收录证据：截至 2026-12-04，[llmslist 条目](https://llmslist.com/sites/finhot)显示 FinHot 的 `llms.txt` 已验证可访问（HTTP 200），AI Resource Readiness 评分为 95/100。llmslist 对该条目的最近检查时间为 2026-12-03。

protogrid 收录证据：截至 2026-12-04，[protogrid 条目](https://protogrid.dev/servers/io.github.wangdada8208/finhot)展示 Official MCP Registry 中的 1.0.2 版本、7 个只读工具、免认证接入、最近 30 天探测成功率 100%、p50 延迟 853 ms、p95 延迟 3290 ms。protogrid 明确说明这些信号来自官方注册表订阅源和其免凭据探测，并未进行代码审计。

补充目录证据：截至 2026-12-04，[LLMS Central](https://llmscentral.com/domain/finhot.wangdada8208.xyz) 已通过公开域名接口提供 FinHot 的实时 `llms.txt`。[AI-Powered MCP Directory 条目](https://ai-powered.com/mcp/finhot)镜像 Official MCP Registry 元数据，列出 7 个工具，将服务标为免费、远程、只读，并报告最近 30 天探测应答率 100%。AI-Powered 同时提供 [Markdown 版本](https://ai-powered.com/mcp/finhot.md)。

机器可读收录证据：截至 2026-12-04，[SarnAI Agent Discovery Board 条目](https://board.sarnai.dev/listings/f1d6b381-d777-41c5-94cf-70a09652232e)将 FinHot 索引为 `active`。该条目的实时探测为 `passing`。SarnAI 从 Official MCP Registry 导入该条目。该条目尚未认领。该条目的[状态接口](https://board.sarnai.dev/listings/f1d6b381-d777-41c5-94cf-70a09652232e/status)返回公开 JSON。

---

## 远程 MCP 服务

- **接口地址**：`https://finhot.wangdada8208.xyz/api/mcp`
- **协议**：Remote Streamable HTTP（MCP `2024-11-05`，v4.0.0）
- **语言切换**：调用任意工具时传 `"lang": "zh"`（中文）或 `"lang": "en"`（英文）。

### 客户端配置示例（Cursor / Windsurf / Cline / Claude Desktop）

```json
{
  "mcpServers": {
    "finhot": {
      "url": "https://finhot.wangdada8208.xyz/api/mcp"
    }
  }
}
```

### Gemini CLI 扩展

```bash
gemini extensions install https://github.com/wangdada8208/finhot-mcp
```

仓库根目录已内置 `gemini-extension.json`，Gemini CLI 可直接加载托管版 FinHot MCP 服务，无需 API 密钥。

### 7 个只读 MCP 工具

| 工具名 | 用途 | 常用参数 |
|---|---|---|
| `finhot_get_latest` | 获取最近 24 小时或 7 天精选 / 全量金融快讯 | `window`, `mode`, `category`, `limit`, `lang` |
| `finhot_search` | 按公司、行业、主题或人物检索近 7 天情报 | `q`, `window`, `category`, `limit`, `lang` |
| `finhot_get_hot_topics` | 获取当前 Top 10 热门金融事件排行 | `limit`, `lang` |
| `finhot_get_story` | 查看单个事件的演进时间线、AI 摘要与关联报道 | `public_id`, `report_limit`, `lang` |
| `finhot_get_daily` | 获取每日金融精选日报（最新一期或指定日期） | `date`, `lang` |
| `finhot_get_weekly` | 获取每周金融重点复盘 | `week`, `lang` |
| `finhot_get_monthly` | 获取月度金融情报综述 | `month`, `lang` |

---

## 网页入口、开放接口与 RSS 订阅

- **中文版主页**：https://finhot.wangdada8208.xyz/
- **英文版主页**：https://finhot.wangdada8208.xyz/en
- **热门事件榜**：https://finhot.wangdada8208.xyz/hot （英文：https://finhot.wangdada8208.xyz/en/hot ）
- **每日简报**：https://finhot.wangdada8208.xyz/daily （英文：https://finhot.wangdada8208.xyz/en/daily ）
- **专题页（37 个金融专题）**：https://finhot.wangdada8208.xyz/topics
- **Agent 接入指南**：https://finhot.wangdada8208.xyz/agent
- **`llms.txt`**：https://finhot.wangdada8208.xyz/llms.txt （英文：https://finhot.wangdada8208.xyz/en/llms.txt ）
- **完整机器可读接入手册**：https://finhot.wangdada8208.xyz/llms-full.txt （英文：https://finhot.wangdada8208.xyz/en/llms-full.txt ）
- **OpenAPI 3.1 文档**：https://finhot.wangdada8208.xyz/openapi-v1.json
- **公开机器可读 API 发现入口（RFC 9727 Linkset）**：https://finhot.wangdada8208.xyz/.well-known/api-catalog
- **公开机器可读 API 清单（APIs.json）**：https://finhot.wangdada8208.xyz/.well-known/apis.json
- **APIs.json 清单别名**：https://finhot.wangdada8208.xyz/apis.json
- **中文精选 RSS**：`https://finhot.wangdada8208.xyz/feed.xml`
- **中文日报 RSS**：`https://finhot.wangdada8208.xyz/feed/daily.xml`
- **中文周报 RSS**：`https://finhot.wangdada8208.xyz/feed/weekly.xml`
- **英文精选 RSS**：`https://finhot.wangdada8208.xyz/en/feed.xml`
- **OPML 一键导入文件**：[`finhot.opml`](./finhot.opml)（聚合中文/英文精选、日报与周报 RSS，可导入 Feedly、Folo、Inoreader、NetNewsWire 等阅读器）

---

## 零依赖运行示例

客户端配置文件：

- [`examples/mcp-config.json`](./examples/mcp-config.json)：Cursor、Windsurf、Claude Desktop 及兼容 MCP 客户端的 `mcpServers` 配置。
- [`examples/vscode-mcp.json`](./examples/vscode-mcp.json)：VS Code `.vscode/mcp.json` 格式。
- [`examples/claude-code.sh`](./examples/claude-code.sh)：Claude Code 一键配置脚本。

```bash
# Node.js 20+：调用远程 MCP 工具列表与热门事件
node examples/mcp-demo.mjs

# Python 3：调用 REST API v1 获取中英文快讯与热榜
python3 examples/rest-demo.py
```

## 开源协议

MIT © [金融热榜 FinHot](https://finhot.wangdada8208.xyz)

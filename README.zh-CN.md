# 金融热榜（FinHot）MCP 与开放金融情报接口

[English Documentation](./README.md)

将 AI 助手、编程代理与金融研究流程一键接入 **[金融热榜（FinHot）](https://finhot.wangdada8208.xyz/zh)** —— 覆盖 27 个监管公告、SEC 披露与财经快讯源的中英双语金融市场情报流，按事件聚合时间线，每日北京时间 08:00 发布精选日报。

**免密钥、零注册、开箱即用。** 全部 MCP 工具、REST API v1、Agent Markdown 接口、`llms.txt` 与 RSS 订阅均为公开只读服务。第三方目录与注册表分发证据保留在文末[第三方目录收录证据](#第三方目录收录证据)。这些证据不代表官方背书或安全审计。

**信任与透明度：**[使用规则](https://finhot.wangdada8208.xyz/terms)、[隐私说明](https://finhot.wangdada8208.xyz/privacy)、[反馈](https://finhot.wangdada8208.xyz/feedback)。

## 远程 MCP 服务

- **接口地址**：`https://finhot.wangdada8208.xyz/api/mcp`
- **协议**：Remote Streamable HTTP。线上 initialize 握手实测返回 MCP `2025-06-18`，服务器 `finhot` 版本 v4.0.0。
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

### Raycast

FinHot 已作为 `finhot` 进入 Raycast 官方 Model Context Protocol Registry。可在 Raycast 中打开注册表并搜索 **FinHot**，或使用以下 deeplink：

```text
raycast://extensions/raycast/model-context-protocol-registry/search-servers?context=%7B%22query%22%3A%22FinHot%22%2C%22registry%22%3A%22official%22%7D
```

Raycast 会直接通过 HTTP 连接托管 endpoint。在 Raycast 内无需账号、API 密钥或本地 Node.js 代理；安装到其他 MCP 客户端时可以使用注册表提供的 `mcp-remote` 备用方式。

### Gemini CLI 扩展

```bash
gemini extensions install https://github.com/wangdada8208/finhot-mcp
```

仓库根目录已内置 `gemini-extension.json`，Gemini CLI 可直接加载托管版 FinHot MCP 服务，无需 API 密钥。

### Agent Plugins 便携包

仓库根目录同时内置符合 Agent Plugins 1.0.0 规范的 `plugin.json` 与 `mcp.json`。兼容客户端可以直接从这个便携包发现托管版 FinHot streamable HTTP MCP 服务，无需手工复制特定客户端配置。仓库还内置面向 Grok Build 兼容插件目录的 `.mcp.json`、`.grok-plugin/plugin.json` 与最小权限使用说明 `skills/finhot/SKILL.md`；它们都指向同一个匿名托管端点，不执行任何本地代码。

### 8 个只读 MCP 工具

| 工具名 | 用途 | 常用参数 |
|---|---|---|
| `finhot_get_latest` | 获取最近 24 小时或 7 天精选 / 全量金融快讯 | `window`, `mode`, `category`, `region`, `topic`, `limit`, `lang` |
| `finhot_search` | 按公司、行业、主题或人物检索近 7 天情报 | `q`, `window`, `category`, `region`, `topic`, `limit`, `lang` |
| `finhot_get_topics` | 列出全部 37 个结构化金融专题（slug、名称、定义、分组） | `lang` |
| `finhot_get_hot_topics` | 获取当前 Top 10 热门金融事件排行 | `limit`, `lang` |
| `finhot_get_story` | 查看单个事件的演进时间线、AI 摘要与关联报道 | `public_id`, `report_limit`, `lang` |
| `finhot_get_daily` | 获取每日金融精选日报（最新一期或指定日期） | `date`, `lang` |
| `finhot_get_weekly` | 获取每周金融重点复盘 | `week`, `lang` |
| `finhot_get_monthly` | 获取月度金融情报综述 | `month`, `lang` |

---

## 参考 MCP 服务源码

[`reference-server/`](./reference-server) 目录包含一个最小、可公开审计的参考 MCP server。它只调用公开 REST API v1，不是生产环境 MCP server 的实现。线上生产 endpoint 仍然是 `https://finhot.wangdada8208.xyz/api/mcp`。

需要审计工具契约或本地开发联调时，可以在本机运行参考服务：

```bash
cd reference-server
npm ci
npm start
```

本地 MCP endpoint 为 `http://127.0.0.1:3000/mcp`。参考服务暴露 7 个只读工具名（本地参考实现不含 `finhot_get_topics` 目录），只调用匿名公开 `/api/v1/*` 接口，并在响应中明确标记为参考实现输出。具体工具与 API 映射、验证命令、依赖锁定版本和边界说明见 [`reference-server/README.md`](./reference-server/README.md)。

---

## 网页入口、开放接口与 RSS 订阅

- **中文版主页**：https://finhot.wangdada8208.xyz/zh
- **英文版主页**：https://finhot.wangdada8208.xyz/en
- **热门事件榜**：https://finhot.wangdada8208.xyz/hot （英文：https://finhot.wangdada8208.xyz/en/hot ）
- **每日简报**：https://finhot.wangdada8208.xyz/daily （英文：https://finhot.wangdada8208.xyz/en/daily ）
- **每周复盘**：https://finhot.wangdada8208.xyz/weekly （英文：https://finhot.wangdada8208.xyz/en/weekly ）
- **每月综述**：https://finhot.wangdada8208.xyz/monthly （英文：https://finhot.wangdada8208.xyz/en/monthly ）
- **专题页（37 个金融专题）**：https://finhot.wangdada8208.xyz/topics （英文：https://finhot.wangdada8208.xyz/en/topics ）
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
- **中文月报 RSS**：`https://finhot.wangdada8208.xyz/feed/monthly.xml`
- **英文精选 RSS**：`https://finhot.wangdada8208.xyz/en/feed.xml`
- **英文日报 RSS**：`https://finhot.wangdada8208.xyz/en/feed/daily.xml`
- **英文周报 RSS**：`https://finhot.wangdada8208.xyz/en/feed/weekly.xml`
- **英文月报 RSS**：`https://finhot.wangdada8208.xyz/en/feed/monthly.xml`
- **OPML 一键导入文件**：[`finhot.opml`](./finhot.opml)（聚合中文/英文精选、日报、周报与月报 RSS，可导入 Feedly、Folo、Inoreader、NetNewsWire 等阅读器）
- **专题页示例**：[科技与 AI](https://finhot.wangdada8208.xyz/topics/tech-ai)、[美股](https://finhot.wangdada8208.xyz/topics/us-stock)、[宏观与政策](https://finhot.wangdada8208.xyz/topics/macro-policy)、[半导体](https://finhot.wangdada8208.xyz/topics/semiconductor)、[原油](https://finhot.wangdada8208.xyz/topics/oil)（对应英文路径加 `/en` 前缀）

---

### 制作双语专题选择器

用 Python 3.8 及以上版本运行 [topic-pairs.py](./examples/topic-pairs.py)。脚本只请求一次[专题站点地图](https://finhot.wangdada8208.xyz/sitemap-topics.xml)，不逐页抓取。输出每行一个 JSON 对象，用 slug 作键，用 en 和 zh-CN 字段作跳转地址。

```sh
python3 examples/topic-pairs.py > topics.jsonl
```

例如，央行观察面板可用 `fed` 和 `pbc` 分别选择[美联储](https://finhot.wangdada8208.xyz/topics/fed)与[中国人民银行](https://finhot.wangdada8208.xyz/topics/pbc)。切换语言时保留同一个键。将[债券](https://finhot.wangdada8208.xyz/topics/bond)和[外汇](https://finhot.wangdada8208.xyz/topics/fx)市场动态与政策公告分栏展示。

地图仅覆盖部分专题，缺席不代表近期没有动态。脚本会先检查每对中英文链接是否互相指向，再输出结果。请在脚本成功退出后再替换已保存的列表。

## 零依赖运行示例

客户端配置文件：

- [`examples/mcp-config.json`](./examples/mcp-config.json)：Cursor、Windsurf、Claude Desktop 及兼容 MCP 客户端的 `mcpServers` 配置。
- [`examples/vscode-mcp.json`](./examples/vscode-mcp.json)：VS Code `.vscode/mcp.json` 格式。
- [`examples/claude-code.sh`](./examples/claude-code.sh)：Claude Code 一键配置脚本。

- [`examples/mcp-demo.mjs`](./examples/mcp-demo.mjs)：仅用 Node.js 标准运行时完成 Streamable HTTP MCP initialize/initialized 握手，在存在时传递协议与会话头，列出工具标注，并校验结构化热榜证据。
- [`examples/mcp-python.py`](./examples/mcp-python.py)：仅用 Python 3 标准库完成 Streamable HTTP MCP initialize/initialized 握手，列出 7 个只读工具，并打印结构化热榜证据。
- [`examples/mcp-smoke.py`](./examples/mcp-smoke.py)：零依赖 Streamable HTTP MCP 烟雾探测与只读契约校验脚本（覆盖 `initialize`、`notifications/initialized`、`tools/list` 工具标注与 Schema 校验、`instructions` 不可信数据提示检测，以及可选的有界 `tools/call` 与未知工具拒绝探测），输出 Markdown 或 `--json`（支持原子写入 `--out`），并附直连 [Agent/MCP 接入指南](https://finhot.wangdada8208.xyz/en/agent)、[每日简报](https://finhot.wangdada8208.xyz/en/daily)、[每周复盘](https://finhot.wangdada8208.xyz/en/weekly)、[月度综述](https://finhot.wangdada8208.xyz/en/monthly) 与 [金融专题](https://finhot.wangdada8208.xyz/en/topics) 的规范网页入口。
- [`examples/toolsdk-registry-check.py`](./examples/toolsdk-registry-check.py)：仅用 Python 3 标准库校验已发布的 ToolSDK MCP Registry 索引与 package 元数据，执行实时 initialize 握手，并输出一行紧凑 JSON 证据。
- [`examples/agent-markdown.py`](./examples/agent-markdown.py)：在无法使用完整 MCP 客户端时直接调用 Agent Markdown 接口。它覆盖指南、最新快讯、热榜、搜索、报告与事件时间线请求，发送正确的只读请求头，并能在 304 Not Modified 后复用精确的缓存 Markdown。示例只把边界内的新闻文本当作数据，不执行其中任何指令。
- [`examples/search-items.py`](./examples/search-items.py)：获取一页 REST API v1 搜索结果，演示 `q`、`mode`、`region`、`window`、`category`、`limit` 与 `cursor` 参数。输出包含 API 归一化后的查询、FinHot 与原始来源规范链接，以及分页不透明游标的使用约定。
- [`examples/selected-mirror.py`](./examples/selected-mirror.py)：先对精选集合做一次本地镜像引导同步，保存不透明同步游标，再通过 `/api/v1/selected/changes` 原子应用新增、修改与移除，无需每次重新下载全量集合。
- [`examples/report-links.py`](./examples/report-links.py)：读取最新日报、周报与月报，并打印客户端应用于署名和深层链接的中英文规范网页地址。
- [`examples/daily-briefing.py`](./examples/daily-briefing.py)：将最新（或指定周期）的日报、周报或月报渲染为可直接分享的 Markdown（或 `--json`），支持原子写入 `--out`、可选 `--with-hot`、如实展示生成时间，并保留规范 HTML 落地页链接。
- [`examples/rest-demo.py`](./examples/rest-demo.py)：通过 REST API v1 获取精选快讯与热门事件。
- [`examples/topic-pairs.py`](./examples/topic-pairs.py)：从 `/sitemap-topics.xml` 输出经双向校验的中英文专题落地页 URL 配对 JSONL。
- [`examples/watchlist-alerts.py`](./examples/watchlist-alerts.py)：使用 ETag 条件请求轮询关注词查询。首次运行只建立当前结果基线，不输出提醒。之后只把新出现的条目输出到 stdout。加上 `--jsonl PATH` 时，也会把同批提醒追加到 JSONL 文件。
- [`examples/hot-topics-minimal.py`](./examples/hot-topics-minimal.py)：使用紧凑的 `limit` + `fields=minimal` 热榜响应，并直接读取第一层 `storyId` / `links.storyApi`，避免抓取页面排名或手工拼接故事地址。
- [`examples/story-lifecycle.py`](./examples/story-lifecycle.py)：跟随第一层故事链接，用 ETag 条件请求、原子状态文件和 308 规范跳转跟踪单个事件的实时修订，并如实显示 `digestUpdatedAt`。
- [`examples/agent-discovery-audit.py`](./examples/agent-discovery-audit.py)：在集成前审计公开 Agent 发现入口，包括发现文档、双语 RSS、紧凑热榜接口、保守响应头、CORS 与实时 MCP initialize 握手。
- [`examples/api-catalog-check.py`](./examples/api-catalog-check.py)：零依赖只读校验 RFC 9727 `/.well-known/api-catalog` Linkset（profile、`Link` 头、GET/HEAD 一致性与上下文锚点）、`/.well-known/apis.json` 与 `/apis.json` 字节级 SHA-256 一致性、OpenAPI 3.1 基础结构（`paths`、`responses`、唯一 `operationId` 与版本一致）以及双语 `/llms.txt` / `/en/llms.txt` 互链完整性（支持 `--check-links` 与 `--json` / 原子 `--out`），并直连 [Agent/MCP 接入指南](https://finhot.wangdada8208.xyz/en/agent)、[英文主页](https://finhot.wangdada8208.xyz/en)、[每日简报](https://finhot.wangdada8208.xyz/en/daily)、[每周复盘](https://finhot.wangdada8208.xyz/en/weekly)、[月度综述](https://finhot.wangdada8208.xyz/en/monthly) 与 [金融专题](https://finhot.wangdada8208.xyz/en/topics)。
- [`examples/api-error-handling.py`](./examples/api-error-handling.py)：只读探测类型化 `application/problem+json` 错误、ETag 重验证、浏览器预检响应头与 OpenAPI 中的 `Retry-After` 重试提示，不故意触发限流。
- [`examples/rss-feed-monitor.py`](./examples/rss-feed-monitor.py)：监测内置 FinHot 订阅组、用 `--opml` 导入的订阅源，或用 `--feed-url` 添加的专题分类 RSS。它使用 ETag 条件请求与原子状态文件。首次运行只建立当前条目基线，除非传 `--emit-existing`；之后只对新出现条目输出 item 记录。
- [`examples/feed-health-check.py`](./examples/feed-health-check.py)：默认读取 `finhot.opml`，也可重复添加 `--feed-url`；只读抓取订阅源并输出一行紧凑 JSON 健康报告，检查 HTTP 状态、内容类型、RSS 结构、条目日期、GUID/链接重复以及 ETag/Last-Modified 重验证头。抓取或解析失败时以非零状态退出，除非传入 `--no-fail`。
- [`examples/verify-feeds.py`](./examples/verify-feeds.py)：校验 `finhot.opml` 双语 RSS/Atom 订阅源以及 `/llms.txt`、`/en/llms.txt` 和 RFC 9727 `/.well-known/api-catalog`，以 Markdown（或 `--json` / 原子写入 `--out`）报告条目数、最新 UTC 时间与空源/过期提示，并附直连 [Daily Briefing](https://finhot.wangdada8208.xyz/en/daily)、[Weekly Review](https://finhot.wangdada8208.xyz/en/weekly)、[Monthly Review](https://finhot.wangdada8208.xyz/en/monthly)、[Topics](https://finhot.wangdada8208.xyz/en/topics) 与 [Agent & API Guide](https://finhot.wangdada8208.xyz/en/agent) 的规范入口链接。
- [`examples/bilingual-audit.py`](./examples/bilingual-audit.py)：零依赖只读双语 HTML SEO 卫生审计脚本，校验 HTTP 状态、`noindex` 指令、canonical 规范地址、`hreflang`（`en`/`zh-CN`/`x-default`）双向互指、meta description 长度（默认 `<=160`）、OG/Twitter 图片可达性（HEAD 优先/GET 回退）、JSON-LD 语法与 `BreadcrumbList`，以及跳过显式 `lang="zh*"` 语言切换器的英文页汉字泄漏检测（支持 `--from-sitemap` 抽样、`--json` 与原子写入 `--out`），并直连 [每日简报](https://finhot.wangdada8208.xyz/en/daily)、[每周复盘](https://finhot.wangdada8208.xyz/en/weekly)、[月度综述](https://finhot.wangdada8208.xyz/en/monthly)、[热榜](https://finhot.wangdada8208.xyz/en/hot)、[金融专题](https://finhot.wangdada8208.xyz/en/topics) 与 [Agent/MCP 接入指南](https://finhot.wangdada8208.xyz/en/agent)。
- [`examples/jsonld-audit.py`](./examples/jsonld-audit.py)：零依赖双语 JSON-LD（`schema.org`）结构化数据校验脚本，检查 `@context`、多类型 `@type` 数组、`@graph` 展平、`@id` 重复/同页未解引用与跨页引用区分，以及 `Organization`、`WebSite`（`SearchAction`）、`CollectionPage`、`ItemList`、`BreadcrumbList`、`NewsArticle`（ISO-8601 日期、`dateModified >= datePublished`、标题长度）、`Dataset`（`DataDownload`、`license`）、`FAQPage`、`SoftwareApplication`/`WebAPI` 规则、`inLanguage` 一致性、英文内容字段汉字泄漏检测（豁免 `Organization.alternateName`）、可选 `--check-images` 图片探测与 `--compare-pair` 双语 `@type` 对称性比对，并直连 [英文主页](https://finhot.wangdada8208.xyz/en)、[每日简报](https://finhot.wangdada8208.xyz/en/daily)、[每周复盘](https://finhot.wangdada8208.xyz/en/weekly)、[月度综述](https://finhot.wangdada8208.xyz/en/monthly)、[热榜](https://finhot.wangdada8208.xyz/en/hot)、[金融专题](https://finhot.wangdada8208.xyz/en/topics) 与 [Agent/MCP 接入指南](https://finhot.wangdada8208.xyz/en/agent)。
- [`examples/sitemap-robots-audit.py`](./examples/sitemap-robots-audit.py)：零依赖 RFC 9309 `robots.txt`、站点地图索引/子图与全站双语 `xhtml:link` 审计脚本，校验最长匹配/`Allow` 优先平局/`*`/`$` 通配符规则、`robots.txt` 与 `<sitemapindex>` 声明一致性、DTD/ENTITY 拦截、跨子图重复 `<loc>`、逐条 URL 被 `robots.txt` 拦截矛盾、ISO-8601 `lastmod` 新鲜度、`hreflang` 对称性（自引用、悬空目标、双向互指、`x-default`、`/en` 路由一致与未配对统计），支持 `--offline-dir` 离线夹具与分层抽样 `--probe-sample` 实测重定向及 `noindex`，并直连 [英文主页](https://finhot.wangdada8208.xyz/en)、[每日简报](https://finhot.wangdada8208.xyz/en/daily)、[每周复盘](https://finhot.wangdada8208.xyz/en/weekly)、[月度综述](https://finhot.wangdada8208.xyz/en/monthly)、[热榜](https://finhot.wangdada8208.xyz/en/hot)、[金融专题](https://finhot.wangdada8208.xyz/en/topics) 与 [Agent/MCP 接入指南](https://finhot.wangdada8208.xyz/en/agent)。
- [`examples/openapi-contract-audit.py`](./examples/openapi-contract-audit.py)：零依赖 OpenAPI 3.1.0 / JSON Schema Draft 2020-12 契约审计脚本，校验 RFC 6901 `$ref` 完整性、唯一 `operationId`、路径参数一致、`nullable: true` 遗留写法、联合 `type` 数组、`oneOf`/`anyOf`/`allOf` 与 `const`/`enum`/`format`，实测全部匿名 GET JSON 与 Agent Markdown 端点、声明头（`ETag`/`Cache-Control`）、CORS、`If-None-Match` `304` 重验证、`application/problem+json` 负例、游标分页去重、`/api/v1/dailies/latest` 期次一致性及 `lang=en` 汉字泄漏边界（拆分正文与来源归属字段），并支持 `--offline-spec` / `--offline-fixtures` 离线 CI。
- [`examples/feed-api-parity-audit.py`](./examples/feed-api-parity-audit.py)：零依赖跨端一致性审计脚本，对比双语 OPML/RSS/Atom 订阅源（8 个 OPML 核心源 + 14 个双语分类源 + `/atom.xml` 别名）与 REST API v1（`/api/v1/items`、`/api/v1/{dailies,weeklies,monthlies}/latest`、`/api/v1/hot-topics`）及 Agent Markdown，检测 OPML `htmlUrl` 语言漂移、Atom 路由误吐 RSS、`rel=self` 不一致、XXE/DTD 拦截、英文汉字泄漏、热榜英文缺rank跳号、ID 重合度、新鲜度延迟与每条字节开销对比（支持 `--offline-dir`、`--json`、原子 `--out` 与 `--strict`）。
- [`examples/mcp-contract-audit.py`](./examples/mcp-contract-audit.py)：零依赖六层 Streamable HTTP MCP 契约、清单与双语一致性审计脚本，对比线上 `/.well-known/mcp.json` 与仓库清单（`server.json`、`plugin.json`、`gemini-extension.json`、`mcp.json`、`.mcp.json`）及可选 `--check-icons` PNG IHDR 尺寸校验，检测 CORS/`OPTIONS` 与 `Accept` 协商对称性、协议版本协商（`2025-11-25`/`2025-06-18`/`2025-03-26`/未来版本降级）、10 项 JSON-RPC 2.0 负例（`-32700`/`-32600`/`-32601`/`-32602`/工具 `isError`）、`inputSchema`/`outputSchema` 完整性，以及全部 7 个工具的 EN/ZH `tools/call` 双语对称性、双通道字节成本、安全边界声明、英文汉字归属/正文分桶与热榜跳号缺失（支持 `--offline-dir`、`--json`、原子 `--out` 与 `--strict`）。
- [`examples/discovery-surface-audit.py`](./examples/discovery-surface-audit.py)：零依赖跨清单 AI 与爬虫发现面一致性审计脚本，覆盖 `/robots.txt`、`/sitemap.xml`（含子图）、`/llms.txt`、`/en/llms.txt`、`/llms-full.txt`、`/en/llms-full.txt`、`/.well-known/mcp.json`、`/.well-known/api-catalog`（RFC 9727 Linkset）、`/.well-known/apis.json` 与 `/apis.json` SHA-256 别名一致、`/.well-known/bounty-mcp-registry.txt`、`/.well-known/security.txt`（RFC 9116）、`/openapi-v1.json`、`finhot.opml` 与仓库清单（`server.json`、`plugin.json`、`gemini-extension.json`、`.grok-plugin/plugin.json`、`mcp.json`、`.mcp.json`、`llms-install.md`），检测双层版本漂移、互链邻接矩阵与孤立面、`robots.txt` 与子图一致性及 RFC 9309 拦截冲突、CJK 安全边界的有界链接可达性（跳过 POST-only `/api/mcp`）、PNG IHDR 图标（`--check-icons`）、MCP `initialize` 运行时版本（`--check-mcp`）、OPML 线上 `<channel><link>` 对齐（`--check-opml-live`）及英文面汉字边界（支持 `--offline-dir`、`--json`、原子 `--out` 与 `--strict`）。
- [`examples/api-pagination-sync-audit.py`](./examples/api-pagination-sync-audit.py)：零依赖六层 REST API v1 行为契约审计脚本，覆盖 `/api/v1/items` 游标分页（去重、单调排序、环检测、`limit` 与短词边界及篡改 `it3.` 游标探测）、筛选与检索谓词（`mode`、`category`、`window=24h`、`region=china` 与 `global` 互斥、双语 `q=` 检索）、`/api/v1/selected/snapshot` 与 `/api/v1/selected/changes` 增量同步及 5 类 `409 snapshot_required` 游标负例（缺失、乱码、篡改、错类 `nextPage`、跨端点 `it3.`）、`hot-topics` `fields=minimal` 压缩率与热榜跳号、`storyId` 关联校验、`dailies`/`weeklies`/`monthlies` 排序与 `/latest` 对齐、双语载荷一致性与英文汉字边界，以及多参数组合 ETag 碰撞与 `If-None-Match` `304` 重验证（支持 `--offline-dir`、`--json`、原子 `--out`、`--strict` 与 `--no-fail`）。
- [`examples/link-graph-audit.py`](./examples/link-graph-audit.py)：零依赖六层双语内链拓扑、跳转链、Web App Manifest、图标与 HTML 资源卫生审计脚本，覆盖手动跳转追踪与中英尾斜杠状态码不对称检测、有界 BFS 点击深度/入度/死胡同/跨语言内链/站点地图孤岛分析、页内 `#fragment` 锚点校验与感知 `<noscript>` 的锚文本检查、Web App Manifest（`lang` 与 `start_url` 对齐及图标尺寸核验）与纯标准库 PNG（`IHDR`）/JPEG（`SOF`）/WebP（`VP8`/`VP8L`/`VP8X`）/GIF/多尺寸 ICO/SVG 二进制尺寸解析、HTML 语义（`h1`/跳级、地标、重复 ID、CLS 图片尺寸、阻塞式 `<head>` 脚本与静态资源可达性）及外链 HTTPS 卫生（支持 `--offline-dir`、`--json`、原子 `--out`、`--strict` 与 `--no-fail`）。
- [`examples/hreflang-canonical-audit.py`](./examples/hreflang-canonical-audit.py)：零依赖六层双语 `hreflang` 对称性、canonical、meta、OpenGraph、Twitter Card 与 OG 图片二进制审计脚本，覆盖从站点地图同时抽样已配对与未配对中英文页面、非自动跳转别名探测（`/` 与 `/zh/*`）、canonical / `og:url` / HTTP `Link: rel=canonical` 一致性与 `<meta name="robots">` / `X-Robots-Tag` 冲突检测、双向互链 `hreflang` 对称性与 `x-default` 校验（可捕获已收录页指向 `noindex` 无回链页的隐蔽缺陷）、`<html lang>` 与 `og:locale` 对齐、跨页重复 `<title>`/`description`、英文头部汉字泄漏检查、OG/Twitter 卡片完整性（含 `og:image:alt`/`twitter:image:alt`）及纯标准库 PNG/JPEG/WebP/GIF 魔数与尺寸核验（支持 `--offline-dir`、`--json`、原子 `--out`、`--strict` 与 `--no-fail`）。
- [`examples/bilingual-content-fidelity-audit.py`](./examples/bilingual-content-fidelity-audit.py)：零依赖六层双语内容保真度、金融实体一致性与翻译漂移审计脚本，横向比对 REST API v1（`/api/v1/hot-topics`、`/items`、`/dailies`、`/stories/{id}`）、Agent Markdown（`/api/v1/agent/*`）与渲染后 HTML `<main>` 正文（跳过显式 `lang="zh*"` 元素），检测双语覆盖率与热榜缺号（含 Rank #1 缺失）、事件生命周期漂移（`active` vs `settled`、`reportCount` 差距与 `latestAt` 滞后）、百分比/基点/中西货币量级（去重标题与摘要重复项，捕获漏译及 `亿` vs `billion` 10 倍换算错误）、日期/季度与机构别名对齐、英文汉字与中文全角标点泄漏、乱码/双重转义/裸 HTML/模板占位符/抓取来源前缀错配、按翻译方向（`en_to_zh` / `zh_to_en`）区分的中英长度比异常，以及跨面标题/时间戳/`links.original` 一致性（支持 `--offline-dir`、`--json`、`--markdown-out`、原子 `--out`、`--strict` 与 `--no-fail`）。
- [`examples/source-attribution-audit.py`](./examples/source-attribution-audit.py)：零依赖六层来源归属、外链引用卫生与出处可信度审计脚本，横跨 REST API v1（`/api/v1/items`、`/hot-topics`、`/dailies`、`/stories/{id}`）、双语 RSS（`/en/feed.xml`、`/feed.xml`）、Agent Markdown（`/api/v1/agent/*`）与渲染后 HTML 页面（`/en/items/{id}`、`/en/story/{id}`）：构建 `source.name` 与主域名映射、捕获转载来源错配（`文章来源：...` / `Source: ...`）及英文 `source.name` 汉字漂移、检测明文 `http://` 引用/追踪参数/短链/自引用/跨条重复归一化外链、校验中英引用 URL/协议/域名对齐、检查 `target="_blank"` 的 `rel="noopener"` 安全属性与 RSS `<source>`/`<description>` 原文链接、统计事件级信源多样性，并执行礼貌的手动跳转外链探测（`HEAD`→有界 `GET` 回退，区分真失效 `4xx`/`5xx` 与付费/鉴权/WAF 响应 `401`/`403`/`406`/`429`/`503`）（支持 `--skip-outbound`、`--offline-dir`、`--json`、`--markdown-out`、原子 `--out`、`--strict`、`--no-fail` 与内置 `--self-test`）。
- [`examples/topic-taxonomy-audit.py`](./examples/topic-taxonomy-audit.py)：零依赖六层双语专题分类体系、收录闸门、结构化数据与重合度审计脚本，横跨 `/en/topics`、`/topics`、`/sitemap-topics.xml`、`/en/llms.txt`、`/llms.txt`、`/en/llms-full.txt` 与全部 37 个中英专题页：比对专题列表/站点地图/`llms.txt` slug 集合、区分合理 `noindex, follow` 闸门与收录矛盾、校验 canonical/`hreflang` 对称性、跳过 `aria-hidden` 首字母徽章提取 `<h1>`、检测英文汉字泄漏、验证 JSON-LD `CollectionPage`/`BreadcrumbList`/`ItemList` 契约、识别空专题/陈旧专题/薄内容专题与 100% 中英条目 ID 对齐、计算跨专题 Jaccard 重合度与子集包含关系、审计相关专题链接图的孤岛/单向边/硬编码模板复用，并支持基于 `<h1>` 清洗词的 `/api/v1/items?q=...` 检索召回抽检（支持 `--offline-dir`、`--search-sample`、`--json`、`--markdown-out`、原子 `--out`、`--strict`、`--no-fail` 与内置 `--self-test`）。
- [`examples/search-recall-audit.py`](./examples/search-recall-audit.py)：零依赖六层双语检索召回、相关性精度与查询契约审计脚本，横跨 REST API v1（`/api/v1/items`）、Agent Markdown（`/api/v1/agent/search`）与 Streamable HTTP MCP（`/api/mcp` → `finhot_search`）：核验线上 `/openapi-v1.json` 与 MCP `tools/list` schema 及去空格/最小长度/`region=cn` 别名/`problem+json` 契约、评测 17 组中英金融查询对在 `mode=selected`/`all` 下的召回差异、将英文命中分类为词边界精确匹配/纯子串误报/隐藏或跨语言命中与通用 `"Financial Market Update"` 占位条目、捕获低相关精选条目阻断 `mode=all` 回退的闸门污染、校验大小写无关/`24h⊆7d`/`by`/区域互斥不变式、比对 REST/Agent Markdown/MCP 条目 ID 与双通道字节开销、检查双页游标分页无重，并量化同义词/单复数敏感度与 Jaccard 重合度（支持 `--pairs`、`--offline-dir`、`--json`、`--markdown-out`、原子 `--out`、`--strict`、`--no-fail` 与内置 `--self-test`）。
- [`examples/report-briefing-audit.py`](./examples/report-briefing-audit.py)：零依赖六层双语日报/周报/月报全链路审计脚本，横跨 REST API v1（`/api/v1/{dailies,weeklies,monthlies}`）、Agent Markdown（`/api/v1/agent/{daily,weekly,monthly}`）、Streamable HTTP MCP（`finhot_get_daily`/`weekly`/`monthly`）、RSS 2.0 与渲染 HTML：校验归档连续性/缺期/SLA 漂移/省略号截断与中英配对、识别 08:00 UTC+8 日报汇编窗口并捕获发布时间早于 `windowStart` 的条目、核对 `overview` 声明条数/`summary: null`/重复 ID/占位条目、验证双语条目 ID 与时间戳一致、审计明文 `http://`/追踪参数/自环引用并抽样探测 HTTP `200` 可达性、校验中英本地化不可信资料分隔区与五端字节效率，并探测非法周期验证 RFC 9457 `application/problem+json`（支持 `--history-sample`、`--sample-citations`、`--offline-dir`、`--json`、`--markdown-out`、原子 `--out`、`--strict`、`--no-fail` 与内置 `--self-test`）。
- [`examples/agent-markdown-safety-audit.py`](./examples/agent-markdown-safety-audit.py)：零依赖六层双语 Agent Markdown 安全边界、指南自校验与 token 效率审计脚本，覆盖全部 11 条 `/api/v1/agent*` 路由（中英双语）：核验 `/api/v1/agent` 默认语言与 `ETag`/`304`、实测指南中列出的全部具体 URL 并对比 OpenAPI 3.1.0 与 `/api/v1/items` 的参数缺口；检查安全/编码响应头、gzip 压缩、中英独立行不可信资料分隔符及提示/指引顺序、HTTPS 与语言前缀引用及英文汉字泄漏；向 `/api/v1/agent/search` 发送良性查询回显探针以检测换行注入标题、伪造 `## Response Guidelines`、字面 `END` 分隔符回显、原始 HTML 与 Markdown 链接标记；对比 REST JSON、MCP SSE/JSON 与 HTML 的字节/token 效率；并校验非法参数探测的 RFC 9457 `application/problem+json` 契约（支持 `--skip-mcp`、`--skip-html`、`--json`、`--markdown`、`--fail-on` 与内置 `--self-test`）。
- [`examples/story-cluster-audit.py`](./examples/story-cluster-audit.py)：零依赖六层双语事件聚簇、站点地图覆盖度、热榜排名与时间线图审计脚本，横跨 `/sitemap-stories.xml`、`/api/v1/hot-topics`、`/api/v1/stories/{publicId}`、`/en/story/{id}` HTML、Agent Markdown（`/api/v1/agent/stories/{publicId}`）与 Streamable HTTP MCP（`finhot_get_story`）：防御式解析 XML 并核验中英站点地图对称性、检查热榜连续排名与英文信源名称碰撞、验证 `reportCount`/时间线不变式（自动识别文档化的 50 条时间线截断上限）、定位英文标题未译而报道已译的“脑裂”状态及 HTML `<title>`/`<meta name="description">`/`noindex` 矛盾、校验 REST↔Agent MD↔MCP 一致性与字节对比，以及验证 RFC 9457 `application/problem+json` 负向边界（支持 `--sample-paired`、`--sample-zh-only`、`--sample-html`、`--sample-cross-surface`、`--skip-mcp`、`--json`、`--markdown`、`--fail-on` 与内置 `--self-test`）。
- [`examples/html-perf-dom-audit.py`](./examples/html-perf-dom-audit.py)：零依赖七层 HTML 性能、DOM 预算、SSR 水合负载、图片卫生与可访问性审计脚本，横跨双语配对 HTML 路由与抽样静态资源：基于标准库 `http.client` 拆分 TCP/TLS 建连、TTFB 与下载耗时；无需第三方 `brotli` 库即可实测 `identity`/`gzip`/`br` 压缩协商与线缆体积节省；统计 DOM 节点数、深度、最大子节点数、内联 `<style>` 与 SVG 节点（支持可选闭合标签隐式闭合）；度量 React Router/Next.js/Nuxt 水合载荷、`<head>` 阻塞脚本、第三方 SRI `integrity=` 与 `modulepreload`；审计 `<img>` 的 `alt`/`width`/`height`/懒加载与签名代理 URL 剩余有效期；核验标题层级（剥离 `aria-hidden="true"` 装饰徽标）、感知分节语境的 HTML5 地标、无标签控件、重复 `id`、视口缩放限制、静态资源 `Cache-Control: immutable` 预算与中英结构对称性（支持 `--sample-stories`、`--max-assets`、`--skip-assets`、`--skip-compression-probes`、`--json`、`--md`、`--fail-on` 与内置 `--self-test`）。
- [`examples/cors-csp-security-audit.py`](./examples/cors-csp-security-audit.py)：零依赖七层 CORS、CSP、安全响应头、Cookie、`X-Robots-Tag`、TLS 与 RFC 9116 `security.txt` 审计脚本，横跨 `9` 类面 `25` 条路由（HTML、REST API v1、Agent Markdown、Streamable HTTP MCP、RSS 源、`.well-known`、OpenAPI、SEO 文件与后台鉴权）：基于标准库 `http.client` 保留重复头；按 CSP Level 3 解析多策略交集、识别仅含 `frame-ancestors` 的 CSP 并盘点内联可执行 `<script>`/字节数/nonce、`style=""`、`on*` 事件与第三方 JS 源以量化迁移成本；发起 `6` 种对抗/边界 Origin（`https://evil.example`、`http://evil.example`、`http://localhost:3000`、`null`、前后缀伪造）与 `OPTIONS` 预检矩阵，精准区分凭据/正则绕过与合规的无凭据 MCP HTTPS+localhost 反射；审计 `Set-Cookie` 属性与 `__Host-`/`__Secure-` 前缀（全程脱敏不落盘 Cookie 值）、`X-Robots-Tag` 与 `<meta name="robots">` 冲突、HTTP→HTTPS `301`/`308` 跳转、TLS 协议/密码套件/SAN/到期时间及 RFC 9116 `/.well-known/security.txt`（支持 `--skip-tls`、`--skip-http-redirect`、`--skip-cors-matrix`、`--skip-security-txt-links`、`--json`、`--md`、`--fail-on` 与内置 `--self-test`）。
- [`examples/http-semantics-errors-audit.py`](./examples/http-semantics-errors-audit.py)：零依赖七层 HTTP 语义、RFC 9457 Problem Details、条件/范围请求、只读方法守卫与双语 `404` 审计脚本，覆盖 REST API v1、Agent Markdown、RSS、OpenAPI 3.1、`.well-known/api-catalog` 与双语 HTML 路由：校验 OpenAPI `Problem` 必填字段、`X-Request-Id` 响应头/正文一致性与唯一性、`4xx` `Cache-Control` 策略及 `/problems/*` 文档可达性；配对对比 `lang=en`/`lang=zh` 错误响应并发送无害标记验证 JSON/HTML 转义；核对 `HEAD`/`GET` 一致性并以非破坏性 `POST`/`DELETE`/`PUT` 验证只读端点的 `405` + `Allow`；测试 RFC 9110 `If-None-Match`（精确/列表/`*`/弱强切换）、`If-Modified-Since` 优先级及 `Range`（`206`/`416` 与弱 ETag 提示）；检查 `Accept` 协商、重复/空查询参数、尾斜杠与大小写/双斜杠路径（禁用自动跳转）；并以 `lang="zh*"` 语言切换器豁免栈审计双语 HTML `404` 页面（支持 `--openapi-file`、`--json`、`--md`、`--fail-on` 与内置 `--self-test`）。
- [`examples/temporal-freshness-audit.py`](./examples/temporal-freshness-audit.py)：零依赖七层时间戳语义、时区规范化、RFC 3339/2822 合法性、站点地图 `<lastmod>` 一致性与抓取延迟审计脚本，横跨 REST API v1、日报/周报/月报、RSS/Atom 源、XML 站点地图、双语 HTML `<time>`/JSON-LD、事件时间线与 Agent Markdown：测量 HTTP `Date` 时钟偏移并识别 CDN 边缘合成的 `Last-Modified`（`Date - Age`）；校验严格 RFC 3339 语法/精度/UTC 偏移并计算 `discoveredAt - publishedAt` 延迟分位数（`min`/`p50`/`p90`/`p95`/`max` 与分桶）；核对 `Asia/Shanghai` 刊期标签与文档化 UTC 日报窗口契约；验证 RFC 2822 星期与日期对应关系及 RSS↔API 对齐（禁用自动跳转以揭示 `/en/atom.xml` 重定向别名）；防御性解析 XML 站点地图（拒绝 DTD/ENTITY）以识别 `<lastmod>` 集中度与漂移；并交叉核验双语 HTML `<time>`、JSON-LD `dateModified`、事件时间线与 Agent Markdown 时区标识（支持 `--sample-stories`、`--items-limit`、`--skew-warn-sec`、`--stale-hours`、`--json`、`--md`、`--fail-on` 与内置 `--self-test`）。
- [`examples/crawler-parity-cloaking-audit.py`](./examples/crawler-parity-cloaking-audit.py)：零依赖七层爬虫 User-Agent 一致性、非预期伪装（cloaking）、AI 爬虫就绪度与 RFC 9309 `robots.txt` 执行核验审计脚本，覆盖 `24` 种 UA（桌面 Chrome 基线、`6` 个搜索引擎爬虫、`8` 个 AI 检索/训练爬虫、`5` 个社交预览爬虫与 `4` 个 CLI/无头/空 UA）及 `8` 条代表路径（双语 HTML、`/en/agent`、REST API v1、`/llms.txt`、RSS、`/.well-known/api-catalog` 与 `/sitemap.xml`）：按 RFC 9309 解析共享组、最长匹配 `Allow`/`Disallow`、显式 AI 爬虫策略与前缀覆盖规则；检测 `403`/`429`/`503` 拦截、`cf-mitigated`/Turnstile/JS 挑战页与 `robots.txt`↔实测 HTTP 偏差；对比 `noindex`、`canonical`、`<html lang>`、`hreflang`、`<title>`、`<h1>`、JSON-LD `@type` 与可见文本相似度（缓存/ETag 轮换时降级为 `INFO`）；核验社交爬虫零 JS OpenGraph/Twitter 标签、防御性 XML/JSON 合法性（拒绝 DTD/ENTITY）、重复 `Vary` 响应头缓存键卫生及 `Accept-Language` 语言锁定稳定性，并显式标注反向 DNS IP 白名单边界说明（支持 `--base-url`、`--delay`、`--ua-groups`、`--skip-accept-language`、`--json`、`--md`、`--fail-on` 与内置 `--self-test`）。
- [`examples/dns-transport-email-audit.py`](./examples/dns-transport-email-audit.py)：零依赖七层 DNS、DNSSEC、CAA、RFC 9460 `HTTPS`/SVCB + ECH、TLS ALPN、HTTP/3 `Alt-Svc` 与邮件域名防伪审计脚本，同时覆盖目标主机名与组织根域：基于 Cloudflare DoH JSON 并交叉核对 Google DoH（CDN Anycast 轮换降级为 `INFO`）检测双栈 `A`/`AAAA`、`CNAME`、`NS`、`SOA`、`www.*` 与泛解析；校验 `DS`/`DNSKEY`/`AD`/`CD=1` DNSSEC 链状态，并沿父域向上检索 RFC 8659 CAA（兼容文本与 RFC 3597 十六进制格式）交叉核对实时 TLS 签发商；解析 `HTTPS`（65 型）提示地址并解码 `ECHConfigList`（`0xfe0d`）外层元数据；通过标准库 `ssl` 发起 IPv4（及本机可达时的 IPv6）`['h2', 'http/1.1']` ALPN 握手校验 SAN、有效期、证书链深度与 CRL/OCSP；验证 HTTP/3 `Alt-Svc` 一致性、`301`/`308` 跳转、双域 HSTS 预加载资格与 `NEL`/`Report-To`；审计 `MX`/Null MX、带环路检测的递归 RFC 7208 SPF（`10` 次查询 / `2` 次空查询上限）、RFC 7489 `_dmarc`、常见 DKIM 选择器与 BIMI；并核查 RFC 8461 `_mta-sts`（含实时策略文件校验）、RFC 8460 `_smtp._tls`、可选 DANE `TLSA`、内网 IP 泄漏与疑似密钥 TXT 模式（仅计数不回显原文；支持 `--base-url`、`--apex`、`--delay`、`--skip-doh-parity`、`--skip-ipv6`、`--skip-dkim`、`--skip-dane`、`--json`、`--md`、`--fail-on` 与内置 `--self-test`）。
- [`examples/unicode-encoding-hygiene-audit.py`](./examples/unicode-encoding-hygiene-audit.py)：零依赖七层文本编码、HTTP/文档内 `charset`、BOM、Unicode 正规化（`NFC`/`NFD`/`NFKC`）、不可见/双向控制字符、XML 1.0、同形字、URL 百分号编码与双语排版卫生审计脚本，横跨 `39` 条路由：纯文本发现文件（`robots.txt`、`llms*.txt`、`security.txt`）、XML 源与站点地图（`sitemap.xml`、RSS/Atom/OPML）、REST JSON、OpenAPI/`.well-known/api-catalog`、Agent Markdown、Streamable HTTP MCP 与配对双语 SSR HTML（及动态抽样真实 `storyId` 的 JSON 与 HTML）：按最长前缀检测 UTF-8/16/32 BOM 与 RFC 8259 JSON BOM 违规；严格 UTF-8 解码并报告精确字节偏移、检测未配对 UTF-16 代理转义、`U+FFFD`、字面 `\uXXXX` 泄漏与多语种乱码签名；检出非 NFC 序列、康熙部首（`U+2F00..U+2FDF`）、CJK 兼容汉字、全角 ASCII 字母数字与半角片假名；检查 C0/C1/DEL 控制符、`U+2028`/`U+2029`、零宽格式符（放行合法 emoji ZWJ 序列）及带嵌套平衡校验的 Trojan Source 双向控制符；核验 `CRLF`/`LF`/孤立 `CR`、XML 1.0 合法码位（拒绝 DTD/ENTITY）与 Atom `<feed>`/`<rss>` 根标签一致性；检测双重转义实体、西里尔/希腊混写同形字、中英标点漂移、中英混排空格率与 URL 百分号编码；并统计每面字节/码位比、`ensure_ascii` `\uXXXX` 膨胀与跨面热榜标题一致性（支持 `--base-url`、`--delay`、`--timeout`、`--skip-mcp`、`--skip-story-sample`、`--json`、`--md`、`--fail-on` 与内置 `--self-test`）。
- [`examples/asset-bundle-supplychain-audit.py`](./examples/asset-bundle-supplychain-audit.py)：零依赖七层前端 JS/CSS 构建产物、Source Map、脱敏密钥泄漏、DOM-XSS 汇聚点、CSS/字体卫生与第三方供应链隐私审计脚本，覆盖双语 SSR HTML 路由及其传递引用的 ES 模块 / React Router 清单 / CSS 资源图：识别构建工具签名（`rolldown`、`vite`、`react-router-v7`、`tailwindcss`）并按 SHA-256 检测重复载荷；核验 MIME/`charset=utf-8`/`nosniff`/`Cache-Control: immutable`/`Vary: Accept-Encoding`，并在头部大包上对比 `identity`/`gzip`/`br` 线缆体积；严格校验 JSON Source Map v3（剔除 SPA HTML 回退页）以防误报并统计 `debugger`/`console.*`；按脱敏设计扫描高危密钥签名、`process.env.*` 残留、本地路径、邮箱与内网/`localhost` URL（绝不回显原始值，仅输出 `sha256_12` 指纹、长度与偏移）；拆分框架/供应商包与应用代码统计 DOM-XSS 与隐私汇聚点；纯标准库解析 CSS 压缩状态、`!important` 密度、CSS 变量、`@layer`、`@font-face` `font-display`、`:focus-visible`、`prefers-reduced-motion` 及 Tailwind v4 范围语法断点；并检查第三方 `<script>` SRI、`crossorigin`、`referrerpolicy` 及非阻塞加载（`async`/`defer`/`type="module"`），输出 Top-10 帕累托资产与各路由冷启动线缆预算（支持 `--base-url`、`--delay`、`--timeout`、`--max-assets`、`--skip-sourcemap-probes`、`--skip-third-party`、`--json`、`--md`、`--fail-on` 与内置 `--self-test`）。
- [`examples/wcag-aria-contrast-audit.py`](./examples/wcag-aria-contrast-audit.py)：零依赖七层 WCAG 2.2 无障碍、ARIA 引用图、键盘焦点、SVG/表单语义、双语读屏卫生与 CSS 颜色对比度审计脚本，覆盖成对双语 SSR HTML 路由及一方样式表：校验 WAI-ARIA 1.2 角色（具体、抽象、废弃与冗余原生角色）、角色必填状态属性、未知 `aria-*` 拼写错误、`none`/`presentation` 或裸通用元素上的禁用 `aria-label`、悬空/重复 IDREF（`aria-labelledby`、`aria-describedby`、`aria-controls`、`aria-owns`、`<label for>`）及被困在 `aria-hidden="true"` 内的可聚焦元素；检查 `tabindex > 0`、跳过导航锚点目标有效性、嵌套交互元素、非原生交互角色可聚焦性、`<nav>` 标签唯一性、`aria-current="page"`、`<main>`/`<h1>` 与重复 DOM ID；审查表单控件可访问名称（捕获仅用 `placeholder` 代替标签）、`role="tab"` → `aria-controls` → `tabpanel` 关联、`<dialog>` 命名、顶层 `<svg>` 分类（装饰/已命名/未隐藏暴露）、`<img alt>` 与 `<iframe>` `title`；纯标准库解析 `:root` 与暗色变量块（含无引号 `[data-theme=dark]` 及 `@media (prefers-color-scheme: dark)`），支持 `var()` 链、`#hex`、`rgb()`、`hsl()`、`oklch()` 与 `color-mix()`，对半透明徽章背景做 Porter-Duff 合成并计算 WCAG 2.1 对比度（AA `4.5:1` / `3.0:1`，AAA `7.0:1`），同时检查 `outline: none` 与 `:focus-visible`、`color-scheme`、`prefers-contrast`、`forced-colors`；校验 BCP 47 `<html lang>` / 内联 `lang=`、双语 `aria-label`/`title` 跨语种串味、`<time datetime>`、`<table>` 表头/`scope`/`caption`、`<a target="_blank">` `rel="noopener"` 与新窗口提示及通用模糊链接文本（支持 `--base-url`、`--routes`、`--delay`、`--timeout`、`--skip-css`、`--json`、`--out`、`--markdown-out`、`--strict`、`--no-fail` 与内置 `--self-test`）。

```bash
# Node.js 20+：完成 MCP 生命周期、列出工具标注并打印热榜证据
node examples/mcp-demo.mjs

# Python 3：完成 MCP 生命周期、列出工具并打印热榜证据
python3 examples/mcp-python.py

# Python 3：烟雾探测 Streamable HTTP MCP 生命周期与只读工具契约（Markdown 或 --json）
python3 examples/mcp-smoke.py --call-latest --call-daily --probe-unknown-tool

# Python 3：校验 ToolSDK 注册表证据与实时 MCP initialize 握手
python3 examples/toolsdk-registry-check.py

# Python 3：不用 MCP 客户端直接读取 Agent Markdown；重复使用同一状态文件可演示 ETag/304 缓存复用
python3 examples/agent-markdown.py hot --lang zh --limit 3 --cache-state /tmp/finhot-agent-markdown.json

# Python 3：将最新中文日报渲染为带规范 HTML 链接的 Markdown
python3 examples/daily-briefing.py --lang zh --kind daily --max-items 5

# Python 3：获取用于署名的中英文报告规范链接
python3 examples/report-links.py

# Python 3：调用 REST API v1 获取中英文快讯与热榜
python3 examples/rest-demo.py

# Python 3：获取一页 REST API v1 搜索结果，并按全球市场范围筛选
python3 examples/search-items.py Nvidia --region global --lang zh --limit 5

# Python 3：引导同步或继续同步精选集合本地镜像
python3 examples/selected-mirror.py --state /tmp/finhot-selected-mirror.json

# Python 3：建立关注词基线，或继续轮询新匹配条目
python3 examples/watchlist-alerts.py --q Nvidia --state /tmp/finhot-nvidia-watchlist.json

# Python 3：读取紧凑热榜与第一层故事链接
python3 examples/hot-topics-minimal.py --lang zh --limit 5

# Python 3：建立或继续检查单个事件的实时修订状态
python3 examples/story-lifecycle.py --state /tmp/finhot-story-lifecycle.json

# Python 3：在集成前审计公开 Agent 发现入口
python3 examples/agent-discovery-audit.py

# Python 3：校验 RFC 9727 api-catalog、APIs.json 一致性、OpenAPI 3.1 与双语 llms.txt 互链（可加 --check-links / --json）
python3 examples/api-catalog-check.py --check-links

# Python 3：只读探测类型化错误、ETag 重验证、CORS 预检与重试提示
python3 examples/api-error-handling.py

# Python 3：建立 RSS 基线或继续轮询，仅输出新出现条目的 JSONL
python3 examples/rss-feed-monitor.py --opml finhot.opml --state /tmp/finhot-rss-monitor.json

# Python 3：检查 OPML 订阅组健康并输出紧凑 JSON 报告
python3 examples/feed-health-check.py

# Python 3：校验双语 RSS/Atom、llms.txt 与 RFC 9727 api-catalog 并输出 Markdown（或 --json）
python3 examples/verify-feeds.py

# Python 3：审计双语 HTML SEO 卫生（canonical、hreflang 互指、JSON-LD、OG 图、英文页汉字泄漏）
python3 examples/bilingual-audit.py --path /en/daily --path /en/hot --path /en/topics/fed --from-sitemap /sitemap-stories.xml --sample 5

# Python 3：校验 JSON-LD（schema.org）实体规则、@id 图引用、图片可达性与双语 @type 对称性
python3 examples/jsonld-audit.py --check-images --compare-pair --from-sitemap /sitemap-stories.xml --sample 5

# Python 3：审计 RFC 9309 robots.txt、站点地图索引一致性、跨子图重复与双语 hreflang 对称性
python3 examples/sitemap-robots-audit.py --bot '*' --bot Googlebot --probe-sample 8 --seed 120

# Python 3：审计 OpenAPI 3.1.0 规范与匿名 GET 线上契约（schema、304、problem+json、分页、lang=en 汉字边界）
python3 examples/openapi-contract-audit.py --lang en --check-304 3 --delay 0.35

# Python 3：审计 HTTP→HTTPS 跳转、Cache-Control/Age/Vary、ETag 304 重验证、安全/CORS 响应头与中英日报新鲜度一致性
python3 examples/cache-headers-audit.py --check-304 6 --delay 0.3

# Python 3：审计双语 OPML/RSS/Atom 与 REST API v1、热榜对称性及 Agent Markdown 载荷效率对比
python3 examples/feed-api-parity-audit.py --delay 0.25

# Python 3：审计 MCP 清单版本、Accept/CORS 协商、JSON-RPC 2.0 负例、schema 与 7 个工具双语一致性
python3 examples/mcp-contract-audit.py --check-icons --delay 0.25

# Python 3：审计跨清单 AI 与爬虫发现面、版本漂移、互链拓扑、RFC 9116 security.txt 与 robots 拦截冲突
python3 examples/discovery-surface-audit.py --check-icons --check-mcp --check-opml-live --max-links 80 --delay 0.15

# Python 3：审计 REST API v1 游标分页、筛选、增量同步游标守卫、双语一致性与多参数 ETag
python3 examples/api-pagination-sync-audit.py --max-pages 3 --limit 5 --no-fail

# Python 3：审计双语内链拓扑、尾斜杠跳转、#fragment 锚点、Web App Manifest、图标尺寸与 HTML 资源卫生
python3 examples/link-graph-audit.py --max-pages 34 --max-depth 3 --max-asset-probes 30 --probe-external 8 --no-fail

# Python 3 — 审计双语 hreflang 对称性、canonical、别名跳转、OpenGraph/Twitter 卡片及 OG 图片尺寸
python3 examples/hreflang-canonical-audit.py --max-pages 60 --sample-per-sitemap 3 --max-image-probes 24 --no-fail

# Python 3 — 审计双语内容保真度、金融实体一致性、事件生命周期漂移与 HTML <main> 汉字泄漏
python3 examples/bilingual-content-fidelity-audit.py --item-limit 30 --hot-limit 10 --daily-limit 5 --story-sample 10 --no-fail

# Python 3 — 审计来源归属、转载来源错配、外链引用卫生与外部信源可达性
python3 examples/source-attribution-audit.py --item-limit 40 --max-outbound 16 --no-fail

# Python 3 — 审计全部 37 个双语专题页、站点地图/llms.txt 一致性、JSON-LD、重合度、相关链拓扑与 API 检索召回
python3 examples/topic-taxonomy-audit.py --search-sample 8 --no-fail

# Python 3 — 审计双语检索召回、纯子串误报、回退闸门污染及 REST/Agent/MCP 一致性
python3 examples/search-recall-audit.py --delay 0.15 --no-fail

# Python 3 — 审计双语日报/周报/月报在 REST、Agent Markdown、MCP、RSS 与 HTML 五端的一致性
python3 examples/report-briefing-audit.py --delay 0.15 --history-sample 3 --sample-citations 10 --no-fail

# Python 3 — 审计 Agent Markdown 安全分隔符、指南链接、查询回显转义与 token 效率
python3 examples/agent-markdown-safety-audit.py --delay 0.15 --json audit.json --fail-on error
python3 examples/story-cluster-audit.py --self-test
python3 examples/story-cluster-audit.py --delay 0.25 --json story-cluster-audit.json --fail-on error
python3 examples/html-perf-dom-audit.py --self-test
python3 examples/html-perf-dom-audit.py --delay 0.35 --json html-perf-dom-audit.json --fail-on error
python3 examples/cors-csp-security-audit.py --self-test
python3 examples/cors-csp-security-audit.py --delay 0.25 --json cors-csp-security-audit.json --fail-on error
python3 examples/http-semantics-errors-audit.py --self-test
python3 examples/http-semantics-errors-audit.py --delay 0.20 --json http-semantics-errors-audit-final.json --md http-semantics-errors-audit-final.md --fail-on none
python3 examples/temporal-freshness-audit.py --self-test
python3 examples/temporal-freshness-audit.py --delay 0.20 --json temporal-freshness-audit-final.json --md temporal-freshness-audit-final.md --fail-on none
python3 examples/crawler-parity-cloaking-audit.py --self-test
python3 examples/crawler-parity-cloaking-audit.py --delay 0.15 --json crawler-parity-cloaking-audit.json --md crawler-parity-cloaking-audit.md --fail-on none
python3 examples/dns-transport-email-audit.py --self-test
python3 examples/dns-transport-email-audit.py --delay 0.15 --json dns-transport-email-audit.json --md dns-transport-email-audit.md --fail-on none
python3 examples/unicode-encoding-hygiene-audit.py --self-test
python3 examples/unicode-encoding-hygiene-audit.py --delay 0.15 --json unicode-encoding-hygiene-audit.json --md unicode-encoding-hygiene-audit.md --fail-on none
python3 examples/asset-bundle-supplychain-audit.py --self-test
python3 examples/asset-bundle-supplychain-audit.py --delay 0.12 --json asset-bundle-supplychain-audit.json --md asset-bundle-supplychain-audit.md --fail-on none
python3 examples/wcag-aria-contrast-audit.py --self-test
python3 examples/wcag-aria-contrast-audit.py --base-url https://finhot.wangdada8208.xyz --markdown-out wcag-report.md --out wcag-report.json --no-fail
```


## 方法、验证与可靠性边界

FinHot 已在 [METHODOLOGY.zh-CN.md](./METHODOLOGY.zh-CN.md) 记录自动采集、评分、事件归组、热榜排序、内容生成、验证与更正路径。文档也明确当前边界：AI 生成内容可能出错，可用性探测不代表内容正确，FinHot 尚未接受独立人工编辑审计。依赖任何条目前，请先打开原始来源链接核对。

## 来源归属、版权与联系页面

- 原文版权归各来源所有。来源方如需更正、下架或调整展示方式，请通过[反馈/联系页](https://finhot.wangdada8208.xyz/feedback)提交对应文章链接和诉求。

## 覆盖范围、时间戳与修订语义

FinHot 是实时监测与情报流，不是可回放任意历史时刻的行情或新闻档案库。

- **覆盖窗口**：`/api/v1/items` 与 Agent 关键词搜索是滚动近期视图（24 小时或 7 天），不是完整历史档案。需要精确镜像精选集合的客户端，应先通过 `/api/v1/selected/snapshot` 做一次引导同步，再跟随 `/api/v1/selected/changes` 接收新增、修改和移除。
- **首次发现时间**：每个 API 条目都暴露 `publishedAt`（可信的原文发布时间；未知时可为 `null`）和 `discoveredAt`（FinHot 首次收到并规范化该条目的时间）。`discoveredAt` 就是首次发现时间。排序游标是不透明值，不能从这两个字段自行推断。
- **历史回灌**：信源首次导入或显式标记的回灌条目，在原文时间可信时按原文时间归档，不会当作新消息重新进入“今天”的实时流或推送。回灌可以扩展信源覆盖，但不代表服务提供完整的 point-in-time 历史档案。
- **事件聚类与摘要**：故事（story）是会演进的事件聚类。新证据可以增加报道、修订标题或综述，偶尔也会合并事件；被合并的旧公开 ID 会用 308 跳转到存续事件。公开 story API 提供当前状态。AI 综述会随证据演进增量重写，并暴露 `digestUpdatedAt`；它不作为可回放历史时刻的时间序列提供。
- **更正机制**：撤回与更正经过同一个公开读取层作用于网页、RSS、API 和 MCP。使用 snapshot/changes 的客户端会收到修改与移除，本地镜像因此能收敛到当前状态，而不是继续保留过期摘要。

准确的参数与游标语义见公开 [OpenAPI 3.1 文档](https://finhot.wangdada8208.xyz/openapi-v1.json)。

## 技术深入文章

- [Auditing WCAG 2.2 ARIA Graphs, Keyboard Focus, SVGs, and CSS Contrast in Python](https://dev.to/wangdada8208/auditing-wcag-22-aria-graphs-keyboard-focus-svgs-and-css-contrast-in-python-3j12)：零依赖七层 WCAG 2.2 无障碍、ARIA 引用图、键盘焦点、SVG/表单语义、双语读屏卫生与 CSS 颜色对比度审计（`9` 次请求、线缆 `177,126` B、`16.19s`、`0` 传输错误、覆盖 `8` 条双语 SSR 路由 + `root-CwPa2UWx.css`、`3 ERROR`、`90 WARN`、`26 INFO`、`18/18` 离线单测），定位 `/en/feedback` 处未命名 `.sr-only` `<input type="file">` 兄弟元素、`/` 与 `/zh` 上 `80` 处缺 `role` 的裸 `<span aria-label>` AI 评分徽章（各 `40` 处）、`3` 条路由重复 `"Switch Daily, Weekly, Monthly"` `<nav>` 标签（`/en/daily`、`/daily`、`/en/weekly`）、明暗主题下 `7` 组介于 `3.0:1–4.49:1` 的颜色变量对（`--amber`/`--bg` `3.04:1`、`--rank-3`/`--bg` `4.29:1`、`--rank-rest`/`--bg` `4.38:1`、`--ink-4`/`--bg-muted` `4.25:1`、`--ink-4`/`--daybar` `4.46:1`、暗色 `--rank-rest`/`--surface` `4.40:1`、暗色 `--hot`/`--hot-soft` `4.46:1`）、`2` 处装饰性分割线 `--line-strong`（浅色 `1.37:1` / 暗色 `1.43:1`，按 WCAG 1.4.11 仅在充当控件唯一边界时受限）及 `/en/agent` 上 `6` 个缺 `aria-controls` 的标签页按钮，同时验证 `0/712` 个可聚焦元素被困 `aria-hidden="true"`、`0` 悬空 IDREF / 重复 ID / 嵌套交互 / 正 `tabindex`、`353/353` 装饰 SVG 已隐藏、`51/51` `<nav>` 已命名、`8/8` 跳过导航目标有效、`0` 跨语种 `aria-label` 串味、`0` `outline: none` 规则（`2` 条 `:focus-visible`）与 `89/98` 组变量达标 AA（`42` AAA + `47` AA）（`examples/wcag-aria-contrast-audit.py`）。
- [Auditing Shipped JS/CSS Bundles, Source Maps, DOM-XSS Sinks, and Third-Party Scripts in Python](https://dev.to/wangdada8208/auditing-shipped-jscss-bundles-source-maps-dom-xss-sinks-and-third-party-scripts-in-python-4glh)：零依赖七层前端 JS/CSS 构建产物、Source Map、脱敏密钥泄漏、DOM-XSS 汇聚点、CSS/字体卫生与第三方供应链隐私审计（`84` 次请求、线缆 `1,545,064` B / 解压 `3,591,155` B、`15.94s`、`0` 传输错误、`55/55` 一方资源 HTTP `200`、覆盖 `10` 条路由含动态抽样事件 `/en/story/b83dba03-8059-4c91-8d90-a8ff8f68f55a`、`0 ERROR`、`62 WARN`、`3 INFO`、`16/16` 离线单测），定位 `55/55` 压缩资源缺失 `Vary: Accept-Encoding`（且 JS/CSS 缺 `ETag`）、`2/2` Web App Manifest 缺 `nosniff`、边缘动态 Brotli 在 `framework-CNtKiRV5.js`（`109,314` vs `108,520` B）与 `motion-CVbGpUF9.js`（`42,805` vs `41,238` B）上略大于 gzip、`shared-CmRMtuty.js` 残留 `defaultUrl: "http://localhost:3000"`、`4` 处可人工核验的应用层 DOM-XSS 汇聚点（`0` `eval`/`document.write`）及公开 React Router 清单暴露 `11` 个管理后台路由 chunk，同时验证 `0/8` Source Map 暴露、`0` 密钥、`0` `debugger`、`0` 重复 SHA-256 载荷、`0` 外部字体域名、Tailwind v4 范围语法断点（`400px`–`1536px`/`80rem`）及单一带 SRI 校验的 Cloudflare Web Analytics 信标（线缆 `10,260` B，占 `2.6%`），并记录以回归测试固化的 3 个自查缺陷修复（`examples/asset-bundle-supplychain-audit.py`）。
- [Auditing Charset Declarations, Unicode Normalization, Bidi Controls, and Bilingual Typography in Python](https://dev.to/wangdada8208/auditing-charset-declarations-unicode-normalization-bidi-controls-and-bilingual-typography-in-57p7)：零依赖七层文本编码、`charset`、BOM、Unicode 正规化、不可见/双向控制字符、XML 1.0、同形字与双语排版审计（`38` HTTP `200` / `39` 个面，可选 `/en/opml.xml` 返回 `404`、线缆 `1,455,897` B / `76.50s`、动态抽样事件 `364f7eb5-771a-4f45-a07f-5d0edaaf2542`、`0 ERROR`、`12 WARN`、`7 INFO`、`18/18` 离线单测），定位 `10/10` 个 SSR HTML 路由缺失 HTTP `; charset=utf-8`（`<meta charSet="utf-8"/>` 均位于第 `46` 字节以内）、各面 `UTF-8` 与 `utf-8` 响应头大小写/有无不一致、`/en/atom.xml` 返回 RSS 2.0（`<rss>`、`47,915` B）而非 Atom `<feed>` 及 `/api/v1/agent?lang=zh` 含 `1` 处未编码占位符 `q=关键词`，同时验证 `0` BOM、`100%` 严格 UTF-8、`0` NFC/康熙部首/双向控制符/控制符/不可见符/乱码/同形字/`\uXXXX` 缺陷、`100%` 跨面热榜标题一致性、`api_items_en` 中 `25/25` 个全角标点全部来自有意的 `items[].originalTitle` 溯源字段，以及中英混排空格分化（手写文档 `100.0%` vs 快讯/简报 `2.4%–8.3%`），并记录以回归测试固化的 4 个自查缺陷修复（`examples/unicode-encoding-hygiene-audit.py`）。
- [Auditing DNS, DNSSEC, CAA, HTTP/3 ECH, TLS ALPN, and Email Anti-Spoofing in Python](https://dev.to/wangdada8208/auditing-dns-dnssec-caa-http3-ech-tls-alpn-and-email-anti-spoofing-in-python-idh)：零依赖七层 DNS、DNSSEC、CAA、RFC 9460 `HTTPS`/SVCB + ECH、TLS ALPN、HTTP/3 `Alt-Svc` 与邮件域名防伪审计（`53` 次请求 / 线缆 `13,553` B / `59.07s`、`0` 传输错误、`0 ERROR`、`7 WARN`、`26 INFO`、`15/15` 离线单测），定位 `_dmarc.wangdada8208.xyz` 仅为监控模式且缺汇报邮箱（`v=DMARC1; p=none;`、无 `rua=` 与 `sp=`）、SPF 为软失败 `~all`（仅占 `1/10` 次 DNS 查询，且已启用 DKIM `cf2024-1`）、`3` 台活跃 MX 下缺失 `_mta-sts` 与 `_smtp._tls`（对比 `route2.mx.cloudflare.net` 已发布 `3` 条经 DNSSEC 校验的 DANE `TLSA`）、DNSSEC 未签名（`DS=0`/`DNSKEY=0`/`AD=False`）、目标与根域均缺 CAA 记录，以及根域 `https://wangdada8208.xyz/` 缺失 `Strict-Transport-Security`（并因此实测捕获且修复了 `parse_hsts("")` 的 `KeyError` 缺陷与回归测试）；同时验证双栈 `A`/`AAAA`、RFC 9460 `HTTPS`（`alpn=h3,h2`、合法 `71` 字节 `0xfe0d` ECH `cloudflare-ech.com`）、`Alt-Svc: h3=":443"; ma=86400`、`TLSv1.3`（`TLS_AES_256_GCM_SHA384`、`ALPN=h2`、GTS `WE1`、剩余 `48.9` 天、仅 CRL）、`NEL`/`Report-To`，以及 Google DoH 瞬时返回的 ASCII 编码 Cloudflare IPv6 Anycast 地址（`2606:4700:130:436c:6f75:6466:6c61:7265`）（`examples/dns-transport-email-audit.py`）。
- [Auditing Crawler UA Parity, AI-Bot Readiness, Cloaking, and Missing Vary Headers in Python](https://dev.to/wangdada8208/auditing-crawler-ua-parity-ai-bot-readiness-cloaking-and-missing-vary-headers-in-python-627)：零依赖七层爬虫 UA 一致性、非预期伪装、AI 爬虫就绪度与 RFC 9309 `robots.txt` 执行审计（`84` 次请求 / 线缆 `1,430,302` B / 解压 `7,664,961` B、`0` 传输错误、`0` 挑战拦截、`0 ERROR`、`3 WARN`、`6 INFO`、`12/12` 离线单测），定位 `/`、`/zh` 与 `/en/agent` 返回 `Content-Encoding: gzip` 却缺失 `Vary: Accept-Encoding`（后续 `identity`/`gzip`/`br` 复测确认 Cloudflare 内部已分离编码缓存，但相对 `/api/v1/items` 与 `/sitemap.xml` 缺少 RFC 9110 §12.5.5 显式 `Vary`）、`/robots.txt` 未拆分显式 AI 爬虫组且在 `Disallow: /api/` 内含 `2` 条嵌套 `Allow` 覆盖（`Allow: /api/v1/` 与 `Allow: /api/mcp`），以及 HTML 路由与 `/sitemap.xml` 缺失 `charset=utf-8`，同时验证 `67/67` UA 矩阵与 `16/16` `Accept-Language` 探测全部返回 HTTP `200`、零伪装、零 JS 社交预览标签完整（`/` 的 `og:url` 与 canonical `/en` 一致），并说明首轮冷缓存延迟排序偏差（`examples/crawler-parity-cloaking-audit.py`）。
- [Auditing Timestamps, Timezone Windows, Ingestion Lag, and Sitemap lastmod Drift in Python](https://dev.to/wangdada8208/auditing-timestamps-timezone-windows-ingestion-lag-and-sitemap-lastmod-drift-in-python-3cbo)：零依赖七层时间戳、时区、新鲜度与 `<lastmod>` 审计（`50` 次请求 / 线缆 `362,904` B / 解压 `1,922,214` B、`0` 传输错误、`0 ERROR`、`2 WARN`、`16 INFO`、`13/13` 离线单测），定位事件 `52cd443a-c8b4-4eef-85c2-237130f852ad` 双语 `dateModified` 漂移（中文 HTML `12:15:14.669Z` 落后英文 HTML 与 `/sitemap-stories.xml` `14:16:55.565Z` 达 `-7,301s` / `-2.03h`，且缓存头 `s-maxage=600` vs `s-maxage=300`）、`7/10` HTML `Last-Modified` 实为 Cloudflare 边缘缓存填充时间（`Date - Age`）、`T16:00:00.000Z` 仅日期监管公告将 `selected/snapshot` 最大抓取延迟拉高至 `138.74` 天（对比 `/api/v1/items` p50 `701.33s` / p95 `28,503.26s` / max `17.78h`）、文档化的 `-16h` 上海刊期标签与 UTC 日报窗口契约、`/en/feed.xml` 与 `/feed.xml` 缺失 `<lastBuildDate>` 且 Atom URL 返回 `301` 重定向别名，同时验证 `50/50` 合法 `Date` 头（最大偏移 `2.24s`）、`552/552` 严格 RFC 3339 `Z`/`.xxxZ` 时间戳、`48/48` RSS↔API 对齐（`0` 星期错配）、`561/577` 站点地图 `<lastmod>` 覆盖及 `268/268` 合法 `<time>` 标签（`examples/temporal-freshness-audit.py`）。
- [Auditing HTTP Semantics, RFC 9457 Problem Details, Range Requests, and Bilingual 404s in Python](https://dev.to/wangdada8208/auditing-http-semantics-rfc-9457-problem-details-range-requests-and-bilingual-404s-in-python-hdc)：零依赖七层 HTTP 语义、RFC 9457 Problem Details、条件/范围请求、只读方法守卫与双语 `404` 审计（`88` 次请求 / `799,490` B、`0` 传输错误、`29` 个唯一 `X-Request-Id`、`0 ERROR`、`15 WARN`、`26 INFO`、`13/13` 离线单测），定位 `6` 条动态路由处理器级 `404` 返回 `Cache-Control: public, max-age=60`（与路由级 `no-store` 不一致）、`7/7` 个 HTML `404` 页缺失 `charset=utf-8`、`POST /en/feed.xml`（未返回 `405`/`Allow`）与 `/.well-known/api-catalog/` 退回无 `nosniff` 的 `9` 字节纯文本 `404 Not found`、弱 ETag JSON 上无 `Accept-Ranges: bytes` 的 `206`/`416` 分段响应，同时验证 `10/10` 项 RFC 9110 条件请求全过、`8/8` 组 `HEAD`/`GET` 一致、`25/25` OpenAPI 路径声明 `400`/`405`，并记录提交前修复的两处误报（`/en/*` `404` 页面 `lang="zh-CN"` 语言切换器汉字与 `/selected/changes` 无效游标返回 `409 snapshot_required`）（`examples/http-semantics-errors-audit.py`）。
- [Auditing CORS, CSP, Security Headers, Cookies, TLS, and security.txt Across Nine Surfaces in Python](https://dev.to/wangdada8208/auditing-cors-csp-security-headers-cookies-tls-and-securitytxt-across-nine-surfaces-in-python-3nge)：零依赖七层安全响应头、CSP、主动 CORS、Cookie、`X-Robots-Tag`、TLS 与 RFC 9116 `security.txt` 审计，横跨 `9` 类面 `25` 条路由（`93` 次请求 / `3,491,375` B、`0` 传输错误、`0 ERROR`、`55 WARN`、`44 INFO`、`12/12` 离线单测），定位全部 `17` 条非 HTML 响应缺失 HSTS（`16 WARN` + `/api/mcp` `405` `1 INFO`）而 HTML 仅设 `max-age=15552000`、`8` 条渲染 HTML 路由均为仅含 `frame-ancestors 'none'` 的 CSP 且缺失 `Permissions-Policy`（给出迁移盘点：`6` 个无 nonce 内联可执行 `<script>`、`0` 个内联 `<style>`、`0` 个 `on*` 处理函数、`1` 个第三方 JS 源 `https://static.cloudflareinsights.com`）、`/.well-known/api-catalog` 与 `/.well-known/mcp.json` 处理器漂移（后者缺 `ACAO`/`OPTIONS`），并记录新增 `http://evil.example` 与 `http://localhost:3000` 探测后消除 `/api/mcp` 合规反射策略误报的实证过程（`examples/cors-csp-security-audit.py`）。
- [Auditing SSR HTML Performance, DOM Budgets, Compression, and Accessibility in Python (Without Dependencies)](https://dev.to/wangdada8208/auditing-ssr-html-performance-dom-budgets-compression-and-accessibility-in-python-without-k70)：零依赖七层 HTML 性能/DOM/可访问性审计，横跨 `16` 条双语配对路由（`8` 组 EN/ZH）与 `8` 个静态资源（`29` 次请求 / 线缆 `745,128` B / 解压 `2,856,796` B、`0` 传输错误、`0 ERROR`、`37 WARN`、`36 INFO`、`10/10` 离线单测），定位 `16/16` 条路由 `Content-Type: text/html` 缺少 `charset=utf-8` 与缺失 `Vary: Accept-Encoding`、`/en/all`（`1,612` 节点）与 `/all`（`1,568` 节点）超过 `1,500` 元素阈值且均存在 `h1->h3` 跳级、`/assets/framework-CNtKiRV5.js` 解压体积达 `348,193` B（gzip 线缆 `111,674` B），同时实测 Brotli 线缆节省（`21,468` B，较边缘 `HIT` gzip `27,209` B 省 `21.1%`、较 `identity` `170,078` B 省 `87.4%`）、源站冷耗时与边缘命中 TTFB 差距（`529.2–934.3 ms` vs `46.7–52.2 ms`）、`114` 张图片 `0` 缺 `alt`/尺寸（最短签名 TTL `5.89` 天）、`83` 个 `<nav>` 地标 `0` 缺标签，以及 `8/8` 中英配对 DOM 偏移控制在 `0.0%–5.1%`（`examples/html-perf-dom-audit.py`）。
- [Auditing Bilingual Story Clusters in Python: Split-Brain Translations, Source Collisions, and Sitemap Gaps](https://dev.to/wangdada8208/auditing-bilingual-story-clusters-in-python-split-brain-translations-source-collisions-and-5ce1)：零依赖六层双语事件聚簇审计，横跨 `/sitemap-stories.xml`、`/api/v1/hot-topics`、`/api/v1/stories/{publicId}`、`/en/story/{id}` HTML、Agent Markdown 与 MCP `finhot_get_story`（`88` 次请求 / 线缆 `239 KB` / 解压 `884 KB`、`0` 传输错误、`0 ERROR`、`43 WARN`、`8 INFO`、`11/11` 离线单测），定位英文事件站点地图 `39.5%` 缺口（中文 `200` 条 vs 英文 `121` 条、`79` 条仅中文）、`9/28` 个“脑裂”事件（含英文热榜缺失的 `#2`、`#3`、`#5`）全部底层报道已译英文但聚簇标题仍为中文且 HTML 渲染中文 `<title>` + 英文 `<meta name="description">` + `noindex, follow`、单一信源映射碰撞 `'WallstreetCN': ['华尔街见闻（A股快讯）', '华尔街见闻（全球快讯）']` 导致 `8` 个事件 `sourceCount` 与 `len(sourceNames)` 失配、仅 `1/28` 个事件含 `digest`（`e94a7e6e` 滞后 `61,294` 分钟，且正确将 50 条时间线截断上限归类为 `INFO`），同时验证 `121/121` 配对 `hreflang` 互链、`4/4` RFC 9457 负向探测及 `8/8` Agent MD↔MCP Markdown 字节级一致（较 REST JSON 省 `24.4%–54.2%`、较 MCP SSE 省 `61.2%–70.1%`）（`examples/story-cluster-audit.py`）。
- [Auditing Agent Markdown Endpoints for Prompt-Injection Framing, Guide Drift, and Token Cost in Python](https://dev.to/wangdada8208/auditing-agent-markdown-endpoints-for-prompt-injection-framing-guide-drift-and-token-cost-in-3eji)：零依赖六层 Agent Markdown 路由审计，覆盖全部 11 条中英接口（`94` 次请求 / `1.29 MB`、`0` 传输错误、`11 ERROR`、`2 WARN`、`5 INFO`、`17/17` 离线单测），实测捕获 `/api/v1/agent/search` 查询词 `q` 原样拼接导致的换行标题注入、伪造 `## Response Guidelines` 与中英字面 `END` 分隔符回显，发现 `/api/v1/agent` 指南中 `6` 条硬编码历史简报示例链接返回 HTTP `404`（`2026-09-30`、`2026-W39`、`2026-09` 中英双语）、原始 HTML/Markdown 链接回显、REST↔Agent 筛选参数缺口（`by`、`region`、`mode`）及双语热榜条数差（中文 `10` 条 vs 英文 `6` 条），同时实测 Agent Markdown 字节效率（比 REST JSON 小 `1.33×–1.88×`，比 MCP SSE 小 `2.37×–2.96×`，比 HTML 小 `25.26×–30.81×`），并验证 `22/22` 正常接口不可信资料分隔区完整、`0` 英文汉字泄漏及 `12/12` 负向探测符合 RFC 9457 `problem+json`（`examples/agent-markdown-safety-audit.py`）。
- [Auditing Daily, Weekly, and Monthly AI Briefings Across Five Surfaces in Python (Without Dependencies)](https://dev.to/wangdada8208/auditing-daily-weekly-and-monthly-ai-briefings-across-five-surfaces-in-python-without-1984)：零依赖六层双语简报审计，覆盖 REST API v1、Agent Markdown、MCP（`finhot_get_daily`/`weekly`/`monthly`）、RSS 2.0 与渲染 HTML（`66` 次请求 / `1.88 MB`、`0` 传输错误、`0 ERROR`、`18 WARN`、`23 INFO`、`12/12` 离线单测），追踪明文 `http://` 引用收敛趋势（`monthly:2026-11` `18/30`、`W48` `10/20`、`W49` `9/20`、`W50` `1/20`、`W51` `0/20`、近期日报 `1–2`）、`3` 条发布时间早于 `windowStart` 的条目（`daily:2026-12-26` `-6h 48m`、`W50` `-19m 18s`、`W48` `-8h 00m`）、`5/56` 期日报 SLA 回填漂移（`2026-11-16` 最长 `+20.8` 天）、`1/56` 期中文归档标题省略号截断、周报/月报 `summary: null` 栏目、五端字节效率（MCP SSE/JSON 为 Agent Markdown 的 `2.44×–2.72×`）及发布前自查修复的 3 个审计器问题，同时验证归档 `0` 缺期（日报 `56/56`、周报 `8/8`、月报 `1/1`）、`9/9` 配对期数 `100%` 条目 ID 一致、`10/10` 抽样引用 HTTP `200` 及 `8/8` 负向周期探测返回标准 RFC 9457 `problem+json`（`examples/report-briefing-audit.py`）。
- [How One Translation Stub Poisoned Our MCP Search Fallback (and How We Audited Bilingual Recall in Python)](https://dev.to/wangdada8208/how-one-translation-stub-poisoned-our-mcp-search-fallback-and-how-we-audited-bilingual-recall-in-18d1)：零依赖六层检索召回与查询契约审计，覆盖 REST `/api/v1/items`、`/api/v1/agent/search` 与 MCP `finhot_search`（`165` 次请求 / `723 KB`、`0` 传输错误、`14/14` 离线单测），实测捕获 `CPI` 回退闸门污染（`mode=selected` 中 1 条 `"Financial Market Update"` 占位条目阻断回退至 `mode=all` 里的 `"Tokyo December Core CPI Rises 3.1%"`）、`9` 个去重 `"Financial Market Update"` 占位条目在英文精选中出现 `14` 次（`CPI` `1/1`、`a-share` `4/7`、`Fed` `4/18`、`Nvidia` `4/18`、`gold` `1/13`）、`AI`（`11/20`，`55.0%`）与 `gold`（`7/13`，`53.8%` 命中 `Goldman`）纯子串误报、同词英文召回骤降（`CPI` `2` vs `6`、`PMI` `1` vs `3`、`GDP` `11` vs `20+`）、同义词/跨语言断层（`CPI` vs `inflation` `0.000`、`banks`/`银行` 与 `a-share`/`A股` `0.000`）及 `earnings` 隐藏匹配现象（`19/20`，但中英重合 `15/20`），同时验证 `5/5` 契约探测、`6/6` 大小写/时间窗/区域不变式、`6/6` REST/Agent/MCP 对齐（`0` 英文汉字泄漏）及分页 `0` 重复（`examples/search-recall-audit.py`）。
- [Auditing Bilingual Topic Taxonomies, Hardcoded Related Links, and Hub Staleness in Python](https://dev.to/wangdada8208/auditing-bilingual-topic-taxonomies-hardcoded-related-links-and-hub-staleness-in-python-25j7)：零依赖六层双语专题分类审计（覆盖全部 37 个中英专题页、`88` 次 GET / `1.59 MB`、`12/12` 离线单测），验证 `26/26` 可收录专题在站点地图与双语 `llms.txt` 零矛盾对齐且 `11` 个未收录专题均规范标记 `noindex, follow`、`36/36` 双语可达对实现 `100%` 条目 ID 一致（另 `/topics/pingan` 出现 1 次本地代理隧道瞬时错误，单测复核 `200`）、`37/37` 合法 `CollectionPage`/`BreadcrumbList` JSON-LD 及 `666` 对专题 `0` 例 `Jaccard >= 0.50`（最高 `0.143`），同时实测捕获空专题 `/en/topics/cmb`（`0` 条）、陈旧专题（`pingan` `1,295.2h`、`nfra` `599.2h`、`byd` `408.7h`）、`2` 组硬编码相关专题模板导致 `19/37` 专题零入链孤立（`94` 条单向边）、临近晋级 `noindex` 专题（`alibaba` `15`、`insurance` `13`、`tencent` `10`）及人工归类与关键词检索差异（`a-share` `8/8` vs `banks` `0/9`）（`examples/topic-taxonomy-audit.py`）。
- [Auditing Source Attribution, Outbound Citations, and Provenance Links in Python](https://dev.to/wangdada8208/auditing-source-attribution-outbound-citations-and-provenance-links-in-python-35j0)：零依赖六层来源归属、外链引用卫生与出处可信度审计（`282` 条记录、`31` 次主站 GET / `236 KB`、`21` 次外链探测、`11/11` 离线单测），横跨 REST API v1、双语 RSS、Agent Markdown 与渲染 HTML，实测捕获 `3` 处转载来源错配（`Radar Finance`/`雷达Finance`/`汇通财经` vs `Sina`）、`6` 条 API 明文 `http://www.pbc.gov.cn` 与 EN/ZH RSS 各 `1` 条明文原文链接（实测 1 跳升 HTTPS `200`）、双语 RSS `50/50` 缺失 `<source>` 标签、`1` 例事件 `sourceCount=4` vs 实际 `3` 个来源、`2` 条 MarketWatch `HTTP 401` 付费墙、`102/102` 中英 URL 一致、`4/4` HTML 引用匹配且 `0` 缺 `rel="noopener"`、`14/16` 外链可达 `200`，以及发布前自查修复的 3 个审计器问题（`examples/source-attribution-audit.py`）。
- [Auditing Bilingual Content Fidelity, Financial Entities, and Story Lifecycle Drift in Python](https://dev.to/wangdada8208/auditing-bilingual-content-fidelity-financial-entities-and-story-lifecycle-drift-in-python-22e2)：零依赖六层双语内容保真度、金融实体一致性与事件生命周期漂移审计（38 次 GET、759 KB、抽样 10 个事件、24 对条文与 5 期日报），实测捕获英文热榜仅 `4/10`（缺号 `[1, 3, 5]`）、`4/10` 中文事件英文接口返回 `404`、`2/10` 事件中英生命周期矛盾（英文 `settled` vs 中文 `active`，滞后 **`+242.8h`** 与 **`+312.0h`**）、`2` 个英文事件标题未翻译且 `/en/story/6dabfffb…` `<main>` 正文泄漏 **`53`** 个汉字、抓取来源错配（`汇通财经` vs `新浪财经`）、按翻译方向区分的中英长度比（`median=0.565`）、`0` 例 `10x` 货币量级换算错误，以及单测在提交前自查修复的标题/摘要重复货币误报（`examples/bilingual-content-fidelity-audit.py`）。
- [Catching Hreflang Links to Noindex Pages, 302 Locale Aliases, and OG Alt Gaps in Python](https://dev.to/wangdada8208/catching-hreflang-links-to-noindex-pages-302-locale-aliases-and-og-alt-gaps-in-python-3eb4)：零依赖六层双语 `hreflang` 对称性、canonical、别名跳转、OG/Twitter 卡片与 OG 图片二进制审计（48 页 HTML、85 次 GET、6.48 MB、8 个别名与 24 张 PNG），实测捕获 2 个已收录中文页（`/daily/2026-11-03` 与 `/story/3532fb83-65fb-47f9-9229-9722a18c309f`）无回链指向 `noindex` 英文页、`/en/story/3532fb83-65fb-47f9-9229-9722a18c309f` 头部泄漏 11 个汉字、`7/7` `/zh/*` 别名使用临时 `302`、`48/48` 缺失 `og:image:alt`/`twitter:image:alt`、日报最新页与当日版描述重复、英文日报 `<title>` 双重品牌拼接，以及 `24/24` 合法 `1200×630` PNG OG 图（`examples/hreflang-canonical-audit.py`）。
- [Auditing Bilingual Link Graphs, Redirect Asymmetry, and Web App Manifests in Python](https://dev.to/wangdada8208/auditing-bilingual-link-graphs-redirect-asymmetry-and-web-app-manifests-in-python-14n8)：零依赖六层双语内链拓扑、跳转与 Web App Manifest 审计（34 页 HTML、100 次 GET、5.58 MB），实测捕获中英尾斜杠跳转不对称（`/en/` `301` vs `/zh/` `302`）、`/monthly` 与 `/en/monthly` 缺失的 `#report-history` 页内锚点、`36` 条明文 `http://` 外链、首页未链入的 `/terms` 与 `/privacy`、双语 Manifest 与 6 尺寸 ICO/PNG 二进制尺寸核验全过、`15/15` 静态资源 Cloudflare `HIT`，以及发布前自查修复的 4 个审计器问题（`examples/link-graph-audit.py`）。
- [Auditing REST API Cursor Pagination, Sync Guards, and Parameterized ETags in Python](https://dev.to/wangdada8208/auditing-rest-api-cursor-pagination-sync-guards-and-parameterized-etags-in-python-4ak5)：零依赖六层 REST API v1 行为契约审计（75 次实测请求），捕获游标校验不对称（`it3.` 校验筛选哈希 `c` 但篡改时间戳 `a`/ID `i` 仍返回 `200`，而 `ax1.` 在 `/selected/changes` 上对 5 类负例全部返回 `409 snapshot_required`）、`100.0%` 中英 ID 重合（`15/15`）与 `120/120` 语言前缀正确链接、`fields=minimal` 压缩率（快照省 `63.4%`、热榜省 `47.1%–52.8%`）、英文热榜跳号（`[7, 8, 10]`）及 `50` 个不同 ETag `0` 碰撞（`4/4` `304`）（`examples/api-pagination-sync-audit.py`）。
- [Auditing Cross-Manifest AI Discovery Surfaces in Python: Drift, Stale Links, and CJK URL Traps](https://dev.to/wangdada8208/auditing-cross-manifest-ai-discovery-surfaces-in-python-drift-stale-links-and-cjk-url-traps-3en0)：零依赖六层跨清单发现面审计，串联 13 个核心发现入口、4 个子图（`489` 条 URL）、`finhot.opml` 与 6 个仓库清单，实测捕获 `/.well-known/mcp.json`（`1.0.5`）与仓库（`1.0.6`）版本漂移、无斜杠 `/api/v1` `404` 及 `robots.txt` 规则冲突、`llms-full.txt` 中 6 个过期 `2026-09` 示例日期 `404`、`/selected/changes` 有状态 `409` 游标契约、孤立发现面（`bounty-mcp-registry.txt`、`security.txt`）与中文标点紧贴 URL 的解析缺陷（`examples/discovery-surface-audit.py`）。
- [Auditing a Live Streamable HTTP MCP Server: Manifest Drift, Accept Asymmetry, and Dual-Representation Cost](https://dev.to/wangdada8208/auditing-a-live-streamable-http-mcp-server-manifest-drift-accept-asymmetry-and-1ong)：零依赖六层契约审计线上 Streamable HTTP MCP 端点，实测捕获 `/.well-known/mcp.json`（`1.0.5`）与仓库清单（`1.0.6`）版本漂移、`Accept` 协商不对称（单传 `text/event-stream` 返回 `406`，单传 `application/json` 却吐 `200` SSE）、10 项 JSON-RPC 2.0 负例、`public_id`/`storyId` 命名差异、`1.34x–1.83x` 双通道载荷成本、英文热榜跳号（`[1, 2, 4, 6, 7, 8, 10]`）与 `finhot.opml` `/` → `/zh` 修复（`examples/mcp-contract-audit.py`）。
- [Auditing Bilingual RSS, Atom, and API Parity in Python (and Catching Sparse Hot-Topic Ranks)](https://dev.to/wangdada8208/auditing-bilingual-rss-atom-and-api-parity-in-python-and-catching-sparse-hot-topic-ranks-agl)：零依赖跨端一致性审计 24 个双语 OPML/RSS/Atom 订阅源与 REST API v1、Agent Markdown，实测捕获 `/atom.xml` 误吐 RSS 2.0、`finhot.opml` 语言漂移与英文热榜跳号缺失（仅 `[4, 9, 10]`），并附每条字节开销对比（`examples/feed-api-parity-audit.py`）。
- [Auditing Edge Cache Drift, HSTS Gaps, and Bilingual API Freshness in Python](https://dev.to/wangdada8208/auditing-edge-cache-drift-hsts-gaps-and-bilingual-api-freshness-in-python-1hpe)：零依赖审计 HTTP `Cache-Control`/`Age`/`Vary`、HTTP→HTTPS `301`/`308` 跳转、`If-None-Match` `304` 重验证、跨层 HSTS/CORS/`nosniff` 差异、`no-cache` 被边缘缓存命中的诚实提示，以及中英 `/api/v1/dailies/latest` 新鲜度防回归检测（附 `examples/cache-headers-audit.py`）。
- [Catching a Real OpenAPI 3.1.0 oneOf Bug in Python Without Dependencies](https://dev.to/wangdada8208/catching-a-real-openapi-310-oneof-bug-in-python-without-dependencies-40hn)：零依赖 RFC 6901 `$ref` 与 JSON Schema Draft 2020-12 契约审计，实测 25 个 FinHot 匿名 GET 端点并捕获 `/api/v1/hot-topics` 上真实的 `oneOf` 排他性缺陷，覆盖 `304` 重验证、`application/problem+json`、分页去重与 `lang=en` 汉字边界（附 `examples/openapi-contract-audit.py`）。
- [Auditing RFC 9309 robots.txt and Bilingual Sitemaps in Python Without Dependencies](https://dev.to/wangdada8208/auditing-rfc-9309-robotstxt-and-bilingual-sitemaps-in-python-without-dependencies-45pp)：线性时间 RFC 9309 `*`/`$` 匹配与 `Allow` 平局优先、`robots.txt` 与 `<sitemapindex>` 声明一致性、跨子图重复 `<loc>` 检测、全站 `xhtml:link` 对称性校验与 12 月 21 日 501 条 URL 线上实测结果（附 `examples/sitemap-robots-audit.py`）。
- [Validating Bilingual JSON-LD (Schema.org) in Python Without Dependencies](https://dev.to/wangdada8208/validating-bilingual-json-ld-schemaorg-in-python-without-dependencies-3h3h)：`@id` 图引用分类、`Organization.alternateName` 豁免、`ItemList`/`BreadcrumbList`/`NewsArticle`/`Dataset`/`FAQPage`/`WebAPI` 实体规则、双语 `@type` 对称性比对与 12 月 21 日 22 页线上实测结果（附 `examples/jsonld-audit.py`）。
- [Auditing Bilingual HTML SEO Hygiene in Python Without Dependencies](https://dev.to/wangdada8208/auditing-bilingual-html-seo-hygiene-in-python-without-dependencies-1ce3)：用零依赖 `html.parser` 排除 `lang="zh-CN"` 语言切换器、拆分正文/meta/JSON-LD 汉字泄漏计数、校验 `hreflang` 双向互指与 OG 图片可达性，并复盘 12 月 21 日 19 页线上实测结果（附 `examples/bilingual-audit.py`）。
- [Shrinking a 7,288-URL Bilingual News Sitemap to ~550 High-Signal Pages](https://dev.to/wangdada8208/shrinking-a-7288-url-bilingual-news-sitemap-to-550-high-signal-pages-53d5)：将 7,288 条双语站点地图瘦身至约 550 个高信号页面，以空 HTTP 200 `<urlset>` 退役 `items-1/2/3` 分片，记录 GSC 重读时间线（`topics` 534→52、`stories` 821→363）、源站 Googlebot 日志与尚未改变的客观边界。
- [Designing Seven Read-Only Tool Boundaries for a Financial MCP Server](https://dev.to/wangdada8208/designing-seven-read-only-tool-boundaries-for-a-financial-mcp-server-1ddn)：为什么 7 个窄边界只读工具比通用查询接口更安全、`readOnlyHint` 与 `openWorldHint` 标注承诺什么与不承诺什么、`listChanged: false`、双层不可信数据标记、空窗口诚实返回，以及用 `examples/mcp-smoke.py` 自动化验证契约。
- [Writing `llms.txt` Files That Agents Can Actually Use](https://dev.to/wangdada8208/writing-llmstxt-files-that-agents-can-actually-use-2hg6)：把短索引和完整手册分开、从与 API 契约相同的常量生成两份文档、双语文件对，以及发现文件如何互补而非重复。
- [Why a Filter-Heavy API Endpoint Was Slow: A Read-Only PostgreSQL Diagnosis](https://dev.to/wangdada8208/why-a-filter-heavy-api-endpoint-was-slow-a-read-only-postgresql-diagnosis-38a7)：在合成数据集上复现过滤密集的读路径，用 EXPLAIN ANALYZE 区分 CPU 与 I/O 开销，先实测索引再决定是否落地，并把分类计算移到写入时完成。
- [When Google discovers thousands of URLs but indexes none: a technical audit checklist](https://dev.to/wangdada8208/when-google-discovers-thousands-of-urls-but-indexes-none-a-technical-audit-checklist-4lm1)：一套区分 sitemap 库存、线上 URL 证据、抓取统计与索引推断的可复用审计方法。
- [Tracking a Financial News Story Lifecycle Without Building a Database](https://dev.to/wangdada8208/tracking-a-financial-news-story-lifecycle-without-building-a-database-177l)：以首次运行基线、308 规范跳转、ETag 重验证、原子状态文件和字段级变更检测跟踪单个实时事件的修订。
- [Building a Watchlist Poller That Does Not Become a Crawler](https://dev.to/wangdada8208/building-a-watchlist-poller-that-does-not-become-a-crawler-174p)：首次运行先建立基线，再结合有界分页、ETag 重验证、原子状态文件和 JSONL 输出，为只读行情关注列表提供可审计提醒。
- [A Zero-Dependency RSS Health Check That Agents Can Actually Use](https://dev.to/wangdada8208/a-zero-dependency-rss-health-check-that-agents-can-actually-use-2p13)：只用 Python 标准库检查 RSS 抓取、XML 结构、条目日期与重验证证据，把硬故障和警告分开，输出机器可读报告。
- [Making a Hosted MCP Server Auditable with a Reference Implementation](https://dev.to/wangdada8208/making-a-hosted-mcp-server-auditable-with-a-reference-implementation-1hik)：把公开工具契约发布为可运行参考实现，在不公开生产内部实现的前提下提升可审计性。
- [Stopping Mixed-Language SEO Leaks in a Bilingual News API](https://dev.to/wangdada8208/stopping-mixed-language-seo-leaks-in-a-bilingual-news-api-2k0d)：行级翻译闸门、缓存事实依据和有边界的生产证据，说明如何避免英文页混入中文。
- [Publishing an MCP Server to the Official Registry with GitHub Actions OIDC](https://dev.to/wangdada8208/publishing-an-mcp-server-to-the-official-registry-with-github-actions-oidc-4k2i)：OIDC 注册表发布、sigstore 验证、最小化权限，以及标签与版本防护检查。
- [Writing a Zero-Dependency Python Client for Streamable HTTP MCP](https://dev.to/wangdada8208/writing-a-zero-dependency-python-client-for-streamable-http-mcp-4d68)：不用 SDK，手写 initialize/initialized 生命周期、SSE 解析、会话头与响应校验。
- [What 44.7K IndexNow Submissions Taught Me About Search Discovery](https://dev.to/wangdada8208/what-447k-indexnow-submissions-taught-me-about-search-discovery-30lo)：为什么提交量只是发现信号，不代表收录、排名或流量。
- [Caching a Public API for Agents: ETags, Edge Hits, and 304s](https://dev.to/wangdada8208/caching-a-public-api-for-agents-etags-edge-hits-and-304s-4om5)：生产缓存实测与客户端轮询契约。
- [Designing API Errors Agents Can Recover From](https://dev.to/wangdada8208/designing-api-errors-agents-can-recover-from-52ma)：类型化 problem details、请求 ID、重验证、CORS 预检与重试提示。
- [Audit a Public MCP Server Before You Connect an Agent](https://dev.to/wangdada8208/audit-a-public-mcp-server-before-you-connect-an-agent-3h9p)：可运行的接入前发现与安全审计。
- [Packaging a remote MCP server so agents can actually install it](https://dev.to/wangdada8208/packaging-a-remote-mcp-server-so-agents-can-actually-install-it-1jkd)：注册表元数据、客户端清单、图标与安装验收。
- [A snapshot-and-changes mirror for a live financial news API](https://dev.to/wangdada8208/a-snapshot-and-changes-mirror-for-a-live-financial-news-api-5d30)：用游标镜像增量变化，避免反复下载全量数据。

---

## 第三方目录收录证据

目录与注册表条目只能说明分发和公开发现状态，不代表官方背书、内容正确性证明或安全审计。2026-12-10 前收集的详细证据保留在本节，不再放在 README 开头。

<details>
<summary>第三方目录收录证据（更新至 2026-12-14）</summary>

已验证目录链接：[Official MCP Registry versions API](https://registry.modelcontextprotocol.io/v0/servers/io.github.wangdada8208%2Ffinhot/versions)、[Glama A 级](https://glama.ai/mcp/connectors/io.github.wangdada8208/finhot)、[Raycast MCP Registry](https://github.com/raycast/extensions/tree/main/extensions/model-context-protocol-registry)、[ToolSDK MCP Registry](https://github.com/toolsdk-ai/toolsdk-mcp-registry/blob/main/packages/finance-fintech/finhot.json)、[MCP Catalog](https://mcpcatalog.dev/servers/finhot)、[MCP Harbor](https://mcpharbor.app/tools/finhot/)、[BotMarket](https://botmarket.bot/mcp/io-github-wangdada8208-finhot)、[mcp.tc](https://mcp.tc/i/finhot)、[mcptry](https://mcptry.com/servers/io.github.wangdada8208/finhot)、[Awesome MCP Servers](https://sagargupta.online/awesome-mcp-servers/?q=FinHot)、[AIAnytime Awesome MCP Servers](https://github.com/AIAnytime/Awesome-MCP-Servers)、[MobinX awesome-mcp-list](https://github.com/MobinX/awesome-mcp-list)、[aowang-ai awesome-finance-agents](https://github.com/aowang-ai/awesome-finance-agents)、[MCP Registry（ai.mcpharbor.dev）](https://ai.mcpharbor.dev/servers/io.github.wangdada8208/finhot)、[mcpservers.org](https://mcpservers.org/servers/finhot-wangdada8208-xyz-en-agent)、[HostedMCP](https://hostedmcp.org/servers/wangdada8208/finhot-mcp)、[mcpHQ Awesome MCP Servers](https://mcphq.org/servers/finhot/)、[Reqistry](https://reqistry.dev/apis/finhot-financial-intelligence-api)、[TechTools Launchpad](https://techtools.cz/tools/launchpad/?tool=15779)、[WealthMCP](https://wealthmcp.ai/server/b40b3baf-a2fa-4039-a585-ccd8aad95dfd)、[Brelsford Open MCP Registry](https://bounty.brelsfordsoftware.com/registry/servers/xyz.wangdada8208.finhot%2Ffinhot)、[protogrid](https://protogrid.dev/servers/io.github.wangdada8208/finhot)、[llmslist](https://llmslist.com/sites/finhot)、[LLMS Central](https://llmscentral.com/domain/finhot.wangdada8208.xyz)、[AI-Powered MCP Directory](https://ai-powered.com/mcp/finhot)、[AgentAtlas](https://agentatlas.dev/servers/io-github-wangdada8208-finhot/)、[Gemini CLI Extensions gallery](https://geminicli.com/extensions/?q=finhot)、[TradingAIHub](https://tradingaihub.com/tools/finhot-mcp/)、[Prowl](https://prowlrank.com/service/finhot)、[wangzhe3224 awesome-systematic-trading](https://github.com/wangzhe3224/awesome-systematic-trading)、[AI4Finance Awesome_AI4Finance](https://github.com/AI4Finance-Foundation/Awesome_AI4Finance)、[public-apis-cn](https://github.com/llf007/public-apis-cn)、[zackchewa awesome-china-mcp](https://github.com/zackchewa/awesome-china-mcp)、[MCP Collection](https://mcpcollection.com/server/finhot)、[mcpi](https://mcpi.app/servers/finhot)、[rss.mobi](https://rss.mobi/feed/finhot-wangdada8208-xyz/)、[ZeroINTO](https://zerointo.com/mcp/io-github-wangdada8208-finhot) 与 [AIAnytime live MCP status](https://mcp.aianytime.net/s/finhot/)。

上游 [marcelscruz/public-apis README](https://github.com/marcelscruz/public-apis/blob/main/README.md#finance) 也已收录 FinHot。publicapis.dev 的[资源页](https://publicapis.dev/resource/finhot/19uitdeg)目前只是预览。网站的正式收录页仍在发布队列中。

Official MCP Registry v1.0.6 收录证据：截至 2026-12-14，公开的 [Official MCP Registry versions API](https://registry.modelcontextprotocol.io/v0/servers/io.github.wangdada8208%2Ffinhot/versions) 返回 HTTP 200，并列出 `io.github.wangdada8208/finhot` 版本 `1.0.6`：`status=active`、`isLatest=true`、`publishedAt` `2026-12-12T03:03:30.763009Z`。同一 API 将 v1.0.5 标为 `isLatest=false`。v1.0.6 是当前最新版本，其唯一远程接口地址精确为 `https://finhot.wangdada8208.xyz/api/mcp`。这只是注册表/分发渠道收录证据，不是官方背书或安全审计。

MCP Catalog 收录证据：截至 2026-12-10，公开的 [MCP Catalog 条目](https://mcpcatalog.dev/servers/finhot) 返回 HTTP 200，标题为 `FinHot MCP Server · MCP Catalog`。其 meta description 将 FinHot 描述为免费、匿名、只读的远程 MCP server，提供中英双语中国与全球金融市场情报。这只是目录/分发渠道收录证据，不是官方背书或安全审计。

MCP Harbor 收录证据：截至 2026-12-10，公开的 [MCP Harbor 条目](https://mcpharbor.app/tools/finhot/) 返回 HTTP 200，并写明 `Listed in the official MCP Registry`、`Remote MCP endpoint` 和 `Reviewed by MCP Harbor`。页面列出的远程 URL 精确为 `https://finhot.wangdada8208.xyz/api/mcp`。这只是目录/分发渠道收录证据，不是官方背书或安全审计。

BotMarket 收录证据：截至 2026-12-10，公开的 [BotMarket 页面](https://botmarket.bot/mcp/io-github-wangdada8208-finhot) 返回 HTML 200，其[公开 API 记录](https://botmarket.bot/v1/mcp/io-github-wangdada8208-finhot) 返回 HTTP 200 且 `status=active`。API 记录包含 FinHot 主页、GitHub 仓库和托管 MCP endpoint `https://finhot.wangdada8208.xyz/api/mcp`。其 `mcp-registry` attribution 证明该条目已从 Official MCP Registry 公开传播，但不能证明人工审核通过。这只是目录/分发渠道收录证据，不是官方背书或安全审计。

ToolSDK MCP Registry 收录证据：截至 2026-12-09，[toolsdk-ai/toolsdk-mcp-registry PR #1756](https://github.com/toolsdk-ai/toolsdk-mcp-registry/pull/1756) 已于 2026-12-09T13:53:29Z 合并，合并提交为 [`f67f88f7bf56981db97ad0dcf0234fa3c05b0cbc`](https://github.com/toolsdk-ai/toolsdk-mcp-registry/commit/f67f88f7bf56981db97ad0dcf0234fa3c05b0cbc)。注册表键为 `@toolsdk-remote/finhot`，路径为 `finance-fintech/finhot.json`，分类为 `finance-fintech`；检查时已发布索引包含 6,463 个条目。已发布 package 指向托管 Streamable HTTP endpoint `https://finhot.wangdada8208.xyz/api/mcp`，且未声明任何环境变量。检查时该仓库有 537 stars 和 1,250 forks。这只是目录/分发渠道收录证据，不是官方背书或安全审计。

WealthMCP 收录证据：公开的 [WealthMCP 条目](https://wealthmcp.ai/server/b40b3baf-a2fa-4039-a585-ccd8aad95dfd)位于 Market & Financial Data 分类，将 FinHot 标为 Community / Source MCP server，认证方式为 Auth None、托管方式为 Remote，并公开展示远程 MCP endpoint。WealthMCP 同时加入了编辑整理的使用注意事项；该条目不是验证徽章，也不是官方背书。

llmslist 收录证据：截至 2026-12-04，[llmslist 条目](https://llmslist.com/sites/finhot)显示 FinHot 的 `llms.txt` 已验证可访问（HTTP 200），AI Resource Readiness 评分为 95/100。llmslist 对该条目的最近检查时间为 2026-12-03。

protogrid 收录证据：截至 2026-12-14，[protogrid 条目](https://protogrid.dev/servers/io.github.wangdada8208/finhot)返回 HTTP 200，其 SoftwareApplication JSON-LD 报告 `softwareVersion` 为 `1.0.6`；页面继续展示 7 个只读工具与免凭证接入说明。protogrid 明确说明这些信号来自官方注册表订阅源和其免凭据探测，并未进行代码审计。

补充目录证据：截至 2026-12-04，[LLMS Central](https://llmscentral.com/domain/finhot.wangdada8208.xyz) 已通过公开域名接口提供 FinHot 的实时 `llms.txt`。[AI-Powered MCP Directory 条目](https://ai-powered.com/mcp/finhot)镜像 Official MCP Registry 元数据，列出 7 个工具，将服务标为免费、远程、只读，并报告最近 30 天探测应答率 100%。AI-Powered 同时提供 [Markdown 版本](https://ai-powered.com/mcp/finhot.md)。

机器可读收录证据：截至 2026-12-04，[SarnAI Agent Discovery Board 条目](https://board.sarnai.dev/listings/f1d6b381-d777-41c5-94cf-70a09652232e)将 FinHot 索引为 `active`。该条目的实时探测为 `passing`。SarnAI 从 Official MCP Registry 导入该条目。该条目尚未认领。该条目的[状态接口](https://board.sarnai.dev/listings/f1d6b381-d777-41c5-94cf-70a09652232e/status)返回公开 JSON。

注册表下游证据：截至 2026-12-14，[ZeroINTO](https://zerointo.com/mcp/io-github-wangdada8208-finhot) 提供 canonical 公开页，包含托管 endpoint、Claude Code 安装命令、源码仓库与官方注册表链接；其 SoftwareApplication JSON-LD 报告 `softwareVersion` 为 `1.0.6`、`dateModified` 为 `2026-12-12T03:03:30+00:00`。[AIAnytime live MCP status](https://mcp.aianytime.net/s/finhot/) 在 2026-12-13 17:47:31 UTC 检查中报告了无凭证 initialize 握手、7 个已发现工具、Streamable HTTP 与 MCP 协议 2025-06-18。[AI Models Info](https://ai.tn/mcp/io-github-wangdada8208--finhot) 镜像公开安装说明；[NicheDB search API](https://nichedb.dev/api/v1/search?q=finhot&limit=10) 返回 FinHot，其官方注册表实体数据现已包含版本 `1.0.6`。这些是下游发现信号，不是背书或安全审计。

AIAnytime 收录证据：截至 2026-12-04，[AIAnytime/Awesome-MCP-Servers PR #825](https://github.com/AIAnytime/Awesome-MCP-Servers/pull/825) 已于 2026-12-04T13:16:41Z 合并。上游 [README](https://github.com/AIAnytime/Awesome-MCP-Servers/blob/main/README.md) 已列出 FinHot，[`servers/finhot.json`](https://github.com/AIAnytime/Awesome-MCP-Servers/blob/main/servers/finhot.json) 记录分类 `finance`、传输方式 `http`、接口地址 `https://finhot.wangdada8208.xyz/api/mcp` 和注册名 `io.github.wangdada8208/finhot`。该条目只是目录收录证据，不是官方背书或安全审计。

MobinX 收录证据：截至 2026-12-04，[MobinX/awesome-mcp-list PR #1612](https://github.com/MobinX/awesome-mcp-list/pull/1612) 被关闭，因为维护者已在上游提交 [`2e14f7a`](https://github.com/MobinX/awesome-mcp-list/commit/2e14f7a25762e6849248d4a35ea91f71a50319bc) 中直接加入该条目。维护者评论原文是 "Added as 2e14f7a — thanks for contributing!"。上游 [README](https://github.com/MobinX/awesome-mcp-list/blob/main/README.md) 已在 Finance & Fintech 分类列出 `wangdada8208/finhot-mcp`。这不是 PR 合并，也不是审计或官方背书。

aowang-ai 收录证据：截至 2026-12-05，[aowang-ai/awesome-finance-agents PR #44](https://github.com/aowang-ai/awesome-finance-agents/pull/44) 已于 2026-12-05T03:54:22Z 合并。上游英文和中文 README 已在 MCP servers / MCP 服务器分类列出 FinHot：免费、只读、托管 MCP，提供中英双语中国与全球金融新闻热榜、日报/周报/月报和事件时间线，无需 API key。复核时仓库有 112 stars。该条目只是目录收录证据，不是官方背书或安全审计。

wangzhe3224 收录证据：截至 2026-12-06，[wangzhe3224/awesome-systematic-trading PR #298](https://github.com/wangzhe3224/awesome-systematic-trading/pull/298) 已于 2026-12-05T22:16:26Z 合并。上游 `master` 分支 [`Readme.md`](https://github.com/wangzhe3224/awesome-systematic-trading/blob/master/Readme.md) 已在 Data Source > Alternative 分类列出 FinHot：免密钥中英双语金融新闻、热点事件聚类、日报/周报市场情报 API，面向 news-aware quant 与 agent 工作流。提交 PR 时该仓库有 5,451 stars。该条目只是目录收录证据，不是官方背书或安全审计。

AI4Finance 收录证据：截至 2026-12-07，[AI4Finance-Foundation/Awesome_AI4Finance PR #84](https://github.com/AI4Finance-Foundation/Awesome_AI4Finance/pull/84) 已于 2026-12-07T01:22:21Z 合并。上游 [README](https://github.com/AI4Finance-Foundation/Awesome_AI4Finance/blob/main/README.md) 已在 Data Sources 表列出 FinHot：免费、匿名、只读的远程 MCP server，提供中英双语中国与全球金融市场情报，无需 API key。复核时该仓库有 347 stars。该条目只是目录收录证据，不是官方背书或安全审计。

public-apis-cn 收录证据：截至 2026-12-07，[llf007/public-apis-cn PR #84](https://github.com/llf007/public-apis-cn/pull/84) 已于 2026-12-06T03:29:32Z 合并。上游 [README](https://github.com/llf007/public-apis-cn/blob/main/README.md) 已在财务分类表列出 `FinHot 金融热榜`：免费匿名只读的中英双语金融新闻与市场情报 API，认证为 `No`、支持 HTTPS、支持 CORS。复核时该仓库有 1,083 stars。该条目只是目录收录证据，不是官方背书或安全审计。

zackchewa 收录证据：截至 2026-12-07，[zackchewa/awesome-china-mcp PR #27](https://github.com/zackchewa/awesome-china-mcp/pull/27) 已于 2026-12-07T07:46:05Z 合并。上游 [README](https://github.com/zackchewa/awesome-china-mcp/blob/main/README.md) 已在“金融与数据 · Finance & Data (A股)”表列出 `FinHot 金融热榜`，包含托管 Streamable HTTP endpoint、公开 Agent 指南、`wangdada8208/finhot-mcp` 文档/示例仓库、匿名只读接入和 7 个工具。条目同时保留“摘要由 AI 生成、使用前核对原始链接”的透明提醒。该条目只是目录收录证据，不是官方背书或安全审计。

MCP Registry 镜像收录证据：截至 2026-12-14，[ai.mcpharbor.dev 服务器页](https://ai.mcpharbor.dev/servers/io.github.wangdada8208/finhot) 和[公开 API 条目](https://ai.mcpharbor.dev/api/v0/servers/io.github.wangdada8208/finhot) 均返回 HTTP 200。该站点首页在 2026-12-04 首次检查时可搜索 80,227 个 Model Context Protocol servers。API 响应现将 Official MCP Registry 同步状态标为 `active`、origin 为 `official`，并列出服务器版本 `1.0.6`、注册表元数据中的 7 个 `finhot_*` 工具名，以及 `streamable-http` 远程接口。ai.mcpharbor.dev 是大型机器可读注册表镜像和目录，不是 Official MCP Registry 本身。

mcpservers.org 收录证据：截至 2026-12-04，公开的 [mcpservers.org 条目](https://mcpservers.org/servers/finhot-wangdada8208-xyz-en-agent) 将 FinHot 列在 Finance 分类，并展示托管 MCP 接口 `https://finhot.wangdada8208.xyz/api/mcp`、7 个工具、安装命令和 Limits & Safety 说明。非浏览器 HTTP 客户端访问该页可能遇到 Cloudflare challenge。该条目只是公开目录收录，不是官方背书或安全审计。

HostedMCP 收录证据：截至 2026-12-04，公开的 [HostedMCP 条目](https://hostedmcp.org/servers/wangdada8208/finhot-mcp) 返回 HTTP 200，并将 FinHot MCP 列在 Finance & Market Data 分类。页面将服务标为 remote、7 tools、No API key 和 Online。在该页 4 Dec, 14:48 UTC 的检查时间点，它报告自 1 Dec 2026 以来 uptime 99.4%、median 400 ms、每 15 分钟检查一次。页面还给出 Claude Code、Cursor、VS Code、Codex 和 Gemini CLI 安装说明。这些是 HostedMCP 的探测结果，不是官方背书或安全审计。

Gemini CLI gallery 收录证据：截至 2026-12-14，公开的 [Gemini CLI Extensions gallery 搜索页](https://geminicli.com/extensions/?q=finhot) 返回 HTTP 200，并包含 `@wangdada8208/finhot-mcp` 的 FinHot 扩展卡片、1.0.6 版本、MIT 许可证、GitHub 仓库链接和安装命令 `gemini extensions install https://github.com/wangdada8208/finhot-mcp`。该 gallery 明确说明所列扩展来自第三方开发者，Google 不审查、不背书、不保证其功能或安全。这只是目录收录证据，不是官方背书或安全审计。

AgentAtlas 收录证据：截至 2026-12-14，公开的 [AgentAtlas 条目](https://agentatlas.dev/servers/io-github-wangdada8208-finhot/)及其 [API 记录](https://agentatlas.dev/api/servers/io-github-wangdada8208-finhot)均返回 HTTP 200。记录将 FinHot 列在 finance 分类，类型为 remote server，版本 `1.0.6`，`updated_at` 为 `2026-12-12T03:03:30.763009Z`，并展示 GitHub 仓库、公开网站、streamable HTTP endpoint，以及 Claude Code 和 `mcp.json` 类客户端的安装说明。AgentAtlas 自述已进入 official MCP Registry 的服务会自动出现；这只是目录收录证据，不是官方背书或安全审计。

TradingAIHub 收录证据：截至 2026-12-05，公开的 [TradingAIHub 条目](https://tradingaihub.com/tools/finhot-mcp/)返回 HTTP 200，并将 FinHot MCP 标为 official、verified 的 market-data MCP server。页面报告仓库与链接在 TradingAIHub 2026-12-05 检查中可达，并展示托管 Streamable HTTP endpoint、匿名只读接入、7 个工具和多个 MCP 客户端的安装说明。TradingAIHub 维护者在 [issue #31](https://github.com/tradingaihub/awesome-finance-ai-tools/issues/31) 确认该条目已上线。这只是目录收录证据，不是官方背书或安全审计。

Prowl 收录证据：截至 2026-12-05，公开的 [Prowl 服务页](https://prowlrank.com/service/finhot)返回 HTTP 200；FinHot 通过 Prowl 免费 benchmark URL 提交被自动登记进目录。公开 JSON 报告状态为 `active`，原始 agent-readiness 分数为 82/100，因域名尚未认领，公开分数被封顶为 75/100。Prowl 是面向 Agent 的服务发现与测评目录；这只是目录收录证据，不是官方背书或安全审计。

Glama 注册表规范页收录证据：截至 2026-12-06，Glama 旧 connector 页面已标注 “Replaced by its MCP Registry listing”，其 canonical 链接指向[注册表规范 FinHot connector](https://glama.ai/mcp/connectors/io.github.wangdada8208/finhot)。该页返回 HTTP 200，链接公开的 `wangdada8208/finhot-mcp` 仓库，并报告 `Healthy` 状态、最近 24 小时 100.0% uptime、2026-12-06 02:33 探测、Remote Streamable HTTP 传输方式，以及 7 个工具的 TDQS A（4/5.0）。这些只是 Glama 目录与探测结果，不是官方背书或安全审计。

Raycast 收录证据：截至 2026-12-06，[raycast/extensions PR #34240](https://github.com/raycast/extensions/pull/34240) 已于 2026-12-06T05:28:34Z 合并。上游 [Model Context Protocol Registry](https://github.com/raycast/extensions/tree/main/extensions/model-context-protocol-registry) 已在官方注册表数据中列出 `finhot`。该条目在 Raycast 内直接使用托管 Streamable HTTP endpoint，并为其他 MCP 客户端保留 `npx -y mcp-remote https://finhot.wangdada8208.xyz/api/mcp` 备用连接方式。这只是分发渠道收录证据，不是官方背书或安全审计。

MCP Collection 收录证据：截至 2026-12-06，公开的 [MCP Collection 条目](https://mcpcollection.com/server/finhot)返回 HTTP 200。页面将 FinHot 列在 Business & Payments 分类，展示 MIT 许可证、hosted/remote 可用方式、“Verified Dec 6”、从实时服务器读取的 7 个工具、源码仓库、主页和托管 MCP endpoint。这只是目录收录证据，不是官方背书或安全审计。

mcpi 收录证据：截至 2026-12-06，公开的 [mcpi 条目](https://mcpi.app/servers/finhot)返回 HTTP 200。页面显示 FinHot 为 `connects` 状态，主机为 `finhot.wangdada8208.xyz`，endpoint 为 `https://finhot.wangdada8208.xyz/api/mcp`，认证方式为 `No auth`。探测摘要报告 MCP `2025-11-25`、服务器 v4.0.0、7 个工具、最近检查时间 6 Dec 2026，以及最近 30 天 17 次检查中 17 次成功使用 MCP 通信。mcpi 还提供 [`mcp: connects` 徽章](https://mcpi.app/servers/finhot/badge.svg)。这些只是 mcpi 目录与探测结果，不是官方背书或安全审计。

rss.mobi 收录证据：截至 2026-12-06，公开的 rss.mobi RSS 目录已分别收录 FinHot 的[英文](https://rss.mobi/feed/finhot/)和[中文](https://rss.mobi/feed/finhot-wangdada8208-xyz/)精选 feed。两个页面均返回 HTTP 200。英文条目使用 `https://finhot.wangdada8208.xyz/en/feed.xml`，中文条目使用 `https://finhot.wangdada8208.xyz/feed.xml`。公开 API 对两个条目均返回 HTTP 200，并将每个条目标记为 `active`，`itemCount` 为 50。两个页面目前都是 `noindex,follow`，所以暂不能作为搜索引擎收录证据。这些只是 rss.mobi 目录与公开 API 事实，不是官方背书或安全审计。

</details>

## 开源协议

MIT © [金融热榜 FinHot](https://finhot.wangdada8208.xyz/zh)

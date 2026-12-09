#!/usr/bin/env node
/**
 * Minimal zero-dependency Node.js demo for the public FinHot MCP Server.
 * Endpoint: https://finhot.wangdada8208.xyz/api/mcp (no API key required)
 */

const MCP_URL = "https://finhot.wangdada8208.xyz/api/mcp";
const PROTOCOL_VERSION = "2025-06-18";
const TIMEOUT_MS = 20_000;
const USER_AGENT = "finhot-mcp-node-example/1.0 (+https://github.com/wangdada8208/finhot-mcp)";

class McpError extends Error {}

function isObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseJson(text, source) {
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new McpError(`malformed MCP response: invalid JSON in ${source} (${err.message})`);
  }
}

function sseDataFrames(body) {
  const frames = [];
  let dataLines = [];
  const flush = () => {
    if (dataLines.length > 0) {
      frames.push(dataLines.join("\n"));
      dataLines = [];
    }
  };

  for (const line of body.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n")) {
    if (line === "") {
      flush();
      continue;
    }
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    if (field !== "data") {
      continue;
    }
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) {
      value = value.slice(1);
    }
    dataLines.push(value);
  }
  flush();
  return frames;
}

function readJsonRpcResult(payload, expectedId, source) {
  if (!isObject(payload)) {
    throw new McpError(`malformed MCP response: JSON-RPC payload in ${source} is not an object`);
  }
  if (payload.jsonrpc !== "2.0") {
    throw new McpError(`malformed MCP response: JSON-RPC payload in ${source} is not version 2.0`);
  }
  if ("method" in payload) {
    throw new McpError(`malformed MCP response: JSON-RPC payload in ${source} is not a response`);
  }
  if (payload.id !== expectedId) {
    throw new McpError(
      `malformed MCP response: expected JSON-RPC id ${expectedId}, got ${JSON.stringify(payload.id)}`,
    );
  }
  if ("error" in payload) {
    const error = payload.error;
    if (isObject(error)) {
      const code = error.code ?? "unknown";
      const message = typeof error.message === "string" ? error.message : JSON.stringify(error);
      throw new McpError(`JSON-RPC error ${code}: ${message}`);
    }
    throw new McpError(`JSON-RPC error: ${String(error)}`);
  }
  if (!isObject(payload.result)) {
    throw new McpError(`malformed MCP response: missing JSON-RPC result object in ${source}`);
  }
  return payload.result;
}

function decodeResult(body, contentType, expectedId) {
  if (!contentType?.toLowerCase().startsWith("text/event-stream")) {
    return readJsonRpcResult(parseJson(body, "response body"), expectedId, "response body");
  }

  const frames = sseDataFrames(body);
  if (frames.length === 0) {
    throw new McpError("malformed MCP response: SSE stream has no data frame");
  }
  for (const frame of frames) {
    const payload = parseJson(frame, "SSE data frame");
    if (isObject(payload) && payload.id === expectedId && !("method" in payload)) {
      return readJsonRpcResult(payload, expectedId, "SSE data frame");
    }
  }
  throw new McpError(`malformed MCP response: SSE stream has no JSON-RPC response for id ${expectedId}`);
}

class McpClient {
  constructor(url) {
    this.url = url;
    this.protocolVersion = null;
    this.sessionId = null;
    this.nextId = 1;
  }

  async request(method, params, options = {}) {
    const notification = options.notification === true;
    const message = { jsonrpc: "2.0", method };
    let expectedId;
    if (!notification) {
      expectedId = this.nextId;
      this.nextId += 1;
      message.id = expectedId;
    }
    if (params !== undefined) {
      message.params = params;
    }

    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      "User-Agent": USER_AGENT,
    };
    if (this.protocolVersion) {
      headers["MCP-Protocol-Version"] = this.protocolVersion;
    }
    if (this.sessionId) {
      headers["Mcp-Session-Id"] = this.sessionId;
    }

    let res;
    try {
      res = await fetch(this.url, {
        method: "POST",
        headers,
        body: JSON.stringify(message),
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
    } catch (err) {
      throw new McpError(`MCP endpoint unreachable or timed out: ${err.message}`);
    }

    const nextSessionId = res.headers.get("Mcp-Session-Id");
    if (nextSessionId) {
      this.sessionId = nextSessionId;
    }

    if (!res.ok) {
      const detail = (await res.text()).trim().replace(/\s+/g, " ").slice(0, 240);
      throw new McpError(`HTTP ${res.status} from MCP endpoint${detail ? `: ${detail}` : ""}`);
    }

    const body = await res.text();
    if (notification) {
      if (body.trim()) {
        throw new McpError("malformed MCP response: notification returned a response body");
      }
      return null;
    }
    if (!body.trim()) {
      throw new McpError(`malformed MCP response: ${method} returned no response body`);
    }
    return decodeResult(body, res.headers.get("Content-Type"), expectedId);
  }

  async initialize() {
    const result = await this.request("initialize", {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: { name: "finhot-mcp-node-example", version: "1.0.0" },
    });
    if (result.protocolVersion !== PROTOCOL_VERSION) {
      throw new McpError(`unsupported negotiated MCP protocol version: ${JSON.stringify(result.protocolVersion)}`);
    }
    const serverInfo = result.serverInfo;
    if (!isObject(serverInfo) || typeof serverInfo.name !== "string" || typeof serverInfo.version !== "string") {
      throw new McpError("malformed initialize result: missing serverInfo.name or serverInfo.version");
    }
    this.protocolVersion = result.protocolVersion;
    return { protocol: result.protocolVersion, serverInfo };
  }

  async initialized() {
    await this.request("notifications/initialized", undefined, { notification: true });
  }
}

function requireToolShape(tool) {
  if (!isObject(tool) || typeof tool.name !== "string" || !isObject(tool.annotations)) {
    throw new McpError("malformed tools/list result: tool is missing name or annotations");
  }
}

function requireHotTopicShape(item) {
  if (
    !isObject(item) ||
    !Number.isInteger(item.rank) ||
    typeof item.id !== "string" ||
    typeof item.storyId !== "string" ||
    typeof item.title !== "string"
  ) {
    throw new McpError("malformed hot-topic item: missing rank, id, storyId, or title");
  }
}

async function main() {
  const client = new McpClient(MCP_URL);
  const init = await client.initialize();
  console.log(`Server: ${init.serverInfo.name} ${init.serverInfo.version} (protocol ${init.protocol})`);

  await client.initialized();

  const toolsResult = await client.request("tools/list", {});
  if (!Array.isArray(toolsResult.tools)) {
    throw new McpError("malformed tools/list result: missing tools array");
  }
  console.log(`\nTools (${toolsResult.tools.length}):`);
  for (const tool of toolsResult.tools) {
    requireToolShape(tool);
    const annotations = tool.annotations;
    console.log(
      `- ${tool.name}: readOnlyHint=${annotations.readOnlyHint}, destructiveHint=${annotations.destructiveHint}, ` +
        `idempotentHint=${annotations.idempotentHint}, openWorldHint=${annotations.openWorldHint}`,
    );
  }

  const hot = await client.request("tools/call", {
    name: "finhot_get_hot_topics",
    arguments: { limit: 2, lang: "en" },
  });
  const items = isObject(hot.structuredContent) ? hot.structuredContent.items : undefined;
  if (!Array.isArray(items)) {
    throw new McpError("malformed tools/call result: missing structuredContent.items");
  }
  console.log(`\nHot topics (lang=en, limit=2; ${items.length} returned):`);
  for (const item of items) {
    requireHotTopicShape(item);
    console.log(`${item.rank}. ${item.title}`);
    console.log(`   id: ${item.id}`);
    console.log(`   storyId: ${item.storyId}`);
  }
}

main().catch((err) => {
  console.error(`error: ${err.message}`);
  process.exit(1);
});

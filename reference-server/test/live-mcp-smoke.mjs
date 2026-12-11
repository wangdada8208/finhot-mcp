import assert from "node:assert/strict";
import { DEFAULT_API_BASE_URL, FinhotApiClient } from "../src/finhot-api.js";
import { createReferenceHttpServer, REFERENCE_SERVER_NAME } from "../src/server.js";

const PROTOCOL_VERSION = "2025-06-18";

async function main() {
  const api = new FinhotApiClient({
    baseUrl: process.env.FINHOT_API_BASE ?? DEFAULT_API_BASE_URL,
  });
  const server = createReferenceHttpServer({ api });
  const port = await listen(server);
  try {
    const mcpUrl = `http://127.0.0.1:${port}/mcp`;
    const initialize = await rpc(mcpUrl, "initialize", {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: { name: "finhot-reference-live-smoke", version: "0.1.0" },
    });
    assert.equal(initialize.serverInfo.name, REFERENCE_SERVER_NAME);

    await rpc(mcpUrl, "notifications/initialized", undefined, { notification: true });
    const tools = await rpc(mcpUrl, "tools/list", {});
    assert.equal(tools.tools.length, 7);

    const hotTopics = await rpc(mcpUrl, "tools/call", {
      name: "finhot_get_hot_topics",
      arguments: { lang: "en", limit: 1 },
    });
    assert.equal(hotTopics.isError, undefined);
    assert.equal(hotTopics.structuredContent._finhotReference.productionImplementation, false);
    assert.ok(Array.isArray(hotTopics.structuredContent.items));
    assert.ok(hotTopics.structuredContent.items.length > 0);

    console.log(JSON.stringify({
      ok: true,
      serverInfo: initialize.serverInfo,
      toolCount: tools.tools.length,
      hotTopicCount: hotTopics.structuredContent.items.length,
      referenceImplementation: true,
      productionImplementation: false,
    }, null, 2));
  } finally {
    await close(server);
  }
}

async function rpc(url, method, params, { notification = false } = {}) {
  const message = { jsonrpc: "2.0", method };
  if (!notification) {
    message.id = 1;
  }
  if (params !== undefined) {
    message.params = params;
  }
  const headers = {
    Accept: "application/json, text/event-stream",
    "Content-Type": "application/json",
  };
  if (method !== "initialize") {
    headers["MCP-Protocol-Version"] = PROTOCOL_VERSION;
  }
  const response = await fetch(url, {
    method: "POST",
    headers,
    body: JSON.stringify(message),
  });
  if (notification && response.status === 202) {
    return undefined;
  }
  if (response.status !== 200) {
    throw new Error(`MCP ${method} returned HTTP ${response.status}: ${await response.text()}`);
  }
  const body = await response.json();
  if (body.error) {
    throw new Error(`MCP ${method} returned JSON-RPC error ${body.error.code}: ${body.error.message}`);
  }
  return body.result;
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });
}

function close(server) {
  return new Promise((resolve) => server.close(resolve));
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});

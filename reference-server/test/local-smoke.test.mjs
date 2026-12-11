import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";
import { FinhotApiClient } from "../src/finhot-api.js";
import { createReferenceHttpServer, REFERENCE_SERVER_NAME } from "../src/server.js";

const PROTOCOL_VERSION = "2025-06-18";

test("reference MCP server starts, lists seven read-only tools, and calls the backing public API", async (t) => {
  const upstreamHits = [];
  const upstream = createServer((req, res) => {
    const url = new URL(req.url, "http://localhost");
    upstreamHits.push(`${url.pathname}${url.search}`);

    if (url.pathname === "/api/v1/hot-topics") {
      sendJson(res, 200, {
        schemaVersion: 1,
        count: 1,
        items: [
          {
            rank: 1,
            id: "mock-item",
            storyId: "mock-story",
            title: "Mock market event",
            links: {
              story: "https://finhot.wangdada8208.xyz/en/story/mock-story",
              storyApi: "https://finhot.wangdada8208.xyz/api/v1/stories/mock-story?lang=en",
            },
          },
        ],
      });
      return;
    }

    if (url.pathname === "/api/v1/items") {
      const mode = url.searchParams.get("mode");
      sendJson(res, 200, {
        schemaVersion: 1,
        query: { mode },
        items: mode === "all" ? [{ id: "mock-search-hit", title: "Mock search hit" }] : [],
        page: {},
      });
      return;
    }

    if (url.pathname === "/api/v1/stories/missing-story") {
      sendJson(res, 404, { type: "about:blank", title: "Story not found" });
      return;
    }

    sendJson(res, 404, { error: "unexpected_mock_upstream_path" });
  });

  const upstreamPort = await listen(upstream);
  t.after(() => close(upstream));

  const api = new FinhotApiClient({ baseUrl: `http://127.0.0.1:${upstreamPort}` });
  const reference = createReferenceHttpServer({ api });
  const referencePort = await listen(reference);
  t.after(() => close(reference));

  const mcpUrl = `http://127.0.0.1:${referencePort}/mcp`;
  const initialize = await rpc(mcpUrl, "initialize", {
    protocolVersion: PROTOCOL_VERSION,
    capabilities: {},
    clientInfo: { name: "local-smoke-test", version: "1.0.0" },
  });
  assert.equal(initialize.result.serverInfo.name, REFERENCE_SERVER_NAME);
  assert.match(initialize.result.instructions, /not the production FinHot server implementation/);

  const initialized = await rpc(mcpUrl, "notifications/initialized", undefined, { notification: true });
  assert.equal(initialized.status, 202);

  const tools = await rpc(mcpUrl, "tools/list", {});
  const toolNames = tools.result.tools.map((tool) => tool.name);
  assert.deepEqual(toolNames, [
    "finhot_get_latest",
    "finhot_search",
    "finhot_get_hot_topics",
    "finhot_get_story",
    "finhot_get_daily",
    "finhot_get_weekly",
    "finhot_get_monthly",
  ]);
  for (const tool of tools.result.tools) {
    assert.equal(tool.annotations.readOnlyHint, true);
    assert.equal(tool.annotations.destructiveHint, false);
    assert.equal(tool.inputSchema.additionalProperties, false);
  }

  const hotTopics = await rpc(mcpUrl, "tools/call", {
    name: "finhot_get_hot_topics",
    arguments: { lang: "en", limit: 1 },
  });
  assert.equal(hotTopics.result.isError, undefined);
  assert.equal(hotTopics.result.structuredContent.items[0].storyId, "mock-story");
  assert.equal(hotTopics.result.structuredContent._finhotReference.productionImplementation, false);
  assert.match(hotTopics.result.content[0].text, /public FinHot REST API v1/);
  assert.ok(upstreamHits.some((hit) => hit.startsWith("/api/v1/hot-topics?")));

  const beforeSearchHits = upstreamHits.length;
  const invalidSearch = await rpc(mcpUrl, "tools/call", {
    name: "finhot_search",
    arguments: { q: "x", unexpected: true },
  });
  assert.equal(invalidSearch.result.isError, true);
  assert.match(invalidSearch.result.content[0].text, /Input validation error/);
  assert.equal(upstreamHits.length, beforeSearchHits);
  const searchSchema = tools.result.tools.find((tool) => tool.name === "finhot_search").inputSchema;
  assert.deepEqual(searchSchema.required, ["q"]);
  assert.equal(searchSchema.additionalProperties, false);

  const fallbackSearch = await rpc(mcpUrl, "tools/call", {
    name: "finhot_search",
    arguments: { q: "market", lang: "en", limit: 1 },
  });
  assert.equal(fallbackSearch.result.isError, undefined);
  assert.equal(fallbackSearch.result.structuredContent.items[0].id, "mock-search-hit");
  assert.deepEqual(fallbackSearch.result.structuredContent._finhotReference.transforms, [
    "searched mode=all because mode=selected returned zero items",
  ]);

  const missingStory = await rpc(mcpUrl, "tools/call", {
    name: "finhot_get_story",
    arguments: { public_id: "missing-story", lang: "en" },
  });
  assert.equal(missingStory.result.isError, true);
  assert.match(missingStory.result.content[0].text, /HTTP 404/);
  assert.match(missingStory.result.content[0].text, /Story not found/);
});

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
  if (response.status === 202) {
    return { status: 202 };
  }
  if (response.status !== 200) {
    assert.fail(`HTTP ${response.status}: ${await response.text()}`);
  }
  const body = await response.json();
  if (body.error) {
    assert.fail(`JSON-RPC error: ${body.error.message}`);
  }
  return { status: response.status, result: body.result };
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

function sendJson(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

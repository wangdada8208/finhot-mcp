import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";
import { FinhotApiClient, PublicApiError } from "../src/finhot-api.js";
import {
  createReferenceHttpServer,
  MAX_MCP_REQUEST_BYTES,
  REFERENCE_SERVER_NAME,
} from "../src/server.js";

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
        query: {
          mode,
          region: url.searchParams.get("region"),
          topic: url.searchParams.get("topic"),
        },
        items: mode === "all" ? [{ id: "mock-search-hit", title: "Mock search hit" }] : [],
        page: {},
      });
      return;
    }

    if (url.pathname === "/api/v1/stories/story-with-reports") {
      sendJson(res, 200, {
        schemaVersion: 1,
        story: {
          publicId: "story-with-reports",
          reports: [{ id: "r1" }, { id: "r2" }, { id: "r3" }],
        },
      });
      return;
    }

    if (url.pathname === "/api/v1/stories/missing-story") {
      sendJson(res, 404, { type: "about:blank", code: "not_found", title: "Story not found" });
      return;
    }

    sendJson(res, 404, { error: "unexpected_mock_upstream_path" });
  });

  const upstreamPort = await listen(upstream);
  t.after(() => close(upstream));

  const api = new FinhotApiClient({ baseUrl: `http://127.0.0.1:${upstreamPort}`, cacheTtlMs: 0 });
  const reference = createReferenceHttpServer({ api });
  const referencePort = await listen(reference);
  t.after(() => close(reference));

  const baseUrl = `http://127.0.0.1:${referencePort}`;
  const mcpUrl = `${baseUrl}/mcp`;

  const rootRes = await fetch(`${baseUrl}/`);
  assert.equal(rootRes.status, 200);
  const rootBody = await rootRes.json();
  assert.equal(rootBody.name, REFERENCE_SERVER_NAME);
  assert.equal(rootBody.productionImplementation, false);

  const notFoundRes = await fetch(`${baseUrl}/unknown`);
  assert.equal(notFoundRes.status, 404);

  const optionsRes = await fetch(mcpUrl, { method: "OPTIONS" });
  assert.equal(optionsRes.status, 204);
  assert.equal(optionsRes.headers.get("allow"), "POST, OPTIONS");

  const getMcpRes = await fetch(mcpUrl, { method: "GET" });
  assert.equal(getMcpRes.status, 405);
  assert.equal(getMcpRes.headers.get("allow"), "POST, OPTIONS");

  const badOriginRes = await fetch(mcpUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: "https://evil.example" },
    body: "{}",
  });
  assert.equal(badOriginRes.status, 403);

  const oversizedRes = await fetch(mcpUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "x".repeat(MAX_MCP_REQUEST_BYTES + 1),
  });
  assert.equal(oversizedRes.status, 413);

  const initialize = await rpc(mcpUrl, "initialize", {
    protocolVersion: PROTOCOL_VERSION,
    capabilities: {},
    clientInfo: { name: "local-smoke-test", version: "1.0.0" },
  });
  assert.equal(initialize.result.serverInfo.name, REFERENCE_SERVER_NAME);
  assert.equal(initialize.result.capabilities?.tools?.listChanged, false);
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
  assert.ok(!hotTopics.result.content[0].text.includes("\n  \"schemaVersion\""));
  assert.ok(upstreamHits.some((hit) => hit.startsWith("/api/v1/hot-topics?")));

  await rpc(mcpUrl, "tools/call", {
    name: "finhot_get_latest",
    arguments: { lang: "en", region: "cn", topic: "fed-policy", limit: 2 },
  });
  assert.ok(
    upstreamHits.some((hit) => hit.includes("region=china") && hit.includes("topic=fed-policy")),
  );

  const storyTruncated = await rpc(mcpUrl, "tools/call", {
    name: "finhot_get_story",
    arguments: { public_id: "story-with-reports", report_limit: 2, lang: "en" },
  });
  assert.equal(storyTruncated.result.structuredContent.story.reports.length, 2);
  assert.deepEqual(storyTruncated.result.structuredContent._finhotReference.transforms, [
    "truncated story.reports to report_limit=2",
  ]);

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

  const invalidDate = await rpc(mcpUrl, "tools/call", {
    name: "finhot_get_daily",
    arguments: { date: "2026-02-30" },
  });
  assert.equal(invalidDate.result.isError, true);
  const invalidWeek = await rpc(mcpUrl, "tools/call", {
    name: "finhot_get_weekly",
    arguments: { week: "2026-W99" },
  });
  assert.equal(invalidWeek.result.isError, true);
  const invalidMonth = await rpc(mcpUrl, "tools/call", {
    name: "finhot_get_monthly",
    arguments: { month: "2026-13" },
  });
  assert.equal(invalidMonth.result.isError, true);
  const nulSearch = await rpc(mcpUrl, "tools/call", {
    name: "finhot_search",
    arguments: { q: "ab\0cd" },
  });
  assert.equal(nulSearch.result.isError, true);
  assert.equal(upstreamHits.length, beforeSearchHits);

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
  assert.equal(missingStory.result.structuredContent.error.code, "not_found");
  assert.equal(missingStory.result.structuredContent.error.status, 404);
});

test("reference HTTP server rejects malformed URLs and disallowed Host headers", async (t) => {
  const reference = createReferenceHttpServer({
    api: new FinhotApiClient({ baseUrl: "http://127.0.0.1:9" }),
  });
  const port = await listen(reference);
  t.after(() => close(reference));

  const badHostStatus = await rawHttpStatus(port, "POST /mcp HTTP/1.1\r\nHost: evil.example\r\nContent-Length: 2\r\n\r\n{}");
  assert.equal(badHostStatus, 421);

  const badUrlStatus = await rawHttpStatus(port, "GET http://[::1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
  assert.equal(badUrlStatus, 400);
});

test("FinhotApiClient supports TTL caching, ETag 304 revalidation, in-flight dedup, subpath base, and body timeout", async (t) => {
  let calls = 0;
  let lastIfNoneMatch = null;
  const upstream = createServer((req, res) => {
    const url = new URL(req.url, "http://localhost");
    if (url.pathname === "/sub/api/v1/items") {
      calls += 1;
      lastIfNoneMatch = req.headers["if-none-match"] ?? null;
      if (lastIfNoneMatch === '"etag-1"') {
        res.writeHead(304, { "Cache-Control": "public, max-age=60", ETag: '"etag-1"' });
        res.end();
        return;
      }
      setTimeout(() => {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Cache-Control": "public, max-age=60",
          ETag: '"etag-1"',
        });
        res.end(JSON.stringify({ schemaVersion: 1, call: calls }));
      }, 40);
      return;
    }
    if (url.pathname === "/sub/api/v1/no-cache") {
      calls += 1;
      lastIfNoneMatch = req.headers["if-none-match"] ?? null;
      if (lastIfNoneMatch === '"nc-1"') {
        res.writeHead(304, { "Cache-Control": "no-cache", ETag: '"nc-1"' });
        res.end();
        return;
      }
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Cache-Control": "no-cache",
        ETag: '"nc-1"',
      });
      res.end(JSON.stringify({ schemaVersion: 1, noCacheCall: calls }));
      return;
    }
    if (url.pathname === "/sub/api/v1/slow-body") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.write('{"partial":');
      return;
    }
    if (url.pathname === "/sub/api/v1/html-error") {
      res.writeHead(502, { "Content-Type": "text/html" });
      res.end("<html><body>secret proxy detail</body></html>");
      return;
    }
    res.writeHead(404);
    res.end("{}");
  });

  const port = await listen(upstream);
  t.after(() => close(upstream));

  let clock = 1_000;
  const api = new FinhotApiClient({
    baseUrl: `http://127.0.0.1:${port}/sub`,
    cacheTtlMs: 30_000,
    timeoutMs: 120,
    now: () => clock,
  });

  const [a, b, c] = await Promise.all([
    api.getJson("/api/v1/items", { limit: 1, lang: "en" }),
    api.getJson("/api/v1/items", { lang: "en", limit: 1 }),
    api.getJson("/api/v1/items", { lang: "en", limit: 1 }),
  ]);
  assert.equal(calls, 1);
  assert.deepEqual(a, b);
  assert.deepEqual(b, c);

  const cachedHit = await api.getJson("/api/v1/items", { lang: "en", limit: 1 });
  assert.equal(calls, 1);
  assert.equal(cachedHit.call, 1);

  clock += 31_000;
  const revalidated = await api.getJson("/api/v1/items", { lang: "en", limit: 1 });
  assert.equal(calls, 2);
  assert.equal(lastIfNoneMatch, '"etag-1"');
  assert.equal(revalidated.call, 1);

  const nc1 = await api.getJson("/api/v1/no-cache");
  assert.equal(nc1.noCacheCall, 3);
  const nc2 = await api.getJson("/api/v1/no-cache");
  assert.equal(calls, 4);
  assert.equal(lastIfNoneMatch, '"nc-1"');
  assert.equal(nc2.noCacheCall, 3);

  await assert.rejects(
    () => api.getJson("/api/v1/slow-body"),
    (err) => err instanceof PublicApiError && err.code === "upstream_unavailable",
  );

  await assert.rejects(
    () => api.getJson("/api/v1/html-error"),
    (err) => err instanceof PublicApiError && err.status === 502 && !err.message.includes("secret proxy"),
  );
});

async function rawHttpStatus(port, payload) {
  const { connect } = await import("node:net");
  return new Promise((resolve, reject) => {
    const sock = connect(port, "127.0.0.1", () => sock.write(payload));
    let buf = "";
    sock.setEncoding("utf8");
    sock.on("data", (chunk) => {
      buf += chunk;
      const match = /^HTTP\/1\.\d (\d{3})/.exec(buf);
      if (match) {
        sock.destroy();
        resolve(Number(match[1]));
      }
    });
    sock.on("error", reject);
  });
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

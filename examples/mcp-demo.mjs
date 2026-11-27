#!/usr/bin/env node
/**
 * Minimal zero-dependency Node.js demo for the public FinHot MCP Server.
 * Endpoint: https://finhot.wangdada8208.xyz/api/mcp (no API key required)
 */

const MCP_URL = "https://finhot.wangdada8208.xyz/api/mcp";

async function mcpCall(method, params = {}, id = 1) {
  const res = await fetch(MCP_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${await res.text()}`);
  }
  const text = await res.text();
  const dataLine = text
    .split("\n")
    .find((line) => line.startsWith("data:"));
  const payload = JSON.parse(dataLine ? dataLine.slice(5) : text);
  if (payload.error) {
    throw new Error(`MCP error: ${JSON.stringify(payload.error)}`);
  }
  return payload.result;
}

async function main() {
  const { tools } = await mcpCall("tools/list", {}, 1);
  console.log(`FinHot MCP tools (${tools.length}):`, tools.map((t) => t.name).join(", "));

  const hot = await mcpCall(
    "tools/call",
    { name: "finhot_get_hot_topics", arguments: { limit: 5, lang: "en" } },
    2,
  );
  const content = (hot.content || []).map((c) => c.text || "").join("\n");
  console.log("\nTop 5 Trending Financial Events (EN):\n");
  console.log(content.slice(0, 1200));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

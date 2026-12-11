import { DEFAULT_API_BASE_URL } from "../src/finhot-api.js";

const TIMEOUT_MS = 20_000;
const USER_AGENT = "finhot-mcp-reference-server-public-smoke/0.1.0 (+https://github.com/wangdada8208/finhot-mcp)";

async function main() {
  const baseUrl = process.env.FINHOT_API_BASE ?? DEFAULT_API_BASE_URL;
  const results = [];

  await check("finhot_get_latest", "/api/v1/items?lang=en&limit=1&window=24h&mode=selected");
  await check("finhot_search", "/api/v1/items?lang=en&limit=1&window=7d&q=market&mode=selected");
  const hot = await check("finhot_get_hot_topics", "/api/v1/hot-topics?lang=en&limit=1");

  const storyId = hot.json?.items?.[0]?.storyId;
  if (typeof storyId !== "string" || storyId.length === 0) {
    throw new Error("hot-topics smoke check did not return items[0].storyId");
  }
  await check("finhot_get_story", `/api/v1/stories/${encodeURIComponent(storyId)}?lang=en`);
  await check("finhot_get_daily", "/api/v1/dailies/latest?lang=en");
  await check("finhot_get_weekly", "/api/v1/weeklies/latest?lang=en");
  await check("finhot_get_monthly", "/api/v1/monthlies/latest?lang=en");

  console.log(JSON.stringify({ ok: true, baseUrl, checks: results }, null, 2));

  async function check(tool, path) {
    const result = await fetchStatus(baseUrl, path);
    if (result.status !== 200) {
      throw new Error(`${tool} backing endpoint returned HTTP ${result.status}: ${result.url}`);
    }
    results.push({ tool, status: result.status, path });
    return result;
  }
}

async function fetchStatus(baseUrl, path) {
  const url = new URL(path, baseUrl);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(url, {
      headers: {
        Accept: "application/json",
        "User-Agent": USER_AGENT,
      },
      signal: controller.signal,
    });
    const text = await response.text();
    let json;
    try {
      json = JSON.parse(text);
    } catch {
      json = undefined;
    }
    return { status: response.status, url: url.toString(), json };
  } finally {
    clearTimeout(timeout);
  }
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});

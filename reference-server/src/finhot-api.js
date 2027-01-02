const DEFAULT_API_BASE_URL = "https://finhot.wangdada8208.xyz";
const DEFAULT_TIMEOUT_MS = 20_000;
const DEFAULT_MAX_BODY_BYTES = 4 * 1024 * 1024;
const DEFAULT_CACHE_TTL_MS = 30_000;
const DEFAULT_MAX_CACHE_ENTRIES = 200;
const DEFAULT_USER_AGENT =
  "finhot-mcp-reference-server/0.1.0 (+https://github.com/wangdada8208/finhot-mcp)";

export class PublicApiError extends Error {
  constructor(message, { status, code, url, retryAfter, problemTitle, problemDetail, cause } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = "PublicApiError";
    this.status = status;
    this.code = code;
    this.url = url;
    this.retryAfter = retryAfter;
    this.problemTitle = problemTitle;
    this.problemDetail = problemDetail;
  }
}

export class FinhotApiClient {
  constructor({
    baseUrl = DEFAULT_API_BASE_URL,
    fetchImpl = fetch,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxBodyBytes = DEFAULT_MAX_BODY_BYTES,
    cacheTtlMs = DEFAULT_CACHE_TTL_MS,
    maxCacheEntries = DEFAULT_MAX_CACHE_ENTRIES,
    userAgent = DEFAULT_USER_AGENT,
    now = () => Date.now(),
  } = {}) {
    const parsed = new URL(baseUrl);
    if (!parsed.pathname.endsWith("/")) {
      parsed.pathname += "/";
    }
    this.baseUrl = parsed;
    this.fetchImpl = fetchImpl;
    this.timeoutMs = timeoutMs;
    this.maxBodyBytes = maxBodyBytes;
    this.cacheTtlMs = cacheTtlMs;
    this.maxCacheEntries = maxCacheEntries;
    this.userAgent = userAgent;
    this.now = now;
    this.cache = new Map();
    this.inFlight = new Map();
  }

  async getJson(path, query = {}) {
    const url = new URL(path.replace(/^\/+/, ""), this.baseUrl);
    const entries = Object.entries(query)
      .filter(([, value]) => value !== undefined && value !== null && value !== "")
      .sort(([a], [b]) => a.localeCompare(b));
    for (const [key, value] of entries) {
      url.searchParams.set(key, String(value));
    }
    const cacheKey = url.toString();

    const cached = this.cacheTtlMs > 0 ? this.cache.get(cacheKey) : undefined;
    if (cached) {
      this.cache.delete(cacheKey);
      this.cache.set(cacheKey, cached);
      if (cached.expiresAt > this.now()) {
        return cached.payload;
      }
    }

    const existing = this.inFlight.get(cacheKey);
    if (existing) {
      return existing;
    }

    const promise = this.#fetchAndCache(url, cacheKey, cached).finally(() => {
      this.inFlight.delete(cacheKey);
    });
    this.inFlight.set(cacheKey, promise);
    return promise;
  }

  async #fetchAndCache(url, cacheKey, staleEntry) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
    const headers = {
      Accept: "application/json",
      "User-Agent": this.userAgent,
    };
    if (staleEntry?.etag) {
      headers["If-None-Match"] = staleEntry.etag;
    }

    try {
      let response;
      try {
        response = await this.fetchImpl(url, {
          headers,
          signal: controller.signal,
        });
      } catch (error) {
        throw new PublicApiError(
          `FinHot public API request failed before a response was received: ${error.message}`,
          { code: "upstream_unavailable", url: cacheKey, cause: error },
        );
      }

      if (response.status === 304 && staleEntry) {
        await cancelBody(response);
        const ttl = computeCacheTtlMs(response.headers?.get?.("cache-control"), this.cacheTtlMs);
        if (ttl !== null) {
          this.#storeCache(cacheKey, {
            payload: staleEntry.payload,
            etag: response.headers?.get?.("etag") ?? staleEntry.etag,
            expiresAt: this.now() + ttl,
          });
        }
        return staleEntry.payload;
      }

      if (!response.ok) {
        const problem = await readSafeProblem(response, this.maxBodyBytes);
        const summary = [problem.title, problem.detail].filter(Boolean).join(": ");
        const retryAfter = parseRetryAfter(response.headers?.get?.("retry-after"));
        throw new PublicApiError(
          `FinHot public API returned HTTP ${response.status}${summary ? `: ${summary}` : ""}`,
          {
            status: response.status,
            code: problem.code ?? statusToErrorCode(response.status),
            url: cacheKey,
            retryAfter,
            problemTitle: problem.title,
            problemDetail: problem.detail,
          },
        );
      }

      let rawText;
      try {
        rawText = await readBoundedText(response, this.maxBodyBytes);
      } catch (error) {
        if (error instanceof PublicApiError) {
          throw error;
        }
        throw new PublicApiError(
          `FinHot public API response body failed: ${error.message}`,
          { status: response.status, code: "upstream_unavailable", url: cacheKey, cause: error },
        );
      }

      let payload;
      try {
        payload = JSON.parse(rawText);
      } catch (error) {
        throw new PublicApiError("FinHot public API returned a non-JSON response", {
          status: response.status,
          code: "invalid_upstream_response",
          url: cacheKey,
          cause: error,
        });
      }
      if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
        throw new PublicApiError("FinHot public API returned JSON that is not an object", {
          status: response.status,
          code: "invalid_upstream_response",
          url: cacheKey,
        });
      }

      if (this.cacheTtlMs > 0) {
        const ttl = computeCacheTtlMs(response.headers?.get?.("cache-control"), this.cacheTtlMs);
        if (ttl !== null) {
          this.#storeCache(cacheKey, {
            payload,
            etag: response.headers?.get?.("etag") ?? null,
            expiresAt: this.now() + ttl,
          });
        }
      }

      return payload;
    } finally {
      clearTimeout(timeout);
    }
  }

  #storeCache(key, entry) {
    if (this.maxCacheEntries <= 0) {
      return;
    }
    this.cache.delete(key);
    this.cache.set(key, entry);
    while (this.cache.size > this.maxCacheEntries) {
      const oldest = this.cache.keys().next().value;
      this.cache.delete(oldest);
    }
  }
}

function computeCacheTtlMs(cacheControl, maxTtlMs) {
  if (maxTtlMs <= 0) return null;
  if (!cacheControl) return maxTtlMs;
  const lower = cacheControl.toLowerCase();
  if (lower.includes("no-store") || lower.includes("private")) {
    return null;
  }
  if (lower.includes("no-cache")) {
    return 0;
  }
  const match = lower.match(/(?:s-maxage|max-age)\s*=\s*(\d+)/);
  if (match) {
    const seconds = Number.parseInt(match[1], 10);
    if (!Number.isFinite(seconds) || seconds < 0) return null;
    if (seconds === 0) return 0;
    return Math.min(maxTtlMs, seconds * 1000);
  }
  return maxTtlMs;
}

function statusToErrorCode(status) {
  if (status === 400) return "invalid_request";
  if (status === 404) return "not_found";
  if (status === 429) return "rate_limited";
  if (status === 503) return "temporarily_unavailable";
  return "upstream_error";
}

function parseRetryAfter(header) {
  if (!header) return undefined;
  const n = Number.parseInt(header, 10);
  return Number.isFinite(n) && n >= 0 ? n : undefined;
}

async function cancelBody(response) {
  try {
    await response.body?.cancel();
  } catch {}
}

async function readBoundedText(response, maxBodyBytes) {
  const declared = Number.parseInt(response.headers?.get?.("content-length") ?? "", 10);
  if (Number.isFinite(declared) && declared > maxBodyBytes) {
    await cancelBody(response);
    throw new PublicApiError(
      `FinHot public API response exceeded ${maxBodyBytes} byte limit`,
      { status: response.status, code: "response_too_large", url: response.url },
    );
  }
  if (!response.body || typeof response.body.getReader !== "function") {
    const text = await response.text();
    if (Buffer.byteLength(text, "utf8") > maxBodyBytes) {
      throw new PublicApiError(
        `FinHot public API response exceeded ${maxBodyBytes} byte limit`,
        { status: response.status, code: "response_too_large", url: response.url },
      );
    }
    return text;
  }

  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBodyBytes) {
      await reader.cancel().catch(() => {});
      throw new PublicApiError(
        `FinHot public API response exceeded ${maxBodyBytes} byte limit`,
        { status: response.status, code: "response_too_large", url: response.url },
      );
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8").decode(merged);
}

async function readSafeProblem(response, maxBodyBytes) {
  const contentType = (response.headers?.get?.("content-type") ?? "").toLowerCase();
  if (!contentType.includes("json")) {
    await cancelBody(response);
    return {};
  }
  try {
    const raw = await readBoundedText(response, Math.min(maxBodyBytes, 64 * 1024));
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {};
    }
    return {
      code: sanitizeShort(parsed.code, 64),
      title: sanitizeShort(parsed.title, 120),
      detail: sanitizeShort(parsed.detail, 240),
    };
  } catch {
    return {};
  }
}

function sanitizeShort(value, maxLen) {
  if (typeof value !== "string") return undefined;
  const clean = value.replace(/\s+/g, " ").trim().slice(0, maxLen);
  return clean || undefined;
}

export {
  DEFAULT_API_BASE_URL,
  DEFAULT_CACHE_TTL_MS,
  DEFAULT_MAX_BODY_BYTES,
  DEFAULT_MAX_CACHE_ENTRIES,
  DEFAULT_TIMEOUT_MS,
  DEFAULT_USER_AGENT,
};

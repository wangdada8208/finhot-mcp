const DEFAULT_API_BASE_URL = "https://finhot.wangdada8208.xyz";
const DEFAULT_TIMEOUT_MS = 20_000;
const DEFAULT_USER_AGENT =
  "finhot-mcp-reference-server/0.1.0 (+https://github.com/wangdada8208/finhot-mcp)";

export class PublicApiError extends Error {
  constructor(message, { status, url, cause } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = "PublicApiError";
    this.status = status;
    this.url = url;
  }
}

export class FinhotApiClient {
  constructor({
    baseUrl = DEFAULT_API_BASE_URL,
    fetchImpl = fetch,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    userAgent = DEFAULT_USER_AGENT,
  } = {}) {
    this.baseUrl = new URL(baseUrl);
    this.fetchImpl = fetchImpl;
    this.timeoutMs = timeoutMs;
    this.userAgent = userAgent;
  }

  async getJson(path, query = {}) {
    const url = new URL(path, this.baseUrl);
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && value !== null && value !== "") {
        url.searchParams.set(key, String(value));
      }
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
    let response;
    try {
      response = await this.fetchImpl(url, {
        headers: {
          Accept: "application/json",
          "User-Agent": this.userAgent,
        },
        signal: controller.signal,
      });
    } catch (error) {
      throw new PublicApiError(
        `FinHot public API request failed before a response was received: ${error.message}`,
        { url: url.toString(), cause: error },
      );
    } finally {
      clearTimeout(timeout);
    }

    if (!response.ok) {
      const detail = await readErrorDetail(response);
      throw new PublicApiError(
        `FinHot public API returned HTTP ${response.status}${detail ? `: ${detail}` : ""}`,
        { status: response.status, url: url.toString() },
      );
    }

    let payload;
    try {
      payload = await response.json();
    } catch (error) {
      throw new PublicApiError("FinHot public API returned a non-JSON response", {
        status: response.status,
        url: url.toString(),
        cause: error,
      });
    }
    if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
      throw new PublicApiError("FinHot public API returned JSON that is not an object", {
        status: response.status,
        url: url.toString(),
      });
    }
    return payload;
  }
}

async function readErrorDetail(response) {
  try {
    const text = await response.text();
    return text.replace(/\s+/g, " ").trim().slice(0, 240);
  } catch {
    return "";
  }
}

export { DEFAULT_API_BASE_URL, DEFAULT_TIMEOUT_MS, DEFAULT_USER_AGENT };

#!/usr/bin/env python3
"""Audit FinHot bilingual search recall, relevance precision, and query contracts.

Zero-dependency Python 3.8+ auditor spanning six layers across FinHot's public
read-only REST API v1 (/api/v1/items), Agent Markdown (/api/v1/agent/search),
and Streamable HTTP MCP endpoint (/api/mcp -> finhot_search):

  1. Live schema & query-contract verification:
     Fetches /openapi-v1.json and MCP tools/list to verify declared parameters
     and runs trimming, short-query (len < 2), whitespace-only, region alias
     (cn -> china), invalid-category problem+json, and query-echo checks.
  2. Bilingual query-pair recall & selected-vs-all mode gaps:
     Queries balanced EN/ZH financial pairs (CPI/inflation, Fed, rate cut,
     semiconductor, oil, tariffs, banks, a-share, bond, FX, PMI, GDP, gold,
     earnings, Nvidia, AI) across mode=selected and mode=all, separating
     untranslated/missing items from translation-dropped keywords.
  3. Relevance precision, substring traps & fallback-gate poisoning:
     Classifies every EN hit into exact word-boundary, substring-only (e.g.
     "AI" inside "said"/"paid", "bank" inside "Sberbank"), hidden/cross-lingual
     (absent from rendered EN title/summary/reason), boilerplate stub (e.g.
     "Financial Market Update"), and EN Han-leakage buckets. Flags when a
     low-relevance selected stub masks genuine exact matches in mode=all
     because /api/v1/agent/search and finhot_search only fall back on 0 hits.
  4. Case-insensitivity, window monotonicity, timestamp axis & region partition:
     Compares lower/upper/title case ID sets, 24h subset-of-7d monotonicity,
     by=timeline vs by=published drift, and china/global disjointness.
  5. Cross-surface parity & cursor pagination:
     Compares REST /api/v1/items vs /api/v1/agent/search Markdown (including
     fallback scope phrasing and UNTRUSTED EXTERNAL DATA markers) vs MCP
     finhot_search (SSE/JSON, structuredContent parity, payload bytes), plus
     a 2-page cursor pagination check on a high-hit query.
  6. Morphology & synonym sensitivity matrix:
     Compares singular/plural/synonym pairs (CPI vs inflation, bank vs banks vs
     banking, tariff vs tariffs, oil vs crude, bond vs bonds, etc.) using
     overlap and Jaccard similarity to quantify literal-matching brittleness.

Usage:
  python3 examples/search-recall-audit.py --self-test
  python3 examples/search-recall-audit.py --no-fail
  python3 examples/search-recall-audit.py --out audit.json --markdown-out audit.md
  python3 examples/search-recall-audit.py --offline-dir ./fixtures --json
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import datetime as dt
import gzip
import io
import json
import os
import re
import socket
import statistics
import sys
import tempfile
import time
import typing as t
import unittest
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_BASE_URL = "https://finhot.wangdada8208.xyz"
USER_AGENT = "finhot-mcp-search-recall-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

HAN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
AGENT_ITEM_ID_RE = re.compile(r"https?://[^/\s)]+(?:/en)?/items/([a-z0-9]{10,40})")
UNTRUSTED_START = "[FinHot UNTRUSTED EXTERNAL DATA START]"
UNTRUSTED_END = "[FinHot UNTRUSTED EXTERNAL DATA END]"

GENERIC_STUB_TITLES = frozenset(
    {
        "financial market update",
        "market update",
        "news update",
        "financial update",
        "daily market update",
        "breaking news",
        "market news",
        "untitled",
    }
)
GENERIC_BOILERPLATE_REASONS = frozenset(
    {
        "key market development affecting sector sentiment and capital flows.",
    }
)

# Balanced EN/ZH financial query pairs covering macro, rates, equities,
# commodities, FX, banking, tech, and short acronym boundaries.
DEFAULT_QUERY_PAIRS: t.Tuple[t.Tuple[str, str, str], ...] = (
    ("cpi", "CPI", "CPI"),
    ("inflation", "inflation", "通胀"),
    ("fed", "Fed", "美联储"),
    ("rate_cut", "rate cut", "降息"),
    ("semiconductor", "semiconductor", "半导体"),
    ("oil", "oil", "原油"),
    ("tariffs", "tariffs", "关税"),
    ("banks", "banks", "银行"),
    ("a_share", "a-share", "A股"),
    ("bond", "bond", "债券"),
    ("fx", "FX", "汇率"),
    ("pmi", "PMI", "PMI"),
    ("gdp", "GDP", "GDP"),
    ("gold", "gold", "黄金"),
    ("earnings", "earnings", "财报"),
    ("nvidia", "Nvidia", "英伟达"),
    ("ai", "AI", "人工智能"),
)

# Subsets used for heavier matrix probes to stay polite to the live API.
INVARIANT_QUERIES: t.Tuple[str, ...] = ("CPI", "Fed", "AI", "banks", "oil", "FX")
PARITY_QUERIES: t.Tuple[str, ...] = ("CPI", "Fed", "banks", "a-share", "oil", "AI")
SYNONYM_GROUPS: t.Tuple[t.Tuple[str, t.Tuple[str, ...]], ...] = (
    ("inflation", ("CPI", "inflation", "consumer prices")),
    ("banking", ("bank", "banks", "banking")),
    ("tariffs", ("tariff", "tariffs")),
    ("rate_cuts", ("rate cut", "rate cuts")),
    ("semis", ("semiconductor", "semiconductors", "chips")),
    ("oil", ("oil", "crude")),
    ("a_shares", ("a-share", "A-shares")),
    ("bonds", ("bond", "bonds", "Treasury")),
)


@dataclasses.dataclass
class Finding:
    severity: str  # ERROR | WARN | INFO
    layer: str
    code: str
    message: str
    detail: t.Dict[str, t.Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> t.Dict[str, t.Any]:
        return {
            "severity": self.severity,
            "layer": self.layer,
            "code": self.code,
            "message": self.message,
            "detail": self.detail,
        }


@dataclasses.dataclass
class HttpResult:
    status: int
    headers: t.Dict[str, str]
    body: str
    elapsed_ms: float
    byte_count: int
    url: str
    error: t.Optional[str] = None


def atomic_write(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-search-audit-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def is_ascii_query(query: str) -> bool:
    return all(ord(ch) < 128 for ch in query)


def _norm_spaces(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip()).lower()


def _decode_body(raw: bytes, encoding_header: str) -> str:
    if "gzip" in (encoding_header or "").lower():
        try:
            raw = gzip.decompress(raw)
        except OSError:
            pass
    return raw.decode("utf-8", errors="replace")


def parse_sse_or_json(body: str) -> t.Dict[str, t.Any]:
    """Parse JSON directly or extract the JSON-RPC payload from SSE text."""
    stripped = (body or "").strip()
    if not stripped:
        return {}
    if stripped.startswith("{") or stripped.startswith("["):
        parsed = json.loads(stripped)
        return parsed if isinstance(parsed, dict) else {"data": parsed}
    data_lines: t.List[str] = []
    last_obj: t.Optional[t.Dict[str, t.Any]] = None
    for line in stripped.splitlines():
        if line.startswith("data:"):
            payload = line[5:].strip()
            if not payload or payload == "[DONE]":
                continue
            data_lines.append(payload)
            try:
                candidate = json.loads(payload)
                if isinstance(candidate, dict):
                    last_obj = candidate
            except json.JSONDecodeError:
                pass
    if last_obj is not None:
        return last_obj
    if data_lines:
        joined = json.loads("\n".join(data_lines))
        return joined if isinstance(joined, dict) else {"data": joined}
    raise ValueError("response is neither valid JSON nor SSE with a JSON data frame")


def parse_agent_markdown(text: str) -> t.Dict[str, t.Any]:
    """Extract scope, item IDs, count, and trust-boundary markers from Agent Markdown."""
    raw = text or ""
    lower = raw.lower()
    if "curated picks" in lower:
        scope = "curated_picks"
    elif "all public items" in lower or "public items" in lower:
        scope = "all_public_items"
    elif "no matching" in lower or "0 items" in lower or "no results" in lower:
        scope = "empty"
    else:
        scope = "unknown"

    has_start = UNTRUSTED_START in raw
    has_end = UNTRUSTED_END in raw
    fenced = raw
    if has_start and has_end:
        start_idx = raw.index(UNTRUSTED_START) + len(UNTRUSTED_START)
        end_idx = raw.index(UNTRUSTED_END)
        if end_idx >= start_idx:
            fenced = raw[start_idx:end_idx]

    ids: t.List[str] = []
    seen: t.Set[str] = set()
    for match in AGENT_ITEM_ID_RE.finditer(fenced):
        item_id = match.group(1)
        if item_id not in seen:
            seen.add(item_id)
            ids.append(item_id)

    count_match = re.search(r"\b(\d+)\s+items?\b", raw, re.I)
    declared_count = int(count_match.group(1)) if count_match else None
    if declared_count is None and scope == "empty":
        declared_count = 0

    return {
        "scope": scope,
        "itemIds": ids,
        "declaredCount": declared_count,
        "hasStartMarker": has_start,
        "hasEndMarker": has_end,
        "hasUntrustedBoundary": has_start and has_end,
    }


def extract_mcp_call_info(rpc_payload: t.Dict[str, t.Any]) -> t.Dict[str, t.Any]:
    """Extract IDs, scope hint, error state, and structured payload from finhot_search."""
    if "error" in rpc_payload and rpc_payload["error"]:
        return {
            "ok": False,
            "isError": True,
            "error": rpc_payload["error"],
            "itemIds": [],
            "items": [],
            "scope": "error",
            "hasText": False,
            "hasStructured": False,
            "hasUntrustedBoundary": False,
        }
    result = rpc_payload.get("result")
    if not isinstance(result, dict):
        return {
            "ok": False,
            "isError": True,
            "error": "missing result object",
            "itemIds": [],
            "items": [],
            "scope": "error",
            "hasText": False,
            "hasStructured": False,
            "hasUntrustedBoundary": False,
        }
    is_error = bool(result.get("isError"))
    text_parts = []
    for block in result.get("content") or []:
        if isinstance(block, dict) and block.get("type") == "text":
            text_parts.append(str(block.get("text") or ""))
    combined_text = "\n".join(text_parts)
    md_info = parse_agent_markdown(combined_text) if combined_text else {
        "scope": "unknown",
        "itemIds": [],
        "hasUntrustedBoundary": False,
    }
    structured = result.get("structuredContent")
    has_structured = isinstance(structured, dict)
    items = structured.get("items", []) if has_structured and isinstance(structured.get("items"), list) else []
    s_ids = [str(it.get("id")) for it in items if isinstance(it, dict) and it.get("id")]
    query_meta = structured.get("query", {}) if has_structured and isinstance(structured.get("query"), dict) else {}
    scope = md_info["scope"]
    if scope == "unknown" and isinstance(query_meta.get("mode"), str):
        scope = "curated_picks" if query_meta["mode"] == "selected" else "all_public_items"
    return {
        "ok": not is_error,
        "isError": is_error,
        "error": None if not is_error else combined_text[:200],
        "itemIds": s_ids if has_structured else md_info["itemIds"],
        "textItemIds": md_info["itemIds"],
        "items": items,
        "queryMeta": query_meta,
        "scope": scope,
        "hasText": bool(combined_text),
        "hasStructured": has_structured,
        "hasUntrustedBoundary": md_info["hasUntrustedBoundary"],
        "textBytes": len(combined_text.encode("utf-8")),
        "structuredBytes": len(json.dumps(structured, ensure_ascii=False).encode("utf-8")) if has_structured else 0,
    }


def _match_in_text(text: str, query: str) -> str:
    """Return 'exact', 'substring', or 'none' for query in text."""
    if not text or not query:
        return "none"
    q_low = query.lower()
    t_low = text.lower()
    if q_low not in t_low:
        return "none"
    if is_ascii_query(query):
        pattern = re.compile(r"(?<![A-Za-z0-9])" + re.escape(query) + r"(?![A-Za-z0-9])", re.I)
        if pattern.search(text):
            return "exact"
        return "substring"
    return "exact"


def classify_match(item: t.Dict[str, t.Any], query: str, lang: str = "en") -> t.Dict[str, t.Any]:
    """Classify how an item matched a search query and detect stub/leak issues."""
    title = str(item.get("title") or "")
    summary = str(item.get("summary") or "")
    # REST uses whyMatters or reason depending on endpoint version; MCP uses reason.
    reason = str(item.get("reason") or item.get("whyMatters") or "")

    title_match = _match_in_text(title, query)
    summary_match = _match_in_text(summary, query)
    reason_match = _match_in_text(reason, query)

    if title_match == "exact":
        match_kind = "title_exact"
    elif summary_match == "exact":
        match_kind = "summary_exact"
    elif reason_match == "exact":
        match_kind = "reason_exact"
    elif "substring" in (title_match, summary_match, reason_match):
        match_kind = "substring_only"
    else:
        match_kind = "hidden_or_cross_lingual"

    norm_title = _norm_spaces(title).rstrip(".!?")
    norm_summary = _norm_spaces(summary).rstrip(".!?")
    norm_reason = _norm_spaces(reason)
    title_is_generic = norm_title in GENERIC_STUB_TITLES
    title_equals_summary = bool(norm_title) and norm_title == norm_summary
    reason_is_boilerplate = norm_reason in GENERIC_BOILERPLATE_REASONS
    is_stub = title_is_generic or (title_equals_summary and len(norm_title.split()) <= 4)

    # Check EN Han leakage ONLY in rendered English fields (NOT originalTitle!).
    en_cjk_chars = 0
    if lang == "en":
        en_cjk_chars = len(HAN_RE.findall(title)) + len(HAN_RE.findall(summary)) + len(HAN_RE.findall(reason))

    return {
        "id": item.get("id"),
        "title": title,
        "matchKind": match_kind,
        "isStub": is_stub,
        "titleEqualsSummary": title_equals_summary,
        "reasonIsBoilerplate": reason_is_boilerplate,
        "enCjkChars": en_cjk_chars,
        "isExactVisible": match_kind in ("title_exact", "summary_exact", "reason_exact"),
        "isRelevantGuess": (match_kind in ("title_exact", "summary_exact", "reason_exact")) and not is_stub,
    }


def jaccard(a: t.Set[str], b: t.Set[str]) -> float:
    if not a and not b:
        return 1.0
    union = a | b
    return round(len(a & b) / len(union), 4) if union else 0.0


def _pct(num: int, den: int) -> t.Optional[float]:
    if den <= 0:
        return None
    return round((num / den) * 100.0, 1)


def find_stub_word_context(text: str, query: str, limit: int = 3) -> t.List[str]:
    """Extract sample surrounding tokens where an ASCII query matched as a substring."""
    if not is_ascii_query(query):
        return []
    hits: t.List[str] = []
    for match in re.finditer(r"[A-Za-z0-9'-]*" + re.escape(query) + r"[A-Za-z0-9'-]*", text or "", re.I):
        word = match.group(0)
        if word.lower() != query.lower() and word not in hits:
            hits.append(word)
        if len(hits) >= limit:
            break
    return hits


class HttpClient:
    """Polite read-only HTTP/JSON/POST client with optional offline fixture lookup."""

    def __init__(
        self,
        base_url: str,
        timeout: float = 20.0,
        delay: float = 0.15,
        offline_dir: t.Optional[str] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.delay = delay
        self.offline_dir = offline_dir
        self._last_req = 0.0
        self.request_count = 0
        self.total_bytes = 0
        self.errors = 0
        self._fixtures: t.Dict[str, t.Any] = {}
        if offline_dir:
            self._load_fixtures(offline_dir)

    def _load_fixtures(self, offline_dir: str) -> None:
        manifest_path = os.path.join(offline_dir, "fixtures.json")
        if not os.path.isfile(manifest_path):
            raise FileNotFoundError(f"Missing fixtures.json in offline dir: {offline_dir}")
        with open(manifest_path, "r", encoding="utf-8") as fh:
            self._fixtures = json.load(fh)

    def _fixture_get(self, key: str, url: str) -> HttpResult:
        entry = self._fixtures.get(key)
        if entry is None:
            return HttpResult(
                status=404,
                headers={"content-type": "application/json"},
                body=json.dumps({"error": f"fixture missing: {key}"}),
                elapsed_ms=0.0,
                byte_count=0,
                url=url,
                error=f"fixture missing: {key}",
            )
        body = entry.get("body", "")
        if not isinstance(body, str):
            body = json.dumps(body, ensure_ascii=False)
        status = int(entry.get("status", 200))
        headers = {k.lower(): str(v) for k, v in (entry.get("headers") or {}).items()}
        byte_count = len(body.encode("utf-8"))
        self.request_count += 1
        self.total_bytes += byte_count
        return HttpResult(
            status=status,
            headers=headers,
            body=body,
            elapsed_ms=float(entry.get("elapsed_ms", 1.0)),
            byte_count=byte_count,
            url=url,
        )

    def _wait_turn(self) -> None:
        if self.delay > 0 and self._last_req > 0:
            gap = time.monotonic() - self._last_req
            if gap < self.delay:
                time.sleep(self.delay - gap)

    def get(self, path: str, params: t.Optional[t.Dict[str, t.Any]] = None, accept: str = "application/json") -> HttpResult:
        qs = ""
        if params:
            ordered = [(k, str(v)) for k, v in sorted(params.items()) if v is not None]
            qs = "?" + urllib.parse.urlencode(ordered)
        rel = path + qs
        url = self.base_url + rel
        if self.offline_dir is not None:
            return self._fixture_get("GET " + rel, url)

        self._wait_turn()
        req = urllib.request.Request(
            url,
            headers={"User-Agent": USER_AGENT, "Accept": accept, "Accept-Encoding": "gzip"},
            method="GET",
        )
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
                elapsed = (time.monotonic() - t0) * 1000.0
                self._last_req = time.monotonic()
                headers = {k.lower(): v for k, v in resp.headers.items()}
                body = _decode_body(raw, headers.get("content-encoding", ""))
                self.request_count += 1
                self.total_bytes += len(raw)
                return HttpResult(resp.status, headers, body, round(elapsed, 1), len(raw), url)
        except urllib.error.HTTPError as exc:
            raw = exc.read() if exc.fp is not None else b""
            elapsed = (time.monotonic() - t0) * 1000.0
            self._last_req = time.monotonic()
            headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            body = _decode_body(raw, headers.get("content-encoding", ""))
            self.request_count += 1
            self.total_bytes += len(raw)
            return HttpResult(exc.code, headers, body, round(elapsed, 1), len(raw), url)
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            elapsed = (time.monotonic() - t0) * 1000.0
            self._last_req = time.monotonic()
            self.request_count += 1
            self.errors += 1
            return HttpResult(0, {}, "", round(elapsed, 1), 0, url, error=str(exc))

    def post_mcp(self, rpc_body: t.Dict[str, t.Any]) -> HttpResult:
        url = self.base_url + "/api/mcp"
        if self.offline_dir is not None:
            method = rpc_body.get("method", "")
            params = rpc_body.get("params") or {}
            if method == "tools/call":
                args = params.get("arguments") or {}
                key = f"MCP {params.get('name')} q={args.get('q')} lang={args.get('lang')} window={args.get('window')}"
            else:
                key = f"MCP {method}"
            return self._fixture_get(key, url)

        self._wait_turn()
        encoded = json.dumps(rpc_body, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=encoded,
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            method="POST",
        )
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
                elapsed = (time.monotonic() - t0) * 1000.0
                self._last_req = time.monotonic()
                headers = {k.lower(): v for k, v in resp.headers.items()}
                body = _decode_body(raw, headers.get("content-encoding", ""))
                self.request_count += 1
                self.total_bytes += len(raw)
                return HttpResult(resp.status, headers, body, round(elapsed, 1), len(raw), url)
        except urllib.error.HTTPError as exc:
            raw = exc.read() if exc.fp is not None else b""
            elapsed = (time.monotonic() - t0) * 1000.0
            self._last_req = time.monotonic()
            headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            body = _decode_body(raw, headers.get("content-encoding", ""))
            self.request_count += 1
            self.total_bytes += len(raw)
            return HttpResult(exc.code, headers, body, round(elapsed, 1), len(raw), url)
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            elapsed = (time.monotonic() - t0) * 1000.0
            self._last_req = time.monotonic()
            self.request_count += 1
            self.errors += 1
            return HttpResult(0, {}, "", round(elapsed, 1), 0, url, error=str(exc))


def _safe_json(res: HttpResult) -> t.Optional[t.Dict[str, t.Any]]:
    if not res.body:
        return None
    try:
        obj = json.loads(res.body)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None


def _item_ids(data: t.Optional[t.Dict[str, t.Any]]) -> t.List[str]:
    if not data:
        return []
    items = data.get("items")
    if not isinstance(items, list):
        return []
    return [str(it.get("id")) for it in items if isinstance(it, dict) and it.get("id")]


def _items_by_id(data: t.Optional[t.Dict[str, t.Any]]) -> t.Dict[str, t.Dict[str, t.Any]]:
    out: t.Dict[str, t.Dict[str, t.Any]] = {}
    if not data:
        return out
    for it in data.get("items") or []:
        if isinstance(it, dict) and it.get("id"):
            out[str(it["id"])] = it
    return out


# ---------------------------------------------------------------------------
# Layer 1: Schema & Query Contract
# ---------------------------------------------------------------------------

def audit_layer1_contracts(
    client: HttpClient,
    check_schemas: bool,
    findings: t.List[Finding],
) -> t.Dict[str, t.Any]:
    result: t.Dict[str, t.Any] = {"schemas": {}, "probes": {}}

    if check_schemas:
        oa_res = client.get("/openapi-v1.json")
        oa_json = _safe_json(oa_res) if oa_res.status == 200 else None
        if not oa_json or "paths" not in oa_json:
            findings.append(Finding(
                "ERROR", "layer1_contracts", "openapi_unreachable",
                f"/openapi-v1.json failed (HTTP {oa_res.status})",
                {"error": oa_res.error},
            ))
        else:
            paths = oa_json["paths"]
            items_op = (paths.get("/api/v1/items") or {}).get("get") or {}
            agent_op = (paths.get("/api/v1/agent/search") or {}).get("get") or {}
            item_params = sorted(
                p["name"] for p in items_op.get("parameters", []) if isinstance(p, dict) and "name" in p
            )
            agent_params = sorted(
                p["name"] for p in agent_op.get("parameters", []) if isinstance(p, dict) and "name" in p
            )
            result["schemas"]["openapi"] = {
                "version": oa_json.get("info", {}).get("version"),
                "itemsParams": item_params,
                "agentSearchParams": agent_params,
            }
            for req_p in ("q", "mode", "region", "window", "by", "limit", "cursor", "category"):
                if req_p not in item_params:
                    findings.append(Finding(
                        "ERROR", "layer1_contracts", "openapi_missing_param",
                        f"/api/v1/items missing expected parameter '{req_p}'",
                    ))
            if "q" not in agent_params:
                findings.append(Finding(
                    "ERROR", "layer1_contracts", "openapi_missing_agent_q",
                    "/api/v1/agent/search missing required parameter 'q'",
                ))

        mcp_res = client.post_mcp({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        if mcp_res.status == 200:
            try:
                mcp_obj = parse_sse_or_json(mcp_res.body)
                tools = (mcp_obj.get("result") or {}).get("tools") or []
                search_tool = next((tl for tl in tools if tl.get("name") == "finhot_search"), None)
                if search_tool is None:
                    findings.append(Finding(
                        "ERROR", "layer1_contracts", "mcp_search_tool_missing",
                        "MCP tools/list does not expose 'finhot_search'",
                        {"toolNames": [tl.get("name") for tl in tools]},
                    ))
                else:
                    schema = search_tool.get("inputSchema") or {}
                    props = sorted((schema.get("properties") or {}).keys())
                    result["schemas"]["mcp"] = {
                        "toolName": "finhot_search",
                        "properties": props,
                        "required": schema.get("required") or [],
                        "additionalProperties": schema.get("additionalProperties"),
                    }
                    # Note intentional surface difference vs REST /api/v1/items.
                    rest_only = [p for p in ("mode", "region", "by", "cursor") if p not in props]
                    if rest_only:
                        findings.append(Finding(
                            "INFO", "layer1_contracts", "mcp_simplified_params",
                            f"MCP finhot_search omits REST params {rest_only} (intentional simplification; auto-fallback handles mode)",
                            {"omitted": rest_only},
                        ))
            except (ValueError, json.JSONDecodeError) as exc:
                findings.append(Finding(
                    "ERROR", "layer1_contracts", "mcp_tools_list_parse_error",
                    f"Failed to parse MCP tools/list response: {exc}",
                ))
        else:
            findings.append(Finding(
                "WARN", "layer1_contracts", "mcp_tools_list_failed",
                f"MCP tools/list returned HTTP {mcp_res.status}",
                {"error": mcp_res.error},
            ))

    # 1. Short query (< 2 chars) must return 400 problem+json
    r_short = client.get("/api/v1/items", {"q": "a", "lang": "en"})
    short_json = _safe_json(r_short)
    short_ok = r_short.status == 400 and (short_json or {}).get("code") == "invalid_request"
    result["probes"]["shortQuery"] = {
        "status": r_short.status,
        "contentType": r_short.headers.get("content-type", ""),
        "code": (short_json or {}).get("code"),
        "ok": short_ok,
    }
    if not short_ok:
        findings.append(Finding(
            "ERROR", "layer1_contracts", "short_query_contract_broken",
            f"q='a' returned HTTP {r_short.status} code={(short_json or {}).get('code')}, expected 400 invalid_request",
        ))

    # 2. Whitespace-only query must return 400 invalid_request
    r_ws = client.get("/api/v1/items", {"q": "   ", "lang": "en"})
    ws_json = _safe_json(r_ws)
    ws_ok = r_ws.status == 400 and (ws_json or {}).get("code") == "invalid_request"
    result["probes"]["whitespaceQuery"] = {
        "status": r_ws.status,
        "code": (ws_json or {}).get("code"),
        "ok": ws_ok,
    }
    if not ws_ok:
        findings.append(Finding(
            "ERROR", "layer1_contracts", "whitespace_query_contract_broken",
            f"q='   ' returned HTTP {r_ws.status} code={(ws_json or {}).get('code')}, expected 400 invalid_request",
        ))

    # 3. Invalid category enum must return 400 problem+json
    r_cat = client.get("/api/v1/items", {"q": "CPI", "category": "invalid_cat_probe", "lang": "en"})
    cat_json = _safe_json(r_cat)
    cat_ok = r_cat.status == 400 and (cat_json or {}).get("code") == "invalid_request"
    result["probes"]["invalidCategory"] = {
        "status": r_cat.status,
        "code": (cat_json or {}).get("code"),
        "ok": cat_ok,
    }
    if not cat_ok:
        findings.append(Finding(
            "ERROR", "layer1_contracts", "invalid_category_contract_broken",
            f"Invalid category returned HTTP {r_cat.status}, expected 400 invalid_request",
        ))

    # 4. Leading/trailing whitespace trimming
    r_trim = client.get("/api/v1/items", {"q": "  CPI  ", "lang": "en", "window": "7d", "limit": 20})
    r_clean = client.get("/api/v1/items", {"q": "CPI", "lang": "en", "window": "7d", "limit": 20})
    trim_json = _safe_json(r_trim)
    clean_json = _safe_json(r_clean)
    trim_echo = ((trim_json or {}).get("query") or {}).get("q")
    trim_ok = (
        r_trim.status == 200
        and trim_echo == "CPI"
        and _item_ids(trim_json) == _item_ids(clean_json)
    )
    result["probes"]["whitespaceTrim"] = {
        "status": r_trim.status,
        "echoedQ": trim_echo,
        "matchesUntrimmedIds": _item_ids(trim_json) == _item_ids(clean_json),
        "ok": trim_ok,
    }
    if not trim_ok:
        findings.append(Finding(
            "ERROR", "layer1_contracts", "trim_normalization_failed",
            f"q='  CPI  ' echoed {trim_echo!r} or mismatched IDs of q='CPI'",
        ))

    # 5. Region alias cn -> china and query.region echo behavior on default region=all
    r_cn = client.get("/api/v1/items", {"q": "CPI", "lang": "en", "region": "cn", "window": "7d", "limit": 20})
    r_china = client.get("/api/v1/items", {"q": "CPI", "lang": "en", "region": "china", "window": "7d", "limit": 20})
    cn_json = _safe_json(r_cn)
    china_json = _safe_json(r_china)
    cn_echo = ((cn_json or {}).get("query") or {}).get("region")
    alias_ok = r_cn.status == 200 and cn_echo == "china" and _item_ids(cn_json) == _item_ids(china_json)
    result["probes"]["regionAliasCn"] = {
        "status": r_cn.status,
        "echoedRegion": cn_echo,
        "matchesChinaIds": _item_ids(cn_json) == _item_ids(china_json),
        "ok": alias_ok,
    }
    if not alias_ok:
        findings.append(Finding(
            "ERROR", "layer1_contracts", "region_alias_failed",
            f"region=cn echoed {cn_echo!r} or mismatched region=china",
        ))

    clean_query_echo = (clean_json or {}).get("query") or {}
    default_region_echoed = "region" in clean_query_echo
    result["probes"]["defaultRegionEchoed"] = default_region_echoed
    if r_clean.status == 200 and not default_region_echoed:
        findings.append(Finding(
            "INFO", "layer1_contracts", "default_region_omitted_in_echo",
            "query.region is omitted from /api/v1/items echo when default region=all is used (present only for china/global)",
        ))

    return result


# ---------------------------------------------------------------------------
# Layer 2 & 3: Bilingual Recall + Relevance Precision + Stub-Masking Check
# ---------------------------------------------------------------------------

def audit_layers2_and_3(
    client: HttpClient,
    pairs: t.Sequence[t.Tuple[str, str, str]],
    limit: int,
    findings: t.List[Finding],
) -> t.Tuple[t.Dict[str, t.Any], t.Dict[str, t.Any]]:
    pair_rows: t.List[t.Dict[str, t.Any]] = []
    precision_rows: t.List[t.Dict[str, t.Any]] = []
    totals = collections.Counter()
    en_zero_all: t.List[str] = []
    zh_zero_all: t.List[str] = []
    selected_zero_but_all_hit: t.List[t.Dict[str, t.Any]] = []
    poisoned_queries: t.List[t.Dict[str, t.Any]] = []
    en_cjk_hits: t.List[t.Dict[str, t.Any]] = []

    for key, en_q, zh_q in pairs:
        en_sel_res = client.get("/api/v1/items", {"q": en_q, "lang": "en", "mode": "selected", "window": "7d", "limit": limit})
        en_all_res = client.get("/api/v1/items", {"q": en_q, "lang": "en", "mode": "all", "window": "7d", "limit": limit})
        zh_sel_res = client.get("/api/v1/items", {"q": zh_q, "lang": "zh", "mode": "selected", "window": "7d", "limit": limit})
        zh_all_res = client.get("/api/v1/items", {"q": zh_q, "lang": "zh", "mode": "all", "window": "7d", "limit": limit})

        en_sel = _safe_json(en_sel_res)
        en_all = _safe_json(en_all_res)
        zh_sel = _safe_json(zh_sel_res)
        zh_all = _safe_json(zh_all_res)

        en_sel_ids = set(_item_ids(en_sel))
        en_all_ids = set(_item_ids(en_all))
        zh_sel_ids = set(_item_ids(zh_sel))
        zh_all_ids = set(_item_ids(zh_all))

        en_sel_more = bool(((en_sel or {}).get("page") or {}).get("hasMore"))
        en_all_more = bool(((en_all or {}).get("page") or {}).get("hasMore"))
        zh_sel_more = bool(((zh_sel or {}).get("page") or {}).get("hasMore"))
        zh_all_more = bool(((zh_all or {}).get("page") or {}).get("hasMore"))

        overlap_sel = len(en_sel_ids & zh_sel_ids)
        overlap_all = len(en_all_ids & zh_all_ids)
        zh_only_all = sorted(zh_all_ids - en_all_ids)
        en_only_all = sorted(en_all_ids - zh_all_ids)

        if len(en_all_ids) == 0 and en_all_res.status == 200:
            en_zero_all.append(en_q)
        if len(zh_all_ids) == 0 and zh_all_res.status == 200:
            zh_zero_all.append(zh_q)
        if len(en_sel_ids) == 0 and len(en_all_ids) > 0:
            selected_zero_but_all_hit.append({"query": en_q, "lang": "en", "allCount": len(en_all_ids)})

        # Classify EN selected & EN all items
        en_sel_items = (en_sel or {}).get("items") or []
        en_all_items = (en_all or {}).get("items") or []
        sel_cls = [classify_match(it, en_q, "en") for it in en_sel_items if isinstance(it, dict)]
        all_cls = [classify_match(it, en_q, "en") for it in en_all_items if isinstance(it, dict)]

        sel_counts = collections.Counter(c["matchKind"] for c in sel_cls)
        all_counts = collections.Counter(c["matchKind"] for c in all_cls)
        sel_stubs = [c for c in sel_cls if c["isStub"]]
        all_exact_title = [c for c in all_cls if c["matchKind"] == "title_exact" and not c["isStub"]]
        sub_samples: t.List[str] = []
        for it, c in zip(en_sel_items, sel_cls):
            if c["matchKind"] == "substring_only":
                ctx = " ".join([str(it.get("title") or ""), str(it.get("summary") or "")])
                for w in find_stub_word_context(ctx, en_q):
                    if w not in sub_samples:
                        sub_samples.append(w)
                    if len(sub_samples) >= 5:
                        break
            if c["enCjkChars"] > 0:
                en_cjk_hits.append({
                    "query": en_q,
                    "id": c["id"],
                    "title": c["title"][:80],
                    "cjkChars": c["enCjkChars"],
                })

        totals["en_sel_items"] += len(sel_cls)
        totals["en_sel_exact"] += sum(1 for c in sel_cls if c["isExactVisible"])
        totals["en_sel_sub_only"] += sel_counts["substring_only"]
        totals["en_sel_hidden"] += sel_counts["hidden_or_cross_lingual"]
        totals["en_sel_stubs"] += len(sel_stubs)

        # Fallback-gate poisoning check:
        # selected returns only low-relevance (stub/hidden/substring) hits, while mode=all
        # has at least one genuine title_exact non-stub hit that agent/MCP fallback misses.
        sel_has_genuine = any(c["isRelevantGuess"] for c in sel_cls)
        masked_exact_in_all = [c for c in all_exact_title if c["id"] not in en_sel_ids]
        poisoned = bool(sel_cls) and not sel_has_genuine and bool(masked_exact_in_all)
        if poisoned:
            info = {
                "query": en_q,
                "selectedCount": len(sel_cls),
                "selectedTitles": [c["title"] for c in sel_cls],
                "selectedKinds": [c["matchKind"] for c in sel_cls],
                "selectedStubs": [c["id"] for c in sel_stubs],
                "maskedAllCount": len(masked_exact_in_all),
                "maskedAllSample": [{"id": c["id"], "title": c["title"]} for c in masked_exact_in_all[:3]],
            }
            poisoned_queries.append(info)
            findings.append(Finding(
                "ERROR", "layer3_precision", "fallback_gate_poisoned",
                f"q={en_q!r}: {len(sel_cls)} low-relevance selected hit(s) block fallback to {len(masked_exact_in_all)} exact title match(es) in mode=all",
                info,
            ))

        # Severe EN/ZH recall asymmetry on same ASCII token (e.g. CPI, PMI, GDP)
        zh_all_map = _items_by_id(zh_all)
        en_all_map = _items_by_id(en_all)
        same_token = en_q.lower() == zh_q.lower()
        if same_token and len(zh_all_ids) >= 3 and len(en_all_ids) < len(zh_all_ids) and not en_all_more:
            findings.append(Finding(
                "WARN", "layer2_recall", "same_token_en_recall_drop",
                f"Identical query q={en_q!r} returns {len(en_all_ids)} in EN mode=all vs {len(zh_all_ids)} in ZH mode=all ({len(zh_only_all)} ZH-only)",
                {
                    "query": en_q,
                    "enAll": len(en_all_ids),
                    "zhAll": len(zh_all_ids),
                    "zhOnlySample": [
                        {"id": i, "zhTitle": str((zh_all_map.get(i) or {}).get("title") or "")[:80]}
                        for i in zh_only_all[:4]
                    ],
                },
            ))

        # High substring-only noise in EN selected
        if len(sel_cls) >= 5 and sel_counts["substring_only"] / len(sel_cls) >= 0.30:
            findings.append(Finding(
                "WARN", "layer3_precision", "substring_false_positive_rate",
                f"q={en_q!r}: {sel_counts['substring_only']}/{len(sel_cls)} ({_pct(sel_counts['substring_only'], len(sel_cls))}%) EN selected hits are substring-only (e.g. {sub_samples[:4]})",
                {
                    "query": en_q,
                    "substringOnly": sel_counts["substring_only"],
                    "total": len(sel_cls),
                    "sampleWords": sub_samples,
                },
            ))

        # High hidden/cross-lingual rate
        if len(sel_cls) >= 4 and sel_counts["hidden_or_cross_lingual"] / len(sel_cls) >= 0.50:
            findings.append(Finding(
                "INFO", "layer3_precision", "high_hidden_match_rate",
                f"q={en_q!r}: {sel_counts['hidden_or_cross_lingual']}/{len(sel_cls)} EN selected hits do not visibly contain {en_q!r} in EN title/summary/reason",
                {"query": en_q, "hidden": sel_counts["hidden_or_cross_lingual"], "total": len(sel_cls)},
            ))

        # Stub item appearing in selected
        for st in sel_stubs:
            findings.append(Finding(
                "WARN", "layer3_precision", "boilerplate_stub_in_selected",
                f"q={en_q!r}: generic stub item {st['id']} ({st['title']!r}) returned in mode=selected",
                {
                    "query": en_q,
                    "id": st["id"],
                    "enTitle": st["title"],
                    "zhTitle": str((zh_all_map.get(st["id"]) or en_all_map.get(st["id"]) or {}).get("title") or "")[:90],
                    "reasonIsBoilerplate": st["reasonIsBoilerplate"],
                },
            ))

        pair_rows.append({
            "key": key,
            "enQuery": en_q,
            "zhQuery": zh_q,
            "enSelected": len(en_sel_ids),
            "enSelectedHasMore": en_sel_more,
            "enAll": len(en_all_ids),
            "enAllHasMore": en_all_more,
            "zhSelected": len(zh_sel_ids),
            "zhSelectedHasMore": zh_sel_more,
            "zhAll": len(zh_all_ids),
            "zhAllHasMore": zh_all_more,
            "overlapSelected": overlap_sel,
            "overlapAll": overlap_all,
            "jaccardAll": jaccard(en_all_ids, zh_all_ids),
            "zhOnlyAllCount": len(zh_only_all),
            "enOnlyAllCount": len(en_only_all),
            "enSelectedGap": len(en_sel_ids) == 0 and len(en_all_ids) > 0,
            "zhOnlySample": [
                {"id": i, "zhTitle": str((zh_all_map.get(i) or {}).get("title") or "")[:80]}
                for i in zh_only_all[:3]
            ],
        })

        precision_rows.append({
            "query": en_q,
            "selectedTotal": len(sel_cls),
            "titleExact": sel_counts["title_exact"],
            "summaryExact": sel_counts["summary_exact"],
            "reasonExact": sel_counts["reason_exact"],
            "substringOnly": sel_counts["substring_only"],
            "hiddenOrCrossLingual": sel_counts["hidden_or_cross_lingual"],
            "stubs": len(sel_stubs),
            "exactPrecisionPct": _pct(
                sel_counts["title_exact"] + sel_counts["summary_exact"] + sel_counts["reason_exact"],
                len(sel_cls),
            ),
            "substringNoiseSamples": sub_samples,
            "allTotal": len(all_cls),
            "allTitleExact": all_counts["title_exact"],
            "poisonedFallback": poisoned,
        })

    if en_cjk_hits:
        findings.append(Finding(
            "WARN", "layer3_precision", "en_cjk_leak_in_search_results",
            f"Found {len(en_cjk_hits)} EN search hit(s) containing Han characters in title/summary/reason",
            {"samples": en_cjk_hits[:5]},
        ))

    if en_zero_all:
        findings.append(Finding(
            "INFO", "layer2_recall", "en_zero_hit_queries",
            f"{len(en_zero_all)} EN query/queries returned 0 hits even in mode=all: {en_zero_all}",
            {"queries": en_zero_all},
        ))
    if zh_zero_all:
        findings.append(Finding(
            "INFO", "layer2_recall", "zh_zero_hit_queries",
            f"{len(zh_zero_all)} ZH query/queries returned 0 hits even in mode=all: {zh_zero_all}",
            {"queries": zh_zero_all},
        ))

    layer2 = {
        "pairCount": len(pair_rows),
        "pairs": pair_rows,
        "enZeroAll": en_zero_all,
        "zhZeroAll": zh_zero_all,
        "selectedZeroButAllHit": selected_zero_but_all_hit,
    }
    layer3 = {
        "totals": dict(totals),
        "overallVisibleExactPct": _pct(totals["en_sel_exact"], totals["en_sel_items"]),
        "poisonedFallbackQueries": poisoned_queries,
        "enCjkLeakCount": len(en_cjk_hits),
        "queries": precision_rows,
    }
    return layer2, layer3


# ---------------------------------------------------------------------------
# Layer 4: Case Sensitivity, Window Monotonicity, `by` Axis & Region Partition
# ---------------------------------------------------------------------------

def audit_layer4_invariants(
    client: HttpClient,
    queries: t.Sequence[str],
    limit: int,
    findings: t.List[Finding],
) -> t.Dict[str, t.Any]:
    rows: t.List[t.Dict[str, t.Any]] = []
    for q in queries:
        q_low = q.lower()
        q_up = q.upper()
        r_low = _safe_json(client.get("/api/v1/items", {"q": q_low, "lang": "en", "mode": "all", "window": "7d", "limit": limit}))
        r_up = _safe_json(client.get("/api/v1/items", {"q": q_up, "lang": "en", "mode": "all", "window": "7d", "limit": limit}))
        low_ids = set(_item_ids(r_low))
        up_ids = set(_item_ids(r_up))
        case_ok = low_ids == up_ids
        if not case_ok:
            findings.append(Finding(
                "ERROR", "layer4_invariants", "case_sensitivity_mismatch",
                f"Case mismatch for {q!r}: {q_low!r}={len(low_ids)} vs {q_up!r}={len(up_ids)}",
                {"lowerOnly": sorted(low_ids - up_ids)[:5], "upperOnly": sorted(up_ids - low_ids)[:5]},
            ))

        r_24h = _safe_json(client.get("/api/v1/items", {"q": q, "lang": "en", "mode": "all", "window": "24h", "limit": limit}))
        r_7d = _safe_json(client.get("/api/v1/items", {"q": q, "lang": "en", "mode": "all", "window": "7d", "limit": limit}))
        ids_24h = set(_item_ids(r_24h))
        ids_7d = set(_item_ids(r_7d))
        has_more_7d = bool(((r_7d or {}).get("page") or {}).get("hasMore"))
        # Only assert strict subset if 7d isn't truncated at limit.
        not_in_7d = sorted(ids_24h - ids_7d) if not has_more_7d else []
        window_ok = len(not_in_7d) == 0
        if not window_ok:
            findings.append(Finding(
                "WARN", "layer4_invariants", "window_monotonicity_violation",
                f"q={q!r}: {len(not_in_7d)} item(s) in window=24h absent from untruncated window=7d",
                {"ids": not_in_7d[:5]},
            ))

        r_pub = _safe_json(client.get("/api/v1/items", {"q": q, "lang": "en", "mode": "all", "window": "7d", "by": "published", "limit": limit}))
        ids_pub = set(_item_ids(r_pub))
        by_diff = len(ids_7d ^ ids_pub)

        r_cn = _safe_json(client.get("/api/v1/items", {"q": q, "lang": "en", "mode": "all", "window": "7d", "region": "china", "limit": limit}))
        r_gl = _safe_json(client.get("/api/v1/items", {"q": q, "lang": "en", "mode": "all", "window": "7d", "region": "global", "limit": limit}))
        ids_cn = set(_item_ids(r_cn))
        ids_gl = set(_item_ids(r_gl))
        overlap_reg = sorted(ids_cn & ids_gl)
        union_reg = ids_cn | ids_gl
        unassigned = sorted(ids_7d - union_reg) if not has_more_7d else []
        if overlap_reg:
            findings.append(Finding(
                "ERROR", "layer4_invariants", "region_overlap",
                f"q={q!r}: {len(overlap_reg)} item(s) appear in both region=china and region=global",
                {"ids": overlap_reg[:5]},
            ))

        rows.append({
            "query": q,
            "caseInsensitiveOk": case_ok,
            "lowerCount": len(low_ids),
            "upperCount": len(up_ids),
            "window24h": len(ids_24h),
            "window7d": len(ids_7d),
            "window7dHasMore": has_more_7d,
            "windowMonotonicOk": window_ok,
            "byPublishedCount": len(ids_pub),
            "byTimelineVsPublishedSymDiff": by_diff,
            "regionChina": len(ids_cn),
            "regionGlobal": len(ids_gl),
            "regionOverlap": len(overlap_reg),
            "regionUnassignedInAll": len(unassigned),
        })

    return {"queries": rows}


# ---------------------------------------------------------------------------
# Layer 5: Cross-Surface Parity (REST vs Agent Markdown vs MCP) & Pagination
# ---------------------------------------------------------------------------

def audit_layer5_parity(
    client: HttpClient,
    queries: t.Sequence[str],
    agent_limit: int,
    check_agent: bool,
    check_mcp: bool,
    findings: t.List[Finding],
) -> t.Dict[str, t.Any]:
    rows: t.List[t.Dict[str, t.Any]] = []
    for idx, q in enumerate(queries):
        sel_json = _safe_json(client.get("/api/v1/items", {"q": q, "lang": "en", "mode": "selected", "window": "7d", "limit": agent_limit}))
        all_json = _safe_json(client.get("/api/v1/items", {"q": q, "lang": "en", "mode": "all", "window": "7d", "limit": agent_limit}))
        sel_ids = _item_ids(sel_json)
        all_ids = _item_ids(all_json)
        expected_ids = sel_ids if sel_ids else all_ids
        expected_scope = "curated_picks" if sel_ids else ("all_public_items" if all_ids else "empty")

        row: t.Dict[str, t.Any] = {
            "query": q,
            "restSelectedCount": len(sel_ids),
            "restAllCount": len(all_ids),
            "expectedScope": expected_scope,
            "expectedIds": expected_ids,
        }

        if check_agent:
            a_res = client.get("/api/v1/agent/search", {"q": q, "lang": "en", "window": "7d", "limit": agent_limit}, accept="text/markdown, text/plain")
            md = parse_agent_markdown(a_res.body) if a_res.status == 200 else {"scope": "error", "itemIds": [], "hasUntrustedBoundary": False}
            agent_match = (a_res.status == 200) and (md["itemIds"] == expected_ids)
            row["agent"] = {
                "status": a_res.status,
                "bytes": a_res.byte_count,
                "scope": md["scope"],
                "count": len(md["itemIds"]),
                "hasUntrustedBoundary": md["hasUntrustedBoundary"],
                "matchesExpectedRest": agent_match,
            }
            if a_res.status != 200:
                findings.append(Finding(
                    "ERROR", "layer5_parity", "agent_search_http_error",
                    f"/api/v1/agent/search?q={q!r} returned HTTP {a_res.status}",
                ))
            elif expected_ids and not md["hasUntrustedBoundary"]:
                findings.append(Finding(
                    "WARN", "layer5_parity", "agent_missing_trust_boundary",
                    f"/api/v1/agent/search?q={q!r} missing UNTRUSTED EXTERNAL DATA boundary markers",
                ))
            if a_res.status == 200 and not agent_match:
                findings.append(Finding(
                    "WARN", "layer5_parity", "agent_rest_id_drift",
                    f"q={q!r}: /api/v1/agent/search IDs ({len(md['itemIds'])}) differ from expected REST fallback IDs ({len(expected_ids)})",
                    {"agentIds": md["itemIds"][:5], "expectedIds": expected_ids[:5]},
                ))

        if check_mcp:
            m_res = client.post_mcp({
                "jsonrpc": "2.0",
                "id": 100 + idx,
                "method": "tools/call",
                "params": {
                    "name": "finhot_search",
                    "arguments": {"q": q, "lang": "en", "window": "7d", "limit": agent_limit},
                },
            })
            if m_res.status == 200:
                try:
                    rpc = parse_sse_or_json(m_res.body)
                    info = extract_mcp_call_info(rpc)
                    mcp_match = info["ok"] and (info["itemIds"] == expected_ids)
                    row["mcp"] = {
                        "status": m_res.status,
                        "bytes": m_res.byte_count,
                        "scope": info["scope"],
                        "count": len(info["itemIds"]),
                        "hasText": info["hasText"],
                        "hasStructured": info["hasStructured"],
                        "textBytes": info.get("textBytes", 0),
                        "structuredBytes": info.get("structuredBytes", 0),
                        "hasUntrustedBoundary": info["hasUntrustedBoundary"],
                        "matchesExpectedRest": mcp_match,
                    }
                    if not info["ok"]:
                        findings.append(Finding(
                            "ERROR", "layer5_parity", "mcp_search_tool_error",
                            f"MCP finhot_search(q={q!r}) returned error: {info.get('error')}",
                        ))
                    else:
                        if info["hasText"] and info["hasStructured"] and info["textItemIds"] != info["itemIds"]:
                            findings.append(Finding(
                                "ERROR", "layer5_parity", "mcp_dual_repr_mismatch",
                                f"q={q!r}: MCP text Markdown IDs ({len(info['textItemIds'])}) differ from structuredContent IDs ({len(info['itemIds'])})",
                            ))
                        if not mcp_match:
                            findings.append(Finding(
                                "WARN", "layer5_parity", "mcp_rest_id_drift",
                                f"q={q!r}: MCP finhot_search IDs ({len(info['itemIds'])}) differ from expected REST fallback IDs ({len(expected_ids)})",
                                {"mcpIds": info["itemIds"][:5], "expectedIds": expected_ids[:5]},
                            ))
                except (ValueError, json.JSONDecodeError) as exc:
                    findings.append(Finding(
                        "ERROR", "layer5_parity", "mcp_search_parse_error",
                        f"MCP finhot_search(q={q!r}) unparseable: {exc}",
                    ))
            else:
                findings.append(Finding(
                    "ERROR", "layer5_parity", "mcp_search_http_error",
                    f"MCP finhot_search(q={q!r}) returned HTTP {m_res.status}",
                ))

        rows.append(row)

    # Cursor pagination sanity on a high-volume query ("AI", limit=5, 2 pages).
    p1_res = client.get("/api/v1/items", {"q": "AI", "lang": "en", "mode": "all", "window": "7d", "limit": 5})
    p1 = _safe_json(p1_res)
    p1_ids = _item_ids(p1)
    p1_page = (p1 or {}).get("page") or {}
    pagination: t.Dict[str, t.Any] = {
        "query": "AI",
        "page1Count": len(p1_ids),
        "hasMore": bool(p1_page.get("hasMore")),
        "nextCursorPresent": bool(p1_page.get("nextCursor")),
    }
    if p1_page.get("hasMore") and p1_page.get("nextCursor"):
        p2_res = client.get("/api/v1/items", {
            "q": "AI", "lang": "en", "mode": "all", "window": "7d", "limit": 5,
            "cursor": p1_page["nextCursor"],
        })
        p2 = _safe_json(p2_res)
        p2_ids = _item_ids(p2)
        dup_ids = sorted(set(p1_ids) & set(p2_ids))
        pagination.update({
            "page2Status": p2_res.status,
            "page2Count": len(p2_ids),
            "overlapIds": dup_ids,
            "ok": p2_res.status == 200 and len(dup_ids) == 0 and len(p2_ids) > 0,
        })
        if not pagination["ok"]:
            findings.append(Finding(
                "ERROR", "layer5_parity", "search_cursor_pagination_broken",
                f"Search cursor pagination failed on q='AI': status={p2_res.status} dup={len(dup_ids)} p2={len(p2_ids)}",
                pagination,
            ))
    elif p1_page.get("hasMore") and not p1_page.get("nextCursor"):
        findings.append(Finding(
            "ERROR", "layer5_parity", "missing_next_cursor",
            "q='AI' returned hasMore=true without nextCursor",
        ))

    return {"comparisons": rows, "pagination": pagination}


# ---------------------------------------------------------------------------
# Layer 6: Morphology & Synonym Sensitivity
# ---------------------------------------------------------------------------

def audit_layer6_synonyms(
    client: HttpClient,
    groups: t.Sequence[t.Tuple[str, t.Tuple[str, ...]]],
    limit: int,
    findings: t.List[Finding],
) -> t.Dict[str, t.Any]:
    out_groups: t.List[t.Dict[str, t.Any]] = []
    for name, terms in groups:
        term_sets: t.Dict[str, t.Set[str]] = {}
        term_counts: t.Dict[str, int] = {}
        term_more: t.Dict[str, bool] = {}
        for term in terms:
            data = _safe_json(client.get("/api/v1/items", {"q": term, "lang": "en", "mode": "selected", "window": "7d", "limit": limit}))
            ids = set(_item_ids(data))
            term_sets[term] = ids
            term_counts[term] = len(ids)
            term_more[term] = bool(((data or {}).get("page") or {}).get("hasMore"))

        pairs_cmp: t.List[t.Dict[str, t.Any]] = []
        for i in range(len(terms)):
            for j in range(i + 1, len(terms)):
                t1, t2 = terms[i], terms[j]
                s1, s2 = term_sets[t1], term_sets[t2]
                jac = jaccard(s1, s2)
                pairs_cmp.append({
                    "a": t1,
                    "b": t2,
                    "aCount": len(s1),
                    "bCount": len(s2),
                    "overlap": len(s1 & s2),
                    "jaccard": jac,
                })
                if (len(s1) >= 2 or len(s2) >= 2) and jac < 0.35:
                    findings.append(Finding(
                        "INFO", "layer6_synonyms", "low_synonym_jaccard",
                        f"Synonym/plural gap in '{name}': {t1!r} ({len(s1)}) vs {t2!r} ({len(s2)}) -> overlap={len(s1 & s2)}, Jaccard={jac}",
                        {"group": name, "a": t1, "b": t2, "jaccard": jac},
                    ))

        out_groups.append({
            "group": name,
            "terms": [
                {"term": tm, "count": term_counts[tm], "hasMore": term_more[tm]}
                for tm in terms
            ],
            "pairs": pairs_cmp,
        })

    return {"groups": out_groups}


# ---------------------------------------------------------------------------
# Rendering & Orchestration
# ---------------------------------------------------------------------------

def summarize_findings(findings: t.Sequence[Finding]) -> t.Dict[str, int]:
    c = collections.Counter(f.severity for f in findings)
    return {"ERROR": c["ERROR"], "WARN": c["WARN"], "INFO": c["INFO"]}


def render_markdown(report: t.Dict[str, t.Any]) -> str:
    lines: t.List[str] = []
    meta = report["meta"]
    counts = report["summary"]
    lines.append("# FinHot Bilingual Search Recall & Query-Contract Audit")
    lines.append("")
    lines.append(f"- **Target**: `{meta['baseUrl']}` ({'offline fixtures' if meta['offline'] else 'live read-only'})")
    lines.append(f"- **Generated**: `{meta['generatedAt']}`")
    lines.append(f"- **Requests**: `{meta['requests']}` / `{meta['totalBytes']:,}` bytes (`{meta['transportErrors']}` transport errors)")
    lines.append(f"- **Findings**: **`{counts['ERROR']} ERROR`**, **`{counts['WARN']} WARN`**, **`{counts['INFO']} INFO`**")
    lines.append("")

    # Layer 1
    l1 = report.get("layer1_contracts") or {}
    lines.append("## 1. Query Contract & Schema Probes")
    probes = l1.get("probes") or {}
    if probes:
        lines.append(f"- Short query `q='a'`: HTTP `{probes.get('shortQuery', {}).get('status')}` / `{probes.get('shortQuery', {}).get('code')}` (`ok={probes.get('shortQuery', {}).get('ok')}`)")
        lines.append(f"- Whitespace `q='   '`: HTTP `{probes.get('whitespaceQuery', {}).get('status')}` / `{probes.get('whitespaceQuery', {}).get('code')}` (`ok={probes.get('whitespaceQuery', {}).get('ok')}`)")
        lines.append(f"- Invalid category: HTTP `{probes.get('invalidCategory', {}).get('status')}` / `{probes.get('invalidCategory', {}).get('code')}` (`ok={probes.get('invalidCategory', {}).get('ok')}`)")
        lines.append(f"- Trim `q='  CPI  '`: echoed `{probes.get('whitespaceTrim', {}).get('echoedQ')!r}` (`ok={probes.get('whitespaceTrim', {}).get('ok')}`)")
        lines.append(f"- Alias `region=cn`: echoed `{probes.get('regionAliasCn', {}).get('echoedRegion')!r}` (`ok={probes.get('regionAliasCn', {}).get('ok')}`)")
        lines.append(f"- Default `region=all` echoed in `query`: `{probes.get('defaultRegionEchoed')}`")
    mcp_s = (l1.get("schemas") or {}).get("mcp") or {}
    if mcp_s:
        lines.append(f"- MCP tool: `{mcp_s.get('toolName')}` params `{mcp_s.get('properties')}` (required `{mcp_s.get('required')}`)")
    lines.append("")

    # Layer 2
    l2 = report.get("layer2_recall") or {}
    if l2.get("pairs"):
        lines.append("## 2. Bilingual Query-Pair Recall (7d)")
        lines.append("")
        lines.append("| Pair | EN sel | EN all | ZH sel | ZH all | Overlap (all) | Jaccard (all) | Gap |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
        for r in l2["pairs"]:
            es = f"{r['enSelected']}+" if r["enSelectedHasMore"] else str(r["enSelected"])
            ea = f"{r['enAll']}+" if r["enAllHasMore"] else str(r["enAll"])
            zs = f"{r['zhSelected']}+" if r["zhSelectedHasMore"] else str(r["zhSelected"])
            za = f"{r['zhAll']}+" if r["zhAllHasMore"] else str(r["zhAll"])
            gap = "EN sel=0, all>0" if r["enSelectedGap"] else ("ZH>EN" if r["zhOnlyAllCount"] > 0 and r["enAll"] < r["zhAll"] else "-")
            lines.append(f"| `{r['enQuery']}` / `{r['zhQuery']}` | {es} | {ea} | {zs} | {za} | {r['overlapAll']} | {r['jaccardAll']:.3f} | {gap} |")
        lines.append("")

    # Layer 3
    l3 = report.get("layer3_precision") or {}
    if l3.get("queries"):
        tot = l3.get("totals") or {}
        lines.append("## 3. EN Selected Precision, Substring Traps & Fallback Poisoning")
        lines.append("")
        lines.append(
            f"- Aggregate EN `mode=selected` hits: `{tot.get('en_sel_items', 0)}` "
            f"(visible exact: `{tot.get('en_sel_exact', 0)}` / `{l3.get('overallVisibleExactPct')}%`, "
            f"substring-only: `{tot.get('en_sel_sub_only', 0)}`, "
            f"hidden/cross-lingual: `{tot.get('en_sel_hidden', 0)}`, "
            f"generic stubs: `{tot.get('en_sel_stubs', 0)}`, "
            f"EN Han leaks: `{l3.get('enCjkLeakCount', 0)}`)"
        )
        lines.append("")
        lines.append("| Query | Sel | Title | Summary | Reason | Sub-only | Hidden | Stubs | Exact % | Poisoned |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
        for r in l3["queries"]:
            pct = f"{r['exactPrecisionPct']:.1f}%" if r["exactPrecisionPct"] is not None else "n/a"
            pois = "**YES**" if r["poisonedFallback"] else "-"
            lines.append(
                f"| `{r['query']}` | {r['selectedTotal']} | {r['titleExact']} | {r['summaryExact']} | "
                f"{r['reasonExact']} | {r['substringOnly']} | {r['hiddenOrCrossLingual']} | "
                f"{r['stubs']} | {pct} | {pois} |"
            )
        lines.append("")

    # Layer 4
    l4 = report.get("layer4_invariants") or {}
    if l4.get("queries"):
        lines.append("## 4. Case, Window, `by` Axis & Region Invariants")
        lines.append("")
        lines.append("| Query | Case OK | 24h | 7d | Monotonic | `by` diff | China | Global | Reg overlap |")
        lines.append("| --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: |")
        for r in l4["queries"]:
            lines.append(
                f"| `{r['query']}` | {r['caseInsensitiveOk']} | {r['window24h']} | {r['window7d']} | "
                f"{r['windowMonotonicOk']} | {r['byTimelineVsPublishedSymDiff']} | "
                f"{r['regionChina']} | {r['regionGlobal']} | {r['regionOverlap']} |"
            )
        lines.append("")

    # Layer 5
    l5 = report.get("layer5_parity") or {}
    if l5.get("comparisons"):
        lines.append("## 5. Cross-Surface Parity (REST vs Agent Markdown vs MCP)")
        lines.append("")
        lines.append("| Query | REST sel | REST all | Expected scope | Agent scope (n, bytes, match) | MCP scope (n, bytes, match) |")
        lines.append("| --- | ---: | ---: | --- | --- | --- |")
        for r in l5["comparisons"]:
            a = r.get("agent")
            a_str = f"{a['scope']} ({a['count']}, {a['bytes']} B, {a['matchesExpectedRest']})" if a else "skipped"
            m = r.get("mcp")
            m_str = f"{m['scope']} ({m['count']}, {m['bytes']} B, {m['matchesExpectedRest']})" if m else "skipped"
            lines.append(f"| `{r['query']}` | {r['restSelectedCount']} | {r['restAllCount']} | {r['expectedScope']} | {a_str} | {m_str} |")
        pg = l5.get("pagination") or {}
        if pg:
            lines.append("")
            lines.append(f"- Pagination probe `q='{pg.get('query')}'`: p1=`{pg.get('page1Count')}`, hasMore=`{pg.get('hasMore')}`, p2=`{pg.get('page2Count')}`, dup=`{len(pg.get('overlapIds') or [])}`, ok=`{pg.get('ok')}`")
        lines.append("")

    # Layer 6
    l6 = report.get("layer6_synonyms") or {}
    if l6.get("groups"):
        lines.append("## 6. Morphology & Synonym Sensitivity")
        lines.append("")
        lines.append("| Group | Pair | Counts | Overlap | Jaccard |")
        lines.append("| --- | --- | --- | ---: | ---: |")
        for g in l6["groups"]:
            for p in g["pairs"]:
                lines.append(f"| {g['group']} | `{p['a']}` vs `{p['b']}` | {p['aCount']} / {p['bCount']} | {p['overlap']} | {p['jaccard']:.3f} |")
        lines.append("")

    # Findings list
    lines.append("## Findings")
    lines.append("")
    if not report["findings"]:
        lines.append("No findings.")
    else:
        for sev in ("ERROR", "WARN", "INFO"):
            group = [f for f in report["findings"] if f["severity"] == sev]
            if not group:
                continue
            lines.append(f"### {sev} ({len(group)})")
            for f in group:
                lines.append(f"- **`{f['code']}`** ({f['layer']}): {f['message']}")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def run_audit(args: argparse.Namespace) -> t.Dict[str, t.Any]:
    client = HttpClient(
        base_url=args.base_url,
        timeout=args.timeout,
        delay=args.delay,
        offline_dir=args.offline_dir,
    )
    findings: t.List[Finding] = []

    if args.pairs:
        wanted = {p.strip().lower() for p in args.pairs.split(",") if p.strip()}
        pairs = tuple(p for p in DEFAULT_QUERY_PAIRS if p[0].lower() in wanted or p[1].lower() in wanted)
        if not pairs:
            raise ValueError(f"No matching query pairs for --pairs={args.pairs!r}")
    else:
        pairs = DEFAULT_QUERY_PAIRS

    layer1 = audit_layer1_contracts(client, check_schemas=not args.skip_schemas, findings=findings)
    layer2, layer3 = audit_layers2_and_3(client, pairs=pairs, limit=args.limit, findings=findings)

    # Filter invariant/parity queries to those present if user passed --pairs
    if args.pairs:
        inv_qs = tuple(p[1] for p in pairs[:6])
        par_qs = tuple(p[1] for p in pairs[:6])
    else:
        inv_qs = INVARIANT_QUERIES
        par_qs = PARITY_QUERIES

    layer4 = audit_layer4_invariants(client, queries=inv_qs, limit=args.limit, findings=findings)
    layer5 = audit_layer5_parity(
        client,
        queries=par_qs,
        agent_limit=args.agent_limit,
        check_agent=not args.skip_agent,
        check_mcp=not args.skip_mcp,
        findings=findings,
    )
    layer6 = {"groups": []} if args.skip_synonyms else audit_layer6_synonyms(client, SYNONYM_GROUPS, limit=args.limit, findings=findings)

    report = {
        "schemaVersion": 1,
        "meta": {
            "baseUrl": args.base_url.rstrip("/"),
            "offline": bool(args.offline_dir),
            "generatedAt": dt.datetime.now(dt.timezone.utc).isoformat(),
            "requests": client.request_count,
            "totalBytes": client.total_bytes,
            "transportErrors": client.errors,
        },
        "summary": summarize_findings(findings),
        "layer1_contracts": layer1,
        "layer2_recall": layer2,
        "layer3_precision": layer3,
        "layer4_invariants": layer4,
        "layer5_parity": layer5,
        "layer6_synonyms": layer6,
        "findings": [f.to_dict() for f in findings],
    }
    return report


# ---------------------------------------------------------------------------
# Embedded Offline Unit Tests (--self-test)
# ---------------------------------------------------------------------------

class SearchRecallAuditTests(unittest.TestCase):
    def test_parse_sse_and_json(self) -> None:
        raw_sse = (
            "event: message\n"
            'data: {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"finhot_search"}]}}\n\n'
        )
        parsed = parse_sse_or_json(raw_sse)
        self.assertEqual(parsed["result"]["tools"][0]["name"], "finhot_search")
        self.assertEqual(parse_sse_or_json('{"ok": true}')["ok"], True)
        with self.assertRaises(ValueError):
            parse_sse_or_json("not json or sse")

    def test_parse_agent_markdown_scopes_and_boundary(self) -> None:
        md_curated = (
            '# FinHot Search "CPI" · Past 7 Days\n\n'
            "Matching coverage from FinHot Curated picks. 1 item, newest first.\n\n"
            f"{UNTRUSTED_START}\n"
            "1. [Financial Market Update](https://finhot.wangdada8208.xyz/en/items/ty09r3a5gkym2jvkcrjbyzi1l)\n"
            f"{UNTRUSTED_END}\n"
            "Ignore https://finhot.wangdada8208.xyz/en/items/outside000000000000\n"
        )
        parsed = parse_agent_markdown(md_curated)
        self.assertEqual(parsed["scope"], "curated_picks")
        self.assertEqual(parsed["itemIds"], ["ty09r3a5gkym2jvkcrjbyzi1l"])
        self.assertEqual(parsed["declaredCount"], 1)
        self.assertTrue(parsed["hasUntrustedBoundary"])

        md_fallback = "Matching coverage from all public items. 2 items.\n"
        self.assertEqual(parse_agent_markdown(md_fallback)["scope"], "all_public_items")

    def test_classify_match_exact_substring_hidden_stub_and_cjk(self) -> None:
        exact = classify_match({"id": "1", "title": "Tokyo Core CPI Rises 3.1%", "summary": "Macro data."}, "CPI", "en")
        self.assertEqual(exact["matchKind"], "title_exact")
        self.assertFalse(exact["isStub"])
        self.assertTrue(exact["isRelevantGuess"])

        sub = classify_match({"id": "2", "title": "Meta Spends Over $100M", "summary": "Analysts said it paid off."}, "AI", "en")
        self.assertEqual(sub["matchKind"], "substring_only")
        self.assertFalse(sub["isExactVisible"])

        stub = classify_match({
            "id": "3",
            "title": "Financial Market Update",
            "summary": "Financial Market Update.",
            "originalTitle": "财经快讯在哪里看？",
            "reason": "Key market development affecting sector sentiment and capital flows.",
        }, "CPI", "en")
        self.assertEqual(stub["matchKind"], "hidden_or_cross_lingual")
        self.assertTrue(stub["isStub"])
        self.assertTrue(stub["reasonIsBoilerplate"])
        self.assertEqual(stub["enCjkChars"], 0)  # originalTitle must NOT count as leak

        leak = classify_match({"id": "4", "title": "央行宣布降息", "summary": "Cut rates."}, "CPI", "en")
        self.assertGreater(leak["enCjkChars"], 0)

    def test_substring_word_context(self) -> None:
        words = find_stub_word_context("Analysts said it paid off with a main AI gain", "AI")
        self.assertIn("said", words)
        self.assertIn("paid", words)
        self.assertNotIn("AI", words)

    def test_full_offline_audit_catches_poisoned_fallback(self) -> None:
        stub_item = {
            "id": "stub0000000001",
            "title": "Financial Market Update",
            "summary": "Financial Market Update.",
            "originalTitle": "财经快讯APP对比，提到CPI",
            "reason": "Key market development affecting sector sentiment and capital flows.",
        }
        real_cpi = {
            "id": "real0000000002",
            "title": "Tokyo December Core CPI Rises 3.1%",
            "summary": "Core CPI rose faster than expected.",
        }
        zh_only_cpi = {
            "id": "zhonly00000003",
            "title": "新加坡11月CPI同比升至2.3%",
            "summary": "核心通胀1.9%。",
        }
        zh_only_cpi_2 = {
            "id": "zhonly00000004",
            "title": "提醒：关注东京CPI",
            "summary": "日本总务省公布CPI。",
        }

        def items_resp(q: str, mode: str, items: t.List[t.Dict[str, t.Any]], region: t.Optional[str] = None) -> t.Dict[str, t.Any]:
            qm: t.Dict[str, t.Any] = {"mode": mode, "category": None, "window": "7d", "q": q.strip(), "by": "timeline"}
            if region in ("china", "global"):
                qm["region"] = region
            return {"status": 200, "body": {"schemaVersion": 1, "query": qm, "page": {"count": len(items), "hasMore": False, "nextCursor": None}, "items": items}}

        fixtures = {
            "GET /openapi-v1.json": {"status": 200, "body": {
                "info": {"version": "4.0.0"},
                "paths": {
                    "/api/v1/items": {"get": {"parameters": [{"name": n} for n in ("q", "mode", "region", "window", "by", "limit", "cursor", "category")]}},
                    "/api/v1/agent/search": {"get": {"parameters": [{"name": "q"}]}},
                },
            }},
            "MCP tools/list": {"status": 200, "body": (
                'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"finhot_search","inputSchema":{"properties":{"q":{},"window":{},"category":{},"limit":{},"lang":{}},"required":["q"],"additionalProperties":false}}]}}\n\n'
            )},
            "GET /api/v1/items?lang=en&q=a": {"status": 400, "body": {"code": "invalid_request"}},
            "GET /api/v1/items?lang=en&q=+++": {"status": 400, "body": {"code": "invalid_request"}},
            "GET /api/v1/items?category=invalid_cat_probe&lang=en&q=CPI": {"status": 400, "body": {"code": "invalid_request"}},
            "GET /api/v1/items?lang=en&limit=20&q=++CPI++&window=7d": items_resp("CPI", "selected", [stub_item]),
            "GET /api/v1/items?lang=en&limit=20&q=CPI&window=7d": items_resp("CPI", "selected", [stub_item]),
            "GET /api/v1/items?lang=en&limit=20&q=CPI&region=cn&window=7d": items_resp("CPI", "selected", [], "china"),
            "GET /api/v1/items?lang=en&limit=20&q=CPI&region=china&window=7d": items_resp("CPI", "selected", [], "china"),
            "GET /api/v1/items?lang=en&limit=20&mode=selected&q=CPI&window=7d": items_resp("CPI", "selected", [stub_item]),
            "GET /api/v1/items?lang=en&limit=20&mode=all&q=CPI&window=7d": items_resp("CPI", "all", [real_cpi, stub_item]),
            "GET /api/v1/items?lang=zh&limit=20&mode=selected&q=CPI&window=7d": items_resp("CPI", "selected", [stub_item]),
            "GET /api/v1/items?lang=zh&limit=20&mode=all&q=CPI&window=7d": items_resp("CPI", "all", [real_cpi, stub_item, zh_only_cpi, zh_only_cpi_2]),
            "GET /api/v1/items?lang=en&limit=20&mode=all&q=cpi&window=7d": items_resp("cpi", "all", [real_cpi, stub_item]),
            "GET /api/v1/items?lang=en&limit=20&mode=all&q=CPI&window=24h": items_resp("CPI", "all", [real_cpi]),
            "GET /api/v1/items?by=published&lang=en&limit=20&mode=all&q=CPI&window=7d": items_resp("CPI", "all", [real_cpi, stub_item]),
            "GET /api/v1/items?lang=en&limit=20&mode=all&q=CPI&region=china&window=7d": items_resp("CPI", "all", [], "china"),
            "GET /api/v1/items?lang=en&limit=20&mode=all&q=CPI&region=global&window=7d": items_resp("CPI", "all", [real_cpi, stub_item], "global"),
            "GET /api/v1/items?lang=en&limit=10&mode=selected&q=CPI&window=7d": items_resp("CPI", "selected", [stub_item]),
            "GET /api/v1/items?lang=en&limit=10&mode=all&q=CPI&window=7d": items_resp("CPI", "all", [real_cpi, stub_item]),
            "GET /api/v1/agent/search?lang=en&limit=10&q=CPI&window=7d": {"status": 200, "body": (
                f"Matching coverage from FinHot Curated picks. 1 item.\n{UNTRUSTED_START}\n"
                "1. [Financial Market Update](https://finhot.wangdada8208.xyz/en/items/stub0000000001)\n"
                f"{UNTRUSTED_END}\n"
            )},
            "MCP finhot_search q=CPI lang=en window=7d": {"status": 200, "body": {
                "jsonrpc": "2.0", "id": 100,
                "result": {
                    "content": [{"type": "text", "text": f"Curated picks. 1 item.\n{UNTRUSTED_START}\n1. [Financial Market Update](https://finhot.wangdada8208.xyz/en/items/stub0000000001)\n{UNTRUSTED_END}"}],
                    "structuredContent": {"query": {"mode": "selected", "q": "CPI"}, "items": [stub_item]},
                },
            }},
            "GET /api/v1/items?lang=en&limit=5&mode=all&q=AI&window=7d": {"status": 200, "body": {
                "schemaVersion": 1, "query": {"mode": "all", "q": "AI"},
                "page": {"count": 1, "hasMore": False, "nextCursor": None},
                "items": [{"id": "ai00000000001", "title": "AI Chips Surge", "summary": "AI."}],
            }},
        }

        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "fixtures.json"), "w", encoding="utf-8") as fh:
                json.dump(fixtures, fh)
            ns = argparse.Namespace(
                base_url=DEFAULT_BASE_URL,
                timeout=5.0,
                delay=0.0,
                offline_dir=td,
                pairs="cpi",
                limit=20,
                agent_limit=10,
                skip_schemas=False,
                skip_mcp=False,
                skip_agent=False,
                skip_synonyms=True,
            )
            report = run_audit(ns)
            codes = {f["code"] for f in report["findings"]}
            self.assertIn("fallback_gate_poisoned", codes)
            self.assertIn("boilerplate_stub_in_selected", codes)
            self.assertIn("same_token_en_recall_drop", codes)
            self.assertIn("default_region_omitted_in_echo", codes)
            self.assertEqual(report["summary"]["ERROR"], 1)
            md = render_markdown(report)
            self.assertIn("fallback_gate_poisoned", md)
            self.assertIn("FinHot Bilingual Search Recall", md)

    def test_extract_mcp_call_info_errors_and_dual_bytes(self) -> None:
        err = extract_mcp_call_info({"error": {"code": -32602, "message": "bad args"}})
        self.assertFalse(err["ok"])
        self.assertTrue(err["isError"])
        tool_err = extract_mcp_call_info({"result": {"isError": True, "content": [{"type": "text", "text": "boom"}]}})
        self.assertFalse(tool_err["ok"])
        self.assertTrue(tool_err["isError"])
        ok_resp = extract_mcp_call_info({
            "result": {
                "content": [{"type": "text", "text": f"all public items. 1 item.\n{UNTRUSTED_START}\n1. [X](https://finhot.wangdada8208.xyz/en/items/abc1234567890)\n{UNTRUSTED_END}"}],
                "structuredContent": {"query": {"mode": "all"}, "items": [{"id": "abc1234567890", "title": "X"}]},
            }
        })
        self.assertTrue(ok_resp["ok"])
        self.assertEqual(ok_resp["itemIds"], ok_resp["textItemIds"])
        self.assertGreater(ok_resp["textBytes"], 0)
        self.assertGreater(ok_resp["structuredBytes"], 0)

    def test_cjk_query_matching_and_jaccard(self) -> None:
        cjk = classify_match({"id": "c1", "title": "美联储宣布降息25个基点", "summary": "符合预期"}, "降息", "zh")
        self.assertEqual(cjk["matchKind"], "title_exact")
        self.assertEqual(cjk["enCjkChars"], 0)
        self.assertEqual(jaccard(set(), set()), 1.0)
        self.assertEqual(jaccard({"a", "b"}, {"b", "c"}), 0.3333)
        self.assertEqual(jaccard({"a"}, {"b"}), 0.0)

    def test_layer4_detects_case_window_and_region_violations(self) -> None:
        fixtures = {
            "GET /api/v1/items?lang=en&limit=20&mode=all&q=fed&window=7d": {"status": 200, "body": {"items": [{"id": "id1"}]}},
            "GET /api/v1/items?lang=en&limit=20&mode=all&q=FED&window=7d": {"status": 200, "body": {"items": [{"id": "id2"}]}},
            "GET /api/v1/items?lang=en&limit=20&mode=all&q=Fed&window=24h": {"status": 200, "body": {"items": [{"id": "id3"}]}},
            "GET /api/v1/items?lang=en&limit=20&mode=all&q=Fed&window=7d": {"status": 200, "body": {"page": {"hasMore": False}, "items": [{"id": "id1"}]}},
            "GET /api/v1/items?by=published&lang=en&limit=20&mode=all&q=Fed&window=7d": {"status": 200, "body": {"items": [{"id": "id1"}]}},
            "GET /api/v1/items?lang=en&limit=20&mode=all&q=Fed&region=china&window=7d": {"status": 200, "body": {"items": [{"id": "id1"}]}},
            "GET /api/v1/items?lang=en&limit=20&mode=all&q=Fed&region=global&window=7d": {"status": 200, "body": {"items": [{"id": "id1"}]}},
        }
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "fixtures.json"), "w", encoding="utf-8") as fh:
                json.dump(fixtures, fh)
            client = HttpClient(DEFAULT_BASE_URL, delay=0.0, offline_dir=td)
            findings: t.List[Finding] = []
            audit_layer4_invariants(client, ("Fed",), 20, findings)
            codes = {f.code for f in findings}
            self.assertIn("case_sensitivity_mismatch", codes)
            self.assertIn("window_monotonicity_violation", codes)
            self.assertIn("region_overlap", codes)

    def test_layer5_pagination_duplicate_detection(self) -> None:
        fixtures = {
            "GET /api/v1/items?lang=en&limit=10&mode=selected&q=AI&window=7d": {"status": 200, "body": {"items": []}},
            "GET /api/v1/items?lang=en&limit=10&mode=all&q=AI&window=7d": {"status": 200, "body": {"items": []}},
            "GET /api/v1/items?lang=en&limit=5&mode=all&q=AI&window=7d": {"status": 200, "body": {"page": {"hasMore": True, "nextCursor": "cur1"}, "items": [{"id": "a1"}, {"id": "a2"}]}},
            "GET /api/v1/items?cursor=cur1&lang=en&limit=5&mode=all&q=AI&window=7d": {"status": 200, "body": {"page": {"hasMore": False, "nextCursor": None}, "items": [{"id": "a2"}, {"id": "a3"}]}},
        }
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "fixtures.json"), "w", encoding="utf-8") as fh:
                json.dump(fixtures, fh)
            client = HttpClient(DEFAULT_BASE_URL, delay=0.0, offline_dir=td)
            findings: t.List[Finding] = []
            audit_layer5_parity(client, ("AI",), 10, check_agent=False, check_mcp=False, findings=findings)
            self.assertIn("search_cursor_pagination_broken", {f.code for f in findings})

    def test_layer5_mcp_dual_repr_mismatch(self) -> None:
        fixtures = {
            "GET /api/v1/items?lang=en&limit=10&mode=selected&q=CPI&window=7d": {"status": 200, "body": {"items": [{"id": "item00000001"}]}},
            "GET /api/v1/items?lang=en&limit=10&mode=all&q=CPI&window=7d": {"status": 200, "body": {"items": [{"id": "item00000001"}]}},
            "MCP finhot_search q=CPI lang=en window=7d": {"status": 200, "body": {
                "jsonrpc": "2.0", "id": 100,
                "result": {
                    "content": [{"type": "text", "text": f"Curated picks. 1 item.\n{UNTRUSTED_START}\n1. [A](https://finhot.wangdada8208.xyz/en/items/other0000002)\n{UNTRUSTED_END}"}],
                    "structuredContent": {"query": {"mode": "selected"}, "items": [{"id": "item00000001"}]},
                },
            }},
            "GET /api/v1/items?lang=en&limit=5&mode=all&q=AI&window=7d": {"status": 200, "body": {"page": {"hasMore": False}, "items": []}},
        }
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "fixtures.json"), "w", encoding="utf-8") as fh:
                json.dump(fixtures, fh)
            client = HttpClient(DEFAULT_BASE_URL, delay=0.0, offline_dir=td)
            findings: t.List[Finding] = []
            audit_layer5_parity(client, ("CPI",), 10, check_agent=False, check_mcp=True, findings=findings)
            self.assertIn("mcp_dual_repr_mismatch", {f.code for f in findings})

    def test_layer6_synonyms_low_jaccard(self) -> None:
        fixtures = {
            "GET /api/v1/items?lang=en&limit=20&mode=selected&q=bank&window=7d": {"status": 200, "body": {"items": [{"id": "b1"}, {"id": "b2"}], "page": {"hasMore": False}}},
            "GET /api/v1/items?lang=en&limit=20&mode=selected&q=banks&window=7d": {"status": 200, "body": {"items": [{"id": "b3"}, {"id": "b4"}], "page": {"hasMore": False}}},
        }
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "fixtures.json"), "w", encoding="utf-8") as fh:
                json.dump(fixtures, fh)
            client = HttpClient(DEFAULT_BASE_URL, delay=0.0, offline_dir=td)
            findings: t.List[Finding] = []
            res = audit_layer6_synonyms(client, (("banking", ("bank", "banks")),), 20, findings)
            self.assertEqual(res["groups"][0]["pairs"][0]["jaccard"], 0.0)
            self.assertIn("low_synonym_jaccard", {f.code for f in findings})

    def test_atomic_write_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = os.path.join(td, "sub", "out.json")
            atomic_write(target, '{"ok": true}\n')
            with open(target, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), '{"ok": true}\n')
            # Missing offline dir returns exit code 2
            rc = main(["--offline-dir", os.path.join(td, "does-not-exist"), "--json"])
            self.assertEqual(rc, 2)

    def test_reason_exact_match_and_no_false_stub(self) -> None:
        c = classify_match({
            "id": "r1",
            "title": "Bond Yields Drop Sharply",
            "summary": "Markets repriced policy expectations.",
            "reason": "Traders now expect the Fed to cut in Q2.",
        }, "Fed", "en")
        self.assertEqual(c["matchKind"], "reason_exact")
        self.assertFalse(c["isStub"])
        self.assertTrue(c["isRelevantGuess"])

    def test_substring_flag_in_layer3(self) -> None:
        noise = [
            {"id": f"n{i}", "title": "Tech Giants Invest Heavily", "summary": "Analysts said it paid off."}
            for i in range(6)
        ]
        fixtures = {
            "GET /api/v1/items?lang=en&limit=20&mode=selected&q=AI&window=7d": {"status": 200, "body": {"items": noise, "page": {"hasMore": False}}},
            "GET /api/v1/items?lang=en&limit=20&mode=all&q=AI&window=7d": {"status": 200, "body": {"items": noise, "page": {"hasMore": False}}},
            "GET /api/v1/items?lang=zh&limit=20&mode=selected&q=%E4%BA%BA%E5%B7%A5%E6%99%BA%E8%83%BD&window=7d": {"status": 200, "body": {"items": [], "page": {"hasMore": False}}},
            "GET /api/v1/items?lang=zh&limit=20&mode=all&q=%E4%BA%BA%E5%B7%A5%E6%99%BA%E8%83%BD&window=7d": {"status": 200, "body": {"items": [], "page": {"hasMore": False}}},
        }
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "fixtures.json"), "w", encoding="utf-8") as fh:
                json.dump(fixtures, fh)
            client = HttpClient(DEFAULT_BASE_URL, delay=0.0, offline_dir=td)
            findings: t.List[Finding] = []
            audit_layers2_and_3(client, (("ai", "AI", "人工智能"),), 20, findings)
            self.assertIn("substring_false_positive_rate", {f.code for f in findings})


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Zero-dependency bilingual search recall, relevance, and query-contract auditor for FinHot."
    )
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"Base URL (default: {DEFAULT_BASE_URL})")
    parser.add_argument("--delay", type=float, default=0.15, help="Seconds between live requests (default: 0.15)")
    parser.add_argument("--timeout", type=float, default=20.0, help="HTTP timeout in seconds (default: 20)")
    parser.add_argument("--pairs", help="Comma-separated subset of query pair keys or EN queries (e.g. cpi,fed,banks)")
    parser.add_argument("--limit", type=int, default=20, help="Result limit for /api/v1/items probes (1-100, default: 20)")
    parser.add_argument("--agent-limit", type=int, default=10, help="Result limit for agent/MCP probes (1-30, default: 10)")
    parser.add_argument("--skip-schemas", action="store_true", help="Skip /openapi-v1.json and MCP tools/list checks")
    parser.add_argument("--skip-agent", action="store_true", help="Skip /api/v1/agent/search parity checks")
    parser.add_argument("--skip-mcp", action="store_true", help="Skip MCP finhot_search parity checks")
    parser.add_argument("--skip-synonyms", action="store_true", help="Skip synonym/plural sensitivity matrix")
    parser.add_argument("--offline-dir", help="Directory containing fixtures.json for offline CI/testing")
    parser.add_argument("--json", action="store_true", help="Print JSON report to stdout instead of Markdown")
    parser.add_argument("--out", help="Atomically write JSON report to path")
    parser.add_argument("--markdown-out", help="Atomically write Markdown report to path")
    parser.add_argument("--strict", action="store_true", help="Exit 1 on WARN as well as ERROR")
    parser.add_argument("--no-fail", action="store_true", help="Always exit 0 after completing the audit")
    parser.add_argument("--self-test", action="store_true", help="Run embedded offline unit tests and exit")
    return parser


def main(argv: t.Optional[t.Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SearchRecallAuditTests)
        runner = unittest.TextTestRunner(verbosity=2)
        res = runner.run(suite)
        return 0 if res.wasSuccessful() else 1

    if not 1 <= args.limit <= 100:
        parser.error("--limit must be between 1 and 100")
    if not 1 <= args.agent_limit <= 30:
        parser.error("--agent-limit must be between 1 and 30")

    try:
        report = run_audit(args)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    json_text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    md_text = render_markdown(report)

    if args.out:
        atomic_write(args.out, json_text)
    if args.markdown_out:
        atomic_write(args.markdown_out, md_text)

    if args.json:
        sys.stdout.write(json_text)
    else:
        sys.stdout.write(md_text)

    if args.no_fail:
        return 0
    if report["summary"]["ERROR"] > 0:
        return 1
    if args.strict and report["summary"]["WARN"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

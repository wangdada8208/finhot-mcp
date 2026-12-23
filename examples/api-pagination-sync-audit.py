#!/usr/bin/env python3
"""Audit FinHot REST API v1 pagination, filters, sync cursors, and ETag consistency.

Zero dependencies (Python 3.8+ standard library only). This read-only auditor
tests behavioral contracts that static OpenAPI schema validators, cache header
auditors, and RSS parity checkers do not cover:

  1. Cursor pagination invariants (/api/v1/items): page.count parity, limit
     bounds, zero duplicate IDs across pages, monotonic sort order for both
     by=timeline (discoveredAt desc) and by=published (publishedAt desc),
     hasMore/nextCursor agreement, opaque cursor uniqueness, tail termination,
     and invalid/tampered cursor & boundary limit problem+json error contracts.
  2. Filter, facet, and search predicate invariants (/api/v1/items):
     mode=selected vs mode=all monotonicity, category exact-match enforcement,
     window=24h/7d timestamp bounds, region=china vs region=global disjointness
     and union coverage vs region=all, bilingual q= search hit relevance,
     short-query (q=a) validation, and query-echo fidelity.
  3. Selected-set snapshot & incremental changes sync contract: multi-page
     /api/v1/selected/snapshot walking via opaque page tokens, fields=minimal
     vs fields=default projection savings, live /api/v1/selected/changes follow
     with valid cursor, and 409 snapshot_required enforcement on missing,
     garbage, tampered, wrong-kind (nextPage), and cross-endpoint (items)
     cursors, plus X-Request-Id <-> problem.requestId correlation.
  4. Cross-endpoint referential integrity & report pagination:
     /api/v1/hot-topics minimal vs default projection & rank contiguity,
     storyId resolution via /api/v1/stories/{publicId} (200 or 308 redirect),
     unknown story 404 problem+json check, and dailies/weeklies/monthlies list
     ordering, /latest agreement, /{period} parity, and invalid-period errors.
  5. Bilingual API payload parity & Han-boundary check: verifies links.aihot
     and attribution.url locale prefixes (/en/ vs /), measures EN/ZH ID overlap
     across items/hot-topics/snapshot, and flags unexpected Han characters in
     translated EN fields (excluding documented source.name & originalTitle).
  6. Parameterized ETag distinctness, 304 revalidation & envelope metrics:
     probes single-parameter pairs (lang, limit, mode, region, window, fields,
     by) to catch ETag collisions across distinct response bodies, verifies
     If-None-Match 304 Not Modified with 0-byte body, checks Content-Type and
     schemaVersion, and summarizes payload byte efficiency and latency.

Read-only GET only. HTTPS enforced by default (--allow-http to opt in). Never
modifies remote state or prints credentials.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import json
import os
import re
import statistics
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

DEFAULT_BASE = "https://finhot.wangdada8208.xyz"
DEFAULT_TIMEOUT = 20.0
MAX_ALLOWED_TIMEOUT = 60.0
DEFAULT_MAX_PAGES = 3
MAX_ALLOWED_PAGES = 10
DEFAULT_LIMIT = 5
MAX_ALLOWED_LIMIT = 50
MAX_BODY_BYTES = 4 * 1024 * 1024
UA = "finhot-mcp-api-pagination-sync-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

HAN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
ISO_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$"
)
WINDOW_SECONDS = {
    "24h": 24 * 3600,
    "7d": 7 * 24 * 3600,
}
WINDOW_SKEW_TOLERANCE_SEC = 3600
REPORT_KINDS = (
    ("dailies", "date", "2099-99-99"),
    ("weeklies", "week", "not-a-week"),
    ("monthlies", "month", "2026-13"),
)
ALLOWED_CATEGORIES = (
    "macro",
    "market",
    "company",
    "capital",
    "industry",
    "regulation",
    "opinion",
)
# Brand / proper-noun strings explicitly permitted in English fields.
ALLOWED_EN_HAN_TOKENS = ("财联社", "华尔街见闻", "东方财富", "金融热榜")


class AuditConfigError(ValueError):
    """Raised on invalid CLI arguments or unsafe target configuration."""


@dataclasses.dataclass
class HttpResult:
    url: str
    path_and_query: str
    status: int
    headers: Dict[str, str]
    body: bytes
    elapsed_ms: float
    error: Optional[str] = None
    truncated: bool = False

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    @property
    def content_type(self) -> str:
        return self.header("content-type").split(";", 1)[0].strip().lower()

    @property
    def etag(self) -> str:
        return self.header("etag").strip()

    @property
    def request_id(self) -> str:
        return self.header("x-request-id").strip()

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.body).hexdigest()

    def json_data(self) -> Tuple[Optional[Any], Optional[str]]:
        if not self.body:
            return None, "empty body"
        try:
            return json.loads(self.body.decode("utf-8")), None
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, str(exc)


@dataclasses.dataclass
class Finding:
    severity: str  # ERROR, WARN, INFO
    code: str
    section: str
    message: str
    endpoint: str = ""
    details: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "severity": self.severity,
            "code": self.code,
            "section": self.section,
            "message": self.message,
        }
        if self.endpoint:
            out["endpoint"] = self.endpoint
        if self.details:
            out["details"] = self.details
        return out


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable automatic redirects so 301/302/307/308 contracts stay observable."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def normalize_base(raw: str, allow_http: bool = False) -> str:
    value = raw.strip().rstrip("/")
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme not in ("https", "http"):
        raise AuditConfigError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if parsed.scheme == "http" and not allow_http:
        raise AuditConfigError(
            "HTTP target blocked by default; pass --allow-http to opt in."
        )
    if not parsed.netloc:
        raise AuditConfigError(f"Base URL missing host: {raw!r}")
    if parsed.username or parsed.password:
        raise AuditConfigError("Credentials in base URL are forbidden.")
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")


def build_url(base: str, path: str, params: Optional[Sequence[Tuple[str, Any]]] = None) -> Tuple[str, str]:
    clean_path = path if path.startswith("/") else "/" + path
    if params:
        encoded = urllib.parse.urlencode(
            [(k, str(v)) for k, v in params if v is not None],
            doseq=True,
            safe=":,.-_",
        )
        pq = f"{clean_path}?{encoded}"
    else:
        pq = clean_path
    return f"{base}{pq}", pq


def parse_iso_ts(value: Any) -> Optional[dt.datetime]:
    if not isinstance(value, str):
        return None
    m = ISO_TS_RE.match(value.strip())
    if not m:
        return None
    date_part, time_part, frac_part, tz_part = m.groups()
    micro = int((frac_part or "").ljust(6, "0")[:6])
    tz_norm = "+00:00" if tz_part == "Z" else tz_part
    try:
        return dt.datetime.fromisoformat(f"{date_part}T{time_part}.{micro:06d}{tz_norm}")
    except ValueError:
        return None


def count_han(text: str) -> int:
    return len(HAN_RE.findall(text))


def strip_allowed_han(text: str) -> str:
    cleaned = text
    for tok in ALLOWED_EN_HAN_TOKENS:
        cleaned = cleaned.replace(tok, "")
    return cleaned


def mutate_opaque_token(token: str) -> str:
    """Flip one payload character after the version prefix while preserving format."""
    if not token:
        return "tampered-token"
    if "." in token:
        prefix, rest = token.split(".", 1)
        if not rest:
            return f"{prefix}.X"
        idx = min(len(rest) - 1, max(0, len(rest) // 2))
        ch = rest[idx]
        replacement = "B" if ch != "B" else "C"
        return f"{prefix}.{rest[:idx]}{replacement}{rest[idx + 1:]}"
    replacement = "B" if token[-1] != "B" else "C"
    return token[:-1] + replacement


def _read_bounded(stream: Any, limit: int = MAX_BODY_BYTES) -> Tuple[bytes, bool]:
    chunks: List[bytes] = []
    total = 0
    truncated = False
    while True:
        chunk = stream.read(min(65536, limit - total + 1))
        if not chunk:
            break
        if total + len(chunk) > limit:
            chunks.append(chunk[: max(0, limit - total)])
            truncated = True
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks), truncated


def _lower_headers(raw_headers: Any) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if raw_headers is None:
        return out
    items = raw_headers.items() if hasattr(raw_headers, "items") else raw_headers
    for k, v in items:
        lk = str(k).lower()
        if lk in out:
            out[lk] = f"{out[lk]}, {v}"
        else:
            out[lk] = str(v)
    return out


class HttpFetcher:
    """Read-only HTTP GET fetcher with bounded reads and telemetry recording."""

    def __init__(self, base: str, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.base = base
        self.timeout = timeout
        self.opener = urllib.request.build_opener(_NoRedirectHandler())
        self.history: List[Dict[str, Any]] = []

    def get(
        self,
        path: str,
        params: Optional[Sequence[Tuple[str, Any]]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> HttpResult:
        url, pq = build_url(self.base, path, params)
        req_headers = {
            "User-Agent": UA,
            "Accept": "application/json, application/problem+json",
            "Accept-Encoding": "identity",
        }
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(url, headers=req_headers, method="GET")
        t0 = time.monotonic()
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                body, truncated = _read_bounded(resp)
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                result = HttpResult(
                    url=url,
                    path_and_query=pq,
                    status=resp.status,
                    headers=_lower_headers(resp.headers),
                    body=body,
                    elapsed_ms=elapsed_ms,
                    truncated=truncated,
                )
        except urllib.error.HTTPError as exc:
            body, truncated = _read_bounded(exc) if exc.fp is not None else (b"", False)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            result = HttpResult(
                url=url,
                path_and_query=pq,
                status=int(exc.code),
                headers=_lower_headers(exc.headers),
                body=body,
                elapsed_ms=elapsed_ms,
                truncated=truncated,
            )
        except Exception as exc:
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            result = HttpResult(
                url=url,
                path_and_query=pq,
                status=0,
                headers={},
                body=b"",
                elapsed_ms=elapsed_ms,
                error=f"{type(exc).__name__}: {exc}",
            )
        self._record(result, req_headers)
        return result

    def _record(self, res: HttpResult, req_headers: Dict[str, str]) -> None:
        self.history.append(
            {
                "path": res.path_and_query,
                "status": res.status,
                "bytes": len(res.body),
                "elapsedMs": round(res.elapsed_ms, 1),
                "contentType": res.content_type,
                "etag": res.etag,
                "cfCache": res.header("cf-cache-status"),
                "conditional": "If-None-Match" in req_headers,
                "error": res.error,
            }
        )


class OfflineFixtureFetcher:
    """Deterministic fetcher backed by a JSON fixture file in --offline-dir.

    Fixture format (`fixtures.json`):
      {
        "responses": [
          {
            "key": "/api/v1/items?limit=5&lang=en",
            "status": 200,
            "headers": {"content-type": "application/json", "etag": "W/\"e1\""},
            "body": {...}  // dict/list serialized as JSON, or string for raw text
          }
        ],
        "conditional": {
          "W/\"e1\"": {"status": 304, "headers": {"etag": "W/\"e1\""}, "body": ""}
        }
      }
    """

    def __init__(self, base: str, offline_dir: str) -> None:
        self.base = base
        self.offline_dir = offline_dir
        self.history: List[Dict[str, Any]] = []
        fixture_path = os.path.join(offline_dir, "fixtures.json")
        if not os.path.isfile(fixture_path):
            raise AuditConfigError(f"Offline fixture file not found: {fixture_path}")
        with open(fixture_path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        self.routes: Dict[str, Dict[str, Any]] = {}
        for entry in raw.get("responses", []):
            key = str(entry["key"])
            self.routes[key] = entry
        self.conditional: Dict[str, Dict[str, Any]] = raw.get("conditional", {})
        self.now_iso: Optional[str] = raw.get("now")

    def get(
        self,
        path: str,
        params: Optional[Sequence[Tuple[str, Any]]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> HttpResult:
        url, pq = build_url(self.base, path, params)
        inm = (headers or {}).get("If-None-Match", "")
        if inm:
            cond = self.conditional.get(f"{pq}|{inm}") or self.conditional.get(inm)
            if cond is not None:
                body_bytes = _encode_fixture_body(cond.get("body", ""))
                res = HttpResult(
                    url=url,
                    path_and_query=pq,
                    status=int(cond.get("status", 304)),
                    headers=_lower_headers(cond.get("headers", {})),
                    body=body_bytes,
                    elapsed_ms=1.0,
                )
                self._record(res, True)
                return res
        entry = self.routes.get(pq)
        if entry is None:
            # Also allow matching by canonical sorted query params.
            entry = self._lookup_sorted_query(pq)
        if entry is None:
            res = HttpResult(
                url=url,
                path_and_query=pq,
                status=404,
                headers={"content-type": "application/problem+json", "x-request-id": "offline-missing"},
                body=json.dumps(
                    {
                        "type": "/problems/not-found",
                        "title": "Fixture not found",
                        "status": 404,
                        "detail": f"No offline fixture for {pq}",
                        "code": "fixture_missing",
                        "requestId": "offline-missing",
                    }
                ).encode("utf-8"),
                elapsed_ms=0.5,
            )
            self._record(res, bool(inm))
            return res
        body_bytes = _encode_fixture_body(entry.get("body", ""))
        res = HttpResult(
            url=url,
            path_and_query=pq,
            status=int(entry.get("status", 200)),
            headers=_lower_headers(entry.get("headers", {})),
            body=body_bytes,
            elapsed_ms=float(entry.get("elapsedMs", 1.5)),
        )
        self._record(res, bool(inm))
        return res

    def _lookup_sorted_query(self, pq: str) -> Optional[Dict[str, Any]]:
        parsed = urllib.parse.urlsplit(pq)
        target_q = sorted(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
        for k, v in self.routes.items():
            kp = urllib.parse.urlsplit(k)
            if kp.path == parsed.path:
                kq = sorted(urllib.parse.parse_qsl(kp.query, keep_blank_values=True))
                if kq == target_q:
                    return v
        return None

    def _record(self, res: HttpResult, conditional: bool) -> None:
        self.history.append(
            {
                "path": res.path_and_query,
                "status": res.status,
                "bytes": len(res.body),
                "elapsedMs": round(res.elapsed_ms, 1),
                "contentType": res.content_type,
                "etag": res.etag,
                "cfCache": res.header("cf-cache-status"),
                "conditional": conditional,
                "error": res.error,
            }
        )


def _encode_fixture_body(body: Any) -> bytes:
    if isinstance(body, (dict, list)):
        return json.dumps(body, ensure_ascii=False).encode("utf-8")
    if isinstance(body, bytes):
        return body
    return str(body).encode("utf-8")


def check_problem_response(
    res: HttpResult,
    section: str,
    expected_statuses: Sequence[int],
    findings: List[Finding],
    expected_code: Optional[str] = None,
    label: str = "",
) -> bool:
    """Validate RFC 9457 / application/problem+json error response contract."""
    prefix = f"{label}: " if label else ""
    if res.error:
        findings.append(
            Finding("ERROR", "network_error", section, f"{prefix}{res.error}", res.path_and_query)
        )
        return False
    if res.status not in expected_statuses:
        findings.append(
            Finding(
                "ERROR",
                "unexpected_error_status",
                section,
                f"{prefix}expected HTTP {list(expected_statuses)}, got {res.status}",
                res.path_and_query,
                {"actualStatus": res.status, "expectedStatuses": list(expected_statuses)},
            )
        )
        return False
    if res.content_type != "application/problem+json":
        findings.append(
            Finding(
                "WARN",
                "error_content_type",
                section,
                f"{prefix}expected application/problem+json, got {res.content_type!r}",
                res.path_and_query,
            )
        )
    data, err = res.json_data()
    if err or not isinstance(data, dict):
        findings.append(
            Finding(
                "ERROR",
                "invalid_problem_json",
                section,
                f"{prefix}invalid JSON error body: {err or type(data).__name__}",
                res.path_and_query,
            )
        )
        return False
    for key in ("type", "title", "status", "detail"):
        if key not in data:
            findings.append(
                Finding(
                    "WARN",
                    "problem_missing_field",
                    section,
                    f"{prefix}problem+json missing field {key!r}",
                    res.path_and_query,
                )
            )
    if data.get("status") != res.status:
        findings.append(
            Finding(
                "ERROR",
                "problem_status_mismatch",
                section,
                f"{prefix}problem.status={data.get('status')} != HTTP {res.status}",
                res.path_and_query,
            )
        )
    if expected_code and data.get("code") != expected_code:
        findings.append(
            Finding(
                "WARN",
                "problem_code_mismatch",
                section,
                f"{prefix}expected code={expected_code!r}, got {data.get('code')!r}",
                res.path_and_query,
            )
        )
    if res.request_id and data.get("requestId") and res.request_id != data.get("requestId"):
        findings.append(
            Finding(
                "ERROR",
                "request_id_mismatch",
                section,
                f"{prefix}X-Request-Id {res.request_id!r} != body.requestId {data.get('requestId')!r}",
                res.path_and_query,
            )
        )
    elif res.request_id and not data.get("requestId"):
        findings.append(
            Finding(
                "INFO",
                "request_id_body_absent",
                section,
                f"{prefix}X-Request-Id present ({res.request_id}) but body.requestId omitted",
                res.path_and_query,
            )
        )
    return True


def check_json_ok(
    res: HttpResult,
    section: str,
    findings: List[Finding],
    check_schema_version: bool = True,
) -> Optional[Dict[str, Any]]:
    if res.error:
        findings.append(
            Finding("ERROR", "network_error", section, res.error, res.path_and_query)
        )
        return None
    if res.status != 200:
        findings.append(
            Finding(
                "ERROR",
                "unexpected_http_status",
                section,
                f"expected HTTP 200, got {res.status}",
                res.path_and_query,
                {"status": res.status},
            )
        )
        return None
    if res.content_type != "application/json":
        findings.append(
            Finding(
                "WARN",
                "unexpected_content_type",
                section,
                f"expected application/json, got {res.content_type!r}",
                res.path_and_query,
            )
        )
    if res.truncated:
        findings.append(
            Finding(
                "ERROR",
                "response_truncated",
                section,
                f"response exceeded {MAX_BODY_BYTES} byte safety limit",
                res.path_and_query,
            )
        )
        return None
    data, err = res.json_data()
    if err or not isinstance(data, dict):
        findings.append(
            Finding(
                "ERROR",
                "invalid_json",
                section,
                f"invalid JSON object: {err or type(data).__name__}",
                res.path_and_query,
            )
        )
        return None
    if check_schema_version and data.get("schemaVersion") != 1:
        findings.append(
            Finding(
                "WARN",
                "schema_version_unexpected",
                section,
                f"expected schemaVersion=1, got {data.get('schemaVersion')!r}",
                res.path_and_query,
            )
        )
    return data


def _record_etag(
    registry: Dict[str, List[Tuple[str, str]]],
    res: HttpResult,
) -> None:
    if res.status == 200 and res.etag and not res.error:
        registry.setdefault(res.etag, []).append((res.path_and_query, res.sha256))


def _check_link_locale(
    url: Any,
    lang: str,
    base_host: str,
    section: str,
    field: str,
    endpoint: str,
    findings: List[Finding],
) -> bool:
    if not isinstance(url, str) or not url:
        return False
    parsed = urllib.parse.urlparse(url)
    if parsed.netloc and parsed.netloc.lower() != base_host.lower():
        return True
    path = parsed.path or "/"
    is_en_path = path == "/en" or path.startswith("/en/")
    if lang == "en" and not is_en_path:
        findings.append(
            Finding(
                "ERROR",
                "locale_link_mismatch",
                section,
                f"lang=en {field} missing /en/ prefix: {url}",
                endpoint,
            )
        )
        return False
    if lang == "zh" and is_en_path:
        findings.append(
            Finding(
                "ERROR",
                "locale_link_mismatch",
                section,
                f"lang=zh {field} unexpectedly has /en/ prefix: {url}",
                endpoint,
            )
        )
        return False
    return True


def _extract_search_token(title: str, lang: str) -> str:
    if lang == "zh":
        # Pick a clean 2-3 character Han slice from title.
        runs = re.findall(r"[\u4e00-\u9fff]{2,4}", title)
        if runs:
            return runs[0][:2]
        return "美元"
    words = [w for w in re.findall(r"[A-Za-z][A-Za-z0-9]{3,}", title) if w.lower() not in ("with", "from", "that", "this", "into", "over", "after", "under", "amid", "says", "warns", "report", "could", "will", "more", "than")]
    return words[0] if words else "dollar"


def audit_items_pagination(
    fetcher: Any,
    max_pages: int,
    limit: int,
    findings: List[Finding],
    etag_registry: Dict[str, List[Tuple[str, str]]],
) -> Dict[str, Any]:
    """Layer 1: Walk /api/v1/items cursor pagination across modes and sort keys."""
    section = "pagination"
    walks: List[Dict[str, Any]] = []
    first_item_by_lang: Dict[str, Dict[str, Any]] = {}
    sample_cursor: Optional[str] = None
    sample_items_by_lang: Dict[str, List[Dict[str, Any]]] = {}

    scenarios = [
        ("selected", "timeline", "en"),
        ("selected", "published", "en"),
        ("all", "timeline", "en"),
        ("selected", "timeline", "zh"),
    ]
    for mode, by_key, lang in scenarios:
        ts_field = "discoveredAt" if by_key == "timeline" else "publishedAt"
        seen_ids: Set[str] = set()
        seen_cursors: Set[str] = set()
        dup_ids: List[str] = []
        order_violations = 0
        cursor: Optional[str] = None
        pages_fetched = 0
        total_items = 0
        last_ts: Optional[dt.datetime] = None
        prev_has_more = False
        collected: List[Dict[str, Any]] = []
        terminated_cleanly = False
        first_etag = ""

        for page_idx in range(1, max_pages + 1):
            params: List[Tuple[str, Any]] = [
                ("mode", mode),
                ("by", by_key),
                ("window", "7d"),
                ("limit", limit),
                ("lang", lang),
            ]
            if cursor is not None:
                params.append(("cursor", cursor))
            res = fetcher.get("/api/v1/items", params=params)
            _record_etag(etag_registry, res)
            if page_idx == 1:
                first_etag = res.etag
            data = check_json_ok(res, section, findings)
            if data is None:
                break
            pages_fetched += 1
            items = data.get("items")
            page_meta = data.get("page")
            if not isinstance(items, list) or not isinstance(page_meta, dict):
                findings.append(
                    Finding(
                        "ERROR",
                        "items_envelope_invalid",
                        section,
                        "expected list 'items' and object 'page'",
                        res.path_and_query,
                    )
                )
                break
            if page_meta.get("count") != len(items):
                findings.append(
                    Finding(
                        "ERROR",
                        "page_count_mismatch",
                        section,
                        f"page.count={page_meta.get('count')} != len(items)={len(items)}",
                        res.path_and_query,
                    )
                )
            if len(items) > limit:
                findings.append(
                    Finding(
                        "ERROR",
                        "page_limit_exceeded",
                        section,
                        f"returned {len(items)} items > requested limit={limit}",
                        res.path_and_query,
                    )
                )

            for item in items:
                if not isinstance(item, dict):
                    continue
                item_id = str(item.get("id", ""))
                if not item_id:
                    findings.append(
                        Finding("ERROR", "missing_item_id", section, "item missing id", res.path_and_query)
                    )
                    continue
                if item_id in seen_ids:
                    dup_ids.append(item_id)
                seen_ids.add(item_id)
                if mode == "selected" and item.get("selected") is not True:
                    findings.append(
                        Finding(
                            "ERROR",
                            "selected_filter_violation",
                            section,
                            f"mode=selected returned item {item_id} with selected={item.get('selected')!r}",
                            res.path_and_query,
                        )
                    )
                ts_val = parse_iso_ts(item.get(ts_field))
                if ts_val is not None:
                    if last_ts is not None and ts_val > last_ts:
                        order_violations += 1
                    last_ts = ts_val
                else:
                    findings.append(
                        Finding(
                            "WARN",
                            "invalid_timestamp",
                            section,
                            f"item {item_id} has invalid {ts_field}: {item.get(ts_field)!r}",
                            res.path_and_query,
                        )
                    )
                collected.append(item)

            total_items += len(items)
            has_more = bool(page_meta.get("hasMore"))
            next_cursor = page_meta.get("nextCursor")
            prev_has_more = has_more

            if has_more and (not isinstance(next_cursor, str) or not next_cursor.strip()):
                findings.append(
                    Finding(
                        "ERROR",
                        "missing_next_cursor",
                        section,
                        "hasMore=true but nextCursor is empty/null",
                        res.path_and_query,
                    )
                )
                break
            if not has_more and next_cursor is not None:
                findings.append(
                    Finding(
                        "ERROR",
                        "dangling_next_cursor",
                        section,
                        f"hasMore=false but nextCursor={next_cursor!r}",
                        res.path_and_query,
                    )
                )
                break
            if not has_more:
                terminated_cleanly = True
                break
            assert isinstance(next_cursor, str)
            if next_cursor in seen_cursors:
                findings.append(
                    Finding(
                        "ERROR",
                        "cursor_cycle_detected",
                        section,
                        f"cursor repeated on page {page_idx}: {next_cursor[:24]}...",
                        res.path_and_query,
                    )
                )
                break
            seen_cursors.add(next_cursor)
            cursor = next_cursor
            if sample_cursor is None and mode == "selected" and lang == "en":
                sample_cursor = next_cursor

        if dup_ids:
            findings.append(
                Finding(
                    "ERROR",
                    "duplicate_ids_across_pages",
                    section,
                    f"{mode}/by={by_key}/lang={lang} had {len(dup_ids)} duplicate IDs across {pages_fetched} pages",
                    "/api/v1/items",
                    {"duplicates": dup_ids[:10]},
                )
            )
        if order_violations:
            findings.append(
                Finding(
                    "ERROR",
                    "sort_order_violation",
                    section,
                    f"{mode}/by={by_key}/lang={lang} had {order_violations} out-of-order {ts_field} transitions",
                    "/api/v1/items",
                )
            )

        if mode == "selected" and by_key == "timeline":
            sample_items_by_lang[lang] = collected
            if collected:
                first_item_by_lang[lang] = collected[0]

        walks.append(
            {
                "mode": mode,
                "by": by_key,
                "lang": lang,
                "pagesFetched": pages_fetched,
                "totalItems": total_items,
                "uniqueIds": len(seen_ids),
                "duplicateIds": len(dup_ids),
                "orderViolations": order_violations,
                "hasMoreAfterWalk": prev_has_more,
                "terminatedCleanly": terminated_cleanly,
                "firstPageEtag": first_etag,
                "cursorPrefixes": sorted({c.split(".", 1)[0] if "." in c else "opaque" for c in seen_cursors}),
            }
        )

    # Error-contract probes on /api/v1/items
    bad_cursor_res = fetcher.get("/api/v1/items", [("cursor", "invalid-cursor-run126"), ("limit", 2), ("lang", "en")])
    check_problem_response(
        bad_cursor_res, section, (400, 409, 422), findings, label="items garbage cursor"
    )
    if sample_cursor:
        tampered = mutate_opaque_token(sample_cursor)
        tamper_res = fetcher.get("/api/v1/items", [("cursor", tampered), ("limit", 2), ("lang", "en")])
        check_problem_response(
            tamper_res, section, (400, 409, 422), findings, label="items tampered cursor"
        )

    # Limit boundary probes: distinguish strict 4xx validation vs silent clamping
    limit_bounds: Dict[str, Any] = {}
    for bad_lim in ("0", "101", "abc"):
        res = fetcher.get("/api/v1/items", [("limit", bad_lim), ("lang", "en")])
        if res.status == 200:
            data, _ = res.json_data()
            cnt = len(data.get("items", [])) if isinstance(data, dict) else -1
            limit_bounds[bad_lim] = {"status": 200, "behavior": "clamped_or_defaulted", "count": cnt}
            findings.append(
                Finding(
                    "INFO",
                    "limit_clamped_instead_of_400",
                    section,
                    f"limit={bad_lim} returned HTTP 200 with {cnt} items instead of 400 problem+json",
                    res.path_and_query,
                )
            )
        else:
            ok = check_problem_response(
                res, section, (400, 422), findings, label=f"items limit={bad_lim}"
            )
            limit_bounds[bad_lim] = {"status": res.status, "behavior": "rejected" if ok else "unexpected"}

    return {
        "walks": walks,
        "limitBounds": limit_bounds,
        "sampleCursor": sample_cursor,
        "firstItemByLang": first_item_by_lang,
        "sampleItemsByLang": sample_items_by_lang,
    }


def audit_items_filters(
    fetcher: Any,
    now_dt: dt.datetime,
    first_item_by_lang: Dict[str, Dict[str, Any]],
    findings: List[Finding],
    etag_registry: Dict[str, List[Tuple[str, str]]],
) -> Dict[str, Any]:
    """Layer 2: Filter, facet, region disjointness, window bounds & search relevance."""
    section = "filters"
    results: Dict[str, Any] = {}

    # Query echo check + mode monotonicity (limit=20)
    sel_res = fetcher.get("/api/v1/items", [("mode", "selected"), ("window", "7d"), ("limit", 20), ("lang", "en")])
    all_res = fetcher.get("/api/v1/items", [("mode", "all"), ("window", "7d"), ("limit", 20), ("lang", "en")])
    _record_etag(etag_registry, sel_res)
    _record_etag(etag_registry, all_res)
    sel_data = check_json_ok(sel_res, section, findings)
    all_data = check_json_ok(all_res, section, findings)
    sel_ids: Set[str] = set()
    all_ids: Set[str] = set()
    if sel_data and all_data:
        sel_ids = {str(x.get("id")) for x in sel_data.get("items", []) if isinstance(x, dict)}
        all_ids = {str(x.get("id")) for x in all_data.get("items", []) if isinstance(x, dict)}
        sel_cnt = len(sel_data.get("items", []))
        all_cnt = len(all_data.get("items", []))
        if all_cnt < sel_cnt:
            findings.append(
                Finding(
                    "ERROR",
                    "mode_monotonicity_violation",
                    section,
                    f"mode=all returned fewer items ({all_cnt}) than mode=selected ({sel_cnt}) at limit=20",
                    "/api/v1/items",
                )
            )
        # Echo fidelity check
        q_echo = sel_data.get("query")
        if isinstance(q_echo, dict):
            missing_echo = [k for k in ("region", "lang") if k not in q_echo]
            if missing_echo:
                findings.append(
                    Finding(
                        "INFO",
                        "query_echo_omits_params",
                        section,
                        f"/api/v1/items query echo omits requested/default params: {missing_echo}",
                        sel_res.path_and_query,
                        {"echoKeys": sorted(q_echo.keys()), "omitted": missing_echo},
                    )
                )
        results["modeCompare"] = {"selectedCount": sel_cnt, "allCount": all_cnt}

    # Window 24h vs 7d check
    w24_res = fetcher.get("/api/v1/items", [("mode", "selected"), ("window", "24h"), ("limit", 20), ("lang", "en")])
    _record_etag(etag_registry, w24_res)
    w24_data = check_json_ok(w24_res, section, findings)
    w24_stale = 0
    if w24_data:
        w24_items = w24_data.get("items", [])
        cutoff = now_dt - dt.timedelta(seconds=WINDOW_SECONDS["24h"] + WINDOW_SKEW_TOLERANCE_SEC)
        for item in w24_items:
            if not isinstance(item, dict):
                continue
            ts = parse_iso_ts(item.get("discoveredAt")) or parse_iso_ts(item.get("publishedAt"))
            if ts is not None and ts < cutoff:
                w24_stale += 1
        if w24_stale:
            findings.append(
                Finding(
                    "ERROR",
                    "window_bound_violation",
                    section,
                    f"window=24h returned {w24_stale}/{len(w24_items)} items older than 25h",
                    w24_res.path_and_query,
                )
            )
        results["window24h"] = {"count": len(w24_items), "staleItems": w24_stale}

    # Category filter predicate enforcement (test 3 representative categories + echo)
    cat_summary: Dict[str, Any] = {}
    for cat in ("macro", "market", "company"):
        res = fetcher.get(
            "/api/v1/items",
            [("mode", "all"), ("category", cat), ("window", "7d"), ("limit", 10), ("lang", "en")],
        )
        _record_etag(etag_registry, res)
        data = check_json_ok(res, section, findings)
        if not data:
            continue
        items = data.get("items", [])
        mismatched = [
            str(x.get("id")) for x in items if isinstance(x, dict) and x.get("category") != cat
        ]
        if mismatched:
            findings.append(
                Finding(
                    "ERROR",
                    "category_filter_mismatch",
                    section,
                    f"category={cat} returned {len(mismatched)} items with wrong category",
                    res.path_and_query,
                    {"mismatchedIds": mismatched[:5]},
                )
            )
        cat_summary[cat] = {"count": len(items), "mismatched": len(mismatched)}
    results["categories"] = cat_summary

    # Region disjointness: china vs global vs all
    reg_sets: Dict[str, Set[str]] = {}
    reg_counts: Dict[str, int] = {}
    for reg in ("all", "global", "china"):
        res = fetcher.get(
            "/api/v1/items",
            [("mode", "selected"), ("region", reg), ("window", "7d"), ("limit", 25), ("lang", "en")],
        )
        _record_etag(etag_registry, res)
        data = check_json_ok(res, section, findings)
        if not data:
            continue
        items = data.get("items", [])
        ids = {str(x.get("id")) for x in items if isinstance(x, dict) and x.get("id")}
        reg_sets[reg] = ids
        reg_counts[reg] = len(items)
    if "global" in reg_sets and "china" in reg_sets:
        overlap = sorted(reg_sets["global"] & reg_sets["china"])
        if overlap:
            findings.append(
                Finding(
                    "WARN",
                    "region_overlap",
                    section,
                    f"region=global and region=china share {len(overlap)} overlapping item IDs",
                    "/api/v1/items",
                    {"overlapIds": overlap[:10]},
                )
            )
        results["regions"] = {
            "counts": reg_counts,
            "globalChinaOverlap": len(overlap),
        }
    else:
        results["regions"] = {"counts": reg_counts}

    # Search q= relevance & minLength=2 validation
    search_summary: Dict[str, Any] = {}
    for lang in ("en", "zh"):
        seed_title = str(first_item_by_lang.get(lang, {}).get("title", ""))
        token = _extract_search_token(seed_title, lang)
        res = fetcher.get(
            "/api/v1/items",
            [("mode", "all"), ("window", "7d"), ("q", token), ("limit", 10), ("lang", lang)],
        )
        _record_etag(etag_registry, res)
        data = check_json_ok(res, section, findings)
        if not data:
            continue
        items = data.get("items", [])
        non_matching = 0
        tok_low = token.lower()
        for item in items:
            if not isinstance(item, dict):
                continue
            blob = " ".join(
                str(item.get(k) or "")
                for k in ("title", "originalTitle", "summary", "reason")
            ).lower()
            src_name = str((item.get("source") or {}).get("name") or "").lower()
            if tok_low not in blob and tok_low not in src_name:
                non_matching += 1
        if non_matching:
            findings.append(
                Finding(
                    "INFO",
                    "search_semantic_or_body_match",
                    section,
                    f"q={token!r} (lang={lang}): {non_matching}/{len(items)} hits matched outside title/summary/reason/source",
                    res.path_and_query,
                )
            )
        search_summary[lang] = {"token": token, "hits": len(items), "outsideSnippetHits": non_matching}

    short_q_res = fetcher.get("/api/v1/items", [("q", "a"), ("lang", "en")])
    check_problem_response(
        short_q_res, section, (400, 422), findings, label="items short query q=a"
    )
    results["search"] = search_summary

    # Parameterized limit pair for ETag collision check (limit=2 vs limit=5)
    lim2 = fetcher.get("/api/v1/items", [("mode", "selected"), ("by", "timeline"), ("window", "7d"), ("limit", 2), ("lang", "en")])
    _record_etag(etag_registry, lim2)
    check_json_ok(lim2, section, findings)

    return results


def audit_selected_sync(
    fetcher: Any,
    max_pages: int,
    limit: int,
    items_cursor: Optional[str],
    findings: List[Finding],
    etag_registry: Dict[str, List[Tuple[str, str]]],
) -> Dict[str, Any]:
    """Layer 3: Selected-set snapshot paging, fields projection & /selected/changes sync."""
    section = "selected_sync"
    snap_summary: Dict[str, Any] = {}
    en_snap_ids: List[str] = []
    zh_snap_ids: List[str] = []
    en_cursor: Optional[str] = None
    en_next_page: Optional[str] = None

    for lang in ("en", "zh"):
        seen_ids: Set[str] = set()
        dup_ids: List[str] = []
        page_token: Optional[str] = None
        pages_fetched = 0
        cursor_token: Optional[str] = None
        collected_items: List[Dict[str, Any]] = []
        first_etag = ""
        first_bytes = 0

        for idx in range(1, max_pages + 1):
            params: List[Tuple[str, Any]] = [("limit", limit), ("lang", lang)]
            if page_token is not None:
                params.append(("page", page_token))
            res = fetcher.get("/api/v1/selected/snapshot", params=params)
            _record_etag(etag_registry, res)
            if idx == 1:
                first_etag = res.etag
                first_bytes = len(res.body)
            data = check_json_ok(res, section, findings)
            if data is None:
                break
            pages_fetched += 1
            if data.get("fields") != "default":
                findings.append(
                    Finding(
                        "WARN",
                        "snapshot_fields_mismatch",
                        section,
                        f"expected fields='default', got {data.get('fields')!r}",
                        res.path_and_query,
                    )
                )
            if parse_iso_ts(data.get("asOf")) is None:
                findings.append(
                    Finding(
                        "WARN",
                        "snapshot_invalid_asof",
                        section,
                        f"invalid asOf timestamp: {data.get('asOf')!r}",
                        res.path_and_query,
                    )
                )
            c_tok = data.get("cursor")
            if isinstance(c_tok, str) and c_tok:
                if cursor_token is None:
                    cursor_token = c_tok
            else:
                findings.append(
                    Finding("ERROR", "snapshot_missing_cursor", section, "snapshot missing cursor", res.path_and_query)
                )
            items = data.get("items")
            if not isinstance(items, list):
                findings.append(
                    Finding("ERROR", "snapshot_items_invalid", section, "snapshot items not a list", res.path_and_query)
                )
                break
            if data.get("count") != len(items):
                findings.append(
                    Finding(
                        "ERROR",
                        "snapshot_count_mismatch",
                        section,
                        f"count={data.get('count')} != len(items)={len(items)}",
                        res.path_and_query,
                    )
                )
            for item in items:
                if not isinstance(item, dict):
                    continue
                iid = str(item.get("id", ""))
                if iid in seen_ids:
                    dup_ids.append(iid)
                seen_ids.add(iid)
                if item.get("selected") is not True:
                    findings.append(
                        Finding(
                            "ERROR",
                            "snapshot_unselected_item",
                            section,
                            f"snapshot returned item {iid} with selected={item.get('selected')!r}",
                            res.path_and_query,
                        )
                    )
                collected_items.append(item)

            has_more = bool(data.get("hasMore"))
            np_tok = data.get("nextPage")
            if idx == 1 and lang == "en" and isinstance(np_tok, str):
                en_next_page = np_tok
            if has_more and (not isinstance(np_tok, str) or not np_tok):
                findings.append(
                    Finding("ERROR", "snapshot_missing_nextpage", section, "hasMore=true without nextPage", res.path_and_query)
                )
                break
            if not has_more:
                break
            page_token = str(np_tok)

        if dup_ids:
            findings.append(
                Finding(
                    "ERROR",
                    "snapshot_duplicate_ids",
                    section,
                    f"selected/snapshot (lang={lang}) repeated {len(dup_ids)} IDs across {pages_fetched} pages",
                    "/api/v1/selected/snapshot",
                )
            )
        if lang == "en":
            en_snap_ids = [str(x.get("id")) for x in collected_items]
            en_cursor = cursor_token
        else:
            zh_snap_ids = [str(x.get("id")) for x in collected_items]

        # Test changes with valid cursor from this locale
        changes_info: Dict[str, Any] = {}
        if cursor_token:
            chg_res = fetcher.get(
                "/api/v1/selected/changes",
                [("cursor", cursor_token), ("limit", 10), ("lang", lang)],
            )
            _record_etag(etag_registry, chg_res)
            chg_data = check_json_ok(chg_res, section, findings)
            if chg_data is not None:
                chg_list = chg_data.get("changes")
                if not isinstance(chg_list, list):
                    findings.append(
                        Finding(
                            "ERROR",
                            "changes_envelope_invalid",
                            section,
                            "selected/changes missing list 'changes'",
                            chg_res.path_and_query,
                        )
                    )
                elif chg_data.get("count") != len(chg_list):
                    findings.append(
                        Finding(
                            "ERROR",
                            "changes_count_mismatch",
                            section,
                            f"changes count={chg_data.get('count')} != len(changes)={len(chg_list)}",
                            chg_res.path_and_query,
                        )
                    )
                changes_info = {
                    "status": chg_res.status,
                    "count": chg_data.get("count"),
                    "hasMore": chg_data.get("hasMore"),
                    "cursorReturned": bool(chg_data.get("cursor")),
                    "cursorChanged": chg_data.get("cursor") != cursor_token,
                }

        snap_summary[lang] = {
            "pagesFetched": pages_fetched,
            "uniqueIds": len(seen_ids),
            "duplicateIds": len(dup_ids),
            "firstPageBytes": first_bytes,
            "firstPageEtag": first_etag,
            "cursorPrefix": cursor_token.split(".", 1)[0] if cursor_token and "." in cursor_token else "none",
            "changes": changes_info,
            "items": collected_items,
        }

    # Projection test: fields=minimal vs fields=default on snapshot (EN)
    min_res = fetcher.get("/api/v1/selected/snapshot", [("fields", "minimal"), ("limit", limit), ("lang", "en")])
    _record_etag(etag_registry, min_res)
    min_data = check_json_ok(min_res, section, findings)
    projection: Dict[str, Any] = {}
    if min_data is not None:
        min_items = min_data.get("items", [])
        min_ids = [str(x.get("id")) for x in min_items if isinstance(x, dict)]
        def_ids = en_snap_ids[: len(min_ids)]
        def_bytes = snap_summary.get("en", {}).get("firstPageBytes", 0)
        savings_pct = (
            round((1.0 - (len(min_res.body) / def_bytes)) * 100.0, 1)
            if def_bytes > 0
            else 0.0
        )
        if def_ids and min_ids != def_ids:
            findings.append(
                Finding(
                    "WARN",
                    "snapshot_minimal_id_drift",
                    section,
                    "fields=minimal first-page IDs differ from fields=default",
                    min_res.path_and_query,
                )
            )
        projection = {
            "defaultBytes": def_bytes,
            "minimalBytes": len(min_res.body),
            "savingsPct": savings_pct,
            "idsMatch": min_ids == def_ids,
        }

    # Cursor-guard negative probes on /api/v1/selected/changes
    guard_probes: List[Tuple[str, List[Tuple[str, Any]]]] = [
        ("missing cursor", [("limit", 5), ("lang", "en")]),
        ("garbage cursor", [("cursor", "invalid-cursor-run126"), ("limit", 5), ("lang", "en")]),
    ]
    if en_cursor:
        guard_probes.append(
            ("tampered cursor", [("cursor", mutate_opaque_token(en_cursor)), ("limit", 5), ("lang", "en")])
        )
    if en_next_page:
        guard_probes.append(
            ("wrong-kind nextPage cursor", [("cursor", en_next_page), ("limit", 5), ("lang", "en")])
        )
    if items_cursor:
        guard_probes.append(
            ("cross-endpoint items cursor", [("cursor", items_cursor), ("limit", 5), ("lang", "en")])
        )

    guard_results: Dict[str, int] = {}
    for label, params in guard_probes:
        res = fetcher.get("/api/v1/selected/changes", params)
        check_problem_response(
            res,
            section,
            (409,),
            findings,
            expected_code="snapshot_required",
            label=f"changes {label}",
        )
        guard_results[label] = res.status

    # Invalid snapshot page token probe
    bad_page = fetcher.get("/api/v1/selected/snapshot", [("page", "invalid-page-run126"), ("limit", 2), ("lang", "en")])
    check_problem_response(
        bad_page, section, (400, 409, 422), findings, label="snapshot invalid page"
    )

    return {
        "locales": {
            k: {mk: mv for mk, mv in v.items() if mk != "items"}
            for k, v in snap_summary.items()
        },
        "projection": projection,
        "cursorGuards": guard_results,
        "enSnapItems": snap_summary.get("en", {}).get("items", []),
        "zhSnapItems": snap_summary.get("zh", {}).get("items", []),
        "enSnapIds": en_snap_ids,
        "zhSnapIds": zh_snap_ids,
    }


def audit_hot_stories_and_reports(
    fetcher: Any,
    base_host: str,
    findings: List[Finding],
    etag_registry: Dict[str, List[Tuple[str, str]]],
) -> Dict[str, Any]:
    """Layer 4: Hot-topics projections, story referential integrity & report lists."""
    section = "integrity_reports"
    out: Dict[str, Any] = {}

    # Hot topics default vs minimal (EN & ZH)
    hot_data_by_lang: Dict[str, List[Dict[str, Any]]] = {}
    hot_proj: Dict[str, Any] = {}
    for lang in ("en", "zh"):
        def_res = fetcher.get("/api/v1/hot-topics", [("limit", 10), ("fields", "default"), ("lang", lang)])
        min_res = fetcher.get("/api/v1/hot-topics", [("limit", 10), ("fields", "minimal"), ("lang", lang)])
        _record_etag(etag_registry, def_res)
        _record_etag(etag_registry, min_res)
        def_data = check_json_ok(def_res, section, findings)
        min_data = check_json_ok(min_res, section, findings)
        if not def_data or not min_data:
            continue
        def_items = def_data.get("items", [])
        min_items = min_data.get("items", [])
        hot_data_by_lang[lang] = def_items
        def_ids = [str(x.get("storyId")) for x in def_items if isinstance(x, dict)]
        min_ids = [str(x.get("storyId")) for x in min_items if isinstance(x, dict)]
        ranks = [x.get("rank") for x in def_items if isinstance(x, dict)]
        expected_ranks = list(range(1, len(def_items) + 1))
        if ranks and ranks != expected_ranks:
            findings.append(
                Finding(
                    "INFO",
                    "hot_topics_sparse_ranks",
                    section,
                    f"hot-topics (lang={lang}) ranks are non-contiguous: {ranks}",
                    def_res.path_and_query,
                    {"ranks": ranks, "expected": expected_ranks},
                )
            )
        if def_ids != min_ids:
            findings.append(
                Finding(
                    "ERROR",
                    "hot_topics_projection_mismatch",
                    section,
                    f"hot-topics minimal vs default storyIds differ (lang={lang})",
                    min_res.path_and_query,
                )
            )
        savings = (
            round((1.0 - (len(min_res.body) / len(def_res.body))) * 100.0, 1)
            if len(def_res.body) > 0
            else 0.0
        )
        hot_proj[lang] = {
            "count": len(def_items),
            "ranks": ranks,
            "defaultBytes": len(def_res.body),
            "minimalBytes": len(min_res.body),
            "savingsPct": savings,
            "idsMatch": def_ids == min_ids,
        }
    out["hotTopics"] = hot_proj

    # Story referential integrity (sample up to 2 storyIds from EN hot-topics)
    story_checks: List[Dict[str, Any]] = []
    sample_story_ids = [
        str(x.get("storyId"))
        for x in hot_data_by_lang.get("en", [])[:2]
        if isinstance(x, dict) and x.get("storyId")
    ]
    for sid in sample_story_ids:
        res = fetcher.get(f"/api/v1/stories/{urllib.parse.quote(sid, safe='')}", [("lang", "en")])
        _record_etag(etag_registry, res)
        if res.status == 308:
            loc = res.header("location")
            story_checks.append({"storyId": sid, "status": 308, "redirectLocation": loc})
        else:
            sdata = check_json_ok(res, section, findings)
            story_checks.append(
                {
                    "storyId": sid,
                    "status": res.status,
                    "ok": sdata is not None,
                    "bytes": len(res.body),
                }
            )
    bad_story = fetcher.get("/api/v1/stories/nonexistent-run126-id", [("lang", "en")])
    check_problem_response(
        bad_story, section, (400, 404), findings, label="unknown storyId"
    )
    out["storyChecks"] = story_checks
    out["hotItemsByLang"] = hot_data_by_lang

    # Reports pagination & /latest parity (dailies, weeklies, monthlies)
    reports_summary: Dict[str, Any] = {}
    for endpoint_name, period_key, bad_period in REPORT_KINDS:
        kind_info: Dict[str, Any] = {}
        for lang in ("en", "zh"):
            list_res = fetcher.get(f"/api/v1/{endpoint_name}", [("limit", 5), ("lang", lang)])
            latest_res = fetcher.get(f"/api/v1/{endpoint_name}/latest", [("lang", lang)])
            _record_etag(etag_registry, list_res)
            _record_etag(etag_registry, latest_res)
            list_data = check_json_ok(list_res, section, findings)
            latest_data = check_json_ok(latest_res, section, findings)
            if not list_data or not latest_data:
                continue
            items = list_data.get("items", [])
            if len(items) > 5:
                findings.append(
                    Finding(
                        "ERROR",
                        "report_limit_exceeded",
                        section,
                        f"/api/v1/{endpoint_name}?limit=5 returned {len(items)} items",
                        list_res.path_and_query,
                    )
                )
            periods = [str(x.get(period_key, "")) for x in items if isinstance(x, dict)]
            if len(periods) != len(set(periods)):
                findings.append(
                    Finding(
                        "ERROR",
                        "report_duplicate_periods",
                        section,
                        f"/api/v1/{endpoint_name} (lang={lang}) contains duplicate {period_key} values",
                        list_res.path_and_query,
                    )
                )
            if periods != sorted(periods, reverse=True):
                findings.append(
                    Finding(
                        "ERROR",
                        "report_order_violation",
                        section,
                        f"/api/v1/{endpoint_name} (lang={lang}) not sorted descending: {periods}",
                        list_res.path_and_query,
                    )
                )
            rep_obj = latest_data.get("report") if isinstance(latest_data.get("report"), dict) else {}
            latest_period = str(rep_obj.get(period_key, ""))
            first_period = periods[0] if periods else ""
            if first_period and latest_period and first_period != latest_period:
                findings.append(
                    Finding(
                        "WARN",
                        "report_latest_list_mismatch",
                        section,
                        f"/api/v1/{endpoint_name} (lang={lang}) list[0]={first_period} != /latest={latest_period}",
                        latest_res.path_and_query,
                    )
                )
            # Check locale prefix on report links
            for rep_entry in items[:3]:
                if isinstance(rep_entry, dict):
                    lk = (rep_entry.get("links") or {}).get("aihot")
                    _check_link_locale(lk, lang, base_host, section, f"{endpoint_name}.links.aihot", list_res.path_and_query, findings)
            kind_info[lang] = {
                "count": len(items),
                "firstPeriod": first_period,
                "latestPeriod": latest_period,
                "matchesLatest": bool(first_period and first_period == latest_period),
            }
        # Compare EN vs ZH latest period freshness
        en_p = kind_info.get("en", {}).get("latestPeriod", "")
        zh_p = kind_info.get("zh", {}).get("latestPeriod", "")
        if en_p and zh_p and en_p != zh_p:
            findings.append(
                Finding(
                    "WARN",
                    "report_bilingual_period_lag",
                    section,
                    f"/api/v1/{endpoint_name}/latest period lag: en={en_p} vs zh={zh_p}",
                    f"/api/v1/{endpoint_name}/latest",
                )
            )
        # Invalid period error contract
        bad_res = fetcher.get(f"/api/v1/{endpoint_name}/{bad_period}", [("lang", "en")])
        check_problem_response(
            bad_res, section, (400, 404, 422), findings, label=f"{endpoint_name} invalid {period_key}"
        )
        reports_summary[endpoint_name] = kind_info
    out["reports"] = reports_summary
    return out


def audit_bilingual_payload_parity(
    base_host: str,
    en_items: List[Dict[str, Any]],
    zh_items: List[Dict[str, Any]],
    en_snap: List[Dict[str, Any]],
    zh_snap: List[Dict[str, Any]],
    hot_by_lang: Dict[str, List[Dict[str, Any]]],
    findings: List[Finding],
) -> Dict[str, Any]:
    """Layer 5: Bilingual ID overlap, canonical locale links & EN Han-leak check."""
    section = "bilingual_parity"

    def _overlap(a: List[Dict[str, Any]], b: List[Dict[str, Any]], key: str) -> Dict[str, Any]:
        sa = {str(x.get(key)) for x in a if isinstance(x, dict) and x.get(key)}
        sb = {str(x.get(key)) for x in b if isinstance(x, dict) and x.get(key)}
        inter = sa & sb
        union = sa | sb
        pct = round((len(inter) / len(union)) * 100.0, 1) if union else 100.0
        return {"enCount": len(sa), "zhCount": len(sb), "shared": len(inter), "jaccardPct": pct}

    han_leaks: List[Dict[str, Any]] = []
    link_checks = 0
    for label, lang, rows in (
        ("items", "en", en_items),
        ("items", "zh", zh_items),
        ("snapshot", "en", en_snap),
        ("snapshot", "zh", zh_snap),
    ):
        for row in rows:
            if not isinstance(row, dict):
                continue
            links = row.get("links") or {}
            attr = row.get("attribution") or {}
            if isinstance(links, dict) and links.get("aihot"):
                link_checks += 1
                _check_link_locale(links.get("aihot"), lang, base_host, section, f"{label}.links.aihot", f"/api/v1/{label}", findings)
            if isinstance(attr, dict) and attr.get("url"):
                link_checks += 1
                _check_link_locale(attr.get("url"), lang, base_host, section, f"{label}.attribution.url", f"/api/v1/{label}", findings)
            if lang == "en":
                for field in ("title", "summary", "reason"):
                    val = row.get(field)
                    if isinstance(val, str) and count_han(strip_allowed_han(val)) > 0:
                        han_leaks.append(
                            {
                                "surface": label,
                                "id": row.get("id"),
                                "field": field,
                                "hanCount": count_han(strip_allowed_han(val)),
                                "snippet": val[:80],
                            }
                        )

    for row in hot_by_lang.get("en", []):
        if not isinstance(row, dict):
            continue
        title = row.get("title")
        if isinstance(title, str) and count_han(strip_allowed_han(title)) > 0:
            han_leaks.append(
                {
                    "surface": "hot-topics",
                    "id": row.get("storyId"),
                    "field": "title",
                    "hanCount": count_han(strip_allowed_han(title)),
                    "snippet": title[:80],
                }
            )

    if han_leaks:
        findings.append(
            Finding(
                "WARN",
                "en_payload_han_leak",
                section,
                f"found {len(han_leaks)} unexpected Han text hits in EN translated fields (excluding originalTitle/source.name)",
                "/api/v1/*",
                {"samples": han_leaks[:5]},
            )
        )

    return {
        "itemsOverlap": _overlap(en_items, zh_items, "id"),
        "snapshotOverlap": _overlap(en_snap, zh_snap, "id"),
        "hotTopicsOverlap": _overlap(hot_by_lang.get("en", []), hot_by_lang.get("zh", []), "storyId"),
        "localeLinksChecked": link_checks,
        "enHanLeaks": len(han_leaks),
    }


def audit_etags_and_revalidation(
    fetcher: Any,
    etag_registry: Dict[str, List[Tuple[str, str]]],
    findings: List[Finding],
    limit: int = DEFAULT_LIMIT,
) -> Dict[str, Any]:
    """Layer 6: Detect ETag collisions across distinct queries & verify 304 behavior."""
    section = "etag_revalidation"
    collisions: List[Dict[str, Any]] = []
    for etag, entries in etag_registry.items():
        by_sha: Dict[str, List[str]] = {}
        for path, sha in entries:
            by_sha.setdefault(sha, []).append(path)
        if len(by_sha) > 1:
            collisions.append(
                {
                    "etag": etag,
                    "distinctBodies": len(by_sha),
                    "paths": [paths[0] for paths in by_sha.values()],
                }
            )
            findings.append(
                Finding(
                    "ERROR",
                    "etag_collision",
                    section,
                    f"ETag {etag} reused for {len(by_sha)} distinct response bodies!",
                    paths[0] if (paths := list(by_sha.values())[0]) else "",
                    {"paths": [p[0] for p in by_sha.values()]},
                )
            )

    # Conditional 304 probes across representative endpoints
    targets = [
        ("/api/v1/items", [("mode", "selected"), ("by", "timeline"), ("window", "7d"), ("limit", 2), ("lang", "en")]),
        ("/api/v1/hot-topics", [("limit", 10), ("fields", "minimal"), ("lang", "en")]),
        ("/api/v1/dailies/latest", [("lang", "en")]),
        ("/api/v1/selected/snapshot", [("limit", limit), ("lang", "en")]),
    ]
    reval_results: List[Dict[str, Any]] = []
    for path, params in targets:
        first = fetcher.get(path, params)
        if first.status != 200 or not first.etag:
            reval_results.append({"path": first.path_and_query, "etag": first.etag, "revalidated": False})
            continue
        cond = fetcher.get(path, params, headers={"If-None-Match": first.etag})
        ok_304 = cond.status == 304 and len(cond.body) == 0
        if not ok_304:
            findings.append(
                Finding(
                    "WARN",
                    "conditional_304_failed",
                    section,
                    f"If-None-Match returned HTTP {cond.status} ({len(cond.body)} B) instead of 304 with 0 B",
                    cond.path_and_query,
                )
            )
        reval_results.append(
            {
                "path": first.path_and_query,
                "etag": first.etag,
                "status": cond.status,
                "bytes": len(cond.body),
                "ok304": ok_304,
            }
        )

    return {
        "distinctEtagsObserved": len(etag_registry),
        "etagCollisions": len(collisions),
        "collisionSamples": collisions[:5],
        "revalidation": reval_results,
    }


def summarize_telemetry(history: List[Dict[str, Any]]) -> Dict[str, Any]:
    latencies = [float(h["elapsedMs"]) for h in history if h.get("status", 0) > 0]
    total_bytes = sum(int(h.get("bytes", 0)) for h in history)
    status_counts: Dict[str, int] = {}
    for h in history:
        s = str(h.get("status", 0))
        status_counts[s] = status_counts.get(s, 0) + 1
    return {
        "totalRequests": len(history),
        "totalBytes": total_bytes,
        "statusCounts": status_counts,
        "latencyMs": {
            "min": round(min(latencies), 1) if latencies else 0.0,
            "median": round(statistics.median(latencies), 1) if latencies else 0.0,
            "max": round(max(latencies), 1) if latencies else 0.0,
        },
    }


def run_audit(
    base: str,
    fetcher: Any,
    max_pages: int = DEFAULT_MAX_PAGES,
    limit: int = DEFAULT_LIMIT,
    now_dt: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    actual_now = now_dt or dt.datetime.now(dt.timezone.utc)
    base_host = urllib.parse.urlparse(base).netloc
    findings: List[Finding] = []
    etag_registry: Dict[str, List[Tuple[str, str]]] = {}

    pag = audit_items_pagination(fetcher, max_pages, limit, findings, etag_registry)
    flt = audit_items_filters(fetcher, actual_now, pag["firstItemByLang"], findings, etag_registry)
    sync = audit_selected_sync(fetcher, max_pages, limit, pag["sampleCursor"], findings, etag_registry)
    integ = audit_hot_stories_and_reports(fetcher, base_host, findings, etag_registry)
    bi = audit_bilingual_payload_parity(
        base_host,
        pag["sampleItemsByLang"].get("en", []),
        pag["sampleItemsByLang"].get("zh", []),
        sync["enSnapItems"],
        sync["zhSnapItems"],
        integ["hotItemsByLang"],
        findings,
    )
    etags = audit_etags_and_revalidation(fetcher, etag_registry, findings, limit=limit)

    errors = sum(1 for f in findings if f.severity == "ERROR")
    warns = sum(1 for f in findings if f.severity == "WARN")
    infos = sum(1 for f in findings if f.severity == "INFO")

    return {
        "tool": "api-pagination-sync-audit.py",
        "version": "1.0.0",
        "generatedAt": actual_now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "base": base,
        "config": {"maxPages": max_pages, "limit": limit},
        "summary": {"errors": errors, "warnings": warns, "infos": infos},
        "pagination": {
            "walks": pag["walks"],
            "limitBounds": pag["limitBounds"],
        },
        "filters": flt,
        "selectedSync": {
            "locales": sync["locales"],
            "projection": sync["projection"],
            "cursorGuards": sync["cursorGuards"],
        },
        "integrityReports": {
            "hotTopics": integ["hotTopics"],
            "storyChecks": integ["storyChecks"],
            "reports": integ["reports"],
        },
        "bilingualParity": bi,
        "etagRevalidation": etags,
        "telemetry": summarize_telemetry(fetcher.history),
        "findings": [f.to_dict() for f in findings],
    }


def render_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    t = report["telemetry"]
    lines: List[str] = [
        "# FinHot REST API v1 Pagination, Filter, Sync & ETag Audit",
        "",
        f"- **Generated:** `{report['generatedAt']}`",
        f"- **Target:** `{report['base']}`",
        f"- **Summary:** **{s['errors']} ERROR · {s['warnings']} WARN · {s['infos']} INFO**",
        f"- **Requests:** `{t['totalRequests']}` ({t['totalBytes']:,} B, latency min/med/max `{t['latencyMs']['min']}/{t['latencyMs']['median']}/{t['latencyMs']['max']} ms`)",
        f"- **Status counts:** `{json.dumps(t['statusCounts'], sort_keys=True)}`",
        "",
        "## 1. Cursor Pagination (`/api/v1/items`)",
        "",
        "| Mode | By | Lang | Pages | Items | Unique | Dup | Order Err | Clean End | Cursor Prefix |",
        "|---|---|---|---:|---:|---:|---:|---:|---|---|",
    ]
    for w in report["pagination"]["walks"]:
        lines.append(
            f"| `{w['mode']}` | `{w['by']}` | `{w['lang']}` | {w['pagesFetched']} | {w['totalItems']} | {w['uniqueIds']} | {w['duplicateIds']} | {w['orderViolations']} | `{w['terminatedCleanly']}` | `{','.join(w['cursorPrefixes'])}` |"
        )
    lines.extend(
        [
            "",
            f"- **Limit bounds:** `{json.dumps(report['pagination']['limitBounds'], sort_keys=True)}`",
            "",
            "## 2. Filters, Facets & Search",
            "",
            f"- **Mode compare (limit=20):** `{json.dumps(report['filters'].get('modeCompare', {}), sort_keys=True)}`",
            f"- **Window 24h:** `{json.dumps(report['filters'].get('window24h', {}), sort_keys=True)}`",
            f"- **Categories:** `{json.dumps(report['filters'].get('categories', {}), sort_keys=True)}`",
            f"- **Regions:** `{json.dumps(report['filters'].get('regions', {}), sort_keys=True)}`",
            f"- **Search:** `{json.dumps(report['filters'].get('search', {}), ensure_ascii=False, sort_keys=True)}`",
            "",
            "## 3. Selected-Set Snapshot & Changes Sync",
            "",
        ]
    )
    for lang, info in report["selectedSync"]["locales"].items():
        lines.append(f"- **`{lang}`:** pages=`{info['pagesFetched']}`, unique=`{info['uniqueIds']}`, dup=`{info['duplicateIds']}`, firstPageBytes=`{info['firstPageBytes']}`, prefix=`{info['cursorPrefix']}`, changes=`{json.dumps(info['changes'], sort_keys=True)}`")
    lines.append(f"- **Snapshot `fields=minimal` projection:** `{json.dumps(report['selectedSync']['projection'], sort_keys=True)}`")
    lines.append(f"- **Cursor guards (`409 snapshot_required`):** `{json.dumps(report['selectedSync']['cursorGuards'], sort_keys=True)}`")

    lines.extend(["", "## 4. Hot Topics, Story Integrity & Reports", ""])
    lines.append(f"- **Hot topics:** `{json.dumps(report['integrityReports']['hotTopics'], sort_keys=True)}`")
    lines.append(f"- **Story checks:** `{json.dumps(report['integrityReports']['storyChecks'], sort_keys=True)}`")
    lines.append(f"- **Reports:** `{json.dumps(report['integrityReports']['reports'], sort_keys=True)}`")

    lines.extend(["", "## 5. Bilingual Parity & Han Boundary", ""])
    lines.append(f"- **Parity:** `{json.dumps(report['bilingualParity'], sort_keys=True)}`")

    et = report["etagRevalidation"]
    lines.extend(
        [
            "",
            "## 6. ETag Distinctness & 304 Revalidation",
            "",
            f"- **Distinct ETags observed:** `{et['distinctEtagsObserved']}`, **collisions:** `{et['etagCollisions']}`",
            "",
            "| Path | ETag | Reval Status | Bytes | 304 OK |",
            "|---|---|---:|---:|---|",
        ]
    )
    for r in et["revalidation"]:
        lines.append(
            f"| `{r['path']}` | `{r.get('etag', '')}` | {r.get('status', '-')} | {r.get('bytes', '-')} | `{r.get('ok304', False)}` |"
        )

    lines.extend(["", "## Findings", ""])
    if not report["findings"]:
        lines.append("- None.")
    else:
        for f in report["findings"]:
            ep = f" (`{f['endpoint']}`)" if f.get("endpoint") else ""
            lines.append(f"- **[{f['severity']}] `{f['code']}`** ({f['section']}){ep}: {f['message']}")
    return "\n".join(lines) + "\n"


def write_atomic(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".api-pagination-audit-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Audit FinHot REST API v1 pagination, filters, sync cursors, and ETag consistency."
    )
    p.add_argument("--base", default=DEFAULT_BASE, help=f"Base URL (default: {DEFAULT_BASE})")
    p.add_argument("--allow-http", action="store_true", help="Allow http:// base URL (disabled by default)")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Per-request timeout seconds (<= {MAX_ALLOWED_TIMEOUT})")
    p.add_argument("--max-pages", type=int, default=DEFAULT_MAX_PAGES, help=f"Max pages to walk per scenario (1..{MAX_ALLOWED_PAGES})")
    p.add_argument("--limit", type=int, default=DEFAULT_LIMIT, help=f"Items per page for pagination walks (1..{MAX_ALLOWED_LIMIT})")
    p.add_argument("--offline-dir", help="Read deterministic fixtures.json from this directory instead of network")
    p.add_argument("--json", action="store_true", help="Print JSON output instead of Markdown")
    p.add_argument("--out", help="Write report atomically to file path")
    p.add_argument("--strict", action="store_true", help="Exit non-zero on WARN findings as well as ERROR")
    p.add_argument("--no-fail", action="store_true", help="Always exit 0 after producing the report")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        if not (0.5 <= args.timeout <= MAX_ALLOWED_TIMEOUT):
            raise AuditConfigError(f"--timeout must be between 0.5 and {MAX_ALLOWED_TIMEOUT}")
        if not (1 <= args.max_pages <= MAX_ALLOWED_PAGES):
            raise AuditConfigError(f"--max-pages must be between 1 and {MAX_ALLOWED_PAGES}")
        if not (1 <= args.limit <= MAX_ALLOWED_LIMIT):
            raise AuditConfigError(f"--limit must be between 1 and {MAX_ALLOWED_LIMIT}")
        base = normalize_base(args.base, allow_http=args.allow_http)
        now_dt: Optional[dt.datetime] = None
        if args.offline_dir:
            fetcher: Any = OfflineFixtureFetcher(base, args.offline_dir)
            if fetcher.now_iso:
                now_dt = parse_iso_ts(fetcher.now_iso)
        else:
            fetcher = HttpFetcher(base, timeout=args.timeout)
    except AuditConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = run_audit(base, fetcher, max_pages=args.max_pages, limit=args.limit, now_dt=now_dt)
    rendered = (
        json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        if args.json
        else render_markdown(report)
    )
    if args.out:
        write_atomic(args.out, rendered)
    else:
        sys.stdout.write(rendered)

    if args.no_fail:
        return 0
    if report["summary"]["errors"] > 0:
        return 1
    if args.strict and report["summary"]["warnings"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

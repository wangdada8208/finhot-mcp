#!/usr/bin/env python3
"""Zero-dependency HTTP semantics, RFC 9457 Problem Details & bilingual 404 auditor.

Uses only the Python 3.8+ standard library. Performs a strictly read-only,
bounded, seven-layer audit across FinHot's REST API v1, Agent Markdown, RSS,
OpenAPI 3.1, .well-known discovery endpoints, and bilingual HTML pages:

  1. RFC 9457 Problem Details & OpenAPI error schema conformance: probes
     malformed/out-of-range query parameters, unknown parameters, invalid
     path identifiers (story ID, daily date, weekly ISO week, monthly period),
     unknown API paths, and relative /problems/* URI resolvability. Verifies
     Content-Type: application/problem+json, required OpenAPI Problem keys
     (type, title, status, detail, code, requestId), HTTP status parity,
     X-Request-Id header/body equality and uniqueness, Cache-Control hygiene
     on 4xx responses, and absence of stack-trace/path/SQL leaks.
  2. Bilingual error localization & harmless input-reflection safety: pairs
     identical malformed requests under lang=en and lang=zh to verify status,
     type, and code parity, detect English-only error details on lang=zh,
     and catch Han leaks on lang=en. Sends benign marker probes (never
     exploit payloads) to verify JSON/HTML escaping in error details and 404
     pages.
  3. HTTP method semantics & read-only guards: compares HEAD against GET
     across HTML, REST API v1, Agent Markdown, RSS, OpenAPI, and
     .well-known/api-catalog (status, Content-Type, ETag, Cache-Control,
     empty HEAD body, Content-Length parity). Probes read-only routes with
     non-mutating POST/DELETE/PUT to verify 405 Method Not Allowed, Allow
     header presence/consistency with OPTIONS, and RFC 9457 bodies.
  4. Conditional requests & byte-range semantics (RFC 9110 §13 & §14): tests
     If-None-Match (exact match, comma-separated list, wildcard '*', stale
     tag), If-None-Match overriding If-Modified-Since, past/future/malformed
     If-Modified-Since, and Range probes (bytes=0-99, unsatisfiable range),
     checking 304/206/416 status codes, Content-Range, Accept-Ranges, and
     weak-ETag vs 206 partial-response nuances.
  5. Content negotiation, query edge cases & path canonicalization: probes
     Accept header handling (application/xml, text/plain, */*, q=0),
     duplicate and empty query parameters, trailing slashes on API/discovery
     paths, case variants, and double-slash paths with redirects disabled.
  6. Bilingual HTML 404 & error-page hygiene: inspects nonexistent EN/ZH
     routes across root, story, topic, and daily path families for real
     HTTP 404 (no soft-200), <html lang>, <meta name="robots" content=
     "noindex...">, Cache-Control safety, non-empty <title>/<h1>, home
     navigation link, Han leakage on /en/* 404s, marker escaping, and zero
     internal-error/stack-trace leakage.
  7. Cross-surface error-header hygiene & OpenAPI contract synthesis:
     summarizes X-Content-Type-Options, Cache-Control, CORS ACAO, Vary,
     X-Request-Id, and charset consistency across all collected 4xx
     responses, and cross-checks documented Problem responses in
     docs/openapi-v1.json (when present or supplied via --openapi-file).

Intentionally NEVER triggers rate limits (429), server faults (503), or
mutating operations. Supports --self-test (offline unit tests), --json
(file or '-'), --md, --fail-on {error,warn,none}, polite --delay, and
atomic file writes.
"""

from __future__ import annotations

import argparse
import collections
import email.utils
import html
import html.parser
import http.client
import json
import os
import re
import ssl
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

USER_AGENT = "finhot-http-semantics-errors-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

DEFAULT_BASE_URL = "https://finhot.wangdada8208.xyz"
DEFAULT_DELAY = 0.25
DEFAULT_TIMEOUT = 15.0

HAN_RE = re.compile(r"[\u4e00-\u9fff\u3400-\u4dbf]")
REQUIRED_PROBLEM_KEYS = ("type", "title", "status", "detail", "code", "requestId")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$")
SENSITIVE_LEAK_RE = re.compile(
    r"(Traceback \(most recent call last\)|node_modules/|/data/inveshot|/home/[a-z]|"
    r"SELECT\s+.+\s+FROM\s+|ECONNREFUSED|PG::|PrismaClient|SyntaxError:\s|"
    r"TypeError:\s|ReferenceError:\s|at\s+\w+\s+\([^)]+:\d+:\d+\))",
    re.IGNORECASE,
)
BENIGN_MARKER_RAW = "<finhot-audit-probe>"
BENIGN_MARKER_ENC = urllib.parse.quote(BENIGN_MARKER_RAW, safe="")


@dataclass
class HttpResponse:
    url: str
    method: str
    status: int
    headers: Dict[str, str]
    raw_headers: List[Tuple[str, str]]
    body: bytes
    elapsed_ms: float
    error: Optional[str] = None
    request_headers: Dict[str, str] = field(default_factory=dict)

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def has_header(self, name: str) -> bool:
        return name.lower() in self.headers

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json_obj(self) -> Optional[Dict[str, Any]]:
        try:
            obj = json.loads(self.body.decode("utf-8"))
            return obj if isinstance(obj, dict) else None
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return None


@dataclass
class Finding:
    severity: str  # ERROR, WARN, INFO
    layer: str
    code: str
    url: str
    message: str
    detail: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "severity": self.severity,
            "layer": self.layer,
            "code": self.code,
            "url": self.url,
            "message": self.message,
        }
        if self.detail:
            out["detail"] = self.detail
        return out


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class PoliteHttpClient:
    """Bounded, read-only HTTP client with no automatic redirect following."""

    def __init__(self, base_url: str, *, delay: float = DEFAULT_DELAY, timeout: float = DEFAULT_TIMEOUT):
        self.base_url = base_url.rstrip("/")
        self.delay = max(0.0, delay)
        self.timeout = timeout
        self.last_request_ts = 0.0
        self.request_count = 0
        self.bytes_received = 0
        self.transport_errors = 0
        self.history: List[HttpResponse] = []
        ctx = ssl.create_default_context()
        self._opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ctx),
        )

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        record: bool = True,
    ) -> HttpResponse:
        if path_or_url.startswith("http://") or path_or_url.startswith("https://"):
            url = path_or_url
        else:
            if not path_or_url.startswith("/"):
                path_or_url = "/" + path_or_url
            url = self.base_url + path_or_url

        if self.delay > 0 and self.last_request_ts > 0:
            wait = self.delay - (time.monotonic() - self.last_request_ts)
            if wait > 0:
                time.sleep(wait)

        req_headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
        if headers:
            for k, v in headers.items():
                req_headers[k] = v

        # Handle double-slash raw paths faithfully via http.client when needed.
        t0 = time.monotonic()
        parsed = urllib.parse.urlsplit(url)
        raw_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        use_raw_http = raw_path.startswith("//")

        try:
            self.request_count += 1
            if use_raw_http:
                resp = self._raw_request(parsed, method, raw_path, req_headers, url, t0)
            else:
                req = urllib.request.Request(url, method=method, headers=req_headers)
                try:
                    with self._opener.open(req, timeout=self.timeout) as r:
                        body = r.read() if method != "HEAD" else b""
                        raw_hdrs = list(r.headers.items())
                        hdrs = _normalize_headers(raw_hdrs)
                        resp = HttpResponse(
                            url=url,
                            method=method,
                            status=r.status,
                            headers=hdrs,
                            raw_headers=raw_hdrs,
                            body=body,
                            elapsed_ms=round((time.monotonic() - t0) * 1000, 1),
                            request_headers=dict(req_headers),
                        )
                except urllib.error.HTTPError as e:
                    try:
                        body = e.read() if method != "HEAD" else b""
                    except Exception:
                        body = b""
                    raw_hdrs = list(e.headers.items()) if e.headers else []
                    hdrs = _normalize_headers(raw_hdrs)
                    resp = HttpResponse(
                        url=url,
                        method=method,
                        status=e.code,
                        headers=hdrs,
                        raw_headers=raw_hdrs,
                        body=body,
                        elapsed_ms=round((time.monotonic() - t0) * 1000, 1),
                        request_headers=dict(req_headers),
                    )
        except Exception as exc:
            self.transport_errors += 1
            resp = HttpResponse(
                url=url,
                method=method,
                status=0,
                headers={},
                raw_headers=[],
                body=b"",
                elapsed_ms=round((time.monotonic() - t0) * 1000, 1),
                error=f"{type(exc).__name__}: {exc}",
                request_headers=dict(req_headers),
            )
        finally:
            self.last_request_ts = time.monotonic()

        self.bytes_received += len(resp.body)
        if record:
            self.history.append(resp)
        return resp

    def _raw_request(
        self,
        parsed: urllib.parse.SplitResult,
        method: str,
        raw_path: str,
        req_headers: Mapping[str, str],
        url: str,
        t0: float,
    ) -> HttpResponse:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if parsed.scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                parsed.hostname, port, timeout=self.timeout, context=ssl.create_default_context()
            )
        else:
            conn = http.client.HTTPConnection(parsed.hostname, port, timeout=self.timeout)
        try:
            conn.putrequest(method, raw_path, skip_accept_encoding=True)
            for k, v in req_headers.items():
                conn.putheader(k, v)
            conn.endheaders()
            r = conn.getresponse()
            body = r.read() if method != "HEAD" else b""
            raw_hdrs = r.getheaders()
            hdrs = _normalize_headers(raw_hdrs)
            return HttpResponse(
                url=url,
                method=method,
                status=r.status,
                headers=hdrs,
                raw_headers=raw_hdrs,
                body=body,
                elapsed_ms=round((time.monotonic() - t0) * 1000, 1),
                request_headers=dict(req_headers),
            )
        finally:
            conn.close()


def _normalize_headers(raw_hdrs: Sequence[Tuple[str, str]]) -> Dict[str, str]:
    merged: Dict[str, str] = {}
    for k, v in raw_hdrs:
        kl = k.lower()
        if kl in merged:
            merged[kl] = merged[kl] + ", " + v
        else:
            merged[kl] = v
    return merged


def _media_type(content_type: str) -> str:
    return content_type.split(";", 1)[0].strip().lower()


def _has_charset(content_type: str) -> bool:
    return "charset=" in content_type.lower()


def _parse_allow(allow_val: str) -> List[str]:
    if not allow_val:
        return []
    return sorted({m.strip().upper() for m in allow_val.split(",") if m.strip()})


def _parse_cache_control(cc: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if not cc:
        return out
    for part in cc.split(","):
        tok = part.strip()
        if not tok:
            continue
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k.strip().lower()] = v.strip().strip('"')
        else:
            out[tok.lower()] = True
    return out


def _is_public_cacheable(cc: str) -> bool:
    d = _parse_cache_control(cc)
    if d.get("no-store") or d.get("private"):
        return False
    return bool(d.get("public") or d.get("s-maxage") or d.get("max-age"))


def _parse_etag(val: str) -> Tuple[bool, str]:
    """Return (is_weak, opaque_tag) or (False, '') when absent/malformed."""
    s = val.strip()
    if not s:
        return False, ""
    if s.startswith("W/"):
        return True, s[2:].strip()
    return False, s


class Html404Parser(html.parser.HTMLParser):
    """Lightweight parser extracting language, robots meta, title, h1, links, text."""

    def __init__(self, *, exclude_lang_prefixes: Sequence[str] = ()) -> None:
        super().__init__(convert_charrefs=True)
        self.exclude_lang_prefixes = tuple(p.lower() for p in exclude_lang_prefixes)
        self.html_lang: str = ""
        self.robots_meta: List[str] = []
        self.titles: List[str] = []
        self.h1s: List[str] = []
        self.links: List[str] = []
        self._in_title = False
        self._in_h1 = False
        self._skip_depth = 0
        self._lang_stack: List[Tuple[str, bool]] = []
        self._excluded_lang_depth = 0
        self._buf_title: List[str] = []
        self._buf_h1: List[str] = []
        self.visible_text_parts: List[str] = []
        self.excluded_lang_text_parts: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tl = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        if tl == "html" and not self.html_lang:
            self.html_lang = amap.get("lang", "").strip()
        elif tl == "meta":
            name = amap.get("name", "").lower()
            if name in ("robots", "googlebot"):
                self.robots_meta.append(amap.get("content", "").strip())
        elif tl == "title":
            self._in_title = True
            self._buf_title = []
        elif tl == "h1":
            self._in_h1 = True
            self._buf_h1 = []
        elif tl == "a":
            href = amap.get("href", "").strip()
            if href:
                self.links.append(href)
        elif tl in ("script", "style", "noscript", "svg"):
            self._skip_depth += 1

        if tl != "html" and tl not in ("meta", "link", "br", "hr", "img", "input", "source", "area", "base", "col", "embed", "param", "track", "wbr"):
            elem_lang = amap.get("lang", "").strip().lower()
            is_excl = bool(elem_lang and self.exclude_lang_prefixes and any(elem_lang.startswith(p) for p in self.exclude_lang_prefixes))
            self._lang_stack.append((tl, is_excl))
            if is_excl:
                self._excluded_lang_depth += 1

    def handle_endtag(self, tag: str) -> None:
        tl = tag.lower()
        if tl == "title" and self._in_title:
            self._in_title = False
            txt = "".join(self._buf_title).strip()
            if txt:
                self.titles.append(txt)
        elif tl == "h1" and self._in_h1:
            self._in_h1 = False
            txt = " ".join("".join(self._buf_h1).split())
            if txt:
                self.h1s.append(txt)
        elif tl in ("script", "style", "noscript", "svg") and self._skip_depth > 0:
            self._skip_depth -= 1

        for idx in range(len(self._lang_stack) - 1, -1, -1):
            if self._lang_stack[idx][0] == tl:
                _, was_excl = self._lang_stack.pop(idx)
                if was_excl and self._excluded_lang_depth > 0:
                    self._excluded_lang_depth -= 1
                break

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._buf_title.append(data)
        if self._in_h1:
            self._buf_h1.append(data)
        if self._skip_depth == 0:
            s = data.strip()
            if s:
                if self._excluded_lang_depth > 0:
                    self.excluded_lang_text_parts.append(s)
                else:
                    self.visible_text_parts.append(s)

    def visible_text(self) -> str:
        return " ".join(self.visible_text_parts)

    def excluded_lang_text(self) -> str:
        return " ".join(self.excluded_lang_text_parts)


def parse_html_404(raw_html: str, *, expected_lang: str = "en") -> Dict[str, Any]:
    excl = ("zh",) if expected_lang == "en" else ()
    parser = Html404Parser(exclude_lang_prefixes=excl)
    parser.feed(raw_html)
    parser.close()
    text = parser.visible_text()
    excl_text = parser.excluded_lang_text()
    return {
        "html_lang": parser.html_lang,
        "robots_meta": parser.robots_meta,
        "title": parser.titles[0] if parser.titles else "",
        "h1": parser.h1s[0] if parser.h1s else "",
        "links": parser.links,
        "visible_text": text,
        "has_home_link": any(href in ("/", "/en", "/zh", "/en/", "/zh/") for href in parser.links),
        "has_noindex": any("noindex" in r.lower() for r in parser.robots_meta),
        "han_count": len(HAN_RE.findall(text)),
        "switcher_excluded_han": len(HAN_RE.findall(excl_text)),
    }


def _scan_sensitive_leaks(text: str) -> List[str]:
    return sorted({m.group(0)[:80] for m in SENSITIVE_LEAK_RE.finditer(text)})


# ---------------------------------------------------------------------------
# Validators (pure functions for easy offline unit testing)
# ---------------------------------------------------------------------------


def validate_problem_response(
    resp: HttpResponse,
    expected_status: int,
    *,
    layer: str,
    seen_request_ids: Dict[str, str],
    allow_public_cache: bool = False,
) -> Tuple[List[Finding], Optional[Dict[str, Any]]]:
    """Validate an RFC 9457 Problem Details response against FinHot's OpenAPI schema."""
    findings: List[Finding] = []
    if resp.error:
        findings.append(Finding("ERROR", layer, "transport_error", resp.url, resp.error))
        return findings, None

    if resp.status != expected_status:
        findings.append(
            Finding(
                "WARN" if resp.status in (400, 404, 405, 409) else "ERROR",
                layer,
                "unexpected_error_status",
                resp.url,
                f"Expected HTTP {expected_status}, got {resp.status}.",
                {"expected": expected_status, "actual": resp.status, "body_preview": resp.text()[:200]},
            )
        )

    ct = resp.header("content-type")
    mt = _media_type(ct)
    if mt != "application/problem+json":
        findings.append(
            Finding(
                "ERROR",
                layer,
                "non_problem_content_type",
                resp.url,
                f"Expected application/problem+json, got {ct or '<missing>'}.",
                {"status": resp.status, "content_type": ct},
            )
        )

    body = resp.json_obj()
    if body is None:
        findings.append(
            Finding(
                "ERROR",
                layer,
                "invalid_problem_json",
                resp.url,
                "Error body is not a valid JSON object.",
                {"body_preview": resp.text()[:200]},
            )
        )
        return findings, None

    missing = [k for k in REQUIRED_PROBLEM_KEYS if k not in body or body[k] in (None, "")]
    if missing:
        findings.append(
            Finding(
                "ERROR",
                layer,
                "problem_missing_required_keys",
                resp.url,
                f"Problem JSON missing required OpenAPI keys: {', '.join(missing)}.",
                {"missing": missing, "keys": sorted(body.keys())},
            )
        )

    body_status = body.get("status")
    if isinstance(body_status, int) and body_status != resp.status:
        findings.append(
            Finding(
                "ERROR",
                layer,
                "problem_status_mismatch",
                resp.url,
                f"Problem body status={body_status} disagrees with HTTP {resp.status}.",
                {"http_status": resp.status, "body_status": body_status},
            )
        )

    hdr_rid = resp.header("x-request-id")
    body_rid = str(body.get("requestId", ""))
    if not hdr_rid:
        findings.append(
            Finding(
                "WARN",
                layer,
                "missing_x_request_id_header",
                resp.url,
                "OpenAPI documents X-Request-Id header on Problem responses, but it is absent.",
                {"body_request_id": body_rid},
            )
        )
    elif body_rid and hdr_rid != body_rid:
        findings.append(
            Finding(
                "ERROR",
                layer,
                "request_id_mismatch",
                resp.url,
                f"X-Request-Id ({hdr_rid}) != body.requestId ({body_rid}).",
            )
        )

    rid_key = body_rid or hdr_rid
    if rid_key:
        if rid_key in seen_request_ids:
            findings.append(
                Finding(
                    "ERROR",
                    layer,
                    "duplicate_request_id",
                    resp.url,
                    f"Correlation ID {rid_key} reused across distinct requests.",
                    {"previous_url": seen_request_ids[rid_key]},
                )
            )
        else:
            seen_request_ids[rid_key] = resp.url

    cc = resp.header("cache-control")
    if not allow_public_cache and _is_public_cacheable(cc):
        findings.append(
            Finding(
                "WARN",
                layer,
                "error_publicly_cacheable",
                resp.url,
                f"HTTP {resp.status} error response is publicly cacheable ({cc}).",
                {"status": resp.status, "cache_control": cc},
            )
        )

    leaks = _scan_sensitive_leaks(resp.text())
    if leaks:
        findings.append(
            Finding(
                "ERROR",
                layer,
                "error_sensitive_leak",
                resp.url,
                f"Error response may leak internal details: {leaks}",
                {"matches": leaks},
            )
        )

    return findings, body


def compare_bilingual_errors(
    en_resp: HttpResponse,
    zh_resp: HttpResponse,
    en_body: Optional[Dict[str, Any]],
    zh_body: Optional[Dict[str, Any]],
    *,
    label: str,
) -> List[Finding]:
    """Compare EN vs ZH Problem Details for structural parity and localization."""
    findings: List[Finding] = []
    if en_resp.error or zh_resp.error:
        return findings

    if en_resp.status != zh_resp.status:
        findings.append(
            Finding(
                "ERROR",
                "bilingual_errors",
                "bilingual_status_drift",
                zh_resp.url,
                f"{label}: status drift lang=en ({en_resp.status}) vs lang=zh ({zh_resp.status}).",
            )
        )
    if en_body and zh_body:
        for field_name in ("type", "code"):
            if en_body.get(field_name) != zh_body.get(field_name):
                findings.append(
                    Finding(
                        "ERROR",
                        "bilingual_errors",
                        "bilingual_problem_field_drift",
                        zh_resp.url,
                        f"{label}: {field_name} drift en={en_body.get(field_name)!r} vs zh={zh_body.get(field_name)!r}.",
                    )
                )
        en_text = f"{en_body.get('title', '')} {en_body.get('detail', '')}"
        zh_text = f"{zh_body.get('title', '')} {zh_body.get('detail', '')}"
        en_han = len(HAN_RE.findall(en_text))
        zh_han = len(HAN_RE.findall(zh_text))
        if en_han > 0:
            findings.append(
                Finding(
                    "WARN",
                    "bilingual_errors",
                    "en_error_han_leak",
                    en_resp.url,
                    f"{label}: lang=en error response contains {en_han} Han character(s).",
                    {"title": en_body.get("title"), "detail": en_body.get("detail")},
                )
            )
        if zh_han == 0 and en_text.strip() == zh_text.strip():
            findings.append(
                Finding(
                    "INFO",
                    "bilingual_errors",
                    "zh_error_english_only",
                    zh_resp.url,
                    f"{label}: lang=zh returns identical English-only Problem title/detail.",
                    {"title": zh_body.get("title"), "detail": zh_body.get("detail")},
                )
            )
    return findings


def compare_head_and_get(get_resp: HttpResponse, head_resp: HttpResponse) -> List[Finding]:
    """Compare HEAD vs GET responses per RFC 9110 §9.3.2."""
    findings: List[Finding] = []
    if get_resp.error or head_resp.error:
        findings.append(
            Finding(
                "ERROR",
                "method_guards",
                "head_get_transport_error",
                head_resp.url,
                head_resp.error or get_resp.error or "transport error",
            )
        )
        return findings

    if head_resp.status != get_resp.status:
        findings.append(
            Finding(
                "ERROR",
                "method_guards",
                "head_get_status_mismatch",
                head_resp.url,
                f"HEAD status {head_resp.status} != GET status {get_resp.status}.",
            )
        )
    if head_resp.body:
        findings.append(
            Finding(
                "ERROR",
                "method_guards",
                "head_non_empty_body",
                head_resp.url,
                f"HEAD returned non-empty body ({len(head_resp.body)} bytes).",
            )
        )

    get_ct = _media_type(get_resp.header("content-type"))
    head_ct = _media_type(head_resp.header("content-type"))
    if get_ct and head_ct and get_ct != head_ct:
        findings.append(
            Finding(
                "WARN",
                "method_guards",
                "head_get_content_type_mismatch",
                head_resp.url,
                f"HEAD Content-Type ({head_ct}) != GET ({get_ct}).",
            )
        )

    get_etag = get_resp.header("etag")
    head_etag = head_resp.header("etag")
    if get_etag != head_etag:
        findings.append(
            Finding(
                "WARN",
                "method_guards",
                "head_get_etag_mismatch",
                head_resp.url,
                f"HEAD ETag ({head_etag or '<absent>'}) != GET ETag ({get_etag or '<absent>'}).",
            )
        )

    head_cl = head_resp.header("content-length")
    if head_cl and head_cl.isdigit() and get_resp.body:
        if int(head_cl) != len(get_resp.body):
            findings.append(
                Finding(
                    "WARN",
                    "method_guards",
                    "head_content_length_mismatch",
                    head_resp.url,
                    f"HEAD Content-Length={head_cl} != GET body bytes={len(get_resp.body)}.",
                )
            )
    return findings


def validate_405_response(
    resp: HttpResponse,
    *,
    expected_methods: Sequence[str],
    seen_request_ids: Dict[str, str],
    expect_problem_json: bool = True,
) -> List[Finding]:
    """Validate 405 Method Not Allowed responses and Allow header."""
    findings: List[Finding] = []
    if resp.error:
        findings.append(Finding("ERROR", "method_guards", "transport_error", resp.url, resp.error))
        return findings

    if resp.status != 405:
        findings.append(
            Finding(
                "ERROR",
                "method_guards",
                "method_guard_not_405",
                resp.url,
                f"{resp.method} returned HTTP {resp.status} instead of 405 Method Not Allowed.",
                {"body_preview": resp.text()[:180]},
            )
        )
        return findings

    allow = _parse_allow(resp.header("allow"))
    if not allow:
        findings.append(
            Finding(
                "ERROR",
                "method_guards",
                "405_missing_allow_header",
                resp.url,
                f"RFC 9110 §15.5.6 violation: {resp.method} 405 response missing Allow header.",
            )
        )
    else:
        missing = sorted(set(m.upper() for m in expected_methods) - set(allow))
        if missing:
            findings.append(
                Finding(
                    "WARN",
                    "method_guards",
                    "405_allow_missing_expected_methods",
                    resp.url,
                    f"Allow header ({', '.join(allow)}) omits expected method(s): {', '.join(missing)}.",
                )
            )

    if expect_problem_json:
        pf, _ = validate_problem_response(
            resp, 405, layer="method_guards", seen_request_ids=seen_request_ids
        )
        findings.extend(pf)
    return findings


def validate_range_response(
    resp: HttpResponse,
    *,
    full_length: int,
    requested_end: int,
    base_etag: str,
    unsatisfiable: bool = False,
) -> List[Finding]:
    """Validate HTTP Range response (206 / 200 / 416) per RFC 9110 §14."""
    findings: List[Finding] = []
    if resp.error:
        findings.append(Finding("ERROR", "conditional_range", "transport_error", resp.url, resp.error))
        return findings

    if unsatisfiable:
        if resp.status == 416:
            cr = resp.header("content-range")
            if not cr.startswith("bytes */"):
                findings.append(
                    Finding(
                        "WARN",
                        "conditional_range",
                        "416_missing_content_range",
                        resp.url,
                        f"416 Range Not Satisfiable missing RFC 9110 'bytes */N' Content-Range (got {cr!r}).",
                    )
                )
        elif resp.status == 200:
            findings.append(
                Finding(
                    "INFO",
                    "conditional_range",
                    "unsatisfiable_range_ignored_200",
                    resp.url,
                    "Server returned 200 full representation for unsatisfiable Range header.",
                )
            )
        else:
            findings.append(
                Finding(
                    "WARN",
                    "conditional_range",
                    "unsatisfiable_range_unexpected_status",
                    resp.url,
                    f"Unsatisfiable Range returned HTTP {resp.status} (expected 416 or 200).",
                )
            )
        return findings

    if resp.status == 206:
        cr = resp.header("content-range")
        m = CONTENT_RANGE_RE.match(cr)
        if not m:
            findings.append(
                Finding(
                    "ERROR",
                    "conditional_range",
                    "206_invalid_content_range",
                    resp.url,
                    f"206 Partial Content has missing or invalid Content-Range: {cr!r}.",
                )
            )
        else:
            start, end, total = int(m.group(1)), int(m.group(2)), m.group(3)
            expected_len = end - start + 1
            if len(resp.body) != expected_len:
                findings.append(
                    Finding(
                        "ERROR",
                        "conditional_range",
                        "206_length_mismatch",
                        resp.url,
                        f"206 body length {len(resp.body)} != Content-Range span {expected_len} ({cr}).",
                    )
                )
            if total != "*" and full_length > 0 and int(total) != full_length:
                findings.append(
                    Finding(
                        "WARN",
                        "conditional_range",
                        "206_total_mismatch",
                        resp.url,
                        f"206 Content-Range total={total} != baseline GET length={full_length}.",
                    )
                )
        is_weak, _ = _parse_etag(base_etag)
        if is_weak:
            findings.append(
                Finding(
                    "INFO",
                    "conditional_range",
                    "206_with_weak_etag",
                    resp.url,
                    f"206 Partial Content returned on resource with weak ETag ({base_etag}); clients should not stitch ranges across weak validators (RFC 9110 §13.1.5).",
                    {"content_range": cr, "etag": base_etag, "accept_ranges": resp.header("accept-ranges")},
                )
            )
        if not resp.has_header("accept-ranges"):
            findings.append(
                Finding(
                    "INFO",
                    "conditional_range",
                    "206_without_accept_ranges",
                    resp.url,
                    "Edge/origin served 206 Partial Content without advertising Accept-Ranges: bytes.",
                )
            )
    elif resp.status == 200:
        findings.append(
            Finding(
                "INFO",
                "conditional_range",
                "range_ignored_200",
                resp.url,
                f"Range: bytes=0-{requested_end} ignored cleanly with HTTP 200 ({len(resp.body)} B).",
            )
        )
    else:
        findings.append(
            Finding(
                "WARN",
                "conditional_range",
                "range_unexpected_status",
                resp.url,
                f"Range probe returned unexpected HTTP {resp.status}.",
            )
        )
    return findings


def validate_html_404(resp: HttpResponse, *, expected_lang: str, marker: Optional[str] = None) -> Tuple[List[Finding], Dict[str, Any]]:
    """Validate an HTML 404 page for SEO, caching, i18n, and reflection hygiene."""
    findings: List[Finding] = []
    if resp.error:
        findings.append(Finding("ERROR", "html_404", "transport_error", resp.url, resp.error))
        return findings, {}

    if resp.status != 404:
        findings.append(
            Finding(
                "ERROR",
                "html_404",
                "soft_404_or_wrong_status",
                resp.url,
                f"Nonexistent HTML route returned HTTP {resp.status} instead of 404.",
            )
        )

    ct = resp.header("content-type")
    if _media_type(ct) != "text/html":
        findings.append(
            Finding(
                "WARN",
                "html_404",
                "html_404_wrong_content_type",
                resp.url,
                f"Expected text/html for 404 page, got {ct or '<missing>'}.",
            )
        )
    elif not _has_charset(ct):
        findings.append(
            Finding(
                "WARN",
                "html_404",
                "html_404_missing_charset",
                resp.url,
                f"404 HTML Content-Type omits charset=utf-8 ({ct}).",
            )
        )

    cc = resp.header("cache-control")
    if _is_public_cacheable(cc):
        findings.append(
            Finding(
                "WARN",
                "html_404",
                "html_404_publicly_cacheable",
                resp.url,
                f"HTML 404 page is publicly cacheable ({cc}).",
            )
        )

    raw = resp.text()
    parsed = parse_html_404(raw, expected_lang=expected_lang)

    if not parsed["has_noindex"] and "noindex" not in resp.header("x-robots-tag").lower():
        findings.append(
            Finding(
                "WARN",
                "html_404",
                "html_404_missing_noindex",
                resp.url,
                "HTML 404 page lacks noindex in both <meta name='robots'> and X-Robots-Tag.",
            )
        )
    if not parsed["title"]:
        findings.append(Finding("WARN", "html_404", "html_404_empty_title", resp.url, "HTML 404 page has empty <title>."))
    if not parsed["h1"]:
        findings.append(Finding("WARN", "html_404", "html_404_empty_h1", resp.url, "HTML 404 page has empty <h1>."))
    if not parsed["has_home_link"]:
        findings.append(Finding("WARN", "html_404", "html_404_no_home_link", resp.url, "HTML 404 page lacks a navigation link back to home."))

    hl = parsed["html_lang"].lower()
    if not hl:
        findings.append(Finding("WARN", "html_404", "html_404_missing_lang", resp.url, "HTML 404 page missing <html lang>."))
    elif expected_lang == "en" and not hl.startswith("en"):
        findings.append(
            Finding(
                "WARN",
                "html_404",
                "html_404_lang_mismatch",
                resp.url,
                f"Expected English <html lang> on /en/* 404, got {parsed['html_lang']!r}.",
            )
        )
    elif expected_lang == "zh" and not hl.startswith("zh"):
        findings.append(
            Finding(
                "WARN",
                "html_404",
                "html_404_lang_mismatch",
                resp.url,
                f"Expected Chinese <html lang> on ZH 404, got {parsed['html_lang']!r}.",
            )
        )

    if expected_lang == "en" and parsed["han_count"] > 0:
        findings.append(
            Finding(
                "WARN",
                "html_404",
                "html_404_en_han_leak",
                resp.url,
                f"/en/* 404 page visible text contains {parsed['han_count']} Han character(s).",
                {"title": parsed["title"], "h1": parsed["h1"]},
            )
        )

    if marker and marker in raw:
        findings.append(
            Finding(
                "ERROR",
                "html_404",
                "html_404_unescaped_marker_reflection",
                resp.url,
                f"Raw unescaped marker {marker!r} reflected inside HTML 404 body.",
            )
        )

    leaks = _scan_sensitive_leaks(raw)
    if leaks:
        findings.append(
            Finding(
                "ERROR",
                "html_404",
                "html_404_sensitive_leak",
                resp.url,
                f"HTML 404 body may leak internal details: {leaks}",
            )
        )

    return findings, {
        "status": resp.status,
        "bytes": len(resp.body),
        "cache_control": cc,
        "html_lang": parsed["html_lang"],
        "has_noindex": parsed["has_noindex"],
        "x_robots_tag": resp.header("x-robots-tag"),
        "title": parsed["title"],
        "h1": parsed["h1"],
        "han_count": parsed["han_count"],
        "switcher_excluded_han": parsed["switcher_excluded_han"],
        "has_home_link": parsed["has_home_link"],
    }


def check_openapi_error_contract(spec: Dict[str, Any]) -> Tuple[List[Finding], Dict[str, Any]]:
    """Verify docs/openapi-v1.json Problem schema & response definitions."""
    findings: List[Finding] = []
    schemas = spec.get("components", {}).get("schemas", {})
    problem = schemas.get("Problem")
    responses = spec.get("components", {}).get("responses", {})
    paths = spec.get("paths", {})

    summary: Dict[str, Any] = {
        "paths_count": len(paths),
        "problem_schema_present": isinstance(problem, dict),
        "problem_required": problem.get("required", []) if isinstance(problem, dict) else [],
        "error_responses_checked": [],
        "paths_missing_405": [],
        "paths_missing_400": [],
    }
    if not isinstance(problem, dict):
        findings.append(
            Finding("ERROR", "openapi_contract", "missing_problem_schema", "openapi-v1.json", "Missing components.schemas.Problem.")
        )
        return findings, summary

    req_set = set(problem.get("required", []))
    missing_req = sorted(set(REQUIRED_PROBLEM_KEYS) - req_set)
    if missing_req:
        findings.append(
            Finding(
                "WARN",
                "openapi_contract",
                "problem_schema_missing_keys",
                "openapi-v1.json",
                f"OpenAPI Problem schema omits expected keys: {', '.join(missing_req)}.",
            )
        )

    for rname, rdef in sorted(responses.items()):
        if not isinstance(rdef, dict):
            continue
        content = rdef.get("content", {})
        if "application/problem+json" in content:
            hdrs = rdef.get("headers", {})
            has_xrid = "X-Request-Id" in hdrs
            summary["error_responses_checked"].append({"name": rname, "has_x_request_id": has_xrid})
            if not has_xrid:
                findings.append(
                    Finding(
                        "WARN",
                        "openapi_contract",
                        "openapi_error_missing_x_request_id",
                        f"openapi-v1.json#/components/responses/{rname}",
                        f"Problem response {rname} omits X-Request-Id header declaration.",
                    )
                )

    for p, pitem in sorted(paths.items()):
        if not isinstance(pitem, dict):
            continue
        get_op = pitem.get("get")
        if not isinstance(get_op, dict):
            continue
        rkeys = set(get_op.get("responses", {}).keys())
        if "405" not in rkeys:
            summary["paths_missing_405"].append(p)
        if "400" not in rkeys:
            summary["paths_missing_400"].append(p)

    if summary["paths_missing_405"]:
        findings.append(
            Finding(
                "INFO",
                "openapi_contract",
                "openapi_paths_missing_405",
                "openapi-v1.json",
                f"{len(summary['paths_missing_405'])} GET paths omit documented 405 response.",
            )
        )
    return findings, summary


# ---------------------------------------------------------------------------
# Full 7-layer Audit Orchestrator
# ---------------------------------------------------------------------------


def _load_openapi_spec(path: Optional[str]) -> Optional[Dict[str, Any]]:
    candidates: List[str] = []
    if path:
        candidates.append(path)
    else:
        here = os.path.dirname(os.path.abspath(__file__))
        candidates.append(os.path.normpath(os.path.join(here, "..", "docs", "openapi-v1.json")))
    for c in candidates:
        if os.path.isfile(c):
            try:
                with open(c, "r", encoding="utf-8") as f:
                    obj = json.load(f)
                if isinstance(obj, dict):
                    return obj
            except Exception:
                return None
    return None


def run_audit(
    base_url: str,
    *,
    delay: float = DEFAULT_DELAY,
    timeout: float = DEFAULT_TIMEOUT,
    openapi_file: Optional[str] = None,
) -> Dict[str, Any]:
    client = PoliteHttpClient(base_url, delay=delay, timeout=timeout)
    findings: List[Finding] = []
    seen_request_ids: Dict[str, str] = {}
    layer_data: Dict[str, Any] = {}

    # ------------------------------------------------------------------
    # Layer 1: RFC 9457 Problem Details & Problem URI resolvability
    # ------------------------------------------------------------------
    problem_cases = [
        ("limit_too_high", "/api/v1/items?limit=9999&lang=en", 400, False),
        ("limit_zero", "/api/v1/items?limit=0&lang=en", 400, False),
        ("limit_non_int", "/api/v1/items?limit=abc&lang=en", 400, False),
        ("window_invalid", "/api/v1/items?window=99d&lang=en", 400, False),
        ("category_invalid", "/api/v1/items?category=nonexistent-cat&lang=en", 400, False),
        ("region_invalid", "/api/v1/items?region=mars&lang=en", 400, False),
        ("mode_invalid", "/api/v1/items?mode=bogus&lang=en", 400, False),
        ("unknown_param", "/api/v1/items?limit=1&lang=en&unknown_audit_param=1", 400, False),
        ("bad_cursor", "/api/v1/items?limit=1&lang=en&cursor=not-a-valid-cursor", 400, False),
        ("hot_fields_invalid", "/api/v1/hot-topics?lang=en&fields=bogus", 400, False),
        ("unknown_api_path", "/api/v1/nonexistent-audit-probe", 404, False),
        ("story_not_a_uuid", "/api/v1/stories/not-a-uuid?lang=en", 404, False),
        ("story_zero_uuid", "/api/v1/stories/00000000-0000-0000-0000-000000000000?lang=en", 404, False),
        ("daily_bad_date", "/api/v1/dailies/not-a-date?lang=en", 400, False),
        ("daily_missing_date", "/api/v1/dailies/1999-01-01?lang=en", 404, False),
        ("weekly_bad_week", "/api/v1/weeklies/2026-W99?lang=en", 400, False),
        ("monthly_bad_month", "/api/v1/monthlies/2026-13?lang=en", 400, False),
        ("agent_story_missing", "/api/v1/agent/stories/not-a-uuid?lang=en", 404, False),
        ("changes_bad_cursor", "/api/v1/selected/changes?cursor=badcursor", 409, False),
        ("changes_no_cursor", "/api/v1/selected/changes", 409, False),
    ]
    l1_results: List[Dict[str, Any]] = []
    en_ref_responses: Dict[str, Tuple[HttpResponse, Optional[Dict[str, Any]]]] = {}
    problem_type_uris: set = set()

    for label, path, exp_status, allow_pub in problem_cases:
        resp = client.request("GET", path, headers={"Accept": "application/json"})
        pf, body = validate_problem_response(
            resp,
            exp_status,
            layer="rfc9457_problems",
            seen_request_ids=seen_request_ids,
            allow_public_cache=allow_pub,
        )
        findings.extend(pf)
        if body and isinstance(body.get("type"), str) and body["type"].startswith("/"):
            problem_type_uris.add(body["type"])
        l1_results.append(
            {
                "case": label,
                "path": path,
                "expected": exp_status,
                "status": resp.status,
                "content_type": resp.header("content-type"),
                "cache_control": resp.header("cache-control"),
                "x_request_id": resp.header("x-request-id"),
                "cors_acao": resp.header("access-control-allow-origin"),
                "code": body.get("code") if body else None,
                "type": body.get("type") if body else None,
                "bytes": len(resp.body),
            }
        )
        en_ref_responses[label] = (resp, body)

    # Probe whether relative /problems/* URIs resolve (RFC 9457 §3.1.1 guidance).
    problem_uri_checks: List[Dict[str, Any]] = []
    for ptype in sorted(problem_type_uris)[:4]:
        pr = client.request("GET", ptype)
        problem_uri_checks.append(
            {"path": ptype, "status": pr.status, "content_type": pr.header("content-type"), "bytes": len(pr.body)}
        )
        if pr.status == 404:
            findings.append(
                Finding(
                    "INFO",
                    "rfc9457_problems",
                    "problem_type_uri_404",
                    pr.url,
                    f"Problem type URI {ptype} does not resolve to documentation (HTTP 404); valid per RFC 9457 if used purely as an identifier, but resolvable docs improve agent DX.",
                )
            )

    layer_data["rfc9457_problems"] = {"cases": l1_results, "type_uri_checks": problem_uri_checks}

    # ------------------------------------------------------------------
    # Layer 2: Bilingual error localization & harmless reflection safety
    # ------------------------------------------------------------------
    bilingual_pairs = [
        ("limit_too_high", "/api/v1/items?limit=9999&lang=zh", 400),
        ("window_invalid", "/api/v1/items?window=99d&lang=zh", 400),
        ("story_not_a_uuid", "/api/v1/stories/not-a-uuid?lang=zh", 404),
        ("daily_bad_date", "/api/v1/dailies/not-a-date?lang=zh", 400),
        ("agent_story_missing", "/api/v1/agent/stories/not-a-uuid?lang=zh", 404),
    ]
    l2_pairs: List[Dict[str, Any]] = []
    for label, zh_path, exp_status in bilingual_pairs:
        zh_resp = client.request("GET", zh_path, headers={"Accept": "application/json"})
        pf, zh_body = validate_problem_response(
            zh_resp, exp_status, layer="bilingual_errors", seen_request_ids=seen_request_ids
        )
        findings.extend(pf)
        en_resp, en_body = en_ref_responses[label]
        findings.extend(compare_bilingual_errors(en_resp, zh_resp, en_body, zh_body, label=label))
        l2_pairs.append(
            {
                "case": label,
                "en_status": en_resp.status,
                "zh_status": zh_resp.status,
                "en_detail": (en_body or {}).get("detail"),
                "zh_detail": (zh_body or {}).get("detail"),
                "identical_text": (
                    (en_body or {}).get("title") == (zh_body or {}).get("title")
                    and (en_body or {}).get("detail") == (zh_body or {}).get("detail")
                ),
            }
        )

    # Harmless reflection probe on API story ID and unknown query param name.
    l2_reflections: List[Dict[str, Any]] = []
    for label, rpath in [
        ("story_marker", f"/api/v1/stories/{BENIGN_MARKER_ENC}?lang=en"),
        ("unknown_param_marker", f"/api/v1/items?lang=en&{BENIGN_MARKER_ENC}=1"),
    ]:
        rr = client.request("GET", rpath, headers={"Accept": "application/json"})
        raw_txt = rr.text()
        ct = _media_type(rr.header("content-type"))
        nosniff = rr.header("x-content-type-options").lower() == "nosniff"
        reflected = BENIGN_MARKER_RAW in raw_txt
        l2_reflections.append(
            {
                "case": label,
                "path": rpath,
                "status": rr.status,
                "content_type": rr.header("content-type"),
                "nosniff": nosniff,
                "marker_reflected_in_json": reflected,
            }
        )
        if reflected and (ct != "application/problem+json" or not nosniff):
            findings.append(
                Finding(
                    "ERROR",
                    "bilingual_errors",
                    "unsafe_marker_reflection",
                    rr.url,
                    f"Marker reflected with content-type={ct!r}, nosniff={nosniff}.",
                )
            )
        elif reflected:
            findings.append(
                Finding(
                    "INFO",
                    "bilingual_errors",
                    "json_marker_echo_with_nosniff",
                    rr.url,
                    f"Benign marker echoed verbatim inside JSON detail string (safe under application/problem+json + nosniff={nosniff}).",
                )
            )

    layer_data["bilingual_errors"] = {"pairs": l2_pairs, "reflections": l2_reflections}

    # ------------------------------------------------------------------
    # Layer 3: HTTP method semantics & read-only guards
    # ------------------------------------------------------------------
    head_get_targets = [
        ("html_en", "/en"),
        ("html_zh", "/zh"),
        ("rest_items", "/api/v1/items?limit=1&lang=en"),
        ("rest_hot", "/api/v1/hot-topics?limit=1&lang=en"),
        ("agent_md", "/api/v1/agent?lang=en"),
        ("rss_en", "/en/feed.xml"),
        ("openapi", "/openapi-v1.json"),
        ("api_catalog", "/.well-known/api-catalog"),
    ]
    baseline_gets: Dict[str, HttpResponse] = {}
    l3_head_get: List[Dict[str, Any]] = []
    for name, path in head_get_targets:
        gr = client.request("GET", path)
        hr = client.request("HEAD", path)
        baseline_gets[name] = gr
        findings.extend(compare_head_and_get(gr, hr))
        l3_head_get.append(
            {
                "surface": name,
                "path": path,
                "get_status": gr.status,
                "head_status": hr.status,
                "get_bytes": len(gr.body),
                "head_bytes": len(hr.body),
                "head_content_length": hr.header("content-length"),
                "get_etag": gr.header("etag"),
                "head_etag": hr.header("etag"),
                "get_ct": gr.header("content-type"),
                "head_ct": hr.header("content-type"),
            }
        )

    method_guard_targets = [
        ("POST", "/api/v1/items?lang=en", ("GET", "HEAD", "OPTIONS"), True),
        ("DELETE", "/api/v1/items?lang=en", ("GET", "HEAD", "OPTIONS"), True),
        ("PUT", "/api/v1/hot-topics?lang=en", ("GET", "HEAD", "OPTIONS"), True),
        ("POST", "/api/v1/agent/latest?lang=en", ("GET", "HEAD", "OPTIONS"), True),
        ("POST", "/en/feed.xml", ("GET", "HEAD"), False),
        ("DELETE", "/openapi-v1.json", ("GET", "HEAD"), False),
    ]
    l3_guards: List[Dict[str, Any]] = []
    for method, path, exp_methods, exp_prob in method_guard_targets:
        mr = client.request(method, path)
        if exp_prob:
            findings.extend(
                validate_405_response(
                    mr,
                    expected_methods=exp_methods,
                    seen_request_ids=seen_request_ids,
                    expect_problem_json=True,
                )
            )
        else:
            if mr.status == 405:
                findings.extend(
                    validate_405_response(
                        mr,
                        expected_methods=exp_methods,
                        seen_request_ids=seen_request_ids,
                        expect_problem_json=False,
                    )
                )
            else:
                findings.append(
                    Finding(
                        "INFO",
                        "method_guards",
                        "non_api_method_status",
                        mr.url,
                        f"{method} on {path} returned HTTP {mr.status} (Allow={mr.header('allow') or '<absent>'}).",
                    )
                )
        l3_guards.append(
            {
                "method": method,
                "path": path,
                "status": mr.status,
                "allow": mr.header("allow"),
                "content_type": mr.header("content-type"),
                "cache_control": mr.header("cache-control"),
            }
        )

    # Check OPTIONS Allow parity on /api/v1/items and /api/v1/agent/latest.
    l3_options: List[Dict[str, Any]] = []
    for opath in ("/api/v1/items?lang=en", "/api/v1/agent/latest?lang=en"):
        opr = client.request("OPTIONS", opath)
        l3_options.append(
            {
                "path": opath,
                "status": opr.status,
                "allow": opr.header("allow"),
                "acam": opr.header("access-control-allow-methods"),
            }
        )
        post_match = next((g for g in l3_guards if g["path"] == opath and g["method"] == "POST"), None)
        if post_match and opr.header("allow") and post_match["allow"]:
            if _parse_allow(opr.header("allow")) != _parse_allow(post_match["allow"]):
                findings.append(
                    Finding(
                        "WARN",
                        "method_guards",
                        "options_405_allow_mismatch",
                        opr.url,
                        f"OPTIONS Allow ({opr.header('allow')}) != POST 405 Allow ({post_match['allow']}).",
                    )
                )

    layer_data["method_guards"] = {"head_vs_get": l3_head_get, "mutating_method_probes": l3_guards, "options_probes": l3_options}

    # ------------------------------------------------------------------
    # Layer 4: Conditional requests & byte-range semantics (RFC 9110)
    # ------------------------------------------------------------------
    l4_cond: List[Dict[str, Any]] = []
    l4_range: List[Dict[str, Any]] = []
    rest_get = baseline_gets["rest_items"]
    rest_etag = rest_get.header("etag")
    rest_lm = rest_get.header("last-modified")
    openapi_get = baseline_gets["openapi"]
    openapi_etag = openapi_get.header("etag")

    cond_probes: List[Tuple[str, str, Dict[str, str], Tuple[int, ...]]] = []
    if rest_etag:
        cond_probes.extend(
            [
                ("inm_exact", "/api/v1/items?limit=1&lang=en", {"If-None-Match": rest_etag}, (304,)),
                ("inm_list", "/api/v1/items?limit=1&lang=en", {"If-None-Match": f'"stale-audit-tag", {rest_etag}'}, (304,)),
                ("inm_wildcard", "/api/v1/items?limit=1&lang=en", {"If-None-Match": "*"}, (304,)),
                ("inm_stale", "/api/v1/items?limit=1&lang=en", {"If-None-Match": '"definitely-stale-audit"'}, (200,)),
                (
                    "inm_overrides_ims",
                    "/api/v1/items?limit=1&lang=en",
                    {
                        "If-None-Match": '"definitely-stale-audit"',
                        "If-Modified-Since": "Sun, 01 Jan 2030 00:00:00 GMT",
                    },
                    (200,),
                ),
            ]
        )
        # Toggle weak/strong prefix to observe validator comparison behavior.
        is_weak, opaque = _parse_etag(rest_etag)
        alt_tag = opaque if is_weak else f"W/{opaque}"
        cond_probes.append(
            ("inm_weak_strong_toggle", "/api/v1/items?limit=1&lang=en", {"If-None-Match": alt_tag}, (304, 200))
        )
    cond_probes.extend(
        [
            ("ims_future", "/api/v1/items?limit=1&lang=en", {"If-Modified-Since": "Sun, 01 Jan 2030 00:00:00 GMT"}, (200, 304)),
            ("ims_past", "/api/v1/items?limit=1&lang=en", {"If-Modified-Since": "Thu, 01 Jan 1970 00:00:00 GMT"}, (200,)),
            ("ims_malformed", "/api/v1/items?limit=1&lang=en", {"If-Modified-Since": "not-a-valid-http-date"}, (200,)),
        ]
    )
    if openapi_etag:
        cond_probes.append(
            ("openapi_inm_exact", "/openapi-v1.json", {"If-None-Match": openapi_etag}, (304,))
        )

    for label, path, hdrs, exp_statuses in cond_probes:
        cr = client.request("GET", path, headers=hdrs)
        ok = cr.status in exp_statuses
        l4_cond.append(
            {
                "case": label,
                "path": path,
                "status": cr.status,
                "expected": list(exp_statuses),
                "ok": ok,
                "etag": cr.header("etag"),
                "cache_control": cr.header("cache-control"),
                "bytes": len(cr.body),
            }
        )
        if not ok:
            findings.append(
                Finding(
                    "WARN",
                    "conditional_range",
                    f"conditional_{label}_unexpected",
                    cr.url,
                    f"{label}: expected {list(exp_statuses)}, got HTTP {cr.status}.",
                    {"request_headers": hdrs, "etag": cr.header("etag"), "last_modified": rest_lm},
                )
            )
        elif label == "ims_future" and cr.status == 304:
            findings.append(
                Finding(
                    "INFO",
                    "conditional_range",
                    "ims_future_returned_304",
                    cr.url,
                    "If-Modified-Since in 2030 returned 304 even without Last-Modified header on GET baseline." if not rest_lm else "If-Modified-Since in 2030 returned 304.",
                )
            )
        elif label == "inm_weak_strong_toggle":
            findings.append(
                Finding(
                    "INFO",
                    "conditional_range",
                    "weak_strong_comparison_observed",
                    cr.url,
                    f"Toggling weak/strong ETag prefix (baseline={rest_etag}) returned HTTP {cr.status} (RFC 9110 weak comparison expects 304 on GET).",
                )
            )

    for name, path in [("rest_items", "/api/v1/items?limit=1&lang=en"), ("openapi", "/openapi-v1.json")]:
        base_r = baseline_gets[name]
        r1 = client.request("GET", path, headers={"Range": "bytes=0-99"})
        findings.extend(
            validate_range_response(
                r1, full_length=len(base_r.body), requested_end=99, base_etag=base_r.header("etag")
            )
        )
        l4_range.append(
            {
                "surface": name,
                "range": "bytes=0-99",
                "status": r1.status,
                "bytes": len(r1.body),
                "content_range": r1.header("content-range"),
                "accept_ranges": r1.header("accept-ranges"),
                "etag": r1.header("etag"),
            }
        )
        r2 = client.request("GET", path, headers={"Range": "bytes=99999999-"})
        findings.extend(
            validate_range_response(
                r2,
                full_length=len(base_r.body),
                requested_end=99999999,
                base_etag=base_r.header("etag"),
                unsatisfiable=True,
            )
        )
        l4_range.append(
            {
                "surface": name,
                "range": "bytes=99999999-",
                "status": r2.status,
                "bytes": len(r2.body),
                "content_range": r2.header("content-range"),
                "accept_ranges": r2.header("accept-ranges"),
                "etag": r2.header("etag"),
            }
        )

    layer_data["conditional_range"] = {"conditional": l4_cond, "range": l4_range}

    # ------------------------------------------------------------------
    # Layer 5: Content negotiation, query edge cases & path canon
    # ------------------------------------------------------------------
    l5_probes: List[Dict[str, Any]] = []
    negotiation_cases = [
        ("accept_xml_on_rest", "/api/v1/items?limit=1&lang=en", {"Accept": "application/xml"}),
        ("accept_plain_on_rest", "/api/v1/items?limit=1&lang=en", {"Accept": "text/plain"}),
        ("accept_q0_json_on_rest", "/api/v1/items?limit=1&lang=en", {"Accept": "application/json;q=0, text/html;q=1"}),
        ("accept_json_on_agent", "/api/v1/agent?lang=en", {"Accept": "application/json"}),
        ("duplicate_limit_param", "/api/v1/items?limit=1&limit=2&lang=en", {}),
        ("empty_limit_param", "/api/v1/items?limit=&lang=en", {}),
        ("empty_lang_param", "/api/v1/items?limit=1&lang=", {}),
        ("trailing_slash_items", "/api/v1/items/?limit=1&lang=en", {}),
        ("trailing_slash_hot", "/api/v1/hot-topics/?limit=1&lang=en", {}),
        ("trailing_slash_catalog", "/.well-known/api-catalog/", {}),
        ("uppercase_api_path", "/api/v1/ITEMS?limit=1&lang=en", {}),
        ("double_slash_api_path", "//api/v1/items?limit=1&lang=en", {}),
    ]
    for label, path, hdrs in negotiation_cases:
        nr = client.request("GET", path, headers=hdrs)
        row = {
            "case": label,
            "path": path,
            "status": nr.status,
            "content_type": nr.header("content-type"),
            "location": nr.header("location"),
            "vary": nr.header("vary"),
            "cache_control": nr.header("cache-control"),
            "bytes": len(nr.body),
        }
        l5_probes.append(row)
        if label.startswith("accept_") and nr.status == 200:
            findings.append(
                Finding(
                    "INFO",
                    "negotiation_edges",
                    "accept_header_ignored_200",
                    nr.url,
                    f"{label}: Accept={hdrs.get('Accept')} returned 200 {nr.header('content-type')} instead of 406 Not Acceptable.",
                )
            )
        elif label in ("duplicate_limit_param", "empty_limit_param", "empty_lang_param"):
            findings.append(
                Finding(
                    "INFO",
                    "negotiation_edges",
                    f"query_edge_{label}",
                    nr.url,
                    f"{label}: returned HTTP {nr.status} ({nr.header('content-type')}).",
                    {"body_preview": nr.text()[:140]},
                )
            )
        elif label.startswith("trailing_slash_") and nr.status == 404:
            findings.append(
                Finding(
                    "INFO",
                    "negotiation_edges",
                    "trailing_slash_404",
                    nr.url,
                    f"{path} returned HTTP 404 instead of redirecting (301/308) or serving the canonical route.",
                )
            )
        elif label == "double_slash_api_path" and nr.status in (301, 302, 307, 308):
            loc = nr.header("location")
            if loc.startswith("//"):
                findings.append(
                    Finding(
                        "ERROR",
                        "negotiation_edges",
                        "protocol_relative_open_redirect",
                        nr.url,
                        f"Double-slash path redirected to protocol-relative Location: {loc!r}.",
                    )
                )

    layer_data["negotiation_edges"] = {"probes": l5_probes}

    # ------------------------------------------------------------------
    # Layer 6: Bilingual HTML 404 & error-page hygiene
    # ------------------------------------------------------------------
    html_404_cases = [
        ("en_root_404", "/en/audit-missing-404", "en", None),
        ("zh_root_404", "/audit-missing-404", "zh", None),
        ("en_story_404", "/en/story/00000000-0000-0000-0000-000000000000", "en", None),
        ("zh_story_404", "/story/00000000-0000-0000-0000-000000000000", "zh", None),
        ("en_topic_404", "/en/topics/audit-missing-topic", "en", None),
        ("en_daily_404", "/en/daily/1999-01-01", "en", None),
        ("en_marker_404", f"/en/{BENIGN_MARKER_ENC}", "en", BENIGN_MARKER_RAW),
    ]
    l6_pages: List[Dict[str, Any]] = []
    for label, path, lang, marker in html_404_cases:
        hr4 = client.request("GET", path, headers={"Accept": "text/html"})
        hf, meta = validate_html_404(hr4, expected_lang=lang, marker=marker)
        findings.extend(hf)
        meta["case"] = label
        meta["path"] = path
        l6_pages.append(meta)

    layer_data["html_404"] = {"pages": l6_pages}

    # ------------------------------------------------------------------
    # Layer 7: Cross-surface error-header synthesis & OpenAPI parity
    # ------------------------------------------------------------------
    err_resps = [r for r in client.history if 400 <= r.status < 500]
    surface_stats: Dict[str, Dict[str, int]] = collections.defaultdict(
        lambda: {"count": 0, "has_nosniff": 0, "has_x_request_id": 0, "has_acao": 0, "public_cacheable": 0, "has_charset": 0}
    )
    for r in err_resps:
        p = urllib.parse.urlsplit(r.url).path
        if p.startswith("/api/v1/agent"):
            surf = "agent_api"
        elif p.startswith("/api/v1"):
            surf = "rest_api"
        elif p.endswith(".xml"):
            surf = "rss_feed"
        elif p.endswith(".json"):
            surf = "openapi_json"
        else:
            surf = "html_page"
        st = surface_stats[surf]
        st["count"] += 1
        if r.header("x-content-type-options").lower() == "nosniff":
            st["has_nosniff"] += 1
        if r.has_header("x-request-id"):
            st["has_x_request_id"] += 1
        if r.has_header("access-control-allow-origin"):
            st["has_acao"] += 1
        if _is_public_cacheable(r.header("cache-control")):
            st["public_cacheable"] += 1
        if _has_charset(r.header("content-type")):
            st["has_charset"] += 1

    for surf, st in sorted(surface_stats.items()):
        if surf in ("rest_api", "agent_api") and st["has_acao"] < st["count"]:
            findings.append(
                Finding(
                    "WARN",
                    "error_header_hygiene",
                    "api_error_missing_cors_acao",
                    surf,
                    f"{st['count'] - st['has_acao']}/{st['count']} {surf} 4xx responses omit Access-Control-Allow-Origin.",
                    dict(st),
                )
            )
        if st["has_nosniff"] < st["count"]:
            findings.append(
                Finding(
                    "WARN",
                    "error_header_hygiene",
                    "error_missing_nosniff",
                    surf,
                    f"{st['count'] - st['has_nosniff']}/{st['count']} {surf} 4xx responses omit X-Content-Type-Options: nosniff.",
                    dict(st),
                )
            )

    openapi_spec = _load_openapi_spec(openapi_file)
    openapi_summary: Dict[str, Any] = {"loaded": False}
    if openapi_spec is not None:
        of, osum = check_openapi_error_contract(openapi_spec)
        findings.extend(of)
        openapi_summary = {"loaded": True, **osum}

    layer_data["error_header_hygiene"] = {
        "total_4xx_observed": len(err_resps),
        "by_surface": dict(sorted(surface_stats.items())),
        "openapi_contract": openapi_summary,
    }

    counts = {"ERROR": 0, "WARN": 0, "INFO": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    return {
        "schema": "finhot.http-semantics-errors-audit.v1",
        "base_url": base_url.rstrip("/"),
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "stats": {
            "requests": client.request_count,
            "bytes_received": client.bytes_received,
            "transport_errors": client.transport_errors,
            "unique_request_ids": len(seen_request_ids),
            "findings": counts,
        },
        "findings": [f.to_dict() for f in findings],
        "layers": layer_data,
    }


def render_markdown(report: Dict[str, Any]) -> str:
    st = report["stats"]
    fc = st["findings"]
    lines = [
        "# FinHot HTTP Semantics, RFC 9457 Problem Details & Bilingual 404 Audit",
        "",
        f"- Target: `{report['base_url']}`",
        f"- Timestamp (UTC): `{report['timestamp_utc']}`",
        f"- Requests: `{st['requests']}` | Bytes: `{st['bytes_received']:,}` | Transport errors: `{st['transport_errors']}`",
        f"- Unique `X-Request-Id` / `requestId` values: `{st['unique_request_ids']}`",
        f"- Findings: **{fc['ERROR']} ERROR**, **{fc['WARN']} WARN**, **{fc['INFO']} INFO**",
        "",
    ]
    if report["findings"]:
        lines.append("## Findings")
        lines.append("")
        for f in report["findings"]:
            lines.append(f"- **[{f['severity']}]** `{f['layer']}` / `{f['code']}` (`{f['url']}`): {f['message']}")
        lines.append("")
    return "\n".join(lines) + "\n"


def write_atomic(path: str, content: str) -> None:
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".audit-", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


# ---------------------------------------------------------------------------
# Offline Self-Tests (valid + fault-injected cases)
# ---------------------------------------------------------------------------


def _mk_resp(
    status: int,
    body: Any = "",
    headers: Optional[Dict[str, str]] = None,
    *,
    method: str = "GET",
    url: str = "https://finhot.example/api/v1/test",
) -> HttpResponse:
    if isinstance(body, dict):
        raw = json.dumps(body).encode("utf-8")
    elif isinstance(body, str):
        raw = body.encode("utf-8")
    else:
        raw = body
    hdrs = headers or {}
    norm = _normalize_headers(list(hdrs.items()))
    return HttpResponse(url=url, method=method, status=status, headers=norm, raw_headers=list(hdrs.items()), body=raw, elapsed_ms=1.0)


class HttpSemanticsAuditSelfTests(unittest.TestCase):
    def test_valid_problem_response_passes(self) -> None:
        r = _mk_resp(
            400,
            {
                "type": "/problems/invalid-request",
                "title": "Invalid request",
                "status": 400,
                "detail": "limit must be an integer from 1 to 100.",
                "code": "invalid_request",
                "requestId": "req-1",
            },
            {
                "Content-Type": "application/problem+json",
                "X-Request-Id": "req-1",
                "Cache-Control": "no-store",
            },
        )
        findings, body = validate_problem_response(r, 400, layer="rfc9457_problems", seen_request_ids={})
        self.assertEqual(findings, [])
        self.assertEqual(body["code"], "invalid_request")

    def test_problem_missing_keys_and_status_mismatch(self) -> None:
        r = _mk_resp(
            400,
            {"title": "Bad", "status": 500, "requestId": "dup-1"},
            {"Content-Type": "application/json", "X-Request-Id": "other"},
        )
        seen = {"dup-1": "https://finhot.example/prev"}
        findings, _ = validate_problem_response(r, 400, layer="rfc9457_problems", seen_request_ids=seen)
        codes = {f.code for f in findings}
        self.assertIn("non_problem_content_type", codes)
        self.assertIn("problem_missing_required_keys", codes)
        self.assertIn("problem_status_mismatch", codes)
        self.assertIn("request_id_mismatch", codes)
        self.assertIn("duplicate_request_id", codes)

    def test_problem_public_cache_and_sensitive_leak(self) -> None:
        r = _mk_resp(
            404,
            {
                "type": "/problems/not-found",
                "title": "Not found",
                "status": 404,
                "detail": "Traceback (most recent call last): /data/inveshot/app.py",
                "code": "not_found",
                "requestId": "req-2",
            },
            {
                "Content-Type": "application/problem+json",
                "X-Request-Id": "req-2",
                "Cache-Control": "public, max-age=60",
            },
        )
        findings, _ = validate_problem_response(r, 404, layer="rfc9457_problems", seen_request_ids={})
        codes = {f.code for f in findings}
        self.assertIn("error_publicly_cacheable", codes)
        self.assertIn("error_sensitive_leak", codes)

    def test_bilingual_error_parity_and_english_only_zh(self) -> None:
        en_b = {"type": "/problems/invalid-request", "code": "invalid_request", "title": "Invalid request", "detail": "Bad."}
        zh_b = {"type": "/problems/invalid-request", "code": "invalid_request", "title": "Invalid request", "detail": "Bad."}
        en_r = _mk_resp(400, en_b, url="https://finhot.example/api?lang=en")
        zh_r = _mk_resp(400, zh_b, url="https://finhot.example/api?lang=zh")
        findings = compare_bilingual_errors(en_r, zh_r, en_b, zh_b, label="limit")
        self.assertEqual([f.code for f in findings], ["zh_error_english_only"])

    def test_bilingual_error_han_leak_on_en_and_drift(self) -> None:
        en_b = {"type": "/problems/a", "code": "a", "title": "错误", "detail": "参数无效"}
        zh_b = {"type": "/problems/b", "code": "b", "title": "错误", "detail": "参数无效"}
        en_r = _mk_resp(400, en_b, url="https://finhot.example/api?lang=en")
        zh_r = _mk_resp(404, zh_b, url="https://finhot.example/api?lang=zh")
        codes = {f.code for f in compare_bilingual_errors(en_r, zh_r, en_b, zh_b, label="x")}
        self.assertIn("bilingual_status_drift", codes)
        self.assertIn("bilingual_problem_field_drift", codes)
        self.assertIn("en_error_han_leak", codes)

    def test_head_get_parity_and_mismatch(self) -> None:
        g = _mk_resp(200, "hello", {"Content-Type": "text/plain", "ETag": '"abc"'})
        h_ok = _mk_resp(200, "", {"Content-Type": "text/plain", "ETag": '"abc"', "Content-Length": "5"}, method="HEAD")
        self.assertEqual(compare_head_and_get(g, h_ok), [])
        h_bad = _mk_resp(204, "xx", {"Content-Type": "application/json", "ETag": '"xyz"', "Content-Length": "9"}, method="HEAD")
        codes = {f.code for f in compare_head_and_get(g, h_bad)}
        self.assertIn("head_get_status_mismatch", codes)
        self.assertIn("head_non_empty_body", codes)
        self.assertIn("head_get_content_type_mismatch", codes)
        self.assertIn("head_get_etag_mismatch", codes)
        self.assertIn("head_content_length_mismatch", codes)

    def test_405_missing_allow_and_valid_405(self) -> None:
        bad = _mk_resp(405, {}, {"Content-Type": "application/json"}, method="POST")
        codes = {f.code for f in validate_405_response(bad, expected_methods=("GET", "HEAD"), seen_request_ids={})}
        self.assertIn("405_missing_allow_header", codes)
        self.assertIn("non_problem_content_type", codes)
        ok = _mk_resp(
            405,
            {
                "type": "/problems/method-not-allowed",
                "title": "Method not allowed",
                "status": 405,
                "detail": "GET only",
                "code": "method_not_allowed",
                "requestId": "req-405",
            },
            {
                "Allow": "GET, HEAD, OPTIONS",
                "Content-Type": "application/problem+json",
                "X-Request-Id": "req-405",
                "Cache-Control": "no-store",
            },
            method="POST",
        )
        self.assertEqual(validate_405_response(ok, expected_methods=("GET", "HEAD", "OPTIONS"), seen_request_ids={}), [])

    def test_range_206_weak_etag_and_invalid_content_range(self) -> None:
        r_weak = _mk_resp(
            206,
            b"0123456789",
            {"Content-Range": "bytes 0-9/100"},
        )
        findings = validate_range_response(r_weak, full_length=100, requested_end=9, base_etag='W/"abc"')
        codes = {f.code for f in findings}
        self.assertIn("206_with_weak_etag", codes)
        self.assertIn("206_without_accept_ranges", codes)

        r_bad = _mk_resp(206, b"01234", {"Content-Range": "bytes 0-9/100"})
        bad_codes = {f.code for f in validate_range_response(r_bad, full_length=100, requested_end=9, base_etag='"strong"')}
        self.assertIn("206_length_mismatch", bad_codes)

    def test_range_416_unsatisfiable(self) -> None:
        r_ok = _mk_resp(416, b"", {"Content-Range": "bytes */100"})
        self.assertEqual(validate_range_response(r_ok, full_length=100, requested_end=999, base_etag='"a"', unsatisfiable=True), [])
        r_bad = _mk_resp(416, b"", {})
        self.assertEqual(
            [f.code for f in validate_range_response(r_bad, full_length=100, requested_end=999, base_etag='"a"', unsatisfiable=True)],
            ["416_missing_content_range"],
        )

    def test_html_404_clean_and_faulty(self) -> None:
        clean_html = (
            '<!doctype html><html lang="en"><head><title>Not Found</title>'
            '<meta name="robots" content="noindex, follow"></head>'
            '<body><h1>Page not found</h1><a href="/en">Back home</a></body></html>'
        )
        r_ok = _mk_resp(404, clean_html, {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "private, no-store"})
        findings, meta = validate_html_404(r_ok, expected_lang="en", marker=BENIGN_MARKER_RAW)
        self.assertEqual(findings, [])
        self.assertTrue(meta["has_noindex"])
        self.assertTrue(meta["has_home_link"])

        bad_html = f'<html lang="zh-CN"><head></head><body>中文 {BENIGN_MARKER_RAW}</body></html>'
        r_bad = _mk_resp(200, bad_html, {"Content-Type": "text/html", "Cache-Control": "public, max-age=300"})
        codes = {f.code for f in validate_html_404(r_bad, expected_lang="en", marker=BENIGN_MARKER_RAW)[0]}
        self.assertIn("soft_404_or_wrong_status", codes)
        self.assertIn("html_404_missing_charset", codes)
        self.assertIn("html_404_publicly_cacheable", codes)
        self.assertIn("html_404_missing_noindex", codes)
        self.assertIn("html_404_empty_title", codes)
        self.assertIn("html_404_empty_h1", codes)
        self.assertIn("html_404_no_home_link", codes)
        self.assertIn("html_404_lang_mismatch", codes)
        self.assertIn("html_404_en_han_leak", codes)
        self.assertIn("html_404_unescaped_marker_reflection", codes)

    def test_openapi_error_contract_check(self) -> None:
        spec = {
            "components": {
                "schemas": {"Problem": {"required": ["type", "title", "status", "detail", "code", "requestId"]}},
                "responses": {
                    "BadRequest": {"content": {"application/problem+json": {}}, "headers": {"X-Request-Id": {}}},
                    "Conflict": {"content": {"application/problem+json": {}}, "headers": {}},
                },
            },
            "paths": {
                "/api/v1/items": {"get": {"responses": {"200": {}, "400": {}, "405": {}}}},
                "/api/v1/other": {"get": {"responses": {"200": {}}}},
            },
        }
        findings, summary = check_openapi_error_contract(spec)
        codes = {f.code for f in findings}
        self.assertIn("openapi_error_missing_x_request_id", codes)
        self.assertIn("openapi_paths_missing_405", codes)
        self.assertEqual(summary["paths_missing_400"], ["/api/v1/other"])

    def test_html_404_excludes_zh_language_switcher(self) -> None:
        switcher_html = (
            '<!doctype html><html lang="en-US"><head><title>Page not found · FinHot</title>'
            '<meta name="robots" content="noindex"></head>'
            '<body><a lang="zh-CN" href="/missing">中文</a><h1>Page not found</h1>'
            '<a href="/en">Home</a></body></html>'
        )
        r = _mk_resp(404, switcher_html, {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "private, no-store"})
        findings, meta = validate_html_404(r, expected_lang="en")
        self.assertEqual(findings, [])
        self.assertEqual(meta["han_count"], 0)
        self.assertEqual(meta["switcher_excluded_han"], 2)

    def test_etag_and_cache_control_helpers(self) -> None:
        self.assertEqual(_parse_etag('W/"abc"'), (True, '"abc"'))
        self.assertEqual(_parse_etag('"abc"'), (False, '"abc"'))
        self.assertFalse(_is_public_cacheable("no-store"))
        self.assertFalse(_is_public_cacheable("private, max-age=60"))
        self.assertTrue(_is_public_cacheable("public, max-age=60"))
        self.assertTrue(_is_public_cacheable("s-maxage=300"))
        self.assertEqual(_parse_allow("head, get, OPTIONS"), ["GET", "HEAD", "OPTIONS"])


def run_self_test() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(HttpSemanticsAuditSelfTests)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Zero-dependency HTTP semantics, RFC 9457 Problem Details & bilingual 404 auditor."
    )
    p.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"Target base URL (default: {DEFAULT_BASE_URL})")
    p.add_argument("--delay", type=float, default=DEFAULT_DELAY, help=f"Polite delay between requests in seconds (default: {DEFAULT_DELAY})")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Per-request timeout in seconds (default: {DEFAULT_TIMEOUT})")
    p.add_argument("--openapi-file", default=None, help="Optional path to OpenAPI 3.1 JSON (auto-detects ../docs/openapi-v1.json)")
    p.add_argument("--json", dest="json_path", default=None, help="Write JSON report to file path or '-' for stdout")
    p.add_argument("--md", dest="md_path", default=None, help="Write Markdown summary report to file path")
    p.add_argument("--fail-on", choices=("error", "warn", "none"), default="error", help="Exit 1 when findings reach this severity")
    p.add_argument("--self-test", action="store_true", help="Run built-in offline unit tests and exit")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        return run_self_test()

    report = run_audit(
        args.base_url,
        delay=args.delay,
        timeout=args.timeout,
        openapi_file=args.openapi_file,
    )
    md_text = render_markdown(report)
    if args.json_path == "-":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif args.json_path:
        write_atomic(args.json_path, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    if args.md_path:
        write_atomic(args.md_path, md_text)
    if args.json_path != "-":
        print(md_text)

    fc = report["stats"]["findings"]
    if args.fail_on == "error" and fc["ERROR"] > 0:
        return 1
    if args.fail_on == "warn" and (fc["ERROR"] > 0 or fc["WARN"] > 0):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

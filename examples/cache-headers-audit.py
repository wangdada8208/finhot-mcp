#!/usr/bin/env python3
"""Audit HTTP cache headers, edge behavior, security/CORS headers, and bilingual freshness.

Zero dependencies (Python 3.8+ standard library only). This read-only auditor
inspects HTTP responses across public HTML, REST API v1, Agent Markdown, static
discovery/feed endpoints, dynamic health endpoints, and admin login routes:

  1. HTTP -> HTTPS upgrade redirects: verifies http:// returns 301/308 to https://
     on the same host (warns on temporary 302/307, fails on missing upgrade).
  2. RFC 9111 Cache-Control, Age, Vary, and cf-cache-status parsing & policy:
     detects directive contradictions (public+no-store, public+private), Set-Cookie
     on publicly cacheable responses, Age exceeding effective TTL (max-age /
     s-maxage + stale-while-revalidate grace), and leaks where dynamic/admin
     no-store routes are served from shared cache (HIT or positive Age).
  3. ETag / If-None-Match 304 conditional revalidation: probes cacheable routes
     that emit weak or strong ETags and verifies 304 Not Modified with 0 bytes.
  4. Security & CORS headers: checks X-Content-Type-Options: nosniff,
     Referrer-Policy, Strict-Transport-Security (max-age), clickjacking defense
     (CSP frame-ancestors or X-Frame-Options) on HTML/admin routes,
     X-Robots-Tag on admin routes, and Access-Control-Allow-Origin on /api/v1/*.
  5. Bilingual daily freshness consistency (run120 regression guard): compares
     /api/v1/dailies/latest?lang=en vs ?lang=zh under both default edge-cached
     requests and Cache-Control: no-cache probes. On mismatch, probes
     /api/v1/dailies/{zh_date}?lang=en to separate stale edge cache
     (edge_cache_stale), origin latest-pointer lag (origin_latest_lag), and
     unpublished English editions (en_edition_not_published).
  6. Cross-route observations: compares /en vs /zh edge s-maxage TTLs and
     flags missing ETag / Vary / HSTS consistency across layers.

Supports --offline-fixtures for deterministic CI tests, --json output, --strict
(exit non-zero on warnings too), and atomic --out writes. Read-only GET only;
never modifies remote state or prints credentials.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import http.client
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

DEFAULT_BASE = "https://finhot.wangdada8208.xyz"
USER_AGENT = "finhot-mcp-cache-headers-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"
MAX_HTTP_BYTES = 4 * 1024 * 1024
HSTS_MIN_MAX_AGE = 15552000  # 180 days
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

BOOLEAN_CC_DIRECTIVES = frozenset(
    {
        "public",
        "private",
        "no-cache",
        "no-store",
        "must-revalidate",
        "proxy-revalidate",
        "immutable",
        "no-transform",
        "must-understand",
        "only-if-cached",
    }
)
NUMERIC_CC_DIRECTIVES = frozenset(
    {
        "max-age",
        "s-maxage",
        "stale-while-revalidate",
        "stale-if-error",
        "min-fresh",
        "max-stale",
    }
)
VALID_REFERRER_POLICIES = frozenset(
    {
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
    }
)


@dataclasses.dataclass(frozen=True)
class TargetSpec:
    path: str
    group: str  # public_html | public_api | public_static | dynamic_nostore | admin_nostore
    expected_status: Tuple[int, ...] = (200,)
    require_etag: bool = False
    require_cors: bool = False
    require_no_store: bool = False
    check_clickjacking: bool = False
    check_noindex: bool = False
    check_vary_encoding: bool = True
    check_304: bool = False
    notes: str = ""


DEFAULT_TARGETS: Tuple[TargetSpec, ...] = (
    # Public HTML
    TargetSpec("/", "public_html", check_clickjacking=True),
    TargetSpec("/en", "public_html", check_clickjacking=True),
    TargetSpec("/zh", "public_html", check_clickjacking=True),
    TargetSpec("/en/daily", "public_html", check_clickjacking=True),
    TargetSpec("/en/hot", "public_html", check_clickjacking=True),
    TargetSpec("/en/weekly", "public_html", check_clickjacking=True),
    TargetSpec("/en/agent", "public_html", check_clickjacking=True),
    # Public REST API v1, Agent Markdown & OpenAPI discovery
    TargetSpec(
        "/api/v1/dailies/latest?lang=en",
        "public_api",
        require_etag=True,
        require_cors=True,
        check_304=True,
    ),
    TargetSpec(
        "/api/v1/dailies/latest?lang=zh",
        "public_api",
        require_etag=True,
        require_cors=True,
        check_304=True,
    ),
    TargetSpec(
        "/api/v1/hot-topics?lang=en&limit=5",
        "public_api",
        require_etag=True,
        require_cors=True,
        check_304=True,
    ),
    TargetSpec(
        "/api/v1/items?lang=en&limit=5",
        "public_api",
        require_etag=True,
        require_cors=True,
        check_304=True,
    ),
    TargetSpec(
        "/api/v1/agent?lang=en",
        "public_api",
        require_etag=True,
        require_cors=True,
        check_304=True,
    ),
    TargetSpec(
        "/openapi-v1.json",
        "public_api",
        require_etag=True,
        require_cors=True,
        check_304=True,
    ),
    TargetSpec(
        "/.well-known/api-catalog",
        "public_static",
        require_etag=False,
        check_vary_encoding=False,
    ),
    # Public crawl control, discovery docs, and RSS feeds
    TargetSpec("/robots.txt", "public_static"),
    TargetSpec("/sitemap.xml", "public_static"),
    TargetSpec("/en/llms.txt", "public_static"),
    TargetSpec("/en/feed.xml", "public_static"),
    # Dynamic and admin routes that must never be publicly cached
    TargetSpec(
        "/api/health",
        "dynamic_nostore",
        require_no_store=True,
        check_vary_encoding=False,
    ),
    TargetSpec(
        "/admin/login",
        "admin_nostore",
        require_no_store=True,
        check_clickjacking=True,
        check_noindex=True,
        check_vary_encoding=False,
    ),
)

DEFAULT_REDIRECT_PATHS: Tuple[str, ...] = ("/", "/en")


@dataclasses.dataclass
class HttpResponse:
    url: str
    status: int
    headers: Dict[str, str]
    multi_headers: Dict[str, List[str]]
    body: bytes
    latency_ms: float
    error: Optional[str] = None

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


@dataclasses.dataclass
class Finding:
    severity: str  # error | warn | info
    code: str
    message: str


# ---------------------------------------------------------------------------
# Header parsers (RFC 9111 Cache-Control, RFC 9110 ETag / HSTS / Vary)
# ---------------------------------------------------------------------------


def parse_cache_control(raw: str) -> Dict[str, Any]:
    """Parse an HTTP Cache-Control header into flags, numeric directives, and errors."""
    result: Dict[str, Any] = {
        "raw": raw,
        "directives": {},
        "flags": [],
        "max_age": None,
        "s_maxage": None,
        "stale_while_revalidate": None,
        "stale_if_error": None,
        "effective_ttl": None,
        "invalid": [],
    }
    if not raw or not raw.strip():
        return result

    tokens: List[str] = []
    cur: List[str] = []
    in_quotes = False
    escaped = False
    for ch in raw:
        if escaped:
            cur.append(ch)
            escaped = False
        elif ch == "\\" and in_quotes:
            escaped = True
        elif ch == '"':
            in_quotes = not in_quotes
            cur.append(ch)
        elif ch == "," and not in_quotes:
            piece = "".join(cur).strip()
            if piece:
                tokens.append(piece)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        tokens.append(tail)

    directives: Dict[str, Any] = {}
    flags: List[str] = []
    invalid: List[str] = []
    for token in tokens:
        if "=" in token:
            k, v = token.split("=", 1)
            key = k.strip().lower()
            val = v.strip()
            if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                val = val[1:-1]
            if key in NUMERIC_CC_DIRECTIVES:
                if re.fullmatch(r"\d+", val):
                    num = int(val)
                    directives[key] = num
                else:
                    invalid.append(token)
                    directives[key] = val
            else:
                directives[key] = val
        else:
            key = token.strip().lower()
            directives[key] = True
            if key not in flags:
                flags.append(key)

    result["directives"] = directives
    result["flags"] = flags
    result["invalid"] = invalid
    for field_name, key in (
        ("max_age", "max-age"),
        ("s_maxage", "s-maxage"),
        ("stale_while_revalidate", "stale-while-revalidate"),
        ("stale_if_error", "stale-if-error"),
    ):
        val = directives.get(key)
        if isinstance(val, int):
            result[field_name] = val

    if result["s_maxage"] is not None:
        result["effective_ttl"] = result["s_maxage"]
    elif result["max_age"] is not None:
        result["effective_ttl"] = result["max_age"]
    return result


def parse_age(raw: str) -> Tuple[Optional[int], bool]:
    """Parse HTTP Age header. Returns (seconds_or_None, is_valid)."""
    if not raw or not raw.strip():
        return None, True
    text = raw.strip()
    if re.fullmatch(r"\d+", text):
        return int(text), True
    return None, False


def parse_vary(raw: str) -> List[str]:
    if not raw:
        return []
    return [part.strip().lower() for part in raw.split(",") if part.strip()]


def parse_hsts(raw: str) -> Dict[str, Any]:
    """Parse Strict-Transport-Security header."""
    out: Dict[str, Any] = {
        "present": bool(raw and raw.strip()),
        "raw": raw,
        "max_age": None,
        "include_subdomains": False,
        "preload": False,
        "valid": False,
    }
    if not out["present"]:
        return out
    for part in raw.split(";"):
        piece = part.strip()
        if not piece:
            continue
        if "=" in piece:
            k, v = piece.split("=", 1)
            if k.strip().lower() == "max-age":
                val = v.strip().strip('"')
                if re.fullmatch(r"\d+", val):
                    out["max_age"] = int(val)
        else:
            low = piece.lower()
            if low == "includesubdomains":
                out["include_subdomains"] = True
            elif low == "preload":
                out["preload"] = True
    out["valid"] = isinstance(out["max_age"], int) and out["max_age"] > 0
    return out


def has_clickjacking_guard(headers: Dict[str, str]) -> Tuple[bool, str]:
    """Check CSP frame-ancestors or X-Frame-Options."""
    csp = headers.get("content-security-policy", "")
    if csp:
        for directive in csp.split(";"):
            parts = directive.strip().split()
            if parts and parts[0].lower() == "frame-ancestors" and len(parts) >= 2:
                return True, f"csp:{' '.join(parts)}"
    xfo = headers.get("x-frame-options", "").strip().upper()
    if xfo in ("DENY", "SAMEORIGIN"):
        return True, f"xfo:{xfo}"
    return False, ""


def normalize_etag(etag: str) -> Tuple[bool, str]:
    """Return (is_weak, opaque_tag) per RFC 9110 weak comparison."""
    s = etag.strip()
    if s.startswith('W/"') and s.endswith('"'):
        return True, s[3:-1]
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        return False, s[1:-1]
    return False, s


def etags_weak_match(a: str, b: str) -> bool:
    if not a or not b:
        return False
    return normalize_etag(a)[1] == normalize_etag(b)[1]


# ---------------------------------------------------------------------------
# HTTP fetching (no-redirect, stdlib only)
# ---------------------------------------------------------------------------


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def live_http_get(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 15.0,
) -> HttpResponse:
    """Perform a single read-only GET without following redirects."""
    req_headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    t0 = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_HTTP_BYTES)
            latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
            raw_items = list(resp.headers.items())
            status = int(resp.status)
    except urllib.error.HTTPError as exc:
        body = exc.read(MAX_HTTP_BYTES) if exc.fp is not None else b""
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        raw_items = list(exc.headers.items()) if exc.headers is not None else []
        status = int(exc.code)
    except (urllib.error.URLError, http.client.HTTPException, socket.timeout, OSError, ssl.SSLError) as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return HttpResponse(
            url=url,
            status=0,
            headers={},
            multi_headers={},
            body=b"",
            latency_ms=latency_ms,
            error=f"{type(exc).__name__}: {exc}",
        )

    lower_headers: Dict[str, str] = {}
    multi: Dict[str, List[str]] = {}
    for k, v in raw_items:
        lk = k.lower()
        multi.setdefault(lk, []).append(v)
        if lk in lower_headers:
            lower_headers[lk] = f"{lower_headers[lk]}, {v}"
        else:
            lower_headers[lk] = v
    return HttpResponse(
        url=url,
        status=status,
        headers=lower_headers,
        multi_headers=multi,
        body=body,
        latency_ms=latency_ms,
    )


def make_fixture_fetcher(fixtures: Dict[str, Any]) -> Callable[[str, Optional[Dict[str, str]], float], HttpResponse]:
    """Build a deterministic offline fetcher from a JSON fixture dictionary.

    Keys may match either exact URL, exact path (with query), or variant keys:
      - "<url>|inm" when If-None-Match header is sent
      - "<url>|nocache" when Cache-Control: no-cache header is sent
    """
    def _fetch(url: str, headers: Optional[Dict[str, str]] = None, timeout: float = 15.0) -> HttpResponse:
        parsed = urllib.parse.urlparse(url)
        path_q = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        hdrs_low = {k.lower(): v for k, v in (headers or {}).items()}
        candidates: List[str] = []
        if "if-none-match" in hdrs_low:
            candidates.extend([f"{url}|inm", f"{path_q}|inm"])
        if "no-cache" in hdrs_low.get("cache-control", "").lower():
            candidates.extend([f"{url}|nocache", f"{path_q}|nocache"])
        candidates.extend([url, path_q])

        entry = None
        for key in candidates:
            if key in fixtures:
                entry = fixtures[key]
                break
        if entry is None:
            return HttpResponse(
                url=url,
                status=0,
                headers={},
                multi_headers={},
                body=b"",
                latency_ms=0.0,
                error=f"fixture_missing: {url}",
            )
        if entry.get("error"):
            return HttpResponse(
                url=url,
                status=0,
                headers={},
                multi_headers={},
                body=b"",
                latency_ms=float(entry.get("latency_ms", 1.0)),
                error=str(entry["error"]),
            )
        raw_hdrs = entry.get("headers") or {}
        lower_hdrs: Dict[str, str] = {}
        multi: Dict[str, List[str]] = {}
        for k, v in raw_hdrs.items():
            lk = k.lower()
            if isinstance(v, list):
                multi[lk] = [str(x) for x in v]
                lower_hdrs[lk] = ", ".join(multi[lk])
            else:
                multi[lk] = [str(v)]
                lower_hdrs[lk] = str(v)
        raw_body = entry.get("body", "")
        if isinstance(raw_body, (dict, list)):
            body_bytes = json.dumps(raw_body, ensure_ascii=False).encode("utf-8")
        else:
            body_bytes = str(raw_body).encode("utf-8")
        return HttpResponse(
            url=url,
            status=int(entry.get("status", 200)),
            headers=lower_hdrs,
            multi_headers=multi,
            body=body_bytes,
            latency_ms=float(entry.get("latency_ms", 1.0)),
        )

    return _fetch


# ---------------------------------------------------------------------------
# Audit checks
# ---------------------------------------------------------------------------


def audit_http_redirect(
    base_url: str,
    paths: Sequence[str],
    fetcher: Callable[[str, Optional[Dict[str, str]], float], HttpResponse],
    timeout: float,
    delay: float,
) -> List[Dict[str, Any]]:
    parsed_base = urllib.parse.urlparse(base_url)
    host = parsed_base.netloc
    results: List[Dict[str, Any]] = []
    for idx, path in enumerate(paths):
        if idx > 0 and delay > 0:
            time.sleep(delay)
        http_url = f"http://{host}{path}"
        resp = fetcher(http_url, None, timeout)
        findings: List[Finding] = []
        location = resp.header("location")
        if resp.error:
            findings.append(Finding("error", "redirect_fetch_error", resp.error))
        elif resp.status in (301, 308):
            loc_p = urllib.parse.urlparse(location)
            if loc_p.scheme.lower() != "https" or loc_p.netloc.lower() != host.lower():
                findings.append(
                    Finding(
                        "error",
                        "redirect_bad_location",
                        f"Expected https://{host} target, got {location!r}",
                    )
                )
        elif resp.status in (302, 307):
            loc_p = urllib.parse.urlparse(location)
            if loc_p.scheme.lower() != "https" or loc_p.netloc.lower() != host.lower():
                findings.append(
                    Finding(
                        "error",
                        "redirect_bad_location",
                        f"Expected https://{host} target, got {location!r}",
                    )
                )
            else:
                findings.append(
                    Finding(
                        "warn",
                        "redirect_temporary",
                        f"HTTP->HTTPS used temporary {resp.status} instead of 301/308",
                    )
                )
        else:
            findings.append(
                Finding(
                    "error",
                    "redirect_missing",
                    f"Expected 301/308 redirect to HTTPS, got HTTP {resp.status}",
                )
            )

        status_label = _status_from_findings(findings)
        results.append(
            {
                "url": http_url,
                "path": path,
                "status": resp.status,
                "location": location,
                "latency_ms": resp.latency_ms,
                "cf_cache_status": resp.header("cf-cache-status"),
                "result": status_label,
                "findings": [dataclasses.asdict(f) for f in findings],
            }
        )
    return results


def audit_target(
    base_url: str,
    spec: TargetSpec,
    fetcher: Callable[[str, Optional[Dict[str, str]], float], HttpResponse],
    timeout: float,
) -> Tuple[Dict[str, Any], HttpResponse]:
    url = base_url.rstrip("/") + spec.path
    resp = fetcher(url, None, timeout)
    findings: List[Finding] = []
    is_https = url.lower().startswith("https://")

    cc = parse_cache_control(resp.header("cache-control"))
    age, age_valid = parse_age(resp.header("age"))
    vary_tokens = parse_vary(resp.header("vary"))
    cf_status = resp.header("cf-cache-status").upper()
    etag = resp.header("etag")
    xcto = resp.header("x-content-type-options").lower()
    ref_pol = resp.header("referrer-policy").lower()
    hsts = parse_hsts(resp.header("strict-transport-security"))
    acao = resp.header("access-control-allow-origin")
    x_robots = resp.header("x-robots-tag")
    set_cookies = resp.multi_headers.get("set-cookie", [])
    has_cj, cj_source = has_clickjacking_guard(resp.headers)

    if resp.error:
        findings.append(Finding("error", "fetch_error", resp.error))
    else:
        if resp.status not in spec.expected_status:
            findings.append(
                Finding(
                    "error",
                    "unexpected_status",
                    f"Expected {list(spec.expected_status)}, got HTTP {resp.status}",
                )
            )

        # Cache-Control syntax & contradictions
        if not cc["raw"]:
            findings.append(Finding("warn", "cache_control_missing", "Missing Cache-Control header"))
        if cc["invalid"]:
            findings.append(
                Finding(
                    "warn",
                    "cache_control_invalid",
                    f"Malformed Cache-Control directive(s): {cc['invalid']}",
                )
            )
        if not age_valid:
            findings.append(Finding("warn", "age_invalid", f"Invalid Age header: {resp.header('age')!r}"))

        flags = set(cc["flags"])
        if "public" in flags and "private" in flags:
            findings.append(
                Finding("error", "cc_conflict_public_private", "Cache-Control mixes public and private")
            )
        if "public" in flags and "no-store" in flags:
            findings.append(
                Finding("error", "cc_conflict_public_nostore", "Cache-Control mixes public and no-store")
            )

        if "public" in flags and set_cookies:
            findings.append(
                Finding(
                    "error",
                    "set_cookie_on_public_cache",
                    f"Set-Cookie ({len(set_cookies)}) emitted on Cache-Control: public response",
                )
            )

        # Route-specific caching rules
        if spec.require_no_store:
            if "no-store" not in flags:
                findings.append(
                    Finding(
                        "error",
                        "missing_no_store",
                        f"Expected no-store on {spec.group} route, got {cc['raw']!r}",
                    )
                )
            if "public" in flags or (cc["s_maxage"] is not None and cc["s_maxage"] > 0):
                findings.append(
                    Finding(
                        "error",
                        "private_route_publicly_cacheable",
                        f"{spec.group} route allows shared caching: {cc['raw']!r}",
                    )
                )
            if cf_status == "HIT":
                findings.append(
                    Finding(
                        "error",
                        "nostore_edge_hit",
                        f"{spec.group} route served from edge cache (cf-cache-status: HIT)",
                    )
                )
            if age is not None and age > 0:
                findings.append(
                    Finding(
                        "error",
                        "nostore_positive_age",
                        f"{spec.group} route returned positive Age: {age}",
                    )
                )
        else:
            if "no-store" in flags:
                findings.append(
                    Finding(
                        "error",
                        "public_route_no_store",
                        f"Public cacheable route returned no-store: {cc['raw']!r}",
                    )
                )
            if "private" in flags:
                findings.append(
                    Finding(
                        "error",
                        "public_route_private",
                        f"Public cacheable route returned private: {cc['raw']!r}",
                    )
                )
            eff_ttl = cc["effective_ttl"]
            swr = cc["stale_while_revalidate"] or 0
            if eff_ttl is None:
                findings.append(
                    Finding("warn", "missing_ttl", "Cacheable route lacks max-age and s-maxage")
                )
            elif age is not None and age > eff_ttl:
                if age <= eff_ttl + swr and swr > 0:
                    findings.append(
                        Finding(
                            "info",
                            "age_in_swr_window",
                            f"Age {age}s exceeds TTL {eff_ttl}s but within stale-while-revalidate={swr}s (cf={cf_status or '-'})",
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            "warn",
                            "age_exceeds_ttl",
                            f"Age {age}s exceeds effective TTL {eff_ttl}s (swr={swr}s, cf={cf_status or '-'})",
                        )
                    )

        # ETag & Vary checks
        if spec.require_etag and not etag:
            findings.append(Finding("error", "etag_missing", "Expected ETag on public API route"))
        elif not spec.require_etag and spec.group == "public_html" and not etag:
            findings.append(
                Finding("info", "html_etag_absent", "HTML route omits ETag (conditional 304 unavailable)")
            )

        if spec.check_vary_encoding and "accept-encoding" not in vary_tokens:
            findings.append(
                Finding("warn", "vary_missing_accept_encoding", "Response omits Vary: Accept-Encoding")
            )

        # Security headers
        if spec.group in ("public_html", "public_api", "admin_nostore"):
            if xcto != "nosniff":
                findings.append(
                    Finding(
                        "error",
                        "missing_nosniff",
                        f"Expected X-Content-Type-Options: nosniff, got {xcto!r}",
                    )
                )
        elif xcto != "nosniff":
            findings.append(
                Finding(
                    "warn",
                    "missing_nosniff",
                    f"Missing X-Content-Type-Options: nosniff on {spec.group}",
                )
            )

        if not ref_pol:
            sev = "warn"
            findings.append(Finding(sev, "missing_referrer_policy", "Missing Referrer-Policy header"))
        elif ref_pol not in VALID_REFERRER_POLICIES:
            findings.append(
                Finding("warn", "invalid_referrer_policy", f"Unrecognized Referrer-Policy: {ref_pol!r}")
            )

        if is_https:
            if not hsts["present"]:
                findings.append(
                    Finding("warn", "missing_hsts", "Missing Strict-Transport-Security on HTTPS route")
                )
            elif not hsts["valid"] or (hsts["max_age"] or 0) < HSTS_MIN_MAX_AGE:
                findings.append(
                    Finding(
                        "warn",
                        "weak_hsts",
                        f"HSTS max-age ({hsts['max_age']}) below {HSTS_MIN_MAX_AGE}s",
                    )
                )

        if spec.check_clickjacking and not has_cj:
            findings.append(
                Finding(
                    "error",
                    "missing_clickjacking_guard",
                    "Missing CSP frame-ancestors or X-Frame-Options on HTML/admin route",
                )
            )

        if spec.require_cors:
            if not acao:
                findings.append(
                    Finding(
                        "error",
                        "missing_cors_acao",
                        "Missing Access-Control-Allow-Origin on public API route",
                    )
                )

        if spec.check_noindex and "noindex" not in x_robots.lower():
            findings.append(
                Finding(
                    "warn",
                    "admin_missing_noindex",
                    f"Expected X-Robots-Tag containing noindex on {spec.path}, got {x_robots!r}",
                )
            )

    record = {
        "path": spec.path,
        "url": url,
        "group": spec.group,
        "status": resp.status,
        "content_type": resp.header("content-type"),
        "bytes": len(resp.body),
        "latency_ms": resp.latency_ms,
        "date": resp.header("date"),
        "cache_control": cc,
        "age": age,
        "vary": vary_tokens,
        "cf_cache_status": cf_status,
        "etag": etag,
        "security": {
            "x_content_type_options": xcto,
            "referrer_policy": ref_pol,
            "hsts": hsts,
            "clickjacking_guard": cj_source if has_cj else None,
            "access_control_allow_origin": acao,
            "x_robots_tag": x_robots,
            "set_cookie_count": len(set_cookies),
        },
        "result": _status_from_findings(findings),
        "findings": [dataclasses.asdict(f) for f in findings],
    }
    return record, resp


def probe_304_revalidation(
    url: str,
    etag: str,
    fetcher: Callable[[str, Optional[Dict[str, str]], float], HttpResponse],
    timeout: float,
) -> Dict[str, Any]:
    """Send conditional GET with If-None-Match and evaluate 304 behavior."""
    resp = fetcher(url, {"If-None-Match": etag}, timeout)
    findings: List[Finding] = []
    if resp.error:
        findings.append(Finding("error", "revalidate_fetch_error", resp.error))
        outcome = "error"
    elif resp.status == 304:
        if len(resp.body) != 0:
            findings.append(
                Finding("warn", "revalidate_304_nonempty", f"304 returned {len(resp.body)} body bytes")
            )
        outcome = "revalidated_304"
    elif resp.status == 200:
        new_etag = resp.header("etag")
        if new_etag and etags_weak_match(etag, new_etag):
            findings.append(
                Finding(
                    "warn",
                    "revalidate_ignored",
                    f"If-None-Match returned 200 with matching ETag {new_etag}",
                )
            )
            outcome = "not_revalidated_same_etag"
        else:
            findings.append(
                Finding(
                    "info",
                    "revalidate_resource_rotated",
                    f"Resource rotated between requests ({etag} -> {new_etag or 'none'})",
                )
            )
            outcome = "changed_etag_200"
    else:
        findings.append(
            Finding(
                "warn",
                "revalidate_unexpected_status",
                f"Expected 304 or 200 for If-None-Match, got HTTP {resp.status}",
            )
        )
        outcome = "unexpected_status"

    return {
        "url": url,
        "sent_if_none_match": etag,
        "status": resp.status,
        "response_etag": resp.header("etag"),
        "bytes": len(resp.body),
        "age": parse_age(resp.header("age"))[0],
        "cf_cache_status": resp.header("cf-cache-status").upper(),
        "latency_ms": resp.latency_ms,
        "outcome": outcome,
        "result": _status_from_findings(findings),
        "findings": [dataclasses.asdict(f) for f in findings],
    }


def _extract_daily_meta(resp: HttpResponse) -> Dict[str, Any]:
    meta: Dict[str, Any] = {
        "status": resp.status,
        "etag": resp.header("etag"),
        "cf_cache_status": resp.header("cf-cache-status").upper(),
        "age": parse_age(resp.header("age"))[0],
        "date_header": resp.header("date"),
        "latency_ms": resp.latency_ms,
        "report_date": None,
        "generated_at": None,
        "section_count": None,
        "item_count": None,
        "error": resp.error,
    }
    if resp.error or resp.status != 200 or not resp.body:
        return meta
    try:
        payload = json.loads(resp.body.decode("utf-8", errors="replace"))
    except ValueError as exc:
        meta["error"] = f"invalid_json: {exc}"
        return meta
    if not isinstance(payload, dict):
        meta["error"] = "unexpected_payload_type"
        return meta

    report = payload.get("report") if isinstance(payload.get("report"), dict) else None
    src = report if report is not None else payload
    rdate = src.get("date") or payload.get("date")
    if isinstance(rdate, str):
        meta["report_date"] = rdate
    gen = (
        src.get("generatedAt")
        or src.get("generated_at")
        or payload.get("generatedAt")
        or payload.get("generated_at")
    )
    if isinstance(gen, str):
        meta["generated_at"] = gen

    sections = src.get("sections")
    if isinstance(sections, list):
        meta["section_count"] = len(sections)
        meta["item_count"] = sum(
            len(s.get("items", [])) for s in sections if isinstance(s, dict) and isinstance(s.get("items"), list)
        )
    elif isinstance(src.get("items"), list):
        meta["item_count"] = len(src["items"])
    return meta


def check_daily_freshness(
    base_url: str,
    fetcher: Callable[[str, Optional[Dict[str, str]], float], HttpResponse],
    timeout: float,
    delay: float,
    en_default_resp: Optional[HttpResponse] = None,
    zh_default_resp: Optional[HttpResponse] = None,
) -> Dict[str, Any]:
    """Compare EN vs ZH /api/v1/dailies/latest under default and no-cache probes.

    Directly catches the run120 regression where /api/v1/dailies/latest?lang=en
    lagged behind ?lang=zh even though /api/v1/dailies/{zh_date}?lang=en existed.
    """
    base = base_url.rstrip("/")
    en_url = f"{base}/api/v1/dailies/latest?lang=en"
    zh_url = f"{base}/api/v1/dailies/latest?lang=zh"
    nocache_hdrs = {"Cache-Control": "no-cache", "Pragma": "no-cache"}

    if en_default_resp is None:
        en_default_resp = fetcher(en_url, None, timeout)
        if delay > 0:
            time.sleep(delay)
    if zh_default_resp is None:
        zh_default_resp = fetcher(zh_url, None, timeout)
        if delay > 0:
            time.sleep(delay)

    en_nocache_resp = fetcher(en_url, nocache_hdrs, timeout)
    if delay > 0:
        time.sleep(delay)
    zh_nocache_resp = fetcher(zh_url, nocache_hdrs, timeout)

    en_def = _extract_daily_meta(en_default_resp)
    zh_def = _extract_daily_meta(zh_default_resp)
    en_nc = _extract_daily_meta(en_nocache_resp)
    zh_nc = _extract_daily_meta(zh_nocache_resp)

    findings: List[Finding] = []
    classification = "fresh_parity"
    direct_en_probe: Optional[Dict[str, Any]] = None
    edge_ignored_nocache = False

    if en_nc["cf_cache_status"] == "HIT" or zh_nc["cf_cache_status"] == "HIT":
        edge_ignored_nocache = True
        findings.append(
            Finding(
                "info",
                "nocache_served_from_edge",
                (
                    f"Cache-Control: no-cache probe was served from edge cache "
                    f"(en_cf={en_nc['cf_cache_status'] or '-'} age={en_nc['age']}, "
                    f"zh_cf={zh_nc['cf_cache_status'] or '-'} age={zh_nc['age']}); "
                    "origin bypass is not guaranteed by client request headers alone"
                ),
            )
        )

    def _valid_date(val: Any) -> Optional[str]:
        return val if isinstance(val, str) and DATE_RE.match(val) else None

    ed, en_d, zd, zn_d = (
        _valid_date(en_def["report_date"]),
        _valid_date(en_nc["report_date"]),
        _valid_date(zh_def["report_date"]),
        _valid_date(zh_nc["report_date"]),
    )

    if any(m["error"] or m["status"] != 200 for m in (en_def, zh_def, en_nc, zh_nc)):
        classification = "probe_error"
        findings.append(
            Finding("error", "freshness_probe_error", "One or more daily freshness probes failed")
        )
    elif not (ed and en_d and zd and zn_d):
        classification = "missing_report_date"
        findings.append(
            Finding("error", "freshness_missing_date", "Could not extract report.date from daily payload(s)")
        )
    else:
        if ed < en_d:
            classification = "edge_cache_stale"
            findings.append(
                Finding(
                    "error",
                    "en_edge_cache_stale",
                    f"EN default ({ed}, cf={en_def['cf_cache_status']}, etag={en_def['etag']}) lags EN no-cache ({en_d}, etag={en_nc['etag']})",
                )
            )
        elif zd < zn_d:
            classification = "edge_cache_stale"
            findings.append(
                Finding(
                    "error",
                    "zh_edge_cache_stale",
                    f"ZH default ({zd}, cf={zh_def['cf_cache_status']}, etag={zh_def['etag']}) lags ZH no-cache ({zn_d}, etag={zh_nc['etag']})",
                )
            )
        elif en_d < zn_d:
            # Drill into /api/v1/dailies/{zn_d}?lang=en to isolate origin pointer lag vs unpublished EN edition.
            if delay > 0:
                time.sleep(delay)
            direct_url = f"{base}/api/v1/dailies/{zn_d}?lang=en"
            direct_resp = fetcher(direct_url, nocache_hdrs, timeout)
            direct_meta = _extract_daily_meta(direct_resp)
            direct_meta["url"] = direct_url
            direct_en_probe = direct_meta
            if direct_meta["status"] == 200 and direct_meta["report_date"] == zn_d:
                classification = "origin_latest_lag"
                findings.append(
                    Finding(
                        "error",
                        "en_origin_latest_lag",
                        (
                            f"/api/v1/dailies/latest?lang=en returns {en_d} even with no-cache "
                            f"(etag={en_nc['etag']}), while ZH is {zn_d} and "
                            f"/api/v1/dailies/{zn_d}?lang=en returns 200 (etag={direct_meta['etag']})"
                        ),
                    )
                )
            else:
                classification = "en_edition_not_published"
                findings.append(
                    Finding(
                        "warn",
                        "en_edition_not_published",
                        f"EN latest ({en_d}) lags ZH ({zn_d}); direct /api/v1/dailies/{zn_d}?lang=en returned HTTP {direct_meta['status']}",
                    )
                )
        elif zn_d < en_d:
            classification = "zh_lags_en"
            findings.append(
                Finding("warn", "zh_lags_en", f"ZH latest ({zn_d}) lags EN latest ({en_d})")
            )
        else:
            # Dates match across all 4 probes; warn if one language is empty while the other has items.
            en_items = en_nc["item_count"] or 0
            zh_items = zh_nc["item_count"] or 0
            if zh_items > 0 and en_items == 0:
                classification = "en_empty_on_latest_date"
                findings.append(
                    Finding(
                        "warn",
                        "en_empty_daily",
                        f"Both editions report {en_d}, but EN has 0 items while ZH has {zh_items}",
                    )
                )
            elif en_def["etag"] and en_nc["etag"] and not etags_weak_match(en_def["etag"], en_nc["etag"]):
                findings.append(
                    Finding(
                        "info",
                        "en_etag_rotated_same_date",
                        f"EN date is {ed} on both probes, but ETag rotated ({en_def['etag']} -> {en_nc['etag']})",
                    )
                )

    return {
        "classification": classification,
        "result": _status_from_findings(findings),
        "edge_ignored_nocache": edge_ignored_nocache,
        "en_default": en_def,
        "en_nocache": en_nc,
        "zh_default": zh_def,
        "zh_nocache": zh_nc,
        "direct_en_probe": direct_en_probe,
        "findings": [dataclasses.asdict(f) for f in findings],
    }


def _status_from_findings(findings: Sequence[Finding]) -> str:
    severities = {f.severity for f in findings}
    if "error" in severities:
        return "fail"
    if "warn" in severities:
        return "warn"
    return "pass"


def _compute_comparisons(records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    by_path = {r["path"]: r for r in records}
    ttl_diff: Optional[Dict[str, Any]] = None
    en_rec = by_path.get("/en")
    zh_rec = by_path.get("/zh")
    if en_rec and zh_rec:
        en_s = en_rec["cache_control"]["s_maxage"]
        zh_s = zh_rec["cache_control"]["s_maxage"]
        if en_s != zh_s:
            ttl_diff = {"/en_s_maxage": en_s, "/zh_s_maxage": zh_s}
    hsts_present = [r["path"] for r in records if r["security"]["hsts"]["present"]]
    hsts_missing = [r["path"] for r in records if not r["security"]["hsts"]["present"]]
    vary_missing = [r["path"] for r in records if "accept-encoding" not in r["vary"]]
    return {
        "en_vs_zh_s_maxage_diff": ttl_diff,
        "hsts_present_count": len(hsts_present),
        "hsts_missing_paths": hsts_missing,
        "vary_missing_accept_encoding_paths": vary_missing,
    }


def run_audit(
    base_url: str = DEFAULT_BASE,
    targets: Sequence[TargetSpec] = DEFAULT_TARGETS,
    redirect_paths: Sequence[str] = DEFAULT_REDIRECT_PATHS,
    fetcher: Callable[[str, Optional[Dict[str, str]], float], HttpResponse] = live_http_get,
    timeout: float = 15.0,
    delay: float = 0.25,
    max_304: int = 6,
    skip_redirects: bool = False,
    skip_freshness: bool = False,
) -> Dict[str, Any]:
    started_at = dt.datetime.now(dt.timezone.utc).isoformat()
    redirects: List[Dict[str, Any]] = []
    if not skip_redirects:
        redirects = audit_http_redirect(base_url, redirect_paths, fetcher, timeout, delay)

    endpoint_records: List[Dict[str, Any]] = []
    revalidations: List[Dict[str, Any]] = []
    cached_resps: Dict[str, HttpResponse] = {}
    reval_count = 0

    for idx, spec in enumerate(targets):
        if (redirects or idx > 0) and delay > 0:
            time.sleep(delay)
        rec, resp = audit_target(base_url, spec, fetcher, timeout)
        endpoint_records.append(rec)
        cached_resps[spec.path] = resp

        if (
            spec.check_304
            and max_304 > 0
            and reval_count < max_304
            and not resp.error
            and resp.status == 200
            and resp.header("etag")
        ):
            if delay > 0:
                time.sleep(delay)
            revalidations.append(probe_304_revalidation(rec["url"], resp.header("etag"), fetcher, timeout))
            reval_count += 1

    freshness: Optional[Dict[str, Any]] = None
    if not skip_freshness:
        if delay > 0:
            time.sleep(delay)
        freshness = check_daily_freshness(
            base_url,
            fetcher,
            timeout,
            delay,
            en_default_resp=cached_resps.get("/api/v1/dailies/latest?lang=en"),
            zh_default_resp=cached_resps.get("/api/v1/dailies/latest?lang=zh"),
        )

    # Aggregate counts
    all_findings: List[Dict[str, Any]] = []
    for section in (redirects, endpoint_records, revalidations):
        for item in section:
            for f in item["findings"]:
                all_findings.append({"scope": item.get("path") or item.get("url"), **f})
    if freshness:
        for f in freshness["findings"]:
            all_findings.append({"scope": "daily_freshness", **f})

    error_count = sum(1 for f in all_findings if f["severity"] == "error")
    warn_count = sum(1 for f in all_findings if f["severity"] == "warn")
    info_count = sum(1 for f in all_findings if f["severity"] == "info")
    overall = "fail" if error_count > 0 else ("warn" if warn_count > 0 else "pass")

    return {
        "tool": "cache-headers-audit",
        "version": "1.0.0",
        "base_url": base_url.rstrip("/"),
        "checked_at": started_at,
        "summary": {
            "overall": overall,
            "endpoints_total": len(endpoint_records),
            "endpoints_pass": sum(1 for r in endpoint_records if r["result"] == "pass"),
            "endpoints_warn": sum(1 for r in endpoint_records if r["result"] == "warn"),
            "endpoints_fail": sum(1 for r in endpoint_records if r["result"] == "fail"),
            "redirects_total": len(redirects),
            "redirects_pass": sum(1 for r in redirects if r["result"] == "pass"),
            "revalidations_total": len(revalidations),
            "revalidations_304": sum(1 for r in revalidations if r["outcome"] == "revalidated_304"),
            "freshness_classification": freshness["classification"] if freshness else "skipped",
            "errors": error_count,
            "warnings": warn_count,
            "infos": info_count,
        },
        "comparisons": _compute_comparisons(endpoint_records),
        "redirects": redirects,
        "endpoints": endpoint_records,
        "revalidations": revalidations,
        "freshness": freshness,
    }


def format_text_report(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines: List[str] = [
        f"cache-headers-audit ({report['base_url']}) @ {report['checked_at']}",
        (
            f"Overall: {s['overall'].upper()} | "
            f"endpoints={s['endpoints_total']} (pass={s['endpoints_pass']}, warn={s['endpoints_warn']}, fail={s['endpoints_fail']}) | "
            f"redirects={s['redirects_pass']}/{s['redirects_total']} | "
            f"304={s['revalidations_304']}/{s['revalidations_total']} | "
            f"freshness={s['freshness_classification']} | "
            f"errors={s['errors']} warnings={s['warnings']} infos={s['infos']}"
        ),
    ]
    if report["redirects"]:
        lines.append("\n[HTTP -> HTTPS Redirects]")
        for r in report["redirects"]:
            lines.append(f"  {r['result'].upper():4s} {r['status']} {r['url']} -> {r['location']}")
            for f in r["findings"]:
                lines.append(f"       {f['severity'].upper()} [{f['code']}]: {f['message']}")

    lines.append("\n[Endpoints]")
    for r in report["endpoints"]:
        cc_raw = r["cache_control"]["raw"] or "-"
        age_str = "-" if r["age"] is None else f"{r['age']}s"
        lines.append(
            f"  {r['result'].upper():4s} {r['status']} {r['path']} "
            f"cf={r['cf_cache_status'] or '-'} age={age_str} "
            f"etag={'yes' if r['etag'] else 'no'} cc=\"{cc_raw}\""
        )
        for f in r["findings"]:
            lines.append(f"       {f['severity'].upper()} [{f['code']}]: {f['message']}")

    if report["revalidations"]:
        lines.append("\n[ETag / If-None-Match Revalidation]")
        for r in report["revalidations"]:
            lines.append(
                f"  {r['result'].upper():4s} {r['status']} {r['url']} "
                f"outcome={r['outcome']} bytes={r['bytes']} cf={r['cf_cache_status'] or '-'}"
            )
            for f in r["findings"]:
                lines.append(f"       {f['severity'].upper()} [{f['code']}]: {f['message']}")

    fr = report.get("freshness")
    if fr:
        lines.append("\n[Daily Freshness Consistency]")
        lines.append(
            f"  {fr['result'].upper():4s} class={fr['classification']} "
            f"en_def={fr['en_default']['report_date']} en_nc={fr['en_nocache']['report_date']} "
            f"zh_def={fr['zh_default']['report_date']} zh_nc={fr['zh_nocache']['report_date']}"
        )
        if fr.get("direct_en_probe"):
            dp = fr["direct_en_probe"]
            lines.append(
                f"       direct_probe: HTTP {dp['status']} date={dp['report_date']} etag={dp['etag']}"
            )
        for f in fr["findings"]:
            lines.append(f"       {f['severity'].upper()} [{f['code']}]: {f['message']}")

    return "\n".join(lines)


def write_atomic(path: str, content: str) -> None:
    target = os.path.abspath(path)
    parent = os.path.dirname(target)
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".cache-audit-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, target)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency HTTP cache, edge header, security/CORS, and bilingual freshness auditor."
    )
    parser.add_argument("--base", default=DEFAULT_BASE, help=f"Base HTTPS URL (default: {DEFAULT_BASE})")
    parser.add_argument("--timeout", type=float, default=15.0, help="Per-request timeout in seconds (default: 15)")
    parser.add_argument("--delay", type=float, default=0.25, help="Delay between requests in seconds (default: 0.25)")
    parser.add_argument("--check-304", type=int, default=6, dest="max_304", help="Max ETag 304 probes (default: 6; 0 disables)")
    parser.add_argument("--skip-redirects", action="store_true", help="Skip http:// -> https:// redirect probes")
    parser.add_argument("--skip-freshness", action="store_true", help="Skip bilingual /api/v1/dailies/latest freshness check")
    parser.add_argument("--offline-fixtures", default=None, help="Path to JSON fixture map for offline CI execution")
    parser.add_argument("--json", action="store_true", help="Print JSON report to stdout")
    parser.add_argument("--out", default=None, help="Write JSON report atomically to this path")
    parser.add_argument("--strict", action="store_true", help="Exit 1 on warnings as well as errors")
    args = parser.parse_args(argv)

    fetcher: Callable[[str, Optional[Dict[str, str]], float], HttpResponse]
    if args.offline_fixtures:
        with open(args.offline_fixtures, "r", encoding="utf-8") as fh:
            fixtures = json.load(fh)
        fetcher = make_fixture_fetcher(fixtures)
        delay = 0.0
    else:
        fetcher = live_http_get
        delay = max(0.0, args.delay)

    report = run_audit(
        base_url=args.base,
        fetcher=fetcher,
        timeout=args.timeout,
        delay=delay,
        max_304=max(0, args.max_304),
        skip_redirects=args.skip_redirects,
        skip_freshness=args.skip_freshness,
    )

    json_text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        write_atomic(args.out, json_text)

    if args.json:
        sys.stdout.write(json_text)
    else:
        sys.stdout.write(format_text_report(report) + "\n")

    if report["summary"]["errors"] > 0:
        return 1
    if args.strict and report["summary"]["warnings"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

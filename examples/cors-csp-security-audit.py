#!/usr/bin/env python3
"""Zero-dependency CORS, CSP, security headers, cookie, X-Robots-Tag, TLS & security.txt auditor.

Uses only the Python 3.8+ standard library. Performs a read-only, seven-layer
security-header and cross-origin posture audit across HTML pages, REST API v1,
Agent Markdown, Streamable HTTP MCP, RSS/Atom feeds, .well-known discovery
manifests, OpenAPI, SEO files, and auth/admin endpoints:

  1. Cross-surface security header matrix: checks Strict-Transport-Security
     (max-age, includeSubDomains, preload, duplicates), X-Content-Type-Options,
     Referrer-Policy, X-Frame-Options vs CSP frame-ancestors,
     Permissions-Policy, COOP/COEP/CORP, Origin-Agent-Cluster, deprecated
     X-XSS-Protection, and Server / X-Powered-By / Via fingerprint headers.
  2. CSP directive parser & inline-compatibility analyzer: parses both
     Content-Security-Policy (including multiple intersected headers) and
     Content-Security-Policy-Report-Only. Flags missing policies,
     frame-ancestors-only CSPs, missing core directives, unsafe-inline /
     unsafe-eval / wildcards / data: script sources, and inventories inline
     <script>, event-handler attributes, inline <style>, style="", and
     external origins on sampled HTML routes to quantify migration cost.
  3. Active CORS origin-reflection & preflight matrix: probes representative
     routes across surfaces with four adversarial/edge Origin values
     (https://evil.example, null, prefix spoof https://<host>.evil.example,
     suffix spoof https://evil-<host>) plus OPTIONS preflight requests. Flags
     wildcard+credentials, arbitrary reflection, null-origin acceptance,
     regex-anchor prefix/suffix bypasses, missing Vary: Origin, missing public
     CORS on browser-consumable discovery/MCP/API endpoints, and preflight gaps.
  4. Cookie security & prefix compliance: parses Set-Cookie headers while
     ALWAYS redacting cookie values to <redacted len=N>. Validates Secure,
     HttpOnly, SameSite (including SameSite=None without Secure), __Host- and
     __Secure- prefix rules, Domain scope, and Max-Age/Expires.
  5. X-Robots-Tag & HTML meta robots alignment: compares X-Robots-Tag across
     every surface against <meta name="robots"> on HTML routes, flags
     contradictions, verifies noindex on auth/admin routes (redirect hops and
     final login page), and reports API/Agent/discovery indexing posture.
  6. HTTP->HTTPS redirect & TLS inspection: probes plain HTTP port 80 with
     redirects disabled to verify 301/308 permanent HTTPS upgrades (and ensure
     HSTS is never sent over HTTP). Performs a read-only stdlib ssl handshake
     to inspect TLS version, cipher suite, issuer, certificate expiry, SAN
     hostname match, and HSTS preload eligibility.
  7. RFC 9116 /.well-known/security.txt audit: parses Contact, Expires,
     Canonical, Policy, Preferred-Languages, Encryption, Acknowledgments,
     Hiring, and CSAF fields; validates URI schemes, expiry window, canonical
     match, Content-Type, and link reachability.

Supports --self-test (offline unit tests), --json (file path or '-'), --md,
--fail-on {error,warn,none}, polite --delay, and atomic file writes. Strictly
read-only GET/HEAD/OPTIONS probes (plus zero-mutation MCP OPTIONS preflight);
never modifies remote state, never prints cookie values or credentials.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import email.utils
import fnmatch
import html.parser
import http.client
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

USER_AGENT = "finhot-cors-csp-security-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

DEFAULT_BASE_URL = "https://finhot.wangdada8208.xyz"
DEFAULT_DELAY = 0.25
DEFAULT_TIMEOUT = 15.0

HSTS_MIN_MAX_AGE = 15_552_000  # 180 days
HSTS_RECOMMENDED_MAX_AGE = 31_536_000  # 365 days (preload minimum)
TLS_WARN_DAYS = 30
TLS_ERROR_DAYS = 7
SECURITY_TXT_WARN_DAYS = 30
SECURITY_TXT_MAX_FUTURE_DAYS = 366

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
WEAK_REFERRER_POLICIES = frozenset({"unsafe-url", "no-referrer-when-downgrade", "origin"})
VALID_COOP = frozenset({"same-origin", "same-origin-allow-popups", "unsafe-none", "noopener-allow-popups"})
VALID_COEP = frozenset({"require-corp", "credentialless", "unsafe-none"})
VALID_CORP = frozenset({"same-origin", "same-site", "cross-origin"})
VALID_XFO = frozenset({"DENY", "SAMEORIGIN"})

CORE_CSP_DIRECTIVES = (
    "default-src",
    "script-src",
    "object-src",
    "base-uri",
    "form-action",
    "frame-ancestors",
)
DEPRECATED_CSP_DIRECTIVES = frozenset({"block-all-mixed-content", "referrer", "plugin-types"})
DISCLOSURE_HEADERS = (
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-runtime",
    "x-generator",
    "x-drupal-cache",
    "x-version",
    "via",
)
NON_EXEC_SCRIPT_TYPES = frozenset(
    {
        "application/ld+json",
        "application/json",
        "importmap",
        "speculationrules",
        "text/plain",
        "text/template",
    }
)
INLINE_EVENT_ATTR_RE = re.compile(r"^on[a-z]+$", re.I)
NONCE_TOKEN_RE = re.compile(r"^'nonce-([^']+)'$", re.I)
HASH_TOKEN_RE = re.compile(r"^'(sha256|sha384|sha512)-([^']+)'$", re.I)
SCHEME_SOURCE_RE = re.compile(r"^[a-z][a-z0-9+.-]*:$", re.I)
MAX_AGE_RE = re.compile(r"max-age\s*=\s*\"?(-?\d+)\"?", re.I)
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


class RouteSpec:
    """Declarative specification for one audited endpoint."""

    def __init__(
        self,
        path: str,
        surface: str,
        *,
        expect_status: Tuple[int, ...] = (200,),
        follow_redirects: bool = False,
        cors_probe: bool = False,
        cors_preflight_method: str = "GET",
        cors_preflight_headers: str = "accept, content-type",
        public_cors_expected: bool = False,
        html_inspect: bool = False,
        expect_noindex: bool = False,
        allow_csp_exempt: bool = False,
        notes: str = "",
    ) -> None:
        self.path = path
        self.surface = surface
        self.expect_status = expect_status
        self.follow_redirects = follow_redirects
        self.cors_probe = cors_probe
        self.cors_preflight_method = cors_preflight_method
        self.cors_preflight_headers = cors_preflight_headers
        self.public_cors_expected = public_cors_expected
        self.html_inspect = html_inspect
        self.expect_noindex = expect_noindex
        self.allow_csp_exempt = allow_csp_exempt
        self.notes = notes


class RawResponse:
    """Captured HTTP response preserving multi-value headers."""

    def __init__(
        self,
        url: str,
        method: str,
        status: int,
        reason: str,
        headers: List[Tuple[str, str]],
        body: bytes,
        latency_ms: float,
        error: Optional[str] = None,
    ) -> None:
        self.url = url
        self.method = method
        self.status = status
        self.reason = reason
        self.headers = headers
        self.body = body
        self.latency_ms = latency_ms
        self.error = error
        self._lower_map: Dict[str, List[str]] = collections.defaultdict(list)
        for k, v in headers:
            self._lower_map[k.lower()].append(v)

    def get_all(self, name: str) -> List[str]:
        return list(self._lower_map.get(name.lower(), ()))

    def get(self, name: str, default: str = "") -> str:
        vals = self._lower_map.get(name.lower())
        if not vals:
            return default
        return vals[0]

    def get_joined(self, name: str) -> str:
        vals = self._lower_map.get(name.lower())
        if not vals:
            return ""
        return ", ".join(vals)

    def subset_security_headers(self) -> Dict[str, List[str]]:
        keep = (
            "content-type",
            "content-security-policy",
            "content-security-policy-report-only",
            "strict-transport-security",
            "x-content-type-options",
            "referrer-policy",
            "x-frame-options",
            "permissions-policy",
            "cross-origin-opener-policy",
            "cross-origin-embedder-policy",
            "cross-origin-resource-policy",
            "origin-agent-cluster",
            "x-xss-protection",
            "x-permitted-cross-domain-policies",
            "access-control-allow-origin",
            "access-control-allow-credentials",
            "access-control-allow-methods",
            "access-control-allow-headers",
            "access-control-expose-headers",
            "access-control-max-age",
            "vary",
            "x-robots-tag",
            "cache-control",
            "server",
            "x-powered-by",
            "via",
            "alt-svc",
            "location",
            "cf-cache-status",
        )
        out: Dict[str, List[str]] = {}
        for k in keep:
            vals = self.get_all(k)
            if vals:
                out[k] = vals
        return out


class FindingRecorder:
    """Collects structured ERROR / WARN / INFO findings."""

    def __init__(self) -> None:
        self.items: List[Dict[str, Any]] = []

    def add(
        self,
        severity: str,
        code: str,
        target: str,
        message: str,
        *,
        surface: str = "",
        evidence: Optional[Mapping[str, Any]] = None,
    ) -> None:
        sev = severity.upper()
        if sev not in ("ERROR", "WARN", "INFO"):
            raise ValueError(f"Invalid severity: {severity}")
        entry: Dict[str, Any] = {
            "severity": sev,
            "code": code,
            "surface": surface,
            "target": target,
            "message": message,
        }
        if evidence is not None:
            entry["evidence"] = dict(evidence)
        self.items.append(entry)

    def counts(self) -> Dict[str, int]:
        c = {"ERROR": 0, "WARN": 0, "INFO": 0}
        for item in self.items:
            c[item["severity"]] += 1
        return c

    def code_counts(self) -> Dict[str, int]:
        c: Dict[str, int] = collections.Counter()
        for item in self.items:
            c[item["code"]] += 1
        return dict(sorted(c.items(), key=lambda kv: (-kv[1], kv[0])))


def default_routes() -> List[RouteSpec]:
    """Default FinHot route matrix across all public and auth surfaces."""
    return [
        # HTML (EN / ZH pairs)
        RouteSpec("/", "html", cors_probe=True, html_inspect=True),
        RouteSpec("/zh", "html", html_inspect=True),
        RouteSpec("/en/daily", "html", html_inspect=True),
        RouteSpec("/daily", "html", html_inspect=True),
        RouteSpec("/en/hot", "html", html_inspect=True),
        RouteSpec("/en/agent", "html", html_inspect=True),
        RouteSpec("/en/feedback", "html", html_inspect=True),
        # REST API v1
        RouteSpec(
            "/api/v1/hot-topics?lang=en&limit=2",
            "api_v1",
            cors_probe=True,
            cors_preflight_method="GET",
            cors_preflight_headers="accept, if-none-match, if-modified-since",
            public_cors_expected=True,
            allow_csp_exempt=True,
        ),
        RouteSpec(
            "/api/v1/items?lang=en&limit=2",
            "api_v1",
            cors_probe=True,
            cors_preflight_method="GET",
            cors_preflight_headers="accept, if-none-match",
            public_cors_expected=True,
            allow_csp_exempt=True,
        ),
        RouteSpec(
            "/api/v1/dailies/latest?lang=en",
            "api_v1",
            public_cors_expected=True,
            allow_csp_exempt=True,
        ),
        # Agent Markdown
        RouteSpec(
            "/api/v1/agent/daily?lang=en",
            "agent_md",
            cors_probe=True,
            cors_preflight_method="GET",
            cors_preflight_headers="accept, if-none-match",
            public_cors_expected=True,
            allow_csp_exempt=True,
        ),
        # Streamable HTTP MCP
        RouteSpec(
            "/api/mcp",
            "mcp",
            expect_status=(200, 400, 405, 406),
            cors_probe=True,
            cors_preflight_method="POST",
            cors_preflight_headers="content-type, accept, mcp-protocol-version",
            public_cors_expected=True,
            allow_csp_exempt=True,
            notes="Streamable HTTP MCP endpoint; GET without SSE may legitimately return 405/406.",
        ),
        # Feeds
        RouteSpec(
            "/en/feed.xml",
            "feed",
            cors_probe=True,
            public_cors_expected=True,
            allow_csp_exempt=True,
        ),
        RouteSpec("/feed.xml", "feed", public_cors_expected=True, allow_csp_exempt=True),
        RouteSpec("/en/atom.xml", "feed", expect_status=(200, 301, 302, 308, 404), allow_csp_exempt=True),
        # Well-known & AI discovery manifests
        RouteSpec(
            "/.well-known/mcp.json",
            "well_known",
            cors_probe=True,
            public_cors_expected=True,
            allow_csp_exempt=True,
        ),
        RouteSpec(
            "/.well-known/api-catalog",
            "well_known",
            public_cors_expected=True,
            allow_csp_exempt=True,
        ),
        RouteSpec(
            "/.well-known/security.txt",
            "well_known",
            allow_csp_exempt=True,
        ),
        RouteSpec(
            "/openapi-v1.json",
            "openapi",
            cors_probe=True,
            public_cors_expected=True,
            allow_csp_exempt=True,
        ),
        RouteSpec("/en/llms.txt", "agent_md", public_cors_expected=True, allow_csp_exempt=True),
        # SEO control files
        RouteSpec("/robots.txt", "seo", allow_csp_exempt=True),
        RouteSpec("/sitemap.xml", "seo", allow_csp_exempt=True),
        # Auth / Admin routes (do not follow redirects automatically)
        RouteSpec(
            "/admin",
            "auth_admin",
            expect_status=(301, 302, 303, 307, 308, 401, 403),
            expect_noindex=True,
            notes="Expected redirect to login or auth challenge without leaking content.",
        ),
        RouteSpec(
            "/api/auth/login?return=%2Fadmin",
            "auth_admin",
            expect_status=(200, 301, 302, 303, 307, 308, 401, 403),
            expect_noindex=True,
            notes="Redirects to /admin/login.",
        ),
        RouteSpec(
            "/admin/login?return=%2Fadmin",
            "auth_admin",
            expect_status=(200, 401, 403),
            cors_probe=True,
            html_inspect=True,
            expect_noindex=True,
        ),
    ]


# ---------------------------------------------------------------------------
# HTTP Client (stdlib http.client preserving duplicate headers)
# ---------------------------------------------------------------------------


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def http_request(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Mapping[str, str]] = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_body_bytes: int = 512_000,
) -> RawResponse:
    """Perform a single HTTP request without auto-following redirects."""
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return RawResponse(url, method, 0, "unsupported-scheme", [], b"", 0.0, f"Unsupported scheme: {scheme}")
    host = parsed.hostname or ""
    port = parsed.port or _default_port(scheme)
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"

    req_headers = {"User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Encoding": "identity"}
    if headers:
        for k, v in headers.items():
            req_headers[k] = v

    start = time.monotonic()
    conn: Optional[http.client.HTTPConnection] = None
    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            conn = http.client.HTTPSConnection(host, port=port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port=port, timeout=timeout)
        conn.request(method, target, headers=req_headers)
        resp = conn.getresponse()
        raw_hdrs = list(resp.getheaders())
        if method.upper() == "HEAD":
            body = b""
        else:
            body = resp.read(max_body_bytes)
        elapsed_ms = round((time.monotonic() - start) * 1000.0, 2)
        return RawResponse(url, method, resp.status, resp.reason or "", raw_hdrs, body, elapsed_ms)
    except Exception as exc:
        elapsed_ms = round((time.monotonic() - start) * 1000.0, 2)
        return RawResponse(url, method, 0, "error", [], b"", elapsed_ms, f"{type(exc).__name__}: {exc}")
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Pure Parsing Helpers (Unit-testable offline)
# ---------------------------------------------------------------------------


def parse_hsts(values: Sequence[str]) -> Dict[str, Any]:
    """Parse one or more Strict-Transport-Security header values."""
    if not values:
        return {
            "present": False,
            "duplicate": False,
            "valid": False,
            "max_age": None,
            "include_subdomains": False,
            "preload": False,
            "preload_eligible": False,
            "raw": [],
        }
    raw = list(values)
    # Per RFC 6797 §8.1, agents process only the first valid HSTS header.
    first = raw[0]
    tokens = [t.strip() for t in first.split(";") if t.strip()]
    max_age: Optional[int] = None
    include_subdomains = False
    preload = False
    for tok in tokens:
        low = tok.lower()
        if low == "includesubdomains":
            include_subdomains = True
        elif low == "preload":
            preload = True
        else:
            m = MAX_AGE_RE.fullmatch(tok)
            if m and max_age is None:
                max_age = int(m.group(1))
    valid = max_age is not None and max_age >= 0
    preload_eligible = bool(
        valid and (max_age or 0) >= HSTS_RECOMMENDED_MAX_AGE and include_subdomains and preload
    )
    return {
        "present": True,
        "duplicate": len(raw) > 1,
        "valid": valid,
        "max_age": max_age,
        "include_subdomains": include_subdomains,
        "preload": preload,
        "preload_eligible": preload_eligible,
        "raw": raw,
    }


def parse_csp_policies(values: Sequence[str]) -> List[Dict[str, List[str]]]:
    """Parse one or more CSP header strings into directive->tokens dicts."""
    policies: List[Dict[str, List[str]]] = []
    for raw in values:
        # Comma-separated policies inside a single header count as multiple intersected policies.
        for part in raw.split(","):
            directives: Dict[str, List[str]] = {}
            for seg in part.split(";"):
                seg = seg.strip()
                if not seg:
                    continue
                pieces = seg.split()
                name = pieces[0].lower()
                sources = pieces[1:]
                # Per CSP Level 3, the first occurrence of a directive wins inside a policy.
                if name not in directives:
                    directives[name] = sources
            if directives:
                policies.append(directives)
    return policies


def analyze_csp_policy(directives: Mapping[str, Sequence[str]]) -> Dict[str, Any]:
    """Analyze one parsed CSP policy dictionary."""
    names = set(directives.keys())
    has_default = "default-src" in names
    has_script = "script-src" in names
    has_style = "style-src" in names
    has_frame_ancestors = "frame-ancestors" in names
    has_object = "object-src" in names
    has_base_uri = "base-uri" in names
    has_form_action = "form-action" in names
    has_upgrade = "upgrade-insecure-requests" in names
    frame_ancestors_only = names == {"frame-ancestors"}

    effective_script = list(directives.get("script-src", directives.get("default-src", [])))
    effective_style = list(directives.get("style-src", directives.get("default-src", [])))

    has_nonce_script = any(NONCE_TOKEN_RE.match(t) for t in effective_script)
    has_hash_script = any(HASH_TOKEN_RE.match(t) for t in effective_script)
    has_strict_dynamic = any(t.lower() == "'strict-dynamic'" for t in effective_script)

    issues: List[Dict[str, str]] = []
    if frame_ancestors_only:
        issues.append(
            {
                "severity": "WARN",
                "code": "CSP_FRAME_ANCESTORS_ONLY",
                "message": "CSP sets only frame-ancestors without default-src, script-src, object-src, base-uri, or form-action.",
            }
        )
    else:
        for req in CORE_CSP_DIRECTIVES:
            if req not in names:
                if req == "script-src" and has_default:
                    continue
                sev = "WARN" if req in ("default-src", "script-src", "object-src", "base-uri", "frame-ancestors") else "INFO"
                issues.append(
                    {
                        "severity": sev,
                        "code": "CSP_MISSING_DIRECTIVE",
                        "message": f"CSP omits {req}.",
                    }
                )
        if not has_upgrade:
            issues.append(
                {
                    "severity": "INFO",
                    "code": "CSP_NO_UPGRADE_INSECURE",
                    "message": "CSP omits upgrade-insecure-requests.",
                }
            )

    # Check script/style risk tokens
    for label, tokens in (("script-src", effective_script), ("style-src", effective_style)):
        lows = [t.lower() for t in tokens]
        if "'unsafe-eval'" in lows:
            issues.append(
                {
                    "severity": "WARN",
                    "code": "CSP_UNSAFE_EVAL",
                    "message": f"Effective {label} permits 'unsafe-eval'.",
                }
            )
        if "'unsafe-inline'" in lows:
            if label == "script-src" and (has_nonce_script or has_hash_script):
                # Modern browsers ignore 'unsafe-inline' when nonce/hash is present.
                issues.append(
                    {
                        "severity": "INFO",
                        "code": "CSP_UNSAFE_INLINE_SHADOWED",
                        "message": f"Effective {label} includes 'unsafe-inline' alongside nonce/hash (ignored by CSP2+ browsers).",
                    }
                )
            else:
                sev = "WARN" if label == "script-src" else "INFO"
                issues.append(
                    {
                        "severity": sev,
                        "code": "CSP_UNSAFE_INLINE",
                        "message": f"Effective {label} permits 'unsafe-inline'.",
                    }
                )
        if "*" in lows:
            if label == "script-src" and has_strict_dynamic:
                pass
            else:
                issues.append(
                    {
                        "severity": "WARN",
                        "code": "CSP_WILDCARD_SOURCE",
                        "message": f"Effective {label} contains wildcard '*'.",
                    }
                )
        if label == "script-src" and "data:" in lows:
            issues.append(
                {
                    "severity": "WARN",
                    "code": "CSP_DATA_SCRIPT",
                    "message": "Effective script-src allows data: URIs.",
                }
            )
        if any(t.startswith("http://") for t in lows):
            issues.append(
                {
                    "severity": "WARN",
                    "code": "CSP_HTTP_SOURCE",
                    "message": f"Effective {label} allows plain http:// source.",
                }
            )

    if has_object and "'none'" not in [t.lower() for t in directives["object-src"]]:
        issues.append(
            {
                "severity": "INFO",
                "code": "CSP_OBJECT_NOT_NONE",
                "message": "object-src is not set to 'none'.",
            }
        )

    for dep in sorted(names & DEPRECATED_CSP_DIRECTIVES):
        issues.append(
            {
                "severity": "INFO",
                "code": "CSP_DEPRECATED_DIRECTIVE",
                "message": f"CSP uses deprecated directive {dep}.",
            }
        )

    if "report-uri" in names and "report-to" not in names:
        issues.append(
            {
                "severity": "INFO",
                "code": "CSP_REPORT_URI_LEGACY",
                "message": "CSP uses legacy report-uri without report-to.",
            }
        )

    return {
        "directives": {k: list(v) for k, v in directives.items()},
        "directive_count": len(names),
        "frame_ancestors_only": frame_ancestors_only,
        "has_default_src": has_default,
        "has_script_src": has_script,
        "has_style_src": has_style,
        "has_frame_ancestors": has_frame_ancestors,
        "has_nonce_script": has_nonce_script,
        "has_hash_script": has_hash_script,
        "has_strict_dynamic": has_strict_dynamic,
        "issues": issues,
    }


def parse_permissions_policy(value: str) -> Dict[str, Any]:
    """Parse Permissions-Policy structured-header dictionary conservatively."""
    if not value.strip():
        return {"present": False, "directives": {}, "wildcard_directives": []}
    directives: Dict[str, str] = {}
    wildcard: List[str] = []
    # Split on commas outside parentheses
    parts: List[str] = []
    depth = 0
    buf: List[str] = []
    for ch in value:
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())

    for part in parts:
        if "=" not in part:
            continue
        name, raw_val = part.split("=", 1)
        name = name.strip().lower()
        raw_val = raw_val.strip()
        directives[name] = raw_val
        if raw_val == "*":
            wildcard.append(name)
    return {"present": True, "directives": directives, "wildcard_directives": wildcard}


def parse_set_cookie(header_value: str) -> Dict[str, Any]:
    """Parse one Set-Cookie header WITHOUT exposing its secret value."""
    segments = [s.strip() for s in header_value.split(";") if s.strip()]
    if not segments or "=" not in segments[0]:
        return {"valid": False, "name": "<invalid>", "value_len": 0, "redacted": True}
    name, val = segments[0].split("=", 1)
    name = name.strip()
    attrs: Dict[str, Any] = {
        "secure": False,
        "httponly": False,
        "samesite": None,
        "domain": None,
        "path": None,
        "max_age": None,
        "expires": None,
        "partitioned": False,
    }
    for seg in segments[1:]:
        if "=" in seg:
            ak, av = seg.split("=", 1)
            akl = ak.strip().lower()
            av = av.strip()
            if akl == "samesite":
                attrs["samesite"] = av
            elif akl == "domain":
                attrs["domain"] = av
            elif akl == "path":
                attrs["path"] = av
            elif akl == "max-age":
                try:
                    attrs["max_age"] = int(av)
                except ValueError:
                    attrs["max_age"] = av
            elif akl == "expires":
                attrs["expires"] = av
        else:
            akl = seg.lower()
            if akl == "secure":
                attrs["secure"] = True
            elif akl == "httponly":
                attrs["httponly"] = True
            elif akl == "partitioned":
                attrs["partitioned"] = True
    return {
        "valid": True,
        "name": name,
        "value_redacted": f"<redacted len={len(val)}>",
        "value_len": len(val),
        "prefix_host": name.startswith("__Host-"),
        "prefix_secure": name.startswith("__Secure-"),
        **attrs,
    }


def evaluate_cookie_findings(cookie: Mapping[str, Any], is_https: bool) -> List[Dict[str, str]]:
    """Return security findings for a single parsed Set-Cookie dict."""
    if not cookie.get("valid"):
        return [{"severity": "WARN", "code": "COOKIE_MALFORMED", "message": "Malformed Set-Cookie header."}]
    name = str(cookie["name"])
    issues: List[Dict[str, str]] = []
    secure = bool(cookie.get("secure"))
    httponly = bool(cookie.get("httponly"))
    samesite = (str(cookie["samesite"]).lower() if cookie.get("samesite") else "")
    domain = cookie.get("domain")
    path = cookie.get("path")

    if is_https and not secure:
        issues.append(
            {
                "severity": "ERROR",
                "code": "COOKIE_MISSING_SECURE",
                "message": f"Cookie '{name}' omits Secure attribute on HTTPS.",
            }
        )
    if not httponly:
        sev = "ERROR" if any(k in name.lower() for k in ("sess", "auth", "token", "jwt", "sid")) else "WARN"
        issues.append(
            {
                "severity": sev,
                "code": "COOKIE_MISSING_HTTPONLY",
                "message": f"Cookie '{name}' omits HttpOnly attribute.",
            }
        )
    if not samesite:
        issues.append(
            {
                "severity": "WARN",
                "code": "COOKIE_MISSING_SAMESITE",
                "message": f"Cookie '{name}' omits SameSite attribute.",
            }
        )
    elif samesite == "none" and not secure:
        issues.append(
            {
                "severity": "ERROR",
                "code": "COOKIE_SAMESITE_NONE_INSECURE",
                "message": f"Cookie '{name}' uses SameSite=None without Secure.",
            }
        )
    elif samesite not in ("strict", "lax", "none"):
        issues.append(
            {
                "severity": "WARN",
                "code": "COOKIE_INVALID_SAMESITE",
                "message": f"Cookie '{name}' has invalid SameSite={cookie.get('samesite')!r}.",
            }
        )
    if cookie.get("prefix_host"):
        if not secure or domain is not None or path != "/":
            issues.append(
                {
                    "severity": "ERROR",
                    "code": "COOKIE_HOST_PREFIX_VIOLATION",
                    "message": f"Cookie '{name}' violates __Host- prefix rules (requires Secure, no Domain, Path=/).",
                }
            )
    if cookie.get("prefix_secure") and not secure:
        issues.append(
            {
                "severity": "ERROR",
                "code": "COOKIE_SECURE_PREFIX_VIOLATION",
                "message": f"Cookie '{name}' violates __Secure- prefix rule (requires Secure).",
            }
        )
    return issues


def parse_vary_tokens(values: Sequence[str]) -> List[str]:
    tokens: List[str] = []
    seen = set()
    for val in values:
        for tok in val.split(","):
            t = tok.strip().lower()
            if t and t not in seen:
                seen.add(t)
                tokens.append(t)
    return tokens


def parse_robots_directives(values: Sequence[str]) -> Dict[str, Any]:
    """Parse X-Robots-Tag or meta robots directives (handling bot-prefixed rules)."""
    global_tokens: List[str] = []
    scoped: Dict[str, List[str]] = {}
    for raw in values:
        for part in raw.split(","):
            p = part.strip().lower()
            if not p:
                continue
            if ":" in p and not p.startswith(("max-snippet:", "max-image-preview:", "max-video-preview:", "unavailable_after:")):
                bot, rest = p.split(":", 1)
                scoped.setdefault(bot.strip(), []).append(rest.strip())
            else:
                global_tokens.append(p)
    has_noindex = "noindex" in global_tokens or "none" in global_tokens
    has_nofollow = "nofollow" in global_tokens or "none" in global_tokens
    has_index = "index" in global_tokens or "all" in global_tokens
    return {
        "raw": list(values),
        "global": global_tokens,
        "scoped": scoped,
        "noindex": has_noindex,
        "nofollow": has_nofollow,
        "explicit_index": has_index,
    }


def parse_security_txt(text: str, now_utc: Optional[dt.datetime] = None) -> Dict[str, Any]:
    """Parse RFC 9116 security.txt fields."""
    if now_utc is None:
        now_utc = dt.datetime.now(dt.timezone.utc)
    fields: Dict[str, List[str]] = collections.defaultdict(list)
    unrecognized: List[str] = []
    malformed_lines: List[int] = []
    known = {
        "contact",
        "expires",
        "encryption",
        "acknowledgments",
        "preferred-languages",
        "canonical",
        "policy",
        "hiring",
        "csaf",
    }
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ":" not in stripped:
            malformed_lines.append(lineno)
            continue
        k, v = stripped.split(":", 1)
        kl = k.strip().lower()
        vv = v.strip()
        fields[kl].append(vv)
        if kl not in known:
            unrecognized.append(kl)

    expires_raw = fields["expires"][0] if fields.get("expires") else None
    expires_dt: Optional[dt.datetime] = None
    days_until_expiry: Optional[float] = None
    if expires_raw:
        norm = expires_raw
        if norm.endswith("Z"):
            norm = norm[:-1] + "+00:00"
        try:
            parsed = dt.datetime.fromisoformat(norm)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            expires_dt = parsed.astimezone(dt.timezone.utc)
            days_until_expiry = round((expires_dt - now_utc).total_seconds() / 86400.0, 2)
        except ValueError:
            expires_dt = None

    return {
        "fields": dict(fields),
        "has_contact": bool(fields.get("contact")),
        "has_expires": bool(fields.get("expires")),
        "expires_raw": expires_raw,
        "expires_iso": expires_dt.isoformat() if expires_dt else None,
        "days_until_expiry": days_until_expiry,
        "canonical": fields.get("canonical", []),
        "policy": fields.get("policy", []),
        "contact": fields.get("contact", []),
        "preferred_languages": fields.get("preferred-languages", []),
        "unrecognized_fields": unrecognized,
        "malformed_lines": malformed_lines,
    }


def match_san_hostname(host: str, cert: Mapping[str, Any]) -> bool:
    """Wildcard-aware RFC 6125 hostname check against cert SAN DNS entries."""
    h = host.lower().rstrip(".")
    sans = cert.get("subjectAltName", ())
    dns_names = [v.lower().rstrip(".") for k, v in sans if k == "DNS"]
    if not dns_names:
        return False
    for pat in dns_names:
        if pat == h:
            return True
        if pat.startswith("*.") and h.count(".") == pat.count("."):
            if fnmatch.fnmatchcase(h, pat) and h.endswith(pat[1:]):
                return True
    return False


# ---------------------------------------------------------------------------
# HTML Security Surface Inspector (inline scripts, handlers, styles, meta robots)
# ---------------------------------------------------------------------------


class HTMLSecurityInspector(html.parser.HTMLParser):
    """Extracts CSP-migration inventory and <meta name='robots'> from HTML."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.base_host = (urllib.parse.urlsplit(base_url).hostname or "").lower()
        self.meta_robots: List[str] = []
        self.meta_csp: List[str] = []
        self.inline_exec_scripts = 0
        self.inline_exec_bytes = 0
        self.inline_exec_with_nonce = 0
        self.inline_data_scripts = 0
        self.external_same_origin_scripts = 0
        self.external_third_party_scripts: List[str] = []
        self.inline_style_tags = 0
        self.inline_style_tag_bytes = 0
        self.inline_style_attrs = 0
        self.inline_event_handlers: List[Dict[str, str]] = []
        self.external_img_origins: Dict[str, int] = collections.Counter()
        self.external_link_origins: Dict[str, int] = collections.Counter()
        self.http_subresources: List[str] = []
        self._in_script = False
        self._cur_script_is_exec = False
        self._cur_script_has_nonce = False
        self._cur_script_buf: List[str] = []
        self._in_style = False
        self._cur_style_buf: List[str] = []

    def _record_origin(self, raw_url: str, bucket: Dict[str, int]) -> None:
        u = raw_url.strip()
        if not u or u.startswith(("data:", "blob:", "#", "javascript:")):
            return
        if u.startswith("http://"):
            self.http_subresources.append(u[:120])
        resolved = urllib.parse.urljoin(self.base_url, u)
        sp = urllib.parse.urlsplit(resolved)
        host = (sp.hostname or "").lower()
        if host and host != self.base_host:
            bucket[f"{sp.scheme}://{host}"] += 1

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        amap: Dict[str, str] = {}
        for k, v in attrs:
            kl = k.lower()
            amap[kl] = "" if v is None else v
            if INLINE_EVENT_ATTR_RE.match(kl):
                self.inline_event_handlers.append({"tag": t, "attr": kl})
            if kl == "style":
                self.inline_style_attrs += 1

        if t == "meta":
            name = amap.get("name", "").lower()
            http_equiv = amap.get("http-equiv", "").lower()
            content = amap.get("content", "")
            if name in ("robots", "googlebot") and content:
                self.meta_robots.append(content)
            elif http_equiv == "content-security-policy" and content:
                self.meta_csp.append(content)
        elif t == "script":
            src = amap.get("src", "").strip()
            stype = amap.get("type", "").strip().lower().split(";", 1)[0]
            has_nonce = bool(amap.get("nonce", "").strip())
            if src:
                resolved = urllib.parse.urljoin(self.base_url, src)
                sp = urllib.parse.urlsplit(resolved)
                if src.startswith("http://"):
                    self.http_subresources.append(src[:120])
                host = (sp.hostname or "").lower()
                if host == self.base_host or not host:
                    self.external_same_origin_scripts += 1
                else:
                    self.external_third_party_scripts.append(f"{sp.scheme}://{host}")
            else:
                self._in_script = True
                self._cur_script_has_nonce = has_nonce
                self._cur_script_is_exec = stype not in NON_EXEC_SCRIPT_TYPES
                self._cur_script_buf = []
        elif t == "style":
            self._in_style = True
            self._cur_style_buf = []
        elif t == "img":
            src = amap.get("src", "")
            if src:
                self._record_origin(src, self.external_img_origins)
        elif t == "link":
            href = amap.get("href", "")
            rel = amap.get("rel", "").lower()
            if href and any(r in rel for r in ("stylesheet", "preload", "modulepreload", "preconnect", "icon")):
                self._record_origin(href, self.external_link_origins)

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._cur_script_buf.append(data)
        elif self._in_style:
            self._cur_style_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script" and self._in_script:
            body_bytes = len("".join(self._cur_script_buf).encode("utf-8"))
            if self._cur_script_is_exec:
                self.inline_exec_scripts += 1
                self.inline_exec_bytes += body_bytes
                if self._cur_script_has_nonce:
                    self.inline_exec_with_nonce += 1
            else:
                self.inline_data_scripts += 1
            self._in_script = False
            self._cur_script_buf = []
        elif t == "style" and self._in_style:
            self.inline_style_tags += 1
            self.inline_style_tag_bytes += len("".join(self._cur_style_buf).encode("utf-8"))
            self._in_style = False
            self._cur_style_buf = []

    def summary(self) -> Dict[str, Any]:
        return {
            "meta_robots": self.meta_robots,
            "meta_csp": self.meta_csp,
            "inline_exec_scripts": self.inline_exec_scripts,
            "inline_exec_bytes": self.inline_exec_bytes,
            "inline_exec_with_nonce": self.inline_exec_with_nonce,
            "inline_data_scripts": self.inline_data_scripts,
            "external_same_origin_scripts": self.external_same_origin_scripts,
            "external_third_party_script_origins": sorted(set(self.external_third_party_scripts)),
            "inline_style_tags": self.inline_style_tags,
            "inline_style_tag_bytes": self.inline_style_tag_bytes,
            "inline_style_attrs": self.inline_style_attrs,
            "inline_event_handler_count": len(self.inline_event_handlers),
            "inline_event_handlers_sample": self.inline_event_handlers[:5],
            "external_img_origins": dict(sorted(self.external_img_origins.items())),
            "external_link_origins": dict(sorted(self.external_link_origins.items())),
            "http_subresources": self.http_subresources[:10],
        }


# ---------------------------------------------------------------------------
# TLS & HTTP->HTTPS Upgrade Audit
# ---------------------------------------------------------------------------


def audit_tls(host: str, port: int = 443, timeout: float = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Perform a read-only TLS handshake and inspect certificate posture."""
    now = dt.datetime.now(dt.timezone.utc)
    result: Dict[str, Any] = {
        "host": host,
        "port": port,
        "ok": False,
        "protocol": None,
        "cipher": None,
        "issuer": None,
        "subject_cn": None,
        "san_count": 0,
        "hostname_match": False,
        "not_before": None,
        "not_after": None,
        "days_remaining": None,
        "error": None,
    }
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                result["protocol"] = ssock.version()
                cipher = ssock.cipher()
                if cipher:
                    result["cipher"] = {"name": cipher[0], "protocol": cipher[1], "bits": cipher[2]}
                cert = ssock.getpeercert() or {}
                issuer_parts = []
                for rdn in cert.get("issuer", ()):
                    for k, v in rdn:
                        if k in ("organizationName", "commonName"):
                            issuer_parts.append(f"{k}={v}")
                result["issuer"] = ", ".join(issuer_parts)
                for rdn in cert.get("subject", ()):
                    for k, v in rdn:
                        if k == "commonName":
                            result["subject_cn"] = v
                sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
                result["san_count"] = len(sans)
                result["hostname_match"] = match_san_hostname(host, cert)
                nb = cert.get("notBefore")
                na = cert.get("notAfter")
                if nb:
                    nb_dt = email.utils.parsedate_to_datetime(nb)
                    if nb_dt.tzinfo is None:
                        nb_dt = nb_dt.replace(tzinfo=dt.timezone.utc)
                    result["not_before"] = nb_dt.astimezone(dt.timezone.utc).isoformat()
                if na:
                    na_dt = email.utils.parsedate_to_datetime(na)
                    if na_dt.tzinfo is None:
                        na_dt = na_dt.replace(tzinfo=dt.timezone.utc)
                    na_utc = na_dt.astimezone(dt.timezone.utc)
                    result["not_after"] = na_utc.isoformat()
                    result["days_remaining"] = round((na_utc - now).total_seconds() / 86400.0, 2)
                result["ok"] = True
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


# ---------------------------------------------------------------------------
# CORS Matrix Evaluation (Pure helper + live runner)
# ---------------------------------------------------------------------------


def evaluate_cors_response(
    probe_label: str,
    probe_origin: str,
    resp: RawResponse,
    *,
    is_preflight: bool = False,
    public_cors_expected: bool = False,
    surface: str = "",
    https_evil_reflected: bool = False,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Evaluate one CORS GET or OPTIONS response."""
    acao = resp.get("access-control-allow-origin").strip()
    acac = resp.get("access-control-allow-credentials").strip().lower()
    acam = resp.get("access-control-allow-methods").strip()
    acah = resp.get("access-control-allow-headers").strip()
    aceh = resp.get("access-control-expose-headers").strip()
    acma = resp.get("access-control-max-age").strip()
    vary_tokens = parse_vary_tokens(resp.get_all("vary"))

    summary = {
        "probe": probe_label,
        "origin_sent": probe_origin,
        "method": resp.method,
        "status": resp.status,
        "acao": acao,
        "acac": acac,
        "acam": acam,
        "acah": acah,
        "aceh": aceh,
        "acma": acma,
        "vary": vary_tokens,
    }
    issues: List[Dict[str, Any]] = []
    if resp.error:
        issues.append(
            {
                "severity": "ERROR",
                "code": "CORS_PROBE_TRANSPORT_ERROR",
                "message": f"CORS {probe_label} probe failed: {resp.error}",
                "surface": surface,
            }
        )
        return summary, issues

    creds_true = acac == "true"
    if acao == "*" and creds_true:
        issues.append(
            {
                "severity": "ERROR",
                "code": "CORS_CREDENTIALS_WITH_WILDCARD",
                "message": "Server returned Access-Control-Allow-Origin: * alongside Allow-Credentials: true.",
                "surface": surface,
            }
        )
    elif acao and acao == probe_origin:
        if probe_origin == "null":
            issues.append(
                {
                    "severity": "ERROR" if creds_true else "WARN",
                    "code": "CORS_ALLOWS_NULL_ORIGIN",
                    "message": f"Reflected 'null' origin (credentials={creds_true}).",
                    "surface": surface,
                }
            )
        elif probe_label == "http_evil":
            issues.append(
                {
                    "severity": "ERROR" if creds_true else "WARN",
                    "code": "CORS_HTTP_ORIGIN_ACCEPTED",
                    "message": f"Reflected plain HTTP non-localhost origin '{probe_origin}' (credentials={creds_true}).",
                    "surface": surface,
                }
            )
        elif probe_label in ("prefix_spoof", "suffix_spoof"):
            # Only a regex-anchor allowlist bypass when credentials are enabled OR arbitrary evil was rejected.
            if creds_true or not https_evil_reflected:
                issues.append(
                    {
                        "severity": "ERROR",
                        "code": "CORS_PREFIX_SUFFIX_BYPASS",
                        "message": f"Reflected lookalike origin '{probe_origin}' while rejecting baseline evil origin (or with credentials=true).",
                        "surface": surface,
                    }
                )
        elif probe_label == "evil" and not is_preflight:
            if creds_true:
                issues.append(
                    {
                        "severity": "ERROR",
                        "code": "CORS_REFLECTS_ARBITRARY_ORIGIN",
                        "message": f"Reflected arbitrary origin '{probe_origin}' with Allow-Credentials: true.",
                        "surface": surface,
                    }
                )
            elif surface == "mcp":
                issues.append(
                    {
                        "severity": "INFO",
                        "code": "CORS_OPEN_HTTPS_REFLECTION",
                        "message": f"MCP endpoint reflected HTTPS origin '{probe_origin}' without Allow-Credentials (check http_evil & null rejection).",
                        "surface": surface,
                    }
                )
            else:
                issues.append(
                    {
                        "severity": "WARN",
                        "code": "CORS_REFLECTS_ARBITRARY_ORIGIN",
                        "message": f"Reflected arbitrary origin '{probe_origin}' without Allow-Credentials (prefer explicit '*' for public read-only APIs).",
                        "surface": surface,
                    }
                )
        if "origin" not in vary_tokens:
            issues.append(
                {
                    "severity": "WARN",
                    "code": "CORS_MISSING_VARY_ORIGIN",
                    "message": "Dynamic Access-Control-Allow-Origin reflected without Vary: Origin.",
                    "surface": surface,
                }
            )

    if is_preflight:
        if public_cors_expected and resp.status not in (200, 204):
            issues.append(
                {
                    "severity": "WARN",
                    "code": "CORS_PREFLIGHT_UNSUPPORTED",
                    "message": f"OPTIONS preflight returned HTTP {resp.status} on public browser-consumable endpoint.",
                    "surface": surface,
                }
            )
        if acah == "*":
            issues.append(
                {
                    "severity": "INFO",
                    "code": "CORS_WILDCARD_ALLOW_HEADERS",
                    "message": "OPTIONS returned wildcard Access-Control-Allow-Headers: *.",
                    "surface": surface,
                }
            )
        if acma.isdigit() and int(acma) > 86400:
            issues.append(
                {
                    "severity": "INFO",
                    "code": "CORS_LONG_MAX_AGE",
                    "message": f"Access-Control-Max-Age={acma}s exceeds 24h.",
                    "surface": surface,
                }
            )
    else:
        if public_cors_expected and not acao and resp.status == 200 and probe_label == "evil":
            issues.append(
                {
                    "severity": "WARN",
                    "code": "CORS_MISSING_ON_PUBLIC_DISCOVERY",
                    "message": f"Public {surface} endpoint returned 200 without Access-Control-Allow-Origin (blocks browser cross-origin reads).",
                    "surface": surface,
                }
            )

    return summary, issues


# ---------------------------------------------------------------------------
# Full Audit Orchestrator
# ---------------------------------------------------------------------------


def _sleep_polite(delay: float) -> None:
    if delay > 0:
        time.sleep(delay)


def run_audit(
    base_url: str,
    *,
    delay: float = DEFAULT_DELAY,
    timeout: float = DEFAULT_TIMEOUT,
    routes: Optional[Sequence[RouteSpec]] = None,
    skip_tls: bool = False,
    skip_http_redirect: bool = False,
    skip_cors_matrix: bool = False,
    skip_security_txt_links: bool = False,
) -> Dict[str, Any]:
    """Execute the full seven-layer read-only security audit."""
    base_url = base_url.rstrip("/")
    parsed_base = urllib.parse.urlsplit(base_url)
    host = parsed_base.hostname or ""
    is_https = parsed_base.scheme.lower() == "https"
    route_list = list(routes) if routes is not None else default_routes()

    started_at = dt.datetime.now(dt.timezone.utc).isoformat()
    findings = FindingRecorder()
    requests_made = 0
    total_wire_bytes = 0
    transport_errors = 0

    def do_req(url: str, method: str = "GET", headers: Optional[Mapping[str, str]] = None) -> RawResponse:
        nonlocal requests_made, total_wire_bytes, transport_errors
        if requests_made > 0:
            _sleep_polite(delay)
        r = http_request(url, method=method, headers=headers, timeout=timeout)
        requests_made += 1
        total_wire_bytes += len(r.body)
        if r.error:
            transport_errors += 1
        return r

    # Layer 1, 2, 4, 5: Route matrix
    route_results: List[Dict[str, Any]] = []
    csp_inventories: List[Dict[str, Any]] = []
    robots_matrix: List[Dict[str, Any]] = []
    cookie_summary: List[Dict[str, Any]] = []
    hsts_by_surface: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
    security_txt_body = ""
    security_txt_ct = ""

    for spec in route_list:
        url = f"{base_url}{spec.path}"
        resp = do_req(url, method="GET", headers={"Accept": "text/html,application/json,text/plain,*/*"})
        if resp.error:
            findings.add(
                "ERROR",
                "TRANSPORT_ERROR",
                spec.path,
                f"GET failed: {resp.error}",
                surface=spec.surface,
            )
            route_results.append({"path": spec.path, "surface": spec.surface, "status": 0, "error": resp.error})
            continue

        status = resp.status
        is_ok_200 = status == 200
        if status not in spec.expect_status:
            findings.add(
                "WARN",
                "UNEXPECTED_STATUS",
                spec.path,
                f"Expected HTTP {spec.expect_status}, got {status}.",
                surface=spec.surface,
            )

        if spec.path == "/.well-known/security.txt" and is_ok_200:
            security_txt_body = resp.body.decode("utf-8", "replace")
            security_txt_ct = resp.get("content-type")

        # Parse headers
        hsts = parse_hsts(resp.get_all("strict-transport-security"))
        xcto = resp.get("x-content-type-options").strip().lower()
        ref_pol = resp.get("referrer-policy").strip().lower()
        xfo = resp.get("x-frame-options").strip().upper()
        perm_pol = parse_permissions_policy(resp.get("permissions-policy"))
        coop = resp.get("cross-origin-opener-policy").strip().lower()
        coep = resp.get("cross-origin-embedder-policy").strip().lower()
        corp = resp.get("cross-origin-resource-policy").strip().lower()
        xxss = resp.get("x-xss-protection").strip()
        oac = resp.get("origin-agent-cluster").strip()
        xpcdp = resp.get("x-permitted-cross-domain-policies").strip()
        acao = resp.get("access-control-allow-origin").strip()
        x_robots = parse_robots_directives(resp.get_all("x-robots-tag"))
        vary_tokens = parse_vary_tokens(resp.get_all("vary"))

        hsts_by_surface[spec.surface].append({"path": spec.path, "status": status, **hsts})

        # HSTS checks
        if is_https:
            if not hsts["present"]:
                sev = "WARN" if status in (200, 301, 302, 308) else "INFO"
                findings.add(
                    sev,
                    "HSTS_MISSING",
                    spec.path,
                    f"Missing Strict-Transport-Security on HTTPS {spec.surface} response (HTTP {status}).",
                    surface=spec.surface,
                )
            else:
                if hsts["duplicate"]:
                    findings.add(
                        "WARN",
                        "HSTS_DUPLICATE",
                        spec.path,
                        f"Multiple Strict-Transport-Security headers ({len(hsts['raw'])}).",
                        surface=spec.surface,
                    )
                if not hsts["valid"]:
                    findings.add(
                        "ERROR",
                        "HSTS_INVALID",
                        spec.path,
                        f"Malformed HSTS header: {hsts['raw'][0]!r}.",
                        surface=spec.surface,
                    )
                else:
                    ma = hsts["max_age"] or 0
                    if ma < HSTS_MIN_MAX_AGE:
                        findings.add(
                            "WARN",
                            "HSTS_SHORT_MAX_AGE",
                            spec.path,
                            f"HSTS max-age={ma}s is below 180-day minimum ({HSTS_MIN_MAX_AGE}s).",
                            surface=spec.surface,
                        )
                    elif ma < HSTS_RECOMMENDED_MAX_AGE:
                        findings.add(
                            "INFO",
                            "HSTS_BELOW_ONE_YEAR",
                            spec.path,
                            f"HSTS max-age={ma}s ({ma // 86400}d) is below 1-year preload threshold ({HSTS_RECOMMENDED_MAX_AGE}s).",
                            surface=spec.surface,
                        )
                    if not hsts["include_subdomains"]:
                        findings.add(
                            "INFO",
                            "HSTS_NO_INCLUDE_SUBDOMAINS",
                            spec.path,
                            "HSTS omits includeSubDomains.",
                            surface=spec.surface,
                        )
                    if not hsts["preload"]:
                        findings.add(
                            "INFO",
                            "HSTS_NO_PRELOAD",
                            spec.path,
                            "HSTS omits preload directive.",
                            surface=spec.surface,
                        )
        elif hsts["present"]:
            findings.add(
                "WARN",
                "HSTS_OVER_HTTP",
                spec.path,
                "Strict-Transport-Security sent over plain HTTP (ignored per RFC 6797).",
                surface=spec.surface,
            )

        # X-Content-Type-Options
        if xcto != "nosniff":
            sev = "ERROR" if (is_ok_200 and spec.surface in ("html", "api_v1", "auth_admin")) else "WARN"
            findings.add(
                sev,
                "NOSNIFF_MISSING",
                spec.path,
                f"Expected X-Content-Type-Options: nosniff, got {xcto!r} (HTTP {status}).",
                surface=spec.surface,
            )

        # Referrer-Policy
        if not ref_pol:
            sev = "WARN" if is_ok_200 or spec.surface == "auth_admin" else "INFO"
            findings.add(
                sev,
                "REFERRER_POLICY_MISSING",
                spec.path,
                f"Missing Referrer-Policy header (HTTP {status}).",
                surface=spec.surface,
            )
        elif ref_pol not in VALID_REFERRER_POLICIES:
            findings.add(
                "WARN",
                "REFERRER_POLICY_INVALID",
                spec.path,
                f"Unrecognized Referrer-Policy: {ref_pol!r}.",
                surface=spec.surface,
            )
        elif ref_pol in WEAK_REFERRER_POLICIES:
            findings.add(
                "WARN",
                "REFERRER_POLICY_WEAK",
                spec.path,
                f"Permissive Referrer-Policy: {ref_pol!r}.",
                surface=spec.surface,
            )

        # CSP parsing
        csp_raw = resp.get_all("content-security-policy")
        cspro_raw = resp.get_all("content-security-policy-report-only")
        parsed_csp = parse_csp_policies(csp_raw)
        parsed_cspro = parse_csp_policies(cspro_raw)
        csp_analyses = [analyze_csp_policy(p) for p in parsed_csp]
        has_frame_ancestors = any(a["has_frame_ancestors"] for a in csp_analyses)

        if len(csp_raw) > 1 or len(parsed_csp) > 1:
            findings.add(
                "INFO",
                "CSP_MULTIPLE_POLICIES",
                spec.path,
                f"Response carries {len(parsed_csp)} intersected Content-Security-Policy policies.",
                surface=spec.surface,
            )

        if not spec.allow_csp_exempt:
            if not parsed_csp:
                if parsed_cspro:
                    findings.add(
                        "WARN",
                        "CSP_REPORT_ONLY_ONLY",
                        spec.path,
                        "Route sets only Content-Security-Policy-Report-Only with no enforced CSP.",
                        surface=spec.surface,
                    )
                else:
                    sev = "WARN" if spec.surface == "auth_admin" and not is_ok_200 else "ERROR"
                    findings.add(
                        sev,
                        "CSP_MISSING",
                        spec.path,
                        f"Missing Content-Security-Policy on {spec.surface} route (HTTP {status}).",
                        surface=spec.surface,
                    )
            else:
                for a in csp_analyses:
                    for iss in a["issues"]:
                        findings.add(
                            iss["severity"],
                            iss["code"],
                            spec.path,
                            iss["message"],
                            surface=spec.surface,
                        )

        # Clickjacking: X-Frame-Options vs CSP frame-ancestors
        if xfo and xfo not in VALID_XFO:
            findings.add(
                "WARN",
                "XFO_INVALID",
                spec.path,
                f"Unrecognized X-Frame-Options value: {xfo!r}.",
                surface=spec.surface,
            )
        if not spec.allow_csp_exempt and not has_frame_ancestors and not xfo:
            sev = "ERROR" if is_ok_200 else "WARN"
            findings.add(
                sev,
                "CLICKJACKING_GUARD_MISSING",
                spec.path,
                "Missing both CSP frame-ancestors and X-Frame-Options.",
                surface=spec.surface,
            )
        elif spec.surface in ("html", "auth_admin") and is_ok_200 and has_frame_ancestors and not xfo:
            findings.add(
                "INFO",
                "XFO_LEGACY_ABSENT",
                spec.path,
                "CSP frame-ancestors is present; X-Frame-Options fallback is omitted (safe in modern browsers).",
                surface=spec.surface,
            )

        # Permissions-Policy (report once per HTML/auth route)
        if spec.surface in ("html", "auth_admin") and is_ok_200:
            if not perm_pol["present"]:
                findings.add(
                    "WARN",
                    "PERMISSIONS_POLICY_MISSING",
                    spec.path,
                    "Missing Permissions-Policy header on HTML/auth route.",
                    surface=spec.surface,
                )
            elif perm_pol["wildcard_directives"]:
                findings.add(
                    "WARN",
                    "PERMISSIONS_POLICY_WILDCARD",
                    spec.path,
                    f"Permissions-Policy grants wildcard '*' to: {', '.join(perm_pol['wildcard_directives'])}.",
                    surface=spec.surface,
                )
            if not coop:
                findings.add(
                    "INFO",
                    "COOP_MISSING",
                    spec.path,
                    "Missing Cross-Origin-Opener-Policy header.",
                    surface=spec.surface,
                )
            elif coop not in VALID_COOP:
                findings.add(
                    "WARN",
                    "COOP_INVALID",
                    spec.path,
                    f"Unrecognized Cross-Origin-Opener-Policy: {coop!r}.",
                    surface=spec.surface,
                )
            if coep and coep not in VALID_COEP:
                findings.add(
                    "WARN",
                    "COEP_INVALID",
                    spec.path,
                    f"Unrecognized Cross-Origin-Embedder-Policy: {coep!r}.",
                    surface=spec.surface,
                )
        if corp and corp not in VALID_CORP:
            findings.add(
                "WARN",
                "CORP_INVALID",
                spec.path,
                f"Unrecognized Cross-Origin-Resource-Policy: {corp!r}.",
                surface=spec.surface,
            )

        # Deprecated X-XSS-Protection
        if xxss and xxss.startswith("1"):
            findings.add(
                "INFO",
                "XXSS_PROTECTION_DEPRECATED",
                spec.path,
                f"Deprecated X-XSS-Protection: {xxss!r} (modern guidance prefers omitting or '0' with CSP).",
                surface=spec.surface,
            )

        # Server / framework disclosure headers
        disclosures: Dict[str, str] = {}
        for dh in DISCLOSURE_HEADERS:
            dv = resp.get(dh).strip()
            if dv:
                disclosures[dh] = dv
                findings.add(
                    "WARN" if dh != "via" else "INFO",
                    "HEADER_DISCLOSURE",
                    spec.path,
                    f"Response exposes {dh}: {dv!r}.",
                    surface=spec.surface,
                )
        server_hdr = resp.get("server").strip()
        if server_hdr and re.search(r"/\d", server_hdr):
            disclosures["server"] = server_hdr
            findings.add(
                "WARN",
                "SERVER_VERSION_DISCLOSURE",
                spec.path,
                f"Server header exposes version string: {server_hdr!r}.",
                surface=spec.surface,
            )

        # Cookies (strictly redacted)
        parsed_cookies = [parse_set_cookie(v) for v in resp.get_all("set-cookie")]
        for ck in parsed_cookies:
            cookie_summary.append({"path": spec.path, "surface": spec.surface, **ck})
            for iss in evaluate_cookie_findings(ck, is_https):
                findings.add(iss["severity"], iss["code"], spec.path, iss["message"], surface=spec.surface)

        # HTML inspection (CSP migration cost + meta robots)
        html_info: Optional[Dict[str, Any]] = None
        if spec.html_inspect and is_ok_200 and "text/html" in resp.get("content-type").lower():
            inspector = HTMLSecurityInspector(url)
            try:
                inspector.feed(resp.body.decode("utf-8", "replace"))
                inspector.close()
            except Exception:
                pass
            html_info = inspector.summary()
            csp_inventories.append({"path": spec.path, "surface": spec.surface, **html_info})
            if html_info["http_subresources"]:
                findings.add(
                    "WARN",
                    "MIXED_CONTENT_SUBRESOURCE",
                    spec.path,
                    f"Found {len(html_info['http_subresources'])} plain http:// subresource URLs in HTML.",
                    surface=spec.surface,
                    evidence={"sample": html_info["http_subresources"][:3]},
                )
            if html_info["inline_event_handler_count"] > 0:
                findings.add(
                    "INFO",
                    "HTML_INLINE_EVENT_HANDLERS",
                    spec.path,
                    f"HTML contains {html_info['inline_event_handler_count']} inline on* event handlers (blocks strict script-src without refactor).",
                    surface=spec.surface,
                )

        # X-Robots-Tag & meta robots alignment
        meta_robots = parse_robots_directives(html_info["meta_robots"]) if html_info else None
        if spec.expect_noindex and not x_robots["noindex"] and not (meta_robots and meta_robots["noindex"]):
            sev = "WARN" if status in (301, 302, 303, 307, 308) else "ERROR"
            findings.add(
                sev,
                "ROBOTS_NOINDEX_MISSING",
                spec.path,
                f"Sensitive/auth route lacks X-Robots-Tag: noindex (HTTP {status}).",
                surface=spec.surface,
            )
        if meta_robots:
            if x_robots["noindex"] and meta_robots["explicit_index"]:
                findings.add(
                    "ERROR",
                    "ROBOTS_CONFLICT",
                    spec.path,
                    "X-Robots-Tag sets noindex while HTML <meta name='robots'> explicitly sets index.",
                    surface=spec.surface,
                )
            elif meta_robots["noindex"] and x_robots["explicit_index"]:
                findings.add(
                    "ERROR",
                    "ROBOTS_CONFLICT",
                    spec.path,
                    "HTML <meta name='robots'> sets noindex while X-Robots-Tag explicitly sets index.",
                    surface=spec.surface,
                )
        robots_matrix.append(
            {
                "path": spec.path,
                "surface": spec.surface,
                "status": status,
                "x_robots_tag": x_robots["raw"],
                "x_robots_noindex": x_robots["noindex"],
                "meta_robots": meta_robots["raw"] if meta_robots else [],
                "meta_robots_noindex": meta_robots["noindex"] if meta_robots else False,
            }
        )

        route_results.append(
            {
                "path": spec.path,
                "surface": spec.surface,
                "status": status,
                "latency_ms": resp.latency_ms,
                "bytes": len(resp.body),
                "content_type": resp.get("content-type"),
                "hsts": hsts,
                "xcto": xcto,
                "referrer_policy": ref_pol,
                "x_frame_options": xfo,
                "csp_count": len(parsed_csp),
                "cspro_count": len(parsed_cspro),
                "csp_policies": csp_analyses,
                "permissions_policy_present": perm_pol["present"],
                "coop": coop,
                "coep": coep,
                "corp": corp,
                "origin_agent_cluster": oac,
                "x_xss_protection": xxss,
                "x_permitted_cross_domain_policies": xpcdp,
                "acao": acao,
                "vary": vary_tokens,
                "x_robots_tag": x_robots["raw"],
                "cookie_count": len(parsed_cookies),
                "disclosures": disclosures,
                "alt_svc": resp.get("alt-svc"),
                "cf_cache_status": resp.get("cf-cache-status"),
                "headers": resp.subset_security_headers(),
            }
        )

    # Layer 3: Active CORS origin-reflection & preflight matrix
    cors_matrix: List[Dict[str, Any]] = []
    if not skip_cors_matrix:
        origin_probes = [
            ("evil", "https://evil.example"),
            ("http_evil", "http://evil.example"),
            ("http_localhost", "http://localhost:3000"),
            ("null", "null"),
            ("prefix_spoof", f"https://{host}.evil.example"),
            ("suffix_spoof", f"https://evil-{host}"),
        ]
        for spec in route_list:
            if not spec.cors_probe:
                continue
            url = f"{base_url}{spec.path}"
            probe_entries: List[Dict[str, Any]] = []
            https_evil_reflected = False
            for label, origin_val in origin_probes:
                r = do_req(url, method="GET", headers={"Origin": origin_val})
                if label == "evil":
                    https_evil_reflected = r.get("access-control-allow-origin").strip() == origin_val
                summary, issues = evaluate_cors_response(
                    label,
                    origin_val,
                    r,
                    is_preflight=False,
                    public_cors_expected=spec.public_cors_expected,
                    surface=spec.surface,
                    https_evil_reflected=https_evil_reflected,
                )
                probe_entries.append(summary)
                for iss in issues:
                    findings.add(iss["severity"], iss["code"], spec.path, iss["message"], surface=spec.surface)

            # OPTIONS preflight
            pf = do_req(
                url,
                method="OPTIONS",
                headers={
                    "Origin": "https://evil.example",
                    "Access-Control-Request-Method": spec.cors_preflight_method,
                    "Access-Control-Request-Headers": spec.cors_preflight_headers,
                },
            )
            pf_summary, pf_issues = evaluate_cors_response(
                "preflight",
                "https://evil.example",
                pf,
                is_preflight=True,
                public_cors_expected=spec.public_cors_expected,
                surface=spec.surface,
                https_evil_reflected=https_evil_reflected,
            )
            probe_entries.append(pf_summary)
            for iss in pf_issues:
                findings.add(iss["severity"], iss["code"], spec.path, iss["message"], surface=spec.surface)

            cors_matrix.append(
                {
                    "path": spec.path,
                    "surface": spec.surface,
                    "public_cors_expected": spec.public_cors_expected,
                    "preflight_method": spec.cors_preflight_method,
                    "probes": probe_entries,
                }
            )

    # Layer 6: HTTP->HTTPS redirect & TLS inspection
    http_redirect_results: List[Dict[str, Any]] = []
    if not skip_http_redirect and is_https and not IPV4_RE.match(host):
        for rpath in ("/", "/api/v1/hot-topics?lang=en&limit=1"):
            http_url = f"http://{host}{rpath}"
            hr = do_req(http_url, method="GET")
            loc = hr.get("location")
            hsts_http = parse_hsts(hr.get_all("strict-transport-security"))
            ok_upgrade = hr.status in (301, 308) and loc.startswith(f"https://{host}")
            entry = {
                "url": http_url,
                "status": hr.status,
                "location": loc,
                "latency_ms": hr.latency_ms,
                "permanent_https_upgrade": ok_upgrade,
                "hsts_sent_over_http": hsts_http["present"],
                "error": hr.error,
            }
            http_redirect_results.append(entry)
            if hr.error:
                findings.add("WARN", "HTTP_REDIRECT_ERROR", http_url, f"Plain HTTP probe failed: {hr.error}", surface="transport")
            elif not ok_upgrade:
                sev = "ERROR" if hr.status == 200 else "WARN"
                findings.add(
                    sev,
                    "HTTP_HTTPS_UPGRADE_WEAK",
                    http_url,
                    f"Expected 301/308 redirect to https://{host}, got HTTP {hr.status} Location={loc!r}.",
                    surface="transport",
                )
            if hsts_http["present"]:
                findings.add(
                    "WARN",
                    "HSTS_OVER_HTTP",
                    http_url,
                    "Strict-Transport-Security sent over plain HTTP redirect.",
                    surface="transport",
                )

    tls_info: Optional[Dict[str, Any]] = None
    if not skip_tls and is_https:
        port = parsed_base.port or 443
        tls_info = audit_tls(host, port=port, timeout=timeout)
        if not tls_info["ok"]:
            findings.add("ERROR", "TLS_HANDSHAKE_FAILED", f"{host}:{port}", str(tls_info["error"]), surface="tls")
        else:
            proto = tls_info.get("protocol") or ""
            if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
                findings.add("ERROR", "TLS_LEGACY_PROTOCOL", f"{host}:{port}", f"Deprecated TLS protocol {proto}.", surface="tls")
            elif proto == "TLSv1.2":
                findings.add("INFO", "TLS_1_2_NEGOTIATED", f"{host}:{port}", "Negotiated TLSv1.2 (TLSv1.3 preferred).", surface="tls")
            if not tls_info.get("hostname_match"):
                findings.add("ERROR", "TLS_SAN_MISMATCH", f"{host}:{port}", "Certificate SAN does not match hostname.", surface="tls")
            days = tls_info.get("days_remaining")
            if days is not None:
                if days < 0:
                    findings.add("ERROR", "TLS_CERT_EXPIRED", f"{host}:{port}", f"Certificate expired ({days}d).", surface="tls")
                elif days <= TLS_ERROR_DAYS:
                    findings.add("ERROR", "TLS_CERT_EXPIRING_SOON", f"{host}:{port}", f"Certificate expires in {days}d.", surface="tls")
                elif days <= TLS_WARN_DAYS:
                    findings.add("WARN", "TLS_CERT_EXPIRING_SOON", f"{host}:{port}", f"Certificate expires in {days}d.", surface="tls")

    # Layer 7: RFC 9116 security.txt validation
    security_txt_report: Dict[str, Any] = {"present": bool(security_txt_body)}
    if not security_txt_body:
        findings.add("WARN", "SECURITY_TXT_MISSING", "/.well-known/security.txt", "RFC 9116 security.txt not found or empty.", surface="well_known")
    else:
        parsed_st = parse_security_txt(security_txt_body)
        security_txt_report = {"present": True, "content_type": security_txt_ct, **parsed_st}
        if "text/plain" not in security_txt_ct.lower() or "utf-8" not in security_txt_ct.lower():
            findings.add(
                "WARN",
                "SECURITY_TXT_CONTENT_TYPE",
                "/.well-known/security.txt",
                f"Expected text/plain; charset=utf-8, got {security_txt_ct!r}.",
                surface="well_known",
            )
        if not parsed_st["has_contact"]:
            findings.add("ERROR", "SECURITY_TXT_NO_CONTACT", "/.well-known/security.txt", "Missing required Contact field.", surface="well_known")
        for c in parsed_st["contact"]:
            if not (c.startswith("https://") or c.startswith("mailto:") or c.startswith("tel:")):
                findings.add("WARN", "SECURITY_TXT_CONTACT_SCHEME", "/.well-known/security.txt", f"Contact uses non-recommended scheme: {c!r}.", surface="well_known")
        if not parsed_st["has_expires"]:
            findings.add("ERROR", "SECURITY_TXT_NO_EXPIRES", "/.well-known/security.txt", "Missing required Expires field.", surface="well_known")
        elif parsed_st["days_until_expiry"] is None:
            findings.add("ERROR", "SECURITY_TXT_INVALID_EXPIRES", "/.well-known/security.txt", f"Unparseable Expires value: {parsed_st['expires_raw']!r}.", surface="well_known")
        else:
            d = parsed_st["days_until_expiry"]
            if d < 0:
                findings.add("ERROR", "SECURITY_TXT_EXPIRED", "/.well-known/security.txt", f"security.txt expired {abs(d)}d ago.", surface="well_known")
            elif d <= SECURITY_TXT_WARN_DAYS:
                findings.add("WARN", "SECURITY_TXT_EXPIRING_SOON", "/.well-known/security.txt", f"security.txt expires in {d}d.", surface="well_known")
            elif d > SECURITY_TXT_MAX_FUTURE_DAYS:
                findings.add("WARN", "SECURITY_TXT_EXPIRES_TOO_FAR", "/.well-known/security.txt", f"RFC 9116 recommends Expires < 1 year away (got {d}d).", surface="well_known")
        expected_canonical = f"{base_url}/.well-known/security.txt"
        if parsed_st["canonical"] and expected_canonical not in parsed_st["canonical"]:
            findings.add(
                "WARN",
                "SECURITY_TXT_CANONICAL_MISMATCH",
                "/.well-known/security.txt",
                f"Canonical {parsed_st['canonical']} does not include {expected_canonical}.",
                surface="well_known",
            )
        if parsed_st["malformed_lines"]:
            findings.add(
                "WARN",
                "SECURITY_TXT_MALFORMED_LINE",
                "/.well-known/security.txt",
                f"Malformed lines: {parsed_st['malformed_lines']}.",
                surface="well_known",
            )

        # Optional link reachability check on Contact/Policy HTTPS URLs
        st_links: List[Dict[str, Any]] = []
        if not skip_security_txt_links:
            urls_to_check = []
            for u in list(parsed_st["contact"]) + list(parsed_st["policy"]):
                if u.startswith(f"{base_url}/") and u not in urls_to_check:
                    urls_to_check.append(u)
            for u in urls_to_check[:5]:
                lr = do_req(u, method="GET", headers={"Accept": "text/html,*/*"})
                st_links.append({"url": u, "status": lr.status, "error": lr.error})
                if lr.error or lr.status >= 400:
                    findings.add(
                        "WARN",
                        "SECURITY_TXT_LINK_BROKEN",
                        u,
                        f"security.txt link returned HTTP {lr.status} ({lr.error or 'error'}).",
                        surface="well_known",
                    )
        security_txt_report["link_checks"] = st_links

    # Surface rollup summary
    surface_summary: Dict[str, Dict[str, Any]] = {}
    for rr in route_results:
        if rr.get("error"):
            continue
        sf = rr["surface"]
        bucket = surface_summary.setdefault(
            sf,
            {
                "routes": 0,
                "hsts_present": 0,
                "nosniff_ok": 0,
                "referrer_ok": 0,
                "csp_present": 0,
                "acao_present": 0,
                "noindex_present": 0,
                "permissions_policy_present": 0,
            },
        )
        bucket["routes"] += 1
        if rr["hsts"]["present"]:
            bucket["hsts_present"] += 1
        if rr["xcto"] == "nosniff":
            bucket["nosniff_ok"] += 1
        if rr["referrer_policy"] in VALID_REFERRER_POLICIES:
            bucket["referrer_ok"] += 1
        if rr["csp_count"] > 0:
            bucket["csp_present"] += 1
        if rr["acao"]:
            bucket["acao_present"] += 1
        if any(tok in ("noindex", "none") for tok in parse_robots_directives(rr["x_robots_tag"])["global"]):
            bucket["noindex_present"] += 1
        if rr["permissions_policy_present"]:
            bucket["permissions_policy_present"] += 1

    finished_at = dt.datetime.now(dt.timezone.utc).isoformat()
    counts = findings.counts()
    return {
        "tool": "cors-csp-security-audit.py",
        "version": "1.0.0",
        "base_url": base_url,
        "started_at": started_at,
        "finished_at": finished_at,
        "stats": {
            "requests": requests_made,
            "wire_bytes": total_wire_bytes,
            "transport_errors": transport_errors,
            "routes_audited": len(route_list),
            "cors_routes_probed": len(cors_matrix),
            "cookies_observed": len(cookie_summary),
            "findings": counts,
            "finding_codes": findings.code_counts(),
        },
        "surface_summary": surface_summary,
        "tls": tls_info,
        "http_redirects": http_redirect_results,
        "security_txt": security_txt_report,
        "routes": route_results,
        "csp_inventories": csp_inventories,
        "cors_matrix": cors_matrix,
        "cookies": cookie_summary,
        "robots_matrix": robots_matrix,
        "findings": findings.items,
    }


# ---------------------------------------------------------------------------
# Markdown Renderer & Atomic Writer
# ---------------------------------------------------------------------------


def render_markdown(report: Mapping[str, Any]) -> str:
    stats = report["stats"]
    fc = stats["findings"]
    lines = [
        "# CORS, CSP, Security Headers, Cookie, X-Robots-Tag, TLS & security.txt Audit",
        "",
        f"- **Base URL**: `{report['base_url']}`",
        f"- **Window**: `{report['started_at']}` → `{report['finished_at']}`",
        f"- **Requests**: `{stats['requests']}` (`{stats['wire_bytes']}` B, `{stats['transport_errors']}` transport errors)",
        f"- **Findings**: **`{fc['ERROR']} ERROR`**, **`{fc['WARN']} WARN`**, **`{fc['INFO']} INFO`**",
        "",
        "## Surface Header Matrix",
        "",
        "| Surface | Routes | HSTS | nosniff | Referrer-Policy | CSP | ACAO | Permissions-Policy | X-Robots noindex |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for sf, b in report["surface_summary"].items():
        n = b["routes"]
        lines.append(
            f"| `{sf}` | {n} | {b['hsts_present']}/{n} | {b['nosniff_ok']}/{n} | "
            f"{b['referrer_ok']}/{n} | {b['csp_present']}/{n} | {b['acao_present']}/{n} | "
            f"{b['permissions_policy_present']}/{n} | {b['noindex_present']}/{n} |"
        )

    tls = report.get("tls")
    if tls:
        lines.extend(
            [
                "",
                "## TLS & HTTP Upgrade",
                "",
                f"- **Protocol**: `{tls.get('protocol')}` | **Cipher**: `{(tls.get('cipher') or {}).get('name')}` (`{(tls.get('cipher') or {}).get('bits')}` bits)",
                f"- **Issuer**: `{tls.get('issuer')}` | **SAN match**: `{tls.get('hostname_match')}` ({tls.get('san_count')} DNS SANs)",
                f"- **Not After**: `{tls.get('not_after')}` (`{tls.get('days_remaining')}` days remaining)",
            ]
        )
    for hr in report.get("http_redirects", []):
        lines.append(
            f"- **HTTP upgrade**: `{hr['url']}` -> HTTP `{hr['status']}` `Location={hr['location']}` (`permanent={hr['permanent_https_upgrade']}`, `hsts_over_http={hr['hsts_sent_over_http']}`)"
        )

    st = report.get("security_txt", {})
    if st.get("present"):
        lines.extend(
            [
                "",
                "## RFC 9116 `/.well-known/security.txt`",
                "",
                f"- **Content-Type**: `{st.get('content_type')}`",
                f"- **Expires**: `{st.get('expires_raw')}` (`{st.get('days_until_expiry')}` days remaining)",
                f"- **Contacts**: `{', '.join(st.get('contact', []))}`",
                f"- **Canonical**: `{', '.join(st.get('canonical', []))}`",
            ]
        )

    if report.get("cors_matrix"):
        lines.extend(
            [
                "",
                "## Active CORS Origin-Reflection & Preflight Matrix",
                "",
                "| Route | Surface | `https://evil` | `http://evil` | `localhost` | `null` | `prefix` | `suffix` | `OPTIONS` |",
                "|---|---|---|---|---|---|---|---|---|",
            ]
        )
        for row in report["cors_matrix"]:
            by_p = {p["probe"]: p for p in row["probes"]}
            def fmt(k: str) -> str:
                p = by_p.get(k, {})
                acao = p.get("acao") or "—"
                return f"{p.get('status')} / `{acao}`"
            lines.append(
                f"| `{row['path']}` | `{row['surface']}` | {fmt('evil')} | {fmt('http_evil')} | {fmt('http_localhost')} | "
                f"{fmt('null')} | {fmt('prefix_spoof')} | {fmt('suffix_spoof')} | {fmt('preflight')} |"
            )

    if report.get("csp_inventories"):
        lines.extend(
            [
                "",
                "## HTML Inline CSP-Migration Inventory",
                "",
                "| Route | Inline Exec JS | Exec Bytes | With Nonce | Data Scripts | Inline `<style>` | `style=\"\"` | `on*` Handlers | 3rd-Party JS |",
                "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for inv in report["csp_inventories"]:
            lines.append(
                f"| `{inv['path']}` | {inv['inline_exec_scripts']} | {inv['inline_exec_bytes']} | "
                f"{inv['inline_exec_with_nonce']} | {inv['inline_data_scripts']} | "
                f"{inv['inline_style_tags']} | {inv['inline_style_attrs']} | "
                f"{inv['inline_event_handler_count']} | {len(inv['external_third_party_script_origins'])} |"
            )

    lines.extend(["", "## Finding Codes", ""])
    for code, count in stats["finding_codes"].items():
        lines.append(f"- `{code}`: `{count}`")
    lines.append("")
    return "\n".join(lines)


def write_atomic(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-audit-", dir=parent)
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


# ---------------------------------------------------------------------------
# Offline Unit Tests (--self-test)
# ---------------------------------------------------------------------------


class SecurityAuditSelfTests(unittest.TestCase):
    def test_parse_hsts_variants(self) -> None:
        empty = parse_hsts([])
        self.assertFalse(empty["present"])
        self.assertFalse(empty["valid"])

        short = parse_hsts(["max-age=15552000"])
        self.assertTrue(short["valid"])
        self.assertEqual(short["max_age"], 15_552_000)
        self.assertFalse(short["include_subdomains"])
        self.assertFalse(short["preload"])
        self.assertFalse(short["preload_eligible"])

        full = parse_hsts(["max-age=31536000; includeSubDomains; preload", "max-age=0"])
        self.assertTrue(full["duplicate"])
        self.assertTrue(full["preload_eligible"])

        bad = parse_hsts(["includeSubDomains"])
        self.assertTrue(bad["present"])
        self.assertFalse(bad["valid"])

    def test_parse_and_analyze_csp_frame_ancestors_only(self) -> None:
        policies = parse_csp_policies(["frame-ancestors 'none'"])
        self.assertEqual(len(policies), 1)
        analysis = analyze_csp_policy(policies[0])
        self.assertTrue(analysis["frame_ancestors_only"])
        codes = {i["code"] for i in analysis["issues"]}
        self.assertIn("CSP_FRAME_ANCESTORS_ONLY", codes)

    def test_parse_and_analyze_csp_unsafe_and_nonce_shadow(self) -> None:
        raw = (
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'nonce-abc123' 'unsafe-eval' data: *; "
            "style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; form-action 'self'; "
            "frame-ancestors 'none'; upgrade-insecure-requests; block-all-mixed-content"
        )
        policies = parse_csp_policies([raw])
        analysis = analyze_csp_policy(policies[0])
        self.assertTrue(analysis["has_nonce_script"])
        by_code = {i["code"]: i["severity"] for i in analysis["issues"]}
        self.assertEqual(by_code["CSP_UNSAFE_INLINE_SHADOWED"], "INFO")
        self.assertEqual(by_code["CSP_UNSAFE_EVAL"], "WARN")
        self.assertEqual(by_code["CSP_DATA_SCRIPT"], "WARN")
        self.assertEqual(by_code["CSP_WILDCARD_SOURCE"], "WARN")
        self.assertIn("CSP_DEPRECATED_DIRECTIVE", by_code)

    def test_csp_comma_separated_policies(self) -> None:
        policies = parse_csp_policies(["default-src 'self', frame-ancestors 'none'"])
        self.assertEqual(len(policies), 2)
        self.assertIn("default-src", policies[0])
        self.assertIn("frame-ancestors", policies[1])

    def test_parse_permissions_policy(self) -> None:
        pp = parse_permissions_policy("camera=(), microphone=(self \"https://a.example\"), geolocation=*")
        self.assertTrue(pp["present"])
        self.assertEqual(pp["directives"]["camera"], "()")
        self.assertEqual(pp["wildcard_directives"], ["geolocation"])

    def test_cookie_parsing_redaction_and_flags(self) -> None:
        ck = parse_set_cookie("__Host-session=super-secret-value-123; Path=/; HttpOnly; Secure; SameSite=Lax")
        self.assertEqual(ck["value_redacted"], "<redacted len=22>")
        self.assertNotIn("super-secret-value-123", json.dumps(ck))
        self.assertEqual(evaluate_cookie_findings(ck, is_https=True), [])

        bad = parse_set_cookie("__Host-sid=abc; Domain=.example.com; Path=/admin; SameSite=None")
        codes = {i["code"] for i in evaluate_cookie_findings(bad, is_https=True)}
        self.assertIn("COOKIE_MISSING_SECURE", codes)
        self.assertIn("COOKIE_MISSING_HTTPONLY", codes)
        self.assertIn("COOKIE_SAMESITE_NONE_INSECURE", codes)
        self.assertIn("COOKIE_HOST_PREFIX_VIOLATION", codes)

    def test_cors_evaluation_matrix(self) -> None:
        # Wildcard + credentials => ERROR
        r1 = RawResponse(
            "https://x.example/api",
            "GET",
            200,
            "OK",
            [("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")],
            b"",
            1.0,
        )
        _, iss1 = evaluate_cors_response("evil", "https://evil.example", r1, surface="api_v1")
        self.assertTrue(any(i["code"] == "CORS_CREDENTIALS_WITH_WILDCARD" and i["severity"] == "ERROR" for i in iss1))

        # Prefix spoof reflection without Vary: Origin
        r2 = RawResponse(
            "https://x.example/api",
            "GET",
            200,
            "OK",
            [("Access-Control-Allow-Origin", "https://x.example.evil.example")],
            b"",
            1.0,
        )
        _, iss2 = evaluate_cors_response("prefix_spoof", "https://x.example.evil.example", r2, surface="api_v1")
        codes2 = {i["code"] for i in iss2}
        self.assertIn("CORS_PREFIX_SUFFIX_BYPASS", codes2)
        self.assertIn("CORS_MISSING_VARY_ORIGIN", codes2)

        # Public discovery missing ACAO
        r3 = RawResponse("https://x.example/.well-known/mcp.json", "GET", 200, "OK", [], b"", 1.0)
        _, iss3 = evaluate_cors_response(
            "evil", "https://evil.example", r3, public_cors_expected=True, surface="well_known"
        )
        self.assertTrue(any(i["code"] == "CORS_MISSING_ON_PUBLIC_DISCOVERY" for i in iss3))

        # Null origin with credentials => ERROR
        r4 = RawResponse(
            "https://x.example/api",
            "GET",
            200,
            "OK",
            [("Access-Control-Allow-Origin", "null"), ("Access-Control-Allow-Credentials", "true"), ("Vary", "Origin")],
            b"",
            1.0,
        )
        _, iss4 = evaluate_cors_response("null", "null", r4, surface="api_v1")
        self.assertTrue(any(i["code"] == "CORS_ALLOWS_NULL_ORIGIN" and i["severity"] == "ERROR" for i in iss4))

    def test_cors_open_https_vs_regex_bypass(self) -> None:
        # Uncredentialed MCP open HTTPS reflection (baseline evil reflected, Vary: Origin)
        r_evil = RawResponse(
            "https://x.example/api/mcp",
            "GET",
            405,
            "Method Not Allowed",
            [("Access-Control-Allow-Origin", "https://evil.example"), ("Vary", "Origin")],
            b"",
            1.0,
        )
        _, iss_evil = evaluate_cors_response("evil", "https://evil.example", r_evil, surface="mcp", https_evil_reflected=True)
        self.assertTrue(any(i["code"] == "CORS_OPEN_HTTPS_REFLECTION" and i["severity"] == "INFO" for i in iss_evil))

        r_prefix_open = RawResponse(
            "https://x.example/api/mcp",
            "GET",
            405,
            "Method Not Allowed",
            [("Access-Control-Allow-Origin", "https://x.example.evil.example"), ("Vary", "Origin")],
            b"",
            1.0,
        )
        _, iss_open = evaluate_cors_response(
            "prefix_spoof", "https://x.example.evil.example", r_prefix_open, surface="mcp", https_evil_reflected=True
        )
        self.assertEqual(iss_open, [])

        # Plain http://evil.example accepted => WARN
        r_http = RawResponse(
            "https://x.example/api/mcp",
            "GET",
            405,
            "Method Not Allowed",
            [("Access-Control-Allow-Origin", "http://evil.example"), ("Vary", "Origin")],
            b"",
            1.0,
        )
        _, iss_http = evaluate_cors_response("http_evil", "http://evil.example", r_http, surface="mcp", https_evil_reflected=True)
        self.assertTrue(any(i["code"] == "CORS_HTTP_ORIGIN_ACCEPTED" and i["severity"] == "WARN" for i in iss_http))

    def test_robots_directives_and_scoped(self) -> None:
        r = parse_robots_directives(["noindex, nofollow, googlebot: noarchive, max-snippet:160"])
        self.assertTrue(r["noindex"])
        self.assertTrue(r["nofollow"])
        self.assertEqual(r["scoped"]["googlebot"], ["noarchive"])
        self.assertIn("max-snippet:160", r["global"])

    def test_security_txt_parser(self) -> None:
        now = dt.datetime(2026, 12, 27, 0, 0, tzinfo=dt.timezone.utc)
        txt = (
            "# Security contact\n"
            "Contact: https://finhot.example/feedback\n"
            "Expires: 2027-06-01T00:00:00Z\n"
            "Canonical: https://finhot.example/.well-known/security.txt\n"
            "Preferred-Languages: en, zh\n"
        )
        st = parse_security_txt(txt, now_utc=now)
        self.assertTrue(st["has_contact"])
        self.assertTrue(st["has_expires"])
        self.assertAlmostEqual(st["days_until_expiry"], 156.0, places=1)
        self.assertEqual(st["malformed_lines"], [])

    def test_san_hostname_matching(self) -> None:
        cert = {"subjectAltName": (("DNS", "finhot.example"), ("DNS", "*.finhot.example"))}
        self.assertTrue(match_san_hostname("finhot.example", cert))
        self.assertTrue(match_san_hostname("api.finhot.example", cert))
        self.assertFalse(match_san_hostname("a.b.finhot.example", cert))
        self.assertFalse(match_san_hostname("evil-finhot.example", cert))

    def test_html_security_inspector(self) -> None:
        doc = """<!doctype html><html><head>
        <meta name="robots" content="index, follow">
        <style>body{margin:0}</style>
        <script type="application/ld+json">{"@type":"WebSite"}</script>
        <script src="/assets/app.js"></script>
        <script src="https://cdn.third.example/beacon.js"></script>
        </head><body>
        <div style="color:red" onclick="alert(1)">Hi</div>
        <script nonce="xyz">window.a=1;</script>
        <img src="http://insecure.example/a.png">
        </body></html>"""
        insp = HTMLSecurityInspector("https://finhot.example/")
        insp.feed(doc)
        insp.close()
        s = insp.summary()
        self.assertEqual(s["meta_robots"], ["index, follow"])
        self.assertEqual(s["inline_exec_scripts"], 1)
        self.assertEqual(s["inline_exec_with_nonce"], 1)
        self.assertEqual(s["inline_data_scripts"], 1)
        self.assertEqual(s["external_same_origin_scripts"], 1)
        self.assertEqual(s["external_third_party_script_origins"], ["https://cdn.third.example"])
        self.assertEqual(s["inline_style_tags"], 1)
        self.assertEqual(s["inline_style_attrs"], 1)
        self.assertEqual(s["inline_event_handler_count"], 1)
        self.assertEqual(s["http_subresources"], ["http://insecure.example/a.png"])


def run_self_test() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SecurityAuditSelfTests)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Zero-dependency CORS, CSP, security headers, cookie, X-Robots-Tag, TLS & security.txt auditor."
    )
    p.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"Target base URL (default: {DEFAULT_BASE_URL})")
    p.add_argument("--delay", type=float, default=DEFAULT_DELAY, help=f"Polite delay between requests in seconds (default: {DEFAULT_DELAY})")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Per-request timeout in seconds (default: {DEFAULT_TIMEOUT})")
    p.add_argument("--json", dest="json_path", default=None, help="Write JSON report to file path or '-' for stdout")
    p.add_argument("--md", dest="md_path", default=None, help="Write Markdown summary report to file path")
    p.add_argument("--fail-on", choices=("error", "warn", "none"), default="error", help="Exit 1 when findings reach this severity")
    p.add_argument("--skip-tls", action="store_true", help="Skip direct TLS handshake inspection")
    p.add_argument("--skip-http-redirect", action="store_true", help="Skip plain HTTP->HTTPS redirect probe")
    p.add_argument("--skip-cors-matrix", action="store_true", help="Skip active adversarial Origin & OPTIONS CORS probes")
    p.add_argument("--skip-security-txt-links", action="store_true", help="Skip reachability GETs on security.txt links")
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
        skip_tls=args.skip_tls,
        skip_http_redirect=args.skip_http_redirect,
        skip_cors_matrix=args.skip_cors_matrix,
        skip_security_txt_links=args.skip_security_txt_links,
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

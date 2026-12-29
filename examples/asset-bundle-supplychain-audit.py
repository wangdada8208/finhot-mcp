#!/usr/bin/env python3
"""Zero-dependency client-side JS/CSS bundle, source map, secret-leak,
DOM-XSS sink, CSS/font hygiene & third-party supply-chain privacy auditor.

Uses only the Python 3.8+ standard library. Performs a strictly read-only,
bounded, seven-layer audit of the shipped frontend asset graph:

  1. Asset graph discovery, bundler fingerprinting & payload deduplication:
     Collects <script src>, <link rel="modulepreload|preload|stylesheet|icon|
     apple-touch-icon|manifest">, ES module static/dynamic imports, React Router
     manifest chunks, and CSS url(...) references across bilingual SSR HTML
     routes. Distinguishes content-hashed immutable bundles from mutable URLs,
     identifies bundler signatures, and detects duplicate payloads by SHA-256.
  2. HTTP delivery, compression, caching & MIME hygiene:
     Fetches discovered JS/CSS/font/manifest assets with stdlib http.client,
     verifies Content-Type MIME types, charset=utf-8 on text assets, nosniff,
     Cache-Control immutable/max-age on hashed files, ETag, Vary, and CORS/CORP
     headers, and probes identity/gzip/br wire savings on top-heavy bundles.
  3. Source map exposure & debug artifact hygiene:
     Scans shipped JS/CSS for sourceMappingURL comments and SourceMap headers,
     and performs HEAD-then-bounded-GET .map probes (validating real JSON v3
     source maps rather than SPA HTML fallbacks). Detects sourcesContent,
     leaked local filesystem paths, debugger statements, and console.* volume.
  4. Secret, internal-URL & debug-env leakage scan (redacted by design):
     Scans JS/CSS/manifest text for high-signal credential patterns (AWS, GitHub,
     Stripe, Slack, Google, OpenAI/Anthropic, JWT, PEM private keys, Bearer
     tokens), process.env leftovers, RFC 1918/localhost/staging URLs, and email
     addresses. Matched secret values are NEVER printed—only rule ID, redacted
     fingerprint (SHA-256 prefix), byte offset, and match length.
  5. Client-side DOM-XSS & security sink inventory:
     Separates framework vendor bundles from first-party app chunks and counts
     dangerouslySetInnerHTML, innerHTML/outerHTML, insertAdjacentHTML,
     document.write, eval/new Function, string setTimeout/setInterval,
     postMessage (+ listener origin checks), window.open, javascript: URIs,
     location assignments, localStorage/sessionStorage/document.cookie, and
     sendBeacon usage.
  6. CSS architecture, web fonts, dark mode & accessibility media queries:
     Parses shipped CSS (pure stdlib) for minification, rule count, !important
     density, CSS custom properties (--*), @layer, @font-face font-display
     policies, external font hosts, @media breakpoints, prefers-reduced-motion,
     prefers-color-scheme, forced-colors, :focus-visible, and vendor prefixes.
  7. Third-party supply-chain, SRI, privacy & Pareto asset budgets:
     Inventories external origins across HTML/CSS/JS (filtering benign spec
     namespaces like w3.org/schema.org), checks third-party <script> tags for
     SRI integrity, crossorigin, referrerpolicy, async/defer, and mutable vs
     versioned URLs; audits Service Worker/cookie/storage/beacon privacy posture;
     and reports per-route cold asset budgets plus a top-10 Pareto chunk table.

All network requests are read-only (GET/HEAD). No cookies, credentials, or
state-changing operations are performed.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
import gzip
import hashlib
from html.parser import HTMLParser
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
import zlib
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

DEFAULT_BASE_URL = "https://finhot.wangdada8208.xyz"
DEFAULT_DELAY = 0.12
DEFAULT_TIMEOUT = 15.0
DEFAULT_MAX_ASSETS = 60
MAX_BODY_BYTES = 4 * 1024 * 1024
USER_AGENT = (
    "finhot-asset-bundle-supplychain-audit/1.0 "
    "(+https://github.com/wangdada8208/finhot-mcp)"
)

SEVERITY_RANK = {"ERROR": 3, "WARN": 2, "INFO": 1}

DEFAULT_HTML_ROUTES: Tuple[str, ...] = (
    "/en",
    "/zh",
    "/en/hot",
    "/en/daily",
    "/en/weekly",
    "/en/monthly",
    "/en/topics",
    "/en/agent",
    "/en/feedback",
)

HASHED_FILENAME_RE = re.compile(
    r"(?:[-_.][A-Za-z0-9_-]{6,16})\.(?:m?js|css|woff2?|ttf|otf|svg|png|webp|jpg|jpeg|ico)(?:\?|$)"
)
JS_EXT_RE = re.compile(r"\.(?:m?js)(?:\?|$)", re.I)
CSS_EXT_RE = re.compile(r"\.css(?:\?|$)", re.I)
FONT_EXT_RE = re.compile(r"\.(?:woff2?|ttf|otf|eot)(?:\?|$)", re.I)
MAP_EXT_RE = re.compile(r"\.map(?:\?|$)", re.I)

STATIC_IMPORT_RE = re.compile(
    r"""(?:import|export)\s+(?:[^"'`]+?\s+from\s+)?["'](\.{0,2}/[^"'\s)]+\.m?js(?:\?[^"'\s)]*)?)["']"""
)
DYNAMIC_IMPORT_RE = re.compile(
    r"""import\(\s*["'](\.{0,2}/[^"'\s)]+\.m?js(?:\?[^"'\s)]*)?)["']\s*\)"""
)
MANIFEST_ASSET_RE = re.compile(
    r"""["'](/assets/[A-Za-z0-9._-]+\.(?:m?js|css|woff2?|svg|png|webp))["']"""
)
CSS_URL_RE = re.compile(r"""url\(\s*["']?([^"')]+?)["']?\s*\)""", re.I)
CSS_IMPORT_RE = re.compile(r"""@import\s+(?:url\(\s*)?["']([^"']+)["']""", re.I)

SOURCEMAP_COMMENT_JS_RE = re.compile(r"""//#\s*sourceMappingURL=([^\s*]+)""")
SOURCEMAP_COMMENT_CSS_RE = re.compile(r"""/\*#\s*sourceMappingURL=([^\s*]+)\s*\*/""")
DEBUGGER_RE = re.compile(r"""(?:^|[;{}\s])debugger\s*(?:;|$)""")
CONSOLE_RE = re.compile(r"""\bconsole\.(log|debug|trace|info|warn|error)\s*\(""")

# High-signal secret patterns; values are strictly redacted before output.
SECRET_PATTERNS: Tuple[Tuple[str, str, re.Pattern[str]], ...] = (
    ("aws_access_key", "ERROR", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_pat", "ERROR", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")),
    ("github_fine_pat", "ERROR", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    ("stripe_live_secret", "ERROR", re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b")),
    ("stripe_live_publishable", "WARN", re.compile(r"\bpk_live_[A-Za-z0-9]{20,}\b")),
    ("slack_token", "ERROR", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("google_api_key", "WARN", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("openai_or_anthropic_key", "ERROR", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}\b")),
    ("pem_private_key", "ERROR", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    (
        "jwt_literal",
        "WARN",
        re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\b"),
    ),
    (
        "bearer_literal",
        "ERROR",
        re.compile(r"""Bearer\s+[A-Za-z0-9._~+/-]{24,}"""),
    ),
)

LOCAL_PATH_RE = re.compile(
    r"""(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|/var/www/[A-Za-z0-9._-]+/|/data/[A-Za-z0-9._-]+/|[A-Z]:\\\\Users\\\\[A-Za-z0-9._-]+\\\\)"""
)
INTERNAL_URL_RE = re.compile(
    r"""https?://(?:localhost(?::\d+)?|127\.0\.0\.1(?::\d+)?|0\.0\.0\.0(?::\d+)?|10\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?|192\.168\.\d{1,3}\.\d{1,3}(?::\d+)?|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}(?::\d+)?|[a-z0-9.-]*\b(?:staging|internal|dev|local)\b[a-z0-9.-]*\.[a-z]{2,})""",
    re.I,
)
PROCESS_ENV_RE = re.compile(r"""\bprocess\.env(?:\.[A-Z0-9_]+|\[["'][A-Z0-9_]+["']\])""")
EMAIL_RE = re.compile(r"""\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b""")
EXTERNAL_URL_RE = re.compile(r"""https?://([A-Za-z0-9.-]+)(?::\d+)?(/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?""")

# Well-known benign specification/framework/documentation namespaces ignored in 3p origin alerts.
BENIGN_DOC_HOSTS: Set[str] = {
    "www.w3.org",
    "w3.org",
    "schema.org",
    "reactjs.org",
    "react.dev",
    "developer.mozilla.org",
    "tools.ietf.org",
    "datatracker.ietf.org",
    "www.rfc-editor.org",
    "xmlns.com",
    "purl.org",
    "ogp.me",
    "example.com",
    "example.org",
    "example.invalid",
    "github.com",
    "www.github.com",
    "registry.modelcontextprotocol.io",
    "modelcontextprotocol.io",
    "reactrouter.com",
    "vite.dev",
    "vitejs.dev",
    "rolldown.rs",
    "radix-ui.com",
    "www.radix-ui.com",
    "fb.me",
    "goo.gl",
    "bit.ly",
    "t.co",
    "eslint.org",
    "tc39.es",
    "html.spec.whatwg.org",
    "url.spec.whatwg.org",
    "dom.spec.whatwg.org",
    "www.unicode.org",
    "en.wikipedia.org",
}

# Benign documentation/error hosts that frameworks link inside production bundles.
BENIGN_LOCALHOST_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"http://localhost(?:/|$|\s|[\"'])", re.I),
    re.compile(r"https?://localhost(?::\d+)?/example", re.I),
)

IGNORED_EMAIL_DOMAINS: Set[str] = {
    "example.com",
    "example.org",
    "example.net",
    "sentry.io",
    "domain.com",
}

# Security & privacy sinks tracked inside shipped JavaScript.
JS_SINK_PATTERNS: Tuple[Tuple[str, str, re.Pattern[str]], ...] = (
    ("dangerouslySetInnerHTML", "app_high", re.compile(r"\bdangerouslySetInnerHTML\b")),
    ("innerHTML", "app_high", re.compile(r"\.innerHTML\s*=")),
    ("outerHTML", "app_high", re.compile(r"\.outerHTML\s*=")),
    ("insertAdjacentHTML", "app_high", re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("document_write", "app_high", re.compile(r"\bdocument\.(?:write|writeln)\s*\(")),
    ("eval_call", "app_high", re.compile(r"(?<![A-Za-z0-9_.$])eval\s*\(")),
    ("new_function", "app_high", re.compile(r"\bnew\s+Function\s*\(")),
    ("string_setTimeout", "app_high", re.compile(r"""\bset(?:Timeout|Interval)\s*\(\s*["'`]""")),
    ("javascript_uri", "app_high", re.compile(r"""["'`]javascript:""")),
    ("postMessage_send", "info", re.compile(r"\.postMessage\s*\(")),
    ("message_listener", "info", re.compile(r"""addEventListener\s*\(\s*["']message["']""")),
    ("window_open", "info", re.compile(r"\bwindow\.open\s*\(")),
    ("location_assign", "info", re.compile(r"\blocation\.(?:href\s*=|assign\s*\(|replace\s*\()")),
    ("document_cookie", "privacy", re.compile(r"\bdocument\.cookie\b")),
    ("localStorage", "privacy", re.compile(r"\blocalStorage\b")),
    ("sessionStorage", "privacy", re.compile(r"\bsessionStorage\b")),
    ("indexedDB", "privacy", re.compile(r"\bindexedDB\b")),
    ("serviceWorker", "privacy", re.compile(r"\bserviceWorker\b")),
    ("sendBeacon", "privacy", re.compile(r"\bsendBeacon\s*\(")),
)

TRACKING_DOMAINS_HINT: Tuple[str, ...] = (
    "google-analytics.com",
    "googletagmanager.com",
    "doubleclick.net",
    "facebook.net",
    "connect.facebook.net",
    "analytics.tiktok.com",
    "hotjar.com",
    "mixpanel.com",
    "segment.io",
    "segment.com",
    "amplitude.com",
    "intercom.io",
    "clarity.ms",
    "hm.baidu.com",
    "cnzz.com",
    "cloudflareinsights.com",
)

FONT_HOST_HINTS: Tuple[str, ...] = (
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "use.typekit.net",
    "fonts.bunny.net",
    "cdn.jsdelivr.net",
)

VENDOR_CHUNK_HINTS: Tuple[str, ...] = (
    "framework-",
    "rolldown-runtime-",
    "vendor-",
    "react-",
    "react-dom-",
    "react-router-",
    "runtime-",
    "polyfills-",
    "chunks/framework",
)


@dataclass
class Finding:
    layer: int
    severity: str
    code: str
    target: str
    message: str
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FetchResult:
    url: str
    method: str
    status: int
    headers: List[Tuple[str, str]]
    body: bytes
    decoded_body: bytes
    wire_bytes: int
    decoded_bytes: int
    encoding: str
    elapsed_ms: float
    error: Optional[str] = None

    def header(self, name: str, default: str = "") -> str:
        nl = name.lower()
        for k, v in self.headers:
            if k.lower() == nl:
                return v
        return default

    def headers_all(self, name: str) -> List[str]:
        nl = name.lower()
        return [v for k, v in self.headers if k.lower() == nl]


class HtmlAssetParser(HTMLParser):
    """Extract scripts, links, inline styles, img origins, and meta icons."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: List[Dict[str, str]] = []
        self.links: List[Dict[str, str]] = []
        self.images: List[str] = []
        self.inline_style_bytes = 0
        self.inline_script_bytes = 0
        self.inline_script_count = 0
        self._in_style = False
        self._in_script = False
        self._cur_script_attrs: Dict[str, str] = {}
        self._cur_buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tl = tag.lower()
        ad = {k.lower(): (v if v is not None else "") for k, v in attrs}
        if tl == "script":
            self._in_script = True
            self._cur_script_attrs = ad
            self._cur_buf = []
        elif tl == "style":
            self._in_style = True
            self._cur_buf = []
        elif tl == "link":
            if ad.get("href"):
                self.links.append(ad)
        elif tl == "img":
            src = (ad.get("src") or "").strip()
            if src:
                self.images.append(src)

    def handle_endtag(self, tag: str) -> None:
        tl = tag.lower()
        if tl == "script" and self._in_script:
            body = "".join(self._cur_buf)
            ad = self._cur_script_attrs
            if ad.get("src"):
                self.scripts.append(ad)
            elif body.strip():
                t = (ad.get("type") or "").lower().strip()
                if t not in ("application/ld+json", "application/json"):
                    self.inline_script_count += 1
                    self.inline_script_bytes += len(body.encode("utf-8"))
            self._in_script = False
            self._cur_buf = []
        elif tl == "style" and self._in_style:
            body = "".join(self._cur_buf)
            self.inline_style_bytes += len(body.encode("utf-8"))
            self._in_style = False
            self._cur_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_script or self._in_style:
            self._cur_buf.append(data)


def sha256_prefix(data: bytes, length: int = 12) -> str:
    return hashlib.sha256(data).hexdigest()[:length]


def redact_match(raw: str) -> Dict[str, Any]:
    """Never emit raw secret text; return length and short SHA-256 fingerprint."""
    b = raw.encode("utf-8", errors="replace")
    return {"sha256_12": sha256_prefix(b, 12), "length": len(raw)}


def is_vendor_chunk(url: str) -> bool:
    path = urllib.parse.urlsplit(url).path.lower()
    return any(h in path for h in VENDOR_CHUNK_HINTS)


def is_hashed_asset(url: str) -> bool:
    return bool(HASHED_FILENAME_RE.search(url))


def classify_asset_kind(url: str, rel: str = "", content_type: str = "") -> str:
    path = urllib.parse.urlsplit(url).path.lower()
    ct = content_type.split(";", 1)[0].strip().lower()
    if MAP_EXT_RE.search(path):
        return "sourcemap"
    if JS_EXT_RE.search(path) or ct in ("text/javascript", "application/javascript", "application/x-javascript"):
        return "js"
    if CSS_EXT_RE.search(path) or ct == "text/css" or rel == "stylesheet":
        return "css"
    if FONT_EXT_RE.search(path) or ct.startswith("font/"):
        return "font"
    if path.endswith(".webmanifest") or rel == "manifest" or ct == "application/manifest+json":
        return "manifest"
    if any(path.endswith(e) for e in (".ico", ".png", ".svg", ".webp", ".jpg", ".jpeg")) or rel in ("icon", "apple-touch-icon"):
        return "icon"
    return "other"


def parse_charset(content_type: str) -> str:
    m = re.search(r"charset\s*=\s*[\"']?([^;\"'\s]+)", content_type, re.I)
    return m.group(1).strip().lower() if m else ""


def parse_cache_control(value: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {"directives": [], "immutable": False, "max_age": None, "s_maxage": None, "no_store": False, "no_cache": False, "public": False, "private": False}
    if not value:
        return out
    for part in value.split(","):
        p = part.strip()
        if not p:
            continue
        if "=" in p:
            k, v = p.split("=", 1)
            kl = k.strip().lower()
            vl = v.strip().strip('"')
            out["directives"].append(f"{kl}={vl}")
            if kl == "max-age" and vl.isdigit():
                out["max_age"] = int(vl)
            elif kl == "s-maxage" and vl.isdigit():
                out["s_maxage"] = int(vl)
        else:
            kl = p.lower()
            out["directives"].append(kl)
            if kl in ("immutable", "public", "private"):
                out[kl] = True
            elif kl == "no-store":
                out["no_store"] = True
            elif kl == "no-cache":
                out["no_cache"] = True
    return out


def parse_vary(headers_list: Sequence[str]) -> Set[str]:
    tokens: Set[str] = set()
    for val in headers_list:
        for tok in val.split(","):
            t = tok.strip().lower()
            if t:
                tokens.add(t)
    return tokens


def decompress_body(body: bytes, encoding: str) -> bytes:
    enc = encoding.strip().lower()
    if not body or not enc or enc == "identity":
        return body
    if enc == "gzip":
        return gzip.decompress(body)
    if enc == "deflate":
        try:
            return zlib.decompress(body)
        except zlib.error:
            return zlib.decompress(body, -zlib.MAX_WBITS)
    # Note: brotli ('br') is intentionally left raw (stdlib has no brotli decoder).
    return body


def detect_bundler_signatures(assets: Dict[str, str]) -> List[str]:
    sigs: Set[str] = set()
    for url, text in assets.items():
        low = url.lower()
        if "rolldown-runtime" in low:
            sigs.add("rolldown")
        if "manifest-" in low and ("modulepreload" in text or "imports" in text):
            sigs.add("react-router-manifest")
        if "__reactRouterContext" in text or "__reactRouterManifest" in text:
            sigs.add("react-router-v7")
        if "__NEXT_DATA__" in text or "/_next/static/" in low:
            sigs.add("nextjs")
        if "__vite__mapDeps" in text or "vite/preload-helper" in text:
            sigs.add("vite")
        if "__webpack_require__" in text:
            sigs.add("webpack")
        if "tailwindcss" in text.lower() or "--tw-" in text:
            sigs.add("tailwindcss")
    return sorted(sigs)


def extract_css_metrics(css_text: str) -> Dict[str, Any]:
    """Pure-stdlib CSS architecture, font, token, and accessibility media scanner."""
    raw_len = len(css_text.encode("utf-8"))
    lines = css_text.splitlines()
    longest_line = max((len(ln) for ln in lines), default=0)
    is_minified = raw_len > 500 and (len(lines) <= 5 or longest_line >= max(400, raw_len // max(1, len(lines))))

    # Strip block comments for cleaner metric counting.
    cleaned = re.sub(r"/\*.*?\*/", "", css_text, flags=re.S)
    rule_blocks = cleaned.count("{")
    important_count = len(re.findall(r"!important\b", cleaned, re.I))
    custom_props_defined = sorted(set(re.findall(r"(?:^|[;{,\s])(--[A-Za-z0-9_-]+)\s*:", cleaned)))
    has_layer = bool(re.search(r"@layer\b", cleaned))
    has_prefers_reduced_motion = bool(re.search(r"prefers-reduced-motion", cleaned, re.I))
    has_prefers_color_scheme = bool(re.search(r"prefers-color-scheme", cleaned, re.I))
    has_forced_colors = bool(re.search(r"forced-colors", cleaned, re.I))
    has_focus_visible = bool(re.search(r":focus-visible\b", cleaned))
    has_dark_selector = bool(re.search(r"""(?:html\.dark|\.dark\b|data-theme\s*=\s*["']?dark)""", cleaned, re.I))

    media_queries = re.findall(r"@media\s*([^{]+)\{", cleaned, re.I)
    breakpoints = sorted(
        set(
            re.findall(
                r"(?:(?:min|max)-width\s*:|width\s*(?:>=|<=|>|<))\s*([0-9.]+(?:px|rem|em))",
                " ".join(media_queries),
                re.I,
            )
        )
    )

    vendor_prefixes = Counter(re.findall(r"(?:^|[;{\s])(-(?:webkit|moz|ms|o)-[a-z-]+)\s*:", cleaned, re.I))
    vendor_prefix_total = sum(vendor_prefixes.values())

    font_faces: List[Dict[str, str]] = []
    for m in re.finditer(r"@font-face\s*\{([^}]*)\}", cleaned, re.I | re.S):
        block = m.group(1)
        fam = re.search(r"""font-family\s*:\s*["']?([^;"']+)""", block, re.I)
        disp = re.search(r"""font-display\s*:\s*([a-z-]+)""", block, re.I)
        src_urls = CSS_URL_RE.findall(block)
        font_faces.append(
            {
                "family": fam.group(1).strip() if fam else "",
                "font_display": disp.group(1).strip().lower() if disp else "",
                "src_count": str(len(src_urls)),
            }
        )

    urls = [u.strip() for u in CSS_URL_RE.findall(cleaned)]
    imports = [u.strip() for u in CSS_IMPORT_RE.findall(cleaned)]
    data_uri_count = sum(1 for u in urls if u.lower().startswith("data:"))
    data_uri_bytes = sum(len(u.encode("utf-8")) for u in urls if u.lower().startswith("data:"))
    external_urls = [u for u in (urls + imports) if u.lower().startswith(("http://", "https://", "//"))]

    return {
        "bytes": raw_len,
        "lines": len(lines),
        "longest_line": longest_line,
        "is_minified": is_minified,
        "rule_blocks": rule_blocks,
        "important_count": important_count,
        "important_per_100_rules": round((important_count / rule_blocks) * 100, 2) if rule_blocks else 0.0,
        "custom_props_count": len(custom_props_defined),
        "has_tailwind_vars": any(p.startswith("--tw-") for p in custom_props_defined),
        "has_layer": has_layer,
        "has_prefers_reduced_motion": has_prefers_reduced_motion,
        "has_prefers_color_scheme": has_prefers_color_scheme,
        "has_forced_colors": has_forced_colors,
        "has_focus_visible": has_focus_visible,
        "has_dark_selector": has_dark_selector,
        "media_query_count": len(media_queries),
        "breakpoints": breakpoints[:20],
        "vendor_prefix_count": vendor_prefix_total,
        "font_faces": font_faces,
        "url_count": len(urls),
        "import_count": len(imports),
        "data_uri_count": data_uri_count,
        "data_uri_bytes": data_uri_bytes,
        "external_urls": external_urls,
        "relative_urls": [u for u in (urls + imports) if not u.lower().startswith(("data:", "http://", "https://", "//", "#"))],
    }


def scan_secrets_and_leaks(text: str, target_host: str) -> Dict[str, Any]:
    """Scan text for high-signal secret patterns & internal leaks without echoing secret values."""
    secrets: List[Dict[str, Any]] = []
    for rule_id, severity, pat in SECRET_PATTERNS:
        hits = list(pat.finditer(text))
        if hits:
            samples = [
                {"offset": h.start(), **redact_match(h.group(0))}
                for h in hits[:3]
            ]
            secrets.append(
                {
                    "rule": rule_id,
                    "severity": severity,
                    "count": len(hits),
                    "samples": samples,
                }
            )

    local_paths = [
        {"offset": m.start(), "length": len(m.group(0)), "sha256_12": sha256_prefix(m.group(0).encode())}
        for m in list(LOCAL_PATH_RE.finditer(text))[:5]
    ]
    internal_urls: List[str] = []
    for m in INTERNAL_URL_RE.finditer(text):
        u = m.group(0)
        if any(bp.search(u) for bp in BENIGN_LOCALHOST_PATTERNS):
            continue
        # Ignore target host itself even if a label happens to contain "dev" etc.
        if target_host and urllib.parse.urlsplit(u).hostname == target_host:
            continue
        internal_urls.append(u)
    internal_urls = sorted(set(internal_urls))[:10]

    process_env_hits = sorted(set(PROCESS_ENV_RE.findall(text)))[:10]
    emails = sorted(
        {
            e.lower()
            for e in EMAIL_RE.findall(text)
            if e.split("@", 1)[1].lower() not in IGNORED_EMAIL_DOMAINS
            and not e.lower().endswith((".png", ".jpg", ".svg", ".webp", ".js", ".css"))
        }
    )[:10]

    return {
        "secrets": secrets,
        "local_paths_count": len(LOCAL_PATH_RE.findall(text)),
        "local_path_samples": local_paths,
        "internal_urls": internal_urls,
        "process_env_hits": process_env_hits,
        "emails": emails,
    }


def scan_js_sinks(text: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for name, _cat, pat in JS_SINK_PATTERNS:
        c = len(pat.findall(text))
        if c:
            counts[name] = c
    return counts


def scan_debug_artifacts(text: str) -> Dict[str, Any]:
    sm_js = SOURCEMAP_COMMENT_JS_RE.findall(text)
    sm_css = SOURCEMAP_COMMENT_CSS_RE.findall(text)
    console_hits = Counter(CONSOLE_RE.findall(text))
    debugger_hits = len(DEBUGGER_RE.findall(text))
    return {
        "sourcemap_refs": sorted(set(sm_js + sm_css)),
        "console_counts": dict(console_hits),
        "console_total": sum(console_hits.values()),
        "debugger_count": debugger_hits,
    }


def extract_external_origins(text: str, own_host: str) -> Set[str]:
    origins: Set[str] = set()
    for m in EXTERNAL_URL_RE.finditer(text):
        host = m.group(1).lower().rstrip(".")
        if not host or "." not in host:
            continue
        if host == own_host.lower() or host in BENIGN_DOC_HOSTS:
            continue
        if host.endswith(".local") or host in ("localhost", "127.0.0.1"):
            continue
        # Filter minified template fragments like "a.b" where TLD is 1 char or contains digits.
        tld = host.rsplit(".", 1)[-1]
        if len(tld) < 2 or not tld.isalpha():
            continue
        origins.add(host)
    return origins


def is_valid_sourcemap_json(raw: bytes, content_type: str) -> Tuple[bool, Dict[str, Any]]:
    """Return True only for genuine JSON Source Map v3 payloads, not SPA HTML fallbacks."""
    ct = content_type.split(";", 1)[0].strip().lower()
    if "html" in ct:
        return False, {"reason": "html_fallback"}
    stripped = raw.lstrip()
    if not stripped.startswith(b"{"):
        return False, {"reason": "not_json"}
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False, {"reason": "invalid_json"}
    if not isinstance(obj, dict):
        return False, {"reason": "not_object"}
    if obj.get("version") == 3 and isinstance(obj.get("sources"), list):
        sources = obj.get("sources", [])
        has_content = isinstance(obj.get("sourcesContent"), list) and len(obj.get("sourcesContent", [])) > 0
        return True, {
            "version": 3,
            "sources_count": len(sources),
            "has_sources_content": has_content,
            "has_local_source_paths": any(bool(LOCAL_PATH_RE.search(str(s))) for s in sources[:50]),
        }
    return False, {"reason": "missing_v3_sources"}


class StdlibHttpClient:
    """Strictly read-only HTTP/HTTPS client using stdlib http.client (preserves multi-headers)."""

    def __init__(self, timeout: float = DEFAULT_TIMEOUT, delay: float = DEFAULT_DELAY) -> None:
        self.timeout = timeout
        self.delay = delay
        self._last_ts = 0.0
        self.request_count = 0
        self.total_wire_bytes = 0
        self.total_decoded_bytes = 0
        self.transport_errors = 0
        self.ssl_ctx = ssl.create_default_context()

    def _throttle(self) -> None:
        if self.delay > 0 and self._last_ts > 0:
            wait = self.delay - (time.monotonic() - self._last_ts)
            if wait > 0:
                time.sleep(wait)
        self._last_ts = time.monotonic()

    def request(
        self,
        url: str,
        method: str = "GET",
        accept_encoding: str = "gzip",
        accept: str = "*/*",
        max_bytes: int = MAX_BODY_BYTES,
    ) -> FetchResult:
        self._throttle()
        self.request_count += 1
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": accept,
            "Accept-Encoding": accept_encoding,
            "Connection": "close",
        }
        t0 = time.monotonic()
        conn: Optional[http.client.HTTPConnection] = None
        try:
            if scheme == "https":
                conn = http.client.HTTPSConnection(host, port, timeout=self.timeout, context=self.ssl_ctx)
            elif scheme == "http":
                conn = http.client.HTTPConnection(host, port, timeout=self.timeout)
            else:
                raise ValueError(f"Unsupported scheme: {scheme}")
            conn.request(method, path, headers=headers)
            resp = conn.getresponse()
            hdrs = list(resp.getheaders())
            body = b"" if method == "HEAD" else resp.read(max_bytes)
            enc = ""
            for k, v in hdrs:
                if k.lower() == "content-encoding":
                    enc = v.strip().lower()
                    break
            decoded = body
            if method != "HEAD" and enc in ("gzip", "deflate"):
                try:
                    decoded = decompress_body(body, enc)
                except Exception:
                    decoded = body
            elapsed = (time.monotonic() - t0) * 1000.0
            self.total_wire_bytes += len(body)
            self.total_decoded_bytes += len(decoded)
            return FetchResult(
                url=url,
                method=method,
                status=resp.status,
                headers=hdrs,
                body=body,
                decoded_body=decoded,
                wire_bytes=len(body),
                decoded_bytes=len(decoded),
                encoding=enc or "identity",
                elapsed_ms=round(elapsed, 2),
            )
        except Exception as exc:
            self.transport_errors += 1
            elapsed = (time.monotonic() - t0) * 1000.0
            return FetchResult(
                url=url,
                method=method,
                status=0,
                headers=[],
                body=b"",
                decoded_body=b"",
                wire_bytes=0,
                decoded_bytes=0,
                encoding="identity",
                elapsed_ms=round(elapsed, 2),
                error=f"{type(exc).__name__}: {exc}",
            )
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass


def normalize_asset_url(base_url: str, raw_ref: str) -> Optional[str]:
    ref = (raw_ref or "").strip()
    if not ref or ref.startswith(("data:", "blob:", "mailto:", "tel:", "javascript:", "#")):
        return None
    full = urllib.parse.urljoin(base_url, ref)
    parts = urllib.parse.urlsplit(full)
    if parts.scheme not in ("http", "https"):
        return None
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def sample_live_story_route(client: StdlibHttpClient, base_url: str) -> Optional[str]:
    res = client.request(f"{base_url}/api/v1/hot-topics?lang=en&limit=3", accept="application/json")
    if res.status != 200 or res.error:
        return None
    try:
        payload = json.loads(res.decoded_body.decode("utf-8"))
        items = payload.get("items") or payload.get("data") or []
        for it in items:
            if isinstance(it, dict):
                sid = it.get("storyId") or (it.get("story") or {}).get("publicId")
                if isinstance(sid, str) and re.fullmatch(r"[0-9a-f-]{8,64}", sid, re.I):
                    return f"/en/story/{sid}"
    except Exception:
        return None
    return None


def run_audit(
    base_url: str,
    delay: float = DEFAULT_DELAY,
    timeout: float = DEFAULT_TIMEOUT,
    max_assets: int = DEFAULT_MAX_ASSETS,
    skip_sourcemap_probes: bool = False,
    skip_third_party: bool = False,
) -> Dict[str, Any]:
    base_url = base_url.rstrip("/")
    parsed_base = urllib.parse.urlsplit(base_url)
    own_host = (parsed_base.hostname or "").lower()
    client = StdlibHttpClient(timeout=timeout, delay=delay)
    findings: List[Finding] = []
    started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    t_start = time.monotonic()

    def add(layer: int, severity: str, code: str, target: str, message: str, **ev: Any) -> None:
        findings.append(Finding(layer=layer, severity=severity, code=code, target=target, message=message, evidence=ev))

    # --- Layer 1: Fetch HTML routes & discover asset graph ---
    routes = list(DEFAULT_HTML_ROUTES)
    sampled_story = sample_live_story_route(client, base_url)
    if sampled_story:
        routes.append(sampled_story)

    route_stats: List[Dict[str, Any]] = []
    discovered_assets: Dict[str, Dict[str, Any]] = {}
    third_party_scripts: List[Dict[str, Any]] = []
    html_external_origins: Set[str] = set()
    route_asset_map: Dict[str, Set[str]] = {}

    def register_asset(url: str, kind: str, rel: str, source_route: str, is_first_party: bool, attrs: Optional[Dict[str, str]] = None) -> None:
        entry = discovered_assets.get(url)
        if entry is None:
            entry = {
                "url": url,
                "kind": kind,
                "rels": set(),
                "sources": set(),
                "first_party": is_first_party,
                "attrs": attrs or {},
                "discovery": "html",
            }
            discovered_assets[url] = entry
        if rel:
            entry["rels"].add(rel)
        entry["sources"].add(source_route)

    for route in routes:
        url = f"{base_url}{route}"
        res = client.request(url, accept="text/html,application/xhtml+xml")
        if res.status != 200 or res.error:
            add(1, "WARN", "html_route_unavailable", route, f"Route returned HTTP {res.status} ({res.error or 'non-200'})")
            continue
        html = res.decoded_body.decode("utf-8", errors="replace")
        parser = HtmlAssetParser()
        parser.feed(html)
        route_urls: Set[str] = set()

        for sc in parser.scripts:
            norm = normalize_asset_url(url, sc.get("src", ""))
            if not norm:
                continue
            fp = (urllib.parse.urlsplit(norm).hostname or "").lower() == own_host
            route_urls.add(norm)
            register_asset(norm, "js", "script", route, fp, sc)
            if not fp:
                host = (urllib.parse.urlsplit(norm).hostname or "").lower()
                html_external_origins.add(host)
                third_party_scripts.append(
                    {
                        "route": route,
                        "url": norm,
                        "host": host,
                        "type": (sc.get("type") or "").strip().lower(),
                        "integrity": sc.get("integrity", ""),
                        "crossorigin": sc.get("crossorigin", ""),
                        "referrerpolicy": sc.get("referrerpolicy", ""),
                        "async": "async" in sc,
                        "defer": "defer" in sc,
                        "is_module": (sc.get("type") or "").strip().lower() == "module",
                    }
                )

        for lk in parser.links:
            rel_tokens = set((lk.get("rel") or "").lower().split())
            if not rel_tokens.intersection({"modulepreload", "preload", "stylesheet", "icon", "apple-touch-icon", "manifest"}):
                continue
            norm = normalize_asset_url(url, lk.get("href", ""))
            if not norm:
                continue
            fp = (urllib.parse.urlsplit(norm).hostname or "").lower() == own_host
            primary_rel = sorted(rel_tokens)[0]
            kind = classify_asset_kind(norm, rel="stylesheet" if "stylesheet" in rel_tokens else ("manifest" if "manifest" in rel_tokens else ("icon" if rel_tokens & {"icon", "apple-touch-icon"} else "")))
            if "stylesheet" in rel_tokens or "modulepreload" in rel_tokens or "preload" in rel_tokens:
                route_urls.add(norm)
            register_asset(norm, kind, primary_rel, route, fp, lk)
            if not fp:
                html_external_origins.add((urllib.parse.urlsplit(norm).hostname or "").lower())

        for img_src in parser.images:
            norm = normalize_asset_url(url, img_src)
            if norm:
                ih = (urllib.parse.urlsplit(norm).hostname or "").lower()
                if ih and ih != own_host:
                    html_external_origins.add(ih)

        route_asset_map[route] = route_urls
        route_stats.append(
            {
                "route": route,
                "status": res.status,
                "html_wire_bytes": res.wire_bytes,
                "html_decoded_bytes": res.decoded_bytes,
                "inline_script_count": parser.inline_script_count,
                "inline_script_bytes": parser.inline_script_bytes,
                "inline_style_bytes": parser.inline_style_bytes,
                "linked_asset_count": len(route_urls),
            }
        )

    # Deduplicate third-party scripts per URL across routes.
    tp_by_url: Dict[str, Dict[str, Any]] = {}
    for item in third_party_scripts:
        u = item["url"]
        if u not in tp_by_url:
            tp_by_url[u] = {**item, "routes": [item["route"]]}
        else:
            if item["route"] not in tp_by_url[u]["routes"]:
                tp_by_url[u]["routes"].append(item["route"])

    # --- Fetch first-party JS/CSS/font/manifest assets (bounded, following imports) ---
    asset_records: Dict[str, Dict[str, Any]] = {}
    asset_texts: Dict[str, str] = {}
    sha_to_urls: Dict[str, List[str]] = defaultdict(list)

    queue: List[str] = [
        u for u, meta in sorted(discovered_assets.items())
        if meta["first_party"] and meta["kind"] in ("js", "css", "font", "manifest")
    ]
    fetched_urls: Set[str] = set()

    while queue and len(fetched_urls) < max_assets:
        aurl = queue.pop(0)
        if aurl in fetched_urls:
            continue
        fetched_urls.add(aurl)
        meta = discovered_assets[aurl]
        res = client.request(aurl, accept="*/*", accept_encoding="gzip")
        ct = res.header("Content-Type")
        kind = classify_asset_kind(aurl, content_type=ct)
        if kind == "other":
            kind = meta["kind"]
        cc = parse_cache_control(res.header("Cache-Control"))
        vary = parse_vary(res.headers_all("Vary"))
        nosniff = res.header("X-Content-Type-Options").strip().lower() == "nosniff"
        etag = res.header("ETag")
        sourcemap_hdr = res.header("SourceMap") or res.header("X-SourceMap")
        corp = res.header("Cross-Origin-Resource-Policy")
        acao = res.header("Access-Control-Allow-Origin")
        digest = sha256_prefix(res.decoded_body, 16) if res.status == 200 and res.decoded_body else ""
        if digest:
            sha_to_urls[digest].append(aurl)

        rec: Dict[str, Any] = {
            "url": aurl,
            "path": urllib.parse.urlsplit(aurl).path,
            "kind": kind,
            "first_party": True,
            "vendor": is_vendor_chunk(aurl),
            "hashed": is_hashed_asset(aurl),
            "discovery": meta.get("discovery", "html"),
            "status": res.status,
            "content_type": ct,
            "charset": parse_charset(ct),
            "encoding": res.encoding,
            "wire_bytes": res.wire_bytes,
            "decoded_bytes": res.decoded_bytes,
            "sha256_16": digest,
            "cache_control": res.header("Cache-Control"),
            "immutable": cc["immutable"],
            "max_age": cc["max_age"],
            "etag": bool(etag),
            "vary": sorted(vary),
            "nosniff": nosniff,
            "corp": corp,
            "acao": acao,
            "sourcemap_header": sourcemap_hdr,
            "elapsed_ms": res.elapsed_ms,
            "error": res.error,
        }
        asset_records[aurl] = rec

        if res.status != 200 or res.error:
            add(2, "ERROR", "asset_fetch_failed", rec["path"], f"Asset returned HTTP {res.status} ({res.error or 'non-200'})")
            continue

        # Follow JS/CSS internal references within max_assets budget.
        if kind in ("js", "css", "manifest"):
            text = res.decoded_body.decode("utf-8", errors="replace")
            asset_texts[aurl] = text
            refs: List[str] = []
            if kind == "js":
                refs.extend(STATIC_IMPORT_RE.findall(text))
                refs.extend(DYNAMIC_IMPORT_RE.findall(text))
                if "manifest-" in rec["path"].lower():
                    refs.extend(MANIFEST_ASSET_RE.findall(text))
            elif kind == "css":
                refs.extend(CSS_URL_RE.findall(text))
                refs.extend(CSS_IMPORT_RE.findall(text))
            for r in refs:
                norm = normalize_asset_url(aurl, r)
                if not norm:
                    continue
                rh = (urllib.parse.urlsplit(norm).hostname or "").lower()
                if rh != own_host:
                    continue
                rk = classify_asset_kind(norm)
                if rk in ("js", "css", "font") and norm not in discovered_assets:
                    discovered_assets[norm] = {
                        "url": norm,
                        "kind": rk,
                        "rels": {"transitive"},
                        "sources": {rec["path"]},
                        "first_party": True,
                        "attrs": {},
                        "discovery": f"from:{rec['path']}",
                    }
                    if len(fetched_urls) + len(queue) < max_assets:
                        queue.append(norm)

        # Layer 2 checks: MIME, charset, nosniff, Cache-Control, Vary
        mime = ct.split(";", 1)[0].strip().lower()
        if kind == "js" and mime not in ("text/javascript", "application/javascript"):
            add(2, "WARN", "js_mime_unexpected", rec["path"], f"Unexpected JS Content-Type: {ct or '<missing>'}")
        elif kind == "css" and mime != "text/css":
            add(2, "WARN", "css_mime_unexpected", rec["path"], f"Unexpected CSS Content-Type: {ct or '<missing>'}")
        elif kind == "font" and not mime.startswith("font/") and mime != "application/octet-stream":
            add(2, "WARN", "font_mime_unexpected", rec["path"], f"Unexpected font Content-Type: {ct or '<missing>'}")
        elif kind == "manifest" and mime not in ("application/manifest+json", "application/json"):
            add(2, "WARN", "manifest_mime_unexpected", rec["path"], f"Unexpected manifest Content-Type: {ct or '<missing>'}")

        if kind in ("js", "css") and not rec["charset"]:
            add(2, "INFO", "asset_missing_charset", rec["path"], f"{kind.upper()} Content-Type omits charset=utf-8 ({ct})")
        if not nosniff:
            add(2, "WARN", "asset_missing_nosniff", rec["path"], "Missing X-Content-Type-Options: nosniff")
        if rec["hashed"]:
            if not (cc["immutable"] and (cc["max_age"] or 0) >= 86400 * 30):
                add(2, "WARN", "hashed_asset_not_immutable", rec["path"], f"Hashed asset lacks immutable >=30d cache ({res.header('Cache-Control') or '<missing>'})")
        elif kind in ("js", "css"):
            add(1, "WARN", "unhashed_asset_url", rec["path"], "First-party JS/CSS asset URL lacks content hash fingerprint")
        if res.encoding != "identity" and "accept-encoding" not in vary and "*" not in vary:
            add(2, "WARN", "asset_missing_vary_accept_encoding", rec["path"], f"Compressed asset ({res.encoding}) omits Vary: Accept-Encoding")

    # Duplicate SHA-256 detection (Layer 1)
    duplicate_groups = [urls for urls in sha_to_urls.values() if len(urls) > 1]
    for grp in duplicate_groups:
        add(1, "WARN", "duplicate_asset_payload", grp[0], f"{len(grp)} distinct URLs serve identical SHA-256 payload", urls=grp)

    # Fetch metadata for third-party scripts (optional, read-only)
    tp_records: List[Dict[str, Any]] = []
    if not skip_third_party:
        for tpu, tpinfo in sorted(tp_by_url.items()):
            res = client.request(tpu, method="GET", accept="*/*", accept_encoding="gzip")
            rec = {
                **tpinfo,
                "status": res.status,
                "content_type": res.header("Content-Type"),
                "cache_control": res.header("Cache-Control"),
                "encoding": res.encoding,
                "wire_bytes": res.wire_bytes,
                "decoded_bytes": res.decoded_bytes,
                "sha256_16": sha256_prefix(res.decoded_body, 16) if res.status == 200 and res.decoded_body else "",
                "nosniff": res.header("X-Content-Type-Options").strip().lower() == "nosniff",
                "error": res.error,
            }
            tp_records.append(rec)
            if not tpinfo["integrity"]:
                add(7, "WARN", "third_party_missing_sri", tpu, f"Third-party script on {len(tpinfo['routes'])} routes lacks Subresource Integrity (integrity=)", routes=tpinfo["routes"])
            if not tpinfo["crossorigin"]:
                add(7, "INFO", "third_party_missing_crossorigin", tpu, "Third-party script omits crossorigin attribute")
            if not tpinfo["referrerpolicy"]:
                add(7, "INFO", "third_party_missing_referrerpolicy", tpu, "Third-party script omits referrerpolicy attribute")
            if not (tpinfo["async"] or tpinfo["defer"] or tpinfo.get("is_module")):
                add(7, "WARN", "third_party_render_blocking", tpu, "Third-party script lacks async/defer (and is not type=module)")
            if any(h in tpinfo["host"] for h in TRACKING_DOMAINS_HINT):
                add(7, "INFO", "third_party_analytics_beacon", tpu, f"Analytics/telemetry host detected: {tpinfo['host']}", wire_bytes=res.wire_bytes, decoded_bytes=res.decoded_bytes)
    else:
        tp_records = list(tp_by_url.values())

    # Compression probe matrix (identity / gzip / br) on top-3 largest JS/CSS assets
    compression_probes: List[Dict[str, Any]] = []
    top_for_comp = sorted(
        [r for r in asset_records.values() if r["status"] == 200 and r["kind"] in ("js", "css")],
        key=lambda x: x["decoded_bytes"],
        reverse=True,
    )[:3]
    for rec in top_for_comp:
        row: Dict[str, Any] = {"path": rec["path"], "kind": rec["kind"], "encodings": {}}
        for enc_req in ("identity", "gzip", "br"):
            pr = client.request(rec["url"], accept="*/*", accept_encoding=enc_req)
            row["encodings"][enc_req] = {
                "status": pr.status,
                "served_encoding": pr.encoding,
                "wire_bytes": pr.wire_bytes,
                "vary": pr.header("Vary"),
            }
        id_b = row["encodings"]["identity"]["wire_bytes"]
        gz_b = row["encodings"]["gzip"]["wire_bytes"]
        br_b = row["encodings"]["br"]["wire_bytes"]
        if id_b > 0:
            row["gzip_savings_pct"] = round((1.0 - gz_b / id_b) * 100.0, 1)
            row["br_savings_pct"] = round((1.0 - br_b / id_b) * 100.0, 1)
        compression_probes.append(row)

    # --- Layer 3: Source maps & debug artifacts ---
    sourcemap_findings: List[Dict[str, Any]] = []
    console_summary: Dict[str, int] = {}
    total_debugger = 0
    probed_maps: List[Dict[str, Any]] = []

    for aurl, text in sorted(asset_texts.items()):
        rec = asset_records[aurl]
        if rec["kind"] not in ("js", "css"):
            continue
        dbg = scan_debug_artifacts(text)
        if dbg["console_total"] > 0:
            console_summary[rec["path"]] = dbg["console_total"]
        if dbg["debugger_count"] > 0:
            total_debugger += dbg["debugger_count"]
            add(3, "WARN", "debugger_statement_found", rec["path"], f"Found {dbg['debugger_count']} debugger statement(s)")
        map_candidates: List[str] = list(dbg["sourcemap_refs"])
        if rec["sourcemap_header"]:
            map_candidates.append(rec["sourcemap_header"])
        if map_candidates:
            for mref in sorted(set(map_candidates)):
                murl = normalize_asset_url(aurl, mref) or mref
                sourcemap_findings.append({"asset": rec["path"], "ref": mref, "resolved": murl})
                add(3, "WARN", "sourcemap_reference_present", rec["path"], f"Asset advertises source map reference: {mref}")

    if not skip_sourcemap_probes:
        # Probe top 8 JS + all CSS .map URLs directly (plus any explicitly referenced ones).
        probe_targets: List[Tuple[str, str]] = []
        seen_map_urls: Set[str] = set()
        for sm in sourcemap_findings:
            if sm["resolved"].startswith("http") and sm["resolved"] not in seen_map_urls:
                seen_map_urls.add(sm["resolved"])
                probe_targets.append((sm["asset"], sm["resolved"]))
        js_css_sorted = sorted(
            [r for r in asset_records.values() if r["status"] == 200 and r["kind"] in ("js", "css")],
            key=lambda x: x["decoded_bytes"],
            reverse=True,
        )
        for r in js_css_sorted[:8]:
            murl = f"{r['url']}.map"
            if murl not in seen_map_urls:
                seen_map_urls.add(murl)
                probe_targets.append((r["path"], murl))

        for asset_path, murl in probe_targets:
            hr = client.request(murl, method="HEAD", accept="application/json,*/*")
            detail: Dict[str, Any] = {
                "asset": asset_path,
                "map_url": murl,
                "head_status": hr.status,
                "head_content_type": hr.header("Content-Type"),
                "exposed": False,
            }
            if hr.status == 200:
                gr = client.request(murl, method="GET", accept="application/json,*/*", max_bytes=262144)
                valid, meta = is_valid_sourcemap_json(gr.decoded_body, gr.header("Content-Type"))
                detail["get_status"] = gr.status
                detail["get_content_type"] = gr.header("Content-Type")
                detail["validation"] = meta
                detail["exposed"] = valid
                if valid:
                    sev = "ERROR" if meta.get("has_sources_content") or meta.get("has_local_source_paths") else "WARN"
                    add(3, sev, "public_sourcemap_exposed", murl, f"Exposed JSON v3 source map ({meta.get('sources_count')} sources, sourcesContent={meta.get('has_sources_content')})", **meta)
            probed_maps.append(detail)

    # --- Layer 4: Secret / credential / internal-URL scan (redacted) ---
    total_secrets = 0
    internal_url_hits: Dict[str, List[str]] = {}
    process_env_assets: Dict[str, List[str]] = {}
    email_assets: Dict[str, List[str]] = {}
    local_path_assets: Dict[str, int] = {}

    for aurl, text in sorted(asset_texts.items()):
        rec = asset_records[aurl]
        scan = scan_secrets_and_leaks(text, own_host)
        for sec in scan["secrets"]:
            total_secrets += sec["count"]
            add(
                4,
                sec["severity"],
                f"secret_pattern_{sec['rule']}",
                rec["path"],
                f"Redacted match for {sec['rule']} ({sec['count']} hit(s))",
                count=sec["count"],
                samples=sec["samples"],
            )
        if scan["local_paths_count"]:
            local_path_assets[rec["path"]] = scan["local_paths_count"]
            add(4, "WARN", "local_filesystem_path_leak", rec["path"], f"Found {scan['local_paths_count']} local filesystem path pattern(s)", samples=scan["local_path_samples"])
        if scan["internal_urls"]:
            internal_url_hits[rec["path"]] = scan["internal_urls"]
            add(4, "WARN", "internal_url_leak", rec["path"], f"Found {len(scan['internal_urls'])} internal/localhost/staging URL(s)", urls=scan["internal_urls"])
        if scan["process_env_hits"]:
            process_env_assets[rec["path"]] = scan["process_env_hits"]
            add(4, "WARN", "process_env_leftover", rec["path"], f"Found {len(scan['process_env_hits'])} unreplaced process.env reference(s)", refs=scan["process_env_hits"])
        if scan["emails"]:
            email_assets[rec["path"]] = scan["emails"]

    # --- Layer 5: DOM-XSS & client security sinks ---
    sinks_app: Counter[str] = Counter()
    sinks_vendor: Counter[str] = Counter()
    sinks_by_asset: Dict[str, Dict[str, Any]] = {}

    for aurl, text in sorted(asset_texts.items()):
        rec = asset_records[aurl]
        if rec["kind"] != "js":
            continue
        sc = scan_js_sinks(text)
        if sc:
            sinks_by_asset[rec["path"]] = {"vendor": rec["vendor"], "sinks": sc}
            target_counter = sinks_vendor if rec["vendor"] else sinks_app
            for k, v in sc.items():
                target_counter[k] += v
            if not rec["vendor"]:
                for sink_name, sink_cat, _ in JS_SINK_PATTERNS:
                    if sink_cat == "app_high" and sc.get(sink_name, 0) > 0:
                        add(5, "WARN", f"app_dom_sink_{sink_name}", rec["path"], f"First-party app chunk contains {sc[sink_name]}x {sink_name}")
                if sc.get("document_cookie", 0) > 0:
                    add(7, "INFO", "app_uses_document_cookie", rec["path"], f"First-party app chunk references document.cookie ({sc['document_cookie']}x)")
                if sc.get("sendBeacon", 0) > 0:
                    add(7, "INFO", "app_uses_send_beacon", rec["path"], f"First-party app chunk uses navigator.sendBeacon ({sc['sendBeacon']}x)")

    # --- Layer 6: CSS architecture, fonts, dark mode & reduced motion ---
    css_reports: List[Dict[str, Any]] = []
    css_external_origins: Set[str] = set()
    all_font_faces: List[Dict[str, Any]] = []
    any_reduced_motion = False
    any_color_scheme = False
    any_focus_visible = False

    for aurl, text in sorted(asset_texts.items()):
        rec = asset_records[aurl]
        if rec["kind"] != "css":
            continue
        metrics = extract_css_metrics(text)
        metrics["path"] = rec["path"]
        metrics["wire_bytes"] = rec["wire_bytes"]
        css_reports.append(metrics)
        any_reduced_motion = any_reduced_motion or metrics["has_prefers_reduced_motion"]
        any_color_scheme = any_color_scheme or metrics["has_prefers_color_scheme"]
        any_focus_visible = any_focus_visible or metrics["has_focus_visible"]
        if not metrics["is_minified"] and metrics["bytes"] > 2048:
            add(6, "WARN", "css_not_minified", rec["path"], f"CSS asset ({metrics['bytes']} B) appears unminified ({metrics['lines']} lines)")
        if metrics["important_per_100_rules"] > 10.0:
            add(6, "WARN", "css_high_important_density", rec["path"], f"High !important density: {metrics['important_count']} / {metrics['rule_blocks']} rules ({metrics['important_per_100_rules']}%)")
        for ff in metrics["font_faces"]:
            all_font_faces.append({"asset": rec["path"], **ff})
            if not ff["font_display"] or ff["font_display"] == "auto":
                add(6, "WARN", "font_face_missing_display", rec["path"], f"@font-face '{ff['family']}' omits font-display swap/optional/fallback")
        for eu in metrics["external_urls"]:
            h = (urllib.parse.urlsplit(eu).hostname or "").lower()
            if h and h != own_host:
                css_external_origins.add(h)
                if h in FONT_HOST_HINTS:
                    add(6, "INFO", "external_font_host", rec["path"], f"External font host referenced in CSS: {h}")

    if css_reports:
        if not any_reduced_motion:
            add(6, "INFO", "css_missing_prefers_reduced_motion", "css", "No prefers-reduced-motion media query found across shipped CSS")
        if not any_focus_visible:
            add(6, "INFO", "css_missing_focus_visible", "css", "No :focus-visible selector found across shipped CSS")

    # --- Layer 7: External origins, bundler info & Pareto budgets ---
    js_external_origins: Set[str] = set()
    for aurl, text in asset_texts.items():
        if asset_records[aurl]["kind"] == "js":
            js_external_origins.update(extract_external_origins(text, own_host))

    bundler_sigs = detect_bundler_signatures(asset_texts)
    total_fp_js_wire = sum(r["wire_bytes"] for r in asset_records.values() if r["kind"] == "js" and r["status"] == 200)
    total_fp_js_dec = sum(r["decoded_bytes"] for r in asset_records.values() if r["kind"] == "js" and r["status"] == 200)
    total_fp_css_wire = sum(r["wire_bytes"] for r in asset_records.values() if r["kind"] == "css" and r["status"] == 200)
    total_fp_css_dec = sum(r["decoded_bytes"] for r in asset_records.values() if r["kind"] == "css" and r["status"] == 200)
    total_tp_js_wire = sum(r.get("wire_bytes", 0) for r in tp_records if r.get("status") == 200)
    total_tp_js_dec = sum(r.get("decoded_bytes", 0) for r in tp_records if r.get("status") == 200)

    # Top-10 Pareto assets by decoded size
    pareto_top10 = []
    for r in sorted(
        [r for r in asset_records.values() if r["status"] == 200],
        key=lambda x: x["decoded_bytes"],
        reverse=True,
    )[:10]:
        total_all_dec = total_fp_js_dec + total_fp_css_dec
        pareto_top10.append(
            {
                "path": r["path"],
                "kind": r["kind"],
                "vendor": r["vendor"],
                "wire_bytes": r["wire_bytes"],
                "decoded_bytes": r["decoded_bytes"],
                "share_pct": round((r["decoded_bytes"] / total_all_dec) * 100.0, 1) if total_all_dec else 0.0,
                "immutable": r["immutable"],
                "vary": r["vary"],
            }
        )
    if total_fp_js_dec > 0 and pareto_top10:
        top1 = pareto_top10[0]
        if top1["decoded_bytes"] > 250_000:
            add(7, "INFO", "large_single_chunk", top1["path"], f"Largest chunk is {top1['decoded_bytes']:,} B decoded ({top1['wire_bytes']:,} B gzip wire, {top1['share_pct']}% of total JS+CSS)")

    # Per-route cold JS+CSS asset budget
    for rs in route_stats:
        rurls = route_asset_map.get(rs["route"], set())
        js_w = js_d = css_w = css_d = tp_w = 0
        for u in rurls:
            if u in asset_records and asset_records[u]["status"] == 200:
                ar = asset_records[u]
                if ar["kind"] == "js":
                    js_w += ar["wire_bytes"]
                    js_d += ar["decoded_bytes"]
                elif ar["kind"] == "css":
                    css_w += ar["wire_bytes"]
                    css_d += ar["decoded_bytes"]
            elif u in tp_by_url:
                for tpr in tp_records:
                    if tpr["url"] == u:
                        tp_w += tpr.get("wire_bytes", 0)
        rs["js_wire_bytes"] = js_w
        rs["js_decoded_bytes"] = js_d
        rs["css_wire_bytes"] = css_w
        rs["css_decoded_bytes"] = css_d
        rs["third_party_wire_bytes"] = tp_w
        rs["cold_total_wire_bytes"] = rs["html_wire_bytes"] + js_w + css_w + tp_w

    sev_counts = Counter(f.severity for f in findings)
    return {
        "tool": "asset-bundle-supplychain-audit.py",
        "version": "1.0.0",
        "base_url": base_url,
        "started_at": started_at,
        "duration_sec": round(time.monotonic() - t_start, 2),
        "network": {
            "requests": client.request_count,
            "wire_bytes": client.total_wire_bytes,
            "decoded_bytes": client.total_decoded_bytes,
            "transport_errors": client.transport_errors,
        },
        "summary": {
            "routes_audited": len(route_stats),
            "sampled_story_route": sampled_story,
            "first_party_assets_fetched": len(asset_records),
            "first_party_assets_ok": sum(1 for r in asset_records.values() if r["status"] == 200),
            "third_party_scripts": len(tp_records),
            "bundler_signatures": bundler_sigs,
            "duplicate_payload_groups": len(duplicate_groups),
            "js_total_wire_bytes": total_fp_js_wire,
            "js_total_decoded_bytes": total_fp_js_dec,
            "css_total_wire_bytes": total_fp_css_wire,
            "css_total_decoded_bytes": total_fp_css_dec,
            "third_party_js_wire_bytes": total_tp_js_wire,
            "third_party_js_decoded_bytes": total_tp_js_dec,
            "third_party_wire_share_pct": round((total_tp_js_wire / max(1, total_fp_js_wire + total_fp_css_wire + total_tp_js_wire)) * 100.0, 1),
            "sourcemaps_referenced": len(sourcemap_findings),
            "sourcemaps_probed": len(probed_maps),
            "sourcemaps_exposed": sum(1 for m in probed_maps if m["exposed"]),
            "secrets_detected": total_secrets,
            "debugger_statements": total_debugger,
            "console_total": sum(console_summary.values()),
            "findings_error": sev_counts.get("ERROR", 0),
            "findings_warn": sev_counts.get("WARN", 0),
            "findings_info": sev_counts.get("INFO", 0),
        },
        "route_budgets": route_stats,
        "pareto_top10": pareto_top10,
        "compression_probes": compression_probes,
        "assets": list(asset_records.values()),
        "third_party_scripts": tp_records,
        "external_origins": {
            "html": sorted(html_external_origins),
            "css": sorted(css_external_origins),
            "js_literals": sorted(js_external_origins),
        },
        "sourcemaps": {"referenced": sourcemap_findings, "probed": probed_maps},
        "debug": {"console_by_asset": console_summary, "debugger_total": total_debugger},
        "leaks": {
            "internal_urls": internal_url_hits,
            "process_env": process_env_assets,
            "local_paths": local_path_assets,
            "emails": email_assets,
        },
        "sinks": {
            "app_totals": dict(sinks_app),
            "vendor_totals": dict(sinks_vendor),
            "by_asset": sinks_by_asset,
        },
        "css": css_reports,
        "font_faces": all_font_faces,
        "findings": [asdict(f) for f in findings],
    }


def render_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    net = report["network"]
    lines: List[str] = [
        f"# Asset Bundle & Supply-Chain Audit — {report['base_url']}",
        "",
        f"- **Started**: `{report['started_at']}` ({report['duration_sec']}s)",
        f"- **Network**: `{net['requests']}` requests, `{net['wire_bytes']:,}` B wire / `{net['decoded_bytes']:,}` B decoded, `{net['transport_errors']}` transport errors",
        f"- **Routes Audited**: `{s['routes_audited']}` (sampled story: `{s['sampled_story_route'] or 'none'}`)",
        f"- **First-Party Assets**: `{s['first_party_assets_ok']}/{s['first_party_assets_fetched']}` HTTP 200 | **Bundler**: `{', '.join(s['bundler_signatures']) or 'unknown'}`",
        f"- **Payload Totals**: JS `{s['js_total_wire_bytes']:,}` B wire (`{s['js_total_decoded_bytes']:,}` B decoded) · CSS `{s['css_total_wire_bytes']:,}` B wire (`{s['css_total_decoded_bytes']:,}` B decoded) · 3P JS `{s['third_party_js_wire_bytes']:,}` B wire (`{s['third_party_wire_share_pct']}%` share)",
        f"- **Exposure & Leaks**: Source maps `{s['sourcemaps_exposed']}/{s['sourcemaps_probed']}` exposed (`{s['sourcemaps_referenced']}` refs) · Secrets `{s['secrets_detected']}` · `debugger` `{s['debugger_statements']}` · `console.*` `{s['console_total']}`",
        f"- **Findings**: `{s['findings_error']}` ERROR · `{s['findings_warn']}` WARN · `{s['findings_info']}` INFO",
        "",
        "## Top-10 Pareto Assets (Decoded Size)",
        "",
        "| Path | Kind | Scope | Wire (B) | Decoded (B) | Share | Immutable | Vary |",
        "|---|---|---|---:|---:|---:|---|---|",
    ]
    for p in report["pareto_top10"]:
        scope = "vendor" if p["vendor"] else "app"
        lines.append(
            f"| `{p['path']}` | {p['kind']} | {scope} | {p['wire_bytes']:,} | {p['decoded_bytes']:,} | {p['share_pct']}% | {p['immutable']} | `{','.join(p['vary']) or '-'}` |"
        )

    lines.extend([
        "",
        "## Per-Route Cold Asset Budgets",
        "",
        "| Route | HTML Wire (B) | JS Wire (B) | CSS Wire (B) | 3P Wire (B) | Total Wire (B) | Inline Script (B) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ])
    for r in report["route_budgets"]:
        lines.append(
            f"| `{r['route']}` | {r['html_wire_bytes']:,} | {r.get('js_wire_bytes', 0):,} | {r.get('css_wire_bytes', 0):,} | {r.get('third_party_wire_bytes', 0):,} | {r.get('cold_total_wire_bytes', 0):,} | {r['inline_script_bytes']:,} |"
        )

    if report["compression_probes"]:
        lines.extend([
            "",
            "## Compression Matrix (Top Bundles)",
            "",
            "| Path | Identity (B) | Gzip (B) | Brotli (B) | Gzip Save | Brotli Save |",
            "|---|---:|---:|---:|---:|---:|",
        ])
        for c in report["compression_probes"]:
            e = c["encodings"]
            lines.append(
                f"| `{c['path']}` | {e['identity']['wire_bytes']:,} | {e['gzip']['wire_bytes']:,} | {e['br']['wire_bytes']:,} | {c.get('gzip_savings_pct', 0)}% | {c.get('br_savings_pct', 0)}% |"
            )

    lines.extend([
        "",
        "## Security Sinks Summary",
        "",
        f"- **First-party app chunks**: `{json.dumps(report['sinks']['app_totals'], ensure_ascii=False)}`",
        f"- **Vendor/framework chunks**: `{json.dumps(report['sinks']['vendor_totals'], ensure_ascii=False)}`",
        "",
        "## CSS & Font Hygiene",
        "",
    ])
    for c in report["css"]:
        lines.append(
            f"- `{c['path']}`: `{c['bytes']:,}` B (`{c['wire_bytes']:,}` B wire), minified=`{c['is_minified']}`, rules=`{c['rule_blocks']}`, `!important`=`{c['important_count']}` (`{c['important_per_100_rules']}%`), vars=`{c['custom_props_count']}`, `@layer`=`{c['has_layer']}`, `prefers-reduced-motion`=`{c['has_prefers_reduced_motion']}`, `prefers-color-scheme`=`{c['has_prefers_color_scheme']}`, `:focus-visible`=`{c['has_focus_visible']}`, `@font-face`=`{len(c['font_faces'])}`, vendor-prefixes=`{c['vendor_prefix_count']}`"
        )

    lines.extend(["", "## Findings (Grouped by Severity)", ""])
    if not report["findings"]:
        lines.append("No findings.")
    else:
        for f in sorted(report["findings"], key=lambda x: (-SEVERITY_RANK.get(x["severity"], 0), x["layer"], x["code"])):
            lines.append(f"- **[L{f['layer']} {f['severity']}] `{f['code']}`** on `{f['target']}` — {f['message']}")
    return "\n".join(lines) + "\n"


def atomic_write(path: str, content: str) -> None:
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-audit-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp, path)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


# ---------------------------------------------------------------------------
# Offline Unit Tests (--self-test)
# ---------------------------------------------------------------------------

class AssetBundleAuditSelfTests(unittest.TestCase):
    def test_01_html_asset_parser_extracts_scripts_links_inline(self) -> None:
        html = (
            '<html><head>'
            '<link rel="stylesheet" href="/assets/root-Ab12Cd34.css">'
            '<link rel="modulepreload" href="/assets/home-Zz99Yy88.js">'
            '<style>body{margin:0}</style>'
            '<script type="application/ld+json">{"@type":"WebSite"}</script>'
            '<script>window.__x=1;</script>'
            '<script src="https://cdn.example/a.js" integrity="sha384-abc" crossorigin="anonymous" defer></script>'
            '</head><body><img src="https://img.example/x.png"></body></html>'
        )
        p = HtmlAssetParser()
        p.feed(html)
        self.assertEqual(len(p.scripts), 1)
        self.assertEqual(p.scripts[0]["integrity"], "sha384-abc")
        self.assertEqual(p.inline_script_count, 1)
        self.assertEqual(p.inline_style_bytes, len("body{margin:0}"))
        self.assertEqual(len(p.links), 2)
        self.assertEqual(p.images, ["https://img.example/x.png"])

    def test_02_hashed_filename_and_vendor_classification(self) -> None:
        self.assertTrue(is_hashed_asset("/assets/root-JMJQ6GGf.js"))
        self.assertTrue(is_hashed_asset("/assets/root-CwPa2UWx.css"))
        self.assertFalse(is_hashed_asset("/assets/app.js"))
        self.assertTrue(is_vendor_chunk("https://x.test/assets/framework-CNtKiRV5.js"))
        self.assertTrue(is_vendor_chunk("https://x.test/assets/rolldown-runtime-CbXtAM7H.js"))
        self.assertFalse(is_vendor_chunk("https://x.test/assets/home-DZjo2zH0.js"))

    def test_03_classify_asset_kind(self) -> None:
        self.assertEqual(classify_asset_kind("https://x/a.js"), "js")
        self.assertEqual(classify_asset_kind("https://x/a.css"), "css")
        self.assertEqual(classify_asset_kind("https://x/f.woff2"), "font")
        self.assertEqual(classify_asset_kind("https://x/a.js.map"), "sourcemap")
        self.assertEqual(classify_asset_kind("https://x/en/manifest.webmanifest"), "manifest")
        self.assertEqual(classify_asset_kind("https://x/favicon.ico"), "icon")

    def test_04_parse_cache_control_and_vary(self) -> None:
        cc = parse_cache_control("public, max-age=31536000, immutable")
        self.assertTrue(cc["public"])
        self.assertTrue(cc["immutable"])
        self.assertEqual(cc["max_age"], 31536000)
        vary = parse_vary(["Accept-Encoding, Origin", "User-Agent"])
        self.assertEqual(vary, {"accept-encoding", "origin", "user-agent"})

    def test_05_sourcemap_json_validation_rejects_spa_html(self) -> None:
        valid, meta = is_valid_sourcemap_json(
            b'{"version":3,"sources":["/Users/dev/app.ts"],"sourcesContent":["x"]}',
            "application/json",
        )
        self.assertTrue(valid)
        self.assertTrue(meta["has_sources_content"])
        self.assertTrue(meta["has_local_source_paths"])
        spa_ok, spa_meta = is_valid_sourcemap_json(b"<!doctype html><html></html>", "text/html")
        self.assertFalse(spa_ok)
        self.assertEqual(spa_meta["reason"], "html_fallback")
        bad_ok, _ = is_valid_sourcemap_json(b'{"hello":"world"}', "application/json")
        self.assertFalse(bad_ok)

    def test_06_secret_scanner_redacts_values(self) -> None:
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        fake_gh = "ghp_" + ("a" * 36)
        payload = f'const k1="{fake_aws}";const k2="{fake_gh}";const u="http://192.168.1.50:8080/api";const e=process.env.API_SECRET;'
        res = scan_secrets_and_leaks(payload, "finhot.example")
        dumped = json.dumps(res)
        self.assertNotIn(fake_aws, dumped)
        self.assertNotIn(fake_gh, dumped)
        rules = {s["rule"] for s in res["secrets"]}
        self.assertIn("aws_access_key", rules)
        self.assertIn("github_pat", rules)
        self.assertEqual(res["internal_urls"], ["http://192.168.1.50:8080"])
        self.assertEqual(res["process_env_hits"], ["process.env.API_SECRET"])

    def test_07_secret_scanner_ignores_benign_localhost_example(self) -> None:
        txt = 'if(e==="http://localhost")return;const ns="http://www.w3.org/2000/svg";'
        res = scan_secrets_and_leaks(txt, "finhot.example")
        self.assertEqual(res["internal_urls"], [])
        self.assertEqual(res["secrets"], [])

    def test_08_debug_artifact_scanner(self) -> None:
        txt = "console.log(1);console.warn(2);debugger;//# sourceMappingURL=app.js.map\n"
        dbg = scan_debug_artifacts(txt)
        self.assertEqual(dbg["sourcemap_refs"], ["app.js.map"])
        self.assertEqual(dbg["console_total"], 2)
        self.assertEqual(dbg["debugger_count"], 1)

    def test_09_js_sink_scanner(self) -> None:
        txt = (
            'el.innerHTML=x;document.write(y);eval(z);setTimeout("a()",10);'
            'const d={dangerouslySetInnerHTML:{__html:x}};window.localStorage.getItem("k");'
            'navigator.sendBeacon("/b",d);'
        )
        sinks = scan_js_sinks(txt)
        self.assertEqual(sinks["innerHTML"], 1)
        self.assertEqual(sinks["document_write"], 1)
        self.assertEqual(sinks["eval_call"], 1)
        self.assertEqual(sinks["string_setTimeout"], 1)
        self.assertEqual(sinks["dangerouslySetInnerHTML"], 1)
        self.assertEqual(sinks["localStorage"], 1)
        self.assertEqual(sinks["sendBeacon"], 1)

    def test_10_css_metrics_extractor(self) -> None:
        css = (
            '@layer base{:root{--brand:#fff;--tw-ring:0}body{color:red!important}}'
            '@font-face{font-family:"Inter";src:url("https://fonts.gstatic.com/s/inter.woff2")}'
            '@media (min-width:768px){.a{display:grid}}'
            '@media (prefers-reduced-motion:reduce){*{animation:none}}'
            '.btn:focus-visible{outline:2px solid blue}'
        )
        m = extract_css_metrics(css)
        self.assertTrue(m["has_layer"])
        self.assertTrue(m["has_tailwind_vars"])
        self.assertTrue(m["has_prefers_reduced_motion"])
        self.assertTrue(m["has_focus_visible"])
        self.assertEqual(m["important_count"], 1)
        self.assertEqual(m["breakpoints"], ["768px"])
        self.assertEqual(len(m["font_faces"]), 1)
        self.assertEqual(m["font_faces"][0]["font_display"], "")
        self.assertEqual(m["external_urls"], ["https://fonts.gstatic.com/s/inter.woff2"])

    def test_11_external_origin_extraction_filters_spec_namespaces(self) -> None:
        js = (
            'const a="http://www.w3.org/2000/svg";'
            'const b="https://schema.org/NewsArticle";'
            'const c="https://static.cloudflareinsights.com/beacon.min.js";'
            'const d="https://finhot.wangdada8208.xyz/en";'
            'const e=obj.a;'
        )
        origins = extract_external_origins(js, "finhot.wangdada8208.xyz")
        self.assertEqual(origins, {"static.cloudflareinsights.com"})

    def test_12_bundler_signature_detection(self) -> None:
        sigs = detect_bundler_signatures(
            {
                "https://x.test/assets/rolldown-runtime-Ab12Cd34.js": "",
                "https://x.test/assets/root-Zz99Yy88.js": "window.__reactRouterContext={};",
                "https://x.test/assets/root-Cc11Dd22.css": "--tw-shadow:0;",
            }
        )
        self.assertEqual(sigs, ["react-router-v7", "rolldown", "tailwindcss"])

    def test_13_decompress_gzip_roundtrip(self) -> None:
        raw = b"hello world " * 50
        gz = gzip.compress(raw)
        self.assertEqual(decompress_body(gz, "gzip"), raw)
        self.assertEqual(decompress_body(raw, "identity"), raw)

    def test_14_markdown_renderer_contains_core_sections(self) -> None:
        sample = {
            "base_url": "https://example.test",
            "started_at": "2026-12-29T08:00:00Z",
            "duration_sec": 1.2,
            "network": {"requests": 5, "wire_bytes": 1000, "decoded_bytes": 3000, "transport_errors": 0},
            "summary": {
                "routes_audited": 1,
                "sampled_story_route": None,
                "first_party_assets_fetched": 1,
                "first_party_assets_ok": 1,
                "third_party_scripts": 0,
                "bundler_signatures": ["rolldown"],
                "duplicate_payload_groups": 0,
                "js_total_wire_bytes": 500,
                "js_total_decoded_bytes": 1500,
                "css_total_wire_bytes": 200,
                "css_total_decoded_bytes": 600,
                "third_party_js_wire_bytes": 0,
                "third_party_js_decoded_bytes": 0,
                "third_party_wire_share_pct": 0.0,
                "sourcemaps_referenced": 0,
                "sourcemaps_probed": 1,
                "sourcemaps_exposed": 0,
                "secrets_detected": 0,
                "debugger_statements": 0,
                "console_total": 0,
                "findings_error": 0,
                "findings_warn": 1,
                "findings_info": 0,
            },
            "pareto_top10": [
                {"path": "/assets/a-123456.js", "kind": "js", "vendor": False, "wire_bytes": 500, "decoded_bytes": 1500, "share_pct": 71.4, "immutable": True, "vary": ["accept-encoding"]}
            ],
            "route_budgets": [
                {"route": "/en", "html_wire_bytes": 300, "js_wire_bytes": 500, "css_wire_bytes": 200, "third_party_wire_bytes": 0, "cold_total_wire_bytes": 1000, "inline_script_bytes": 50}
            ],
            "compression_probes": [],
            "sinks": {"app_totals": {"innerHTML": 1}, "vendor_totals": {}},
            "css": [],
            "findings": [{"layer": 5, "severity": "WARN", "code": "app_dom_sink_innerHTML", "target": "/assets/a-123456.js", "message": "1x innerHTML"}],
        }
        md = render_markdown(sample)
        self.assertIn("Top-10 Pareto Assets", md)
        self.assertIn("Per-Route Cold Asset Budgets", md)
        self.assertIn("app_dom_sink_innerHTML", md)

    def test_15_module_script_classified_non_blocking(self) -> None:
        html = '<script type="module" src="https://cdn.example/beacon.js" integrity="sha512-xyz" crossorigin="anonymous"></script>'
        p = HtmlAssetParser()
        p.feed(html)
        self.assertEqual(len(p.scripts), 1)
        is_mod = (p.scripts[0].get("type") or "").strip().lower() == "module"
        self.assertTrue(is_mod)
        self.assertNotIn("async", p.scripts[0])
        self.assertNotIn("defer", p.scripts[0])

    def test_16_tailwind_v4_range_media_breakpoints(self) -> None:
        css = "@media (width>=40rem){.sm\\:flex{display:flex}}@media (width >= 64rem){.lg\\:grid{display:grid}}@media (min-width:768px){.x{display:block}}"
        m = extract_css_metrics(css)
        self.assertEqual(m["breakpoints"], ["40rem", "64rem", "768px"])


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Zero-dependency JS/CSS bundle, source map & supply-chain auditor.")
    ap.add_argument("--base-url", default=DEFAULT_BASE_URL)
    ap.add_argument("--delay", type=float, default=DEFAULT_DELAY)
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    ap.add_argument("--max-assets", type=int, default=DEFAULT_MAX_ASSETS)
    ap.add_argument("--skip-sourcemap-probes", action="store_true")
    ap.add_argument("--skip-third-party", action="store_true")
    ap.add_argument("--json", dest="json_out", default="")
    ap.add_argument("--md", dest="md_out", default="")
    ap.add_argument("--fail-on", choices=("none", "error", "warn", "info"), default="error")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)

    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(AssetBundleAuditSelfTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

    report = run_audit(
        base_url=args.base_url,
        delay=args.delay,
        timeout=args.timeout,
        max_assets=args.max_assets,
        skip_sourcemap_probes=args.skip_sourcemap_probes,
        skip_third_party=args.skip_third_party,
    )
    md = render_markdown(report)
    if args.json_out:
        atomic_write(args.json_out, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    if args.md_out:
        atomic_write(args.md_out, md)
    if not args.md_out:
        sys.stdout.write(md)

    s = report["summary"]
    if args.fail_on == "error" and s["findings_error"] > 0:
        return 2
    if args.fail_on == "warn" and (s["findings_error"] > 0 or s["findings_warn"] > 0):
        return 2
    if args.fail_on == "info" and (s["findings_error"] > 0 or s["findings_warn"] > 0 or s["findings_info"] > 0):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

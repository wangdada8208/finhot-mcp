#!/usr/bin/env python3
"""Audit bilingual internal link graph, redirects, web app manifests, icons, and HTML asset hygiene.

Zero dependencies (Python 3.8+ standard library only). This read-only auditor
builds a bounded, same-origin view of a bilingual site without duplicating
hreflang/JSON-LD/cache/API-contract checks handled by sibling scripts:

  1. Redirect chains & trailing-slash normalization: manual redirect tracing
     (no auto-follow) for every seed and trailing-slash variant; detects loops,
     multi-hop chains, HTTP downgrades, temporary 302/307 redirects on canonical
     routes, and EN/ZH trailing-slash redirect-status asymmetry.
  2. Bounded BFS internal link graph: computes click depth from English and
     Chinese roots separately and combined, in-degree / out-degree distribution,
     dead-end pages, deep pages (> --max-depth), cross-locale content links
     outside explicit language switchers, and potential sitemap orphan URLs.
  3. Internal link target health, fragments & anchor hygiene: checks crawled
     targets for 4xx/5xx/soft-404s, validates same-page #fragment anchors against
     DOM ids, flags internal rel=nofollow/ugc/sponsored, empty anchors, generic
     anchor text, insecure http:// links, and duplicate URL normalization drift.
  4. Web app manifest, favicon, apple-touch-icon & binary image integrity:
     validates <link rel="manifest"> JSON schema (including lang vs start_url
     alignment and every icon's reachability/dimensions), favicon.ico (multi-
     entry ICO header), apple-touch-icon, and pure-stdlib binary dimensions for
     PNG (IHDR), JPEG (SOF), WebP (VP8/VP8L/VP8X), GIF, ICO, and SVG.
  5. HTML semantics, CLS image hygiene, duplicate IDs & static asset weight:
     single-<h1> and heading-level-skip checks, landmarks (<main>/<nav>/<header>/
     <footer>), skip-link check, duplicate DOM ids, <img> missing alt/width/height
     (CLS risk), render-blocking <head> scripts, stylesheet/modulepreload reachability,
     and text-to-HTML ratio.
  6. External outbound link hygiene: host summary, insecure http:// links,
     target="_blank" without rel="noopener", and optional bounded reachability
     probes (--probe-external N) classifying bot-gated 403/429 separately.

Supports --offline-dir for deterministic CI tests, --json output, --strict
(fail on warnings too), --no-fail, and atomic --out writes. Read-only GET only;
HTTPS enforced by default (--allow-http overrides). Never prints credentials.
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import datetime as dt
import hashlib
import html.parser
import http.client
import json
import os
import re
import socket
import struct
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Sequence, Set, Tuple

DEFAULT_BASE = "https://finhot.wangdada8208.xyz"
DEFAULT_TIMEOUT = 20.0
MAX_ALLOWED_TIMEOUT = 60.0
DEFAULT_MAX_PAGES = 40
DEFAULT_MAX_DEPTH = 3
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_MAX_ASSET_PROBES = 40
DEFAULT_MAX_SITEMAP_URLS = 5000
DEFAULT_DELAY = 0.0
MAX_HTML_BYTES = 4 * 1024 * 1024
MAX_ASSET_BYTES = 4 * 1024 * 1024
MAX_SITEMAP_BYTES = 8 * 1024 * 1024
UA = "finhot-mcp-link-graph-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

DEFAULT_ROOTS = ("/", "/zh")
DEFAULT_SEEDS = (
    "/",
    "/en",
    "/zh",
    "/hot",
    "/en/hot",
    "/daily",
    "/en/daily",
    "/weekly",
    "/en/weekly",
    "/monthly",
    "/en/monthly",
    "/topics",
    "/en/topics",
    "/agent",
    "/en/agent",
    "/all",
    "/en/all",
)
DEFAULT_TRAILING_SLASH_PAIRS = (
    ("/en/", "/zh/"),
    ("/en/hot/", "/hot/"),
    ("/en/daily/", "/daily/"),
    ("/en/weekly/", "/weekly/"),
    ("/en/monthly/", "/monthly/"),
    ("/en/topics/", "/topics/"),
    ("/en/agent/", "/agent/"),
    ("/en/all/", "/all/"),
)

VOID_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)
SKIP_TEXT_TAGS = frozenset({"script", "style", "noscript", "template", "svg"})
GENERIC_ANCHORS = frozenset(
    {
        "click here",
        "here",
        "read more",
        "learn more",
        "more",
        "link",
        "this",
        "view more",
        "点击这里",
        "点击此处",
        "这里",
        "查看详情",
        "了解更多",
        "更多",
        "阅读更多",
    }
)
NON_HTML_EXTS = frozenset(
    {
        ".xml",
        ".json",
        ".txt",
        ".md",
        ".opml",
        ".png",
        ".jpg",
        ".jpeg",
        ".webp",
        ".gif",
        ".svg",
        ".ico",
        ".css",
        ".js",
        ".mjs",
        ".woff",
        ".woff2",
        ".pdf",
        ".zip",
        ".webmanifest",
    }
)
NON_PAGE_PREFIXES = (
    "/api/",
    "/og/",
    "/assets/",
    "/.well-known/",
)
SOFT_404_RE = re.compile(
    r"\b(404|page not found|not found|does not exist)\b|页面不存在|找不到页面|未找到",
    re.IGNORECASE,
)
SIZES_RE = re.compile(r"^(\d+)x(\d+)$", re.IGNORECASE)
NON_CONTENT_SCHEMES = frozenset({"mailto", "tel", "javascript", "data", "blob"})
SITEMAP_NS = "http://www.sitemaps.org/schemas/sitemap/0.9"
BOT_GATED_STATUSES = frozenset({401, 403, 406, 429})
POST_ONLY_PATHS = frozenset({"/api/mcp"})
SKIP_DYNAMIC_PREFIXES = ("/api/img-proxy",)
SVG_VIEWBOX_RE = re.compile(
    r"viewBox\s*=\s*[\"']\s*[-+]?[\d.]+\s+[-+]?[\d.]+\s+([\d.]+)\s+([\d.]+)\s*[\"']",
    re.IGNORECASE,
)
SVG_WIDTH_RE = re.compile(r"<svg\b[^>]*\bwidth\s*=\s*[\"']\s*([\d.]+)(?:px)?\s*[\"']", re.IGNORECASE)
SVG_HEIGHT_RE = re.compile(r"<svg\b[^>]*\bheight\s*=\s*[\"']\s*([\d.]+)(?:px)?\s*[\"']", re.IGNORECASE)
EN_ROUTE_ROOT_EXACT = frozenset({"/", "/en"})
ZH_EXACT_ROUTES = frozenset({"/zh", "/hot", "/daily", "/weekly", "/monthly", "/topics", "/agent", "/all"})
ZH_PREFIX_ROUTES = ("/zh/", "/hot/", "/daily/", "/weekly/", "/monthly/", "/topics/", "/agent/", "/all/", "/story/", "/stories/", "/topic/")
NON_HTML_EXACT_PATHS = frozenset(
    {
        "/feed.xml",
        "/atom.xml",
        "/robots.txt",
        "/sitemap.xml",
        "/llms.txt",
        "/llms-full.txt",
        "/openapi-v1.json",
        "/apis.json",
        "/favicon.ico",
        "/manifest.webmanifest",
        "/site.webmanifest",
        "/apple-touch-icon.png",
        "/apple-icon.png",
        "/icon.png",
        "/icon-192.png",
    }
)


@dataclasses.dataclass
class Finding:
    severity: str  # ERROR, WARN, INFO
    layer: str
    code: str
    message: str
    target: str = ""
    evidence: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "severity": self.severity,
            "layer": self.layer,
            "code": self.code,
            "message": self.message,
        }
        if self.target:
            out["target"] = self.target
        if self.evidence:
            out["evidence"] = self.evidence
        return out


@dataclasses.dataclass
class HttpResponse:
    url: str
    status: int
    headers: Dict[str, str]
    body: bytes
    elapsed_ms: float
    truncated: bool = False
    error: Optional[str] = None

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    @property
    def content_type(self) -> str:
        return self.header("content-type").split(";", 1)[0].strip().lower()


@dataclasses.dataclass
class RedirectTrace:
    start_url: str
    final_url: str
    hops: List[Dict[str, Any]]
    final_response: Optional[HttpResponse]
    loop_detected: bool = False
    max_hops_exceeded: bool = False
    http_downgrade: bool = False
    error: Optional[str] = None


@dataclasses.dataclass
class AnchorInfo:
    href: str
    rel: List[str]
    target: str
    text: str
    aria_label: str
    title: str
    hreflang: str
    lang: str
    has_img_alt: bool
    has_img: bool
    in_nav: bool
    in_header: bool
    in_footer: bool
    in_switcher_context: bool


@dataclasses.dataclass
class LinkTagInfo:
    rel: List[str]
    href: str
    link_type: str
    sizes: str
    hreflang: str
    in_head: bool


@dataclasses.dataclass
class ImgInfo:
    src: str
    has_alt: bool
    alt: str
    has_width: bool
    has_height: bool
    loading: str
    decoding: str


@dataclasses.dataclass
class ScriptInfo:
    src: str
    script_type: str
    is_async: bool
    is_defer: bool
    in_head: bool
    inline_bytes: int


@dataclasses.dataclass
class ParsedPage:
    url: str
    html_lang: str
    base_href: str
    title: str
    canonical: str
    raw_bytes: int
    visible_text_bytes: int
    inline_style_bytes: int
    inline_script_bytes: int
    headings: List[Tuple[int, str]]
    landmarks: Dict[str, int]
    ids: Dict[str, int]
    anchors: List[AnchorInfo]
    link_tags: List[LinkTagInfo]
    images: List[ImgInfo]
    scripts: List[ScriptInfo]
    has_skip_link: bool
    meta_robots: str
    is_soft_404: bool


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _normalize_headers(headers: Any) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if isinstance(headers, dict):
        for k, v in headers.items():
            out[str(k).lower()] = str(v)
    elif hasattr(headers, "items"):
        for k, v in headers.items():
            lk = str(k).lower()
            if lk in out:
                out[lk] = f"{out[lk]}, {v}"
            else:
                out[lk] = str(v)
    return out


class Fetcher:
    """Bounded read-only HTTP GET fetcher with offline fixture support."""

    def __init__(
        self,
        base_url: str,
        timeout: float = DEFAULT_TIMEOUT,
        allow_http: bool = False,
        delay: float = DEFAULT_DELAY,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        offline_dir: Optional[str] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        parsed = urllib.parse.urlparse(self.base_url)
        self.scheme = parsed.scheme.lower()
        self.host = parsed.netloc.lower()
        if self.scheme not in ("https", "http"):
            raise ValueError(f"Unsupported URL scheme: {self.scheme!r}")
        if self.scheme == "http" and not allow_http:
            raise ValueError("HTTP targets require --allow-http (HTTPS enforced by default)")
        self.allow_http = allow_http
        self.timeout = max(1.0, min(float(timeout), MAX_ALLOWED_TIMEOUT))
        self.delay = max(0.0, float(delay))
        self.max_redirects = max(1, int(max_redirects))
        self.offline_dir = offline_dir
        self._last_req_ts = 0.0
        self._opener = urllib.request.build_opener(_NoRedirectHandler())
        self.request_count = 0
        self.bytes_read = 0
        self.status_counts: Dict[str, int] = collections.Counter()
        self.latencies_ms: List[float] = []
        self._cache: Dict[str, Tuple[int, HttpResponse]] = {}
        self._fixtures: Dict[str, Dict[str, Any]] = {}
        if offline_dir:
            self._load_offline_fixtures(offline_dir)

    def _load_offline_fixtures(self, offline_dir: str) -> None:
        manifest_path = os.path.join(offline_dir, "fixtures.json")
        if not os.path.isfile(manifest_path):
            raise FileNotFoundError(f"Offline fixtures.json not found in {offline_dir}")
        with open(manifest_path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        if not isinstance(raw, dict):
            raise ValueError("fixtures.json must be a JSON object mapping URL/path -> response")
        for key, spec in raw.items():
            if not isinstance(spec, dict):
                raise ValueError(f"Fixture entry for {key!r} must be an object")
            self._fixtures[key] = spec
            if key.startswith("/"):
                self._fixtures[self.base_url + key] = spec

    def _lookup_fixture(self, url: str) -> Optional[HttpResponse]:
        parsed = urllib.parse.urlparse(url)
        candidates = [url]
        path_q = parsed.path or "/"
        if parsed.query:
            path_q = f"{path_q}?{parsed.query}"
        if f"{parsed.scheme}://{parsed.netloc}".lower() == self.base_url.lower():
            candidates.append(path_q)
        for cand in candidates:
            spec = self._fixtures.get(cand)
            if spec is None:
                continue
            status = int(spec.get("status", 200))
            hdrs = _normalize_headers(spec.get("headers", {}))
            if "body_file" in spec:
                bf = os.path.join(self.offline_dir or "", str(spec["body_file"]))
                with open(bf, "rb") as fh:
                    body = fh.read()
            elif "body_hex" in spec:
                body = bytes.fromhex(str(spec["body_hex"]))
            elif "body" in spec:
                val = spec["body"]
                body = val if isinstance(val, bytes) else str(val).encode("utf-8")
            else:
                body = b""
            return HttpResponse(url=url, status=status, headers=hdrs, body=body, elapsed_ms=1.0)
        return None

    def get(self, url: str, max_bytes: int = MAX_HTML_BYTES, use_cache: bool = True) -> HttpResponse:
        if use_cache and url in self._cache:
            cached_limit, cached_resp = self._cache[url]
            if not cached_resp.truncated or max_bytes <= cached_limit:
                return cached_resp
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme.lower() not in ("https", "http"):
            return HttpResponse(url=url, status=0, headers={}, body=b"", elapsed_ms=0.0, error="unsupported_scheme")
        if parsed.scheme.lower() == "http" and not self.allow_http and self.offline_dir is None:
            return HttpResponse(url=url, status=0, headers={}, body=b"", elapsed_ms=0.0, error="http_disallowed")

        if self.offline_dir is not None:
            resp = self._lookup_fixture(url)
            if resp is None:
                resp = HttpResponse(
                    url=url,
                    status=404,
                    headers={"content-type": "text/plain"},
                    body=b"fixture_missing",
                    elapsed_ms=0.5,
                    error="fixture_missing",
                )
            self.request_count += 1
            self.bytes_read += len(resp.body)
            self.status_counts[str(resp.status)] += 1
            self.latencies_ms.append(resp.elapsed_ms)
            if use_cache:
                self._cache[url] = (max_bytes, resp)
            return resp

        if self.delay > 0:
            wait = self.delay - (time.monotonic() - self._last_req_ts)
            if wait > 0:
                time.sleep(wait)
        self._last_req_ts = time.monotonic()

        req = urllib.request.Request(url, method="GET", headers={"User-Agent": UA, "Accept": "*/*"})
        t0 = time.monotonic()
        truncated = False
        error: Optional[str] = None
        try:
            with self._opener.open(req, timeout=self.timeout) as resp_obj:
                status = int(resp_obj.status)
                hdrs = _normalize_headers(resp_obj.headers)
                raw = resp_obj.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    raw = raw[:max_bytes]
                    truncated = True
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            hdrs = _normalize_headers(exc.headers)
            try:
                raw = exc.read(min(max_bytes, 65536))
            except Exception:
                raw = b""
        except (urllib.error.URLError, socket.timeout, http.client.HTTPException, OSError) as exc:
            status = 0
            hdrs = {}
            raw = b""
            error = f"{type(exc).__name__}: {exc}"
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        self.request_count += 1
        self.bytes_read += len(raw)
        self.status_counts[str(status)] += 1
        self.latencies_ms.append(elapsed_ms)
        result = HttpResponse(
            url=url,
            status=status,
            headers=hdrs,
            body=raw,
            elapsed_ms=round(elapsed_ms, 2),
            truncated=truncated,
            error=error,
        )
        if use_cache:
            self._cache[url] = (max_bytes, result)
        return result

    def trace_redirects(self, start_url: str, max_bytes: int = MAX_HTML_BYTES) -> RedirectTrace:
        hops: List[Dict[str, Any]] = []
        seen: Set[str] = set()
        current = start_url
        loop_detected = False
        max_hops_exceeded = False
        http_downgrade = False

        for _ in range(self.max_redirects + 1):
            if current in seen:
                loop_detected = True
                return RedirectTrace(
                    start_url=start_url,
                    final_url=current,
                    hops=hops,
                    final_response=None,
                    loop_detected=True,
                    http_downgrade=http_downgrade,
                    error="redirect_loop",
                )
            seen.add(current)
            resp = self.get(current, max_bytes=max_bytes)
            if resp.status in (301, 302, 303, 307, 308):
                location = resp.header("location").strip()
                if not location:
                    hops.append({"url": current, "status": resp.status, "location": ""})
                    return RedirectTrace(
                        start_url=start_url,
                        final_url=current,
                        hops=hops,
                        final_response=resp,
                        error="redirect_without_location",
                    )
                next_url = urllib.parse.urljoin(current, location)
                hops.append({"url": current, "status": resp.status, "location": next_url})
                if (
                    urllib.parse.urlparse(current).scheme.lower() == "https"
                    and urllib.parse.urlparse(next_url).scheme.lower() == "http"
                ):
                    http_downgrade = True
                current = next_url
                if len(hops) > self.max_redirects:
                    max_hops_exceeded = True
                    return RedirectTrace(
                        start_url=start_url,
                        final_url=current,
                        hops=hops,
                        final_response=resp,
                        max_hops_exceeded=True,
                        http_downgrade=http_downgrade,
                        error="max_redirects_exceeded",
                    )
                continue
            return RedirectTrace(
                start_url=start_url,
                final_url=current,
                hops=hops,
                final_response=resp,
                loop_detected=loop_detected,
                max_hops_exceeded=max_hops_exceeded,
                http_downgrade=http_downgrade,
                error=resp.error,
            )

        return RedirectTrace(
            start_url=start_url,
            final_url=current,
            hops=hops,
            final_response=None,
            max_hops_exceeded=True,
            http_downgrade=http_downgrade,
            error="max_redirects_exceeded",
        )


def parse_image_dimensions(data: bytes, content_type: str = "") -> Dict[str, Any]:
    """Pure-stdlib binary dimension parser for PNG, JPEG, WebP, GIF, ICO, and SVG."""
    if not data:
        return {"format": "empty", "width": None, "height": None}

    # PNG: 8-byte signature + IHDR chunk
    if len(data) >= 24 and data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
        width, height = struct.unpack(">II", data[16:24])
        return {"format": "png", "width": width, "height": height}

    # GIF: GIF87a / GIF89a
    if len(data) >= 10 and data[:6] in (b"GIF87a", b"GIF89a"):
        width, height = struct.unpack("<HH", data[6:10])
        return {"format": "gif", "width": width, "height": height}

    # WebP: RIFF....WEBP (VP8L header is 25 bytes; VP8X/VP8 need 30 bytes)
    if len(data) >= 25 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        chunk = data[12:16]
        if chunk == b"VP8X" and len(data) >= 30:
            width = 1 + int.from_bytes(data[24:27], "little")
            height = 1 + int.from_bytes(data[27:30], "little")
            return {"format": "webp", "subtype": "VP8X", "width": width, "height": height}
        if chunk == b"VP8L" and len(data) >= 25 and data[20] == 0x2F:
            bits = int.from_bytes(data[21:25], "little")
            width = (bits & 0x3FFF) + 1
            height = ((bits >> 14) & 0x3FFF) + 1
            return {"format": "webp", "subtype": "VP8L", "width": width, "height": height}
        if chunk == b"VP8 " and len(data) >= 30 and data[23:26] == b"\x9d\x01\x2a":
            width = struct.unpack("<H", data[26:28])[0] & 0x3FFF
            height = struct.unpack("<H", data[28:30])[0] & 0x3FFF
            return {"format": "webp", "subtype": "VP8", "width": width, "height": height}
        return {"format": "webp", "width": None, "height": None}

    # JPEG: SOI + scan markers for SOF
    if len(data) >= 4 and data[:2] == b"\xff\xd8":
        i = 2
        n = len(data)
        sof_markers = {
            0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
            0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF,
        }
        while i + 1 < n:
            if data[i] != 0xFF:
                i += 1
                continue
            while i < n and data[i] == 0xFF:
                i += 1
            if i >= n:
                break
            marker = data[i]
            i += 1
            if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7 or marker == 0x01:
                continue
            if i + 2 > n:
                break
            seg_len = struct.unpack(">H", data[i : i + 2])[0]
            if seg_len < 2 or i + seg_len > n:
                break
            if marker in sof_markers and seg_len >= 7:
                height, width = struct.unpack(">HH", data[i + 3 : i + 7])
                return {"format": "jpeg", "width": width, "height": height}
            i += seg_len
        return {"format": "jpeg", "width": None, "height": None}

    # ICO: ICONDIR (0, 1, count) + ICONDIRENTRY array (16 bytes each)
    if len(data) >= 6 and data[:4] == b"\x00\x00\x01\x00":
        count = struct.unpack("<H", data[4:6])[0]
        if 0 < count <= 64 and len(data) >= 6 + count * 16:
            sizes: List[Tuple[int, int]] = []
            for idx in range(count):
                off = 6 + idx * 16
                w = data[off] or 256
                h = data[off + 1] or 256
                sizes.append((w, h))
            max_w = max(w for w, _ in sizes)
            max_h = max(h for _, h in sizes)
            return {
                "format": "ico",
                "width": max_w,
                "height": max_h,
                "entries": [f"{w}x{h}" for w, h in sizes],
                "count": count,
            }

    # SVG (text check)
    head_txt = data[:4096].decode("utf-8", errors="ignore")
    if "svg" in content_type.lower() or "<svg" in head_txt.lower():
        vb = SVG_VIEWBOX_RE.search(head_txt)
        wm = SVG_WIDTH_RE.search(head_txt)
        hm = SVG_HEIGHT_RE.search(head_txt)
        if wm and hm:
            return {
                "format": "svg",
                "width": int(round(float(wm.group(1)))),
                "height": int(round(float(hm.group(1)))),
            }
        if vb:
            return {
                "format": "svg",
                "width": int(round(float(vb.group(1)))),
                "height": int(round(float(vb.group(2)))),
            }
        return {"format": "svg", "width": None, "height": None}

    return {"format": "unknown", "width": None, "height": None}


class _PageHTMLParser(html.parser.HTMLParser):
    """Lightweight stdlib HTML parser capturing graph, manifest, semantics, and asset signals."""

    def __init__(self, url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.url = url
        self.html_lang = ""
        self.base_href = ""
        self.title_parts: List[str] = []
        self.canonical = ""
        self.meta_robots = ""
        self.in_head = False
        self.in_title = False
        self.in_script = False
        self.in_style = False
        self.skip_text_depth = 0
        self._noscript_depth = 0
        self.visible_text_bytes = 0
        self.inline_style_bytes = 0
        self.inline_script_bytes = 0
        self.headings: List[Tuple[int, str]] = []
        self._current_heading: Optional[Tuple[int, List[str]]] = None
        self.landmarks: Dict[str, int] = {"main": 0, "nav": 0, "header": 0, "footer": 0}
        self.ids: Dict[str, int] = collections.Counter()
        self.anchors: List[AnchorInfo] = []
        self.link_tags: List[LinkTagInfo] = []
        self.images: List[ImgInfo] = []
        self.scripts: List[ScriptInfo] = []
        self._current_script: Optional[Dict[str, Any]] = None
        self._anchor_stack: List[Dict[str, Any]] = []
        self._tag_stack: List[str] = []
        self._switcher_depth = 0
        self._tag_switcher_marks: List[bool] = []
        self._nav_depth = 0
        self._header_depth = 0
        self._footer_depth = 0

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}

        dom_id = attr_map.get("id", "").strip()
        if dom_id:
            self.ids[dom_id] += 1

        if t == "html" and not self.html_lang:
            self.html_lang = attr_map.get("lang", "").strip()
        elif t == "head":
            self.in_head = True
        elif t == "base" and not self.base_href:
            self.base_href = attr_map.get("href", "").strip()
        elif t == "title" and self.in_head:
            self.in_title = True
        elif t == "meta":
            name = attr_map.get("name", "").strip().lower()
            if name == "robots":
                self.meta_robots = attr_map.get("content", "").strip()
        elif t == "link":
            rel = [x for x in attr_map.get("rel", "").lower().split() if x]
            href = attr_map.get("href", "").strip()
            if "canonical" in rel and href and not self.canonical:
                self.canonical = href
            self.link_tags.append(
                LinkTagInfo(
                    rel=rel,
                    href=href,
                    link_type=attr_map.get("type", "").strip().lower(),
                    sizes=attr_map.get("sizes", "").strip(),
                    hreflang=attr_map.get("hreflang", "").strip(),
                    in_head=self.in_head,
                )
            )
        elif t == "img":
            has_alt = "alt" in attr_map
            alt_text = attr_map.get("alt", "").strip()
            self.images.append(
                ImgInfo(
                    src=attr_map.get("src", "").strip(),
                    has_alt=has_alt,
                    alt=alt_text,
                    has_width=bool(attr_map.get("width", "").strip()),
                    has_height=bool(attr_map.get("height", "").strip()),
                    loading=attr_map.get("loading", "").strip().lower(),
                    decoding=attr_map.get("decoding", "").strip().lower(),
                )
            )
            if self._anchor_stack:
                self._anchor_stack[-1]["has_img"] = True
                if alt_text:
                    self._anchor_stack[-1]["has_img_alt"] = True
        elif t == "script":
            self.in_script = True
            self._current_script = {
                "src": attr_map.get("src", "").strip(),
                "script_type": attr_map.get("type", "").strip().lower(),
                "is_async": "async" in attr_map,
                "is_defer": "defer" in attr_map,
                "in_head": self.in_head,
                "inline_bytes": 0,
            }
        elif t == "style":
            self.in_style = True

        if t in self.landmarks:
            self.landmarks[t] += 1
        if t == "nav":
            self._nav_depth += 1
        elif t == "header":
            self._header_depth += 1
        elif t == "footer":
            self._footer_depth += 1

        if t in ("h1", "h2", "h3", "h4", "h5", "h6") and self._current_heading is None:
            self._current_heading = (int(t[1]), [])

        is_switcher = self._is_switcher_marker(attr_map)
        if t == "a":
            self._anchor_stack.append(
                {
                    "href": attr_map.get("href", "").strip(),
                    "rel": [x for x in attr_map.get("rel", "").lower().split() if x],
                    "target": attr_map.get("target", "").strip().lower(),
                    "text_parts": [],
                    "aria_label": attr_map.get("aria-label", "").strip(),
                    "title": attr_map.get("title", "").strip(),
                    "hreflang": attr_map.get("hreflang", "").strip(),
                    "lang": attr_map.get("lang", "").strip(),
                    "has_img_alt": False,
                    "has_img": False,
                    "in_nav": self._nav_depth > 0,
                    "in_header": self._header_depth > 0,
                    "in_footer": self._footer_depth > 0,
                    "in_switcher_context": self._switcher_depth > 0 or is_switcher,
                }
            )

        if t == "noscript":
            self._noscript_depth += 1
        if t not in VOID_TAGS:
            self._tag_stack.append(t)
            self._tag_switcher_marks.append(is_switcher)
            if is_switcher:
                self._switcher_depth += 1
            if t in SKIP_TEXT_TAGS:
                self.skip_text_depth += 1

    def _is_switcher_marker(self, attr_map: Dict[str, str]) -> bool:
        cls = attr_map.get("class", "").lower()
        aria = attr_map.get("aria-label", "").lower()
        testid = attr_map.get("data-testid", "").lower()
        if any(tok in cls for tok in ("lang-switch", "language-switch", "locale-switch")):
            return True
        if any(tok in aria for tok in ("language", "切换语言", "语言切换")):
            return True
        if any(tok in testid for tok in ("lang-switch", "locale-switch")):
            return True
        return False

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() not in VOID_TAGS:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "head":
            self.in_head = False
        elif t == "title":
            self.in_title = False
        elif t == "script":
            self.in_script = False
            if self._current_script is not None:
                self.scripts.append(ScriptInfo(**self._current_script))
                self._current_script = None
        elif t == "style":
            self.in_style = False
        elif t == "a" and self._anchor_stack:
            raw = self._anchor_stack.pop()
            text = " ".join("".join(raw["text_parts"]).split())
            self.anchors.append(
                AnchorInfo(
                    href=raw["href"],
                    rel=raw["rel"],
                    target=raw["target"],
                    text=text,
                    aria_label=raw["aria_label"],
                    title=raw["title"],
                    hreflang=raw["hreflang"],
                    lang=raw["lang"],
                    has_img_alt=raw["has_img_alt"],
                    has_img=raw["has_img"],
                    in_nav=raw["in_nav"],
                    in_header=raw["in_header"],
                    in_footer=raw["in_footer"],
                    in_switcher_context=raw["in_switcher_context"],
                )
            )
        elif t in ("h1", "h2", "h3", "h4", "h5", "h6") and self._current_heading is not None:
            lvl, parts = self._current_heading
            if lvl == int(t[1]):
                self.headings.append((lvl, " ".join("".join(parts).split())))
                self._current_heading = None

        if t == "nav" and self._nav_depth > 0:
            self._nav_depth -= 1
        elif t == "header" and self._header_depth > 0:
            self._header_depth -= 1
        elif t == "footer" and self._footer_depth > 0:
            self._footer_depth -= 1

        if self._tag_stack and t in self._tag_stack:
            while self._tag_stack:
                popped = self._tag_stack.pop()
                if popped == "noscript" and self._noscript_depth > 0:
                    self._noscript_depth -= 1
                if popped in SKIP_TEXT_TAGS and self.skip_text_depth > 0:
                    self.skip_text_depth -= 1
                if self._tag_switcher_marks:
                    was_sw = self._tag_switcher_marks.pop()
                    if was_sw and self._switcher_depth > 0:
                        self._switcher_depth -= 1
                if popped == t:
                    break

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
        if self.in_script:
            b = len(data.encode("utf-8", errors="ignore"))
            self.inline_script_bytes += b
            if self._current_script is not None and not self._current_script["src"]:
                self._current_script["inline_bytes"] += b
            return
        if self.in_style:
            self.inline_style_bytes += len(data.encode("utf-8", errors="ignore"))
            return
        if self.skip_text_depth > 0:
            # Capture anchor text inside <noscript> fallback links without counting it toward visible_text_bytes
            if self._noscript_depth > 0 and self._anchor_stack:
                self._anchor_stack[-1]["text_parts"].append(data)
            return
        stripped = data.strip()
        if stripped:
            self.visible_text_bytes += len(stripped.encode("utf-8", errors="ignore"))
        if self._current_heading is not None:
            self._current_heading[1].append(data)
        if self._anchor_stack:
            self._anchor_stack[-1]["text_parts"].append(data)

    def finalize(self, raw_bytes: int) -> ParsedPage:
        # Flush any unclosed anchor/heading
        while self._anchor_stack:
            raw = self._anchor_stack.pop()
            text = " ".join("".join(raw["text_parts"]).split())
            self.anchors.append(
                AnchorInfo(
                    href=raw["href"],
                    rel=raw["rel"],
                    target=raw["target"],
                    text=text,
                    aria_label=raw["aria_label"],
                    title=raw["title"],
                    hreflang=raw["hreflang"],
                    lang=raw["lang"],
                    has_img_alt=raw["has_img_alt"],
                    has_img=raw["has_img"],
                    in_nav=raw["in_nav"],
                    in_header=raw["in_header"],
                    in_footer=raw["in_footer"],
                    in_switcher_context=raw["in_switcher_context"],
                )
            )
        if self._current_heading is not None:
            lvl, parts = self._current_heading
            self.headings.append((lvl, " ".join("".join(parts).split())))
            self._current_heading = None

        title = " ".join("".join(self.title_parts).split())
        h1_text = " ".join(txt for lvl, txt in self.headings if lvl == 1)
        is_soft_404 = bool(SOFT_404_RE.search(title) or (h1_text and SOFT_404_RE.search(h1_text)))
        has_skip = any(
            a.href.startswith("#")
            and len(a.href) > 1
            and a.href[1:] in self.ids
            and (
                "skip" in a.text.lower()
                or "skip" in a.aria_label.lower()
                or "正文" in a.text
                or "主内容" in a.text
                or a.href.lower() in ("#main", "#content", "#main-content")
            )
            for a in self.anchors
        )
        return ParsedPage(
            url=self.url,
            html_lang=self.html_lang,
            base_href=self.base_href,
            title=title,
            canonical=self.canonical,
            raw_bytes=raw_bytes,
            visible_text_bytes=self.visible_text_bytes,
            inline_style_bytes=self.inline_style_bytes,
            inline_script_bytes=self.inline_script_bytes,
            headings=self.headings,
            landmarks=dict(self.landmarks),
            ids=dict(self.ids),
            anchors=self.anchors,
            link_tags=self.link_tags,
            images=self.images,
            scripts=self.scripts,
            has_skip_link=has_skip,
            meta_robots=self.meta_robots,
            is_soft_404=is_soft_404,
        )


def parse_html_page(url: str, body: bytes) -> ParsedPage:
    text = body.decode("utf-8", errors="replace")
    parser = _PageHTMLParser(url)
    parser.feed(text)
    parser.close()
    return parser.finalize(len(body))


def classify_locale_from_path(path: str) -> str:
    """Classify FinHot URL path as 'en', 'zh', or 'neutral'."""
    p = path or "/"
    if p in EN_ROUTE_ROOT_EXACT or p.startswith("/en/"):
        return "en"
    if p in ZH_EXACT_ROUTES or p.startswith(ZH_PREFIX_ROUTES):
        return "zh"
    return "neutral"


def is_html_crawlable_path(path: str) -> bool:
    if not path:
        return True
    low = path.lower()
    if low in NON_HTML_EXACT_PATHS:
        return False
    if any(low.startswith(pref) for pref in NON_PAGE_PREFIXES):
        return False
    _, ext = os.path.splitext(low)
    if ext in NON_HTML_EXTS:
        return False
    return True


def strip_fragment(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, parsed.query, ""))


def normalize_compare_key(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    path = parsed.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]
    return urllib.parse.urlunparse(
        (parsed.scheme.lower(), parsed.netloc.lower(), path.lower(), "", parsed.query, "")
    )


def resolve_href(page_url: str, base_href: str, raw_href: str) -> Tuple[Optional[str], str]:
    """Return (resolved_url_or_None, kind) where kind is 'fragment'|'ignore'|'url'."""
    href = raw_href.strip()
    if not href:
        return None, "ignore"
    if href.startswith("#"):
        return href, "fragment"
    parsed = urllib.parse.urlparse(href)
    if parsed.scheme and parsed.scheme.lower() in NON_CONTENT_SCHEMES:
        return None, "ignore"
    effective_base = urllib.parse.urljoin(page_url, base_href) if base_href else page_url
    return urllib.parse.urljoin(effective_base, href), "url"


def _same_origin(url: str, base_host: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    return parsed.netloc.lower() == base_host.lower()


def _parse_sitemap_urls(fetcher: Fetcher, sitemap_url: str, max_urls: int) -> Tuple[List[str], List[str], List[str]]:
    """Bounded sitemap index / urlset reader returning (urls, child_sitemaps, errors)."""
    urls: List[str] = []
    children: List[str] = []
    errors: List[str] = []
    seen_sitemaps: Set[str] = set()
    queue: Deque[str] = collections.deque([sitemap_url])

    while queue and len(urls) < max_urls:
        cur = queue.popleft()
        if cur in seen_sitemaps:
            continue
        seen_sitemaps.add(cur)
        resp = fetcher.get(cur, max_bytes=MAX_SITEMAP_BYTES)
        if resp.status != 200:
            errors.append(f"{cur}: HTTP {resp.status}")
            continue
        if resp.body.lstrip().startswith(b"<!DOCTYPE"):
            errors.append(f"{cur}: rejected DTD")
            continue
        try:
            root = ET.fromstring(resp.body)
        except ET.ParseError as exc:
            errors.append(f"{cur}: XML parse error {exc}")
            continue
        tag_local = root.tag.split("}")[-1].lower()
        if tag_local == "sitemapindex":
            for sm in root.findall(f".//{{{SITEMAP_NS}}}sitemap/{{{SITEMAP_NS}}}loc"):
                if sm.text:
                    child = sm.text.strip()
                    children.append(child)
                    queue.append(child)
            if not children:
                for sm in root.findall(".//sitemap/loc"):
                    if sm.text:
                        child = sm.text.strip()
                        children.append(child)
                        queue.append(child)
        elif tag_local == "urlset":
            locs = root.findall(f".//{{{SITEMAP_NS}}}url/{{{SITEMAP_NS}}}loc")
            if not locs:
                locs = root.findall(".//url/loc")
            for loc in locs:
                if loc.text:
                    urls.append(strip_fragment(loc.text.strip()))
                    if len(urls) >= max_urls:
                        break
        else:
            errors.append(f"{cur}: unexpected root tag {root.tag}")
    return urls, children, errors


def _validate_manifest(
    fetcher: Fetcher,
    manifest_url: str,
    expected_locale: str,
    findings: List[Finding],
    base_host: str,
) -> Dict[str, Any]:
    trace = fetcher.trace_redirects(manifest_url, max_bytes=256 * 1024)
    resp = trace.final_response
    result: Dict[str, Any] = {
        "url": manifest_url,
        "status": resp.status if resp else 0,
        "finalUrl": trace.final_url,
        "hops": trace.hops,
        "validJson": False,
        "icons": [],
    }
    if not resp or resp.status != 200:
        findings.append(
            Finding(
                "ERROR",
                "assets_manifest",
                "manifest_unreachable",
                f"Web app manifest {manifest_url} returned HTTP {result['status']}.",
                manifest_url,
            )
        )
        return result

    ct = resp.content_type
    if ct not in ("application/manifest+json", "application/json"):
        findings.append(
            Finding(
                "WARN",
                "assets_manifest",
                "manifest_content_type",
                f"Manifest Content-Type is {ct!r}; expected application/manifest+json.",
                manifest_url,
            )
        )
    try:
        data = json.loads(resp.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        findings.append(
            Finding(
                "ERROR",
                "assets_manifest",
                "manifest_invalid_json",
                f"Manifest is not valid UTF-8 JSON: {exc}",
                manifest_url,
            )
        )
        return result

    if not isinstance(data, dict):
        findings.append(
            Finding("ERROR", "assets_manifest", "manifest_not_object", "Manifest root must be a JSON object.", manifest_url)
        )
        return result

    result["validJson"] = True
    for req_field in ("name", "short_name", "start_url", "display", "icons"):
        if not data.get(req_field):
            findings.append(
                Finding(
                    "WARN",
                    "assets_manifest",
                    "manifest_missing_field",
                    f"Manifest missing recommended field '{req_field}'.",
                    manifest_url,
                )
            )
    result["lang"] = data.get("lang")
    result["start_url"] = data.get("start_url")
    result["scope"] = data.get("scope")
    result["display"] = data.get("display")
    result["theme_color"] = data.get("theme_color")
    result["background_color"] = data.get("background_color")

    # Locale alignment between manifest lang, expected page locale, and start_url
    m_lang = str(data.get("lang") or "").lower()
    start_url = str(data.get("start_url") or "")
    start_abs = urllib.parse.urljoin(trace.final_url, start_url) if start_url else ""
    if start_abs and _same_origin(start_abs, base_host):
        start_path = urllib.parse.urlparse(start_abs).path or "/"
        start_loc = classify_locale_from_path(start_path)
        if expected_locale in ("en", "zh") and start_loc in ("en", "zh") and start_loc != expected_locale:
            findings.append(
                Finding(
                    "WARN",
                    "assets_manifest",
                    "manifest_locale_mismatch",
                    f"Manifest {manifest_url} served on {expected_locale} page starts at {start_path} ({start_loc}).",
                    manifest_url,
                    {"expectedLocale": expected_locale, "startUrl": start_url, "manifestLang": data.get("lang")},
                )
            )
        if m_lang.startswith("zh") and start_loc == "en":
            findings.append(
                Finding(
                    "WARN",
                    "assets_manifest",
                    "manifest_lang_start_mismatch",
                    f"Manifest lang={data.get('lang')!r} conflicts with EN start_url={start_url!r}.",
                    manifest_url,
                )
            )
        if m_lang.startswith("en") and start_loc == "zh":
            findings.append(
                Finding(
                    "WARN",
                    "assets_manifest",
                    "manifest_lang_start_mismatch",
                    f"Manifest lang={data.get('lang')!r} conflicts with ZH start_url={start_url!r}.",
                    manifest_url,
                )
            )
        st_trace = fetcher.trace_redirects(start_abs, max_bytes=64 * 1024)
        st_status = st_trace.final_response.status if st_trace.final_response else 0
        result["startUrlStatus"] = st_status
        if st_status != 200:
            findings.append(
                Finding(
                    "ERROR",
                    "assets_manifest",
                    "manifest_start_url_broken",
                    f"Manifest start_url {start_abs} returned HTTP {st_status}.",
                    manifest_url,
                )
            )

    icons = data.get("icons")
    if isinstance(icons, list):
        for icon in icons:
            if not isinstance(icon, dict):
                continue
            src = str(icon.get("src") or "").strip()
            declared_sizes = str(icon.get("sizes") or "").strip()
            icon_url = urllib.parse.urljoin(trace.final_url, src)
            i_trace = fetcher.trace_redirects(icon_url, max_bytes=MAX_ASSET_BYTES)
            i_resp = i_trace.final_response
            entry: Dict[str, Any] = {
                "src": src,
                "url": icon_url,
                "declaredSizes": declared_sizes,
                "declaredType": icon.get("type"),
                "status": i_resp.status if i_resp else 0,
                "bytes": len(i_resp.body) if i_resp else 0,
            }
            if not i_resp or i_resp.status != 200:
                findings.append(
                    Finding(
                        "ERROR",
                        "assets_manifest",
                        "manifest_icon_broken",
                        f"Manifest icon {icon_url} returned HTTP {entry['status']}.",
                        manifest_url,
                        entry,
                    )
                )
            else:
                dims = parse_image_dimensions(i_resp.body, i_resp.content_type)
                entry["contentType"] = i_resp.content_type
                entry["decoded"] = dims
                if dims["format"] in ("empty", "unknown"):
                    findings.append(
                        Finding(
                            "ERROR",
                            "assets_manifest",
                            "manifest_icon_invalid_binary",
                            f"Manifest icon {icon_url} could not be decoded as a valid image.",
                            manifest_url,
                            entry,
                        )
                    )
                sm = SIZES_RE.match(declared_sizes)
                if sm and dims.get("width") and dims.get("height"):
                    exp_w, exp_h = int(sm.group(1)), int(sm.group(2))
                    if (dims["width"], dims["height"]) != (exp_w, exp_h):
                        findings.append(
                            Finding(
                                "ERROR",
                                "assets_manifest",
                                "manifest_icon_size_mismatch",
                                f"Manifest icon {icon_url} declares {declared_sizes} but binary header is {dims['width']}x{dims['height']}.",
                                manifest_url,
                                entry,
                            )
                        )
            result["icons"].append(entry)
    return result


def run_audit(
    base_url: str,
    roots: Sequence[str] = DEFAULT_ROOTS,
    seeds: Sequence[str] = DEFAULT_SEEDS,
    trailing_slash_pairs: Sequence[Tuple[str, str]] = DEFAULT_TRAILING_SLASH_PAIRS,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_asset_probes: int = DEFAULT_MAX_ASSET_PROBES,
    probe_external: int = 0,
    check_sitemap: bool = True,
    max_sitemap_urls: int = DEFAULT_MAX_SITEMAP_URLS,
    check_trailing_slash: bool = True,
    timeout: float = DEFAULT_TIMEOUT,
    delay: float = DEFAULT_DELAY,
    allow_http: bool = False,
    offline_dir: Optional[str] = None,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
) -> Dict[str, Any]:
    started_at = dt.datetime.now(dt.timezone.utc).isoformat()
    base_clean = base_url.rstrip("/")
    parsed_base = urllib.parse.urlparse(base_clean)
    base_host = parsed_base.netloc.lower()
    fetcher = Fetcher(
        base_url=base_clean,
        timeout=timeout,
        allow_http=allow_http,
        delay=delay,
        max_redirects=max_redirects,
        offline_dir=offline_dir,
    )
    findings: List[Finding] = []

    def to_abs(p: str) -> str:
        return p if p.startswith(("http://", "https://")) else urllib.parse.urljoin(base_clean + "/", p.lstrip("/"))

    # --- Layer 1: Redirect Chains & Trailing-Slash Normalization ---
    seed_urls = list(dict.fromkeys(to_abs(s) for s in seeds))
    root_urls = list(dict.fromkeys(to_abs(r) for r in roots))
    redirect_records: List[Dict[str, Any]] = []
    trailing_slash_checks: List[Dict[str, Any]] = []

    if check_trailing_slash:
        for en_p, zh_p in trailing_slash_pairs:
            en_u, zh_u = to_abs(en_p), to_abs(zh_p)
            en_tr = fetcher.trace_redirects(en_u, max_bytes=MAX_HTML_BYTES)
            zh_tr = fetcher.trace_redirects(zh_u, max_bytes=MAX_HTML_BYTES)
            en_first = en_tr.hops[0]["status"] if en_tr.hops else (en_tr.final_response.status if en_tr.final_response else 0)
            zh_first = zh_tr.hops[0]["status"] if zh_tr.hops else (zh_tr.final_response.status if zh_tr.final_response else 0)
            rec = {
                "enUrl": en_u,
                "enFirstStatus": en_first,
                "enHops": en_tr.hops,
                "enFinalUrl": en_tr.final_url,
                "zhUrl": zh_u,
                "zhFirstStatus": zh_first,
                "zhHops": zh_tr.hops,
                "zhFinalUrl": zh_tr.final_url,
            }
            trailing_slash_checks.append(rec)
            for label, tr, orig_u in (("en", en_tr, en_u), ("zh", zh_tr, zh_u)):
                if tr.loop_detected:
                    findings.append(
                        Finding("ERROR", "redirects", "redirect_loop", f"Redirect loop on {orig_u}.", orig_u, {"hops": tr.hops})
                    )
                if tr.http_downgrade:
                    findings.append(
                        Finding("ERROR", "redirects", "http_downgrade", f"HTTPS->HTTP downgrade on {orig_u}.", orig_u, {"hops": tr.hops})
                    )
                if len(tr.hops) > 1:
                    findings.append(
                        Finding("WARN", "redirects", "redirect_chain_multi_hop", f"Trailing-slash URL {orig_u} took {len(tr.hops)} redirect hops.", orig_u, {"hops": tr.hops})
                    )
                first_st = tr.hops[0]["status"] if tr.hops else 0
                if first_st in (302, 307):
                    findings.append(
                        Finding(
                            "WARN",
                            "redirects",
                            "trailing_slash_temp_redirect",
                            f"Trailing-slash URL {orig_u} uses temporary HTTP {first_st} instead of permanent 301/308.",
                            orig_u,
                            {"status": first_st, "location": tr.hops[0]["location"]},
                        )
                    )
            if en_first != zh_first and (en_first in (301, 302, 307, 308) or zh_first in (301, 302, 307, 308)):
                findings.append(
                    Finding(
                        "ERROR",
                        "redirects",
                        "locale_trailing_slash_asymmetry",
                        f"Trailing-slash redirect status differs between {en_p} (HTTP {en_first}) and {zh_p} (HTTP {zh_first}).",
                        f"{en_p} vs {zh_p}",
                        {"enStatus": en_first, "zhStatus": zh_first, "enHops": en_tr.hops, "zhHops": zh_tr.hops},
                    )
                )

    # --- Layer 2: Bounded BFS Internal Link Graph ---
    crawled: Dict[str, ParsedPage] = {}
    page_status: Dict[str, int] = {}
    page_final_url: Dict[str, str] = {}
    adjacency: Dict[str, Set[str]] = collections.defaultdict(set)
    in_degree: Dict[str, int] = collections.Counter()
    out_edges_by_locale: Dict[str, List[int]] = {"en": [], "zh": [], "neutral": []}
    normalization_variants: Dict[str, Set[str]] = collections.defaultdict(set)
    cross_locale_links: List[Dict[str, Any]] = []
    fragment_issues: List[Dict[str, Any]] = []
    nofollow_internal: List[Dict[str, Any]] = []
    empty_anchors: List[Dict[str, Any]] = []
    generic_anchors: List[Dict[str, Any]] = []
    insecure_internal_links: List[Dict[str, Any]] = []
    external_links: Dict[str, Set[str]] = collections.defaultdict(set)
    external_no_noopener: List[Dict[str, Any]] = []
    insecure_external_links: List[Dict[str, Any]] = []

    manifests_seen: Dict[str, str] = {}  # manifest_url -> expected_locale
    icon_links_seen: Dict[str, Dict[str, Any]] = {}
    static_assets_seen: Dict[str, str] = {}  # url -> kind
    img_samples_seen: List[str] = []

    queue: Deque[str] = collections.deque()
    enqueued: Set[str] = set()
    for u in root_urls + seed_urls:
        su = strip_fragment(u)
        if su not in enqueued:
            enqueued.add(su)
            queue.append(su)

    while queue and len(crawled) < max_pages:
        target = queue.popleft()
        if target in crawled:
            continue
        trace = fetcher.trace_redirects(target, max_bytes=MAX_HTML_BYTES)
        if trace.hops:
            redirect_records.append(
                {"startUrl": target, "finalUrl": trace.final_url, "hops": trace.hops}
            )
        if trace.loop_detected:
            findings.append(
                Finding("ERROR", "redirects", "redirect_loop", f"Redirect loop starting at {target}.", target, {"hops": trace.hops})
            )
            continue
        if trace.http_downgrade:
            findings.append(
                Finding("ERROR", "redirects", "http_downgrade", f"HTTPS->HTTP downgrade starting at {target}.", target, {"hops": trace.hops})
            )
        if len(trace.hops) > 1:
            findings.append(
                Finding("WARN", "redirects", "redirect_chain_multi_hop", f"{target} required {len(trace.hops)} redirect hops.", target, {"hops": trace.hops})
            )
        if trace.hops and trace.hops[0]["status"] in (302, 307):
            findings.append(
                Finding("WARN", "redirects", "temp_redirect", f"{target} uses temporary HTTP {trace.hops[0]['status']}.", target, {"hops": trace.hops})
            )

        resp = trace.final_response
        st = resp.status if resp else 0
        page_status[target] = st
        page_final_url[target] = trace.final_url
        if not resp or st >= 400 or st == 0:
            findings.append(
                Finding(
                    "ERROR",
                    "links",
                    "internal_page_broken",
                    f"Internal page {target} returned HTTP {st}" + (f" ({trace.error})" if trace.error else "."),
                    target,
                )
            )
            continue
        if "html" not in resp.content_type:
            continue

        page = parse_html_page(trace.final_url, resp.body)
        crawled[target] = page
        page_locale = classify_locale_from_path(urllib.parse.urlparse(trace.final_url).path or "/")
        if page.is_soft_404:
            findings.append(
                Finding(
                    "ERROR",
                    "links",
                    "soft_404_detected",
                    f"Page {trace.final_url} returned HTTP 200 but title/H1 looks like a 404 ({page.title!r}).",
                    trace.final_url,
                )
            )

        # Head links: manifest, icons, stylesheets, modulepreloads
        for lt in page.link_tags:
            if not lt.href:
                continue
            resolved, kind = resolve_href(trace.final_url, page.base_href, lt.href)
            if kind != "url" or not resolved:
                continue
            abs_lt = strip_fragment(resolved)
            rels = set(lt.rel)
            if "manifest" in rels and _same_origin(abs_lt, base_host):
                manifests_seen.setdefault(abs_lt, page_locale)
            if rels & {"icon", "apple-touch-icon", "apple-touch-icon-precomposed"} and _same_origin(abs_lt, base_host):
                icon_links_seen.setdefault(
                    abs_lt,
                    {"rels": sorted(rels), "declaredSizes": lt.sizes, "declaredType": lt.link_type, "fromPage": trace.final_url},
                )
            if "stylesheet" in rels and _same_origin(abs_lt, base_host):
                static_assets_seen.setdefault(abs_lt, "stylesheet")
            if "modulepreload" in rels and _same_origin(abs_lt, base_host):
                static_assets_seen.setdefault(abs_lt, "modulepreload")

        for sc in page.scripts:
            if sc.src:
                res, kind = resolve_href(trace.final_url, page.base_href, sc.src)
                if kind == "url" and res and _same_origin(res, base_host):
                    static_assets_seen.setdefault(strip_fragment(res), "script")

        for img in page.images:
            if img.src:
                res, kind = resolve_href(trace.final_url, page.base_href, img.src)
                if kind == "url" and res and _same_origin(res, base_host):
                    u_img = strip_fragment(res)
                    if u_img not in img_samples_seen and len(img_samples_seen) < 12:
                        img_samples_seen.append(u_img)

        # Anchors: graph edges, fragments, anchor hygiene, cross-locale leaks
        local_targets: Set[str] = set()
        for anc in page.anchors:
            resolved, kind = resolve_href(trace.final_url, page.base_href, anc.href)
            if kind == "ignore":
                continue
            if kind == "fragment":
                frag = anc.href[1:]
                if frag and frag not in page.ids:
                    fragment_issues.append({"page": trace.final_url, "fragment": anc.href})
                continue
            assert resolved is not None
            parsed_r = urllib.parse.urlparse(resolved)
            if not _same_origin(resolved, base_host):
                ext_host = parsed_r.netloc.lower()
                external_links[ext_host].add(strip_fragment(resolved))
                if parsed_r.scheme.lower() == "http":
                    insecure_external_links.append({"page": trace.final_url, "href": resolved})
                if anc.target == "_blank" and not ({"noopener", "noreferrer"} & set(anc.rel)):
                    external_no_noopener.append({"page": trace.final_url, "href": resolved})
                continue

            # Same-origin link
            clean_dest = strip_fragment(resolved)
            if parsed_r.scheme.lower() == "http":
                insecure_internal_links.append({"page": trace.final_url, "href": resolved})
            if parsed_r.fragment and clean_dest == strip_fragment(trace.final_url):
                if parsed_r.fragment not in page.ids:
                    fragment_issues.append({"page": trace.final_url, "fragment": f"#{parsed_r.fragment}"})
            if {"nofollow", "ugc", "sponsored"} & set(anc.rel):
                nofollow_internal.append({"page": trace.final_url, "href": clean_dest, "rel": anc.rel})

            accessible_name = anc.text or anc.aria_label or anc.title or ("img-alt" if anc.has_img_alt else "")
            if not accessible_name:
                empty_anchors.append({"page": trace.final_url, "href": clean_dest, "hasImg": anc.has_img})
            elif anc.text and anc.text.strip().lower() in GENERIC_ANCHORS:
                generic_anchors.append({"page": trace.final_url, "href": clean_dest, "text": anc.text})

            norm_key = normalize_compare_key(clean_dest)
            normalization_variants[norm_key].add(clean_dest)

            dest_path = parsed_r.path or "/"
            dest_loc = classify_locale_from_path(dest_path)
            is_switcher = (
                anc.in_switcher_context
                or bool(anc.hreflang)
                or bool(anc.lang)
                or (
                    anc.text.strip().lower() in ("中文", "english", "en", "zh", "zh-cn", "en-us", "简体中文")
                )
            )
            if (
                page_locale in ("en", "zh")
                and dest_loc in ("en", "zh")
                and page_locale != dest_loc
                and is_html_crawlable_path(dest_path)
                and not is_switcher
            ):
                cross_locale_links.append(
                    {
                        "from": trace.final_url,
                        "fromLocale": page_locale,
                        "to": clean_dest,
                        "toLocale": dest_loc,
                        "text": anc.text[:60],
                    }
                )

            if is_html_crawlable_path(dest_path):
                local_targets.add(clean_dest)
                if clean_dest not in enqueued and len(crawled) + len(queue) < max_pages * 3:
                    enqueued.add(clean_dest)
                    queue.append(clean_dest)

        adjacency[target] = local_targets
        for dst in local_targets:
            in_degree[dst] += 1
        out_edges_by_locale.setdefault(page_locale, []).append(len(local_targets))

        # --- Layer 5: Per-page HTML Semantics, CLS Images, Duplicate IDs ---
        h1_count = sum(1 for lvl, _ in page.headings if lvl == 1)
        if h1_count == 0:
            findings.append(
                Finding("WARN", "html_semantics", "missing_h1", f"Page {trace.final_url} has no <h1> heading.", trace.final_url)
            )
        elif h1_count > 1:
            findings.append(
                Finding("WARN", "html_semantics", "multiple_h1", f"Page {trace.final_url} has {h1_count} <h1> headings.", trace.final_url)
            )
        prev_lvl = 0
        for lvl, txt in page.headings:
            if prev_lvl and lvl > prev_lvl + 1:
                findings.append(
                    Finding(
                        "INFO",
                        "html_semantics",
                        "heading_level_skip",
                        f"Heading skip h{prev_lvl}->h{lvl} on {trace.final_url} ({txt[:40]!r}).",
                        trace.final_url,
                    )
                )
                break
            prev_lvl = lvl
        if page.landmarks.get("main", 0) == 0:
            findings.append(
                Finding("WARN", "html_semantics", "missing_main_landmark", f"Page {trace.final_url} lacks a <main> landmark.", trace.final_url)
            )
        dup_ids = {k: v for k, v in page.ids.items() if v > 1}
        if dup_ids:
            findings.append(
                Finding(
                    "ERROR",
                    "html_semantics",
                    "duplicate_dom_ids",
                    f"Page {trace.final_url} has {len(dup_ids)} duplicate DOM id(s).",
                    trace.final_url,
                    {"duplicates": dup_ids},
                )
            )
        missing_alt = [im.src for im in page.images if not im.has_alt]
        missing_dims = [im.src for im in page.images if not (im.has_width and im.has_height)]
        if missing_alt:
            findings.append(
                Finding(
                    "WARN",
                    "html_semantics",
                    "img_missing_alt",
                    f"Page {trace.final_url} has {len(missing_alt)} <img> tag(s) without an alt attribute.",
                    trace.final_url,
                    {"count": len(missing_alt), "samples": missing_alt[:5]},
                )
            )
        if missing_dims:
            findings.append(
                Finding(
                    "INFO",
                    "html_semantics",
                    "img_missing_dimensions",
                    f"Page {trace.final_url} has {len(missing_dims)}/{len(page.images)} <img> tag(s) missing width/height (CLS risk).",
                    trace.final_url,
                    {"missing": len(missing_dims), "total": len(page.images), "samples": missing_dims[:5]},
                )
            )
        blocking_head_scripts = [
            s.src
            for s in page.scripts
            if s.in_head
            and s.src
            and not s.is_async
            and not s.is_defer
            and s.script_type != "module"
        ]
        if blocking_head_scripts:
            findings.append(
                Finding(
                    "WARN",
                    "html_semantics",
                    "render_blocking_head_script",
                    f"Page {trace.final_url} has {len(blocking_head_scripts)} render-blocking <script src> in <head>.",
                    trace.final_url,
                    {"scripts": blocking_head_scripts[:5]},
                )
            )

    # BFS click depth calculation from roots (combined and per-root)
    def bfs_depths(starts: Sequence[str]) -> Dict[str, int]:
        dist: Dict[str, int] = {}
        q: Deque[str] = collections.deque()
        for s in starts:
            if s in crawled and s not in dist:
                dist[s] = 0
                q.append(s)
        while q:
            u = q.popleft()
            d = dist[u]
            for v in adjacency.get(u, ()):
                # Resolve redirect alias to canonical crawl key if present
                if v in crawled and v not in dist:
                    dist[v] = d + 1
                    q.append(v)
        return dist

    depths_combined = bfs_depths(root_urls)
    depths_by_root = {r: bfs_depths([r]) for r in root_urls}
    unreachable_crawled = sorted(u for u in crawled if u not in depths_combined)
    deep_pages = sorted((u, d) for u, d in depths_combined.items() if d > max_depth)
    dead_ends = sorted(u for u in crawled if len(adjacency.get(u, set()) - {u}) == 0)

    if deep_pages:
        findings.append(
            Finding(
                "WARN",
                "link_graph",
                "deep_pages",
                f"{len(deep_pages)} page(s) require more than {max_depth} clicks from roots.",
                evidence={"deepPages": [{"url": u, "depth": d} for u, d in deep_pages[:15]]},
            )
        )
    if dead_ends:
        findings.append(
            Finding(
                "WARN",
                "link_graph",
                "dead_end_pages",
                f"{len(dead_ends)} page(s) have zero outgoing internal HTML links.",
                evidence={"deadEnds": dead_ends[:15]},
            )
        )

    # Sitemap orphan analysis
    sitemap_summary: Dict[str, Any] = {"enabled": check_sitemap, "urlCount": 0, "childSitemaps": [], "orphansCount": 0, "orphanSamples": []}
    if check_sitemap:
        sm_urls, sm_children, sm_errs = _parse_sitemap_urls(fetcher, to_abs("/sitemap.xml"), max_sitemap_urls)
        sitemap_summary["urlCount"] = len(sm_urls)
        sitemap_summary["childSitemaps"] = sm_children
        sitemap_summary["errors"] = sm_errs
        all_discovered_norm = {normalize_compare_key(u) for u in crawled}
        for src_u, targets in adjacency.items():
            for t in targets:
                all_discovered_norm.add(normalize_compare_key(t))
        orphans = [u for u in sm_urls if normalize_compare_key(u) not in all_discovered_norm]
        orphan_by_prefix: Dict[str, int] = collections.Counter()
        for ou in orphans:
            parts = [p for p in urllib.parse.urlparse(ou).path.split("/") if p]
            pref = "/" + "/".join(parts[:2]) if len(parts) >= 2 else ("/" + parts[0] if parts else "/")
            orphan_by_prefix[pref] += 1
        sitemap_summary["orphansCount"] = len(orphans)
        sitemap_summary["orphanBySection"] = dict(orphan_by_prefix.most_common(15))
        sitemap_summary["orphanSamples"] = orphans[:20]
        if orphans:
            findings.append(
                Finding(
                    "INFO",
                    "link_graph",
                    "sitemap_unlinked_in_sample",
                    f"{len(orphans)}/{len(sm_urls)} sitemap URL(s) had no incoming link within the {len(crawled)}-page bounded crawl.",
                    evidence={"bySection": dict(orphan_by_prefix.most_common(10)), "samples": orphans[:10]},
                )
            )

    # Emit Layer 3 findings (fragments, nofollow, empty/generic anchors, normalization drift, cross-locale)
    if fragment_issues:
        findings.append(
            Finding(
                "ERROR",
                "links",
                "broken_fragment_anchor",
                f"Found {len(fragment_issues)} same-page #fragment link(s) targeting missing DOM id(s).",
                evidence={"samples": fragment_issues[:10]},
            )
        )
    if nofollow_internal:
        findings.append(
            Finding(
                "WARN",
                "links",
                "internal_nofollow",
                f"Found {len(nofollow_internal)} internal link(s) marked nofollow/ugc/sponsored.",
                evidence={"samples": nofollow_internal[:10]},
            )
        )
    if insecure_internal_links:
        findings.append(
            Finding(
                "ERROR",
                "links",
                "insecure_internal_link",
                f"Found {len(insecure_internal_links)} insecure http:// internal link(s).",
                evidence={"samples": insecure_internal_links[:10]},
            )
        )
    if empty_anchors:
        findings.append(
            Finding(
                "WARN",
                "links",
                "empty_anchor_text",
                f"Found {len(empty_anchors)} internal anchor(s) without visible text, aria-label, title, or img alt.",
                evidence={"samples": empty_anchors[:10]},
            )
        )
    if generic_anchors:
        findings.append(
            Finding(
                "INFO",
                "links",
                "generic_anchor_text",
                f"Found {len(generic_anchors)} link(s) with generic anchor text (e.g. 'read more').",
                evidence={"samples": generic_anchors[:10]},
            )
        )
    dup_norm = {k: sorted(v) for k, v in normalization_variants.items() if len(v) > 1}
    if dup_norm:
        findings.append(
            Finding(
                "WARN",
                "link_graph",
                "url_normalization_variants",
                f"Found {len(dup_norm)} internal URL(s) linked under multiple normalization variants (e.g. trailing slash or case).",
                evidence={"samples": dict(list(dup_norm.items())[:10])},
            )
        )
    if cross_locale_links:
        findings.append(
            Finding(
                "WARN",
                "link_graph",
                "cross_locale_content_link",
                f"Found {len(cross_locale_links)} cross-locale internal link(s) outside explicit language switchers.",
                evidence={"samples": cross_locale_links[:15]},
            )
        )

    # Probe a small set of discovered internal links not yet crawled (for broken link detection)
    uncrawled_targets = sorted(
        {dst for tgts in adjacency.values() for dst in tgts if dst not in crawled and dst not in page_status}
    )
    probe_limit = max(0, max_asset_probes)
    broken_internal_probes: List[Dict[str, Any]] = []
    probed_internal_count = 0
    for dst in uncrawled_targets[: min(15, probe_limit)]:
        probed_internal_count += 1
        tr = fetcher.trace_redirects(dst, max_bytes=32 * 1024)
        st = tr.final_response.status if tr.final_response else 0
        if st == 0 or st >= 400:
            broken_internal_probes.append({"url": dst, "status": st, "error": tr.error})
            findings.append(
                Finding("ERROR", "links", "internal_link_broken", f"Linked internal URL {dst} returned HTTP {st}.", dst)
            )

    # --- Layer 4: Web App Manifests, Favicons, Apple Touch Icons ---
    if not manifests_seen:
        manifests_seen[to_abs("/manifest.webmanifest")] = "neutral"
    manifest_results: List[Dict[str, Any]] = []
    for m_url, exp_loc in sorted(manifests_seen.items()):
        manifest_results.append(_validate_manifest(fetcher, m_url, exp_loc, findings, base_host))
    # Also check root /manifest.webmanifest if pages only linked /en/manifest.webmanifest
    root_manifest = to_abs("/manifest.webmanifest")
    if root_manifest not in manifests_seen:
        rm_resp = fetcher.get(root_manifest, max_bytes=64 * 1024)
        if rm_resp.status == 200:
            manifest_results.append(_validate_manifest(fetcher, root_manifest, "zh", findings, base_host))

    icon_results: List[Dict[str, Any]] = []
    for ic_url, meta in sorted(icon_links_seen.items()):
        tr = fetcher.trace_redirects(ic_url, max_bytes=MAX_ASSET_BYTES)
        ir = tr.final_response
        rec = {
            "url": ic_url,
            "rels": meta["rels"],
            "declaredSizes": meta["declaredSizes"],
            "status": ir.status if ir else 0,
            "bytes": len(ir.body) if ir else 0,
            "contentType": ir.content_type if ir else "",
        }
        if not ir or ir.status != 200:
            findings.append(
                Finding("ERROR", "assets_manifest", "icon_broken", f"Linked icon {ic_url} returned HTTP {rec['status']}.", ic_url, rec)
            )
        else:
            dims = parse_image_dimensions(ir.body, ir.content_type)
            rec["decoded"] = dims
            if dims["format"] in ("empty", "unknown"):
                findings.append(
                    Finding("ERROR", "assets_manifest", "icon_invalid_binary", f"Linked icon {ic_url} is not a recognizable image.", ic_url, rec)
                )
        icon_results.append(rec)

    # Probe conventional /apple-touch-icon.png fallback if pages linked something else
    conventional_apple = to_abs("/apple-touch-icon.png")
    conventional_apple_status: Optional[int] = None
    if conventional_apple not in icon_links_seen:
        ca_resp = fetcher.get(conventional_apple, max_bytes=64 * 1024)
        conventional_apple_status = ca_resp.status
        if ca_resp.status == 404:
            findings.append(
                Finding(
                    "INFO",
                    "assets_manifest",
                    "default_apple_touch_icon_404",
                    "Conventional fallback /apple-touch-icon.png returns HTTP 404 (pages link /apple-icon.png or another path explicitly).",
                    conventional_apple,
                )
            )

    # Static assets (CSS/JS/modulepreload) bounded probe
    asset_results: List[Dict[str, Any]] = []
    remaining_asset_budget = max(0, probe_limit - probed_internal_count)
    for a_url, a_kind in sorted(static_assets_seen.items())[:remaining_asset_budget]:
        ar = fetcher.get(a_url, max_bytes=256 * 1024)
        entry = {
            "url": a_url,
            "kind": a_kind,
            "status": ar.status,
            "contentType": ar.content_type,
            "bytes": len(ar.body),
            "truncated": ar.truncated,
            "cfCacheStatus": ar.header("cf-cache-status"),
        }
        asset_results.append(entry)
        if ar.status != 200:
            findings.append(
                Finding("ERROR", "assets_manifest", "static_asset_broken", f"Static {a_kind} asset {a_url} returned HTTP {ar.status}.", a_url, entry)
            )
        elif a_kind == "stylesheet" and "css" not in ar.content_type:
            findings.append(
                Finding("WARN", "assets_manifest", "asset_content_type_mismatch", f"Stylesheet {a_url} served as {ar.content_type!r}.", a_url, entry)
            )
        elif a_kind in ("script", "modulepreload") and "javascript" not in ar.content_type and "ecmascript" not in ar.content_type:
            findings.append(
                Finding("WARN", "assets_manifest", "asset_content_type_mismatch", f"JS asset {a_url} served as {ar.content_type!r}.", a_url, entry)
            )

    # --- Layer 6: External Outbound Link Hygiene ---
    if insecure_external_links:
        findings.append(
            Finding(
                "WARN",
                "external_links",
                "insecure_external_link",
                f"Found {len(insecure_external_links)} insecure http:// outbound link(s).",
                evidence={"samples": insecure_external_links[:10]},
            )
        )
    if external_no_noopener:
        findings.append(
            Finding(
                "INFO",
                "external_links",
                "target_blank_missing_noopener",
                f"Found {len(external_no_noopener)} target=\"_blank\" outbound link(s) without rel=\"noopener\"/\"noreferrer\".",
                evidence={"samples": external_no_noopener[:10]},
            )
        )
    external_probes: List[Dict[str, Any]] = []
    if probe_external > 0:
        cand_ext = sorted(
            {u for urls in external_links.values() for u in urls},
            key=lambda u: (0 if urllib.parse.urlparse(u).scheme.lower() == "https" else 1, u),
        )
        probed = 0
        for eu in cand_ext:
            if probed >= probe_external:
                break
            ep = urllib.parse.urlparse(eu)
            if ep.path in POST_ONLY_PATHS:
                external_probes.append({"url": eu, "skipped": "post_only"})
                continue
            if ep.scheme.lower() == "http" and not allow_http and offline_dir is None:
                external_probes.append({"url": eu, "skipped": "http_disallowed"})
                continue
            probed += 1
            er = fetcher.get(eu, max_bytes=16 * 1024)
            rec = {"url": eu, "status": er.status, "error": er.error}
            if er.status in BOT_GATED_STATUSES:
                rec["note"] = "bot_gated_or_rate_limited"
            elif er.status == 0 or er.status >= 400:
                findings.append(
                    Finding("WARN", "external_links", "external_link_error", f"Sampled outbound link {eu} returned HTTP {er.status}.", eu, rec)
                )
            external_probes.append(rec)

    # Page metrics summary
    page_summaries: List[Dict[str, Any]] = []
    for u, pg in sorted(crawled.items()):
        ratio = round(pg.visible_text_bytes / pg.raw_bytes, 4) if pg.raw_bytes else 0.0
        page_summaries.append(
            {
                "url": u,
                "finalUrl": page_final_url.get(u, u),
                "locale": classify_locale_from_path(urllib.parse.urlparse(page_final_url.get(u, u)).path or "/"),
                "htmlLang": pg.html_lang,
                "depth": depths_combined.get(u),
                "inDegree": in_degree.get(u, 0),
                "outDegree": len(adjacency.get(u, set())),
                "rawBytes": pg.raw_bytes,
                "visibleTextBytes": pg.visible_text_bytes,
                "textToHtmlRatio": ratio,
                "inlineScriptBytes": pg.inline_script_bytes,
                "inlineStyleBytes": pg.inline_style_bytes,
                "h1Count": sum(1 for l, _ in pg.headings if l == 1),
                "headingsCount": len(pg.headings),
                "imagesCount": len(pg.images),
                "imagesMissingAlt": sum(1 for im in pg.images if not im.has_alt),
                "imagesMissingDims": sum(1 for im in pg.images if not (im.has_width and im.has_height)),
                "hasSkipLink": pg.has_skip_link,
                "landmarks": pg.landmarks,
            }
        )

    counts = {"ERROR": 0, "WARN": 0, "INFO": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    lats = sorted(fetcher.latencies_ms)
    lat_summary = {
        "min": round(lats[0], 1) if lats else 0.0,
        "median": round(lats[len(lats) // 2], 1) if lats else 0.0,
        "max": round(lats[-1], 1) if lats else 0.0,
    }

    en_outs = out_edges_by_locale.get("en", [])
    zh_outs = out_edges_by_locale.get("zh", [])
    report: Dict[str, Any] = {
        "tool": "link-graph-audit.py",
        "startedAt": started_at,
        "finishedAt": dt.datetime.now(dt.timezone.utc).isoformat(),
        "baseUrl": base_clean,
        "offlineDir": offline_dir,
        "summary": {
            "errors": counts["ERROR"],
            "warnings": counts["WARN"],
            "info": counts["INFO"],
            "pagesCrawled": len(crawled),
            "requests": fetcher.request_count,
            "bytesRead": fetcher.bytes_read,
            "statusCounts": dict(sorted(fetcher.status_counts.items())),
            "latencyMs": lat_summary,
            "maxDepthObserved": max(depths_combined.values()) if depths_combined else None,
            "unreachableFromRoots": len(unreachable_crawled),
            "deepPagesCount": len(deep_pages),
            "deadEndsCount": len(dead_ends),
            "crossLocaleLinksCount": len(cross_locale_links),
            "fragmentIssuesCount": len(fragment_issues),
            "emptyAnchorsCount": len(empty_anchors),
            "genericAnchorsCount": len(generic_anchors),
            "nofollowInternalCount": len(nofollow_internal),
            "normalizationVariantsCount": len(dup_norm),
            "externalHostsCount": len(external_links),
            "manifestsChecked": len(manifest_results),
            "iconsChecked": len(icon_results),
            "staticAssetsChecked": len(asset_results),
            "enAvgOutDegree": round(sum(en_outs) / len(en_outs), 1) if en_outs else 0.0,
            "zhAvgOutDegree": round(sum(zh_outs) / len(zh_outs), 1) if zh_outs else 0.0,
        },
        "findings": [f.to_dict() for f in findings],
        "trailingSlashChecks": trailing_slash_checks,
        "redirects": redirect_records,
        "depthsByRoot": depths_by_root,
        "unreachableFromRoots": unreachable_crawled,
        "deadEnds": dead_ends,
        "crossLocaleLinks": cross_locale_links[:30],
        "fragmentIssues": fragment_issues[:30],
        "sitemap": sitemap_summary,
        "manifests": manifest_results,
        "icons": icon_results,
        "conventionalAppleTouchIconStatus": conventional_apple_status,
        "staticAssets": asset_results,
        "externalTopHosts": [
            {"host": h, "uniqueUrls": len(us)}
            for h, us in sorted(external_links.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:20]
        ],
        "externalProbes": external_probes,
        "brokenInternalProbes": broken_internal_probes,
        "pages": page_summaries,
    }
    return report


def render_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# Link Graph, Redirect, Manifest & Asset Hygiene Audit",
        "",
        f"- **Base URL:** `{report['baseUrl']}`",
        f"- **Started:** `{report['startedAt']}`",
        f"- **Summary:** **{s['errors']} ERROR · {s['warnings']} WARN · {s['info']} INFO**",
        f"- **Crawl:** `{s['pagesCrawled']}` HTML pages · `{s['requests']}` HTTP GET requests · `{s['bytesRead']:,}` B",
        f"- **Latency (ms):** min `{s['latencyMs']['min']}` / med `{s['latencyMs']['median']}` / max `{s['latencyMs']['max']}`",
        f"- **Status counts:** `{json.dumps(s['statusCounts'], sort_keys=True)}`",
        f"- **Graph:** max depth `{s['maxDepthObserved']}`, EN avg out-degree `{s['enAvgOutDegree']}`, ZH avg out-degree `{s['zhAvgOutDegree']}`, dead ends `{s['deadEndsCount']}`, cross-locale links `{s['crossLocaleLinksCount']}`",
        f"- **Sitemap:** `{report['sitemap']['urlCount']}` URLs, `{report['sitemap']['orphansCount']}` unlinked in bounded crawl",
        "",
        "## Findings",
        "",
    ]
    if not report["findings"]:
        lines.append("No findings.")
    else:
        for f in report["findings"]:
            tgt = f" (`{f['target']}`)" if f.get("target") else ""
            lines.append(f"- **[{f['severity']}]** `{f['layer']}.{f['code']}`{tgt}: {f['message']}")
    if report["trailingSlashChecks"]:
        lines.extend(["", "## Trailing-Slash Normalization Matrix", "", "| EN URL | EN Status | ZH URL | ZH Status | Match |", "|---|---:|---|---:|:---:|"])
        for row in report["trailingSlashChecks"]:
            ok = "yes" if row["enFirstStatus"] == row["zhFirstStatus"] else "**NO**"
            lines.append(f"| `{row['enUrl']}` | `{row['enFirstStatus']}` | `{row['zhUrl']}` | `{row['zhFirstStatus']}` | {ok} |")
    if report["manifests"]:
        lines.extend(["", "## Web App Manifests", ""])
        for m in report["manifests"]:
            lines.append(f"- `{m['url']}` (HTTP `{m['status']}`, lang=`{m.get('lang')}`, start_url=`{m.get('start_url')}`, icons=`{len(m.get('icons', []))}`)")
            for ic in m.get("icons", []):
                dec = ic.get("decoded") or {}
                lines.append(f"  - `{ic['src']}`: HTTP `{ic['status']}`, declared `{ic['declaredSizes']}`, decoded `{dec.get('format')} {dec.get('width')}x{dec.get('height')}`, `{ic['bytes']}` B")
    if report["icons"]:
        lines.extend(["", "## Head Icons", ""])
        for ic in report["icons"]:
            dec = ic.get("decoded") or {}
            extra = f" entries={dec['entries']}" if dec.get("entries") else ""
            lines.append(f"- `{ic['url']}` ({','.join(ic['rels'])}): HTTP `{ic['status']}`, `{dec.get('format')} {dec.get('width')}x{dec.get('height')}`{extra}, `{ic['bytes']:,}` B")
    lines.extend(["", "## Page Hygiene Metrics", "", "| URL | Loc | Depth | In | Out | Raw B | Text% | H1 | Imgs (no-alt / no-dim) | Skip |", "|---|---:|---:|---:|---:|---:|---:|---:|---:|:---:|"])
    for p in report["pages"]:
        parsed_p = urllib.parse.urlparse(p["url"])
        path = parsed_p.path or "/"
        if parsed_p.query:
            path = f"{path}?{parsed_p.query}"
        lines.append(
            f"| `{path}` | `{p['locale']}` | `{p['depth']}` | `{p['inDegree']}` | `{p['outDegree']}` | `{p['rawBytes']:,}` | `{p['textToHtmlRatio']*100:.1f}%` | `{p['h1Count']}` | `{p['imagesCount']}` (`{p['imagesMissingAlt']}`/`{p['imagesMissingDims']}`) | `{'y' if p['hasSkipLink'] else 'n'}` |"
        )
    lines.append("")
    return "\n".join(lines)


def _atomic_write(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".link-graph-audit-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Zero-dependency bilingual internal link graph, redirect, manifest, icon & HTML asset auditor."
    )
    p.add_argument("--base", default=DEFAULT_BASE, help=f"Base site URL (default: {DEFAULT_BASE})")
    p.add_argument("--root", action="append", dest="roots", help="BFS root path/URL (repeatable; default: / and /zh)")
    p.add_argument("--seed", action="append", dest="seeds", help="Additional seed path/URL (repeatable)")
    p.add_argument("--max-pages", type=int, default=DEFAULT_MAX_PAGES, help=f"Max HTML pages to crawl (default: {DEFAULT_MAX_PAGES})")
    p.add_argument("--max-depth", type=int, default=DEFAULT_MAX_DEPTH, help=f"Max acceptable BFS click depth (default: {DEFAULT_MAX_DEPTH})")
    p.add_argument("--max-redirects", type=int, default=DEFAULT_MAX_REDIRECTS, help=f"Max redirect hops to trace (default: {DEFAULT_MAX_REDIRECTS})")
    p.add_argument("--max-asset-probes", type=int, default=DEFAULT_MAX_ASSET_PROBES, help=f"Max static asset / uncrawled link probes (default: {DEFAULT_MAX_ASSET_PROBES})")
    p.add_argument("--probe-external", type=int, default=0, help="Probe up to N sampled external outbound links (default: 0)")
    p.add_argument("--no-sitemap", action="store_true", help="Skip /sitemap.xml orphan analysis")
    p.add_argument("--max-sitemap-urls", type=int, default=DEFAULT_MAX_SITEMAP_URLS, help=f"Max sitemap URLs to load (default: {DEFAULT_MAX_SITEMAP_URLS})")
    p.add_argument("--no-trailing-slash-check", action="store_true", help="Skip EN/ZH trailing-slash redirect matrix")
    p.add_argument("--delay", type=float, default=DEFAULT_DELAY, help="Minimum delay in seconds between live HTTP requests")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Per-request timeout seconds (default: {DEFAULT_TIMEOUT})")
    p.add_argument("--allow-http", action="store_true", help="Allow http:// targets (HTTPS enforced by default)")
    p.add_argument("--offline-dir", help="Directory containing fixtures.json for deterministic offline testing")
    p.add_argument("--json", action="store_true", help="Emit JSON report to stdout (or --out)")
    p.add_argument("--out", help="Atomically write output report to file path")
    p.add_argument("--strict", action="store_true", help="Exit non-zero on WARN findings as well as ERROR")
    p.add_argument("--no-fail", action="store_true", help="Always exit 0 after completing the audit")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    roots = tuple(args.roots) if args.roots else DEFAULT_ROOTS
    seeds = tuple(args.seeds) if args.seeds else DEFAULT_SEEDS
    report = run_audit(
        base_url=args.base,
        roots=roots,
        seeds=seeds,
        max_pages=max(1, args.max_pages),
        max_depth=max(1, args.max_depth),
        max_asset_probes=max(0, args.max_asset_probes),
        probe_external=max(0, args.probe_external),
        check_sitemap=not args.no_sitemap,
        max_sitemap_urls=max(1, args.max_sitemap_urls),
        check_trailing_slash=not args.no_trailing_slash_check,
        timeout=args.timeout,
        delay=args.delay,
        allow_http=args.allow_http,
        offline_dir=args.offline_dir,
        max_redirects=args.max_redirects,
    )
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n" if args.json else render_markdown(report)
    if args.out:
        _atomic_write(args.out, rendered)
    else:
        sys.stdout.write(rendered)

    if args.no_fail:
        return 0
    if report["summary"]["errors"] > 0:
        return 2
    if args.strict and report["summary"]["warnings"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

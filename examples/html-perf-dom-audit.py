#!/usr/bin/env python3
"""Zero-dependency HTML performance, DOM budget, SSR hydration, image hygiene, and a11y auditor.

Uses only the Python 3.8+ standard library. Performs a read-only, seven-layer
audit across paired bilingual HTML routes and sampled static assets:

  1. Transport, TTFB & compression negotiation: uses http.client to measure
     TCP/TLS connect time, TTFB (request sent -> response headers), and body
     download separately. Checks Content-Encoding negotiation (identity vs gzip
     vs br wire size without requiring third-party brotli), Content-Type
     charset=utf-8, Vary headers, Cloudflare cache status, and redirect chains.
  2. DOM size, depth & payload breakdown: parses HTML defensively with
     stdlib HTMLParser (tracking void elements, optional end tags, and SVG
     subtrees). Measures total elements, max DOM depth, max direct children per
     parent, text-to-HTML ratio, inline <style> bytes, inline style="" usage,
     SVG node/byte counts, and HTML comments bytes.
  3. SSR hydration payload & script architecture: classifies every <script>
     element (React Router v7 streamController.enqueue, Next.js __NEXT_DATA__
     and __next_f, Nuxt/initial state, JSON-LD, inline JS, external same-origin
     and third-party JS). Detects render-blocking scripts in <head>, SRI gaps
     on third-party scripts, hydration share of decoded HTML, and <link>
     resource hints (modulepreload, preload, preconnect, dns-prefetch, CSS).
  4. Image hygiene & CLS risk: inspects every <img> for src, srcset, sizes,
     width/height intrinsic dimensions, alt text (missing vs decorative empty),
     loading/decoding/fetchpriority attributes, duplicate image URLs, inline
     data: image bloat, and expiring signed image-proxy URLs (exp= query param).
  5. Semantic heading hierarchy & document outline: extracts <h1>-<h6> text
     (stripping aria-hidden="true" decorative monograms/badges) and flags
     missing or multiple <h1>, empty headings, skipped heading levels (e.g.
     h1 -> h3), and overly long headings.
  6. Core accessibility & HTML5 landmarks: validates <html lang> locale parity,
     <meta charset> within the first 1,024 bytes, viewport zoom traps,
     sectioning-aware banner/contentinfo/main/nav landmarks (so <header> inside
     <article> is never miscounted), duplicate <nav> landmarks missing unique
     aria-label/aria-labelledby, unlabeled form controls, empty <a>/<button>
     accessible names, and duplicate HTML id attributes.
  7. Static asset spot-check & EN/ZH structural parity: samples linked CSS and
     modulepreload JS assets to verify HTTP 200, compression, Cache-Control
     (immutable + long max-age), and byte budgets; compares paired bilingual
     routes on DOM elements, decoded/wire bytes, hydration payload, and heading
     counts.

Supports --self-test (offline unit tests), --json (file path or '-'), --md,
--fail-on {error,warn,none}, polite --delay, and atomic file writes. Strictly
read-only GET requests; never modifies remote state or prints credentials.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import gzip
import hashlib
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
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

DEFAULT_BASE_URL = "https://finhot.wangdada8208.xyz"
DEFAULT_USER_AGENT = "finhot-html-perf-dom-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

DEFAULT_ROUTE_PAIRS: List[Tuple[str, str, str]] = [
    ("home", "/", "/zh"),
    ("all", "/en/all", "/all"),
    ("daily", "/en/daily", "/daily"),
    ("hot", "/en/hot", "/hot"),
    ("topics", "/en/topics", "/topics"),
    ("agent", "/en/agent", "/agent"),
    ("about", "/en/about", "/about"),
]

VOID_ELEMENTS: Set[str] = {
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

IMPLICIT_CLOSE_SAME: Set[str] = {"li", "dt", "dd", "option", "tr", "td", "th", "colgroup"}
BLOCK_CLOSES_P: Set[str] = {
    "address", "article", "aside", "blockquote", "details", "div", "dl",
    "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2", "h3",
    "h4", "h5", "h6", "header", "hgroup", "hr", "main", "nav", "ol", "p",
    "pre", "section", "table", "ul",
}
SECTIONING_ELEMENTS: Set[str] = {"article", "aside", "main", "nav", "section"}
HEADING_TAGS: Set[str] = {"h1", "h2", "h3", "h4", "h5", "h6"}
INTERACTIVE_VOID_IGNORE_TYPES: Set[str] = {"hidden", "submit", "button", "reset", "image"}

HYDRATION_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("react_router_stream", re.compile(r"__reactRouterContext\.streamController\.enqueue\(")),
    ("react_router_context", re.compile(r"window\.__reactRouterContext\s*=")),
    ("nextjs_rsc_flight", re.compile(r"self\.__next_f\.push\(")),
    ("nuxt_state", re.compile(r"window\.__NUXT__\s*=")),
    ("initial_state", re.compile(r"window\.__(?:INITIAL_STATE|APOLLO_STATE|PRELOADED_STATE)__\s*=")),
]

CHARSET_RE = re.compile(r"charset\s*=\s*['\"]?([a-zA-Z0-9._-]+)", re.I)
MAX_AGE_RE = re.compile(r"(?:^|,)\s*max-age\s*=\s*(\d+)", re.I)
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
WHITESPACE_RE = re.compile(r"\s+")
VIEWPORT_MAX_SCALE_RE = re.compile(r"maximum-scale\s*=\s*([0-9.]+)", re.I)
VIEWPORT_USER_SCALABLE_RE = re.compile(r"user-scalable\s*=\s*([a-z0-9]+)", re.I)
HASHED_ASSET_RE = re.compile(r"[-_.][0-9a-fA-F]{6,16}\.(?:js|css|mjs|woff2?|png|svg|webp)(?:\?|$)")

# Thresholds aligned with Core Web Vitals / Lighthouse best practices
DOM_WARN_ELEMENTS = 1500
DOM_ERROR_ELEMENTS = 3000
DOM_WARN_DEPTH = 32
DOM_WARN_CHILDREN = 60
TTFB_WARN_MS = 1500.0
HYDRATION_WARN_RATIO = 0.30
HTML_DECODED_WARN_BYTES = 250_000
HTML_WIRE_WARN_BYTES = 60_000
INLINE_STYLE_WARN_BYTES = 30_000
HEADING_WARN_LEN = 120
ASSET_SINGLE_WARN_BYTES = 200_000
ASSET_CACHE_MIN_MAX_AGE = 86_400
EXPIRY_WARN_DAYS = 2.0
PAIR_DRIFT_WARN_RATIO = 0.25


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _atomic_write(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-html-audit-", dir=parent)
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


def _decode_body(raw: bytes, content_encoding: str) -> Tuple[bytes, bool, str]:
    """Decode HTTP body for stdlib-supported encodings.

    Returns (decoded_bytes, was_decoded, note). For 'br', returns raw wire
    bytes with was_decoded=False so callers know zero-dep brotli decoding
    is intentionally skipped.
    """
    enc = (content_encoding or "").strip().lower()
    if not enc or enc == "identity":
        return raw, True, "identity"
    if enc in ("gzip", "x-gzip"):
        try:
            return gzip.decompress(raw), True, "gzip"
        except Exception as exc:
            return raw, False, f"gzip_decode_error:{type(exc).__name__}"
    if enc == "deflate":
        try:
            return zlib.decompress(raw), True, "deflate"
        except zlib.error:
            try:
                return zlib.decompress(raw, -zlib.MAX_WBITS), True, "deflate_raw"
            except Exception as exc:
                return raw, False, f"deflate_decode_error:{type(exc).__name__}"
    if enc == "br":
        return raw, False, "br_undecoded_stdlib"
    return raw, False, f"unsupported_encoding:{enc}"


def _parse_max_age(cache_control: str) -> Optional[int]:
    m = MAX_AGE_RE.search(cache_control or "")
    return int(m.group(1)) if m else None


def _has_directive(cache_control: str, directive: str) -> bool:
    tokens = [tok.strip().lower().split("=", 1)[0] for tok in (cache_control or "").split(",")]
    return directive.lower() in tokens


def _normalize_text(text: str) -> str:
    return WHITESPACE_RE.sub(" ", text or "").strip()


def _safe_int(val: Optional[str]) -> Optional[int]:
    if val is None:
        return None
    s = val.strip()
    if not s:
        return None
    try:
        return int(float(s))
    except ValueError:
        return None


def _extract_query_param(url: str, key: str) -> Optional[str]:
    try:
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        vals = qs.get(key)
        return vals[0] if vals else None
    except Exception:
        return None


def _is_same_origin(base_url: str, candidate: str) -> bool:
    if not candidate or candidate.startswith(("/", "#", "?", "./", "../")):
        return True
    if candidate.startswith(("data:", "blob:", "mailto:", "tel:", "javascript:")):
        return True
    b = urllib.parse.urlsplit(base_url)
    c = urllib.parse.urlsplit(candidate)
    if not c.netloc:
        return True
    return c.scheme.lower() == b.scheme.lower() and c.netloc.lower() == b.netloc.lower()


def _resolve_url(base_url: str, href: str) -> str:
    return urllib.parse.urljoin(base_url, href)


def _check_viewport_zoom_trap(content: str) -> Optional[str]:
    if not content:
        return None
    m_us = VIEWPORT_USER_SCALABLE_RE.search(content)
    if m_us and m_us.group(1).lower() in ("no", "0"):
        return f"user-scalable={m_us.group(1)}"
    m_ms = VIEWPORT_MAX_SCALE_RE.search(content)
    if m_ms:
        try:
            if float(m_ms.group(1)) <= 1.0:
                return f"maximum-scale={m_ms.group(1)}"
        except ValueError:
            pass
    return None


def _parse_sitemap_paired_stories(xml_text: str, limit: int = 1) -> List[Tuple[str, str]]:
    """Defensively extract paired (en_path, zh_path) story routes from sitemap-stories.xml."""
    if not xml_text or "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []

    ns_sm = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
    ns_xh = "{http://www.w3.org/1999/xhtml}"
    paired: List[Tuple[str, str]] = []
    seen: Set[str] = set()
    for url_el in root.findall(f"{ns_sm}url"):
        loc_el = url_el.find(f"{ns_sm}loc")
        if loc_el is None or not (loc_el.text or "").strip():
            continue
        loc = loc_el.text.strip()
        path = urllib.parse.urlsplit(loc).path
        m = re.match(r"^/en/story/([0-9a-f-]{36})$", path, re.I)
        if not m:
            continue
        sid = m.group(1).lower()
        if sid in seen:
            continue
        has_zh = False
        zh_path = f"/story/{sid}"
        for alt in url_el.findall(f"{ns_xh}link"):
            hl = (alt.attrib.get("hreflang") or "").strip().lower()
            href = (alt.attrib.get("href") or "").strip()
            if hl in ("zh", "zh-cn") and href:
                zh_path = urllib.parse.urlsplit(href).path or zh_path
                has_zh = True
        if has_zh:
            seen.add(sid)
            paired.append((path, zh_path))
            if len(paired) >= limit:
                break
    return paired


class HttpResponse:
    def __init__(
        self,
        url: str,
        final_url: str,
        status: int,
        headers: Dict[str, str],
        raw_bytes: bytes,
        decoded_bytes: bytes,
        decoded_ok: bool,
        decode_note: str,
        connect_ms: float,
        ttfb_ms: float,
        download_ms: float,
        total_ms: float,
        redirects: List[Dict[str, Any]],
        error: Optional[str] = None,
    ) -> None:
        self.url = url
        self.final_url = final_url
        self.status = status
        self.headers = headers
        self.raw_bytes = raw_bytes
        self.decoded_bytes = decoded_bytes
        self.decoded_ok = decoded_ok
        self.decode_note = decode_note
        self.connect_ms = connect_ms
        self.ttfb_ms = ttfb_ms
        self.download_ms = download_ms
        self.total_ms = total_ms
        self.redirects = redirects
        self.error = error

    @property
    def wire_len(self) -> int:
        return len(self.raw_bytes)

    @property
    def decoded_len(self) -> int:
        return len(self.decoded_bytes)


class TimedHttpClient:
    """Polite read-only HTTP/HTTPS client using only stdlib http.client."""

    def __init__(
        self,
        user_agent: str = DEFAULT_USER_AGENT,
        timeout: float = 20.0,
        delay: float = 0.25,
        max_redirects: int = 5,
    ) -> None:
        self.user_agent = user_agent
        self.timeout = timeout
        self.delay = max(0.0, delay)
        self.max_redirects = max_redirects
        self.requests_count = 0
        self.total_wire_bytes = 0
        self.total_decoded_bytes = 0
        self.errors_count = 0
        self._last_req_ts = 0.0
        self._ssl_ctx = ssl.create_default_context()

    def _sleep_if_needed(self) -> None:
        if self.delay > 0 and self._last_req_ts > 0:
            elapsed = time.monotonic() - self._last_req_ts
            if elapsed < self.delay:
                time.sleep(self.delay - elapsed)

    def get(
        self,
        url: str,
        accept: str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        accept_encoding: str = "gzip, deflate",
    ) -> HttpResponse:
        current = url
        redirects: List[Dict[str, Any]] = []
        total_start = time.monotonic()
        last_connect = 0.0
        last_ttfb = 0.0
        last_dl = 0.0

        for _ in range(self.max_redirects + 1):
            self._sleep_if_needed()
            parsed = urllib.parse.urlsplit(current)
            if parsed.scheme not in ("http", "https"):
                self.errors_count += 1
                return HttpResponse(
                    url, current, 0, {}, b"", b"", False, "bad_scheme",
                    0.0, 0.0, 0.0, 0.0, redirects, error=f"Unsupported scheme: {parsed.scheme}",
                )
            host = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            target = parsed.path or "/"
            if parsed.query:
                target = f"{target}?{parsed.query}"

            conn: Optional[http.client.HTTPConnection] = None
            try:
                t0 = time.monotonic()
                if parsed.scheme == "https":
                    conn = http.client.HTTPSConnection(host, port, timeout=self.timeout, context=self._ssl_ctx)
                else:
                    conn = http.client.HTTPConnection(host, port, timeout=self.timeout)
                conn.connect()
                t_conn = time.monotonic()
                last_connect = (t_conn - t0) * 1000.0

                req_headers = {
                    "User-Agent": self.user_agent,
                    "Accept": accept,
                    "Accept-Encoding": accept_encoding,
                    "Connection": "close",
                }
                conn.request("GET", target, headers=req_headers)
                resp = conn.getresponse()
                t_hdr = time.monotonic()
                last_ttfb = (t_hdr - t_conn) * 1000.0

                raw = resp.read()
                t_end = time.monotonic()
                last_dl = (t_end - t_hdr) * 1000.0
                self._last_req_ts = t_end

                hdrs: Dict[str, str] = {}
                for k, v in resp.getheaders():
                    kl = k.lower()
                    if kl in hdrs:
                        hdrs[kl] = f"{hdrs[kl]}, {v}"
                    else:
                        hdrs[kl] = v

                status = resp.status
                self.requests_count += 1
                self.total_wire_bytes += len(raw)

                if status in (301, 302, 303, 307, 308) and hdrs.get("location"):
                    nxt = urllib.parse.urljoin(current, hdrs["location"].strip())
                    redirects.append({
                        "status": status,
                        "from": current,
                        "to": nxt,
                        "ttfbMs": round(last_ttfb, 1),
                    })
                    current = nxt
                    continue

                decoded, ok, note = _decode_body(raw, hdrs.get("content-encoding", ""))
                self.total_decoded_bytes += len(decoded)
                return HttpResponse(
                    url=url,
                    final_url=current,
                    status=status,
                    headers=hdrs,
                    raw_bytes=raw,
                    decoded_bytes=decoded,
                    decoded_ok=ok,
                    decode_note=note,
                    connect_ms=round(last_connect, 1),
                    ttfb_ms=round(last_ttfb, 1),
                    download_ms=round(last_dl, 1),
                    total_ms=round((t_end - total_start) * 1000.0, 1),
                    redirects=redirects,
                )
            except (http.client.HTTPException, OSError, socket.timeout, ssl.SSLError) as exc:
                self._last_req_ts = time.monotonic()
                self.requests_count += 1
                self.errors_count += 1
                return HttpResponse(
                    url=url,
                    final_url=current,
                    status=0,
                    headers={},
                    raw_bytes=b"",
                    decoded_bytes=b"",
                    decoded_ok=False,
                    decode_note="transport_error",
                    connect_ms=round(last_connect, 1),
                    ttfb_ms=round(last_ttfb, 1),
                    download_ms=round(last_dl, 1),
                    total_ms=round((time.monotonic() - total_start) * 1000.0, 1),
                    redirects=redirects,
                    error=f"{type(exc).__name__}: {exc}",
                )
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

        self.errors_count += 1
        return HttpResponse(
            url=url,
            final_url=current,
            status=0,
            headers={},
            raw_bytes=b"",
            decoded_bytes=b"",
            decoded_ok=False,
            decode_note="too_many_redirects",
            connect_ms=round(last_connect, 1),
            ttfb_ms=round(last_ttfb, 1),
            download_ms=round(last_dl, 1),
            total_ms=round((time.monotonic() - total_start) * 1000.0, 1),
            redirects=redirects,
            error=f"Exceeded max redirects ({self.max_redirects})",
        )


class DomPerfParser(html.parser.HTMLParser):
    """Single-pass HTML parser collecting DOM, script, hydration, image, heading, and a11y stats."""

    def __init__(self, base_url: str, page_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.page_url = page_url

        # Stack of open non-void tags: (tag, attrs_dict)
        self.stack: List[Tuple[str, Dict[str, str]]] = []
        self.child_counts: List[int] = []
        self.in_head = False
        self.svg_depth = 0
        self.aria_hidden_depth = 0

        # DOM stats
        self.element_count = 0
        self.max_depth = 0
        self.max_children = 0
        self.max_children_tag = ""
        self.tag_freq: collections.Counter[str] = collections.Counter()
        self.visible_text_chars = 0
        self.comments_bytes = 0
        self.inline_style_attr_count = 0
        self.inline_style_attr_bytes = 0
        self.svg_count = 0
        self.svg_inner_nodes = 0
        self.svg_bytes_approx = 0

        # Document metadata
        self.html_lang: Optional[str] = None
        self.meta_charset: Optional[str] = None
        self.meta_charset_offset: Optional[int] = None
        self.meta_viewport: Optional[str] = None

        # Scripts & styles
        self._in_script = False
        self._script_attrs: Dict[str, str] = {}
        self._script_in_head = False
        self._script_buf: List[str] = []
        self.scripts: List[Dict[str, Any]] = []

        self._in_style = False
        self._style_buf: List[str] = []
        self.style_blocks = 0
        self.inline_style_bytes = 0

        # Resource links
        self.links: List[Dict[str, Any]] = []

        # Images
        self.images: List[Dict[str, Any]] = []

        # Headings
        self._heading_stack: List[Dict[str, Any]] = []
        self.headings: List[Dict[str, Any]] = []

        # Landmarks & IDs
        self.ids: List[str] = []
        self.main_count = 0
        self.banner_count = 0
        self.contentinfo_count = 0
        self.aside_count = 0
        self.navs: List[Dict[str, str]] = []

        # Interactive elements & form labels
        self.label_fors: Set[str] = set()
        self._label_depth = 0
        self.form_controls: List[Dict[str, Any]] = []

        self._interactive_stack: List[Dict[str, Any]] = []
        self.anchors: List[Dict[str, Any]] = []
        self.buttons: List[Dict[str, Any]] = []

        # Track SVG title/aria for accessible name inside interactive elements
        self._svg_info_stack: List[Dict[str, Any]] = []
        self._in_svg_title = False
        self._svg_title_buf: List[str] = []

    def _current_depth(self) -> int:
        return len(self.stack)

    def _has_ancestor(self, tags: Set[str]) -> bool:
        return any(t in tags for t, _ in self.stack)

    def _pop_to(self, target_tag: str) -> None:
        for idx in range(len(self.stack) - 1, -1, -1):
            t, _ = self.stack[idx]
            if t == target_tag:
                # Close everything down to idx inclusive
                while len(self.stack) > idx:
                    self._close_top()
                return

    def _close_top(self) -> None:
        if not self.stack:
            return
        tag, attrs = self.stack.pop()
        children = self.child_counts.pop()
        if children > self.max_children:
            self.max_children = children
            self.max_children_tag = tag
        if tag == "head":
            self.in_head = False
        if tag == "label" and self._label_depth > 0:
            self._label_depth -= 1
        if (attrs.get("aria-hidden") or "").strip().lower() == "true" and self.aria_hidden_depth > 0:
            self.aria_hidden_depth -= 1
        if tag == "svg":
            if self.svg_depth > 0:
                self.svg_depth -= 1
            if self._svg_info_stack:
                info = self._svg_info_stack.pop()
                acc = info.get("aria_label") or info.get("title") or ""
                if acc and self._interactive_stack:
                    self._interactive_stack[-1]["text_parts"].append(acc)
        if tag in HEADING_TAGS and self._heading_stack and self._heading_stack[-1]["tag"] == tag:
            hd = self._heading_stack.pop()
            self.headings.append({
                "level": int(tag[1]),
                "tag": tag,
                "text": _normalize_text(" ".join(hd["parts"])),
            })
        if tag in ("a", "button") and self._interactive_stack and self._interactive_stack[-1]["tag"] == tag:
            item = self._interactive_stack.pop()
            text = _normalize_text(" ".join(item["text_parts"]))
            rec = {
                "tag": tag,
                "href": item.get("href", ""),
                "target": item.get("target", ""),
                "rel": item.get("rel", ""),
                "aria_label": item.get("aria_label", ""),
                "aria_labelledby": item.get("aria_labelledby", ""),
                "title": item.get("title", ""),
                "text": text,
                "img_alt": _normalize_text(" ".join(item.get("img_alts", []))),
            }
            if tag == "a":
                self.anchors.append(rec)
            else:
                self.buttons.append(rec)

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tl = tag.lower()
        ad: Dict[str, str] = {}
        for k, v in attrs:
            kl = k.lower()
            if kl not in ad:
                ad[kl] = v if v is not None else ""

        # Implicit closing for common omitted end tags
        if tl in IMPLICIT_CLOSE_SAME and self.stack and self.stack[-1][0] == tl:
            self._close_top()
        elif tl in BLOCK_CLOSES_P and self.stack and self.stack[-1][0] == "p":
            self._close_top()

        # Parent child count
        if self.child_counts:
            self.child_counts[-1] += 1

        self.element_count += 1
        self.tag_freq[tl] += 1

        if self.svg_depth > 0:
            self.svg_inner_nodes += 1
            self.svg_bytes_approx += len(self.get_starttag_text() or "")

        if "id" in ad and ad["id"].strip():
            self.ids.append(ad["id"].strip())

        if "style" in ad and ad["style"].strip():
            self.inline_style_attr_count += 1
            self.inline_style_attr_bytes += len(ad["style"].encode("utf-8"))

        if tl == "html" and ad.get("lang"):
            self.html_lang = ad["lang"].strip()
        elif tl == "head":
            self.in_head = True
        elif tl == "meta":
            if "charset" in ad and ad["charset"].strip() and self.meta_charset is None:
                self.meta_charset = ad["charset"].strip()
                self.meta_charset_offset = self._approx_offset()
            elif (ad.get("http-equiv") or "").strip().lower() == "content-type" and self.meta_charset is None:
                m = CHARSET_RE.search(ad.get("content") or "")
                if m:
                    self.meta_charset = m.group(1)
                    self.meta_charset_offset = self._approx_offset()
            if (ad.get("name") or "").strip().lower() == "viewport":
                self.meta_viewport = (ad.get("content") or "").strip()
        elif tl == "link":
            self.links.append({
                "rel": (ad.get("rel") or "").strip().lower(),
                "href": (ad.get("href") or "").strip(),
                "as": (ad.get("as") or "").strip().lower(),
                "crossorigin": "crossorigin" in ad,
                "integrity": (ad.get("integrity") or "").strip(),
                "media": (ad.get("media") or "").strip(),
                "in_head": self.in_head,
            })
        elif tl == "img":
            alt_present = "alt" in ad
            alt_val = ad.get("alt", "") if alt_present else None
            self.images.append({
                "src": (ad.get("src") or "").strip(),
                "srcset": (ad.get("srcset") or "").strip(),
                "sizes": (ad.get("sizes") or "").strip(),
                "width": _safe_int(ad.get("width")),
                "height": _safe_int(ad.get("height")),
                "alt_present": alt_present,
                "alt": alt_val,
                "loading": (ad.get("loading") or "").strip().lower(),
                "decoding": (ad.get("decoding") or "").strip().lower(),
                "fetchpriority": (ad.get("fetchpriority") or "").strip().lower(),
            })
            if alt_val and self._interactive_stack:
                self._interactive_stack[-1]["img_alts"].append(alt_val)
        elif tl == "label":
            if ad.get("for", "").strip():
                self.label_fors.add(ad["for"].strip())
            self._label_depth += 1
        elif tl in ("input", "select", "textarea"):
            itype = (ad.get("type") or ("text" if tl == "input" else tl)).strip().lower()
            if itype not in INTERACTIVE_VOID_IGNORE_TYPES:
                self.form_controls.append({
                    "tag": tl,
                    "type": itype,
                    "id": (ad.get("id") or "").strip(),
                    "name": (ad.get("name") or "").strip(),
                    "aria_label": (ad.get("aria-label") or "").strip(),
                    "aria_labelledby": (ad.get("aria-labelledby") or "").strip(),
                    "title": (ad.get("title") or "").strip(),
                    "wrapped_in_label": self._label_depth > 0,
                })
        elif tl == "main":
            self.main_count += 1
        elif tl == "aside":
            self.aside_count += 1
        elif tl == "header":
            if not self._has_ancestor(SECTIONING_ELEMENTS):
                self.banner_count += 1
        elif tl == "footer":
            if not self._has_ancestor(SECTIONING_ELEMENTS):
                self.contentinfo_count += 1
        elif tl == "nav":
            self.navs.append({
                "aria_label": (ad.get("aria-label") or "").strip(),
                "aria_labelledby": (ad.get("aria-labelledby") or "").strip(),
            })
        elif tl == "script":
            self._in_script = True
            self._script_attrs = ad
            self._script_in_head = self.in_head
            self._script_buf = []
        elif tl == "style":
            self._in_style = True
            self.style_blocks += 1
            self._style_buf = []
        elif tl == "svg":
            self.svg_count += 1
            self.svg_depth += 1
            self.svg_bytes_approx += len(self.get_starttag_text() or "")
            self._svg_info_stack.append({
                "aria_label": (ad.get("aria-label") or "").strip(),
                "title": "",
            })
        elif tl == "title" and self.svg_depth > 0:
            self._in_svg_title = True
            self._svg_title_buf = []
        elif tl in HEADING_TAGS:
            self._heading_stack.append({"tag": tl, "parts": []})
        elif tl == "a" and "href" in ad:
            self._interactive_stack.append({
                "tag": "a",
                "href": (ad.get("href") or "").strip(),
                "target": (ad.get("target") or "").strip().lower(),
                "rel": (ad.get("rel") or "").strip().lower(),
                "aria_label": (ad.get("aria-label") or "").strip(),
                "aria_labelledby": (ad.get("aria-labelledby") or "").strip(),
                "title": (ad.get("title") or "").strip(),
                "text_parts": [],
                "img_alts": [],
            })
        elif tl == "button":
            self._interactive_stack.append({
                "tag": "button",
                "aria_label": (ad.get("aria-label") or "").strip(),
                "aria_labelledby": (ad.get("aria-labelledby") or "").strip(),
                "title": (ad.get("title") or "").strip(),
                "text_parts": [],
                "img_alts": [],
            })

        if tl not in VOID_ELEMENTS:
            if (ad.get("aria-hidden") or "").strip().lower() == "true":
                self.aria_hidden_depth += 1
            self.stack.append((tl, ad))
            self.child_counts.append(0)
            depth = self._current_depth()
            if depth > self.max_depth:
                self.max_depth = depth

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tl = tag.lower()
        self.handle_starttag(tag, attrs)
        if tl not in VOID_ELEMENTS:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        tl = tag.lower()
        if tl == "script" and self._in_script:
            body = "".join(self._script_buf)
            body_bytes = len(body.encode("utf-8"))
            self._record_script(self._script_attrs, body, body_bytes, self._script_in_head)
            self._in_script = False
            self._script_buf = []
        elif tl == "style" and self._in_style:
            body = "".join(self._style_buf)
            self.inline_style_bytes += len(body.encode("utf-8"))
            self._in_style = False
            self._style_buf = []
        elif tl == "title" and self._in_svg_title:
            if self._svg_info_stack:
                self._svg_info_stack[-1]["title"] = _normalize_text("".join(self._svg_title_buf))
            self._in_svg_title = False
            self._svg_title_buf = []

        if tl in VOID_ELEMENTS:
            return
        self._pop_to(tl)

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buf.append(data)
            return
        if self._in_style:
            self._style_buf.append(data)
            return
        if self._in_svg_title:
            self._svg_title_buf.append(data)
            self.svg_bytes_approx += len(data.encode("utf-8"))
            return
        if self.svg_depth > 0:
            self.svg_bytes_approx += len(data.encode("utf-8"))
            return

        stripped = data.strip()
        if not stripped:
            return
        if not self.in_head:
            self.visible_text_chars += len(_normalize_text(stripped))
        if self._heading_stack and self.aria_hidden_depth == 0:
            self._heading_stack[-1]["parts"].append(stripped)
        if self._interactive_stack and self.aria_hidden_depth == 0:
            self._interactive_stack[-1]["text_parts"].append(stripped)

    def handle_comment(self, data: str) -> None:
        self.comments_bytes += len(data.encode("utf-8")) + 7  # <!-- ... -->

    def _approx_offset(self) -> int:
        # getpos() returns (lineno, col); sufficient to check early charset placement
        lineno, col = self.getpos()
        if lineno == 1:
            return col
        # Conservative estimate using rawdata prefix up to current line
        raw = getattr(self, "rawdata", "") or ""
        if raw:
            lines = raw.splitlines(keepends=True)
            if lineno - 1 < len(lines):
                return sum(len(x.encode("utf-8")) for x in lines[: lineno - 1]) + col
        return (lineno - 1) * 80 + col

    def _record_script(self, attrs: Dict[str, str], body: str, body_bytes: int, in_head: bool) -> None:
        src = (attrs.get("src") or "").strip()
        stype = (attrs.get("type") or "").strip().lower()
        sid = (attrs.get("id") or "").strip()
        is_async = "async" in attrs
        is_defer = "defer" in attrs
        is_module = stype == "module"
        integrity = (attrs.get("integrity") or "").strip()
        same_origin = _is_same_origin(self.base_url, src) if src else True

        category = "inline_js"
        hydration_kind = None
        if stype == "application/ld+json":
            category = "jsonld"
        elif stype in ("application/json", "speculationrules") and sid == "__NEXT_DATA__":
            category = "hydration"
            hydration_kind = "nextjs_data"
        elif sid == "__NEXT_DATA__":
            category = "hydration"
            hydration_kind = "nextjs_data"
        elif src:
            category = "external_same_origin" if same_origin else "external_third_party"
        else:
            for hname, hpat in HYDRATION_PATTERNS:
                if hpat.search(body):
                    category = "hydration"
                    hydration_kind = hname
                    break

        render_blocking = False
        if in_head and category in ("external_same_origin", "external_third_party", "inline_js"):
            if not is_async and not is_defer and not is_module and stype not in ("application/ld+json", "importmap"):
                render_blocking = True

        self.scripts.append({
            "category": category,
            "hydration_kind": hydration_kind,
            "src": src,
            "type": stype,
            "id": sid,
            "bytes": body_bytes,
            "in_head": in_head,
            "async": is_async,
            "defer": is_defer,
            "module": is_module,
            "same_origin": same_origin,
            "integrity": bool(integrity),
            "render_blocking": render_blocking,
        })

    def finalize(self) -> None:
        while self.stack:
            self._close_top()


def _add_finding(
    findings: List[Dict[str, Any]],
    severity: str,
    code: str,
    route: str,
    message: str,
    detail: Optional[Dict[str, Any]] = None,
) -> None:
    item: Dict[str, Any] = {
        "severity": severity,
        "code": code,
        "route": route,
        "message": message,
    }
    if detail:
        item["detail"] = detail
    findings.append(item)


def analyze_html_page(
    html_text: str,
    raw_bytes_len: int,
    decoded_bytes_len: int,
    route: str,
    locale: str,
    base_url: str,
    page_url: str,
    headers: Dict[str, str],
    status: int,
    connect_ms: float = 0.0,
    ttfb_ms: float = 0.0,
    download_ms: float = 0.0,
    total_ms: float = 0.0,
    redirects: Optional[List[Dict[str, Any]]] = None,
    now_ts: Optional[float] = None,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Analyze a single decoded HTML page and emit structured metrics + findings."""
    findings: List[Dict[str, Any]] = []
    ts_now = now_ts if now_ts is not None else time.time()

    if status != 200:
        _add_finding(
            findings, "ERROR", "HTTP_STATUS_NOT_200", route,
            f"Expected HTTP 200 for {route}, got {status}.",
            {"status": status},
        )
    if not html_text.strip():
        _add_finding(findings, "ERROR", "HTML_EMPTY_BODY", route, f"Decoded HTML body is empty on {route}.")
        return {"route": route, "locale": locale, "status": status, "empty": True}, findings

    parser = DomPerfParser(base_url=base_url, page_url=page_url)
    parser.feed(html_text)
    parser.close()
    parser.finalize()

    # --- Layer 1: Transport & headers ---
    content_type = headers.get("content-type", "")
    content_encoding = headers.get("content-encoding", "").lower()
    vary = headers.get("vary", "")
    cf_cache = headers.get("cf-cache-status", "")

    if "charset=" not in content_type.lower():
        _add_finding(
            findings, "WARN", "CONTENT_TYPE_MISSING_CHARSET", route,
            f"Content-Type header '{content_type}' omits charset=utf-8.",
            {"contentType": content_type},
        )
    if content_encoding in ("gzip", "br", "deflate") and "accept-encoding" not in vary.lower():
        _add_finding(
            findings, "WARN", "VARY_MISSING_ACCEPT_ENCODING", route,
            f"Compressed response ({content_encoding}) omits 'Accept-Encoding' in Vary header (Vary: {vary or 'none'}).",
            {"contentEncoding": content_encoding, "vary": vary or None},
        )
    if ttfb_ms > TTFB_WARN_MS:
        _add_finding(
            findings, "WARN", "TTFB_SLOW", route,
            f"TTFB {ttfb_ms:.1f} ms exceeds {TTFB_WARN_MS:.0f} ms threshold (cf-cache-status={cf_cache or 'n/a'}).",
            {"ttfbMs": ttfb_ms, "connectMs": connect_ms, "cfCacheStatus": cf_cache or None},
        )
    if decoded_bytes_len > HTML_DECODED_WARN_BYTES:
        _add_finding(
            findings, "WARN", "HTML_DECODED_BLOAT", route,
            f"Decoded HTML size {decoded_bytes_len:,} B exceeds {HTML_DECODED_WARN_BYTES:,} B budget.",
            {"decodedBytes": decoded_bytes_len, "wireBytes": raw_bytes_len},
        )
    if raw_bytes_len > HTML_WIRE_WARN_BYTES:
        _add_finding(
            findings, "WARN", "HTML_WIRE_BLOAT", route,
            f"Wire HTML size {raw_bytes_len:,} B exceeds {HTML_WIRE_WARN_BYTES:,} B budget.",
            {"wireBytes": raw_bytes_len, "contentEncoding": content_encoding or "none"},
        )

    # --- Layer 2: DOM budget ---
    if parser.element_count > DOM_ERROR_ELEMENTS:
        _add_finding(
            findings, "ERROR", "DOM_SIZE_EXCESSIVE", route,
            f"DOM has {parser.element_count} elements (> {DOM_ERROR_ELEMENTS} error threshold).",
            {"elementCount": parser.element_count},
        )
    elif parser.element_count > DOM_WARN_ELEMENTS:
        _add_finding(
            findings, "WARN", "DOM_SIZE_HIGH", route,
            f"DOM has {parser.element_count} elements (> {DOM_WARN_ELEMENTS} Lighthouse threshold).",
            {"elementCount": parser.element_count},
        )
    if parser.max_depth > DOM_WARN_DEPTH:
        _add_finding(
            findings, "WARN", "DOM_DEPTH_HIGH", route,
            f"Max DOM depth {parser.max_depth} exceeds {DOM_WARN_DEPTH}.",
            {"maxDepth": parser.max_depth},
        )
    if parser.max_children > DOM_WARN_CHILDREN:
        _add_finding(
            findings, "WARN", "DOM_CHILDREN_HIGH", route,
            f"Single <{parser.max_children_tag}> parent has {parser.max_children} direct children (> {DOM_WARN_CHILDREN}).",
            {"tag": parser.max_children_tag, "maxChildren": parser.max_children},
        )
    if parser.inline_style_bytes > INLINE_STYLE_WARN_BYTES:
        _add_finding(
            findings, "WARN", "INLINE_STYLE_BLOAT", route,
            f"Inline <style> blocks total {parser.inline_style_bytes:,} B (> {INLINE_STYLE_WARN_BYTES:,} B).",
            {"inlineStyleBytes": parser.inline_style_bytes, "styleBlocks": parser.style_blocks},
        )

    text_ratio = round(parser.visible_text_chars / decoded_bytes_len, 4) if decoded_bytes_len else 0.0
    comp_ratio = round(1.0 - (raw_bytes_len / decoded_bytes_len), 4) if decoded_bytes_len and raw_bytes_len <= decoded_bytes_len else 0.0

    # --- Layer 3: Scripts, hydration & resource hints ---
    hydration_bytes = sum(s["bytes"] for s in parser.scripts if s["category"] == "hydration")
    hydration_kinds = sorted({s["hydration_kind"] for s in parser.scripts if s["hydration_kind"]})
    jsonld_bytes = sum(s["bytes"] for s in parser.scripts if s["category"] == "jsonld")
    inline_js_bytes = sum(s["bytes"] for s in parser.scripts if s["category"] == "inline_js")
    hydration_ratio = round(hydration_bytes / decoded_bytes_len, 4) if decoded_bytes_len else 0.0

    if hydration_ratio > HYDRATION_WARN_RATIO:
        _add_finding(
            findings, "WARN", "HYDRATION_PAYLOAD_HIGH", route,
            f"SSR hydration payload {hydration_bytes:,} B is {hydration_ratio*100:.1f}% of decoded HTML (> {HYDRATION_WARN_RATIO*100:.0f}%).",
            {"hydrationBytes": hydration_bytes, "decodedBytes": decoded_bytes_len, "kinds": hydration_kinds},
        )

    blocking_head_scripts = [s for s in parser.scripts if s["render_blocking"] and s["src"]]
    if blocking_head_scripts:
        _add_finding(
            findings, "WARN", "RENDER_BLOCKING_HEAD_SCRIPT", route,
            f"{len(blocking_head_scripts)} external script(s) in <head> lack async/defer/type=module.",
            {"scripts": [s["src"] for s in blocking_head_scripts[:5]]},
        )

    third_party_no_sri = [
        s["src"] for s in parser.scripts if s["category"] == "external_third_party" and not s["integrity"]
    ]
    if third_party_no_sri:
        _add_finding(
            findings, "INFO", "THIRD_PARTY_SCRIPT_NO_SRI", route,
            f"{len(third_party_no_sri)} third-party script(s) load without Subresource Integrity (integrity=).",
            {"scripts": third_party_no_sri[:5]},
        )

    modulepreloads = [l["href"] for l in parser.links if "modulepreload" in l["rel"].split() and l["href"]]
    preloads = [l["href"] for l in parser.links if "preload" in l["rel"].split() and l["href"]]
    stylesheets = [l["href"] for l in parser.links if "stylesheet" in l["rel"].split() and l["href"]]
    preconnects = [l["href"] for l in parser.links if "preconnect" in l["rel"].split() and l["href"]]
    dup_modulepreloads = [u for u, c in collections.Counter(modulepreloads).items() if c > 1]
    if dup_modulepreloads:
        _add_finding(
            findings, "WARN", "DUPLICATE_MODULEPRELOAD", route,
            f"Duplicate <link rel='modulepreload'> URL(s): {dup_modulepreloads[:5]}.",
            {"duplicates": dup_modulepreloads},
        )

    # --- Layer 4: Image hygiene & CLS ---
    missing_alt = 0
    missing_dims = 0
    data_uri_imgs = 0
    lazy_first_img = False
    expiring_urls: List[float] = []
    expired_count = 0
    img_srcs: List[str] = []

    for idx, img in enumerate(parser.images):
        src = img["src"]
        if src:
            img_srcs.append(src)
        if src.startswith("data:"):
            data_uri_imgs += 1
        if not img["alt_present"]:
            missing_alt += 1
        if img["width"] is None or img["height"] is None:
            missing_dims += 1
        if idx == 0 and img["loading"] == "lazy":
            lazy_first_img = True
        exp_raw = _extract_query_param(src, "exp")
        exp_ts = _safe_int(exp_raw)
        if exp_ts is not None and exp_ts > 1_000_000_000:
            days_left = (exp_ts - ts_now) / 86_400.0
            expiring_urls.append(days_left)
            if days_left <= 0:
                expired_count += 1

    if missing_alt:
        _add_finding(
            findings, "WARN", "IMG_MISSING_ALT", route,
            f"{missing_alt}/{len(parser.images)} <img> element(s) lack an alt attribute.",
            {"missingAlt": missing_alt, "totalImages": len(parser.images)},
        )
    if missing_dims:
        _add_finding(
            findings, "WARN", "IMG_MISSING_DIMENSIONS", route,
            f"{missing_dims}/{len(parser.images)} <img> element(s) lack explicit width/height (CLS risk).",
            {"missingDims": missing_dims, "totalImages": len(parser.images)},
        )
    if lazy_first_img:
        _add_finding(
            findings, "INFO", "IMG_FIRST_LAZY_LOADED", route,
            "First <img> on the page uses loading='lazy', which can delay LCP if above the fold.",
        )
    if data_uri_imgs:
        _add_finding(
            findings, "INFO", "IMG_DATA_URI_INLINE", route,
            f"{data_uri_imgs} <img> element(s) use inline data: URIs.",
        )
    if expired_count:
        _add_finding(
            findings, "ERROR", "IMG_PROXY_SIGNATURE_EXPIRED", route,
            f"{expired_count} signed image URL(s) already have expired exp= timestamps.",
            {"expiredCount": expired_count},
        )
    elif expiring_urls:
        min_days = min(expiring_urls)
        if min_days < EXPIRY_WARN_DAYS:
            _add_finding(
                findings, "WARN", "IMG_PROXY_SIGNATURE_EXPIRING_SOON", route,
                f"Signed image-proxy URL(s) expire in {min_days:.2f} days (< {EXPIRY_WARN_DAYS:.0f} days).",
                {"minDaysRemaining": round(min_days, 2), "signedCount": len(expiring_urls)},
            )
        else:
            _add_finding(
                findings, "INFO", "IMG_PROXY_SIGNED_TTL", route,
                f"{len(expiring_urls)} signed image-proxy URL(s) valid (min TTL {min_days:.2f} days).",
                {"minDaysRemaining": round(min_days, 2), "signedCount": len(expiring_urls)},
            )

    dup_img_counts = {u: c for u, c in collections.Counter(img_srcs).items() if c > 1}
    if dup_img_counts:
        _add_finding(
            findings, "INFO", "IMG_DUPLICATE_SRCS", route,
            f"{len(dup_img_counts)} unique image URL(s) repeat across {sum(dup_img_counts.values())} <img> tags (likely source avatars).",
            {"uniqueDuplicateUrls": len(dup_img_counts), "totalRepeatedTags": sum(dup_img_counts.values())},
        )

    # --- Layer 5: Heading hierarchy ---
    h1_list = [h for h in parser.headings if h["level"] == 1]
    if len(h1_list) == 0:
        _add_finding(findings, "ERROR", "HEADING_MISSING_H1", route, f"Page {route} has no <h1> element.")
    elif len(h1_list) > 1:
        _add_finding(
            findings, "WARN", "HEADING_MULTIPLE_H1", route,
            f"Page {route} has {len(h1_list)} <h1> elements.",
            {"h1Texts": [h["text"][:80] for h in h1_list]},
        )

    empty_headings = [h["tag"] for h in parser.headings if not h["text"]]
    if empty_headings:
        _add_finding(
            findings, "WARN", "HEADING_EMPTY", route,
            f"Found {len(empty_headings)} empty heading element(s): {empty_headings[:5]}.",
        )

    skipped_levels: List[str] = []
    prev_level: Optional[int] = None
    for h in parser.headings:
        lvl = h["level"]
        if prev_level is not None and lvl > prev_level + 1:
            skipped_levels.append(f"h{prev_level}->h{lvl} ({h['text'][:40]})")
        prev_level = lvl
    if skipped_levels:
        _add_finding(
            findings, "WARN", "HEADING_SKIPPED_LEVEL", route,
            f"Skipped heading level(s): {len(skipped_levels)} occurrence(s).",
            {"skips": skipped_levels[:5]},
        )

    long_headings = [h for h in parser.headings if len(h["text"]) > HEADING_WARN_LEN]
    if long_headings:
        _add_finding(
            findings, "WARN", "HEADING_TOO_LONG", route,
            f"{len(long_headings)} heading(s) exceed {HEADING_WARN_LEN} chars.",
            {"samples": [f"{h['tag']}({len(h['text'])})" for h in long_headings[:5]]},
        )

    # --- Layer 6: Accessibility & landmarks ---
    if not parser.html_lang:
        _add_finding(findings, "ERROR", "HTML_MISSING_LANG", route, f"Missing lang attribute on <html> in {route}.")
    else:
        lang_low = parser.html_lang.lower()
        if locale == "en" and not lang_low.startswith("en"):
            _add_finding(
                findings, "ERROR", "HTML_LANG_LOCALE_MISMATCH", route,
                f"EN route {route} has <html lang='{parser.html_lang}'>.",
            )
        elif locale == "zh" and not lang_low.startswith("zh"):
            _add_finding(
                findings, "ERROR", "HTML_LANG_LOCALE_MISMATCH", route,
                f"ZH route {route} has <html lang='{parser.html_lang}'>.",
            )

    if not parser.meta_charset:
        _add_finding(findings, "ERROR", "META_CHARSET_MISSING", route, f"Missing <meta charset> on {route}.")
    elif parser.meta_charset_offset is not None and parser.meta_charset_offset > 1024:
        _add_finding(
            findings, "WARN", "META_CHARSET_LATE", route,
            f"<meta charset> appears at approx byte {parser.meta_charset_offset} (> 1,024 B).",
        )

    if not parser.meta_viewport:
        _add_finding(findings, "WARN", "META_VIEWPORT_MISSING", route, f"Missing <meta name='viewport'> on {route}.")
    else:
        trap = _check_viewport_zoom_trap(parser.meta_viewport)
        if trap:
            _add_finding(
                findings, "ERROR", "VIEWPORT_ZOOM_TRAP", route,
                f"Viewport disables pinch-to-zoom ({trap}).",
                {"viewport": parser.meta_viewport},
            )

    if parser.main_count == 0:
        _add_finding(findings, "ERROR", "LANDMARK_MISSING_MAIN", route, f"Page {route} lacks a <main> landmark.")
    elif parser.main_count > 1:
        _add_finding(
            findings, "ERROR", "LANDMARK_MULTIPLE_MAIN", route,
            f"Page {route} has {parser.main_count} <main> landmarks (should be 1).",
        )

    if parser.contentinfo_count == 0:
        _add_finding(
            findings, "INFO", "LANDMARK_NO_FOOTER", route,
            f"Page {route} has no top-level <footer> (contentinfo) landmark.",
        )

    if len(parser.navs) > 1:
        unnamed_navs = sum(1 for n in parser.navs if not n["aria_label"] and not n["aria_labelledby"])
        if unnamed_navs:
            _add_finding(
                findings, "WARN", "LANDMARK_UNNAMED_NAV", route,
                f"{unnamed_navs}/{len(parser.navs)} <nav> landmarks lack aria-label/aria-labelledby.",
                {"totalNavs": len(parser.navs), "unnamedNavs": unnamed_navs},
            )

    empty_anchors = [
        a["href"] for a in parser.anchors
        if not a["text"] and not a["aria_label"] and not a["aria_labelledby"] and not a["title"] and not a["img_alt"]
    ]
    if empty_anchors:
        _add_finding(
            findings, "WARN", "ANCHOR_EMPTY_ACCESSIBLE_NAME", route,
            f"{len(empty_anchors)} <a href> element(s) lack accessible text/label.",
            {"samples": empty_anchors[:5]},
        )

    empty_buttons = [
        b for b in parser.buttons
        if not b["text"] and not b["aria_label"] and not b["aria_labelledby"] and not b["title"] and not b["img_alt"]
    ]
    if empty_buttons:
        _add_finding(
            findings, "WARN", "BUTTON_EMPTY_ACCESSIBLE_NAME", route,
            f"{len(empty_buttons)} <button> element(s) lack accessible text/label.",
        )

    unlabeled_controls = [
        c for c in parser.form_controls
        if not c["wrapped_in_label"]
        and not c["aria_label"]
        and not c["aria_labelledby"]
        and not c["title"]
        and (not c["id"] or c["id"] not in parser.label_fors)
    ]
    if unlabeled_controls:
        _add_finding(
            findings, "WARN", "FORM_CONTROL_UNLABELED", route,
            f"{len(unlabeled_controls)} form control(s) lack associated <label> or aria-label.",
            {"samples": [f"{c['tag']}[type={c['type']},name={c['name']}]" for c in unlabeled_controls[:5]]},
        )

    dup_ids = {k: v for k, v in collections.Counter(parser.ids).items() if v > 1}
    if dup_ids:
        _add_finding(
            findings, "WARN", "DUPLICATE_HTML_ID", route,
            f"Found {len(dup_ids)} duplicate HTML id attribute(s).",
            {"duplicates": dict(list(dup_ids.items())[:10])},
        )

    no_noopener = [
        a["href"] for a in parser.anchors
        if a["target"] == "_blank" and "noopener" not in a["rel"].split() and "noreferrer" not in a["rel"].split()
    ]
    if no_noopener:
        _add_finding(
            findings, "INFO", "TARGET_BLANK_NO_NOOPENER", route,
            f"{len(no_noopener)} target='_blank' anchor(s) omit rel='noopener' (modern browsers imply it).",
            {"samples": no_noopener[:5]},
        )

    heading_counts = {f"h{i}": sum(1 for h in parser.headings if h["level"] == i) for i in range(1, 7)}
    metrics: Dict[str, Any] = {
        "route": route,
        "locale": locale,
        "status": status,
        "finalUrl": page_url,
        "redirects": redirects or [],
        "timing": {
            "connectMs": connect_ms,
            "ttfbMs": ttfb_ms,
            "downloadMs": download_ms,
            "totalMs": total_ms,
        },
        "http": {
            "contentType": content_type,
            "contentEncoding": content_encoding or "none",
            "vary": vary or None,
            "cfCacheStatus": cf_cache or None,
            "wireBytes": raw_bytes_len,
            "decodedBytes": decoded_bytes_len,
            "compressionSavingsPct": round(comp_ratio * 100.0, 2),
        },
        "dom": {
            "elementCount": parser.element_count,
            "maxDepth": parser.max_depth,
            "maxChildren": parser.max_children,
            "maxChildrenTag": parser.max_children_tag,
            "visibleTextChars": parser.visible_text_chars,
            "textToHtmlRatio": text_ratio,
            "commentsBytes": parser.comments_bytes,
            "styleBlocks": parser.style_blocks,
            "inlineStyleBytes": parser.inline_style_bytes,
            "inlineStyleAttrCount": parser.inline_style_attr_count,
            "inlineStyleAttrBytes": parser.inline_style_attr_bytes,
            "svgCount": parser.svg_count,
            "svgInnerNodes": parser.svg_inner_nodes,
            "svgBytesApprox": parser.svg_bytes_approx,
            "topTags": parser.tag_freq.most_common(8),
        },
        "scripts": {
            "totalCount": len(parser.scripts),
            "hydrationBytes": hydration_bytes,
            "hydrationRatio": hydration_ratio,
            "hydrationKinds": hydration_kinds,
            "jsonldBytes": jsonld_bytes,
            "inlineJsBytes": inline_js_bytes,
            "externalSameOriginCount": sum(1 for s in parser.scripts if s["category"] == "external_same_origin"),
            "externalThirdPartyCount": sum(1 for s in parser.scripts if s["category"] == "external_third_party"),
            "blockingHeadScripts": len(blocking_head_scripts),
            "modulepreloadCount": len(modulepreloads),
            "preloadCount": len(preloads),
            "stylesheetCount": len(stylesheets),
            "preconnectCount": len(preconnects),
        },
        "images": {
            "total": len(parser.images),
            "missingAlt": missing_alt,
            "missingDimensions": missing_dims,
            "withSrcset": sum(1 for i in parser.images if i["srcset"]),
            "lazyCount": sum(1 for i in parser.images if i["loading"] == "lazy"),
            "asyncDecodingCount": sum(1 for i in parser.images if i["decoding"] == "async"),
            "duplicateUniqueUrls": len(dup_img_counts),
            "signedCount": len(expiring_urls),
            "minExpiryDays": round(min(expiring_urls), 2) if expiring_urls else None,
        },
        "headings": {
            "total": len(parser.headings),
            "counts": heading_counts,
            "h1Text": h1_list[0]["text"][:100] if h1_list else None,
            "skippedLevels": len(skipped_levels),
        },
        "a11y": {
            "htmlLang": parser.html_lang,
            "metaCharset": parser.meta_charset,
            "metaCharsetOffset": parser.meta_charset_offset,
            "metaViewport": parser.meta_viewport,
            "mainCount": parser.main_count,
            "bannerCount": parser.banner_count,
            "contentinfoCount": parser.contentinfo_count,
            "asideCount": parser.aside_count,
            "navCount": len(parser.navs),
            "unnamedNavCount": sum(1 for n in parser.navs if not n["aria_label"] and not n["aria_labelledby"]),
            "emptyAnchors": len(empty_anchors),
            "emptyButtons": len(empty_buttons),
            "unlabeledControls": len(unlabeled_controls),
            "duplicateIds": len(dup_ids),
        },
        "_assetCandidates": {
            "stylesheets": stylesheets,
            "modulepreloads": modulepreloads,
        },
    }
    return metrics, findings


def compare_locale_pair(
    name: str,
    en_metrics: Dict[str, Any],
    zh_metrics: Dict[str, Any],
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Compare paired EN vs ZH page metrics for structural/payload drift."""
    findings: List[Dict[str, Any]] = []
    if en_metrics.get("empty") or zh_metrics.get("empty"):
        return {"pair": name, "comparable": False}, findings

    def _delta(a: float, b: float) -> float:
        denom = max(a, b, 1.0)
        return round((a - b) / denom, 4)

    en_dom = en_metrics["dom"]["elementCount"]
    zh_dom = zh_metrics["dom"]["elementCount"]
    en_dec = en_metrics["http"]["decodedBytes"]
    zh_dec = zh_metrics["http"]["decodedBytes"]
    en_wire = en_metrics["http"]["wireBytes"]
    zh_wire = zh_metrics["http"]["wireBytes"]
    en_hyd = en_metrics["scripts"]["hydrationBytes"]
    zh_hyd = zh_metrics["scripts"]["hydrationBytes"]
    en_h = en_metrics["headings"]["total"]
    zh_h = zh_metrics["headings"]["total"]

    dom_diff_ratio = abs(en_dom - zh_dom) / max(en_dom, zh_dom, 1)
    if dom_diff_ratio > PAIR_DRIFT_WARN_RATIO and abs(en_dom - zh_dom) > 100:
        _add_finding(
            findings, "WARN", "LOCALE_PAIR_DOM_DRIFT", f"{en_metrics['route']} vs {zh_metrics['route']}",
            f"Pair '{name}' DOM element counts diverge by {dom_diff_ratio*100:.1f}% (EN={en_dom}, ZH={zh_dom}).",
            {"enElements": en_dom, "zhElements": zh_dom},
        )

    hyd_diff_ratio = abs(en_hyd - zh_hyd) / max(en_hyd, zh_hyd, 1)
    if hyd_diff_ratio > PAIR_DRIFT_WARN_RATIO and abs(en_hyd - zh_hyd) > 10_000:
        _add_finding(
            findings, "WARN", "LOCALE_PAIR_HYDRATION_DRIFT", f"{en_metrics['route']} vs {zh_metrics['route']}",
            f"Pair '{name}' hydration payload diverges by {hyd_diff_ratio*100:.1f}% (EN={en_hyd:,} B, ZH={zh_hyd:,} B).",
            {"enHydrationBytes": en_hyd, "zhHydrationBytes": zh_hyd},
        )

    comp = {
        "pair": name,
        "comparable": True,
        "enRoute": en_metrics["route"],
        "zhRoute": zh_metrics["route"],
        "domElements": {"en": en_dom, "zh": zh_dom, "deltaPct": round(_delta(en_dom, zh_dom) * 100, 1)},
        "decodedBytes": {"en": en_dec, "zh": zh_dec, "deltaPct": round(_delta(en_dec, zh_dec) * 100, 1)},
        "wireBytes": {"en": en_wire, "zh": zh_wire, "deltaPct": round(_delta(en_wire, zh_wire) * 100, 1)},
        "hydrationBytes": {"en": en_hyd, "zh": zh_hyd, "deltaPct": round(_delta(en_hyd, zh_hyd) * 100, 1)},
        "headingsTotal": {"en": en_h, "zh": zh_h},
        "modulepreloadCount": {
            "en": en_metrics["scripts"]["modulepreloadCount"],
            "zh": zh_metrics["scripts"]["modulepreloadCount"],
        },
    }
    return comp, findings


def audit_static_asset(client: TimedHttpClient, asset_url: str, kind: str) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    findings: List[Dict[str, Any]] = []
    accept = "text/css,*/*;q=0.1" if kind == "css" else "application/javascript,*/*;q=0.1"
    resp = client.get(asset_url, accept=accept, accept_encoding="gzip, deflate")
    cc = resp.headers.get("cache-control", "")
    ce = resp.headers.get("content-encoding", "").lower()
    max_age = _parse_max_age(cc)
    is_immutable = _has_directive(cc, "immutable")
    is_hashed = bool(HASHED_ASSET_RE.search(asset_url))

    path = urllib.parse.urlsplit(asset_url).path
    if resp.status != 200:
        _add_finding(
            findings, "ERROR", "ASSET_NOT_200", path,
            f"Static {kind.upper()} asset {path} returned HTTP {resp.status}.",
            {"status": resp.status, "error": resp.error},
        )
    else:
        if is_hashed and (not is_immutable or (max_age or 0) < ASSET_CACHE_MIN_MAX_AGE):
            _add_finding(
                findings, "WARN", "ASSET_CACHE_WEAK", path,
                f"Content-hashed {kind.upper()} asset lacks immutable/long max-age (Cache-Control: '{cc}').",
                {"cacheControl": cc, "maxAge": max_age, "immutable": is_immutable},
            )
        if resp.decoded_len > ASSET_SINGLE_WARN_BYTES:
            _add_finding(
                findings, "WARN", "ASSET_SIZE_LARGE", path,
                f"{kind.upper()} asset {path} decoded size {resp.decoded_len:,} B exceeds {ASSET_SINGLE_WARN_BYTES:,} B.",
                {"decodedBytes": resp.decoded_len, "wireBytes": resp.wire_len},
            )
        if not ce and resp.decoded_len > 2048:
            _add_finding(
                findings, "WARN", "ASSET_UNCOMPRESSED", path,
                f"{kind.upper()} asset {path} ({resp.decoded_len:,} B) served without compression.",
            )

    rec = {
        "url": asset_url,
        "path": path,
        "kind": kind,
        "status": resp.status,
        "contentEncoding": ce or "none",
        "cacheControl": cc or None,
        "immutable": is_immutable,
        "maxAge": max_age,
        "cfCacheStatus": resp.headers.get("cf-cache-status"),
        "wireBytes": resp.wire_len,
        "decodedBytes": resp.decoded_len,
        "ttfbMs": resp.ttfb_ms,
    }
    return rec, findings


def run_audit(
    client: TimedHttpClient,
    base_url: str,
    route_pairs: Optional[Sequence[Tuple[str, str, str]]] = None,
    sample_stories: int = 1,
    max_assets: int = 8,
    skip_assets: bool = False,
    skip_compression_probes: bool = False,
) -> Dict[str, Any]:
    started_at = _now_iso()
    pairs: List[Tuple[str, str, str]] = list(route_pairs or DEFAULT_ROUTE_PAIRS)
    all_findings: List[Dict[str, Any]] = []
    pages: List[Dict[str, Any]] = []
    pair_comparisons: List[Dict[str, Any]] = []
    compression_probes: List[Dict[str, Any]] = []
    assets: List[Dict[str, Any]] = []

    # Discover paired story sample(s) from sitemap-stories.xml
    sampled_stories: List[Tuple[str, str]] = []
    if sample_stories > 0:
        sm_url = _resolve_url(base_url, "/sitemap-stories.xml")
        sm_resp = client.get(sm_url, accept="application/xml,text/xml;q=0.9,*/*;q=0.8")
        if sm_resp.status == 200 and sm_resp.decoded_ok:
            sm_text = sm_resp.decoded_bytes.decode("utf-8", errors="replace")
            sampled_stories = _parse_sitemap_paired_stories(sm_text, limit=sample_stories)
            for idx, (en_p, zh_p) in enumerate(sampled_stories, start=1):
                pairs.append((f"story_{idx}", en_p, zh_p))
        else:
            _add_finding(
                all_findings, "INFO", "STORY_SAMPLE_SKIPPED", "/sitemap-stories.xml",
                f"Could not sample paired story from sitemap (status={sm_resp.status}).",
            )

    css_candidates: List[str] = []
    js_candidates: List[str] = []

    for name, en_route, zh_route in pairs:
        pair_results: Dict[str, Dict[str, Any]] = {}
        for locale, route in (("en", en_route), ("zh", zh_route)):
            full_url = _resolve_url(base_url, route)
            resp = client.get(full_url)
            if resp.error:
                _add_finding(
                    all_findings, "ERROR", "TRANSPORT_ERROR", route,
                    f"Request failed for {route}: {resp.error}",
                )
                pair_results[locale] = {"route": route, "locale": locale, "status": 0, "empty": True}
                pages.append(pair_results[locale])
                continue

            html_text = resp.decoded_bytes.decode("utf-8", errors="replace") if resp.decoded_ok else ""
            metrics, pf = analyze_html_page(
                html_text=html_text,
                raw_bytes_len=resp.wire_len,
                decoded_bytes_len=resp.decoded_len,
                route=route,
                locale=locale,
                base_url=base_url,
                page_url=resp.final_url,
                headers=resp.headers,
                status=resp.status,
                connect_ms=resp.connect_ms,
                ttfb_ms=resp.ttfb_ms,
                download_ms=resp.download_ms,
                total_ms=resp.total_ms,
                redirects=resp.redirects,
            )
            ac = metrics.pop("_assetCandidates", {})
            for href in ac.get("stylesheets", []):
                u = _resolve_url(base_url, href)
                if u not in css_candidates and _is_same_origin(base_url, u):
                    css_candidates.append(u)
            for href in ac.get("modulepreloads", []):
                u = _resolve_url(base_url, href)
                if u not in js_candidates and _is_same_origin(base_url, u):
                    js_candidates.append(u)

            pair_results[locale] = metrics
            pages.append(metrics)
            all_findings.extend(pf)

        comp, cf = compare_locale_pair(name, pair_results["en"], pair_results["zh"])
        pair_comparisons.append(comp)
        all_findings.extend(cf)

    # Compression negotiation matrix on primary EN homepage (and /zh for br check)
    if not skip_compression_probes and pairs:
        home_en = pairs[0][1]
        home_zh = pairs[0][2]
        probe_specs = [
            (home_en, "identity"),
            (home_en, "gzip, deflate"),
            (home_en, "br, gzip, deflate"),
            (home_zh, "br, gzip, deflate"),
        ]
        for route, ae in probe_specs:
            url = _resolve_url(base_url, route)
            resp = client.get(url, accept_encoding=ae)
            compression_probes.append({
                "route": route,
                "acceptEncoding": ae,
                "status": resp.status,
                "contentEncoding": resp.headers.get("content-encoding", "none").lower(),
                "vary": resp.headers.get("vary"),
                "cfCacheStatus": resp.headers.get("cf-cache-status"),
                "wireBytes": resp.wire_len,
                "decodedBytes": resp.decoded_len if resp.decoded_ok else None,
                "ttfbMs": resp.ttfb_ms,
            })

        # Compute factual gzip/br wire savings on home_en
        by_key = {(p["route"], p["acceptEncoding"]): p for p in compression_probes if p["status"] == 200}
        id_p = by_key.get((home_en, "identity"))
        gz_p = by_key.get((home_en, "gzip, deflate"))
        br_p = by_key.get((home_en, "br, gzip, deflate"))
        if gz_p and br_p and br_p["contentEncoding"] == "br" and gz_p["wireBytes"] > 0:
            br_vs_gz = round((1.0 - br_p["wireBytes"] / gz_p["wireBytes"]) * 100.0, 1)
            _add_finding(
                all_findings, "INFO", "COMPRESSION_BR_VS_GZIP", home_en,
                f"Brotli wire size ({br_p['wireBytes']:,} B) is {br_vs_gz:.1f}% smaller than gzip ({gz_p['wireBytes']:,} B).",
                {"brWireBytes": br_p["wireBytes"], "gzipWireBytes": gz_p["wireBytes"], "savingsPct": br_vs_gz},
            )
        if id_p and br_p and id_p["wireBytes"] > 0 and id_p["contentEncoding"] in ("none", "identity"):
            br_vs_id = round((1.0 - br_p["wireBytes"] / id_p["wireBytes"]) * 100.0, 1)
            _add_finding(
                all_findings, "INFO", "COMPRESSION_BR_VS_IDENTITY", home_en,
                f"Brotli wire size ({br_p['wireBytes']:,} B) saves {br_vs_id:.1f}% vs uncompressed identity ({id_p['wireBytes']:,} B).",
                {"brWireBytes": br_p["wireBytes"], "identityWireBytes": id_p["wireBytes"], "savingsPct": br_vs_id},
            )

    # Static asset spot-checks (stylesheets first, then modulepreload JS)
    if not skip_assets and max_assets > 0:
        selected: List[Tuple[str, str]] = []
        for u in css_candidates:
            if len(selected) < max_assets:
                selected.append(("css", u))
        for u in js_candidates:
            if len(selected) < max_assets:
                selected.append(("js", u))
        for kind, u in selected:
            rec, af = audit_static_asset(client, u, kind)
            assets.append(rec)
            all_findings.extend(af)

    severity_counts = collections.Counter(f["severity"] for f in all_findings)
    code_counts = collections.Counter(f["code"] for f in all_findings)
    finished_at = _now_iso()

    return {
        "tool": "html-perf-dom-audit",
        "version": "1.0.0",
        "baseUrl": base_url,
        "startedAt": started_at,
        "finishedAt": finished_at,
        "requests": {
            "count": client.requests_count,
            "wireBytes": client.total_wire_bytes,
            "decodedBytes": client.total_decoded_bytes,
            "errors": client.errors_count,
        },
        "summary": {
            "pagesAudited": len(pages),
            "pairsCompared": sum(1 for p in pair_comparisons if p.get("comparable")),
            "assetsAudited": len(assets),
            "errors": severity_counts.get("ERROR", 0),
            "warnings": severity_counts.get("WARN", 0),
            "info": severity_counts.get("INFO", 0),
            "findingsByCode": dict(code_counts.most_common()),
        },
        "compressionProbes": compression_probes,
        "pages": pages,
        "localePairComparisons": pair_comparisons,
        "assets": assets,
        "findings": all_findings,
    }


def format_text_report(report: Dict[str, Any]) -> str:
    s = report["summary"]
    req = report["requests"]
    lines: List[str] = [
        f"# HTML Performance, DOM Budget & A11y Audit — {report['baseUrl']}",
        "",
        f"- Started: `{report['startedAt']}` | Finished: `{report['finishedAt']}`",
        f"- Requests: `{req['count']}` | Wire: `{req['wireBytes']:,}` B | Decoded: `{req['decodedBytes']:,}` B | Transport errors: `{req['errors']}`",
        f"- Coverage: `{s['pagesAudited']}` pages, `{s['pairsCompared']}` bilingual pairs, `{s['assetsAudited']}` static assets",
        f"- Findings: **`{s['errors']}` ERROR**, **`{s['warnings']}` WARN**, **`{s['info']}` INFO**",
        "",
        "## Page Matrix",
        "",
        "| Route | Loc | Status | Wire B | Dec B | TTFB ms | CF | DOM Nodes | Depth | Hydr B (%) | Imgs (miss alt/dim) | Headings | Navs (unlab) |",
        "| :--- | :-: | :-: | --: | --: | --: | :-: | --: | --: | --: | :-: | :-: | :-: |",
    ]
    for p in report["pages"]:
        if p.get("empty"):
            lines.append(f"| `{p['route']}` | {p['locale']} | {p['status']} | - | - | - | - | - | - | - | - | - | - |")
            continue
        lines.append(
            f"| `{p['route']}` | {p['locale']} | {p['status']} "
            f"| {p['http']['wireBytes']:,} | {p['http']['decodedBytes']:,} "
            f"| {p['timing']['ttfbMs']:.1f} | {p['http']['cfCacheStatus'] or '-'} "
            f"| {p['dom']['elementCount']} | {p['dom']['maxDepth']} "
            f"| {p['scripts']['hydrationBytes']:,} ({p['scripts']['hydrationRatio']*100:.1f}%) "
            f"| {p['images']['total']} ({p['images']['missingAlt']}/{p['images']['missingDimensions']}) "
            f"| {p['headings']['total']} (skip {p['headings']['skippedLevels']}) "
            f"| {p['a11y']['navCount']} ({p['a11y']['unnamedNavCount']}) |"
        )

    if report["compressionProbes"]:
        lines.extend([
            "",
            "## Compression Negotiation Probes",
            "",
            "| Route | Accept-Encoding | Content-Encoding | Wire B | Vary | CF | TTFB ms |",
            "| :--- | :--- | :-: | --: | :--- | :-: | --: |",
        ])
        for cp in report["compressionProbes"]:
            lines.append(
                f"| `{cp['route']}` | `{cp['acceptEncoding']}` | `{cp['contentEncoding']}` "
                f"| {cp['wireBytes']:,} | `{cp['vary'] or 'none'}` | `{cp['cfCacheStatus'] or '-'}` | {cp['ttfbMs']:.1f} |"
            )

    if report["assets"]:
        lines.extend([
            "",
            "## Static Asset Spot-Check",
            "",
            "| Kind | Path | Status | Enc | Wire B | Dec B | Immutable | Max-Age |",
            "| :-: | :--- | :-: | :-: | --: | --: | :-: | --: |",
        ])
        for a in report["assets"]:
            lines.append(
                f"| {a['kind']} | `{a['path']}` | {a['status']} | `{a['contentEncoding']}` "
                f"| {a['wireBytes']:,} | {a['decodedBytes']:,} | {a['immutable']} | {a['maxAge'] or '-'} |"
            )

    if report["findings"]:
        lines.extend(["", "## Findings", ""])
        for f in report["findings"]:
            lines.append(f"- **[{f['severity']}] `{f['code']}`** (`{f['route']}`): {f['message']}")
    lines.append("")
    return "\n".join(lines)


def should_fail(report: Dict[str, Any], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    s = report["summary"]
    if fail_on == "error":
        return s["errors"] > 0
    if fail_on == "warn":
        return s["errors"] > 0 or s["warnings"] > 0
    return False


class HtmlPerfDomAuditTests(unittest.TestCase):
    """Deterministic offline unit tests covering all seven audit layers."""

    def test_clean_healthy_page_zero_errors_zero_warns(self) -> None:
        html = (
            '<!doctype html><html lang="en-US"><head><meta charset="utf-8"/>'
            '<meta name="viewport" content="width=device-width, initial-scale=1"/>'
            '<link rel="stylesheet" href="/assets/app-1234abcd.css"/>'
            '<script type="module" src="/assets/app-1234abcd.js"></script>'
            '<title>Clean</title></head><body>'
            '<header><nav aria-label="Primary"><a href="/en">Home</a></nav></header>'
            '<main><h1>Main Heading</h1><article><header><h2>Card Title</h2></header>'
            '<img src="/img.png" alt="Logo" width="32" height="32" loading="eager" decoding="async"/>'
            '<p>Readable summary content.</p>'
            '<form><label for="q">Search</label><input id="q" type="search"/></form>'
            '<button type="button" aria-label="Refresh">Go</button></article></main>'
            '<footer><p>Footer</p></footer></body></html>'
        )
        m, findings = analyze_html_page(
            html, len(html), len(html), "/en", "en",
            "https://example.com", "https://example.com/en",
            {"content-type": "text/html; charset=utf-8", "vary": "Accept-Encoding"},
            200, ttfb_ms=120.0,
        )
        errs = [f for f in findings if f["severity"] == "ERROR"]
        warns = [f for f in findings if f["severity"] == "WARN"]
        self.assertEqual(errs, [])
        self.assertEqual(warns, [])
        self.assertEqual(m["a11y"]["bannerCount"], 1)  # <header> inside <article> ignored!
        self.assertEqual(m["a11y"]["contentinfoCount"], 1)

    def test_detects_missing_charset_vary_and_slow_ttfb(self) -> None:
        html = '<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width"/></head><body><main><h1>Hi</h1></main><footer>ok</footer></body></html>'
        _, findings = analyze_html_page(
            html, 100, len(html), "/en", "en",
            "https://example.com", "https://example.com/en",
            {"content-type": "text/html", "content-encoding": "gzip"},
            200, ttfb_ms=2100.0,
        )
        codes = {f["code"] for f in findings}
        self.assertIn("CONTENT_TYPE_MISSING_CHARSET", codes)
        self.assertIn("VARY_MISSING_ACCEPT_ENCODING", codes)
        self.assertIn("TTFB_SLOW", codes)

    def test_detects_hydration_payload_and_blocking_head_script(self) -> None:
        payload = "x" * 2000
        html = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8"/>'
            '<meta name="viewport" content="width=device-width"/>'
            '<script src="/legacy.js"></script>'
            '<script src="https://cdn.example.net/beacon.js" async></script>'
            '</head><body><main><h1>Hydrated</h1>'
            f'<script>window.__reactRouterContext.streamController.enqueue("{payload}");</script>'
            '</main><footer>ok</footer></body></html>'
        )
        m, findings = analyze_html_page(
            html, 500, len(html.encode("utf-8")), "/en", "en",
            "https://example.com", "https://example.com/en",
            {"content-type": "text/html; charset=utf-8"},
            200,
        )
        codes = {f["code"] for f in findings}
        self.assertIn("HYDRATION_PAYLOAD_HIGH", codes)
        self.assertIn("RENDER_BLOCKING_HEAD_SCRIPT", codes)
        self.assertIn("THIRD_PARTY_SCRIPT_NO_SRI", codes)
        self.assertIn("react_router_stream", m["scripts"]["hydrationKinds"])

    def test_detects_image_cls_alt_and_expired_signature(self) -> None:
        now = 1_800_000_000.0
        exp_past = int(now - 3600)
        exp_soon = int(now + 12 * 3600)
        html = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8"/>'
            '<meta name="viewport" content="width=device-width"/></head><body><main><h1>Imgs</h1>'
            f'<img src="/api/img-proxy?u=a&amp;exp={exp_past}" loading="lazy"/>'
            f'<img src="/api/img-proxy?u=b&amp;exp={exp_soon}" alt="" width="24" height="24"/>'
            '</main><footer>ok</footer></body></html>'
        )
        m, findings = analyze_html_page(
            html, 200, len(html), "/en", "en",
            "https://example.com", "https://example.com/en",
            {"content-type": "text/html; charset=utf-8"},
            200, now_ts=now,
        )
        codes = {f["code"] for f in findings}
        self.assertIn("IMG_MISSING_ALT", codes)
        self.assertIn("IMG_MISSING_DIMENSIONS", codes)
        self.assertIn("IMG_FIRST_LAZY_LOADED", codes)
        self.assertIn("IMG_PROXY_SIGNATURE_EXPIRED", codes)
        self.assertEqual(m["images"]["missingAlt"], 1)
        self.assertEqual(m["images"]["missingDimensions"], 1)

    def test_detects_heading_skip_and_strips_aria_hidden_badge(self) -> None:
        html = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8"/>'
            '<meta name="viewport" content="width=device-width"/></head><body><main>'
            '<h1><span aria-hidden="true">F</span><span>FinHot</span></h1>'
            '<h3>Jumped Directly</h3>'
            '<h1>Second H1</h1>'
            '</main><footer>ok</footer></body></html>'
        )
        m, findings = analyze_html_page(
            html, 200, len(html), "/en", "en",
            "https://example.com", "https://example.com/en",
            {"content-type": "text/html; charset=utf-8"},
            200,
        )
        codes = {f["code"] for f in findings}
        self.assertEqual(m["headings"]["h1Text"], "FinHot")
        self.assertIn("HEADING_SKIPPED_LEVEL", codes)
        self.assertIn("HEADING_MULTIPLE_H1", codes)

    def test_detects_a11y_landmarks_zoom_trap_and_duplicate_ids(self) -> None:
        html = (
            '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"/>'
            '<meta name="viewport" content="width=device-width, user-scalable=no"/></head><body>'
            '<nav><a href="/a"></a></nav><nav aria-label="Menu"><button></button></nav>'
            '<div id="dup"></div><div id="dup"></div>'
            '<input type="text" name="email"/>'
            '<h1>No main</h1></body></html>'
        )
        _, findings = analyze_html_page(
            html, 200, len(html), "/en", "en",
            "https://example.com", "https://example.com/en",
            {"content-type": "text/html; charset=utf-8"},
            200,
        )
        codes = {f["code"] for f in findings}
        self.assertIn("HTML_LANG_LOCALE_MISMATCH", codes)
        self.assertIn("VIEWPORT_ZOOM_TRAP", codes)
        self.assertIn("LANDMARK_MISSING_MAIN", codes)
        self.assertIn("LANDMARK_UNNAMED_NAV", codes)
        self.assertIn("ANCHOR_EMPTY_ACCESSIBLE_NAME", codes)
        self.assertIn("BUTTON_EMPTY_ACCESSIBLE_NAME", codes)
        self.assertIn("FORM_CONTROL_UNLABELED", codes)
        self.assertIn("DUPLICATE_HTML_ID", codes)

    def test_dom_depth_and_children_thresholds_with_implicit_p_close(self) -> None:
        ps = "".join(f"<p>para {i}" for i in range(65))
        html = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8"/>'
            '<meta name="viewport" content="width=device-width"/></head><body>'
            f'<main><h1>Many Ps</h1><section>{ps}</section></main><footer>ok</footer></body></html>'
        )
        m, findings = analyze_html_page(
            html, 400, len(html), "/en", "en",
            "https://example.com", "https://example.com/en",
            {"content-type": "text/html; charset=utf-8"},
            200,
        )
        self.assertLess(m["dom"]["maxDepth"], 10)  # <p> implicitly closed, NOT nested 65 deep!
        self.assertGreaterEqual(m["dom"]["maxChildren"], 65)
        self.assertIn("DOM_CHILDREN_HIGH", {f["code"] for f in findings})

    def test_sitemap_parser_rejects_doctype_and_extracts_pair(self) -> None:
        bad = '<!DOCTYPE foo [<!ENTITY xxe "boom">]><urlset/>'
        self.assertEqual(_parse_sitemap_paired_stories(bad), [])
        good = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" '
            'xmlns:xhtml="http://www.w3.org/1999/xhtml">'
            '<url><loc>https://finhot.wangdada8208.xyz/en/story/11111111-1111-1111-1111-111111111111</loc>'
            '<xhtml:link rel="alternate" hreflang="zh-CN" href="https://finhot.wangdada8208.xyz/story/11111111-1111-1111-1111-111111111111"/></url>'
            '</urlset>'
        )
        self.assertEqual(
            _parse_sitemap_paired_stories(good),
            [("/en/story/11111111-1111-1111-1111-111111111111", "/story/11111111-1111-1111-1111-111111111111")],
        )

    def test_locale_pair_drift_detection(self) -> None:
        en_m = {
            "route": "/en", "empty": False,
            "http": {"decodedBytes": 180_000, "wireBytes": 30_000},
            "dom": {"elementCount": 1200},
            "scripts": {"hydrationBytes": 50_000, "modulepreloadCount": 9},
            "headings": {"total": 24},
        }
        zh_m = {
            "route": "/zh", "empty": False,
            "http": {"decodedBytes": 100_000, "wireBytes": 18_000},
            "dom": {"elementCount": 600},
            "scripts": {"hydrationBytes": 20_000, "modulepreloadCount": 9},
            "headings": {"total": 12},
        }
        comp, findings = compare_locale_pair("home", en_m, zh_m)
        self.assertTrue(comp["comparable"])
        codes = {f["code"] for f in findings}
        self.assertIn("LOCALE_PAIR_DOM_DRIFT", codes)
        self.assertIn("LOCALE_PAIR_HYDRATION_DRIFT", codes)

    def test_decode_body_gzip_deflate_and_br(self) -> None:
        sample = b"hello finhot " * 50
        gz = gzip.compress(sample)
        dec, ok, note = _decode_body(gz, "gzip")
        self.assertTrue(ok)
        self.assertEqual(dec, sample)
        self.assertEqual(note, "gzip")

        df = zlib.compress(sample)
        dec2, ok2, note2 = _decode_body(df, "deflate")
        self.assertTrue(ok2)
        self.assertEqual(dec2, sample)
        self.assertEqual(note2, "deflate")

        dec3, ok3, note3 = _decode_body(b"\x1b\x00", "br")
        self.assertFalse(ok3)
        self.assertEqual(note3, "br_undecoded_stdlib")


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(
        description="Zero-dependency HTML performance, DOM budget, SSR hydration, image hygiene, and a11y auditor."
    )
    p.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"Base URL (default: {DEFAULT_BASE_URL})")
    p.add_argument("--user-agent", default=DEFAULT_USER_AGENT, help="Custom User-Agent header")
    p.add_argument("--timeout", type=float, default=20.0, help="Per-request timeout seconds")
    p.add_argument("--delay", type=float, default=0.25, help="Polite delay between requests (seconds)")
    p.add_argument("--sample-stories", type=int, default=1, help="Number of paired stories sampled from /sitemap-stories.xml")
    p.add_argument("--max-assets", type=int, default=8, help="Max linked CSS/JS static assets to spot-check")
    p.add_argument("--skip-assets", action="store_true", help="Skip static asset spot-checks")
    p.add_argument("--skip-compression-probes", action="store_true", help="Skip identity/br/gzip comparison probes")
    p.add_argument("--json", dest="json_path", default="", help="Write JSON report to path, or '-' for stdout")
    p.add_argument("--md", dest="md_path", default="", help="Write Markdown report to path")
    p.add_argument("--fail-on", choices=("error", "warn", "none"), default="error", help="Exit 1 threshold")
    p.add_argument("--self-test", action="store_true", help="Run offline unit tests and exit")
    args = p.parse_args(argv)

    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(HtmlPerfDomAuditTests)
        runner = unittest.TextTestRunner(verbosity=2)
        result = runner.run(suite)
        return 0 if result.wasSuccessful() else 1

    client = TimedHttpClient(user_agent=args.user_agent, timeout=args.timeout, delay=args.delay)
    report = run_audit(
        client=client,
        base_url=args.base_url.rstrip("/"),
        sample_stories=args.sample_stories,
        max_assets=args.max_assets,
        skip_assets=args.skip_assets,
        skip_compression_probes=args.skip_compression_probes,
    )
    rendered = format_text_report(report)

    if args.json_path == "-":
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    else:
        if args.json_path:
            _atomic_write(args.json_path, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        sys.stdout.write(rendered)

    if args.md_path:
        _atomic_write(args.md_path, rendered)

    return 1 if should_fail(report, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())

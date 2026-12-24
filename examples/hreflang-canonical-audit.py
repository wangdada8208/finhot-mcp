#!/usr/bin/env python3
"""Audit bilingual hreflang symmetry, canonicals, meta, OpenGraph, Twitter Cards & OG images.

Zero dependencies (Python 3.8+ standard library only). This read-only auditor
builds a bilingual SEO metadata matrix across core pages, sitemap-sampled
reports/topics/stories, and known locale alias routes, checking six layers:

  1. Discovery & Alias Routing:
     Discovers URLs from /sitemap.xml and its child sitemaps (sampling both
     paired and unpaired EN/ZH URLs per child sitemap), plus optional alias
     probes (e.g., / vs /en, /zh/daily vs /daily) via manual non-redirecting
     HTTP GET requests to distinguish 301/308 redirects from 200 duplicates.
  2. Canonical, og:url & Robots Directives:
     Checks single <link rel="canonical">, HTTPS absolute URLs without
     fragments, same-origin host alignment, canonical vs og:url vs HTTP Link
     rel="canonical" parity, <meta name="viewport"> / charset, and conflicts
     between <meta name="robots"> / googlebot and HTTP X-Robots-Tag headers
     (including accidental noindex/nofollow on sitemap-listed pages).
  3. Full Pairwise hreflang Matrix & Bidirectional Symmetry:
     Validates BCP-47 hreflang codes, duplicate alternates, missing self
     references, missing/inconsistent x-default targets, <html lang> vs self
     hreflang alignment, and true reciprocal symmetry across fetched paired
     pages (HTTP 200, self-canonical, reciprocal hreflang, matching x-default).
  4. HTML lang, Title, Description & Cross-Page Uniqueness:
     Checks <html lang> vs URL locale and og:locale, single <title> and
     <meta name="description"> length bands (EN vs ZH), cross-page duplicate
     titles/descriptions across distinct canonical URLs, title/description
     parity with og:*/twitter:*, og:locale:alternate accuracy on paired vs
     unpaired pages, and Han-character leakage in English head metadata.
  5. OpenGraph & Twitter Card Completeness:
     Validates og:title, og:description, og:url, og:type, og:site_name,
     og:locale, og:image, og:image:{width,height,alt,type}, article:* ISO-8601
     timestamps (when og:type=article), twitter:card, twitter:title,
     twitter:description, twitter:image, twitter:image:alt, and og:image reuse
     across distinct canonical pages.
  6. Pure-Stdlib OG/Twitter Image Binary Audit:
     Deduplicates OG/Twitter image URLs, fetches bounded bodies without
     following redirects silently, checks HTTP 200 and Content-Type vs magic
     bytes, decodes binary dimensions for PNG (IHDR), JPEG (SOF), WebP
     (VP8X/VP8L/VP8), and GIF (GIF87a/89a), verifies declared
     og:image:width/height and og:image:type parity, checks aspect ratio,
     minimum resolution, file size limits, and caching headers.

Supports --offline-dir fixtures.json for deterministic CI and unit testing.
Read-only, HTTPS enforced by default (--allow-http overrides), bounded body
reads, atomic --out writes, never modifies remote state or prints credentials.
"""

from __future__ import annotations

import argparse
import datetime as dt
import html.parser
import json
import os
import re
import struct
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

DEFAULT_BASE = "https://finhot.wangdada8208.xyz"
DEFAULT_TIMEOUT = 20.0
MAX_ALLOWED_TIMEOUT = 60.0
DEFAULT_MAX_PAGES = 60
MAX_ALLOWED_PAGES = 150
DEFAULT_SAMPLE_PER_SITEMAP = 3
DEFAULT_MAX_IMAGE_PROBES = 24
MAX_HTML_BYTES = 4 * 1024 * 1024
MAX_SITEMAP_BYTES = 8 * 1024 * 1024
MAX_IMAGE_BYTES = 8 * 1024 * 1024
WARN_IMAGE_BYTES = 5 * 1024 * 1024
USER_AGENT = "finhot-mcp-hreflang-canonical-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

HAN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff]+")
ISO_DT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2}))?$"
)
BCP47_RE = re.compile(r"^(?:x-default|[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})*)$")
LINK_HEADER_RE = re.compile(r"<([^>]+)>\s*((?:;\s*[^,]+)*)")
LINK_PARAM_RE = re.compile(r';\s*([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^;,\s]*))')

FALLBACK_CORE_PATHS: Tuple[str, ...] = (
    "/en",
    "/zh",
    "/en/daily",
    "/daily",
    "/en/weekly",
    "/weekly",
    "/en/monthly",
    "/monthly",
    "/en/hot",
    "/hot",
    "/en/topics",
    "/topics",
    "/en/agent",
    "/agent",
    "/en/all",
    "/all",
)

DEFAULT_ALIAS_PROBES: Tuple[Tuple[str, str], ...] = (
    ("/", "/en"),
    ("/zh/daily", "/daily"),
    ("/zh/weekly", "/weekly"),
    ("/zh/monthly", "/monthly"),
    ("/zh/hot", "/hot"),
    ("/zh/topics", "/topics"),
    ("/zh/agent", "/agent"),
    ("/zh/all", "/all"),
)

VALID_OG_TYPES = frozenset(
    {
        "website",
        "article",
        "profile",
        "book",
        "video.movie",
        "video.episode",
        "video.tv_show",
        "video.other",
        "music.song",
        "music.album",
        "music.playlist",
        "music.radio_station",
    }
)
VALID_TWITTER_CARDS = frozenset({"summary", "summary_large_image", "app", "player"})
ROBOTS_NO_INDEX_TOKENS = frozenset({"noindex", "none"})
ROBOTS_NO_FOLLOW_TOKENS = frozenset({"nofollow", "none"})


class HttpResponse:
    """Bounded HTTP response container."""

    def __init__(
        self,
        url: str,
        status: int,
        headers: Dict[str, str],
        body: bytes,
        truncated: bool = False,
        error: Optional[str] = None,
        header_multi: Optional[Dict[str, List[str]]] = None,
    ) -> None:
        self.url = url
        self.status = status
        self.headers = {k.lower(): v for k, v in headers.items()}
        self.header_multi: Dict[str, List[str]] = {}
        if header_multi:
            for k, vals in header_multi.items():
                self.header_multi[k.lower()] = list(vals)
        else:
            for k, v in self.headers.items():
                self.header_multi[k] = [v]
        self.body = body
        self.truncated = truncated
        self.error = error

    def header_values(self, name: str) -> List[str]:
        return list(self.header_multi.get(name.lower(), []))


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent urllib from silently following redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_base_url(raw: str, allow_http: bool = False) -> str:
    parsed = urllib.parse.urlparse(raw.strip())
    if parsed.scheme not in ("https", "http"):
        raise ValueError(f"Unsupported URL scheme in --base: {raw!r}")
    if parsed.scheme == "http" and not allow_http:
        raise ValueError("HTTP base URL refused without --allow-http")
    if not parsed.netloc or parsed.username or parsed.password:
        raise ValueError(f"Invalid --base URL (missing host or contains credentials): {raw!r}")
    path = parsed.path.rstrip("/")
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))


def normalize_url_key(url: str) -> str:
    """Normalize a URL for comparison (lowercased scheme/host, default ports removed, trailing slash normalized)."""
    parsed = urllib.parse.urlparse(url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if port and not ((scheme == "https" and port == 443) or (scheme == "http" and port == 80)):
        netloc = f"{host}:{port}"
    else:
        netloc = host
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    return urllib.parse.urlunparse((scheme, netloc, path, "", parsed.query, ""))


def same_origin(url: str, base: str) -> bool:
    u = urllib.parse.urlparse(url)
    b = urllib.parse.urlparse(base)
    return (u.scheme.lower() == b.scheme.lower()) and ((u.hostname or "").lower() == (b.hostname or "").lower()) and (u.port == b.port)


def classify_url_locale(url: str) -> str:
    """Return 'en' for /en and /en/* paths, 'zh' otherwise for FinHot routes."""
    path = urllib.parse.urlparse(url).path or "/"
    if path == "/en" or path.startswith("/en/"):
        return "en"
    return "zh"


def lang_family(lang: str) -> str:
    low = (lang or "").strip().lower().replace("_", "-")
    if low == "x-default":
        return "x-default"
    if low.startswith("en"):
        return "en"
    if low.startswith("zh"):
        return "zh"
    return low.split("-", 1)[0] if low else ""


def count_han(text: str) -> int:
    return sum(len(m.group(0)) for m in HAN_RE.finditer(text or ""))


def extract_han_snippets(text: str, limit: int = 3) -> List[str]:
    snippets: List[str] = []
    for m in HAN_RE.finditer(text or ""):
        s = m.group(0)
        if s not in snippets:
            snippets.append(s)
        if len(snippets) >= limit:
            break
    return snippets


def parse_link_header(values: List[str], base_url: str) -> Tuple[List[str], List[Tuple[str, str]]]:
    """Parse HTTP Link headers into (canonical_urls, [(hreflang, url), ...])."""
    canonicals: List[str] = []
    alternates: List[Tuple[str, str]] = []
    for header_val in values:
        for match in LINK_HEADER_RE.finditer(header_val):
            raw_href = match.group(1).strip()
            params_str = match.group(2) or ""
            params: Dict[str, str] = {}
            for pm in LINK_PARAM_RE.finditer(params_str):
                key = pm.group(1).lower()
                val = pm.group(2) if pm.group(2) is not None else pm.group(3)
                params[key] = val.strip()
            rel_tokens = {tok.lower() for tok in params.get("rel", "").split()}
            resolved = urllib.parse.urljoin(base_url, raw_href)
            if "canonical" in rel_tokens:
                canonicals.append(resolved)
            if "alternate" in rel_tokens and "hreflang" in params:
                alternates.append((params["hreflang"], resolved))
    return canonicals, alternates


def parse_robots_directives(values: List[str]) -> Set[str]:
    """Extract normalized lowercase directive tokens from robots meta or X-Robots-Tag values."""
    tokens: Set[str] = set()
    for val in values:
        if not val:
            continue
        # Strip optional X-Robots-Tag bot prefix (e.g., "googlebot: noindex, nofollow")
        parts = val.split(",")
        for part in parts:
            p = part.strip().lower()
            if ":" in p:
                prefix, rest = p.split(":", 1)
                prefix = prefix.strip()
                if prefix in ("max-snippet", "max-image-preview", "max-video-preview", "unavailable_after"):
                    tokens.add(p)
                else:
                    # Bot-scoped directive like "googlebot: noindex"
                    tok = rest.strip()
                    if tok:
                        tokens.add(f"{prefix}:{tok}")
                        tokens.add(tok.split(":", 1)[0].strip())
            elif p:
                tokens.add(p)
    return tokens


def is_valid_iso_datetime(value: str) -> bool:
    v = (value or "").strip()
    if not ISO_DT_RE.match(v):
        return False
    try:
        candidate = v.replace("Z", "+00:00")
        if re.match(r"^\d{4}-\d{2}-\d{2}$", candidate):
            dt.date.fromisoformat(candidate)
            return True
        if re.search(r"[+-]\d{4}$", candidate):
            candidate = candidate[:-2] + ":" + candidate[-2:]
        dt.datetime.fromisoformat(candidate)
        return True
    except ValueError:
        return False


def parse_image_dimensions(data: bytes) -> Tuple[Optional[str], Optional[int], Optional[int]]:
    """Decode image format and (width, height) in pure stdlib for PNG, JPEG, WebP, and GIF."""
    if not data:
        return None, None, None

    # PNG: 8-byte signature + IHDR chunk (4 len + 4 'IHDR' + 4 width + 4 height)
    if data.startswith(b"\x89PNG\r\n\x1a\n") and len(data) >= 24:
        if data[12:16] == b"IHDR":
            w, h = struct.unpack(">II", data[16:24])
            return "image/png", int(w), int(h)
        return "image/png", None, None

    # GIF: GIF87a / GIF89a
    if (data.startswith(b"GIF87a") or data.startswith(b"GIF89a")) and len(data) >= 10:
        w, h = struct.unpack("<HH", data[6:10])
        return "image/gif", int(w), int(h)

    # WebP: RIFF <size> WEBP <chunk_type>
    if len(data) >= 16 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        chunk_type = data[12:16]
        if chunk_type == b"VP8X" and len(data) >= 30:
            w = 1 + int.from_bytes(data[24:27], "little")
            h = 1 + int.from_bytes(data[27:30], "little")
            return "image/webp", w, h
        if chunk_type == b"VP8L" and len(data) >= 25:
            if data[20] == 0x2F:
                bits = struct.unpack("<I", data[21:25])[0]
                w = (bits & 0x3FFF) + 1
                h = ((bits >> 14) & 0x3FFF) + 1
                return "image/webp", w, h
            return "image/webp", None, None
        if chunk_type == b"VP8 " and len(data) >= 30:
            if data[23:26] == b"\x9d\x01\x2a":
                w, h = struct.unpack("<HH", data[26:30])
                return "image/webp", int(w & 0x3FFF), int(h & 0x3FFF)
            return "image/webp", None, None
        return "image/webp", None, None

    # JPEG: SOI (FF D8) followed by segments until SOF marker
    if data.startswith(b"\xff\xd8"):
        pos = 2
        length = len(data)
        sof_markers = {
            0xC0, 0xC1, 0xC2, 0xC3,
            0xC5, 0xC6, 0xC7,
            0xC9, 0xCA, 0xCB,
            0xCD, 0xCE, 0xCF,
        }
        while pos < length - 1:
            if data[pos] != 0xFF:
                pos += 1
                continue
            while pos < length and data[pos] == 0xFF:
                pos += 1
            if pos >= length:
                break
            marker = data[pos]
            pos += 1
            if marker in (0xD8, 0xD9) or (0xD0 <= marker <= 0xD7) or marker == 0x01:
                continue
            if marker == 0xDA:  # Start of Scan (compressed data follows)
                break
            if pos + 2 > length:
                break
            seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
            if seg_len < 2:
                break
            if marker in sof_markers and pos + 7 <= length:
                h, w = struct.unpack(">HH", data[pos + 3 : pos + 7])
                return "image/jpeg", int(w), int(h)
            pos += seg_len
        return "image/jpeg", None, None

    return None, None, None


class HeadMetadataParser(html.parser.HTMLParser):
    """Extract <html lang>, <title>, <meta>, <link> canonical/alternate from HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.html_lang: Optional[str] = None
        self.html_lang_count: int = 0
        self.in_head: bool = False
        self.in_title: bool = False
        self._title_parts: List[str] = []
        self.titles: List[str] = []
        self.has_charset: bool = False
        self.has_viewport: bool = False
        self.canonicals: List[str] = []
        self.hreflangs: List[Tuple[str, str]] = []
        self.meta_name: Dict[str, List[str]] = {}
        self.meta_property: Dict[str, List[str]] = {}
        self.meta_http_equiv: Dict[str, List[str]] = {}
        self.all_og_image_entries: List[Dict[str, str]] = []
        self._current_og_image: Optional[Dict[str, str]] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}

        if t == "html":
            self.html_lang_count += 1
            if "lang" in attr_map and attr_map["lang"].strip():
                self.html_lang = attr_map["lang"].strip()
        elif t == "head":
            self.in_head = True
        elif t == "title" and (self.in_head or not self.titles):
            self.in_title = True
            self._title_parts = []
        elif t == "meta":
            if "charset" in attr_map and attr_map["charset"].strip():
                self.has_charset = True
            http_equiv = attr_map.get("http-equiv", "").strip().lower()
            content = attr_map.get("content", "")
            if http_equiv:
                self.meta_http_equiv.setdefault(http_equiv, []).append(content)
                if http_equiv == "content-type" and "charset=" in content.lower():
                    self.has_charset = True
            name = attr_map.get("name", "").strip().lower()
            if name:
                self.meta_name.setdefault(name, []).append(content)
                if name == "viewport" and content.strip():
                    self.has_viewport = True
            prop = attr_map.get("property", "").strip().lower()
            if prop:
                self.meta_property.setdefault(prop, []).append(content)
                if prop in ("og:image", "og:image:url", "og:image:secure_url"):
                    entry = {"url": content.strip()}
                    self.all_og_image_entries.append(entry)
                    self._current_og_image = entry
                elif prop.startswith("og:image:") and self._current_og_image is not None:
                    sub = prop[len("og:image:") :]
                    self._current_og_image[sub] = content.strip()
        elif t == "link":
            rel_tokens = {r.lower() for r in attr_map.get("rel", "").split()}
            href = attr_map.get("href", "").strip()
            if "canonical" in rel_tokens:
                self.canonicals.append(href)
            if "alternate" in rel_tokens and "hreflang" in attr_map:
                self.hreflangs.append((attr_map["hreflang"].strip(), href))

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "head":
            self.in_head = False
        elif t == "title" and self.in_title:
            self.in_title = False
            self.titles.append(re.sub(r"\s+", " ", "".join(self._title_parts)).strip())
            self._title_parts = []

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self._title_parts.append(data)


def parse_head_metadata(body: bytes) -> HeadMetadataParser:
    text = body.decode("utf-8", errors="replace")
    parser = HeadMetadataParser()
    parser.feed(text)
    parser.close()
    return parser


class Fetcher:
    """Cached, bounded, non-redirecting read-only HTTP fetcher (live or offline)."""

    def __init__(
        self,
        base: str,
        timeout: float = DEFAULT_TIMEOUT,
        allow_http: bool = False,
        user_agent: str = USER_AGENT,
        offline_fixtures: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> None:
        self.base = base
        self.timeout = min(max(timeout, 1.0), MAX_ALLOWED_TIMEOUT)
        self.allow_http = allow_http
        self.user_agent = user_agent
        self.offline_fixtures = offline_fixtures
        self._cache: Dict[str, Tuple[int, HttpResponse]] = {}
        self.requests_made: int = 0
        self.bytes_downloaded: int = 0
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    def get(self, url: str, max_bytes: int = MAX_HTML_BYTES) -> HttpResponse:
        key = normalize_url_key(url)
        cached = self._cache.get(key)
        if cached is not None:
            cached_cap, cached_resp = cached
            if not cached_resp.truncated or cached_cap >= max_bytes:
                return cached_resp

        parsed = urllib.parse.urlparse(url)
        if parsed.scheme == "http" and not self.allow_http:
            resp = HttpResponse(url, 0, {}, b"", error="http_disallowed")
            self._cache[key] = (max_bytes, resp)
            return resp
        if parsed.scheme not in ("https", "http"):
            resp = HttpResponse(url, 0, {}, b"", error=f"unsupported_scheme:{parsed.scheme}")
            self._cache[key] = (max_bytes, resp)
            return resp

        if self.offline_fixtures is not None:
            resp = self._fetch_offline(url, max_bytes)
        else:
            resp = self._fetch_live(url, max_bytes)

        self._cache[key] = (max_bytes, resp)
        return resp

    def _fetch_offline(self, url: str, max_bytes: int) -> HttpResponse:
        parsed = urllib.parse.urlparse(url)
        rel = parsed.path or "/"
        if parsed.query:
            rel = f"{rel}?{parsed.query}"
        entry = (
            self.offline_fixtures.get(url)
            or self.offline_fixtures.get(normalize_url_key(url))
            or self.offline_fixtures.get(rel)
        )
        if entry is None:
            return HttpResponse(url, 404, {"content-type": "text/plain"}, b"Not found in offline fixtures")
        status = int(entry.get("status", 200))
        headers = {str(k): str(v) for k, v in (entry.get("headers") or {}).items()}
        header_multi = entry.get("header_multi")
        if "body_hex" in entry:
            raw = bytes.fromhex(entry["body_hex"])
        elif "body_b64" in entry:
            import base64

            raw = base64.b64decode(entry["body_b64"])
        else:
            raw = str(entry.get("body", "")).encode("utf-8")
        truncated = len(raw) > max_bytes
        if truncated:
            raw = raw[:max_bytes]
        self.requests_made += 1
        self.bytes_downloaded += len(raw)
        return HttpResponse(url, status, headers, raw, truncated=truncated, header_multi=header_multi)

    def _fetch_live(self, url: str, max_bytes: int) -> HttpResponse:
        self.requests_made += 1
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "User-Agent": self.user_agent,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/*;q=0.8,*/*;q=0.5",
                "Accept-Encoding": "identity",
            },
        )
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                status = int(getattr(resp, "status", resp.getcode()))
                multi: Dict[str, List[str]] = {}
                for k, v in resp.headers.items():
                    multi.setdefault(k.lower(), []).append(v)
                flat = {k: ", ".join(vs) for k, vs in multi.items()}
                data = resp.read(max_bytes + 1)
                truncated = len(data) > max_bytes
                if truncated:
                    data = data[:max_bytes]
                self.bytes_downloaded += len(data)
                return HttpResponse(url, status, flat, data, truncated=truncated, header_multi=multi)
        except urllib.error.HTTPError as exc:
            multi = {}
            if exc.headers:
                for k, v in exc.headers.items():
                    multi.setdefault(k.lower(), []).append(v)
            flat = {k: ", ".join(vs) for k, vs in multi.items()}
            try:
                data = exc.read(65536)
            except Exception:
                data = b""
            self.bytes_downloaded += len(data)
            return HttpResponse(url, int(exc.code), flat, data, truncated=False, header_multi=multi)
        except Exception as exc:
            return HttpResponse(url, 0, {}, b"", error=f"{type(exc).__name__}: {exc}")


def parse_sitemap_xml(body: bytes) -> Tuple[List[str], List[Dict[str, Any]], Optional[str]]:
    """Parse sitemapindex or urlset XML. Returns (child_sitemaps, url_entries, error)."""
    try:
        root = ET.fromstring(body)
    except ET.ParseError as exc:
        return [], [], f"xml_parse_error: {exc}"

    def local(tag: str) -> str:
        return tag.split("}", 1)[1] if "}" in tag else tag

    rtag = local(root.tag)
    if rtag == "sitemapindex":
        children: List[str] = []
        for sm in root:
            if local(sm.tag) != "sitemap":
                continue
            for c in sm:
                if local(c.tag) == "loc" and c.text and c.text.strip():
                    children.append(c.text.strip())
        return children, [], None

    if rtag == "urlset":
        entries: List[Dict[str, Any]] = []
        for u in root:
            if local(u.tag) != "url":
                continue
            loc = ""
            alts: List[Tuple[str, str]] = []
            for c in u:
                ctag = local(c.tag)
                if ctag == "loc" and c.text:
                    loc = c.text.strip()
                elif ctag == "link":
                    hl = c.attrib.get("hreflang", "").strip()
                    hr = c.attrib.get("href", "").strip()
                    if hl and hr:
                        alts.append((hl, hr))
            if loc:
                entries.append({"loc": loc, "alternates": alts})
        return [], entries, None

    return [], [], f"unexpected_root_tag: {rtag}"


def load_offline_fixtures(offline_dir: str) -> Dict[str, Dict[str, Any]]:
    path = os.path.join(offline_dir, "fixtures.json")
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("fixtures.json must contain a JSON object mapping URL/path -> response spec")
    return data


def _add_finding(
    findings: List[Dict[str, Any]],
    severity: str,
    layer: str,
    code: str,
    url: str,
    message: str,
    detail: Optional[Dict[str, Any]] = None,
) -> None:
    entry: Dict[str, Any] = {
        "severity": severity,
        "layer": layer,
        "code": code,
        "url": url,
        "message": message,
    }
    if detail:
        entry["detail"] = detail
    findings.append(entry)


def discover_urls(
    fetcher: Fetcher,
    base: str,
    sample_per_sitemap: int,
    max_pages: int,
    findings: List[Dict[str, Any]],
) -> Tuple[List[str], Set[str], Dict[str, Any]]:
    """Discover core + sampled sitemap URLs. Returns (ordered_urls, sitemap_url_set, sitemap_summary)."""
    discovered: List[str] = []
    seen: Set[str] = set()
    sitemap_urls: Set[str] = set()
    sitemap_summary: Dict[str, Any] = {"indexFound": False, "children": []}

    def add_url(u: str) -> None:
        nk = normalize_url_key(u)
        if nk not in seen and len(discovered) < max_pages:
            seen.add(nk)
            discovered.append(u)

    index_url = f"{base}/sitemap.xml"
    resp = fetcher.get(index_url, max_bytes=MAX_SITEMAP_BYTES)
    if resp.status == 200 and resp.body:
        children, direct_entries, err = parse_sitemap_xml(resp.body)
        if err:
            _add_finding(findings, "WARN", "discovery", "sitemap_parse_error", index_url, err)
        elif children:
            sitemap_summary["indexFound"] = True
            for child_url in children:
                c_resp = fetcher.get(child_url, max_bytes=MAX_SITEMAP_BYTES)
                if c_resp.status != 200:
                    _add_finding(
                        findings,
                        "WARN",
                        "discovery",
                        "child_sitemap_http_error",
                        child_url,
                        f"Child sitemap returned HTTP {c_resp.status}",
                    )
                    continue
                _, entries, c_err = parse_sitemap_xml(c_resp.body)
                if c_err:
                    _add_finding(findings, "WARN", "discovery", "sitemap_parse_error", child_url, c_err)
                    continue
                child_locs = [e["loc"] for e in entries]
                for loc in child_locs:
                    sitemap_urls.add(normalize_url_key(loc))

                en_entries = [e for e in entries if classify_url_locale(e["loc"]) == "en"]
                zh_entries = [e for e in entries if classify_url_locale(e["loc"]) == "zh"]
                unpaired_entries = [
                    e
                    for e in entries
                    if len({lang_family(hl) for hl, _ in e["alternates"] if hl != "x-default"}) < 2
                ]
                child_info = {
                    "url": child_url,
                    "totalUrls": len(entries),
                    "enUrls": len(en_entries),
                    "zhUrls": len(zh_entries),
                    "unpairedUrls": len(unpaired_entries),
                }
                sitemap_summary["children"].append(child_info)

                is_core = "core" in urllib.parse.urlparse(child_url).path.lower()
                if is_core:
                    for e in entries:
                        add_url(e["loc"])
                else:
                    # Pick paired EN/ZH examples first, plus at least 1 unpaired if any exist
                    paired_en = [e for e in en_entries if e not in unpaired_entries]
                    paired_zh = [e for e in zh_entries if e not in unpaired_entries]
                    for e in paired_en[:sample_per_sitemap]:
                        add_url(e["loc"])
                        for hl, href in e["alternates"]:
                            if lang_family(hl) == "zh":
                                add_url(href)
                                break
                    for e in paired_zh[:sample_per_sitemap]:
                        add_url(e["loc"])
                        for hl, href in e["alternates"]:
                            if lang_family(hl) == "en":
                                add_url(href)
                                break
                    if unpaired_entries and sample_per_sitemap > 0:
                        add_url(unpaired_entries[0]["loc"])
        elif direct_entries:
            sitemap_summary["indexFound"] = True
            for e in direct_entries:
                sitemap_urls.add(normalize_url_key(e["loc"]))
                add_url(e["loc"])

    if not discovered:
        for path in FALLBACK_CORE_PATHS:
            add_url(f"{base}{path}")

    return discovered, sitemap_urls, sitemap_summary


def audit_alias_routes(
    fetcher: Fetcher,
    base: str,
    alias_pairs: Tuple[Tuple[str, str], ...],
    findings: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Probe alias routes without following redirects to detect 200 duplicates vs 301/308 redirects."""
    results: List[Dict[str, Any]] = []
    for alias_path, target_path in alias_pairs:
        alias_url = f"{base}{alias_path}"
        expected_target = f"{base}{target_path}"
        resp = fetcher.get(alias_url, max_bytes=MAX_HTML_BYTES)
        location = resp.headers.get("location", "")
        resolved_loc = urllib.parse.urljoin(alias_url, location) if location else ""
        rec: Dict[str, Any] = {
            "aliasUrl": alias_url,
            "expectedTarget": expected_target,
            "status": resp.status,
            "location": resolved_loc or None,
            "canonical": None,
            "verdict": "unknown",
        }
        if resp.error:
            rec["verdict"] = "error"
            rec["error"] = resp.error
            _add_finding(findings, "WARN", "aliases", "alias_fetch_error", alias_url, f"Alias probe failed: {resp.error}")
        elif resp.status in (301, 308):
            if normalize_url_key(resolved_loc) == normalize_url_key(expected_target):
                rec["verdict"] = "permanent_redirect_ok"
            else:
                rec["verdict"] = "redirect_target_mismatch"
                _add_finding(
                    findings,
                    "WARN",
                    "aliases",
                    "alias_redirect_target_mismatch",
                    alias_url,
                    f"Permanent redirect targets {resolved_loc} instead of {expected_target}",
                )
        elif resp.status in (302, 303, 307):
            rec["verdict"] = "temporary_redirect"
            _add_finding(
                findings,
                "WARN",
                "aliases",
                "alias_temporary_redirect",
                alias_url,
                f"Alias uses temporary HTTP {resp.status} instead of 301/308 to {resolved_loc}",
            )
        elif resp.status == 200:
            meta = parse_head_metadata(resp.body)
            canon = meta.canonicals[0] if meta.canonicals else None
            rec["canonical"] = canon
            if canon and normalize_url_key(canon) == normalize_url_key(expected_target):
                rec["verdict"] = "duplicate_200_canonicalized"
                if alias_path != "/":
                    _add_finding(
                        findings,
                        "WARN",
                        "aliases",
                        "alias_serves_200_instead_of_redirect",
                        alias_url,
                        f"Alias serves HTTP 200 with canonical pointing to {canon} instead of 301/308 redirect",
                        {"canonical": canon, "expectedTarget": expected_target},
                    )
                else:
                    _add_finding(
                        findings,
                        "INFO",
                        "aliases",
                        "root_canonicalizes_to_locale_home",
                        alias_url,
                        f"Root / serves HTTP 200 with canonical {canon} (intentional edge-cacheable default locale home)",
                        {"canonical": canon},
                    )
            else:
                rec["verdict"] = "duplicate_200_wrong_canonical"
                _add_finding(
                    findings,
                    "ERROR",
                    "aliases",
                    "alias_200_canonical_mismatch",
                    alias_url,
                    f"Alias serves HTTP 200 with canonical {canon!r} (expected {expected_target})",
                )
        elif resp.status == 404:
            rec["verdict"] = "not_found"
            _add_finding(
                findings,
                "INFO",
                "aliases",
                "alias_not_found",
                alias_url,
                f"Alias route returned HTTP 404 (no duplicate content served)",
            )
        else:
            rec["verdict"] = f"http_{resp.status}"
            _add_finding(
                findings,
                "WARN",
                "aliases",
                "alias_unexpected_status",
                alias_url,
                f"Alias route returned HTTP {resp.status}",
            )
        results.append(rec)
    return results


def audit_single_page(
    url: str,
    resp: HttpResponse,
    base: str,
    in_sitemap: bool,
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Parse and validate a single HTML page's canonical, hreflang, meta, OG & Twitter Card tags."""
    page_rec: Dict[str, Any] = {
        "url": url,
        "normKey": normalize_url_key(url),
        "localeFromUrl": classify_url_locale(url),
        "inSitemap": in_sitemap,
        "status": resp.status,
        "contentType": resp.headers.get("content-type", ""),
        "xRobotsTag": resp.header_values("x-robots-tag"),
        "httpLinkCanonicals": [],
        "httpLinkAlternates": [],
        "htmlLang": None,
        "canonical": None,
        "canonicalCount": 0,
        "isSelfCanonical": False,
        "robotsMeta": [],
        "googlebotMeta": [],
        "isNoindex": False,
        "isNofollow": False,
        "hasCharset": False,
        "hasViewport": False,
        "title": "",
        "titleCount": 0,
        "titleLen": 0,
        "description": "",
        "descriptionCount": 0,
        "descriptionLen": 0,
        "hreflangs": {},
        "hreflangList": [],
        "xDefault": None,
        "og": {},
        "ogImageEntries": [],
        "twitter": {},
        "hanLeaks": {},
    }

    if resp.error:
        _add_finding(findings, "ERROR", "fetch", "page_fetch_error", url, f"Fetch failed: {resp.error}")
        return page_rec
    if resp.status != 200:
        sev = "ERROR" if in_sitemap else "WARN"
        _add_finding(
            findings,
            sev,
            "fetch",
            "page_non_200",
            url,
            f"Expected HTTP 200, got {resp.status}",
            {"location": resp.headers.get("location"), "inSitemap": in_sitemap},
        )
        return page_rec
    if "html" not in page_rec["contentType"].lower():
        _add_finding(
            findings,
            "ERROR",
            "fetch",
            "page_not_html",
            url,
            f"Unexpected Content-Type for HTML page: {page_rec['contentType']!r}",
        )
        return page_rec

    http_canons, http_alts = parse_link_header(resp.header_values("link"), url)
    page_rec["httpLinkCanonicals"] = http_canons
    page_rec["httpLinkAlternates"] = [{"hreflang": hl, "href": hr} for hl, hr in http_alts]

    meta = parse_head_metadata(resp.body)
    page_rec["htmlLang"] = meta.html_lang
    page_rec["hasCharset"] = meta.has_charset
    page_rec["hasViewport"] = meta.has_viewport

    if not meta.has_charset:
        _add_finding(findings, "WARN", "meta", "missing_charset", url, "Missing <meta charset> declaration")
    if not meta.has_viewport:
        _add_finding(findings, "WARN", "meta", "missing_viewport", url, "Missing <meta name='viewport'> declaration")

    # Robots directives (meta + X-Robots-Tag)
    robots_meta = meta.meta_name.get("robots", [])
    googlebot_meta = meta.meta_name.get("googlebot", [])
    xrobots_vals = resp.header_values("x-robots-tag")
    page_rec["robotsMeta"] = robots_meta
    page_rec["googlebotMeta"] = googlebot_meta

    meta_tokens = parse_robots_directives(robots_meta + googlebot_meta)
    hdr_tokens = parse_robots_directives(xrobots_vals)
    all_tokens = meta_tokens | hdr_tokens
    page_rec["isNoindex"] = bool(all_tokens & ROBOTS_NO_INDEX_TOKENS)
    page_rec["isNofollow"] = bool(all_tokens & ROBOTS_NO_FOLLOW_TOKENS)

    if page_rec["isNoindex"] and in_sitemap:
        _add_finding(
            findings,
            "ERROR",
            "robots",
            "sitemap_url_noindex",
            url,
            "Sitemap-listed page carries noindex/none directive",
            {"metaRobots": robots_meta, "googlebot": googlebot_meta, "xRobotsTag": xrobots_vals},
        )
    if (bool(meta_tokens & ROBOTS_NO_INDEX_TOKENS) != bool(hdr_tokens & ROBOTS_NO_INDEX_TOKENS)) and hdr_tokens and meta_tokens:
        _add_finding(
            findings,
            "WARN",
            "robots",
            "robots_meta_header_conflict",
            url,
            "HTML meta robots and HTTP X-Robots-Tag disagree on indexability",
            {"metaTokens": sorted(meta_tokens), "headerTokens": sorted(hdr_tokens)},
        )

    # Canonical checks
    page_rec["canonicalCount"] = len(meta.canonicals)
    if len(meta.canonicals) == 0:
        _add_finding(findings, "ERROR", "canonical", "missing_canonical", url, "Missing <link rel='canonical'> tag")
    elif len(meta.canonicals) > 1:
        _add_finding(
            findings,
            "ERROR",
            "canonical",
            "multiple_canonicals",
            url,
            f"Found {len(meta.canonicals)} canonical tags; expected exactly 1",
            {"canonicals": meta.canonicals},
        )

    if meta.canonicals:
        canon = meta.canonicals[0]
        page_rec["canonical"] = canon
        cp = urllib.parse.urlparse(canon)
        if cp.scheme not in ("https", "http") or not cp.netloc:
            _add_finding(
                findings,
                "ERROR",
                "canonical",
                "canonical_not_absolute",
                url,
                f"Canonical URL is not absolute: {canon!r}",
            )
        else:
            if cp.scheme != "https" and urllib.parse.urlparse(base).scheme == "https":
                _add_finding(
                    findings,
                    "ERROR",
                    "canonical",
                    "canonical_not_https",
                    url,
                    f"Canonical URL is not HTTPS: {canon!r}",
                )
            if cp.fragment:
                _add_finding(
                    findings,
                    "ERROR",
                    "canonical",
                    "canonical_has_fragment",
                    url,
                    f"Canonical URL contains a fragment (#...): {canon!r}",
                )
            if not same_origin(canon, base):
                _add_finding(
                    findings,
                    "WARN",
                    "canonical",
                    "canonical_cross_origin",
                    url,
                    f"Canonical URL points to a different origin: {canon!r}",
                )
            is_self = normalize_url_key(canon) == normalize_url_key(url)
            page_rec["isSelfCanonical"] = is_self
            if not is_self:
                _add_finding(
                    findings,
                    "ERROR" if in_sitemap else "WARN",
                    "canonical",
                    "canonical_not_self",
                    url,
                    f"Canonical {canon!r} does not match page URL {url!r}",
                )

        if http_canons:
            for hc in http_canons:
                if normalize_url_key(hc) != normalize_url_key(canon):
                    _add_finding(
                        findings,
                        "ERROR",
                        "canonical",
                        "canonical_header_mismatch",
                        url,
                        f"HTTP Link rel=canonical ({hc}) disagrees with HTML canonical ({canon})",
                    )

    # HTML lang check
    expected_family = page_rec["localeFromUrl"]
    if not meta.html_lang:
        _add_finding(findings, "ERROR", "meta", "missing_html_lang", url, "Missing <html lang='...'> attribute")
    else:
        actual_family = lang_family(meta.html_lang)
        if actual_family != expected_family:
            _add_finding(
                findings,
                "ERROR",
                "meta",
                "html_lang_url_mismatch",
                url,
                f"<html lang='{meta.html_lang}'> disagrees with URL locale '{expected_family}'",
            )

    # Title & Description
    page_rec["titleCount"] = len(meta.titles)
    page_rec["title"] = meta.titles[0] if meta.titles else ""
    page_rec["titleLen"] = len(page_rec["title"])
    if len(meta.titles) == 0 or not page_rec["title"]:
        _add_finding(findings, "ERROR", "meta", "missing_title", url, "Missing or empty <title>")
    elif len(meta.titles) > 1:
        _add_finding(findings, "WARN", "meta", "multiple_titles", url, f"Found {len(meta.titles)} <title> elements")
    else:
        if expected_family == "en" and (page_rec["titleLen"] < 15 or page_rec["titleLen"] > 75):
            _add_finding(
                findings,
                "WARN",
                "meta",
                "title_length_out_of_range",
                url,
                f"EN <title> length {page_rec['titleLen']} outside recommended 15-75 chars",
                {"title": page_rec["title"]},
            )
        elif expected_family == "zh" and (page_rec["titleLen"] < 8 or page_rec["titleLen"] > 50):
            _add_finding(
                findings,
                "WARN",
                "meta",
                "title_length_out_of_range",
                url,
                f"ZH <title> length {page_rec['titleLen']} outside recommended 8-50 chars",
                {"title": page_rec["title"]},
            )

    descs = meta.meta_name.get("description", [])
    page_rec["descriptionCount"] = len(descs)
    page_rec["description"] = re.sub(r"\s+", " ", descs[0]).strip() if descs else ""
    page_rec["descriptionLen"] = len(page_rec["description"])
    if len(descs) == 0 or not page_rec["description"]:
        _add_finding(findings, "ERROR", "meta", "missing_description", url, "Missing or empty <meta name='description'>")
    elif len(descs) > 1:
        _add_finding(
            findings,
            "ERROR",
            "meta",
            "multiple_descriptions",
            url,
            f"Found {len(descs)} <meta name='description'> tags",
        )
    else:
        if expected_family == "en" and (page_rec["descriptionLen"] < 50 or page_rec["descriptionLen"] > 165):
            _add_finding(
                findings,
                "WARN",
                "meta",
                "description_length_out_of_range",
                url,
                f"EN meta description length {page_rec['descriptionLen']} outside recommended 50-165 chars",
            )
        elif expected_family == "zh" and (page_rec["descriptionLen"] < 20 or page_rec["descriptionLen"] > 120):
            _add_finding(
                findings,
                "WARN",
                "meta",
                "description_length_out_of_range",
                url,
                f"ZH meta description length {page_rec['descriptionLen']} outside recommended 20-120 chars",
            )

    # hreflang parsing & local validation
    seen_hl: Dict[str, str] = {}
    for hl_raw, href in meta.hreflangs:
        hl_norm = hl_raw.strip()
        page_rec["hreflangList"].append({"hreflang": hl_norm, "href": href})
        if not BCP47_RE.match(hl_norm):
            _add_finding(
                findings,
                "ERROR",
                "hreflang",
                "invalid_hreflang_code",
                url,
                f"Invalid hreflang code: {hl_norm!r}",
            )
        hl_key = hl_norm.lower()
        if hl_key in seen_hl:
            _add_finding(
                findings,
                "ERROR",
                "hreflang",
                "duplicate_hreflang_code",
                url,
                f"Duplicate hreflang='{hl_norm}' declarations ({seen_hl[hl_key]} vs {href})",
            )
        seen_hl[hl_key] = href
        hp = urllib.parse.urlparse(href)
        if hp.scheme not in ("https", "http") or not hp.netloc:
            _add_finding(
                findings,
                "ERROR",
                "hreflang",
                "hreflang_not_absolute",
                url,
                f"hreflang='{hl_norm}' URL is not absolute: {href!r}",
            )
        elif hp.scheme != "https" and urllib.parse.urlparse(base).scheme == "https":
            _add_finding(
                findings,
                "ERROR",
                "hreflang",
                "hreflang_not_https",
                url,
                f"hreflang='{hl_norm}' URL is not HTTPS: {href!r}",
            )
        if hp.fragment:
            _add_finding(
                findings,
                "ERROR",
                "hreflang",
                "hreflang_has_fragment",
                url,
                f"hreflang='{hl_norm}' URL contains a fragment: {href!r}",
            )
        if hl_key == "x-default":
            page_rec["xDefault"] = href

    # Compare HTML hreflangs vs HTTP Link hreflangs if present
    if http_alts:
        http_map = {hl.lower(): normalize_url_key(hr) for hl, hr in http_alts}
        html_map = {hl.lower(): normalize_url_key(hr) for hl, hr in meta.hreflangs}
        if http_map != html_map:
            _add_finding(
                findings,
                "WARN",
                "hreflang",
                "hreflang_header_html_mismatch",
                url,
                "HTTP Link hreflang alternates differ from HTML <link rel='alternate'> tags",
            )

    page_rec["hreflangs"] = seen_hl
    if seen_hl:
        self_target = None
        if meta.html_lang and meta.html_lang.lower() in seen_hl:
            self_target = seen_hl[meta.html_lang.lower()]
        else:
            for k, v in seen_hl.items():
                if k != "x-default" and lang_family(k) == expected_family:
                    self_target = v
                    break
        if self_target is None:
            _add_finding(
                findings,
                "ERROR",
                "hreflang",
                "missing_self_hreflang",
                url,
                f"hreflang block is missing self-reference for locale '{expected_family}'",
            )
        elif page_rec["canonical"] and normalize_url_key(self_target) != normalize_url_key(page_rec["canonical"]):
            _add_finding(
                findings,
                "ERROR",
                "hreflang",
                "self_hreflang_canonical_mismatch",
                url,
                f"Self hreflang ({self_target}) does not match canonical ({page_rec['canonical']})",
            )
        if "x-default" not in seen_hl:
            _add_finding(findings, "WARN", "hreflang", "missing_x_default", url, "hreflang block missing x-default")
    else:
        _add_finding(findings, "INFO", "hreflang", "no_hreflang_tags", url, "Page declares no hreflang alternates")

    # OpenGraph checks
    def first_prop(name: str) -> str:
        vals = meta.meta_property.get(name, [])
        return re.sub(r"\s+", " ", vals[0]).strip() if vals else ""

    def first_name(name: str) -> str:
        vals = meta.meta_name.get(name, [])
        return re.sub(r"\s+", " ", vals[0]).strip() if vals else ""

    og_fields = {
        "og:title": first_prop("og:title"),
        "og:description": first_prop("og:description"),
        "og:url": first_prop("og:url"),
        "og:type": first_prop("og:type"),
        "og:site_name": first_prop("og:site_name"),
        "og:locale": first_prop("og:locale"),
        "og:locale:alternate": meta.meta_property.get("og:locale:alternate", []),
        "og:image": first_prop("og:image"),
        "og:image:width": first_prop("og:image:width"),
        "og:image:height": first_prop("og:image:height"),
        "og:image:alt": first_prop("og:image:alt"),
        "og:image:type": first_prop("og:image:type"),
        "article:published_time": first_prop("article:published_time"),
        "article:modified_time": first_prop("article:modified_time"),
    }
    page_rec["og"] = og_fields
    page_rec["ogImageEntries"] = meta.all_og_image_entries

    for req_og in ("og:title", "og:description", "og:url", "og:type", "og:site_name", "og:locale", "og:image"):
        if not og_fields[req_og]:
            _add_finding(findings, "ERROR", "opengraph", f"missing_{req_og.replace(':', '_')}", url, f"Missing required {req_og}")

    if og_fields["og:url"] and page_rec["canonical"]:
        if normalize_url_key(og_fields["og:url"]) != normalize_url_key(page_rec["canonical"]):
            _add_finding(
                findings,
                "ERROR",
                "opengraph",
                "og_url_canonical_mismatch",
                url,
                f"og:url ({og_fields['og:url']}) disagrees with canonical ({page_rec['canonical']})",
            )

    if og_fields["og:type"] and og_fields["og:type"] not in VALID_OG_TYPES:
        _add_finding(
            findings,
            "WARN",
            "opengraph",
            "invalid_og_type",
            url,
            f"Unrecognized og:type value: {og_fields['og:type']!r}",
        )

    if og_fields["og:type"] == "article":
        for tkey in ("article:published_time", "article:modified_time"):
            val = og_fields[tkey]
            if val and not is_valid_iso_datetime(val):
                _add_finding(
                    findings,
                    "WARN",
                    "opengraph",
                    "invalid_article_timestamp",
                    url,
                    f"{tkey} is not valid ISO-8601: {val!r}",
                )

    if og_fields["og:locale"]:
        og_loc_fam = lang_family(og_fields["og:locale"])
        if og_loc_fam != expected_family:
            _add_finding(
                findings,
                "ERROR",
                "opengraph",
                "og_locale_mismatch",
                url,
                f"og:locale='{og_fields['og:locale']}' disagrees with URL locale '{expected_family}'",
            )
    if og_fields["og:locale:alternate"]:
        alt_langs_present = {lang_family(k) for k in seen_hl if k != "x-default"}
        for alt_loc in og_fields["og:locale:alternate"]:
            alt_fam = lang_family(alt_loc)
            if alt_fam == expected_family:
                _add_finding(
                    findings,
                    "WARN",
                    "opengraph",
                    "og_locale_alternate_matches_self",
                    url,
                    f"og:locale:alternate='{alt_loc}' matches the page's own locale",
                )
            elif len(alt_langs_present) < 2 and alt_fam not in alt_langs_present:
                _add_finding(
                    findings,
                    "WARN",
                    "opengraph",
                    "og_locale_alternate_without_hreflang_pair",
                    url,
                    f"Declares og:locale:alternate='{alt_loc}' without a corresponding hreflang alternate",
                )

    if og_fields["og:image"]:
        oip = urllib.parse.urlparse(og_fields["og:image"])
        if oip.scheme not in ("https", "http") or not oip.netloc:
            _add_finding(
                findings,
                "ERROR",
                "opengraph",
                "og_image_not_absolute",
                url,
                f"og:image URL is not absolute: {og_fields['og:image']!r}",
            )
        elif oip.scheme != "https" and urllib.parse.urlparse(base).scheme == "https":
            _add_finding(
                findings,
                "ERROR",
                "opengraph",
                "og_image_not_https",
                url,
                f"og:image URL is not HTTPS: {og_fields['og:image']!r}",
            )
        if not og_fields["og:image:alt"]:
            _add_finding(
                findings,
                "WARN",
                "opengraph",
                "missing_og_image_alt",
                url,
                "Missing og:image:alt accessibility description",
            )
        if not og_fields["og:image:width"] or not og_fields["og:image:height"]:
            _add_finding(
                findings,
                "INFO",
                "opengraph",
                "missing_og_image_dimensions",
                url,
                "Missing og:image:width and/or og:image:height",
            )

    # Title / Description consistency with OG
    if page_rec["title"] and og_fields["og:title"] and og_fields["og:title"] != page_rec["title"]:
        _add_finding(
            findings,
            "INFO",
            "consistency",
            "og_title_differs_from_title",
            url,
            "og:title differs from <title>",
            {"title": page_rec["title"], "ogTitle": og_fields["og:title"]},
        )
    if page_rec["description"] and og_fields["og:description"] and og_fields["og:description"] != page_rec["description"]:
        _add_finding(
            findings,
            "INFO",
            "consistency",
            "og_description_differs_from_meta",
            url,
            "og:description differs from <meta name='description'>",
        )

    # Twitter Card checks
    tw_fields = {
        "twitter:card": first_name("twitter:card") or first_prop("twitter:card"),
        "twitter:title": first_name("twitter:title") or first_prop("twitter:title"),
        "twitter:description": first_name("twitter:description") or first_prop("twitter:description"),
        "twitter:image": first_name("twitter:image") or first_prop("twitter:image"),
        "twitter:image:alt": first_name("twitter:image:alt") or first_prop("twitter:image:alt"),
    }
    page_rec["twitter"] = tw_fields

    if not tw_fields["twitter:card"]:
        _add_finding(findings, "WARN", "twitter", "missing_twitter_card", url, "Missing twitter:card meta tag")
    elif tw_fields["twitter:card"] not in VALID_TWITTER_CARDS:
        _add_finding(
            findings,
            "WARN",
            "twitter",
            "invalid_twitter_card",
            url,
            f"Unrecognized twitter:card value: {tw_fields['twitter:card']!r}",
        )
    for tk in ("twitter:title", "twitter:description", "twitter:image"):
        if not tw_fields[tk]:
            _add_finding(findings, "WARN", "twitter", f"missing_{tk.replace(':', '_')}", url, f"Missing {tk}")
    if tw_fields["twitter:image"] and not tw_fields["twitter:image:alt"]:
        _add_finding(
            findings,
            "WARN",
            "twitter",
            "missing_twitter_image_alt",
            url,
            "Missing twitter:image:alt accessibility description",
        )
    if tw_fields["twitter:image"] and og_fields["og:image"] and tw_fields["twitter:image"] != og_fields["og:image"]:
        _add_finding(
            findings,
            "INFO",
            "twitter",
            "twitter_image_differs_from_og",
            url,
            f"twitter:image ({tw_fields['twitter:image']}) differs from og:image ({og_fields['og:image']})",
        )

    # CJK / Han leakage in English head metadata
    if expected_family == "en":
        check_fields = {
            "title": page_rec["title"],
            "description": page_rec["description"],
            "og:title": og_fields["og:title"],
            "og:description": og_fields["og:description"],
            "og:site_name": og_fields["og:site_name"],
            "twitter:title": tw_fields["twitter:title"],
            "twitter:description": tw_fields["twitter:description"],
        }
        for fname, fval in check_fields.items():
            cnt = count_han(fval)
            if cnt > 0:
                snippets = extract_han_snippets(fval)
                page_rec["hanLeaks"][fname] = {"count": cnt, "snippets": snippets}
                _add_finding(
                    findings,
                    "ERROR",
                    "i18n",
                    "en_head_han_leakage",
                    url,
                    f"English head field {fname} contains {cnt} Han character(s): {snippets}",
                )

    return page_rec


def check_hreflang_symmetry(
    pages_by_key: Dict[str, Dict[str, Any]],
    fetcher: Fetcher,
    base: str,
    sitemap_urls: Set[str],
    max_pages: int,
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Verify bidirectional hreflang reciprocity and x-default alignment across pages."""
    # First fetch any missing alternate targets up to max_pages
    extra_fetched = 0
    pending_targets: List[str] = []
    for prec in list(pages_by_key.values()):
        for hl, href in prec.get("hreflangs", {}).items():
            nk = normalize_url_key(href)
            if nk not in pages_by_key and same_origin(href, base):
                if href not in pending_targets:
                    pending_targets.append(href)

    for target_url in pending_targets:
        if len(pages_by_key) >= max_pages:
            break
        nk = normalize_url_key(target_url)
        if nk in pages_by_key:
            continue
        resp = fetcher.get(target_url, max_bytes=MAX_HTML_BYTES)
        prec = audit_single_page(target_url, resp, base, nk in sitemap_urls, findings)
        pages_by_key[nk] = prec
        extra_fetched += 1

    checked_edges = 0
    reciprocal_ok = 0
    broken_edges = 0
    non_reciprocal = 0
    x_default_mismatches = 0
    skipped_unfetched = 0

    for src_key, src in pages_by_key.items():
        if src.get("status") != 200:
            continue
        src_url = src["url"]
        src_canon_key = normalize_url_key(src["canonical"]) if src.get("canonical") else src_key
        for hl, target_href in src.get("hreflangs", {}).items():
            hl_low = hl.lower()
            if hl_low == "x-default":
                continue
            target_key = normalize_url_key(target_href)
            if target_key == src_canon_key:
                continue  # Self reference already validated
            target = pages_by_key.get(target_key)
            if target is None:
                skipped_unfetched += 1
                continue
            checked_edges += 1
            if target.get("status") != 200:
                broken_edges += 1
                _add_finding(
                    findings,
                    "ERROR",
                    "hreflang",
                    "hreflang_target_non_200",
                    src_url,
                    f"hreflang='{hl}' points to {target_href} which returned HTTP {target.get('status')}",
                )
                continue
            if target.get("isNoindex"):
                broken_edges += 1
                _add_finding(
                    findings,
                    "ERROR",
                    "hreflang",
                    "hreflang_target_noindex",
                    src_url,
                    f"hreflang='{hl}' points to noindex page {target_href}",
                )
            # Check target returns a link pointing back to src_canon_key
            target_hls = target.get("hreflangs", {})
            back_keys = {normalize_url_key(v) for k, v in target_hls.items() if k != "x-default"}
            if src_canon_key not in back_keys:
                non_reciprocal += 1
                _add_finding(
                    findings,
                    "ERROR",
                    "hreflang",
                    "hreflang_not_reciprocal",
                    src_url,
                    f"hreflang='{hl}' -> {target_href} lacks a return hreflang back to {src.get('canonical') or src_url}",
                )
            else:
                reciprocal_ok += 1
            # Check x-default agreement
            sx = src.get("xDefault")
            tx = target.get("xDefault")
            if sx and tx and normalize_url_key(sx) != normalize_url_key(tx):
                x_default_mismatches += 1
                _add_finding(
                    findings,
                    "ERROR",
                    "hreflang",
                    "hreflang_x_default_mismatch",
                    src_url,
                    f"x-default disagrees between {src_url} ({sx}) and {target_href} ({tx})",
                )

    return {
        "extraTargetsFetched": extra_fetched,
        "edgesChecked": checked_edges,
        "reciprocalOk": reciprocal_ok,
        "brokenEdges": broken_edges,
        "nonReciprocal": non_reciprocal,
        "xDefaultMismatches": x_default_mismatches,
        "skippedUnfetched": skipped_unfetched,
    }


def check_cross_page_duplicates(
    pages_by_key: Dict[str, Dict[str, Any]],
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Detect duplicate titles, descriptions, and shared OG images across distinct canonical pages."""
    title_map: Dict[str, List[str]] = {}
    desc_map: Dict[str, List[str]] = {}
    og_img_map: Dict[str, List[str]] = {}

    for prec in pages_by_key.values():
        if prec.get("status") != 200 or not prec.get("isSelfCanonical", False):
            continue
        url = prec["url"]
        if prec["title"]:
            title_map.setdefault(prec["title"].strip(), []).append(url)
        if prec["description"]:
            desc_map.setdefault(prec["description"].strip(), []).append(url)
        img = prec.get("og", {}).get("og:image", "")
        if img:
            og_img_map.setdefault(img, []).append(url)

    dup_titles = {k: v for k, v in title_map.items() if len(v) > 1}
    dup_descs = {k: v for k, v in desc_map.items() if len(v) > 1}
    shared_og_images = {k: v for k, v in og_img_map.items() if len(v) > 1}

    for title, urls in dup_titles.items():
        _add_finding(
            findings,
            "ERROR",
            "uniqueness",
            "duplicate_title",
            urls[0],
            f"Duplicate <title> shared across {len(urls)} distinct canonical pages",
            {"title": title, "urls": urls},
        )
    for desc, urls in dup_descs.items():
        _add_finding(
            findings,
            "WARN",
            "uniqueness",
            "duplicate_description",
            urls[0],
            f"Duplicate meta description shared across {len(urls)} distinct canonical pages",
            {"description": desc[:140], "urls": urls},
        )
    for img, urls in shared_og_images.items():
        _add_finding(
            findings,
            "INFO",
            "uniqueness",
            "shared_og_image",
            img,
            f"OG image shared across {len(urls)} distinct canonical pages",
            {"urls": urls},
        )

    return {
        "duplicateTitleGroups": len(dup_titles),
        "duplicateDescriptionGroups": len(dup_descs),
        "sharedOgImageGroups": len(shared_og_images),
        "duplicateTitles": [{"title": k, "urls": v} for k, v in dup_titles.items()],
        "duplicateDescriptions": [{"description": k[:160], "urls": v} for k, v in dup_descs.items()],
        "sharedOgImages": [{"image": k, "urls": v} for k, v in shared_og_images.items()],
    }


def audit_og_images(
    pages_by_key: Dict[str, Dict[str, Any]],
    fetcher: Fetcher,
    max_image_probes: int,
    findings: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Probe deduplicated OG/Twitter images and verify HTTP 200, MIME, magic bytes, dimensions & size."""
    img_refs: Dict[str, List[Dict[str, Any]]] = {}
    for prec in pages_by_key.values():
        if prec.get("status") != 200:
            continue
        og = prec.get("og", {})
        tw = prec.get("twitter", {})
        og_img = og.get("og:image", "")
        if og_img:
            img_refs.setdefault(og_img, []).append(
                {
                    "page": prec["url"],
                    "source": "og:image",
                    "declaredWidth": og.get("og:image:width") or None,
                    "declaredHeight": og.get("og:image:height") or None,
                    "declaredType": og.get("og:image:type") or None,
                    "twitterCard": tw.get("twitter:card") or None,
                }
            )
        tw_img = tw.get("twitter:image", "")
        if tw_img and tw_img != og_img:
            img_refs.setdefault(tw_img, []).append(
                {
                    "page": prec["url"],
                    "source": "twitter:image",
                    "declaredWidth": None,
                    "declaredHeight": None,
                    "declaredType": None,
                    "twitterCard": tw.get("twitter:card") or None,
                }
            )

    results: List[Dict[str, Any]] = []
    for img_url in sorted(img_refs.keys())[:max_image_probes]:
        refs = img_refs[img_url]
        resp = fetcher.get(img_url, max_bytes=MAX_IMAGE_BYTES)
        ct_raw = resp.headers.get("content-type", "")
        ct_base = ct_raw.split(";", 1)[0].strip().lower()
        magic_mime, width, height = parse_image_dimensions(resp.body)
        aspect = round(width / height, 3) if (width and height) else None
        rec: Dict[str, Any] = {
            "url": img_url,
            "referencedByPages": len(refs),
            "status": resp.status,
            "contentType": ct_base,
            "detectedMime": magic_mime,
            "bytes": len(resp.body),
            "truncated": resp.truncated,
            "width": width,
            "height": height,
            "aspectRatio": aspect,
            "cacheControl": resp.headers.get("cache-control", ""),
            "etagPresent": bool(resp.headers.get("etag")),
        }

        if resp.error:
            _add_finding(findings, "ERROR", "images", "image_fetch_error", img_url, f"Image fetch failed: {resp.error}")
            results.append(rec)
            continue
        if resp.status != 200:
            _add_finding(
                findings,
                "ERROR",
                "images",
                "image_non_200",
                img_url,
                f"OG/Twitter image returned HTTP {resp.status}",
                {"location": resp.headers.get("location")},
            )
            results.append(rec)
            continue
        if magic_mime is None:
            _add_finding(
                findings,
                "ERROR",
                "images",
                "image_unrecognized_format",
                img_url,
                f"Could not detect PNG/JPEG/WebP/GIF magic bytes (Content-Type: {ct_base!r})",
            )
        elif ct_base and ct_base != magic_mime:
            _add_finding(
                findings,
                "ERROR",
                "images",
                "image_content_type_mismatch",
                img_url,
                f"Content-Type {ct_base!r} disagrees with binary format {magic_mime!r}",
            )
        if resp.truncated or len(resp.body) > MAX_IMAGE_BYTES:
            _add_finding(findings, "ERROR", "images", "image_exceeds_8mb", img_url, "OG image exceeds 8 MiB limit")
        elif len(resp.body) > WARN_IMAGE_BYTES:
            _add_finding(
                findings,
                "WARN",
                "images",
                "image_exceeds_5mb",
                img_url,
                f"OG image size {len(resp.body)} bytes exceeds 5 MiB Twitter/X cap",
            )

        if width is not None and height is not None:
            if width < 600 or height < 315:
                _add_finding(
                    findings,
                    "WARN",
                    "images",
                    "image_below_recommended_size",
                    img_url,
                    f"Image dimensions {width}x{height} below recommended 600x315 minimum (ideal 1200x630)",
                )
            uses_large_card = any(r.get("twitterCard") == "summary_large_image" for r in refs)
            if uses_large_card and aspect is not None and (aspect < 1.2 or aspect > 2.4):
                _add_finding(
                    findings,
                    "WARN",
                    "images",
                    "image_aspect_ratio_warning",
                    img_url,
                    f"summary_large_image aspect ratio {aspect} outside recommended 1.2-2.4 band ({width}x{height})",
                )
            for r in refs:
                dw, dh, dt_decl = r.get("declaredWidth"), r.get("declaredHeight"), r.get("declaredType")
                if dw and dh:
                    try:
                        if int(dw) != width or int(dh) != height:
                            _add_finding(
                                findings,
                                "ERROR",
                                "images",
                                "og_image_declared_dimensions_mismatch",
                                r["page"],
                                f"Declared og:image {dw}x{dh} disagrees with actual {width}x{height} ({img_url})",
                            )
                    except ValueError:
                        _add_finding(
                            findings,
                            "ERROR",
                            "images",
                            "og_image_invalid_dimensions",
                            r["page"],
                            f"Non-integer og:image dimensions: {dw!r}x{dh!r}",
                        )
                if dt_decl and magic_mime and dt_decl.lower() != magic_mime:
                    _add_finding(
                        findings,
                        "WARN",
                        "images",
                        "og_image_declared_type_mismatch",
                        r["page"],
                        f"Declared og:image:type {dt_decl!r} disagrees with binary format {magic_mime!r}",
                    )
        results.append(rec)
    return results


def run_audit(
    base: str,
    timeout: float = DEFAULT_TIMEOUT,
    allow_http: bool = False,
    max_pages: int = DEFAULT_MAX_PAGES,
    sample_per_sitemap: int = DEFAULT_SAMPLE_PER_SITEMAP,
    max_image_probes: int = DEFAULT_MAX_IMAGE_PROBES,
    skip_aliases: bool = False,
    skip_images: bool = False,
    user_agent: str = USER_AGENT,
    offline_dir: Optional[str] = None,
    explicit_paths: Optional[List[str]] = None,
    alias_pairs: Tuple[Tuple[str, str], ...] = DEFAULT_ALIAS_PROBES,
) -> Dict[str, Any]:
    """Execute the full six-layer hreflang/canonical/meta/OG/Twitter/image audit."""
    fixtures = load_offline_fixtures(offline_dir) if offline_dir else None
    fetcher = Fetcher(
        base=base,
        timeout=timeout,
        allow_http=allow_http,
        user_agent=user_agent,
        offline_fixtures=fixtures,
    )
    findings: List[Dict[str, Any]] = []
    started = dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")

    if explicit_paths:
        urls = [p if p.startswith(("http://", "https://")) else f"{base}{p if p.startswith('/') else '/' + p}" for p in explicit_paths]
        sitemap_urls: Set[str] = set()
        sitemap_summary: Dict[str, Any] = {"indexFound": False, "children": [], "explicitPaths": True}
    else:
        urls, sitemap_urls, sitemap_summary = discover_urls(fetcher, base, sample_per_sitemap, max_pages, findings)

    pages_by_key: Dict[str, Dict[str, Any]] = {}
    for url in urls[:max_pages]:
        nk = normalize_url_key(url)
        if nk in pages_by_key:
            continue
        resp = fetcher.get(url, max_bytes=MAX_HTML_BYTES)
        pages_by_key[nk] = audit_single_page(url, resp, base, nk in sitemap_urls, findings)

    symmetry_summary = check_hreflang_symmetry(pages_by_key, fetcher, base, sitemap_urls, max_pages, findings)
    uniqueness_summary = check_cross_page_duplicates(pages_by_key, findings)
    alias_results = [] if skip_aliases else audit_alias_routes(fetcher, base, alias_pairs, findings)
    image_results = [] if skip_images else audit_og_images(pages_by_key, fetcher, max_image_probes, findings)

    counts = {"ERROR": 0, "WARN": 0, "INFO": 0}
    for f in findings:
        sev = f["severity"]
        counts[sev] = counts.get(sev, 0) + 1

    by_code: Dict[str, int] = {}
    for f in findings:
        by_code[f["code"]] = by_code.get(f["code"], 0) + 1

    pages_list = list(pages_by_key.values())
    status_200 = sum(1 for p in pages_list if p["status"] == 200)
    self_canonical_ok = sum(1 for p in pages_list if p["isSelfCanonical"])
    hreflang_present = sum(1 for p in pages_list if p["hreflangs"])
    x_default_present = sum(1 for p in pages_list if p["xDefault"])
    og_complete = sum(
        1
        for p in pages_list
        if p["status"] == 200
        and all(p["og"].get(k) for k in ("og:title", "og:description", "og:url", "og:type", "og:site_name", "og:locale", "og:image"))
    )
    tw_complete = sum(
        1
        for p in pages_list
        if p["status"] == 200
        and all(p["twitter"].get(k) for k in ("twitter:card", "twitter:title", "twitter:description", "twitter:image"))
    )

    return {
        "tool": "hreflang-canonical-audit.py",
        "base": base,
        "generatedAt": started,
        "offline": bool(offline_dir),
        "requestsMade": fetcher.requests_made,
        "bytesDownloaded": fetcher.bytes_downloaded,
        "summary": {
            "pagesAudited": len(pages_list),
            "pagesHttp200": status_200,
            "selfCanonicalOk": self_canonical_ok,
            "hreflangPresent": hreflang_present,
            "xDefaultPresent": x_default_present,
            "ogRequiredComplete": og_complete,
            "twitterRequiredComplete": tw_complete,
            "aliasesChecked": len(alias_results),
            "imagesProbed": len(image_results),
            "errors": counts["ERROR"],
            "warnings": counts["WARN"],
            "info": counts["INFO"],
            "findingCountsByCode": dict(sorted(by_code.items(), key=lambda kv: (-kv[1], kv[0]))),
        },
        "sitemaps": sitemap_summary,
        "hreflangSymmetry": symmetry_summary,
        "uniqueness": uniqueness_summary,
        "aliases": alias_results,
        "images": image_results,
        "pages": pages_list,
        "findings": findings,
    }


def render_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    sym = report["hreflangSymmetry"]
    uniq = report["uniqueness"]
    lines: List[str] = [
        f"# Hreflang, Canonical, Meta & OG Audit — `{report['base']}`",
        "",
        f"- Generated: `{report['generatedAt']}`",
        f"- Mode: `{'offline' if report['offline'] else 'live'}` | Requests: `{report['requestsMade']}` | Bytes: `{report['bytesDownloaded']}`",
        f"- Pages audited: `{s['pagesAudited']}` (HTTP 200: `{s['pagesHttp200']}`, self-canonical: `{s['selfCanonicalOk']}`)",
        f"- `hreflang` present: `{s['hreflangPresent']}` | `x-default`: `{s['xDefaultPresent']}`",
        f"- Required OpenGraph complete: `{s['ogRequiredComplete']}/{s['pagesHttp200']}` | Twitter Card complete: `{s['twitterRequiredComplete']}/{s['pagesHttp200']}`",
        f"- Findings: **{s['errors']} ERROR**, **{s['warnings']} WARN**, **{s['info']} INFO**",
        "",
        "## Hreflang Symmetry",
        "",
        f"- Edges checked: `{sym['edgesChecked']}` | Reciprocal OK: `{sym['reciprocalOk']}` | Non-reciprocal: `{sym['nonReciprocal']}` | Broken targets: `{sym['brokenEdges']}` | `x-default` mismatches: `{sym['xDefaultMismatches']}` | Extra targets fetched: `{sym['extraTargetsFetched']}`",
        "",
    ]

    if report["sitemaps"].get("children"):
        lines.extend(["## Sitemap Coverage", "", "| Child Sitemap | Total | EN | ZH/Non-EN | Unpaired |", "|---|---:|---:|---:|---:|"])
        for c in report["sitemaps"]["children"]:
            lines.append(f"| `{c['url']}` | {c['totalUrls']} | {c['enUrls']} | {c['zhUrls']} | {c['unpairedUrls']} |")
        lines.append("")

    if report["aliases"]:
        lines.extend(["## Alias Route Probes (Non-Redirecting)", "", "| Alias | Status | Location / Canonical | Verdict |", "|---|---:|---|---|"])
        for a in report["aliases"]:
            ref = a.get("location") or a.get("canonical") or "-"
            lines.append(f"| `{a['aliasUrl']}` | {a['status']} | `{ref}` | `{a['verdict']}` |")
        lines.append("")

    if report["images"]:
        lines.extend(["## OG / Twitter Images", "", "| Image | Status | MIME (detected) | Dimensions | Ratio | Bytes | Pages |", "|---|---:|---|---|---:|---:|---:|"])
        for im in report["images"]:
            dims = f"{im['width']}x{im['height']}" if im["width"] and im["height"] else "-"
            ratio = f"{im['aspectRatio']}" if im["aspectRatio"] is not None else "-"
            lines.append(
                f"| `{im['url']}` | {im['status']} | `{im['detectedMime'] or im['contentType']}` | {dims} | {ratio} | {im['bytes']} | {im['referencedByPages']} |"
            )
        lines.append("")

    lines.extend(
        [
            "## Uniqueness",
            "",
            f"- Duplicate `<title>` groups: `{uniq['duplicateTitleGroups']}`",
            f"- Duplicate meta description groups: `{uniq['duplicateDescriptionGroups']}`",
            f"- Shared `og:image` groups: `{uniq['sharedOgImageGroups']}`",
            "",
            "## Findings by Code",
            "",
        ]
    )
    if s["findingCountsByCode"]:
        lines.extend(["| Code | Count |", "|---|---:|"])
        for code, cnt in s["findingCountsByCode"].items():
            lines.append(f"| `{code}` | {cnt} |")
    else:
        lines.append("No findings.")
    lines.append("")

    errors_warns = [f for f in report["findings"] if f["severity"] in ("ERROR", "WARN")]
    if errors_warns:
        lines.extend(["## Notable Findings (ERROR & WARN)", ""])
        for f in errors_warns[:60]:
            lines.append(f"- **[{f['severity']}]** `{f['code']}` on `{f['url']}`: {f['message']}")
        if len(errors_warns) > 60:
            lines.append(f"- ... ({len(errors_warns) - 60} more omitted; use `--json` for full list)")
        lines.append("")

    return "\n".join(lines) + "\n"


def write_atomic(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".hreflang-audit.", dir=parent or None)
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


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Zero-dependency bilingual hreflang, canonical, meta, OpenGraph, Twitter Card & OG image auditor."
    )
    p.add_argument("--base", default=DEFAULT_BASE, help=f"Base origin URL (default: {DEFAULT_BASE})")
    p.add_argument("--allow-http", action="store_true", help="Allow http:// URLs (for local/offline testing)")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"HTTP timeout in seconds (default: {DEFAULT_TIMEOUT})")
    p.add_argument("--max-pages", type=int, default=DEFAULT_MAX_PAGES, help=f"Max HTML pages to fetch (default: {DEFAULT_MAX_PAGES})")
    p.add_argument(
        "--sample-per-sitemap",
        type=int,
        default=DEFAULT_SAMPLE_PER_SITEMAP,
        help=f"Paired pages per locale sampled from each non-core child sitemap (default: {DEFAULT_SAMPLE_PER_SITEMAP})",
    )
    p.add_argument(
        "--max-image-probes",
        type=int,
        default=DEFAULT_MAX_IMAGE_PROBES,
        help=f"Max deduplicated OG/Twitter images to probe (default: {DEFAULT_MAX_IMAGE_PROBES})",
    )
    p.add_argument("--path", action="append", dest="paths", help="Explicit path or URL to audit (repeatable; skips sitemap discovery)")
    p.add_argument("--skip-aliases", action="store_true", help="Skip alias route redirect/duplicate probes")
    p.add_argument("--skip-images", action="store_true", help="Skip binary OG/Twitter image probing")
    p.add_argument("--offline-dir", help="Directory containing fixtures.json for deterministic offline testing")
    p.add_argument("--json", action="store_true", help="Emit JSON output instead of Markdown")
    p.add_argument("--out", help="Write report atomically to this file path")
    p.add_argument("--strict", action="store_true", help="Exit 1 on WARN findings (default exits 2 only on ERROR)")
    p.add_argument("--no-fail", action="store_true", help="Always exit 0 even when ERROR/WARN findings exist")
    p.add_argument("--user-agent", default=USER_AGENT, help="Custom HTTP User-Agent")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        base = validate_base_url(args.base, allow_http=args.allow_http)
    except ValueError as exc:
        sys.stderr.write(f"hreflang-canonical-audit: {exc}\n")
        return 2

    max_pages = min(max(args.max_pages, 1), MAX_ALLOWED_PAGES)
    sample = max(args.sample_per_sitemap, 0)
    max_imgs = max(args.max_image_probes, 0)

    report = run_audit(
        base=base,
        timeout=args.timeout,
        allow_http=args.allow_http,
        max_pages=max_pages,
        sample_per_sitemap=sample,
        max_image_probes=max_imgs,
        skip_aliases=args.skip_aliases,
        skip_images=args.skip_images,
        user_agent=args.user_agent,
        offline_dir=args.offline_dir,
        explicit_paths=args.paths,
    )

    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n" if args.json else render_markdown(report)
    if args.out:
        write_atomic(args.out, rendered)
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

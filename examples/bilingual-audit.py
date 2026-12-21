#!/usr/bin/env python3
"""Audit bilingual HTML SEO hygiene on FinHot pages.

Zero dependencies (Python 3.8+ standard library only). This read-only checker
validates HTML pages across English and Chinese routes for:
  1. HTTP status, HTML content-type, and robots directives (meta robots and
     X-Robots-Tag noindex detection).
  2. Canonical URL presence, single-tag uniqueness, and exact URL alignment.
  3. Hreflang alternate links (en, zh-CN, x-default) and optional reciprocal
     verification on the paired language page.
  4. Title, meta description length (default <= 160 chars), and OG/Twitter image
     metadata with optional HEAD-then-GET reachability checks.
  5. JSON-LD syntax validity, @type inventory (including BreadcrumbList), and
     Han character checks inside structured data.
  6. Switcher-aware CJK (Han) leakage detection on English HTML pages that
     excludes explicit lang="zh*" elements (e.g., the language switcher) while
     reporting visible text, head meta, and JSON-LD leaks separately.

It never modifies remote state or prints credentials.
"""

import argparse
import datetime as dt
import html.parser
import json
import os
import random
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Set, Tuple

DEFAULT_BASE = "https://finhot.wangdada8208.xyz"
DEFAULT_TIMEOUT = 20.0
MAX_ALLOWED_TIMEOUT = 60.0
DEFAULT_MAX_DESC_LEN = 160
DEFAULT_SAMPLE = 5
MAX_ALLOWED_SAMPLE = 25
MAX_BODY_BYTES = 4 * 1024 * 1024
UA = "finhot-mcp-bilingual-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

DEFAULT_PATHS = (
    "/en/daily",
    "/en/weekly",
    "/en/monthly",
    "/en/topics",
    "/en/hot",
    "/en/agent",
)

HAN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff]+")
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
SKIP_VISIBLE_TAGS = frozenset({"script", "style", "noscript", "template", "svg"})
CHECKED_META_KEYS = frozenset(
    {
        "description",
        "og:title",
        "og:description",
        "twitter:title",
        "twitter:description",
    }
)
SITEMAP_NS = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}


def normalize_base(raw: str) -> str:
    value = (raw or "").strip()
    if not value or any(ch.isspace() for ch in value):
        raise ValueError("base URL must be non-empty and contain no whitespace")
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("base URL must use http:// or https:// with a host")
    if parsed.username or parsed.password:
        raise ValueError("base URL must not include credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("base URL must not include query or fragment")
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))


def validate_url_or_path(target: str, base: str) -> str:
    raw = (target or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        raise ValueError(f"invalid URL or path: {target!r}")
    if raw.startswith("http://") or raw.startswith("https://"):
        parsed = urllib.parse.urlsplit(raw)
        if not parsed.netloc or parsed.username or parsed.password:
            raise ValueError(f"invalid URL: {target!r}")
        return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
    if not raw.startswith("/"):
        raise ValueError(f"path must start with '/': {target!r}")
    return base + raw


def normalize_page_url(url: str) -> str:
    parsed = urllib.parse.urlsplit((url or "").strip())
    path = parsed.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    return urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), path, parsed.query, ""))


def is_en_url(url: str) -> bool:
    path = urllib.parse.urlsplit(url).path or "/"
    return path == "/en" or path.startswith("/en/")


def is_zh_lang(lang_value: Optional[str]) -> bool:
    if not lang_value:
        return False
    low = lang_value.strip().lower()
    return low == "zh" or low.startswith("zh-")


def count_han(text: str) -> int:
    return sum(len(m.group(0)) for m in HAN_RE.finditer(text or ""))


def extract_han_snippets(text: str, limit: int = 3, radius: int = 24) -> List[str]:
    snippets: List[str] = []
    seen: Set[str] = set()
    for match in HAN_RE.finditer(text or ""):
        start = max(0, match.start() - radius)
        end = min(len(text), match.end() + radius)
        snippet = re.sub(r"\s+", " ", text[start:end]).strip()
        if snippet and snippet not in seen:
            seen.add(snippet)
            snippets.append(snippet[:90])
        if len(snippets) >= limit:
            break
    return snippets


def collect_json_strings(node: Any, out: List[str]) -> None:
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, list):
        for item in node:
            collect_json_strings(item, out)
    elif isinstance(node, dict):
        for val in node.values():
            collect_json_strings(val, out)


def collect_jsonld_types(node: Any, out: List[str]) -> None:
    if isinstance(node, list):
        for item in node:
            collect_jsonld_types(item, out)
    elif isinstance(node, dict):
        t = node.get("@type")
        if isinstance(t, str) and t.strip():
            out.append(t.strip())
        elif isinstance(t, list):
            for entry in t:
                if isinstance(entry, str) and entry.strip():
                    out.append(entry.strip())
        if "@graph" in node:
            collect_jsonld_types(node["@graph"], out)


class BilingualHTMLParser(html.parser.HTMLParser):
    """Extract SEO head signals, JSON-LD blocks, and visible text respecting lang=zh*."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.html_lang: Optional[str] = None
        self.canonicals: List[str] = []
        self.hreflangs: List[Tuple[str, str]] = []
        self.metas: Dict[str, List[str]] = {}
        self.title_parts: List[str] = []
        self.jsonld_blocks: List[str] = []
        self.visible_parts: List[str] = []
        self.excluded_zh_texts: List[str] = []

        self._stack: List[Tuple[str, bool, bool]] = []  # (tag, in_zh, in_skip)
        self._in_title = False
        self._in_jsonld = False
        self._current_jsonld: List[str] = []

    def _context(self) -> Tuple[bool, bool]:
        if not self._stack:
            return False, False
        _, in_zh, in_skip = self._stack[-1]
        return in_zh, in_skip

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        attr_map: Dict[str, str] = {}
        for k, v in attrs:
            if k:
                attr_map[k.lower()] = (v or "").strip()

        if tag_l == "html" and "lang" in attr_map:
            self.html_lang = attr_map["lang"]

        if tag_l == "link":
            rels = {r.lower() for r in attr_map.get("rel", "").split() if r}
            href = attr_map.get("href", "")
            if "canonical" in rels and href:
                self.canonicals.append(href)
            if "alternate" in rels and "hreflang" in attr_map and href:
                # Ignore RSS/Atom alternate links if any accidentally carry hreflang.
                ltype = attr_map.get("type", "").lower()
                if "rss" not in ltype and "atom" not in ltype:
                    self.hreflangs.append((attr_map["hreflang"], href))

        if tag_l == "meta":
            key = (attr_map.get("name") or attr_map.get("property") or "").lower()
            content = attr_map.get("content", "")
            if key:
                self.metas.setdefault(key, []).append(content)

        if tag_l in VOID_TAGS:
            return

        parent_zh, parent_skip = self._context()
        # Only treat non-<html> elements with lang="zh*" as excluded language subtrees.
        this_zh = parent_zh or (tag_l != "html" and is_zh_lang(attr_map.get("lang")))
        this_skip = parent_skip or (tag_l in SKIP_VISIBLE_TAGS)
        self._stack.append((tag_l, this_zh, this_skip))

        if tag_l == "title" and not parent_skip:
            self._in_title = True
        if tag_l == "script" and "ld+json" in attr_map.get("type", "").lower():
            self._in_jsonld = True
            self._current_jsonld = []

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in VOID_TAGS:
            return
        if tag_l == "title":
            self._in_title = False
        if tag_l == "script" and self._in_jsonld:
            self._in_jsonld = False
            self.jsonld_blocks.append("".join(self._current_jsonld).strip())
            self._current_jsonld = []

        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx][0] == tag_l:
                del self._stack[idx:]
                break

    def handle_data(self, data: str) -> None:
        if not data:
            return
        if self._in_jsonld:
            self._current_jsonld.append(data)
            return
        if self._in_title:
            self.title_parts.append(data)
        in_zh, in_skip = self._context()
        if in_skip:
            return
        if in_zh:
            self.excluded_zh_texts.append(data)
        else:
            self.visible_parts.append(data)

    def finalize(self) -> Dict[str, Any]:
        return {
            "htmlLang": self.html_lang,
            "title": re.sub(r"\s+", " ", "".join(self.title_parts)).strip(),
            "canonicals": self.canonicals,
            "hreflangs": self.hreflangs,
            "metas": self.metas,
            "jsonldBlocks": self.jsonld_blocks,
            "visibleText": " ".join(self.visible_parts),
            "excludedZhText": " ".join(self.excluded_zh_texts),
        }


def parse_html(body: str) -> Dict[str, Any]:
    parser = BilingualHTMLParser()
    parser.feed(body)
    parser.close()
    return parser.finalize()


def http_fetch(url: str, timeout: float, method: str = "GET") -> Dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = b"" if method == "HEAD" else resp.read(MAX_BODY_BYTES + 1)
            truncated = len(raw) > MAX_BODY_BYTES
            if truncated:
                raw = raw[:MAX_BODY_BYTES]
            return {
                "ok": True,
                "status": int(resp.status),
                "finalUrl": resp.geturl(),
                "headers": headers,
                "body": raw,
                "truncated": truncated,
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        try:
            raw = b"" if method == "HEAD" else exc.read(65536)
        except Exception:
            raw = b""
        return {
            "ok": False,
            "status": int(exc.code),
            "finalUrl": exc.geturl() or url,
            "headers": headers,
            "body": raw,
            "truncated": False,
            "error": f"HTTP {exc.code}",
        }
    except Exception as exc:
        return {
            "ok": False,
            "status": None,
            "finalUrl": url,
            "headers": {},
            "body": b"",
            "truncated": False,
            "error": f"{type(exc).__name__}: {exc}",
        }


def parse_sitemap_urls(xml_bytes: bytes, lang_filter: str = "en") -> List[str]:
    root = ET.fromstring(xml_bytes)
    locs: List[str] = []
    for node in root.findall(".//s:loc", SITEMAP_NS):
        if node.text:
            u = node.text.strip()
            if lang_filter == "all":
                locs.append(u)
            elif lang_filter == "en" and is_en_url(u):
                locs.append(u)
            elif lang_filter == "zh" and not is_en_url(u):
                locs.append(u)
    return locs


def probe_image(url: str, timeout: float, cache: Dict[str, Dict[str, Any]], fetcher=http_fetch) -> Dict[str, Any]:
    if url in cache:
        return cache[url]
    res = fetcher(url, timeout, "HEAD")
    method_used = "HEAD"
    if res["status"] in (403, 405, 501) or res["status"] is None:
        res = fetcher(url, timeout, "GET")
        method_used = "GET"
    ct = (res["headers"].get("content-type") or "").split(";")[0].strip().lower()
    ok = res["status"] == 200 and (ct.startswith("image/") or ct == "")
    info = {
        "url": url,
        "method": method_used,
        "status": res["status"],
        "contentType": ct,
        "ok": ok,
        "error": None if ok else (res["error"] or f"unexpected content-type {ct!r}"),
    }
    cache[url] = info
    return info


def audit_page(
    url: str,
    timeout: float = DEFAULT_TIMEOUT,
    max_desc_len: int = DEFAULT_MAX_DESC_LEN,
    check_reciprocal: bool = True,
    check_images: bool = True,
    allow_noindex: bool = False,
    fetcher=http_fetch,
    image_cache: Optional[Dict[str, Dict[str, Any]]] = None,
    page_cache: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    img_cache = image_cache if image_cache is not None else {}
    pg_cache = page_cache if page_cache is not None else {}

    errors: List[str] = []
    warnings: List[str] = []
    requested_en = is_en_url(url)

    norm_url = normalize_page_url(url)
    res = pg_cache.get(norm_url)
    if res is None:
        res = fetcher(url, timeout, "GET")
        pg_cache[norm_url] = res

    status = res["status"]
    final_url = res["finalUrl"]
    ct = (res["headers"].get("content-type") or "").split(";")[0].strip().lower()
    x_robots = (res["headers"].get("x-robots-tag") or "").lower()

    if status != 200:
        errors.append(f"HTTP status {status} ({res['error'] or 'non-200'})")
        return {
            "url": url,
            "finalUrl": final_url,
            "lang": "en" if requested_en else "zh",
            "status": status,
            "ok": False,
            "errors": errors,
            "warnings": warnings,
        }

    if "html" not in ct:
        errors.append(f"unexpected content-type: {ct!r}")
    if res.get("truncated"):
        warnings.append(f"HTML body exceeded {MAX_BODY_BYTES} bytes and was truncated")

    body_text = res["body"].decode("utf-8", errors="replace")
    parsed = parse_html(body_text)

    # Robots / noindex check
    meta_robots_vals = [v.lower() for v in parsed["metas"].get("robots", [])]
    has_noindex = any("noindex" in v for v in meta_robots_vals) or ("noindex" in x_robots)
    if has_noindex and not allow_noindex:
        errors.append("noindex directive detected")

    # Canonical check
    canonicals = parsed["canonicals"]
    canonical_url = canonicals[0] if canonicals else None
    if len(canonicals) == 0:
        errors.append("missing <link rel='canonical'>")
    elif len(canonicals) > 1:
        warnings.append(f"multiple canonical tags ({len(canonicals)})")
    if canonical_url:
        if not canonical_url.startswith(("http://", "https://")):
            errors.append(f"canonical URL is not absolute: {canonical_url!r}")
        elif normalize_page_url(canonical_url) != normalize_page_url(final_url):
            errors.append(f"canonical mismatch: canonical={canonical_url} final={final_url}")

    # Hreflang check
    hreflang_map: Dict[str, str] = {}
    dup_hreflangs: List[str] = []
    for code, href in parsed["hreflangs"]:
        abs_href = urllib.parse.urljoin(final_url, href)
        if code in hreflang_map:
            dup_hreflangs.append(code)
        hreflang_map[code] = abs_href

    if dup_hreflangs:
        errors.append(f"duplicate hreflang values: {', '.join(sorted(set(dup_hreflangs)))}")
    for required_code in ("en", "zh-CN", "x-default"):
        if required_code not in hreflang_map:
            errors.append(f"missing hreflang={required_code}")

    if "en" in hreflang_map and "x-default" in hreflang_map:
        if normalize_page_url(hreflang_map["x-default"]) != normalize_page_url(hreflang_map["en"]):
            warnings.append(
                f"x-default ({hreflang_map['x-default']}) differs from en ({hreflang_map['en']})"
            )

    if requested_en and "en" in hreflang_map:
        if normalize_page_url(hreflang_map["en"]) != normalize_page_url(final_url):
            errors.append(f"self hreflang=en mismatch: {hreflang_map['en']}")
    if (not requested_en) and "zh-CN" in hreflang_map:
        if normalize_page_url(hreflang_map["zh-CN"]) != normalize_page_url(final_url):
            errors.append(f"self hreflang=zh-CN mismatch: {hreflang_map['zh-CN']}")

    # Reciprocal hreflang check on counterpart page
    reciprocal: Dict[str, Any] = {"checked": False}
    pair_key = "zh-CN" if requested_en else "en"
    if check_reciprocal and pair_key in hreflang_map:
        pair_url = hreflang_map[pair_key]
        pair_norm = normalize_page_url(pair_url)
        pair_res = pg_cache.get(pair_norm)
        if pair_res is None:
            pair_res = fetcher(pair_url, timeout, "GET")
            pg_cache[pair_norm] = pair_res
        reciprocal["checked"] = True
        reciprocal["pairUrl"] = pair_url
        reciprocal["pairStatus"] = pair_res["status"]
        if pair_res["status"] != 200:
            reciprocal["ok"] = False
            errors.append(f"reciprocal {pair_key} page HTTP {pair_res['status']}: {pair_url}")
        else:
            pair_parsed = parse_html(pair_res["body"].decode("utf-8", errors="replace"))
            pair_map: Dict[str, str] = {}
            for code, href in pair_parsed["hreflangs"]:
                pair_map[code] = urllib.parse.urljoin(pair_res["finalUrl"], href)
            missing_back: List[str] = []
            for code in ("en", "zh-CN", "x-default"):
                if code not in hreflang_map:
                    continue
                if code not in pair_map or normalize_page_url(pair_map[code]) != normalize_page_url(hreflang_map[code]):
                    missing_back.append(code)
            reciprocal["ok"] = len(missing_back) == 0
            reciprocal["missingOrMismatched"] = missing_back
            if missing_back:
                errors.append(
                    f"broken hreflang reciprocity on {pair_url} for: {', '.join(missing_back)}"
                )

    # Title & description
    title = parsed["title"]
    if not title:
        errors.append("missing <title>")
    desc_vals = parsed["metas"].get("description", [])
    description = desc_vals[0] if desc_vals else ""
    desc_len = len(description)
    if not description:
        warnings.append("missing meta description")
    elif desc_len > max_desc_len:
        warnings.append(f"meta description length {desc_len} > {max_desc_len}")

    # OG / Twitter images
    og_image = (parsed["metas"].get("og:image") or [None])[0]
    tw_image = (parsed["metas"].get("twitter:image") or [None])[0]
    images: Dict[str, Any] = {"ogImage": og_image, "twitterImage": tw_image, "probes": {}}
    if not og_image:
        warnings.append("missing og:image")
    if not tw_image:
        warnings.append("missing twitter:image")
    if check_images:
        seen_imgs: Set[str] = set()
        for img_url in (og_image, tw_image):
            if not img_url:
                continue
            abs_img = urllib.parse.urljoin(final_url, img_url)
            if abs_img in seen_imgs:
                continue
            seen_imgs.add(abs_img)
            info = probe_image(abs_img, timeout, img_cache, fetcher=fetcher)
            images["probes"][abs_img] = info
            if not info["ok"]:
                errors.append(f"broken social image ({info['status']}): {abs_img}")

    # JSON-LD validation
    jsonld_types: List[str] = []
    jsonld_errors: List[str] = []
    jsonld_strings: List[str] = []
    for idx, block in enumerate(parsed["jsonldBlocks"]):
        try:
            obj = json.loads(block)
        except Exception as exc:
            jsonld_errors.append(f"block {idx}: {exc}")
            continue
        collect_jsonld_types(obj, jsonld_types)
        collect_json_strings(obj, jsonld_strings)

    if not parsed["jsonldBlocks"]:
        warnings.append("no JSON-LD structured data")
    for jerr in jsonld_errors:
        errors.append(f"invalid JSON-LD ({jerr})")

    has_breadcrumb = "BreadcrumbList" in jsonld_types
    path_only = urllib.parse.urlsplit(final_url).path.rstrip("/") or "/"
    if path_only not in ("/", "/en") and not has_breadcrumb:
        warnings.append("missing BreadcrumbList in JSON-LD")

    # Switcher-aware Han leakage check (only on EN pages)
    han_audit: Dict[str, Any] = {
        "checked": requested_en,
        "excludedZhHanCount": count_han(parsed["excludedZhText"]),
        "visibleHanCount": 0,
        "metaHanCount": 0,
        "jsonldHanCount": 0,
        "totalLeakCount": 0,
        "snippets": [],
    }
    if requested_en:
        vis_han = count_han(parsed["visibleText"])
        meta_texts: List[str] = [title] if title else []
        for mk in sorted(CHECKED_META_KEYS):
            meta_texts.extend(parsed["metas"].get(mk, []))
        meta_joined = " | ".join(t for t in meta_texts if t)
        meta_han = count_han(meta_joined)
        jld_joined = " | ".join(jsonld_strings)
        jld_han = count_han(jld_joined)
        total_leak = vis_han + meta_han + jld_han

        snippets: List[str] = []
        if vis_han:
            snippets.extend(extract_han_snippets(parsed["visibleText"], limit=2))
        if meta_han:
            snippets.extend(extract_han_snippets(meta_joined, limit=1))
        if jld_han:
            snippets.extend(extract_han_snippets(jld_joined, limit=1))

        han_audit.update(
            {
                "visibleHanCount": vis_han,
                "metaHanCount": meta_han,
                "jsonldHanCount": jld_han,
                "totalLeakCount": total_leak,
                "snippets": snippets[:3],
            }
        )
        if total_leak > 0:
            errors.append(
                f"unexpected Han leakage on EN page (visible={vis_han}, meta={meta_han}, jsonld={jld_han})"
            )

    return {
        "url": url,
        "finalUrl": final_url,
        "lang": "en" if requested_en else "zh",
        "htmlLang": parsed["htmlLang"],
        "status": status,
        "bytes": len(res["body"]),
        "contentType": ct,
        "hasNoindex": has_noindex,
        "canonical": canonical_url,
        "hreflang": hreflang_map,
        "reciprocal": reciprocal,
        "title": title,
        "descriptionLength": desc_len,
        "images": images,
        "jsonld": {
            "blockCount": len(parsed["jsonldBlocks"]),
            "types": sorted(set(jsonld_types)),
            "hasBreadcrumbList": has_breadcrumb,
            "invalidCount": len(jsonld_errors),
        },
        "hanAudit": han_audit,
        "ok": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
    }


def render_markdown(report: Dict[str, Any]) -> str:
    base = report["base"]
    summary = report["summary"]
    lines = [
        "# FinHot Bilingual HTML SEO Audit",
        "",
        f"- **Generated (UTC)**: `{report['generatedAt']}`",
        f"- **Base**: `{base}`",
        f"- **Pages checked**: `{summary['total']}` | **Pass**: `{summary['passed']}` | **Fail**: `{summary['failed']}` | **Warnings**: `{summary['warningCount']}`",
        f"- **EN pages with Han leakage**: `{summary['hanLeakPages']}` | **Reciprocity failures**: `{summary['reciprocalFailures']}`",
        "",
        "| Page | HTTP | Canonical | Hreflang | Desc | JSON-LD | OG Img | EN Han Leak | Status |",
        "| --- | ---: | :---: | :---: | ---: | --- | :---: | ---: | :---: |",
    ]
    for r in report["pages"]:
        path = urllib.parse.urlsplit(r["url"]).path or "/"
        if r.get("status") != 200:
            lines.append(f"| `{path}` | {r.get('status')} | - | - | - | - | - | - | FAIL |")
            continue
        can_ok = "OK" if r.get("canonical") and not any("canonical" in e for e in r["errors"]) else "ERR"
        hl_ok = "OK" if not any("hreflang" in e or "reciprocity" in e for e in r["errors"]) else "ERR"
        jld = r["jsonld"]
        jld_txt = "ERR" if jld["invalidCount"] else ("BC" if jld["hasBreadcrumbList"] else f"{jld['blockCount']} blk")
        img_ok = "OK" if not any("social image" in e for e in r["errors"]) else "ERR"
        if not r["images"]["ogImage"]:
            img_ok = "MISS"
        han = r["hanAudit"]
        han_txt = str(han["totalLeakCount"]) if han["checked"] else "n/a"
        status_txt = "PASS" if r["ok"] else "FAIL"
        lines.append(
            f"| `{path}` | {r['status']} | {can_ok} | {hl_ok} | {r['descriptionLength']} | {jld_txt} | {img_ok} | {han_txt} | {status_txt} |"
        )

    findings = [r for r in report["pages"] if r["errors"] or r["warnings"]]
    if findings:
        lines.extend(["", "## Findings", ""])
        for r in findings:
            path = urllib.parse.urlsplit(r["url"]).path or "/"
            lines.append(f"### `{path}`")
            for e in r["errors"]:
                lines.append(f"- **ERROR**: {e}")
            for w in r["warnings"]:
                lines.append(f"- **WARN**: {w}")
            snippets = (r.get("hanAudit") or {}).get("snippets") or []
            if snippets:
                lines.append(f"- **Han snippets**: {', '.join(f'`{s}`' for s in snippets)}")
            lines.append("")

    lines.extend(
        [
            "## FinHot Entry Points",
            "",
            f"- [Daily Brief]({base}/en/daily) | [Weekly Review]({base}/en/weekly) | [Monthly Synthesis]({base}/en/monthly)",
            f"- [Hot Ranking]({base}/en/hot) | [Topic Hubs]({base}/en/topics) | [Agent & MCP Guide]({base}/en/agent)",
            "",
        ]
    )
    return "\n".join(lines)


def write_atomic(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".finhot-bilingual-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Zero-dependency bilingual HTML SEO audit for FinHot.")
    p.add_argument("--base", default=DEFAULT_BASE, help=f"Base origin URL (default: {DEFAULT_BASE})")
    p.add_argument("--path", dest="paths", action="append", help="Path or URL to audit (repeatable)")
    p.add_argument(
        "--from-sitemap",
        help="Optional sitemap path/URL (e.g., /sitemap-stories.xml) to sample pages from",
    )
    p.add_argument("--sitemap-lang", choices=("en", "zh", "all"), default="en")
    p.add_argument("--sample", type=int, default=DEFAULT_SAMPLE, help=f"Sample count from sitemap (1-{MAX_ALLOWED_SAMPLE})")
    p.add_argument("--seed", type=int, default=None, help="Optional PRNG seed for deterministic sitemap sampling")
    p.add_argument("--max-desc-len", type=int, default=DEFAULT_MAX_DESC_LEN, help="Meta description warning threshold")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Per-request timeout seconds (max {MAX_ALLOWED_TIMEOUT})")
    p.add_argument("--delay", type=float, default=0.0, help="Delay seconds between primary page requests")
    p.add_argument("--no-reciprocal", action="store_true", help="Skip fetching paired hreflang page for reciprocity check")
    p.add_argument("--no-images", action="store_true", help="Skip HEAD/GET reachability checks for OG/Twitter images")
    p.add_argument("--allow-noindex", action="store_true", help="Treat noindex as non-fatal")
    p.add_argument("--fail-on-warn", action="store_true", help="Exit nonzero if any warnings are emitted")
    p.add_argument("--json", action="store_true", help="Emit JSON instead of Markdown")
    p.add_argument("--out", help="Write output atomically to file path")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        base = normalize_base(args.base)
        if not (1 <= args.sample <= MAX_ALLOWED_SAMPLE):
            raise ValueError(f"--sample must be between 1 and {MAX_ALLOWED_SAMPLE}")
        if not (0.5 <= args.timeout <= MAX_ALLOWED_TIMEOUT):
            raise ValueError(f"--timeout must be between 0.5 and {MAX_ALLOWED_TIMEOUT}")
        if args.delay < 0 or args.delay > 10:
            raise ValueError("--delay must be between 0 and 10")
        if args.max_desc_len < 1:
            raise ValueError("--max-desc-len must be positive")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    targets: List[str] = []
    if args.paths:
        for entry in args.paths:
            try:
                targets.append(validate_url_or_path(entry, base))
            except ValueError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
    elif not args.from_sitemap:
        targets = [base + p for p in DEFAULT_PATHS]

    sitemap_info: Optional[Dict[str, Any]] = None
    if args.from_sitemap:
        try:
            sm_url = validate_url_or_path(args.from_sitemap, base)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        sm_res = http_fetch(sm_url, args.timeout, "GET")
        if sm_res["status"] != 200:
            print(f"error: failed to fetch sitemap {sm_url}: {sm_res['error'] or sm_res['status']}", file=sys.stderr)
            return 1
        try:
            pool = parse_sitemap_urls(sm_res["body"], lang_filter=args.sitemap_lang)
        except ET.ParseError as exc:
            print(f"error: invalid sitemap XML {sm_url}: {exc}", file=sys.stderr)
            return 1
        rng = random.Random(args.seed)
        k = min(args.sample, len(pool))
        sampled = rng.sample(pool, k) if k > 0 else []
        targets.extend(sampled)
        sitemap_info = {
            "url": sm_url,
            "langFilter": args.sitemap_lang,
            "poolCount": len(pool),
            "sampledCount": len(sampled),
            "seed": args.seed,
            "sampledUrls": sampled,
        }

    # Preserve order while deduplicating exact normalized URLs.
    dedup_targets: List[str] = []
    seen_targets: Set[str] = set()
    for t in targets:
        n = normalize_page_url(t)
        if n not in seen_targets:
            seen_targets.add(n)
            dedup_targets.append(t)

    image_cache: Dict[str, Dict[str, Any]] = {}
    page_cache: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for idx, url in enumerate(dedup_targets):
        if idx > 0 and args.delay > 0:
            time.sleep(args.delay)
        results.append(
            audit_page(
                url,
                timeout=args.timeout,
                max_desc_len=args.max_desc_len,
                check_reciprocal=not args.no_reciprocal,
                check_images=not args.no_images,
                allow_noindex=args.allow_noindex,
                image_cache=image_cache,
                page_cache=page_cache,
            )
        )

    passed = sum(1 for r in results if r["ok"])
    failed = len(results) - passed
    warning_count = sum(len(r["warnings"]) for r in results)
    han_leak_pages = sum(1 for r in results if (r.get("hanAudit") or {}).get("totalLeakCount", 0) > 0)
    reciprocal_failures = sum(
        1 for r in results if (r.get("reciprocal") or {}).get("checked") and not r["reciprocal"].get("ok")
    )

    report: Dict[str, Any] = {
        "generatedAt": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "base": base,
        "sitemap": sitemap_info,
        "summary": {
            "total": len(results),
            "passed": passed,
            "failed": failed,
            "warningCount": warning_count,
            "hanLeakPages": han_leak_pages,
            "reciprocalFailures": reciprocal_failures,
        },
        "pages": results,
    }

    output = json.dumps(report, ensure_ascii=False, indent=2) + "\n" if args.json else render_markdown(report)
    if args.out:
        write_atomic(args.out, output)
    else:
        sys.stdout.write(output)

    if failed > 0:
        return 1
    if args.fail_on_warn and warning_count > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Audit FinHot's bilingual topic taxonomy, hub coverage, indexability, and overlap.

Zero-dependency Python 3.8+ auditor spanning six layers:
  1. Cross-surface taxonomy discovery & parity: /en/topics, /topics,
     /sitemap-topics.xml, /en/llms.txt, /llms.txt, and /en/llms-full.txt.
  2. Per-topic metadata, indexability & hreflang integrity: HTTP status,
     canonical URL, meta robots vs sitemap/llms contradictions, EN/ZH
     reciprocal hreflang symmetry, HTML lang, title/H1/description hygiene
     (stripping aria-hidden monogram spans), and CJK leakage in EN metadata.
  3. Structured data (JSON-LD) contract: CollectionPage, BreadcrumbList, and
     ItemList validation across JSON arrays, @graph wrappers, and single
     objects (url/canonical match, inLanguage, numberOfItems drift, @id dupes).
  4. Freshness, thinness & EN/ZH item-set parity: rendered item counts,
     unique story links, publication timestamps, stale/empty/thin detection,
     and per-topic EN vs ZH item-ID coverage gaps.
  5. Cross-topic overlap & internal link graph: pairwise Jaccard similarity,
     subset containment, related-topic asymmetry, self-links, unknown slugs,
     and isolated (zero-inbound) topic hubs.
  6. Optional Agent API search recall sanity (--search-sample): compares
     top/boundary topic hubs against public /api/v1/items?q=<label> results
     to spot taxonomy-to-search blind spots.

Usage:
  python3 examples/topic-taxonomy-audit.py --self-test
  python3 examples/topic-taxonomy-audit.py --no-fail
  python3 examples/topic-taxonomy-audit.py --out audit.json --markdown-out audit.md
  python3 examples/topic-taxonomy-audit.py --offline-dir ./snapshots --json
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import gzip
import html as html_lib
import io
import json
import os
import re
import statistics
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zlib
from html.parser import HTMLParser
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

DEFAULT_BASE_URL = "https://finhot.wangdada8208.xyz"
DEFAULT_USER_AGENT = "finhot-topic-taxonomy-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"
SITEMAP_NS = {
    "s": "http://www.sitemaps.org/schemas/sitemap/0.9",
    "x": "http://www.w3.org/1999/xhtml",
}
CJK_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
FULLWIDTH_PUNCT_RE = re.compile(r"[，。；：？！、（）【】《》“”‘’]")
EN_TOPIC_SLUG_RE = re.compile(r"/en/topics/([a-z0-9-]+)(?![a-z0-9-])")
ZH_TOPIC_SLUG_RE = re.compile(r"(?<!/en)/topics/([a-z0-9-]+)(?![a-z0-9-])")
EN_ITEM_ID_RE = re.compile(r"^/en/items/([a-zA-Z0-9_-]+)(?:$|[/?#])")
ZH_ITEM_ID_RE = re.compile(r"^/items/([a-zA-Z0-9_-]+)(?:$|[/?#])")
EN_STORY_ID_RE = re.compile(r"^/en/story/([a-zA-Z0-9_-]+)(?:$|[/?#])")
ZH_STORY_ID_RE = re.compile(r"^/story/([a-zA-Z0-9_-]+)(?:$|[/?#])")
ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})$")

VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
}

SEVERITY_ORDER = {"ERROR": 0, "WARN": 1, "INFO": 2}


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def parse_iso_dt(value: str) -> Optional[dt.datetime]:
    s = (value or "").strip()
    if not ISO_DT_RE.match(s):
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def normalize_url(url: str) -> str:
    raw = (url or "").strip()
    if not raw:
        return ""
    p = urllib.parse.urlsplit(raw)
    path = p.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    return urllib.parse.urlunsplit((p.scheme.lower(), p.netloc.lower(), path, p.query, ""))


def has_cjk(text: str) -> bool:
    return bool(CJK_RE.search(text or ""))


def clean_ws(text: str) -> str:
    return re.sub(r"\s+", " ", html_lib.unescape(text or "")).strip()


def decode_body(data: bytes, content_encoding: str) -> str:
    enc = (content_encoding or "").lower().strip()
    if enc == "gzip":
        try:
            data = gzip.decompress(data)
        except OSError:
            pass
    elif enc == "deflate":
        try:
            data = zlib.decompress(data)
        except zlib.error:
            try:
                data = zlib.decompress(data, -zlib.MAX_WBITS)
            except zlib.error:
                pass
    return data.decode("utf-8", errors="replace")


def atomic_write(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-topic-audit-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


class TopicHTMLParser(HTMLParser):
    """Extract SEO metadata, links, timestamps, and JSON-LD from a topic page."""

    def __init__(self, locale: str, base_url: str, page_slug: Optional[str] = None) -> None:
        super().__init__(convert_charrefs=True)
        self.locale = locale
        self.base_url = base_url.rstrip("/")
        self.page_slug = page_slug
        self.base_host = urllib.parse.urlsplit(self.base_url).netloc.lower()

        self.html_lang: str = ""
        self.title_parts: List[str] = []
        self.in_title = False
        self.in_h1 = False
        self.h1_depth = 0
        self.h1_parts: List[str] = []
        self.aria_hidden_depth = 0
        self.in_main = False
        self.main_depth = 0
        self.in_jsonld = False
        self.jsonld_parts: List[str] = []

        self.meta_robots: List[str] = []
        self.meta_description: str = ""
        self.meta_og_title: str = ""
        self.meta_og_description: str = ""
        self.canonical: str = ""
        self.hreflangs: List[Tuple[str, str]] = []
        self.jsonld_blocks: List[str] = []
        self.datetimes: List[str] = []
        self.item_ids: List[str] = []
        self.story_ids: List[str] = []
        self.topic_links: List[str] = []
        self.main_topic_links: List[str] = []
        self.hub_card_labels: Dict[str, str] = {}
        self.all_hrefs: List[str] = []

        self._cur_anchor_slug: Optional[str] = None
        self._cur_anchor_parts: List[str] = []
        self._tag_stack: List[Tuple[str, bool, bool]] = []  # (tag, aria_hidden, inside_anchor)

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        ad = {k.lower(): (v or "") for k, v in attrs}
        is_aria_hidden = ad.get("aria-hidden", "").lower() == "true"

        if t == "html" and not self.html_lang:
            self.html_lang = ad.get("lang", "").strip()
        elif t == "title":
            self.in_title = True
        elif t == "h1":
            self.in_h1 = True
            self.h1_depth += 1
        elif t == "main":
            self.in_main = True
            self.main_depth += 1
        elif t == "meta":
            name = ad.get("name", "").lower()
            prop = ad.get("property", "").lower()
            content = ad.get("content", "").strip()
            if name == "robots" and content:
                self.meta_robots.append(content)
            elif name == "description" and not self.meta_description:
                self.meta_description = content
            elif prop == "og:title" and not self.meta_og_title:
                self.meta_og_title = content
            elif prop == "og:description" and not self.meta_og_description:
                self.meta_og_description = content
        elif t == "link":
            rels = {r.lower() for r in ad.get("rel", "").split()}
            href = ad.get("href", "").strip()
            if "canonical" in rels and href and not self.canonical:
                self.canonical = urllib.parse.urljoin(self.base_url + "/", href)
            elif "alternate" in rels and ad.get("hreflang") and href:
                hl = ad.get("hreflang", "").strip()
                self.hreflangs.append((hl, urllib.parse.urljoin(self.base_url + "/", href)))
        elif t == "script":
            stype = ad.get("type", "").lower().split(";")[0].strip()
            if stype == "application/ld+json":
                self.in_jsonld = True
                self.jsonld_parts = []
        elif t == "time":
            dt_val = ad.get("datetime", "").strip()
            if dt_val:
                self.datetimes.append(dt_val)
        elif t == "a":
            href = ad.get("href", "").strip()
            if href:
                self._record_href(href)

        if t not in VOID_TAGS:
            if is_aria_hidden:
                self.aria_hidden_depth += 1
            self._tag_stack.append((t, is_aria_hidden, t == "a"))

    def _record_href(self, href: str) -> None:
        self.all_hrefs.append(href)
        parsed = urllib.parse.urlsplit(href)
        if parsed.scheme and parsed.netloc and parsed.netloc.lower() != self.base_host:
            return
        path = parsed.path
        if self.locale == "en":
            mi = EN_ITEM_ID_RE.match(path)
            if mi:
                self.item_ids.append(mi.group(1))
            ms = EN_STORY_ID_RE.match(path)
            if ms:
                self.story_ids.append(ms.group(1))
            mt = EN_TOPIC_SLUG_RE.match(path)
            if mt:
                slug = mt.group(1)
                self.topic_links.append(slug)
                if self.in_main:
                    self.main_topic_links.append(slug)
                self._cur_anchor_slug = slug
                self._cur_anchor_parts = []
        else:
            mi = ZH_ITEM_ID_RE.match(path)
            if mi:
                self.item_ids.append(mi.group(1))
            ms = ZH_STORY_ID_RE.match(path)
            if ms:
                self.story_ids.append(ms.group(1))
            mt = ZH_TOPIC_SLUG_RE.match(path)
            if mt:
                slug = mt.group(1)
                self.topic_links.append(slug)
                if self.in_main:
                    self.main_topic_links.append(slug)
                self._cur_anchor_slug = slug
                self._cur_anchor_parts = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        elif t == "script" and self.in_jsonld:
            self.in_jsonld = False
            raw = "".join(self.jsonld_parts).strip()
            if raw:
                self.jsonld_blocks.append(raw)
            self.jsonld_parts = []

        # Pop matching tag cleanly
        for i in range(len(self._tag_stack) - 1, -1, -1):
            st_tag, was_hidden, was_anchor = self._tag_stack[i]
            if st_tag == t:
                for _, hidden_flag, anc_flag in self._tag_stack[i:]:
                    if hidden_flag and self.aria_hidden_depth > 0:
                        self.aria_hidden_depth -= 1
                    if anc_flag and self._cur_anchor_slug:
                        label = clean_ws(" ".join(self._cur_anchor_parts))
                        if label and self._cur_anchor_slug not in self.hub_card_labels:
                            self.hub_card_labels[self._cur_anchor_slug] = label
                        self._cur_anchor_slug = None
                        self._cur_anchor_parts = []
                del self._tag_stack[i:]
                break

        if t == "h1" and self.h1_depth > 0:
            self.h1_depth -= 1
            if self.h1_depth == 0:
                self.in_h1 = False
        elif t == "main" and self.main_depth > 0:
            self.main_depth -= 1
            if self.main_depth == 0:
                self.in_main = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
        if self.in_jsonld:
            self.jsonld_parts.append(data)
        if self.in_h1 and self.aria_hidden_depth == 0:
            self.h1_parts.append(data)
        if self._cur_anchor_slug and self.aria_hidden_depth == 0:
            self._cur_anchor_parts.append(data)

    def result(self) -> Dict[str, Any]:
        robots_tokens: Set[str] = set()
        for r in self.meta_robots:
            for tok in re.split(r"[\s,]+", r.lower()):
                if tok:
                    robots_tokens.add(tok)
        iso_dts = [d for d in self.datetimes if parse_iso_dt(d) is not None]
        # Preserve order while deduplicating
        def uniq(seq: Sequence[str]) -> List[str]:
            return list(dict.fromkeys(seq))

        return {
            "html_lang": self.html_lang,
            "title": clean_ws("".join(self.title_parts)),
            "h1": clean_ws("".join(self.h1_parts)),
            "meta_robots_raw": ", ".join(self.meta_robots),
            "robots_tokens": sorted(robots_tokens),
            "is_noindex": "noindex" in robots_tokens,
            "meta_description": clean_ws(self.meta_description),
            "meta_og_title": clean_ws(self.meta_og_title),
            "meta_og_description": clean_ws(self.meta_og_description),
            "canonical": self.canonical,
            "hreflangs": {hl: href for hl, href in self.hreflangs},
            "hreflang_list": self.hreflangs,
            "jsonld_blocks": self.jsonld_blocks,
            "datetimes": uniq(iso_dts),
            "item_ids": uniq(self.item_ids),
            "story_ids": uniq(self.story_ids),
            "topic_links": uniq(self.topic_links),
            "main_topic_links": uniq(self.main_topic_links),
            "hub_card_labels": self.hub_card_labels,
        }


def parse_topic_html(html_text: str, locale: str, base_url: str, slug: Optional[str] = None) -> Dict[str, Any]:
    parser = TopicHTMLParser(locale=locale, base_url=base_url, page_slug=slug)
    parser.feed(html_text)
    parser.close()
    return parser.result()


def parse_sitemap_topics(xml_text: str, base_url: str) -> Dict[str, Any]:
    """Parse /sitemap-topics.xml and validate reciprocal hreflang links."""
    base = base_url.rstrip("/")
    root = ET.fromstring(xml_text)
    entries: Dict[str, Dict[str, Any]] = {}
    duplicates: List[str] = []
    unexpected: List[str] = []
    en_slugs: Set[str] = set()
    zh_slugs: Set[str] = set()
    hreflang_issues: List[Dict[str, Any]] = []

    for node in root.findall("s:url", SITEMAP_NS):
        loc = (node.findtext("s:loc", namespaces=SITEMAP_NS) or "").strip()
        lastmod = (node.findtext("s:lastmod", namespaces=SITEMAP_NS) or "").strip()
        links = node.findall("x:link[@rel='alternate']", SITEMAP_NS)
        alt_map: Dict[str, str] = {}
        dup_langs: List[str] = []
        for lnk in links:
            hl = (lnk.get("hreflang") or "").strip()
            hf = (lnk.get("href") or "").strip()
            if hl in alt_map:
                dup_langs.append(hl)
            alt_map[hl] = hf

        if loc in entries:
            duplicates.append(loc)
        entries[loc] = {"lastmod": lastmod, "alternates": alt_map, "dup_langs": dup_langs}

        en_m = re.fullmatch(re.escape(base) + r"/en/topics/([a-z0-9-]+)", loc)
        zh_m = re.fullmatch(re.escape(base) + r"/topics/([a-z0-9-]+)", loc)
        if en_m:
            en_slugs.add(en_m.group(1))
        elif zh_m:
            zh_slugs.add(zh_m.group(1))
        else:
            unexpected.append(loc)

        if dup_langs:
            hreflang_issues.append({"url": loc, "issue": "duplicate_hreflang", "langs": dup_langs})

    for loc, info in sorted(entries.items()):
        en_m = re.fullmatch(re.escape(base) + r"/en/topics/([a-z0-9-]+)", loc)
        zh_m = re.fullmatch(re.escape(base) + r"/topics/([a-z0-9-]+)", loc)
        slug = en_m.group(1) if en_m else (zh_m.group(1) if zh_m else None)
        if not slug:
            continue
        expected = {
            "en": f"{base}/en/topics/{slug}",
            "zh-CN": f"{base}/topics/{slug}",
        }
        alts = info["alternates"]
        for lang, target in expected.items():
            if alts.get(lang) != target:
                hreflang_issues.append({
                    "url": loc,
                    "issue": "mismatch_or_missing_alternate",
                    "lang": lang,
                    "expected": target,
                    "actual": alts.get(lang),
                })
            elif target not in entries:
                hreflang_issues.append({
                    "url": loc,
                    "issue": "alternate_missing_from_sitemap",
                    "lang": lang,
                    "target": target,
                })

    return {
        "total_urls": len(entries),
        "en_slugs": sorted(en_slugs),
        "zh_slugs": sorted(zh_slugs),
        "duplicates": duplicates,
        "unexpected": unexpected,
        "hreflang_issues": hreflang_issues,
        "entries": entries,
    }


def extract_llms_topic_slugs(text: str, locale: str) -> List[str]:
    pattern = EN_TOPIC_SLUG_RE if locale == "en" else ZH_TOPIC_SLUG_RE
    slugs = set()
    for line in (text or "").splitlines():
        for m in pattern.finditer(line):
            slugs.add(m.group(1))
    return sorted(slugs)


def inspect_jsonld(
    blocks: Sequence[str],
    locale: str,
    expected_canonical: str,
    rendered_item_count: int,
) -> Dict[str, Any]:
    nodes: List[Dict[str, Any]] = []
    parse_errors: List[str] = []
    for idx, raw in enumerate(blocks):
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as exc:
            parse_errors.append(f"block[{idx}]: {exc.msg}")
            continue
        if isinstance(obj, list):
            for entry in obj:
                if isinstance(entry, dict):
                    if isinstance(entry.get("@graph"), list):
                        nodes.extend(n for n in entry["@graph"] if isinstance(n, dict))
                    else:
                        nodes.append(entry)
        elif isinstance(obj, dict):
            if isinstance(obj.get("@graph"), list):
                nodes.extend(n for n in obj["@graph"] if isinstance(n, dict))
            else:
                nodes.append(obj)

    types: List[str] = []
    ids: List[str] = []
    collection_nodes: List[Dict[str, Any]] = []
    breadcrumb_nodes: List[Dict[str, Any]] = []
    itemlist_nodes: List[Dict[str, Any]] = []

    for node in nodes:
        raw_type = node.get("@type")
        node_types = raw_type if isinstance(raw_type, list) else ([raw_type] if raw_type else [])
        for nt in node_types:
            if isinstance(nt, str):
                types.append(nt)
        if isinstance(node.get("@id"), str):
            ids.append(node["@id"])
        if "CollectionPage" in node_types:
            collection_nodes.append(node)
        if "BreadcrumbList" in node_types:
            breadcrumb_nodes.append(node)
        if "ItemList" in node_types:
            itemlist_nodes.append(node)

    dup_ids = [nid for nid, cnt in collections.Counter(ids).items() if cnt > 1]
    issues: List[Dict[str, Any]] = []
    if parse_errors:
        issues.append({"code": "JSONLD_PARSE_ERROR", "detail": "; ".join(parse_errors)})
    if not collection_nodes:
        issues.append({"code": "JSONLD_MISSING_COLLECTION_PAGE", "detail": f"types={types}"})
    else:
        cp = collection_nodes[0]
        cp_url = normalize_url(str(cp.get("url") or ""))
        if expected_canonical and cp_url and cp_url != normalize_url(expected_canonical):
            issues.append({
                "code": "JSONLD_COLLECTION_URL_MISMATCH",
                "detail": f"jsonld={cp_url} expected={normalize_url(expected_canonical)}",
            })
        in_lang = str(cp.get("inLanguage") or "").lower()
        if locale == "en" and in_lang and not in_lang.startswith("en"):
            issues.append({"code": "JSONLD_LANGUAGE_MISMATCH", "detail": f"inLanguage={in_lang}"})
        if locale == "zh" and in_lang and not in_lang.startswith("zh"):
            issues.append({"code": "JSONLD_LANGUAGE_MISMATCH", "detail": f"inLanguage={in_lang}"})
        if locale == "en":
            for fld in ("name", "description"):
                val = str(cp.get(fld) or "")
                if has_cjk(val):
                    issues.append({"code": "JSONLD_EN_CJK_LEAK", "detail": f"{fld} contains CJK: {val[:80]}"})
    if dup_ids:
        issues.append({"code": "JSONLD_DUPLICATE_ID", "detail": str(dup_ids)})

    # Check ItemList count if present (either top-level or nested under CollectionPage.mainEntity)
    embedded_il = []
    for cp in collection_nodes:
        me = cp.get("mainEntity")
        if isinstance(me, dict) and me.get("@type") == "ItemList":
            embedded_il.append(me)
    all_ils = itemlist_nodes + embedded_il
    declared_items: Optional[int] = None
    for il in all_ils:
        if isinstance(il.get("numberOfItems"), int):
            declared_items = il["numberOfItems"]
            if rendered_item_count > 0 and abs(declared_items - rendered_item_count) > 0:
                issues.append({
                    "code": "JSONLD_ITEMLIST_COUNT_MISMATCH",
                    "detail": f"declared={declared_items} rendered={rendered_item_count}",
                })
            break

    return {
        "block_count": len(blocks),
        "node_count": len(nodes),
        "types": types,
        "has_collection_page": bool(collection_nodes),
        "has_breadcrumb": bool(breadcrumb_nodes),
        "has_item_list": bool(all_ils),
        "declared_items": declared_items,
        "duplicate_ids": dup_ids,
        "parse_errors": parse_errors,
        "issues": issues,
    }


def jaccard_and_containment(a: Set[str], b: Set[str]) -> Tuple[float, float, int]:
    if not a or not b:
        return 0.0, 0.0, 0
    inter = len(a & b)
    union = len(a | b)
    return inter / union, inter / min(len(a), len(b)), inter


class FetchResult:
    def __init__(self, url: str, status: int, headers: Dict[str, str], body: str, error: Optional[str] = None, elapsed_ms: int = 0) -> None:
        self.url = url
        self.status = status
        self.headers = {k.lower(): v for k, v in headers.items()}
        self.body = body
        self.error = error
        self.elapsed_ms = elapsed_ms


class BaseClient:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.requests_made = 0
        self.bytes_received = 0

    def get(self, path_or_url: str) -> FetchResult:
        raise NotImplementedError


class LiveClient(BaseClient):
    def __init__(self, base_url: str, timeout: int = 20, delay: float = 0.15, user_agent: str = DEFAULT_USER_AGENT) -> None:
        super().__init__(base_url)
        self.timeout = timeout
        self.delay = max(0.0, delay)
        self.user_agent = user_agent
        self._last_ts = 0.0

    def get(self, path_or_url: str) -> FetchResult:
        url = path_or_url if path_or_url.startswith("http") else self.base_url + path_or_url
        if self.delay > 0 and self._last_ts > 0:
            wait = self.delay - (time.monotonic() - self._last_ts)
            if wait > 0:
                time.sleep(wait)
        self._last_ts = time.monotonic()
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": self.user_agent,
                "Accept": "text/html,application/xhtml+xml,application/xml,text/plain,application/json;q=0.9,*/*;q=0.8",
                "Accept-Encoding": "gzip, deflate",
            },
        )
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
                self.requests_made += 1
                self.bytes_received += len(raw)
                headers = dict(resp.headers.items())
                body = decode_body(raw, headers.get("Content-Encoding", headers.get("content-encoding", "")))
                return FetchResult(resp.geturl(), resp.status, headers, body, elapsed_ms=int((time.monotonic() - t0) * 1000))
        except urllib.error.HTTPError as exc:
            raw = exc.read() if exc.fp else b""
            self.requests_made += 1
            self.bytes_received += len(raw)
            headers = dict(exc.headers.items()) if exc.headers else {}
            body = decode_body(raw, headers.get("Content-Encoding", headers.get("content-encoding", "")))
            return FetchResult(exc.geturl() or url, exc.code, headers, body, error=f"HTTP {exc.code}", elapsed_ms=int((time.monotonic() - t0) * 1000))
        except Exception as exc:
            self.requests_made += 1
            return FetchResult(url, 0, {}, "", error=str(exc), elapsed_ms=int((time.monotonic() - t0) * 1000))


class OfflineClient(BaseClient):
    """Serve pre-saved files mapped by normalized path (e.g. en_topics_fed.html)."""

    def __init__(self, base_url: str, offline_dir: str) -> None:
        super().__init__(base_url)
        self.offline_dir = offline_dir
        manifest_path = os.path.join(offline_dir, "manifest.json")
        self.manifest: Dict[str, Any] = {}
        if os.path.exists(manifest_path):
            with open(manifest_path, "r", encoding="utf-8") as fh:
                self.manifest = json.load(fh)

    def _candidate_names(self, path: str) -> List[str]:
        parsed = urllib.parse.urlsplit(path)
        clean = parsed.path.lstrip("/")
        if parsed.query:
            q_safe = re.sub(r"[^a-zA-Z0-9_-]+", "_", parsed.query)
            return [f"{clean.replace('/', '_')}__{q_safe}", clean.replace("/", "_")]
        c = clean.replace("/", "_")
        return [c, c + ".html", c + ".xml", c + ".txt", c + ".json"]

    def get(self, path_or_url: str) -> FetchResult:
        rel = path_or_url
        if rel.startswith(self.base_url):
            rel = rel[len(self.base_url):]
        if not rel.startswith("/"):
            rel = "/" + rel
        entry = self.manifest.get(rel)
        if entry is not None:
            if isinstance(entry, str):
                fpath = os.path.join(self.offline_dir, entry)
                status = 200
                headers: Dict[str, str] = {}
            else:
                fpath = os.path.join(self.offline_dir, entry["file"])
                status = int(entry.get("status", 200))
                headers = dict(entry.get("headers", {}))
            if os.path.exists(fpath):
                with open(fpath, "r", encoding="utf-8") as fh:
                    body = fh.read()
                self.requests_made += 1
                self.bytes_received += len(body.encode("utf-8"))
                return FetchResult(self.base_url + rel, status, headers, body)
        for name in self._candidate_names(rel):
            fpath = os.path.join(self.offline_dir, name)
            if os.path.isfile(fpath):
                with open(fpath, "r", encoding="utf-8") as fh:
                    body = fh.read()
                self.requests_made += 1
                self.bytes_received += len(body.encode("utf-8"))
                return FetchResult(self.base_url + rel, 200, {}, body)
        self.requests_made += 1
        return FetchResult(self.base_url + rel, 404, {}, "", error="Offline fixture missing")


def add_finding(
    findings: List[Dict[str, Any]],
    severity: str,
    layer: str,
    code: str,
    message: str,
    slug: Optional[str] = None,
    locale: Optional[str] = None,
    evidence: Optional[Dict[str, Any]] = None,
) -> None:
    item: Dict[str, Any] = {
        "severity": severity,
        "layer": layer,
        "code": code,
        "message": message,
    }
    if slug is not None:
        item["slug"] = slug
    if locale is not None:
        item["locale"] = locale
    if evidence is not None:
        item["evidence"] = evidence
    findings.append(item)


def run_audit(
    client: BaseClient,
    *,
    now: Optional[dt.datetime] = None,
    max_topics: int = 0,
    stale_days: int = 14,
    thin_threshold: int = 5,
    jaccard_warn: float = 0.50,
    contain_warn: float = 0.85,
    search_sample: int = 0,
) -> Dict[str, Any]:
    ref_now = now or utc_now()
    base = client.base_url.rstrip("/")
    findings: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Layer 1: Cross-surface taxonomy discovery & parity
    # ------------------------------------------------------------------
    en_idx_resp = client.get("/en/topics")
    zh_idx_resp = client.get("/topics")
    sm_resp = client.get("/sitemap-topics.xml")
    en_llms_resp = client.get("/en/llms.txt")
    zh_llms_resp = client.get("/llms.txt")
    en_llms_full_resp = client.get("/en/llms-full.txt")

    if en_idx_resp.status != 200:
        add_finding(findings, "ERROR", "discovery", "EN_INDEX_FETCH_FAILED", f"/en/topics returned HTTP {en_idx_resp.status}", locale="en")
    if zh_idx_resp.status != 200:
        add_finding(findings, "ERROR", "discovery", "ZH_INDEX_FETCH_FAILED", f"/topics returned HTTP {zh_idx_resp.status}", locale="zh")
    if sm_resp.status != 200:
        add_finding(findings, "ERROR", "discovery", "SITEMAP_TOPICS_FETCH_FAILED", f"/sitemap-topics.xml returned HTTP {sm_resp.status}")

    en_idx_parsed = parse_topic_html(en_idx_resp.body, "en", base) if en_idx_resp.status == 200 else {"topic_links": [], "hub_card_labels": {}}
    zh_idx_parsed = parse_topic_html(zh_idx_resp.body, "zh", base) if zh_idx_resp.status == 200 else {"topic_links": [], "hub_card_labels": {}}

    en_hub_slugs = sorted(set(en_idx_parsed.get("topic_links", [])))
    zh_hub_slugs = sorted(set(zh_idx_parsed.get("topic_links", [])))
    all_slugs = sorted(set(en_hub_slugs) | set(zh_hub_slugs))

    sitemap_info: Dict[str, Any] = {
        "total_urls": 0, "en_slugs": [], "zh_slugs": [], "duplicates": [],
        "unexpected": [], "hreflang_issues": [], "entries": {},
    }
    if sm_resp.status == 200:
        try:
            sitemap_info = parse_sitemap_topics(sm_resp.body, base)
        except ET.ParseError as exc:
            add_finding(findings, "ERROR", "discovery", "SITEMAP_TOPICS_XML_INVALID", f"Invalid XML in /sitemap-topics.xml: {exc}")

    en_sm_slugs = set(sitemap_info["en_slugs"])
    zh_sm_slugs = set(sitemap_info["zh_slugs"])
    en_llms_slugs = set(extract_llms_topic_slugs(en_llms_resp.body, "en")) if en_llms_resp.status == 200 else set()
    zh_llms_slugs = set(extract_llms_topic_slugs(zh_llms_resp.body, "zh")) if zh_llms_resp.status == 200 else set()
    en_llms_full_slugs = set(extract_llms_topic_slugs(en_llms_full_resp.body, "en")) if en_llms_full_resp.status == 200 else set()

    if set(en_hub_slugs) != set(zh_hub_slugs):
        add_finding(
            findings, "ERROR", "discovery", "HUB_LOCALE_SLUG_ASYMMETRY",
            "EN /en/topics and ZH /topics advertise different topic slug sets",
            evidence={
                "en_only": sorted(set(en_hub_slugs) - set(zh_hub_slugs)),
                "zh_only": sorted(set(zh_hub_slugs) - set(en_hub_slugs)),
            },
        )
    if sitemap_info["duplicates"]:
        add_finding(findings, "ERROR", "discovery", "SITEMAP_DUPLICATE_URLS", f"Duplicate URLs in /sitemap-topics.xml: {sitemap_info['duplicates']}")
    if sitemap_info["unexpected"]:
        add_finding(findings, "WARN", "discovery", "SITEMAP_UNEXPECTED_URLS", f"Unexpected URLs in /sitemap-topics.xml: {sitemap_info['unexpected'][:10]}")
    if sitemap_info["hreflang_issues"]:
        add_finding(
            findings, "ERROR", "discovery", "SITEMAP_HREFLANG_INVALID",
            f"{len(sitemap_info['hreflang_issues'])} hreflang issue(s) in /sitemap-topics.xml",
            evidence={"issues": sitemap_info["hreflang_issues"][:10]},
        )

    stale_in_sm = sorted((en_sm_slugs | zh_sm_slugs) - set(all_slugs))
    if stale_in_sm:
        add_finding(
            findings, "WARN", "discovery", "SITEMAP_SLUGS_NOT_ON_HUB",
            f"Topics present in /sitemap-topics.xml but missing from hub index: {stale_in_sm}",
            evidence={"slugs": stale_in_sm},
        )

    llms_vs_sm_en_missing = sorted(en_sm_slugs - en_llms_slugs) if en_llms_resp.status == 200 else []
    llms_vs_sm_en_extra = sorted(en_llms_slugs - en_sm_slugs) if en_llms_resp.status == 200 else []
    llms_vs_sm_zh_missing = sorted(zh_sm_slugs - zh_llms_slugs) if zh_llms_resp.status == 200 else []
    llms_vs_sm_zh_extra = sorted(zh_llms_slugs - zh_sm_slugs) if zh_llms_resp.status == 200 else []
    if en_llms_resp.status == 200 and (llms_vs_sm_en_missing or llms_vs_sm_en_extra):
        add_finding(
            findings, "WARN", "discovery", "EN_LLMS_SITEMAP_DRIFT",
            "/en/llms.txt topic list differs from /sitemap-topics.xml",
            locale="en",
            evidence={"missing_in_llms": llms_vs_sm_en_missing, "extra_in_llms": llms_vs_sm_en_extra},
        )
    if zh_llms_resp.status == 200 and (llms_vs_sm_zh_missing or llms_vs_sm_zh_extra):
        add_finding(
            findings, "WARN", "discovery", "ZH_LLMS_SITEMAP_DRIFT",
            "/llms.txt topic list differs from /sitemap-topics.xml",
            locale="zh",
            evidence={"missing_in_llms": llms_vs_sm_zh_missing, "extra_in_llms": llms_vs_sm_zh_extra},
        )
    if en_llms_full_resp.status == 200 and not en_llms_full_slugs:
        add_finding(
            findings, "INFO", "discovery", "LLMS_FULL_NO_TOPIC_HUB_LINKS",
            "/en/llms-full.txt contains 0 individual /en/topics/<slug> hub links",
            locale="en",
        )

    hub_not_in_sm = sorted(set(all_slugs) - en_sm_slugs)

    # ------------------------------------------------------------------
    # Layers 2, 3, 4: Per-topic EN & ZH inspection
    # ------------------------------------------------------------------
    target_slugs = all_slugs[:max_topics] if max_topics > 0 else all_slugs
    topics_report: List[Dict[str, Any]] = []
    en_item_sets: Dict[str, Set[str]] = {}
    zh_item_sets: Dict[str, Set[str]] = {}
    related_graph_en: Dict[str, Set[str]] = {}
    related_graph_zh: Dict[str, Set[str]] = {}
    seen_descriptions_en: Dict[str, List[str]] = collections.defaultdict(list)
    seen_descriptions_zh: Dict[str, List[str]] = collections.defaultdict(list)
    en_hub_labels = en_idx_parsed.get("hub_card_labels", {})

    for slug in target_slugs:
        rec: Dict[str, Any] = {
            "slug": slug,
            "in_en_hub": slug in en_hub_slugs,
            "in_zh_hub": slug in zh_hub_slugs,
            "in_en_sitemap": slug in en_sm_slugs,
            "in_zh_sitemap": slug in zh_sm_slugs,
            "in_en_llms": slug in en_llms_slugs,
            "in_zh_llms": slug in zh_llms_slugs,
            "en": {},
            "zh": {},
            "parity": {},
        }
        for locale, path_prefix, sm_set, llms_set, graph_map, desc_map, item_map in (
            ("en", "/en/topics/", en_sm_slugs, en_llms_slugs, related_graph_en, seen_descriptions_en, en_item_sets),
            ("zh", "/topics/", zh_sm_slugs, zh_llms_slugs, related_graph_zh, seen_descriptions_zh, zh_item_sets),
        ):
            expected_path = f"{path_prefix}{slug}"
            expected_url = f"{base}{expected_path}"
            resp = client.get(expected_path)
            if resp.status != 200:
                add_finding(
                    findings, "ERROR", "metadata", "TOPIC_HTTP_NON_200",
                    f"{expected_path} returned HTTP {resp.status}",
                    slug=slug, locale=locale, evidence={"error": resp.error},
                )
                rec[locale] = {"status": resp.status, "error": resp.error}
                continue

            parsed = parse_topic_html(resp.body, locale=locale, base_url=base, slug=slug)
            x_robots = resp.headers.get("x-robots-tag", "")
            x_noindex = "noindex" in x_robots.lower()
            is_noindex = parsed["is_noindex"] or x_noindex

            # Timestamps / freshness
            parsed_dts = [d for d in (parse_iso_dt(s) for s in parsed["datetimes"]) if d is not None]
            newest_dt = max(parsed_dts) if parsed_dts else None
            oldest_dt = min(parsed_dts) if parsed_dts else None
            age_hours = round((ref_now - newest_dt).total_seconds() / 3600.0, 2) if newest_dt else None

            # JSON-LD inspection
            jsonld_info = inspect_jsonld(
                parsed["jsonld_blocks"],
                locale=locale,
                expected_canonical=expected_url,
                rendered_item_count=len(parsed["item_ids"]),
            )
            for issue in jsonld_info["issues"]:
                sev = "ERROR" if issue["code"] in ("JSONLD_PARSE_ERROR", "JSONLD_EN_CJK_LEAK") else "WARN"
                add_finding(findings, sev, "jsonld", issue["code"], issue["detail"], slug=slug, locale=locale)

            # Metadata & redirect checks
            final_norm = normalize_url(resp.url)
            if final_norm != normalize_url(expected_url):
                add_finding(
                    findings, "WARN", "metadata", "TOPIC_FINAL_URL_REDIRECT",
                    f"{expected_path} resolved to {resp.url}",
                    slug=slug, locale=locale,
                )
            if not parsed["canonical"]:
                add_finding(findings, "ERROR", "metadata", "TOPIC_MISSING_CANONICAL", f"Missing canonical on {expected_path}", slug=slug, locale=locale)
            elif normalize_url(parsed["canonical"]) != normalize_url(expected_url):
                add_finding(
                    findings, "ERROR", "metadata", "TOPIC_CANONICAL_MISMATCH",
                    f"Canonical mismatch on {expected_path}: {parsed['canonical']}",
                    slug=slug, locale=locale,
                )

            if not parsed["h1"]:
                add_finding(findings, "WARN", "metadata", "TOPIC_MISSING_H1", f"Missing H1 on {expected_path}", slug=slug, locale=locale)
            if not parsed["meta_description"]:
                add_finding(findings, "WARN", "metadata", "TOPIC_MISSING_DESCRIPTION", f"Missing meta description on {expected_path}", slug=slug, locale=locale)
            else:
                desc_map[parsed["meta_description"]].append(slug)

            # Locale hygiene
            html_lang = parsed["html_lang"].lower()
            if locale == "en" and html_lang and not html_lang.startswith("en"):
                add_finding(findings, "ERROR", "metadata", "TOPIC_HTML_LANG_MISMATCH", f"EN page html lang={parsed['html_lang']}", slug=slug, locale=locale)
            if locale == "zh" and html_lang and not html_lang.startswith("zh"):
                add_finding(findings, "ERROR", "metadata", "TOPIC_HTML_LANG_MISMATCH", f"ZH page html lang={parsed['html_lang']}", slug=slug, locale=locale)
            if locale == "en":
                for fld_name in ("title", "h1", "meta_description"):
                    val = parsed[fld_name]
                    if has_cjk(val):
                        add_finding(
                            findings, "ERROR", "metadata", "TOPIC_EN_CJK_LEAK",
                            f"EN {fld_name} contains Han characters: {val[:90]}",
                            slug=slug, locale=locale,
                        )
                    elif FULLWIDTH_PUNCT_RE.search(val):
                        add_finding(
                            findings, "WARN", "metadata", "TOPIC_EN_FULLWIDTH_PUNCT",
                            f"EN {fld_name} contains fullwidth punctuation: {val[:90]}",
                            slug=slug, locale=locale,
                        )

            # Indexability vs sitemap / llms.txt contradictions
            in_sm = slug in sm_set
            in_llms = slug in llms_set
            if is_noindex and in_sm:
                add_finding(
                    findings, "ERROR", "indexability", "NOINDEX_TOPIC_IN_SITEMAP",
                    f"{expected_path} is noindex yet listed in /sitemap-topics.xml",
                    slug=slug, locale=locale,
                    evidence={"meta_robots": parsed["meta_robots_raw"], "x_robots_tag": x_robots},
                )
            if is_noindex and in_llms:
                add_finding(
                    findings, "WARN", "indexability", "NOINDEX_TOPIC_IN_LLMS",
                    f"{expected_path} is noindex yet listed in llms.txt",
                    slug=slug, locale=locale,
                )
            if not is_noindex and not in_sm:
                add_finding(
                    findings, "WARN", "indexability", "INDEXABLE_TOPIC_MISSING_FROM_SITEMAP",
                    f"{expected_path} is indexable yet omitted from /sitemap-topics.xml",
                    slug=slug, locale=locale,
                )
            if not is_noindex and not in_llms:
                add_finding(
                    findings, "WARN", "indexability", "INDEXABLE_TOPIC_MISSING_FROM_LLMS",
                    f"{expected_path} is indexable yet omitted from llms.txt",
                    slug=slug, locale=locale,
                )

            # hreflang checks
            hl_map = parsed["hreflangs"]
            if not is_noindex:
                expected_hl = {
                    "en": f"{base}/en/topics/{slug}",
                    "zh-CN": f"{base}/topics/{slug}",
                }
                for lang_key, target_url in expected_hl.items():
                    if normalize_url(hl_map.get(lang_key, "")) != normalize_url(target_url):
                        add_finding(
                            findings, "ERROR", "hreflang", "INDEXABLE_TOPIC_HREFLANG_INVALID",
                            f"{expected_path} missing/mismatched hreflang={lang_key}: got {hl_map.get(lang_key)!r}",
                            slug=slug, locale=locale,
                        )
            elif hl_map:
                add_finding(
                    findings, "INFO", "hreflang", "NOINDEX_TOPIC_EMITS_HREFLANG",
                    f"noindex page {expected_path} still emits hreflang tags",
                    slug=slug, locale=locale,
                    evidence={"hreflangs": hl_map},
                )

            # Content volume & freshness
            item_ids = parsed["item_ids"]
            item_count = len(item_ids)
            item_map[slug] = set(item_ids)

            if item_count == 0:
                add_finding(findings, "ERROR", "freshness", "TOPIC_EMPTY", f"{expected_path} renders 0 item links", slug=slug, locale=locale)
            elif item_count < thin_threshold:
                add_finding(
                    findings, "INFO", "freshness", "TOPIC_THIN",
                    f"{expected_path} renders {item_count} item link(s) (< {thin_threshold})",
                    slug=slug, locale=locale,
                    evidence={"item_count": item_count, "is_noindex": is_noindex},
                )
            if age_hours is not None and age_hours > stale_days * 24:
                add_finding(
                    findings, "WARN", "freshness", "TOPIC_STALE",
                    f"{expected_path} newest item is {age_hours:.1f}h old (> {stale_days}d)",
                    slug=slug, locale=locale,
                    evidence={"newest_dt": newest_dt.isoformat() if newest_dt else None, "is_noindex": is_noindex},
                )

            # Related topics inside <main> (excluding self)
            related = sorted({t for t in parsed["main_topic_links"] if t != slug})
            graph_map[slug] = set(related)
            unknown_rel = sorted(set(related) - set(all_slugs))
            if unknown_rel:
                add_finding(
                    findings, "WARN", "graph", "RELATED_TOPIC_UNKNOWN_SLUG",
                    f"{expected_path} links to unknown topic slug(s): {unknown_rel}",
                    slug=slug, locale=locale,
                )

            rec[locale] = {
                "status": resp.status,
                "final_url": resp.url,
                "bytes": len(resp.body.encode("utf-8")),
                "elapsed_ms": resp.elapsed_ms,
                "html_lang": parsed["html_lang"],
                "title": parsed["title"],
                "h1": parsed["h1"],
                "meta_description_len": len(parsed["meta_description"]),
                "meta_robots": parsed["meta_robots_raw"],
                "x_robots_tag": x_robots,
                "is_noindex": is_noindex,
                "canonical": parsed["canonical"],
                "hreflangs": hl_map,
                "item_count": item_count,
                "story_count": len(parsed["story_ids"]),
                "newest_dt": newest_dt.isoformat() if newest_dt else None,
                "oldest_dt": oldest_dt.isoformat() if oldest_dt else None,
                "age_hours": age_hours,
                "related_topics": related,
                "jsonld": {
                    "types": jsonld_info["types"],
                    "has_collection_page": jsonld_info["has_collection_page"],
                    "has_breadcrumb": jsonld_info["has_breadcrumb"],
                    "has_item_list": jsonld_info["has_item_list"],
                    "declared_items": jsonld_info["declared_items"],
                    "issue_count": len(jsonld_info["issues"]),
                },
            }

        # EN <-> ZH per-topic parity
        en_r = rec["en"]
        zh_r = rec["zh"]
        if en_r.get("status") == 200 and zh_r.get("status") == 200:
            en_ids = en_item_sets.get(slug, set())
            zh_ids = zh_item_sets.get(slug, set())
            shared = len(en_ids & zh_ids)
            en_only = sorted(en_ids - zh_ids)
            zh_only = sorted(zh_ids - en_ids)
            item_jac, _, _ = jaccard_and_containment(en_ids, zh_ids)
            noindex_mismatch = en_r["is_noindex"] != zh_r["is_noindex"]
            rec["parity"] = {
                "noindex_mismatch": noindex_mismatch,
                "en_items": len(en_ids),
                "zh_items": len(zh_ids),
                "shared_items": shared,
                "en_only_count": len(en_only),
                "zh_only_count": len(zh_only),
                "item_jaccard": round(item_jac, 4),
                "en_only_sample": en_only[:5],
                "zh_only_sample": zh_only[:5],
            }
            if noindex_mismatch:
                add_finding(
                    findings, "ERROR", "indexability", "LOCALE_NOINDEX_ASYMMETRY",
                    f"Topic '{slug}' indexability differs: EN noindex={en_r['is_noindex']} vs ZH noindex={zh_r['is_noindex']}",
                    slug=slug,
                )
            elif len(en_ids) != len(zh_ids):
                gap = len(zh_ids) - len(en_ids)
                sev = "WARN" if abs(gap) >= 5 else "INFO"
                add_finding(
                    findings, sev, "freshness", "TOPIC_LOCALE_ITEM_COUNT_DRIFT",
                    f"Topic '{slug}' renders EN={len(en_ids)} vs ZH={len(zh_ids)} items (shared={shared}, jaccard={item_jac:.3f})",
                    slug=slug,
                    evidence={"en_items": len(en_ids), "zh_items": len(zh_ids), "shared": shared, "zh_only_sample": zh_only[:5], "en_only_sample": en_only[:5]},
                )

        topics_report.append(rec)

    # Duplicate meta descriptions across topics
    for locale, desc_map in (("en", seen_descriptions_en), ("zh", seen_descriptions_zh)):
        for desc, slugs in desc_map.items():
            if len(slugs) > 1:
                add_finding(
                    findings, "WARN", "metadata", "TOPIC_DUPLICATE_DESCRIPTION",
                    f"Duplicate {locale.upper()} meta description shared by topics {slugs}",
                    locale=locale, evidence={"slugs": slugs, "description": desc[:120]},
                )

    # Analyze indexability gating threshold (informative for operators)
    en_indexed_counts = [r["en"]["item_count"] for r in topics_report if r["en"].get("status") == 200 and not r["en"]["is_noindex"]]
    en_noindex_counts = [r["en"]["item_count"] for r in topics_report if r["en"].get("status") == 200 and r["en"]["is_noindex"]]
    near_grad = [
        {"slug": r["slug"], "en_items": r["en"]["item_count"], "zh_items": r["zh"].get("item_count"), "en_age_hours": r["en"].get("age_hours")}
        for r in topics_report
        if r["en"].get("status") == 200 and r["en"]["is_noindex"] and r["en"]["item_count"] >= 10
    ]
    if en_indexed_counts and en_noindex_counts:
        min_idx = min(en_indexed_counts)
        max_noidx = max(en_noindex_counts)
        if max_noidx >= min_idx:
            add_finding(
                findings, "INFO", "indexability", "INDEXABILITY_THRESHOLD_OVERLAP",
                f"EN noindex max items ({max_noidx}) >= EN indexable min items ({min_idx}); gating is not purely rendered-count based",
                locale="en",
                evidence={"min_indexed_items": min_idx, "max_noindex_items": max_noidx, "near_graduation": near_grad},
            )
    if near_grad:
        add_finding(
            findings, "INFO", "indexability", "NOINDEX_HIGH_VOLUME_TOPICS",
            f"{len(near_grad)} noindex EN topic hub(s) already render >= 10 items",
            locale="en",
            evidence={"topics": near_grad},
        )

    # ------------------------------------------------------------------
    # Layer 5: Cross-topic overlap & related-topic link graph
    # ------------------------------------------------------------------
    high_overlap_pairs: List[Dict[str, Any]] = []
    subset_pairs: List[Dict[str, Any]] = []
    all_nonzero_pairs: List[Dict[str, Any]] = []
    en_slug_list = sorted(en_item_sets.keys())
    for i in range(len(en_slug_list)):
        for j in range(i + 1, len(en_slug_list)):
            a, b = en_slug_list[i], en_slug_list[j]
            sa, sb = en_item_sets[a], en_item_sets[b]
            jac, cont, inter = jaccard_and_containment(sa, sb)
            if inter >= 1:
                all_nonzero_pairs.append({
                    "a": a, "b": b, "a_items": len(sa), "b_items": len(sb),
                    "shared": inter, "jaccard": round(jac, 4), "containment": round(cont, 4),
                })
            if inter < 2:
                continue
            if jac >= jaccard_warn:
                pair = {
                    "a": a, "b": b, "a_items": len(sa), "b_items": len(sb),
                    "shared": inter, "jaccard": round(jac, 4), "containment": round(cont, 4),
                }
                high_overlap_pairs.append(pair)
                add_finding(
                    findings, "WARN", "overlap", "TOPIC_HIGH_JACCARD_OVERLAP",
                    f"Topics '{a}' ({len(sa)}) and '{b}' ({len(sb)}) share {inter} items (Jaccard={jac:.3f})",
                    evidence=pair,
                )
            elif min(len(sa), len(sb)) >= 3 and cont >= contain_warn:
                smaller, larger = (a, b) if len(sa) <= len(sb) else (b, a)
                pair = {
                    "subset": smaller, "superset": larger,
                    "a_items": len(en_item_sets[smaller]), "b_items": len(en_item_sets[larger]),
                    "shared": inter, "jaccard": round(jac, 4), "containment": round(cont, 4),
                }
                subset_pairs.append(pair)
                add_finding(
                    findings, "INFO", "overlap", "TOPIC_SUBSET_CONTAINMENT",
                    f"Topic '{smaller}' ({len(en_item_sets[smaller])}) is {cont:.0%} contained in '{larger}' ({len(en_item_sets[larger])})",
                    evidence=pair,
                )

    high_overlap_pairs.sort(key=lambda x: (-x["jaccard"], -x["shared"]))
    subset_pairs.sort(key=lambda x: (-x["containment"], -x["shared"]))
    all_nonzero_pairs.sort(key=lambda x: (-x["jaccard"], -x["shared"]))
    top_overlap_pairs = all_nonzero_pairs[:10]

    # Related-topic link graph metrics (EN)
    inbound_en: Dict[str, int] = {s: 0 for s in related_graph_en}
    asymmetric_edges: List[Tuple[str, str]] = []
    template_groups: Dict[Tuple[str, ...], List[str]] = collections.defaultdict(list)
    for src, targets in sorted(related_graph_en.items()):
        if targets:
            template_groups[tuple(sorted(targets))].append(src)
        for dst in sorted(targets):
            if dst in inbound_en:
                inbound_en[dst] += 1
                if src not in related_graph_en.get(dst, set()):
                    asymmetric_edges.append((src, dst))
    reused_templates = [
        {"targets": list(tg), "source_count": len(srcs), "sources": srcs}
        for tg, srcs in sorted(template_groups.items(), key=lambda kv: -len(kv[1]))
        if len(srcs) >= 3
    ]
    if reused_templates:
        add_finding(
            findings, "INFO", "graph", "RELATED_TOPIC_TEMPLATE_REUSE",
            f"{len(reused_templates)} identical related-topic link list(s) reused verbatim across 3+ EN hubs",
            locale="en",
            evidence={"templates": reused_templates},
        )
    isolated_en = sorted(s for s, cnt in inbound_en.items() if cnt == 0)
    if isolated_en:
        add_finding(
            findings, "INFO", "graph", "RELATED_TOPIC_ISOLATED_HUBS",
            f"{len(isolated_en)} EN topic hub(s) receive 0 inbound related-topic links from other topic pages",
            locale="en",
            evidence={"slugs": isolated_en},
        )
    if asymmetric_edges:
        add_finding(
            findings, "INFO", "graph", "RELATED_TOPIC_ASYMMETRIC_EDGES",
            f"{len(asymmetric_edges)} one-way related-topic link(s) across EN topic hubs",
            locale="en",
            evidence={"sample_edges": [f"{a}->{b}" for a, b in asymmetric_edges[:10]]},
        )

    # ------------------------------------------------------------------
    # Layer 6: Optional live API search recall sanity check
    # ------------------------------------------------------------------
    search_checks: List[Dict[str, Any]] = []
    if search_sample > 0 and topics_report:
        # Pick highest-volume indexable + largest noindex topics
        candidates = [r for r in topics_report if r["en"].get("status") == 200]
        indexed_sorted = sorted([r for r in candidates if not r["en"]["is_noindex"]], key=lambda x: -x["en"]["item_count"])
        noidx_sorted = sorted([r for r in candidates if r["en"]["is_noindex"]], key=lambda x: -x["en"]["item_count"])
        picked: List[Dict[str, Any]] = []
        for lst in (indexed_sorted[: max(1, search_sample // 2)], noidx_sorted[: max(1, search_sample - max(1, search_sample // 2))]):
            for item in lst:
                if len(picked) < search_sample and item not in picked:
                    picked.append(item)
        for item in indexed_sorted:
            if len(picked) >= search_sample:
                break
            if item not in picked:
                picked.append(item)

        for r in picked:
            slug = r["slug"]
            raw_label = r["en"].get("h1") or slug.replace("-", " ")
            query = re.sub(r"\s+(?:Latest\s+)?Updates\s*$", "", raw_label, flags=re.I)
            query = re.sub(r"\s*\([^)]*\)\s*", " ", query)
            query = re.split(r"[·|–—&]", query)[0].strip()
            query = re.sub(r"\s+", " ", query)[:40]
            qs = urllib.parse.urlencode({"lang": "en", "q": query, "window": "7d", "limit": "20"})
            resp = client.get(f"/api/v1/items?{qs}")
            api_ids: List[str] = []
            if resp.status == 200:
                try:
                    payload = json.loads(resp.body)
                    data_items = payload.get("items") or payload.get("data") or []
                    if isinstance(data_items, list):
                        api_ids = [str(it.get("id") or it.get("publicId") or "") for it in data_items if isinstance(it, dict)]
                except json.JSONDecodeError:
                    pass
            hub_ids = en_item_sets.get(slug, set())
            overlap = len(hub_ids & set(api_ids))
            chk = {
                "slug": slug,
                "query": query,
                "api_status": resp.status,
                "api_count": len(api_ids),
                "hub_count": len(hub_ids),
                "overlap": overlap,
                "is_noindex": r["en"]["is_noindex"],
            }
            search_checks.append(chk)
            if resp.status != 200:
                add_finding(findings, "WARN", "search", "SEARCH_API_ERROR", f"API search for topic '{slug}' ({query!r}) returned HTTP {resp.status}", slug=slug, locale="en")

    # Sort findings by severity then layer
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["layer"], f["code"], f.get("slug") or ""))
    sev_counts = collections.Counter(f["severity"] for f in findings)

    en_ok = [r for r in topics_report if r["en"].get("status") == 200]
    zh_ok = [r for r in topics_report if r["zh"].get("status") == 200]
    en_ages = [r["en"]["age_hours"] for r in en_ok if r["en"].get("age_hours") is not None]
    summary = {
        "base_url": base,
        "audited_at": ref_now.isoformat(),
        "requests_made": client.requests_made,
        "bytes_received": client.bytes_received,
        "discovery": {
            "en_hub_count": len(en_hub_slugs),
            "zh_hub_count": len(zh_hub_slugs),
            "sitemap_total_urls": sitemap_info["total_urls"],
            "sitemap_en_count": len(en_sm_slugs),
            "sitemap_zh_count": len(zh_sm_slugs),
            "en_llms_count": len(en_llms_slugs),
            "zh_llms_count": len(zh_llms_slugs),
            "en_llms_full_count": len(en_llms_full_slugs),
            "hub_not_in_sitemap": hub_not_in_sm,
            "sitemap_not_in_hub": stale_in_sm,
            "en_llms_missing_vs_sitemap": llms_vs_sm_en_missing,
            "en_llms_extra_vs_sitemap": llms_vs_sm_en_extra,
        },
        "topics_audited": len(topics_report),
        "en_indexable_count": sum(1 for r in en_ok if not r["en"]["is_noindex"]),
        "en_noindex_count": sum(1 for r in en_ok if r["en"]["is_noindex"]),
        "zh_indexable_count": sum(1 for r in zh_ok if not r["zh"]["is_noindex"]),
        "zh_noindex_count": sum(1 for r in zh_ok if r["zh"]["is_noindex"]),
        "en_min_indexed_items": min(en_indexed_counts) if en_indexed_counts else None,
        "en_max_noindex_items": max(en_noindex_counts) if en_noindex_counts else None,
        "en_median_age_hours": round(statistics.median(en_ages), 2) if en_ages else None,
        "en_topics_with_jsonld": sum(1 for r in en_ok if r["en"]["jsonld"]["has_collection_page"]),
        "en_topics_with_breadcrumb": sum(1 for r in en_ok if r["en"]["jsonld"]["has_breadcrumb"]),
        "en_topics_with_itemlist": sum(1 for r in en_ok if r["en"]["jsonld"]["has_item_list"]),
        "high_overlap_pair_count": len(high_overlap_pairs),
        "subset_pair_count": len(subset_pairs),
        "isolated_en_hubs": isolated_en,
        "asymmetric_en_edges": len(asymmetric_edges),
        "findings_count": {
            "ERROR": sev_counts.get("ERROR", 0),
            "WARN": sev_counts.get("WARN", 0),
            "INFO": sev_counts.get("INFO", 0),
        },
    }

    return {
        "summary": summary,
        "findings": findings,
        "topics": topics_report,
        "overlap": {
            "high_jaccard_pairs": high_overlap_pairs,
            "subset_pairs": subset_pairs,
            "top_pairs": top_overlap_pairs,
        },
        "graph_en": {
            "inbound_counts": inbound_en,
            "isolated_slugs": isolated_en,
            "asymmetric_edges": [{"from": a, "to": b} for a, b in asymmetric_edges],
            "reused_templates": reused_templates,
        },
        "search_checks": search_checks,
    }


def render_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    d = s["discovery"]
    fc = s["findings_count"]
    lines = [
        "# FinHot Topic Taxonomy Audit",
        "",
        f"- **Base URL**: `{s['base_url']}`",
        f"- **Audited At**: `{s['audited_at']}`",
        f"- **Requests / Bytes**: `{s['requests_made']}` GETs / `{s['bytes_received']:,}` bytes",
        f"- **Findings**: **`{fc['ERROR']} ERROR`**, **`{fc['WARN']} WARN`**, **`{fc['INFO']} INFO`**",
        "",
        "## Cross-Surface Taxonomy Coverage",
        "",
        "| Surface | EN | ZH |",
        "|---|---:|---:|",
        f"| Hub index (`/en/topics`, `/topics`) | {d['en_hub_count']} | {d['zh_hub_count']} |",
        f"| `/sitemap-topics.xml` | {d['sitemap_en_count']} | {d['sitemap_zh_count']} |",
        f"| `llms.txt` | {d['en_llms_count']} | {d['zh_llms_count']} |",
        f"| `/en/llms-full.txt` | {d['en_llms_full_count']} | — |",
        f"| Rendered indexable hubs | {s['en_indexable_count']} | {s['zh_indexable_count']} |",
        f"| Rendered `noindex` hubs | {s['en_noindex_count']} | {s['zh_noindex_count']} |",
        "",
        f"- **Hub topics omitted from `/sitemap-topics.xml` ({len(d['hub_not_in_sitemap'])})**: "
        + (", ".join(f"`{x}`" for x in d["hub_not_in_sitemap"]) if d["hub_not_in_sitemap"] else "none"),
        f"- **EN indexable min items**: `{s['en_min_indexed_items']}` | **EN noindex max items**: `{s['en_max_noindex_items']}`",
        f"- **EN median newest-item age**: `{s['en_median_age_hours']}h`",
        f"- **JSON-LD (`CollectionPage` / `BreadcrumbList` / `ItemList`)**: `{s['en_topics_with_jsonld']}/{s['topics_audited']}` / `{s['en_topics_with_breadcrumb']}/{s['topics_audited']}` / `{s['en_topics_with_itemlist']}/{s['topics_audited']}`",
        "",
        "## Findings",
        "",
    ]
    if not report["findings"]:
        lines.append("_No findings._")
    else:
        lines.append("| Severity | Layer | Code | Scope | Message |")
        lines.append("|---|---|---|---|---|")
        for f in report["findings"]:
            scope_parts = []
            if f.get("locale"):
                scope_parts.append(f["locale"])
            if f.get("slug"):
                scope_parts.append(f["slug"])
            scope = ":".join(scope_parts) or "global"
            msg = f["message"].replace("|", "\\|")
            lines.append(f"| {f['severity']} | {f['layer']} | `{f['code']}` | `{scope}` | {msg} |")

    lines.extend(["", "## Per-Topic Matrix", "", "| Slug | Sitemap | LLMs | EN robots | ZH robots | EN items | ZH items | Shared | EN age (h) | EN rel |", "|---|---|---|---|---|---:|---:|---:|---:|---:|"])
    for r in report["topics"]:
        en_r = r["en"]
        zh_r = r["zh"]
        par = r.get("parity", {})
        en_rob = "noindex" if en_r.get("is_noindex") else ("index" if en_r.get("status") == 200 else str(en_r.get("status")))
        zh_rob = "noindex" if zh_r.get("is_noindex") else ("index" if zh_r.get("status") == 200 else str(zh_r.get("status")))
        age = f"{en_r['age_hours']:.1f}" if en_r.get("age_hours") is not None else "—"
        lines.append(
            f"| `{r['slug']}` | {'Y' if r['in_en_sitemap'] else 'N'} | {'Y' if r['in_en_llms'] else 'N'} | "
            f"{en_rob} | {zh_rob} | {en_r.get('item_count', '—')} | {zh_r.get('item_count', '—')} | "
            f"{par.get('shared_items', '—')} | {age} | {len(en_r.get('related_topics', []))} |"
        )

    hi = report["overlap"]["high_jaccard_pairs"]
    sub = report["overlap"]["subset_pairs"]
    top_p = report["overlap"].get("top_pairs", [])
    if hi or sub or top_p:
        lines.extend(["", "## Cross-Topic Overlap", ""])
        for p in hi[:15]:
            lines.append(f"- **High Jaccard**: `{p['a']}` ({p['a_items']}) ↔ `{p['b']}` ({p['b_items']}): `{p['shared']}` shared, Jaccard `{p['jaccard']:.3f}`, containment `{p['containment']:.3f}`")
        for p in sub[:15]:
            lines.append(f"- **Subset containment**: `{p['subset']}` ({p['a_items']}) ⊆ `{p['superset']}` ({p['b_items']}): `{p['shared']}` shared, containment `{p['containment']:.3f}`")
        if top_p:
            lines.extend(["", "| Topic A | Topic B | Shared | A Items | B Items | Jaccard | Containment |", "|---|---|---:|---:|---:|---:|---:|"])
            for p in top_p[:10]:
                lines.append(f"| `{p['a']}` | `{p['b']}` | {p['shared']} | {p['a_items']} | {p['b_items']} | {p['jaccard']:.3f} | {p['containment']:.3f} |")

    templates = report["graph_en"].get("reused_templates", [])
    if templates:
        lines.extend(["", "## Hardcoded Related-Topic Templates (EN)", ""])
        for t in templates:
            lines.append(f"- **{t['source_count']} hubs** link verbatim to {', '.join(f'`{x}`' for x in t['targets'])}: {', '.join(f'`{x}`' for x in t['sources'][:12])}{' …' if len(t['sources']) > 12 else ''}")

    if report["search_checks"]:
        lines.extend(["", "## API Search Recall Sample", "", "| Slug | Query | Noindex | API Status | API Count | Hub Count | Overlap |", "|---|---|---|---:|---:|---:|---:|"])
        for c in report["search_checks"]:
            lines.append(f"| `{c['slug']}` | `{c['query']}` | {'Y' if c['is_noindex'] else 'N'} | {c['api_status']} | {c['api_count']} | {c['hub_count']} | {c['overlap']} |")

    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Built-in offline unit test suite (--self-test)
# ---------------------------------------------------------------------------

def _make_html(
    *,
    locale: str,
    slug: str,
    title: str,
    h1_badge: str,
    h1_text: str,
    desc: str,
    robots: str = "",
    canonical: Optional[str] = None,
    hreflangs: Optional[List[Tuple[str, str]]] = None,
    items: Sequence[str] = (),
    stories: Sequence[str] = (),
    related: Sequence[str] = (),
    dts: Sequence[str] = (),
    jsonld: Optional[Any] = None,
    base: str = "https://example.test",
) -> str:
    prefix = "/en/topics/" if locale == "en" else "/topics/"
    iprefix = "/en/items/" if locale == "en" else "/items/"
    sprefix = "/en/story/" if locale == "en" else "/story/"
    html_lang = "en" if locale == "en" else "zh-CN"
    canon = canonical if canonical is not None else f"{base}{prefix}{slug}"
    meta_r = f'<meta name="robots" content="{robots}">' if robots else ""
    hl_html = "".join(f'<link rel="alternate" hreflang="{hl}" href="{hf}">' for hl, hf in (hreflangs or []))
    ld_html = f'<script type="application/ld+json">{json.dumps(jsonld, ensure_ascii=False)}</script>' if jsonld is not None else ""
    items_html = "".join(f'<a href="{iprefix}{i}">item {i}</a>' for i in items)
    stories_html = "".join(f'<a href="{sprefix}{s}">story {s}</a>' for s in stories)
    rel_html = "".join(f'<a href="{prefix}{r}">{r}</a>' for r in related)
    dt_html = "".join(f'<time dateTime="{d}">{d}</time>' for d in dts)
    return (
        f'<!doctype html><html lang="{html_lang}"><head>'
        f'<title>{title}</title>{meta_r}'
        f'<meta name="description" content="{desc}">'
        f'<link rel="canonical" href="{canon}">{hl_html}{ld_html}'
        f'</head><body><main>'
        f'<h1><span aria-hidden="true">{h1_badge}</span><span>{h1_text}</span></h1>'
        f'{dt_html}{items_html}{stories_html}{rel_html}'
        f'</main></body></html>'
    )


def _make_sitemap(pairs: Sequence[str], base: str = "https://example.test") -> str:
    urls = []
    for slug in pairs:
        en = f"{base}/en/topics/{slug}"
        zh = f"{base}/topics/{slug}"
        for loc in (en, zh):
            urls.append(
                f"<url><loc>{loc}</loc><lastmod>2026-12-25T00:00:00Z</lastmod>"
                f'<xhtml:link rel="alternate" hreflang="en" href="{en}"/>'
                f'<xhtml:link rel="alternate" hreflang="zh-CN" href="{zh}"/>'
                f"</url>"
            )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" '
        'xmlns:xhtml="http://www.w3.org/1999/xhtml">'
        + "".join(urls)
        + "</urlset>"
    )


class _DictClient(BaseClient):
    def __init__(self, base_url: str, routes: Dict[str, Tuple[int, str, Dict[str, str]]]) -> None:
        super().__init__(base_url)
        self.routes = routes

    def get(self, path_or_url: str) -> FetchResult:
        self.requests_made += 1
        rel = path_or_url[len(self.base_url):] if path_or_url.startswith(self.base_url) else path_or_url
        if rel in self.routes:
            st, body, hdrs = self.routes[rel]
            self.bytes_received += len(body.encode("utf-8"))
            return FetchResult(self.base_url + rel, st, hdrs, body)
        return FetchResult(self.base_url + rel, 404, {}, "", error="Not found")


class TestTopicTaxonomyAudit(unittest.TestCase):
    BASE = "https://example.test"
    NOW = dt.datetime(2026, 12, 25, 8, 0, 0, tzinfo=dt.timezone.utc)

    def _base_routes(self) -> Dict[str, Tuple[int, str, Dict[str, str]]]:
        en_idx = '<main><a href="/en/topics/fed">Federal Reserve</a><a href="/en/topics/banks">Banks</a></main>'
        zh_idx = '<main><a href="/topics/fed">美联储</a><a href="/topics/banks">银行</a></main>'
        sm = _make_sitemap(["fed", "banks"], self.BASE)
        en_llms = "- [Fed](https://example.test/en/topics/fed)\n- [Banks](https://example.test/en/topics/banks)\n"
        zh_llms = "- [美联储](https://example.test/topics/fed)\n- [银行](https://example.test/topics/banks)\n"
        en_llms_full = "No topic hubs linked here."
        routes: Dict[str, Tuple[int, str, Dict[str, str]]] = {
            "/en/topics": (200, en_idx, {}),
            "/topics": (200, zh_idx, {}),
            "/sitemap-topics.xml": (200, sm, {}),
            "/en/llms.txt": (200, en_llms, {}),
            "/llms.txt": (200, zh_llms, {}),
            "/en/llms-full.txt": (200, en_llms_full, {}),
        }
        for slug, title_en, desc_en, title_zh, desc_zh, items, rel in (
            ("fed", "Fed Updates", "FOMC rate decisions.", "美联储动态", "美联储利率决议。", [f"i{k}" for k in range(6)], ["banks"]),
            ("banks", "Banks Updates", "Bank earnings.", "银行动态", "银行业绩。", [f"b{k}" for k in range(6)], ["fed"]),
        ):
            routes[f"/en/topics/{slug}"] = (
                200,
                _make_html(
                    locale="en", slug=slug, title=title_en, h1_badge=slug[0].upper(), h1_text=title_en,
                    desc=desc_en,
                    hreflangs=[("en", f"{self.BASE}/en/topics/{slug}"), ("zh-CN", f"{self.BASE}/topics/{slug}")],
                    items=items, related=rel, dts=["2026-12-25T05:00:00Z"],
                    jsonld=[{
                        "@context": "https://schema.org", "@type": "CollectionPage",
                        "@id": f"{self.BASE}/en/topics/{slug}#collection",
                        "url": f"{self.BASE}/en/topics/{slug}",
                        "name": title_en, "description": desc_en, "inLanguage": "en-US",
                    }],
                    base=self.BASE,
                ),
                {},
            )
            routes[f"/topics/{slug}"] = (
                200,
                _make_html(
                    locale="zh", slug=slug, title=title_zh, h1_badge=title_zh[0], h1_text=title_zh,
                    desc=desc_zh,
                    hreflangs=[("en", f"{self.BASE}/en/topics/{slug}"), ("zh-CN", f"{self.BASE}/topics/{slug}")],
                    items=items, related=rel, dts=["2026-12-25T05:00:00Z"],
                    jsonld={
                        "@graph": [{
                            "@type": "CollectionPage",
                            "@id": f"{self.BASE}/topics/{slug}#collection",
                            "url": f"{self.BASE}/topics/{slug}",
                            "name": title_zh, "description": desc_zh, "inLanguage": "zh-CN",
                        }]
                    },
                    base=self.BASE,
                ),
                {},
            )
        return routes

    def test_clean_baseline_and_aria_hidden_stripping(self) -> None:
        report = run_audit(_DictClient(self.BASE, self._base_routes()), now=self.NOW)
        self.assertEqual(report["summary"]["findings_count"]["ERROR"], 0)
        self.assertEqual(report["summary"]["findings_count"]["WARN"], 0)
        fed_h1 = [r for r in report["topics"] if r["slug"] == "fed"][0]["en"]["h1"]
        self.assertEqual(fed_h1, "Fed Updates")  # 'F' aria-hidden badge stripped!
        self.assertEqual(report["summary"]["en_topics_with_jsonld"], 2)

    def test_noindex_in_sitemap_is_error(self) -> None:
        routes = self._base_routes()
        routes["/en/topics/banks"] = (
            200,
            _make_html(
                locale="en", slug="banks", title="Banks", h1_badge="B", h1_text="Banks",
                desc="Bank news.", robots="noindex, follow",
                items=["b1", "b2"], dts=["2026-12-25T01:00:00Z"],
                jsonld=[{"@type": "CollectionPage", "url": f"{self.BASE}/en/topics/banks", "inLanguage": "en-US"}],
                base=self.BASE,
            ),
            {},
        )
        report = run_audit(_DictClient(self.BASE, routes), now=self.NOW)
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("NOINDEX_TOPIC_IN_SITEMAP", codes)
        self.assertIn("NOINDEX_TOPIC_IN_LLMS", codes)
        self.assertIn("LOCALE_NOINDEX_ASYMMETRY", codes)

    def test_indexable_missing_from_sitemap_and_llms(self) -> None:
        routes = self._base_routes()
        routes["/sitemap-topics.xml"] = (200, _make_sitemap(["fed"], self.BASE), {})
        routes["/en/llms.txt"] = (200, "- [Fed](https://example.test/en/topics/fed)\n", {})
        routes["/llms.txt"] = (200, "- [美联储](https://example.test/topics/fed)\n", {})
        report = run_audit(_DictClient(self.BASE, routes), now=self.NOW)
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("INDEXABLE_TOPIC_MISSING_FROM_SITEMAP", codes)
        self.assertIn("INDEXABLE_TOPIC_MISSING_FROM_LLMS", codes)

    def test_en_cjk_leak_and_jsonld_leak(self) -> None:
        routes = self._base_routes()
        routes["/en/topics/fed"] = (
            200,
            _make_html(
                locale="en", slug="fed", title="Fed 美联储 Updates", h1_badge="F", h1_text="Fed Updates",
                desc="Rate news.",
                hreflangs=[("en", f"{self.BASE}/en/topics/fed"), ("zh-CN", f"{self.BASE}/topics/fed")],
                items=["i1", "i2", "i3", "i4", "i5"], dts=["2026-12-25T02:00:00Z"],
                jsonld=[{"@type": "CollectionPage", "url": f"{self.BASE}/en/topics/fed", "name": "美联储", "inLanguage": "en-US"}],
                base=self.BASE,
            ),
            {},
        )
        report = run_audit(_DictClient(self.BASE, routes), now=self.NOW)
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("TOPIC_EN_CJK_LEAK", codes)
        self.assertIn("JSONLD_EN_CJK_LEAK", codes)

    def test_high_jaccard_overlap_and_subset_containment(self) -> None:
        routes = self._base_routes()
        shared = ["x1", "x2", "x3", "x4", "x5"]
        routes["/en/topics/fed"] = (
            200,
            _make_html(
                locale="en", slug="fed", title="Fed", h1_badge="F", h1_text="Fed", desc="Fed news.",
                hreflangs=[("en", f"{self.BASE}/en/topics/fed"), ("zh-CN", f"{self.BASE}/topics/fed")],
                items=shared + ["x6"], dts=["2026-12-25T05:00:00Z"],
                jsonld=[{"@type": "CollectionPage", "url": f"{self.BASE}/en/topics/fed", "inLanguage": "en-US"}],
                base=self.BASE,
            ),
            {},
        )
        routes["/en/topics/banks"] = (
            200,
            _make_html(
                locale="en", slug="banks", title="Banks", h1_badge="B", h1_text="Banks", desc="Banks news.",
                hreflangs=[("en", f"{self.BASE}/en/topics/banks"), ("zh-CN", f"{self.BASE}/topics/banks")],
                items=shared, dts=["2026-12-25T05:00:00Z"],
                jsonld=[{"@type": "CollectionPage", "url": f"{self.BASE}/en/topics/banks", "inLanguage": "en-US"}],
                base=self.BASE,
            ),
            {},
        )
        report = run_audit(_DictClient(self.BASE, routes), now=self.NOW, jaccard_warn=0.5)
        self.assertEqual(report["summary"]["high_overlap_pair_count"], 1)
        self.assertAlmostEqual(report["overlap"]["high_jaccard_pairs"][0]["jaccard"], 5 / 6, places=4)

    def test_stale_empty_and_locale_item_drift(self) -> None:
        routes = self._base_routes()
        routes["/en/topics/fed"] = (
            200,
            _make_html(
                locale="en", slug="fed", title="Fed", h1_badge="F", h1_text="Fed", desc="Fed.",
                hreflangs=[("en", f"{self.BASE}/en/topics/fed"), ("zh-CN", f"{self.BASE}/topics/fed")],
                items=["i1"], dts=["2026-11-01T00:00:00Z"],
                jsonld=[{"@type": "CollectionPage", "url": f"{self.BASE}/en/topics/fed", "inLanguage": "en-US"}],
                base=self.BASE,
            ),
            {},
        )
        routes["/en/topics/banks"] = (
            200,
            _make_html(
                locale="en", slug="banks", title="Banks", h1_badge="B", h1_text="Banks", desc="Banks.",
                hreflangs=[("en", f"{self.BASE}/en/topics/banks"), ("zh-CN", f"{self.BASE}/topics/banks")],
                items=[], dts=[],
                jsonld=[{"@type": "CollectionPage", "url": f"{self.BASE}/en/topics/banks", "inLanguage": "en-US"}],
                base=self.BASE,
            ),
            {},
        )
        report = run_audit(_DictClient(self.BASE, routes), now=self.NOW, stale_days=14)
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("TOPIC_STALE", codes)
        self.assertIn("TOPIC_EMPTY", codes)
        self.assertIn("TOPIC_THIN", codes)
        self.assertIn("TOPIC_LOCALE_ITEM_COUNT_DRIFT", codes)

    def test_sitemap_hreflang_and_llms_drift(self) -> None:
        routes = self._base_routes()
        routes["/sitemap-topics.xml"] = (
            200,
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">'
            f'<url><loc>{self.BASE}/en/topics/fed</loc>'
            f'<xhtml:link rel="alternate" hreflang="en" href="{self.BASE}/en/topics/fed"/>'
            f'<xhtml:link rel="alternate" hreflang="zh-CN" href="{self.BASE}/topics/wrong"/></url>'
            '</urlset>',
            {},
        )
        routes["/en/llms.txt"] = (200, "- [Ghost](https://example.test/en/topics/ghost)\n", {})
        report = run_audit(_DictClient(self.BASE, routes), now=self.NOW)
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("SITEMAP_HREFLANG_INVALID", codes)
        self.assertIn("EN_LLMS_SITEMAP_DRIFT", codes)

    def test_jsonld_itemlist_count_and_duplicate_description(self) -> None:
        routes = self._base_routes()
        dup_desc = "Shared description text."
        for slug in ("fed", "banks"):
            routes[f"/en/topics/{slug}"] = (
                200,
                _make_html(
                    locale="en", slug=slug, title=slug.title(), h1_badge=slug[0].upper(), h1_text=slug.title(),
                    desc=dup_desc,
                    hreflangs=[("en", f"{self.BASE}/en/topics/{slug}"), ("zh-CN", f"{self.BASE}/topics/{slug}")],
                    items=["i1", "i2", "i3", "i4", "i5"], dts=["2026-12-25T05:00:00Z"],
                    jsonld=[{
                        "@type": "CollectionPage", "url": f"{self.BASE}/en/topics/{slug}",
                        "inLanguage": "en-US",
                        "mainEntity": {"@type": "ItemList", "numberOfItems": 99},
                    }],
                    base=self.BASE,
                ),
                {},
            )
        report = run_audit(_DictClient(self.BASE, routes), now=self.NOW)
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("JSONLD_ITEMLIST_COUNT_MISMATCH", codes)
        self.assertIn("TOPIC_DUPLICATE_DESCRIPTION", codes)

    def test_graph_isolation_and_asymmetry(self) -> None:
        routes = self._base_routes()
        routes["/en/topics/banks"] = (
            200,
            _make_html(
                locale="en", slug="banks", title="Banks", h1_badge="B", h1_text="Banks", desc="Banks.",
                hreflangs=[("en", f"{self.BASE}/en/topics/banks"), ("zh-CN", f"{self.BASE}/topics/banks")],
                items=["b1", "b2", "b3", "b4", "b5"], related=[], dts=["2026-12-25T05:00:00Z"],
                jsonld=[{"@type": "CollectionPage", "url": f"{self.BASE}/en/topics/banks", "inLanguage": "en-US"}],
                base=self.BASE,
            ),
            {},
        )
        report = run_audit(_DictClient(self.BASE, routes), now=self.NOW)
        self.assertEqual(report["graph_en"]["isolated_slugs"], ["fed"])
        self.assertEqual(len(report["graph_en"]["asymmetric_edges"]), 1)

    def test_search_sample_integration_and_markdown(self) -> None:
        routes = self._base_routes()
        # Index card contains noisy preview text; tool must derive clean query from page H1.
        routes["/en/topics"] = (
            200,
            '<main><a href="/en/topics/fed">Fed Noisy headline preview</a><a href="/en/topics/banks">Banks Other preview</a></main>',
            {},
        )
        routes["/api/v1/items?lang=en&q=Fed&window=7d&limit=20"] = (
            200,
            json.dumps({"items": [{"id": "i0"}, {"id": "i1"}, {"id": "extra"}]}),
            {},
        )
        routes["/api/v1/items?lang=en&q=Banks&window=7d&limit=20"] = (
            200,
            json.dumps({"items": [{"id": "b0"}]}),
            {},
        )
        report = run_audit(_DictClient(self.BASE, routes), now=self.NOW, search_sample=2)
        self.assertEqual(len(report["search_checks"]), 2)
        by_slug = {c["slug"]: c for c in report["search_checks"]}
        self.assertEqual(by_slug["fed"]["query"], "Fed")
        self.assertEqual(by_slug["fed"]["overlap"], 2)
        self.assertEqual(by_slug["banks"]["query"], "Banks")
        self.assertEqual(by_slug["banks"]["overlap"], 1)
        md = render_markdown(report)
        self.assertIn("# FinHot Topic Taxonomy Audit", md)
        self.assertIn("## API Search Recall Sample", md)

    def test_related_topic_template_reuse(self) -> None:
        routes = self._base_routes()
        en_idx = '<main>' + ''.join(f'<a href="/en/topics/{s}">{s}</a>' for s in ('t1', 't2', 't3', 'hub')) + '</main>'
        zh_idx = '<main>' + ''.join(f'<a href="/topics/{s}">{s}</a>' for s in ('t1', 't2', 't3', 'hub')) + '</main>'
        routes["/en/topics"] = (200, en_idx, {})
        routes["/topics"] = (200, zh_idx, {})
        routes["/sitemap-topics.xml"] = (200, _make_sitemap(['t1', 't2', 't3', 'hub'], self.BASE), {})
        for s in ('t1', 't2', 't3', 'hub'):
            rel = ['hub'] if s != 'hub' else []
            routes[f"/en/topics/{s}"] = (
                200,
                _make_html(
                    locale="en", slug=s, title=s, h1_badge=s[0], h1_text=s, desc=f"{s} desc",
                    hreflangs=[("en", f"{self.BASE}/en/topics/{s}"), ("zh-CN", f"{self.BASE}/topics/{s}")],
                    items=[f"{s}-1", "shared-a"], related=rel, dts=["2026-12-25T05:00:00Z"],
                    jsonld=[{"@type": "CollectionPage", "url": f"{self.BASE}/en/topics/{s}", "inLanguage": "en-US"}],
                    base=self.BASE,
                ),
                {},
            )
            routes[f"/topics/{s}"] = (
                200,
                _make_html(
                    locale="zh", slug=s, title=s, h1_badge=s[0], h1_text=s, desc=f"{s} 描述",
                    hreflangs=[("en", f"{self.BASE}/en/topics/{s}"), ("zh-CN", f"{self.BASE}/topics/{s}")],
                    items=[f"{s}-1", "shared-a"], related=rel, dts=["2026-12-25T05:00:00Z"],
                    jsonld=[{"@type": "CollectionPage", "url": f"{self.BASE}/topics/{s}", "inLanguage": "zh-CN"}],
                    base=self.BASE,
                ),
                {},
            )
        report = run_audit(_DictClient(self.BASE, routes), now=self.NOW)
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("RELATED_TOPIC_TEMPLATE_REUSE", codes)
        self.assertEqual(report["graph_en"]["reused_templates"][0]["source_count"], 3)
        self.assertTrue(report["overlap"]["top_pairs"])

    def test_offline_dir_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "manifest.json"), "w", encoding="utf-8") as fh:
                json.dump({"/en/topics": "en_topics.html"}, fh)
            with open(os.path.join(tmp, "en_topics.html"), "w", encoding="utf-8") as fh:
                fh.write('<a href="/en/topics/fed">Fed</a>')
            c = OfflineClient(self.BASE, tmp)
            r = c.get("/en/topics")
            self.assertEqual(r.status, 200)
            self.assertIn("fed", r.body)
            self.assertEqual(c.get("/missing").status, 404)


def run_self_test() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestTopicTaxonomyAudit)
    runner = unittest.TextTestRunner(verbosity=2)
    res = runner.run(suite)
    return 0 if res.wasSuccessful() else 1


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Zero-dependency auditor for FinHot's bilingual topic taxonomy, indexability, JSON-LD, freshness, and overlap."
    )
    p.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"Target base URL (default: {DEFAULT_BASE_URL})")
    p.add_argument("--offline-dir", help="Read fixture snapshots from a local directory instead of live HTTP")
    p.add_argument("--max-topics", type=int, default=0, help="Cap number of topic slugs audited (0 = all)")
    p.add_argument("--delay", type=float, default=0.12, help="Polite delay in seconds between live GETs")
    p.add_argument("--timeout", type=int, default=20, help="Per-request HTTP timeout in seconds")
    p.add_argument("--stale-days", type=int, default=14, help="Warn when a topic's newest item exceeds N days")
    p.add_argument("--thin-threshold", type=int, default=5, help="Flag INFO when rendered item count < N")
    p.add_argument("--jaccard-warn", type=float, default=0.50, help="Warn when topic-pair Jaccard similarity >= value")
    p.add_argument("--contain-warn", type=float, default=0.85, help="Flag INFO when smaller topic containment >= value")
    p.add_argument("--search-sample", type=int, default=0, help="Sample N EN topics against /api/v1/items?q=... recall")
    p.add_argument("--json", action="store_true", help="Print JSON report to stdout")
    p.add_argument("--out", help="Atomically write JSON report to path")
    p.add_argument("--markdown-out", help="Atomically write Markdown report to path")
    p.add_argument("--strict", action="store_true", help="Exit 1 on WARN as well as ERROR")
    p.add_argument("--no-fail", action="store_true", help="Always exit 0 even if ERROR/WARN findings exist")
    p.add_argument("--self-test", action="store_true", help="Run built-in offline unittest suite and exit")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.self_test:
        return run_self_test()

    if args.offline_dir:
        client: BaseClient = OfflineClient(args.base_url, args.offline_dir)
    else:
        client = LiveClient(args.base_url, timeout=args.timeout, delay=args.delay)

    report = run_audit(
        client,
        max_topics=args.max_topics,
        stale_days=args.stale_days,
        thin_threshold=args.thin_threshold,
        jaccard_warn=args.jaccard_warn,
        contain_warn=args.contain_warn,
        search_sample=args.search_sample,
    )
    json_text = json.dumps(report, indent=2, ensure_ascii=False)
    md_text = render_markdown(report)

    if args.out:
        atomic_write(args.out, json_text + "\n")
    if args.markdown_out:
        atomic_write(args.markdown_out, md_text)

    if args.json:
        print(json_text)
    else:
        print(md_text)

    if args.no_fail:
        return 0
    fc = report["summary"]["findings_count"]
    if fc["ERROR"] > 0:
        return 1
    if args.strict and fc["WARN"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

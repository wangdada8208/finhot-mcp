#!/usr/bin/env python3
"""Validate JSON-LD (schema.org) structured data on FinHot bilingual pages.

Zero dependencies (Python 3.8+ standard library only). This read-only auditor
extracts every <script type="application/ld+json"> block from HTML pages and
checks:
  1. Strict JSON parsing, @context (schema.org), @type normalization (including
     multi-type arrays like ["SoftwareApplication", "WebAPI"]), and @graph
     flattening.
  2. @id graph hygiene: duplicate conflicting definitions vs. unresolved
     same-page/fragment refs vs. cross-page entity refs (e.g. /en#website).
  3. Type-specific schema.org rules for Organization, WebSite (SearchAction),
     CollectionPage, ItemList (contiguous 1-based positions, numberOfItems
     parity, duplicate URLs), BreadcrumbList (positions, names, canonical tail),
     NewsArticle (headline length, ISO-8601 dates, dateModified >= datePublished,
     author/publisher/image/mainEntityOfPage), Dataset (DataDownload
     distributions, description length, license warning), FAQPage, and
     SoftwareApplication / WebAPI.
  4. Bilingual consistency: html lang vs. node inLanguage alignment, Han leakage
     inside English-declared content fields (exempting Organization
     alternateName), and optional --compare-pair top-level @type parity diff
     against the paired hreflang counterpart.
  5. Optional --check-images HEAD-then-GET reachability check for schema image
     URLs (ImageObject.url and NewsArticle.image) with per-run caching.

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
DEFAULT_SAMPLE = 5
MAX_ALLOWED_SAMPLE = 25
MAX_BODY_BYTES = 4 * 1024 * 1024
UA = "finhot-mcp-jsonld-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

DEFAULT_PATHS = (
    "/en",
    "/en/hot",
    "/en/daily",
    "/en/weekly",
    "/en/monthly",
    "/en/topics",
    "/en/topics/fed",
    "/en/agent",
    "/en/about",
)

HAN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff]+")
ISO_DATE_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})"
    r"(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?(Z|[+-]\d{2}:\d{2})?)?$"
)
SITEMAP_NS = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}

EN_CONTENT_FIELDS = (
    "name",
    "headline",
    "description",
    "text",
    "articleSection",
    "keywords",
)
NESTED_NODE_FIELDS = (
    "mainEntity",
    "mainEntityOfPage",
    "publisher",
    "author",
    "creator",
    "logo",
    "image",
    "potentialAction",
    "target",
    "distribution",
    "offers",
    "acceptedAnswer",
)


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


def normalize_url(url: str) -> str:
    parsed = urllib.parse.urlsplit((url or "").strip())
    path = parsed.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    return urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), path, parsed.query, ""))


def is_absolute_http_url(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    s = value.strip()
    if not s or any(ch.isspace() for ch in s):
        return False
    parsed = urllib.parse.urlsplit(s)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc) and not parsed.username and not parsed.password


def primary_lang(tag: Optional[str]) -> Optional[str]:
    if not tag or not isinstance(tag, str):
        return None
    cleaned = tag.strip().lower()
    if not cleaned:
        return None
    return cleaned.split("-", 1)[0]


def normalize_types(node: Dict[str, Any]) -> List[str]:
    raw = node.get("@type")
    if isinstance(raw, str) and raw.strip():
        return [raw.strip()]
    if isinstance(raw, list):
        return [t.strip() for t in raw if isinstance(t, str) and t.strip()]
    return []


def is_id_ref_only(node: Dict[str, Any]) -> bool:
    keys = set(node.keys())
    return "@id" in keys and keys.issubset({"@id", "@context"})


def parse_iso_datetime(value: Any) -> Optional[dt.datetime]:
    if not isinstance(value, str):
        return None
    s = value.strip()
    m = ISO_DATE_RE.match(s)
    if not m:
        return None
    year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
    hour = int(m.group(4)) if m.group(4) is not None else 0
    minute = int(m.group(5)) if m.group(5) is not None else 0
    second = int(m.group(6)) if m.group(6) is not None else 0
    frac = m.group(7)
    micro = int((frac + "000000")[:6]) if frac else 0
    tz_raw = m.group(8)
    tzinfo: dt.tzinfo = dt.timezone.utc
    if tz_raw and tz_raw != "Z":
        sign = 1 if tz_raw[0] == "+" else -1
        th, tm = int(tz_raw[1:3]), int(tz_raw[4:6])
        if th > 23 or tm > 59:
            return None
        tzinfo = dt.timezone(dt.timedelta(hours=sign * th, minutes=sign * tm))
    try:
        return dt.datetime(year, month, day, hour, minute, second, micro, tzinfo=tzinfo)
    except ValueError:
        return None


def count_han(text: str) -> int:
    return sum(len(m.group(0)) for m in HAN_RE.finditer(text or ""))


def iter_str_values(val: Any) -> List[str]:
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        out: List[str] = []
        for entry in val:
            if isinstance(entry, str):
                out.append(entry)
        return out
    return []


def extract_han_snippets(text: str, limit: int = 2, radius: int = 20) -> List[str]:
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


def check_schema_context(ctx: Any) -> Tuple[bool, Optional[str]]:
    """Return (is_valid, warning_or_none) for a top-level @context value."""
    candidates: List[str] = []
    if isinstance(ctx, str):
        candidates.append(ctx.strip())
    elif isinstance(ctx, list):
        for item in ctx:
            if isinstance(item, str):
                candidates.append(item.strip())
            elif isinstance(item, dict) and isinstance(item.get("@vocab"), str):
                candidates.append(item["@vocab"].strip())
    elif isinstance(ctx, dict) and isinstance(ctx.get("@vocab"), str):
        candidates.append(ctx["@vocab"].strip())
    if not candidates:
        return False, None
    for c in candidates:
        parsed = urllib.parse.urlsplit(c)
        if parsed.netloc.lower() in ("schema.org", "www.schema.org"):
            if parsed.scheme.lower() == "http":
                return True, "uses http://schema.org instead of https://schema.org"
            if parsed.scheme.lower() == "https":
                return True, None
    return False, None


class JSONLDHTMLParser(html.parser.HTMLParser):
    """Extract html lang, canonical, hreflang alternates, and JSON-LD script blocks."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.html_lang: Optional[str] = None
        self.canonicals: List[str] = []
        self.hreflangs: List[Tuple[str, str]] = []
        self.jsonld_blocks: List[str] = []
        self._in_jsonld = False
        self._buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        attr_map: Dict[str, str] = {}
        for k, v in attrs:
            if k:
                attr_map[k.lower()] = (v or "").strip()

        if tag_l == "html" and "lang" in attr_map:
            self.html_lang = attr_map["lang"]
        elif tag_l == "link":
            rels = {r.lower() for r in attr_map.get("rel", "").split() if r}
            href = attr_map.get("href", "")
            if "canonical" in rels and href:
                self.canonicals.append(href)
            if "alternate" in rels and "hreflang" in attr_map and href:
                ltype = attr_map.get("type", "").lower()
                if "rss" not in ltype and "atom" not in ltype:
                    self.hreflangs.append((attr_map["hreflang"], href))
        elif tag_l == "script":
            stype = attr_map.get("type", "").lower().split(";", 1)[0].strip()
            if stype == "application/ld+json":
                self._in_jsonld = True
                self._buf = []

    def handle_data(self, data: str) -> None:
        if self._in_jsonld:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_jsonld:
            self.jsonld_blocks.append("".join(self._buf).strip())
            self._in_jsonld = False
            self._buf = []


def parse_html(raw: bytes) -> Dict[str, Any]:
    text = raw.decode("utf-8", errors="replace")
    parser = JSONLDHTMLParser()
    parser.feed(text)
    parser.close()
    hreflang_map: Dict[str, str] = {}
    for code, href in parser.hreflangs:
        if code and href and code not in hreflang_map:
            hreflang_map[code] = href
    return {
        "htmlLang": parser.html_lang,
        "canonical": parser.canonicals[0] if parser.canonicals else None,
        "hreflang": hreflang_map,
        "jsonldBlocks": parser.jsonld_blocks,
    }


def collect_graph_info(
    node: Any,
    defined_ids: Dict[str, Tuple[str, ...]],
    ref_ids: List[str],
    all_nodes: List[Dict[str, Any]],
    image_urls: List[str],
    errors: List[str],
    in_root: bool = False,
) -> None:
    """Recursively index @id definitions, pure @id references, typed nodes, and image URLs."""
    if isinstance(node, list):
        for item in node:
            collect_graph_info(item, defined_ids, ref_ids, all_nodes, image_urls, errors, in_root=in_root)
        return
    if not isinstance(node, dict):
        return

    if "@graph" in node and isinstance(node["@graph"], list):
        collect_graph_info(node["@graph"], defined_ids, ref_ids, all_nodes, image_urls, errors, in_root=True)

    node_id = node.get("@id")
    types = normalize_types(node)
    if isinstance(node_id, str) and node_id.strip():
        nid = node_id.strip()
        if is_id_ref_only(node):
            ref_ids.append(nid)
            return
        sig = tuple(sorted(types))
        if nid in defined_ids and sig and defined_ids[nid] and defined_ids[nid] != sig:
            errors.append(
                f"conflicting duplicate @id {nid!r}: types {list(defined_ids[nid])} vs {list(sig)}"
            )
        elif sig:
            defined_ids[nid] = sig
        elif nid not in defined_ids:
            defined_ids[nid] = ()

    if types:
        all_nodes.append(node)

    if "ImageObject" in types and isinstance(node.get("url"), str):
        image_urls.append(node["url"].strip())
    if "image" in node:
        img_val = node["image"]
        if isinstance(img_val, str) and img_val.strip():
            image_urls.append(img_val.strip())
        elif isinstance(img_val, list):
            for entry in img_val:
                if isinstance(entry, str) and entry.strip():
                    image_urls.append(entry.strip())

    for key, val in node.items():
        if key == "@graph":
            continue
        if isinstance(val, (dict, list)):
            collect_graph_info(val, defined_ids, ref_ids, all_nodes, image_urls, errors, in_root=False)


def _check_required_abs_url(
    node: Dict[str, Any],
    field: str,
    label: str,
    errors: List[str],
    warnings: List[str],
    required: bool = True,
) -> None:
    val = node.get(field)
    if val is None or (isinstance(val, str) and not val.strip()):
        if required:
            errors.append(f"{label}: missing required URL field '{field}'")
        return
    if not is_absolute_http_url(val):
        errors.append(f"{label}: field '{field}' must be an absolute http(s) URL (got {val!r})")


def _check_image_object(obj: Any, label: str, errors: List[str], warnings: List[str]) -> None:
    if isinstance(obj, str):
        if not is_absolute_http_url(obj):
            errors.append(f"{label}: image URL must be absolute http(s) (got {obj!r})")
        return
    if not isinstance(obj, dict):
        errors.append(f"{label}: image must be a URL string, ImageObject, or list")
        return
    if is_id_ref_only(obj):
        return
    types = normalize_types(obj)
    if types and "ImageObject" not in types:
        warnings.append(f"{label}: image object has unexpected @type {types}")
    _check_required_abs_url(obj, "url", f"{label}.image", errors, warnings, required=True)
    for dim in ("width", "height"):
        if dim in obj:
            dv = obj[dim]
            if not isinstance(dv, (int, float)) or isinstance(dv, bool) or dv <= 0:
                errors.append(f"{label}.image: '{dim}' must be a positive number (got {dv!r})")


def validate_organization(node: Dict[str, Any], errors: List[str], warnings: List[str]) -> None:
    label = "Organization"
    if not isinstance(node.get("name"), str) or not node["name"].strip():
        errors.append(f"{label}: missing non-empty 'name'")
    _check_required_abs_url(node, "url", label, errors, warnings, required=True)
    logo = node.get("logo")
    if logo is None:
        warnings.append(f"{label}: missing recommended 'logo'")
    else:
        _check_image_object(logo, f"{label}.logo", errors, warnings)


def validate_website(node: Dict[str, Any], errors: List[str], warnings: List[str]) -> None:
    label = "WebSite"
    if not isinstance(node.get("name"), str) or not node["name"].strip():
        errors.append(f"{label}: missing non-empty 'name'")
    _check_required_abs_url(node, "url", label, errors, warnings, required=True)
    pa = node.get("potentialAction")
    if pa is not None:
        actions = pa if isinstance(pa, list) else [pa]
        for action in actions:
            if not isinstance(action, dict):
                continue
            atypes = normalize_types(action)
            if "SearchAction" not in atypes:
                continue
            target = action.get("target")
            tmpl: Optional[str] = None
            if isinstance(target, str):
                tmpl = target
            elif isinstance(target, dict):
                ut = target.get("urlTemplate")
                if isinstance(ut, str):
                    tmpl = ut
            if not tmpl or "{search_term_string}" not in tmpl:
                errors.append("WebSite.SearchAction: missing 'urlTemplate' with '{search_term_string}'")
            elif not is_absolute_http_url(tmpl.replace("{search_term_string}", "test")):
                errors.append(f"WebSite.SearchAction: invalid urlTemplate {tmpl!r}")
            qi = action.get("query-input")
            if not isinstance(qi, str) or "search_term_string" not in qi:
                warnings.append("WebSite.SearchAction: missing or mismatched 'query-input'")


def validate_item_list(
    node: Dict[str, Any],
    errors: List[str],
    warnings: List[str],
    context_label: str = "ItemList",
) -> None:
    elements = node.get("itemListElement")
    if not isinstance(elements, list):
        errors.append(f"{context_label}: 'itemListElement' must be a list")
        return
    num_items = node.get("numberOfItems")
    if num_items is not None:
        if not isinstance(num_items, int) or isinstance(num_items, bool) or num_items < 0:
            errors.append(f"{context_label}: 'numberOfItems' must be a non-negative integer (got {num_items!r})")
        elif num_items != len(elements):
            errors.append(
                f"{context_label}: numberOfItems ({num_items}) != len(itemListElement) ({len(elements)})"
            )
    positions: List[int] = []
    seen_urls: Set[str] = set()
    missing_url_count = 0
    for idx, el in enumerate(elements):
        el_label = f"{context_label}[{idx}]"
        if not isinstance(el, dict):
            errors.append(f"{el_label}: entry must be an object")
            continue
        etypes = normalize_types(el)
        if etypes and "ListItem" not in etypes:
            errors.append(f"{el_label}: expected @type ListItem, got {etypes}")
        pos = el.get("position")
        if not isinstance(pos, int) or isinstance(pos, bool) or pos < 1:
            errors.append(f"{el_label}: 'position' must be a positive integer (got {pos!r})")
        else:
            positions.append(pos)
        item_url = el.get("url") or (el.get("item") if isinstance(el.get("item"), str) else None)
        if isinstance(el.get("item"), dict):
            item_url = el["item"].get("@id") or el["item"].get("url") or item_url
        if not item_url:
            missing_url_count += 1
        elif not is_absolute_http_url(item_url):
            errors.append(f"{el_label}: URL must be absolute http(s) (got {item_url!r})")
        else:
            norm = normalize_url(item_url)
            if norm in seen_urls:
                errors.append(f"{el_label}: duplicate URL in ItemList ({item_url!r})")
            seen_urls.add(norm)
    if missing_url_count > 0:
        warnings.append(
            f"{context_label}: {missing_url_count}/{len(elements)} ListItem entries missing 'url' or 'item'"
        )
    if positions:
        expected = list(range(1, len(positions) + 1))
        if positions != expected:
            errors.append(f"{context_label}: positions must be contiguous 1..{len(positions)} (got {positions})")


def validate_breadcrumb_list(
    node: Dict[str, Any],
    canonical_url: Optional[str],
    errors: List[str],
    warnings: List[str],
) -> None:
    label = "BreadcrumbList"
    elements = node.get("itemListElement")
    if not isinstance(elements, list) or not elements:
        errors.append(f"{label}: 'itemListElement' must be a non-empty list")
        return
    positions: List[int] = []
    last_item_url: Optional[str] = None
    for idx, el in enumerate(elements):
        el_label = f"{label}[{idx}]"
        if not isinstance(el, dict):
            errors.append(f"{el_label}: entry must be an object")
            continue
        etypes = normalize_types(el)
        if "ListItem" not in etypes:
            errors.append(f"{el_label}: expected @type ListItem, got {etypes}")
        pos = el.get("position")
        if not isinstance(pos, int) or isinstance(pos, bool) or pos < 1:
            errors.append(f"{el_label}: 'position' must be a positive integer (got {pos!r})")
        else:
            positions.append(pos)
        name = el.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"{el_label}: missing non-empty 'name'")
        item = el.get("item")
        item_url: Optional[str] = None
        if isinstance(item, str) and item.strip():
            item_url = item.strip()
        elif isinstance(item, dict):
            candidate = item.get("@id") or item.get("url")
            if isinstance(candidate, str) and candidate.strip():
                item_url = candidate.strip()
        if item_url is None:
            if idx < len(elements) - 1:
                errors.append(f"{el_label}: non-final breadcrumb must include 'item' URL")
        elif not is_absolute_http_url(item_url):
            errors.append(f"{el_label}: 'item' must be an absolute http(s) URL (got {item_url!r})")
        else:
            if idx == len(elements) - 1:
                last_item_url = item_url
    if positions:
        expected = list(range(1, len(positions) + 1))
        if positions != expected:
            errors.append(f"{label}: positions must be contiguous 1..{len(positions)} (got {positions})")
    if last_item_url and canonical_url and is_absolute_http_url(canonical_url):
        if normalize_url(last_item_url) != normalize_url(canonical_url):
            warnings.append(
                f"{label}: final crumb URL ({last_item_url}) differs from canonical ({canonical_url})"
            )


def validate_collection_page(node: Dict[str, Any], errors: List[str], warnings: List[str]) -> None:
    label = "CollectionPage"
    if not isinstance(node.get("name"), str) or not node["name"].strip():
        errors.append(f"{label}: missing non-empty 'name'")
    _check_required_abs_url(node, "url", label, errors, warnings, required=True)
    if "dateModified" in node and parse_iso_datetime(node["dateModified"]) is None:
        errors.append(f"{label}: invalid ISO-8601 'dateModified' ({node['dateModified']!r})")


def validate_news_article(
    node: Dict[str, Any],
    now_utc: dt.datetime,
    errors: List[str],
    warnings: List[str],
) -> None:
    label = "NewsArticle"
    headline = node.get("headline")
    if not isinstance(headline, str) or not headline.strip():
        errors.append(f"{label}: missing non-empty 'headline'")
    elif len(headline.strip()) > 110:
        warnings.append(f"{label}: headline length {len(headline.strip())} > 110 chars (Google guidance)")

    dp_raw = node.get("datePublished")
    dm_raw = node.get("dateModified")
    dp = parse_iso_datetime(dp_raw) if dp_raw is not None else None
    dm = parse_iso_datetime(dm_raw) if dm_raw is not None else None
    if dp_raw is None:
        errors.append(f"{label}: missing required 'datePublished'")
    elif dp is None:
        errors.append(f"{label}: invalid ISO-8601 'datePublished' ({dp_raw!r})")
    elif dp > now_utc + dt.timedelta(hours=24):
        warnings.append(f"{label}: 'datePublished' is >24h in the future ({dp_raw!r})")

    if dm_raw is None:
        warnings.append(f"{label}: missing recommended 'dateModified'")
    elif dm is None:
        errors.append(f"{label}: invalid ISO-8601 'dateModified' ({dm_raw!r})")
    elif dp is not None and dm < dp:
        errors.append(f"{label}: 'dateModified' ({dm_raw}) precedes 'datePublished' ({dp_raw})")

    if not node.get("author"):
        warnings.append(f"{label}: missing recommended 'author'")
    if not node.get("publisher"):
        warnings.append(f"{label}: missing recommended 'publisher'")

    img = node.get("image")
    if img is None:
        warnings.append(f"{label}: missing recommended 'image'")
    elif isinstance(img, list):
        if not img:
            warnings.append(f"{label}: empty 'image' array")
        for item in img:
            _check_image_object(item, label, errors, warnings)
    else:
        _check_image_object(img, label, errors, warnings)

    meop = node.get("mainEntityOfPage")
    if meop is None:
        warnings.append(f"{label}: missing recommended 'mainEntityOfPage'")
    elif isinstance(meop, str):
        if not is_absolute_http_url(meop):
            errors.append(f"{label}: 'mainEntityOfPage' URL must be absolute (got {meop!r})")
    elif isinstance(meop, dict):
        me_url = meop.get("@id") or meop.get("url")
        if not is_absolute_http_url(me_url):
            errors.append(f"{label}: 'mainEntityOfPage' @id/url must be absolute (got {me_url!r})")

    if "isAccessibleForFree" in node and not isinstance(node["isAccessibleForFree"], bool):
        errors.append(
            f"{label}: 'isAccessibleForFree' must be boolean (got {node['isAccessibleForFree']!r})"
        )


def validate_dataset(node: Dict[str, Any], errors: List[str], warnings: List[str]) -> None:
    label = "Dataset"
    if not isinstance(node.get("name"), str) or not node["name"].strip():
        errors.append(f"{label}: missing non-empty 'name'")
    desc = node.get("description")
    if not isinstance(desc, str) or not desc.strip():
        errors.append(f"{label}: missing non-empty 'description'")
    elif len(desc.strip()) < 50:
        warnings.append(f"{label}: description length {len(desc.strip())} < 50 chars (Dataset Search guidance)")
    _check_required_abs_url(node, "url", label, errors, warnings, required=False)
    if not node.get("license"):
        warnings.append(f"{label}: missing recommended 'license' (Google Dataset Search)")
    dist = node.get("distribution")
    if dist is None:
        warnings.append(f"{label}: missing recommended 'distribution'")
    else:
        items = dist if isinstance(dist, list) else [dist]
        for idx, d in enumerate(items):
            if not isinstance(d, dict):
                errors.append(f"{label}.distribution[{idx}]: must be an object")
                continue
            dtypes = normalize_types(d)
            if dtypes and "DataDownload" not in dtypes:
                warnings.append(f"{label}.distribution[{idx}]: expected @type DataDownload, got {dtypes}")
            _check_required_abs_url(
                d, "contentUrl", f"{label}.distribution[{idx}]", errors, warnings, required=True
            )
            if not isinstance(d.get("encodingFormat"), str) or not d["encodingFormat"].strip():
                warnings.append(f"{label}.distribution[{idx}]: missing 'encodingFormat'")


def validate_faq_page(node: Dict[str, Any], errors: List[str], warnings: List[str]) -> None:
    label = "FAQPage"
    entities = node.get("mainEntity")
    if not isinstance(entities, list) or not entities:
        errors.append(f"{label}: 'mainEntity' must be a non-empty list of Question items")
        return
    for idx, q in enumerate(entities):
        ql = f"{label}.mainEntity[{idx}]"
        if not isinstance(q, dict):
            errors.append(f"{ql}: must be an object")
            continue
        if "Question" not in normalize_types(q):
            errors.append(f"{ql}: expected @type Question, got {normalize_types(q)}")
        if not isinstance(q.get("name"), str) or not q["name"].strip():
            errors.append(f"{ql}: missing non-empty Question 'name'")
        ans = q.get("acceptedAnswer")
        if not isinstance(ans, dict):
            errors.append(f"{ql}: missing 'acceptedAnswer' object")
            continue
        if "Answer" not in normalize_types(ans):
            errors.append(f"{ql}.acceptedAnswer: expected @type Answer, got {normalize_types(ans)}")
        if not isinstance(ans.get("text"), str) or not ans["text"].strip():
            errors.append(f"{ql}.acceptedAnswer: missing non-empty 'text'")


def validate_software_or_api(
    node: Dict[str, Any],
    types: List[str],
    errors: List[str],
    warnings: List[str],
) -> None:
    label = "+".join(t for t in types if t in ("SoftwareApplication", "WebAPI")) or "SoftwareApplication"
    if not isinstance(node.get("name"), str) or not node["name"].strip():
        errors.append(f"{label}: missing non-empty 'name'")
    _check_required_abs_url(node, "url", label, errors, warnings, required=True)
    if "documentation" in node:
        _check_required_abs_url(node, "documentation", label, errors, warnings, required=False)
    if "serviceUrl" in node:
        warnings.append(
            f"{label}: non-standard schema.org property 'serviceUrl' (prefer 'documentation' or 'potentialAction')"
        )
    if "SoftwareApplication" in types and not node.get("applicationCategory"):
        warnings.append(f"{label}: missing recommended 'applicationCategory'")
    offers = node.get("offers")
    if isinstance(offers, dict):
        price = offers.get("price")
        if price is None or isinstance(price, bool):
            errors.append(f"{label}.offers: missing or invalid 'price'")
        elif isinstance(price, str):
            try:
                float(price)
            except ValueError:
                errors.append(f"{label}.offers: non-numeric 'price' ({price!r})")
        if not isinstance(offers.get("priceCurrency"), str) or not offers["priceCurrency"].strip():
            errors.append(f"{label}.offers: missing 'priceCurrency'")


def validate_jsonld_document(
    blocks: List[str],
    html_lang: Optional[str],
    canonical_url: Optional[str],
    page_url: str,
    now_utc: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """Validate all JSON-LD script blocks extracted from one HTML page."""
    if now_utc is None:
        now_utc = dt.datetime.now(dt.timezone.utc)

    errors: List[str] = []
    warnings: List[str] = []
    invalid_blocks = 0
    defined_ids: Dict[str, Tuple[str, ...]] = {}
    ref_ids: List[str] = []
    all_nodes: List[Dict[str, Any]] = []
    image_urls: List[str] = []
    top_level_types: List[str] = []

    if not blocks:
        warnings.append("no JSON-LD <script type='application/ld+json'> block found")

    for idx, raw_block in enumerate(blocks):
        if not raw_block:
            errors.append(f"block {idx}: empty JSON-LD script block")
            invalid_blocks += 1
            continue
        try:
            obj = json.loads(raw_block)
        except Exception as exc:
            errors.append(f"block {idx}: invalid JSON ({exc})")
            invalid_blocks += 1
            continue

        roots = obj if isinstance(obj, list) else [obj]
        if not roots:
            warnings.append(f"block {idx}: empty JSON-LD array")
            continue
        for r_idx, root in enumerate(roots):
            if not isinstance(root, dict):
                errors.append(f"block {idx}[{r_idx}]: top-level item must be a JSON object")
                continue
            ok_ctx, ctx_warn = check_schema_context(root.get("@context"))
            if not ok_ctx:
                errors.append(
                    f"block {idx}[{r_idx}]: missing or non-schema.org @context ({root.get('@context')!r})"
                )
            elif ctx_warn:
                warnings.append(f"block {idx}[{r_idx}]: {ctx_warn}")

            if "@graph" in root and isinstance(root["@graph"], list):
                for g_node in root["@graph"]:
                    if isinstance(g_node, dict):
                        top_level_types.extend(normalize_types(g_node))
            else:
                top_level_types.extend(normalize_types(root))

            collect_graph_info(root, defined_ids, ref_ids, all_nodes, image_urls, errors, in_root=True)

    # Classify @id references
    page_norm = normalize_url(page_url)
    same_page_unresolved: List[str] = []
    cross_page_refs: List[str] = []
    for rid in dict.fromkeys(ref_ids):
        if rid in defined_ids:
            continue
        parsed_ref = urllib.parse.urlsplit(rid)
        if not parsed_ref.netloc or normalize_url(rid) == page_norm:
            same_page_unresolved.append(rid)
            warnings.append(f"unresolved same-page @id reference: {rid}")
        else:
            cross_page_refs.append(rid)

    # Language checks and per-type validation
    page_plang = primary_lang(html_lang)
    in_language_values: Set[str] = set()
    han_leaks: List[Dict[str, Any]] = []
    all_type_names: Set[str] = set()

    for node in all_nodes:
        types = normalize_types(node)
        all_type_names.update(types)

        node_lang = node.get("inLanguage")
        if isinstance(node_lang, str) and node_lang.strip():
            in_language_values.add(node_lang.strip())
            n_plang = primary_lang(node_lang)
            if page_plang and n_plang and page_plang != n_plang:
                errors.append(
                    f"{'+'.join(types)}: inLanguage {node_lang!r} conflicts with <html lang={html_lang!r}>"
                )

        # Check Han leakage on English-declared nodes (exempt Organization.alternateName).
        eff_plang = primary_lang(node_lang) if isinstance(node_lang, str) else page_plang
        if eff_plang == "en":
            for field in EN_CONTENT_FIELDS:
                if field not in node:
                    continue
                for text in iter_str_values(node[field]):
                    hc = count_han(text)
                    if hc > 0:
                        han_leaks.append(
                            {
                                "type": "+".join(types),
                                "field": field,
                                "hanCount": hc,
                                "snippet": (extract_han_snippets(text, limit=1) or [text[:60]])[0],
                            }
                        )

        if "Organization" in types:
            validate_organization(node, errors, warnings)
        if "WebSite" in types:
            validate_website(node, errors, warnings)
        if "CollectionPage" in types:
            validate_collection_page(node, errors, warnings)
        if "ItemList" in types:
            validate_item_list(node, errors, warnings)
        if "BreadcrumbList" in types:
            validate_breadcrumb_list(node, canonical_url, errors, warnings)
        if "NewsArticle" in types:
            validate_news_article(node, now_utc, errors, warnings)
        if "Dataset" in types:
            validate_dataset(node, errors, warnings)
        if "FAQPage" in types:
            validate_faq_page(node, errors, warnings)
        if "SoftwareApplication" in types or "WebAPI" in types:
            validate_software_or_api(node, types, errors, warnings)

    if han_leaks:
        total_han = sum(item["hanCount"] for item in han_leaks)
        errors.append(
            f"Han leakage in English JSON-LD ({total_han} chars across {len(han_leaks)} field(s))"
        )

    path_only = urllib.parse.urlsplit(page_url).path.rstrip("/") or "/"
    has_breadcrumb = "BreadcrumbList" in all_type_names
    if path_only not in ("/", "/en", "/zh", "/en/about", "/about") and blocks and not has_breadcrumb:
        warnings.append("missing BreadcrumbList JSON-LD on inner page")

    dedup_images: List[str] = list(dict.fromkeys(u for u in image_urls if is_absolute_http_url(u)))
    return {
        "blockCount": len(blocks),
        "invalidBlocks": invalid_blocks,
        "topLevelTypes": list(dict.fromkeys(top_level_types)),
        "allTypes": sorted(all_type_names),
        "hasBreadcrumbList": has_breadcrumb,
        "inLanguages": sorted(in_language_values),
        "definedIdsCount": len(defined_ids),
        "samePageUnresolvedRefs": same_page_unresolved,
        "crossPageRefs": cross_page_refs,
        "hanLeaks": han_leaks,
        "imageUrls": dedup_images,
        "errors": errors,
        "warnings": warnings,
    }


def http_fetch(url: str, timeout: float, method: str = "GET", max_retries: int = 2) -> Dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method=method)
    for attempt in range(max_retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = b"" if method == "HEAD" else resp.read(MAX_BODY_BYTES + 1)
                truncated = len(body) > MAX_BODY_BYTES
                if truncated:
                    body = body[:MAX_BODY_BYTES]
                headers = {k.lower(): v for k, v in resp.headers.items()}
                return {
                    "ok": 200 <= resp.status < 300,
                    "status": resp.status,
                    "finalUrl": resp.geturl() or url,
                    "headers": headers,
                    "body": body,
                    "truncated": truncated,
                    "error": None,
                }
        except urllib.error.HTTPError as exc:
            body = b"" if method == "HEAD" else exc.read(4096)
            headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            if exc.code == 429 and attempt < max_retries:
                ra_raw = headers.get("retry-after", "")
                delay = min(5.0, float(ra_raw)) if ra_raw.isdigit() else 1.5 * (attempt + 1)
                time.sleep(delay)
                continue
            return {
                "ok": False,
                "status": exc.code,
                "finalUrl": exc.geturl() or url,
                "headers": headers,
                "body": body,
                "truncated": False,
                "error": f"HTTP {exc.code}",
            }
        except Exception as exc:
            msg = str(exc)
            if "429" in msg and attempt < max_retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            return {
                "ok": False,
                "status": 0,
                "finalUrl": url,
                "headers": {},
                "body": b"",
                "truncated": False,
                "error": msg,
            }
    return {"ok": False, "status": 0, "finalUrl": url, "headers": {}, "body": b"", "truncated": False, "error": "retry exhausted"}


def probe_image(url: str, timeout: float, fetcher: Any, cache: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    if url in cache:
        return cache[url]
    res = fetcher(url, timeout, "HEAD")
    method_used = "HEAD"
    if res["status"] in (403, 405, 501):
        res = fetcher(url, timeout, "GET")
        method_used = "GET"
    ct = (res["headers"].get("content-type") or "").split(";", 1)[0].strip().lower()
    ok = res["status"] == 200 and ct.startswith("image/")
    result = {"url": url, "method": method_used, "status": res["status"], "contentType": ct, "ok": ok}
    cache[url] = result
    return result


def parse_sitemap_urls(xml_bytes: bytes, lang_filter: str = "en") -> List[str]:
    root = ET.fromstring(xml_bytes)
    locs: List[str] = []
    for node in root.findall("s:url", SITEMAP_NS):
        loc = node.findtext("s:loc", namespaces=SITEMAP_NS)
        if not loc:
            continue
        loc = loc.strip()
        path = urllib.parse.urlsplit(loc).path or "/"
        is_en = path == "/en" or path.startswith("/en/")
        if lang_filter == "en" and not is_en:
            continue
        if lang_filter == "zh" and is_en:
            continue
        locs.append(loc)
    return locs


def audit_page(
    url: str,
    timeout: float = DEFAULT_TIMEOUT,
    check_images: bool = False,
    compare_pair: bool = False,
    fetcher: Any = None,
    image_cache: Optional[Dict[str, Dict[str, Any]]] = None,
    page_cache: Optional[Dict[str, Dict[str, Any]]] = None,
    now_utc: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    if fetcher is None:
        fetcher = http_fetch
    if image_cache is None:
        image_cache = {}
    if page_cache is None:
        page_cache = {}

    if url in page_cache:
        res = page_cache[url]
    else:
        res = fetcher(url, timeout, "GET")
        page_cache[url] = res

    status = res["status"]
    final_url = res["finalUrl"]
    if status != 200:
        return {
            "url": url,
            "finalUrl": final_url,
            "status": status,
            "ok": False,
            "errors": [f"HTTP status {status}" + (f" ({res['error']})" if res.get("error") else "")],
            "warnings": [],
            "jsonld": None,
            "imageChecks": [],
            "pairDiff": None,
        }

    parsed = parse_html(res["body"])
    jld = validate_jsonld_document(
        blocks=parsed["jsonldBlocks"],
        html_lang=parsed["htmlLang"],
        canonical_url=parsed["canonical"],
        page_url=final_url,
        now_utc=now_utc,
    )
    errors = list(jld.pop("errors"))
    warnings = list(jld.pop("warnings"))

    image_checks: List[Dict[str, Any]] = []
    if check_images:
        for img_url in jld["imageUrls"]:
            chk = probe_image(img_url, timeout, fetcher, image_cache)
            image_checks.append(chk)
            if not chk["ok"]:
                errors.append(
                    f"broken schema image ({chk['method']} {chk['status']} {chk['contentType']}): {img_url}"
                )

    pair_diff: Optional[Dict[str, Any]] = None
    if compare_pair:
        plang = primary_lang(parsed["htmlLang"])
        target_code = "zh-CN" if plang == "en" else "en"
        pair_url = parsed["hreflang"].get(target_code)
        if pair_url and is_absolute_http_url(pair_url):
            if pair_url in page_cache:
                p_res = page_cache[pair_url]
            else:
                p_res = fetcher(pair_url, timeout, "GET")
                page_cache[pair_url] = p_res
            if p_res["status"] == 200:
                p_parsed = parse_html(p_res["body"])
                p_jld = validate_jsonld_document(
                    blocks=p_parsed["jsonldBlocks"],
                    html_lang=p_parsed["htmlLang"],
                    canonical_url=p_parsed["canonical"],
                    page_url=p_res["finalUrl"],
                    now_utc=now_utc,
                )
                cur_set = set(jld["topLevelTypes"])
                pair_set = set(p_jld["topLevelTypes"])
                only_cur = sorted(cur_set - pair_set)
                only_pair = sorted(pair_set - cur_set)
                pair_diff = {
                    "pairUrl": pair_url,
                    "pairLang": target_code,
                    "onlyOnPage": only_cur,
                    "onlyOnPair": only_pair,
                    "symmetric": not only_cur and not only_pair,
                }
                if only_cur or only_pair:
                    warnings.append(
                        f"bilingual schema @type drift vs {pair_url}: "
                        f"only_here={only_cur or 'none'}, only_pair={only_pair or 'none'}"
                    )
            else:
                warnings.append(f"could not fetch hreflang pair {pair_url} (HTTP {p_res['status']})")

    return {
        "url": url,
        "finalUrl": final_url,
        "htmlLang": parsed["htmlLang"],
        "canonical": parsed["canonical"],
        "status": status,
        "bytes": len(res["body"]),
        "ok": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "jsonld": jld,
        "imageChecks": image_checks,
        "pairDiff": pair_diff,
    }


def render_markdown(report: Dict[str, Any]) -> str:
    base = report["base"]
    s = report["summary"]
    lines = [
        "# FinHot JSON-LD (schema.org) Audit",
        "",
        f"- **Generated (UTC)**: `{report['generatedAt']}`",
        f"- **Base**: `{base}`",
        f"- **Pages**: `{s['total']}` | **Pass**: `{s['passed']}` | **Fail**: `{s['failed']}` | **Warnings**: `{s['warningCount']}`",
        f"- **Han leaks in EN JSON-LD**: `{s['hanLeakPages']}` page(s) | **Bilingual @type drifts**: `{s['pairDriftPages']}` page(s)",
        "",
        "| Page | HTTP | Blocks | Top-level `@type` | `inLanguage` | BC | EN Han | Pair | Status |",
        "| --- | ---: | ---: | --- | --- | :---: | ---: | :---: | :---: |",
    ]
    for r in report["pages"]:
        path = urllib.parse.urlsplit(r["url"]).path or "/"
        j = r.get("jsonld")
        if not j:
            lines.append(f"| `{path}` | {r['status']} | - | - | - | - | - | - | FAIL |")
            continue
        tlist = ", ".join(j["topLevelTypes"]) if j["topLevelTypes"] else "-"
        langs = ", ".join(j["inLanguages"]) if j["inLanguages"] else "-"
        bc = "Y" if j["hasBreadcrumbList"] else "N"
        han_cnt = sum(x["hanCount"] for x in j["hanLeaks"])
        pd = r.get("pairDiff")
        pair_txt = "-" if pd is None else ("OK" if pd["symmetric"] else "DRIFT")
        lines.append(
            f"| `{path}` | {r['status']} | {j['blockCount']} | `{tlist}` | `{langs}` | {bc} | {han_cnt} | {pair_txt} | {'PASS' if r['ok'] else 'FAIL'} |"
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
            for leak in (r.get("jsonld") or {}).get("hanLeaks", []):
                lines.append(
                    f"- **Han leak**: `{leak['type']}.{leak['field']}` ({leak['hanCount']} chars): `{leak['snippet']}`"
                )
            lines.append("")

    lines.extend(
        [
            "## FinHot Entry Points",
            "",
            f"- [English Home]({base}/en) | [Hot Ranking]({base}/en/hot) | [Daily Brief]({base}/en/daily)",
            f"- [Weekly Review]({base}/en/weekly) | [Monthly Synthesis]({base}/en/monthly) | [Topic Hubs]({base}/en/topics) | [Agent & MCP Guide]({base}/en/agent)",
            "",
        ]
    )
    return "\n".join(lines)


def write_atomic(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".finhot-jsonld-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Zero-dependency JSON-LD (schema.org) validator for FinHot.")
    p.add_argument("--base", default=DEFAULT_BASE, help=f"Base origin URL (default: {DEFAULT_BASE})")
    p.add_argument("--path", dest="paths", action="append", help="Path or URL to audit (repeatable)")
    p.add_argument("--from-sitemap", help="Optional sitemap path/URL (e.g., /sitemap-stories.xml)")
    p.add_argument("--sitemap-lang", choices=("en", "zh", "all"), default="en")
    p.add_argument("--sample", type=int, default=DEFAULT_SAMPLE, help=f"Sample count from sitemap (1-{MAX_ALLOWED_SAMPLE})")
    p.add_argument("--seed", type=int, default=None, help="Optional PRNG seed for deterministic sampling")
    p.add_argument("--check-images", action="store_true", help="Probe schema image URLs (HEAD with GET fallback)")
    p.add_argument("--compare-pair", action="store_true", help="Diff top-level @type sets against hreflang counterpart")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Request timeout seconds (max {MAX_ALLOWED_TIMEOUT})")
    p.add_argument("--delay", type=float, default=0.0, help="Delay seconds between primary page requests")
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

    dedup: List[str] = []
    seen: Set[str] = set()
    for t in targets:
        n = normalize_url(t)
        if n not in seen:
            seen.add(n)
            dedup.append(t)

    image_cache: Dict[str, Dict[str, Any]] = {}
    page_cache: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for idx, url in enumerate(dedup):
        if idx > 0 and args.delay > 0:
            time.sleep(args.delay)
        results.append(
            audit_page(
                url,
                timeout=args.timeout,
                check_images=args.check_images,
                compare_pair=args.compare_pair,
                image_cache=image_cache,
                page_cache=page_cache,
            )
        )

    passed = sum(1 for r in results if r["ok"])
    failed = len(results) - passed
    warning_count = sum(len(r["warnings"]) for r in results)
    han_leak_pages = sum(1 for r in results if (r.get("jsonld") or {}).get("hanLeaks"))
    pair_drift_pages = sum(
        1 for r in results if r.get("pairDiff") is not None and not r["pairDiff"]["symmetric"]
    )
    broken_images = sum(
        1 for r in results for img in r.get("imageChecks", []) if not img["ok"]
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
            "pairDriftPages": pair_drift_pages,
            "brokenImages": broken_images,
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

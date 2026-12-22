#!/usr/bin/env python3
"""Audit bilingual OPML/RSS/Atom feeds against REST API v1 and Agent Markdown.

Zero dependencies (Python 3.8+ standard library only). This read-only auditor
checks cross-surface consistency that single-feed validators miss:

  1. OPML locale & hygiene audit: parses finhot.opml (rejecting DTD/ENTITY),
     flags duplicate xmlUrl entries, insecure HTTP schemes, missing htmlUrl,
     and locale mismatches (for example a Chinese feed pointing htmlUrl to '/'
     instead of '/zh' when the site root serves English).
  2. Feed XML hygiene & format honesty: validates RSS 2.0 / Atom 1.0 feeds
     across the 8 OPML core feeds (curated, daily, weekly, monthly x EN/ZH),
     14 bilingual category feeds (macro, market, company, capital, industry,
     regulation, opinion x EN/ZH), and Atom alias routes (/en/atom.xml,
     /atom.xml). Flags Atom routes that actually serve RSS 2.0 XML, mismatched
     <atom:link rel="self"> URLs, OPML htmlUrl vs <channel><link> drift,
     <language> mismatches, duplicate GUIDs/links, invalid or non-monotonic
     pubDates, missing ETag/Last-Modified validators, and Han-character leakage
     in English titles/descriptions.
  3. Cross-surface RSS <-> REST API v1 parity & freshness lag: compares
     curated RSS against /api/v1/items?mode=selected, category RSS against
     /api/v1/items?category=<cat>, and daily/weekly/monthly RSS against
     /api/v1/{dailies,weeklies,monthlies}/latest for ID overlap, missing items,
     period alignment, and newest-timestamp lag (seconds).
  4. Hot-topics bilingual symmetry: compares /api/v1/hot-topics?lang=en vs
     ?lang=zh (and /api/v1/agent/hot?lang=en) for item-count drop-offs, sparse
     non-contiguous rank gaps (e.g. returning only ranks [4, 9, 10]), payload
     byte asymmetry, and Han leakage in English titles.
  5. Payload efficiency & latency comparison: compares response bytes, elapsed
     milliseconds, item counts, bytes per item, and cf-cache-status across RSS
     XML, REST API v1 JSON, and Agent Markdown surfaces.

It never modifies remote state or prints credentials. Supports --offline-dir
fixtures for deterministic CI runs, --json, atomic --out writes, and --strict.
"""

from __future__ import annotations

import argparse
import datetime as dt
import email.utils
import html
import http.client
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

DEFAULT_BASE = "https://finhot.wangdada8208.xyz"
DEFAULT_OPML = "finhot.opml"
USER_AGENT = "finhot-mcp-feed-api-parity-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

CATEGORIES: Tuple[str, ...] = (
    "macro",
    "market",
    "company",
    "capital",
    "industry",
    "regulation",
    "opinion",
)

REPORT_KINDS: Tuple[Tuple[str, str, str], ...] = (
    ("daily", "/api/v1/dailies/latest", "date"),
    ("weekly", "/api/v1/weeklies/latest", "week"),
    ("monthly", "/api/v1/monthlies/latest", "month"),
)

ATOM_NS = "http://www.w3.org/2005/Atom"
HAN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
DTD_RE = re.compile(rb"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)
TAG_RE = re.compile(r"<[^>]+>")
ITEM_ID_RE = re.compile(r"/(?:en/)?(?:items|story)/([A-Za-z0-9_-]+)")
DAILY_PERIOD_RE = re.compile(r"(20\d{2}-\d{2}-\d{2})")
WEEKLY_PERIOD_RE = re.compile(r"(20\d{2}-W\d{2})")
MONTHLY_PERIOD_RE = re.compile(r"(?<!\d)(20\d{2}-(?:0[1-9]|1[0-2]))(?!-\d{2})")
AGENT_TOP_RE = re.compile(r"^#\s*FinHot\s+Top\s+(\d+)\s+Trending", re.IGNORECASE | re.MULTILINE)
AGENT_ITEM_COUNT_RE = re.compile(r"^(\d+)\s*(?:items\b|条[，,\s])", re.IGNORECASE | re.MULTILINE)

FetchResult = Tuple[Optional[int], Dict[str, str], bytes, float, str]
Fetcher = Callable[[str], FetchResult]


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_finding(
    severity: str,
    code: str,
    subject: str,
    message: str,
    detail: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    item: Dict[str, Any] = {
        "severity": severity,
        "code": code,
        "subject": subject,
        "message": message,
    }
    if detail:
        item["detail"] = detail
    return item


def local_name(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def parse_xml_safe(data: bytes) -> Tuple[Optional[ET.Element], str]:
    if not data or not data.strip():
        return None, "empty XML body"
    if DTD_RE.search(data):
        return None, "rejected unsafe DTD/ENTITY declaration"
    try:
        return ET.fromstring(data), ""
    except ET.ParseError as exc:
        return None, f"XML parse error: {exc}"


def parse_timestamp(raw: Optional[str]) -> Optional[dt.datetime]:
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    # Try ISO-8601 first
    iso_candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = dt.datetime.fromisoformat(iso_candidate)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        pass
    # Fall back to RFC 2822 / RFC 822
    try:
        parsed = email.utils.parsedate_to_datetime(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except (TypeError, ValueError, IndexError):
        return None


def fmt_dt(value: Optional[dt.datetime]) -> Optional[str]:
    if value is None:
        return None
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def strip_html(raw: str) -> str:
    if not raw:
        return ""
    unescaped = html.unescape(raw)
    cleaned = TAG_RE.sub(" ", unescaped)
    return re.sub(r"\s+", " ", cleaned).strip()


def count_han(text: str) -> int:
    return len(HAN_RE.findall(text or ""))


def strip_feed_attribution(text: str) -> str:
    """Remove trailing FinHot attribution boilerplate before Han-leak checks."""
    cleaned = re.sub(r"\bvia\s+FinHot\b.*$", "", text, flags=re.IGNORECASE)
    cleaned = re.sub(r"https?://\S+", "", cleaned)
    return cleaned.strip()


def infer_lang_from_path(path: str) -> str:
    parsed = urllib.parse.urlparse(path)
    p = parsed.path or "/"
    if p == "/en" or p.startswith("/en/"):
        return "en"
    qs = urllib.parse.parse_qs(parsed.query)
    if qs.get("lang", [""])[0].lower().startswith("en"):
        return "en"
    if qs.get("lang", [""])[0].lower().startswith("zh"):
        return "zh"
    return "zh"


def extract_item_id(url: str) -> Optional[str]:
    if not url:
        return None
    m = ITEM_ID_RE.search(url)
    return m.group(1) if m else None


def extract_period(kind: str, link: str, title: str) -> Optional[str]:
    combined = f"{link} {title}"
    if kind == "daily":
        m = DAILY_PERIOD_RE.search(combined)
        return m.group(1) if m else None
    if kind == "weekly":
        m = WEEKLY_PERIOD_RE.search(combined)
        return m.group(1) if m else None
    if kind == "monthly":
        m = MONTHLY_PERIOD_RE.search(combined)
        return m.group(1) if m else None
    return None


def normalize_url_path(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    return parsed.path or "/"


def normalize_url_no_trailing_slash(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    return urllib.parse.urlunparse((parsed.scheme.lower(), parsed.netloc.lower(), path, "", parsed.query, ""))


def parse_opml(data: bytes) -> Tuple[List[Dict[str, str]], List[Dict[str, Any]]]:
    """Parse OPML 2.0 outlines and detect locale, scheme, and duplicate drift."""
    findings: List[Dict[str, Any]] = []
    feeds: List[Dict[str, str]] = []
    root, err = parse_xml_safe(data)
    if root is None:
        findings.append(make_finding("ERROR", "opml_parse_error", "opml", err))
        return feeds, findings

    if local_name(root.tag).lower() != "opml":
        findings.append(
            make_finding(
                "ERROR",
                "opml_invalid_root",
                "opml",
                f"Expected <opml> root element, got <{root.tag}>",
            )
        )
        return feeds, findings

    seen_xml: Dict[str, int] = {}

    def walk(node: ET.Element, group: str = "") -> None:
        for child in node:
            if local_name(child.tag).lower() != "outline":
                continue
            xml_url = (child.attrib.get("xmlUrl") or "").strip()
            html_url = (child.attrib.get("htmlUrl") or "").strip()
            text = (child.attrib.get("text") or child.attrib.get("title") or "").strip()
            if xml_url:
                lang = infer_lang_from_path(xml_url)
                feeds.append(
                    {
                        "group": group,
                        "text": text,
                        "xmlUrl": xml_url,
                        "htmlUrl": html_url,
                        "lang": lang,
                    }
                )
                norm_xml = normalize_url_no_trailing_slash(xml_url)
                seen_xml[norm_xml] = seen_xml.get(norm_xml, 0) + 1
                if seen_xml[norm_xml] == 2:
                    findings.append(
                        make_finding(
                            "ERROR",
                            "opml_duplicate_xml_url",
                            xml_url,
                            f"Duplicate xmlUrl in OPML: {xml_url}",
                        )
                    )
                if xml_url.lower().startswith("http://"):
                    findings.append(
                        make_finding(
                            "WARN",
                            "opml_insecure_scheme",
                            xml_url,
                            f"OPML xmlUrl uses insecure http:// scheme: {xml_url}",
                        )
                    )
                if not html_url:
                    findings.append(
                        make_finding(
                            "WARN",
                            "opml_missing_html_url",
                            xml_url,
                            f"OPML outline for {xml_url} is missing htmlUrl",
                        )
                    )
                else:
                    if html_url.lower().startswith("http://"):
                        findings.append(
                            make_finding(
                                "WARN",
                                "opml_insecure_html_url",
                                xml_url,
                                f"OPML htmlUrl uses insecure http:// scheme: {html_url}",
                            )
                        )
                    hpath = normalize_url_path(html_url)
                    if lang == "en" and not (hpath == "/en" or hpath.startswith("/en/")):
                        findings.append(
                            make_finding(
                                "WARN",
                                "opml_locale_mismatch",
                                xml_url,
                                f"English feed htmlUrl points outside /en: {html_url}",
                                {"lang": lang, "htmlUrl": html_url},
                            )
                        )
                    elif lang == "zh" and (hpath == "/" or hpath == "/en" or hpath.startswith("/en/")):
                        findings.append(
                            make_finding(
                                "WARN",
                                "opml_locale_mismatch",
                                xml_url,
                                f"Chinese feed htmlUrl points to '{hpath}' (English/root) instead of '/zh' or localized path",
                                {"lang": lang, "htmlUrl": html_url, "expectedHint": "/zh"},
                            )
                        )
            else:
                next_group = text or group
                walk(child, next_group)

    body = next((c for c in root if local_name(c.tag).lower() == "body"), root)
    walk(body)
    return feeds, findings


def parse_feed(data: bytes) -> Tuple[Optional[Dict[str, Any]], str]:
    """Parse RSS 2.0 or Atom 1.0 feed XML safely into a normalized dictionary."""
    root, err = parse_xml_safe(data)
    if root is None:
        return None, err

    root_local = local_name(root.tag).lower()
    if root_local == "rss":
        channel = next((c for c in root if local_name(c.tag).lower() == "channel"), None)
        if channel is None:
            return None, "RSS root missing <channel>"
        title = ""
        link = ""
        language = ""
        description = ""
        self_link = ""
        items: List[Dict[str, Any]] = []
        for child in channel:
            name = local_name(child.tag).lower()
            if name == "title":
                title = (child.text or "").strip()
            elif name == "link" and child.tag == "link":
                link = (child.text or "").strip()
            elif name == "link" and child.attrib.get("rel") == "self":
                self_link = (child.attrib.get("href") or "").strip()
            elif name == "language":
                language = (child.text or "").strip()
            elif name == "description":
                description = (child.text or "").strip()
            elif name == "item":
                item: Dict[str, Any] = {
                    "title": "",
                    "link": "",
                    "guid": "",
                    "description": "",
                    "pubDateRaw": "",
                    "pubDate": None,
                    "id": None,
                }
                for ic in child:
                    iname = local_name(ic.tag).lower()
                    if iname == "title":
                        item["title"] = (ic.text or "").strip()
                    elif iname == "link":
                        item["link"] = (ic.text or "").strip()
                    elif iname == "guid":
                        item["guid"] = (ic.text or "").strip()
                    elif iname == "description":
                        item["description"] = (ic.text or "").strip()
                    elif iname == "pubdate":
                        item["pubDateRaw"] = (ic.text or "").strip()
                        item["pubDate"] = parse_timestamp(item["pubDateRaw"])
                item["id"] = extract_item_id(item["link"]) or extract_item_id(item["guid"])
                items.append(item)
        return {
            "format": "rss2",
            "version": root.attrib.get("version", ""),
            "title": title,
            "link": link,
            "language": language,
            "description": description,
            "selfLink": self_link,
            "items": items,
        }, ""

    if root_local == "feed":
        title = ""
        link = ""
        self_link = ""
        language = root.attrib.get("{http://www.w3.org/XML/1998/namespace}lang", "")
        items = []
        for child in root:
            name = local_name(child.tag).lower()
            if name == "title":
                title = (child.text or "").strip()
            elif name == "link":
                rel = (child.attrib.get("rel") or "alternate").lower()
                href = (child.attrib.get("href") or "").strip()
                if rel == "self":
                    self_link = href
                elif rel == "alternate" and not link:
                    link = href
            elif name == "entry":
                item = {
                    "title": "",
                    "link": "",
                    "guid": "",
                    "description": "",
                    "pubDateRaw": "",
                    "pubDate": None,
                    "id": None,
                }
                for ic in child:
                    iname = local_name(ic.tag).lower()
                    if iname == "title":
                        item["title"] = (ic.text or "").strip()
                    elif iname == "id":
                        item["guid"] = (ic.text or "").strip()
                    elif iname == "link":
                        rel = (ic.attrib.get("rel") or "alternate").lower()
                        href = (ic.attrib.get("href") or "").strip()
                        if rel == "alternate" and href:
                            item["link"] = href
                        elif not item["link"] and href:
                            item["link"] = href
                    elif iname in ("summary", "content") and not item["description"]:
                        item["description"] = (ic.text or "").strip()
                    elif iname in ("published", "updated") and not item["pubDateRaw"]:
                        item["pubDateRaw"] = (ic.text or "").strip()
                        item["pubDate"] = parse_timestamp(item["pubDateRaw"])
                item["id"] = extract_item_id(item["link"]) or extract_item_id(item["guid"])
                items.append(item)
        return {
            "format": "atom1",
            "version": "1.0",
            "title": title,
            "link": link,
            "language": language,
            "description": "",
            "selfLink": self_link,
            "items": items,
        }, ""

    return None, f"Unsupported feed root element <{root.tag}>"


def audit_single_feed(
    path: str,
    requested_url: str,
    lang: str,
    expected_format: str,
    opml_html_url: Optional[str],
    result: FetchResult,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Audit one fetched RSS/Atom feed and return (summary_record, findings, parsed_feed)."""
    status, headers, body, elapsed_ms, err = result
    findings: List[Dict[str, Any]] = []
    ct = headers.get("content-type", "")
    cf_cache = headers.get("cf-cache-status", "")
    etag = headers.get("etag", "")
    last_mod = headers.get("last-modified", "")

    record: Dict[str, Any] = {
        "path": path,
        "url": requested_url,
        "lang": lang,
        "expectedFormat": expected_format,
        "status": status,
        "bytes": len(body),
        "elapsedMs": round(elapsed_ms, 1),
        "contentType": ct,
        "cfCacheStatus": cf_cache,
        "hasEtag": bool(etag),
        "hasLastModified": bool(last_mod),
        "format": None,
        "itemCount": 0,
        "newestUtc": None,
        "oldestUtc": None,
        "language": "",
        "channelLink": "",
        "selfLink": "",
        "duplicateGuids": 0,
        "duplicateLinks": 0,
        "invalidDates": 0,
        "nonMonotonicPairs": 0,
        "enTitleHanItems": 0,
        "enDescHanItems": 0,
        "bytesPerItem": None,
    }

    if err or status is None:
        findings.append(make_finding("ERROR", "feed_fetch_error", path, err or "fetch failed"))
        return record, findings, None
    if status != 200:
        findings.append(
            make_finding("ERROR", "feed_http_status", path, f"Expected HTTP 200, got HTTP {status}")
        )
        return record, findings, None

    parsed, parse_err = parse_feed(body)
    if parsed is None:
        findings.append(make_finding("ERROR", "feed_xml_error", path, parse_err))
        return record, findings, None

    actual_fmt = parsed["format"]
    items = parsed["items"]
    record["format"] = actual_fmt
    record["itemCount"] = len(items)
    record["language"] = parsed["language"]
    record["channelLink"] = parsed["link"]
    record["selfLink"] = parsed["selfLink"]
    if items:
        record["bytesPerItem"] = round(len(body) / len(items), 1)

    # Format honesty check (catches /atom.xml serving RSS 2.0 XML)
    if expected_format == "atom" and actual_fmt != "atom1":
        findings.append(
            make_finding(
                "WARN",
                "atom_route_serves_rss",
                path,
                f"Atom route serves {actual_fmt} (Content-Type: '{ct}') instead of Atom 1.0 <feed>",
                {"actualFormat": actual_fmt, "contentType": ct, "selfLink": parsed["selfLink"]},
            )
        )
    elif expected_format == "rss" and actual_fmt != "rss2":
        findings.append(
            make_finding(
                "WARN",
                "rss_route_unexpected_format",
                path,
                f"RSS route serves {actual_fmt} instead of RSS 2.0",
            )
        )

    # Self link parity
    if parsed["selfLink"]:
        if normalize_url_no_trailing_slash(parsed["selfLink"]) != normalize_url_no_trailing_slash(requested_url):
            findings.append(
                make_finding(
                    "WARN",
                    "self_link_mismatch",
                    path,
                    f"Feed rel=self link '{parsed['selfLink']}' differs from requested URL '{requested_url}'",
                    {"selfLink": parsed["selfLink"], "requestedUrl": requested_url},
                )
            )
    else:
        findings.append(make_finding("INFO", "missing_self_link", path, "Feed omits rel=self link"))

    # Channel link vs OPML htmlUrl and locale alignment
    ch_link = parsed["link"]
    if opml_html_url and ch_link:
        if normalize_url_no_trailing_slash(opml_html_url) != normalize_url_no_trailing_slash(ch_link):
            findings.append(
                make_finding(
                    "WARN",
                    "opml_channel_link_drift",
                    path,
                    f"OPML htmlUrl '{opml_html_url}' differs from live channel <link> '{ch_link}'",
                    {"opmlHtmlUrl": opml_html_url, "channelLink": ch_link},
                )
            )
    if ch_link:
        cpath = normalize_url_path(ch_link)
        if lang == "en" and not (cpath == "/en" or cpath.startswith("/en/")):
            findings.append(
                make_finding(
                    "WARN",
                    "channel_link_locale_mismatch",
                    path,
                    f"English feed channel <link> points outside /en: {ch_link}",
                )
            )
        elif lang == "zh" and (cpath == "/" or cpath == "/en" or cpath.startswith("/en/")):
            findings.append(
                make_finding(
                    "WARN",
                    "channel_link_locale_mismatch",
                    path,
                    f"Chinese feed channel <link> points to '{cpath}' instead of '/zh' or localized path",
                )
            )

    # Language tag check
    feed_lang = parsed["language"].lower()
    if feed_lang:
        if lang == "en" and not feed_lang.startswith("en"):
            findings.append(
                make_finding(
                    "WARN",
                    "feed_language_mismatch",
                    path,
                    f"Expected English <language>, got '{parsed['language']}'",
                )
            )
        elif lang == "zh" and not feed_lang.startswith("zh"):
            findings.append(
                make_finding(
                    "WARN",
                    "feed_language_mismatch",
                    path,
                    f"Expected Chinese <language>, got '{parsed['language']}'",
                )
            )

    # Validators check
    if not etag and not last_mod:
        findings.append(
            make_finding(
                "INFO",
                "missing_validators",
                path,
                "Feed response emits neither ETag nor Last-Modified",
            )
        )

    if not items:
        findings.append(make_finding("WARN", "empty_feed", path, "Feed contains 0 items"))
        return record, findings, parsed

    seen_guids: set = set()
    seen_links: set = set()
    dup_guids = 0
    dup_links = 0
    invalid_dates = 0
    non_monotonic = 0
    en_title_han = 0
    en_desc_han = 0
    timestamps: List[dt.datetime] = []
    prev_dt: Optional[dt.datetime] = None

    for item in items:
        guid = item["guid"]
        link = item["link"]
        if guid:
            if guid in seen_guids:
                dup_guids += 1
            seen_guids.add(guid)
        if link:
            if link in seen_links:
                dup_links += 1
            seen_links.add(link)
        pdt = item["pubDate"]
        if item["pubDateRaw"] and pdt is None:
            invalid_dates += 1
        elif pdt is not None:
            timestamps.append(pdt)
            if prev_dt is not None and pdt > prev_dt:
                non_monotonic += 1
            prev_dt = pdt
        if lang == "en":
            if count_han(item["title"]) > 0:
                en_title_han += 1
            desc_clean = strip_feed_attribution(strip_html(item["description"]))
            if count_han(desc_clean) > 0:
                en_desc_han += 1

    record["duplicateGuids"] = dup_guids
    record["duplicateLinks"] = dup_links
    record["invalidDates"] = invalid_dates
    record["nonMonotonicPairs"] = non_monotonic
    record["enTitleHanItems"] = en_title_han
    record["enDescHanItems"] = en_desc_han
    if timestamps:
        record["newestUtc"] = fmt_dt(max(timestamps))
        record["oldestUtc"] = fmt_dt(min(timestamps))

    if dup_guids:
        findings.append(
            make_finding("WARN", "duplicate_guid", path, f"{dup_guids} duplicate <guid>/<id> values")
        )
    if dup_links:
        findings.append(
            make_finding("WARN", "duplicate_link", path, f"{dup_links} duplicate <link> values")
        )
    if invalid_dates:
        findings.append(
            make_finding("WARN", "invalid_pubdate", path, f"{invalid_dates} items have unparseable dates")
        )
    if non_monotonic:
        findings.append(
            make_finding(
                "INFO",
                "pubdate_not_monotonic",
                path,
                f"{non_monotonic} adjacent item pairs are out of newest-first order",
            )
        )
    if lang == "en" and (en_title_han or en_desc_han):
        findings.append(
            make_finding(
                "WARN",
                "en_feed_han_leak",
                path,
                f"English feed contains Han characters in {en_title_han} titles and {en_desc_han} descriptions",
                {"titleHanItems": en_title_han, "descriptionHanItems": en_desc_han},
            )
        )

    return record, findings, parsed


def compare_items_and_rss(
    label: str,
    lang: str,
    rss_parsed: Optional[Dict[str, Any]],
    rss_path: str,
    api_path: str,
    api_result: FetchResult,
    overlap_warn_threshold: float = 0.7,
    lag_warn_seconds: int = 3600,
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Compare RSS items against /api/v1/items JSON for overlap and timestamp lag."""
    findings: List[Dict[str, Any]] = []
    status, headers, body, elapsed_ms, err = api_result
    api_meta: Optional[Dict[str, Any]] = None

    if err or status != 200:
        findings.append(
            make_finding(
                "ERROR",
                "api_items_error",
                api_path,
                err or f"Expected HTTP 200, got HTTP {status}",
            )
        )
        return None, findings, None

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        findings.append(make_finding("ERROR", "api_items_json_error", api_path, str(exc)))
        return None, findings, None

    api_items = payload.get("items") or []
    api_ids = [str(it.get("id")) for it in api_items if it.get("id")]
    api_times = [
        ts
        for ts in (parse_timestamp(it.get("publishedAt") or it.get("discoveredAt")) for it in api_items)
        if ts is not None
    ]
    api_newest = max(api_times) if api_times else None
    api_en_han_title = 0
    api_en_han_summary = 0
    if lang == "en":
        for it in api_items:
            if count_han(it.get("title") or "") > 0:
                api_en_han_title += 1
            if count_han(it.get("summary") or "") > 0:
                api_en_han_summary += 1
        if api_en_han_title or api_en_han_summary:
            findings.append(
                make_finding(
                    "WARN",
                    "en_api_han_leak",
                    api_path,
                    f"English API items contain Han characters in {api_en_han_title} titles and {api_en_han_summary} summaries",
                )
            )

    api_meta = {
        "path": api_path,
        "status": status,
        "bytes": len(body),
        "elapsedMs": round(elapsed_ms, 1),
        "itemCount": len(api_items),
        "bytesPerItem": round(len(body) / len(api_items), 1) if api_items else None,
        "cfCacheStatus": headers.get("cf-cache-status", ""),
        "contentType": headers.get("content-type", ""),
        "newestUtc": fmt_dt(api_newest),
    }

    if rss_parsed is None:
        return None, findings, api_meta

    rss_items = rss_parsed["items"]
    rss_ids = [str(it["id"]) for it in rss_items if it.get("id")]
    rss_set = set(rss_ids)
    api_set = set(api_ids)
    rss_times = [it["pubDate"] for it in rss_items if it.get("pubDate") is not None]
    rss_newest = max(rss_times) if rss_times else None

    # Compare the overlap of whichever set is smaller against the full other set
    shared = len(rss_set & api_set)
    denom = min(len(rss_set), len(api_set)) if rss_set and api_set else 0
    overlap_ratio = round(shared / denom, 4) if denom else None
    lag_seconds: Optional[int] = None
    if api_newest is not None and rss_newest is not None:
        lag_seconds = int(round((api_newest - rss_newest).total_seconds()))

    parity: Dict[str, Any] = {
        "label": label,
        "lang": lang,
        "rssPath": rss_path,
        "apiPath": api_path,
        "rssCount": len(rss_items),
        "apiCount": len(api_items),
        "rssWithIds": len(rss_set),
        "apiWithIds": len(api_set),
        "sharedIds": shared,
        "overlapRatio": overlap_ratio,
        "apiOnlyCount": len(api_set - rss_set),
        "rssOnlyCount": len(rss_set - api_set),
        "rssNewestUtc": fmt_dt(rss_newest),
        "apiNewestUtc": fmt_dt(api_newest),
        "apiAheadSeconds": lag_seconds,
        "rssMs": None,
        "apiMs": round(elapsed_ms, 1),
    }

    if overlap_ratio is not None and overlap_ratio < overlap_warn_threshold:
        findings.append(
            make_finding(
                "WARN",
                "rss_api_low_overlap",
                label,
                f"ID overlap between {rss_path} and {api_path} is {overlap_ratio * 100:.1f}% ({shared}/{denom})",
                parity,
            )
        )
    if lag_seconds is not None and abs(lag_seconds) > lag_warn_seconds:
        direction = "API ahead of RSS" if lag_seconds > 0 else "RSS ahead of API"
        findings.append(
            make_finding(
                "WARN",
                "rss_api_freshness_lag",
                label,
                f"{direction} by {abs(lag_seconds)}s on {label}",
                {"apiAheadSeconds": lag_seconds, "rssNewestUtc": fmt_dt(rss_newest), "apiNewestUtc": fmt_dt(api_newest)},
            )
        )

    return parity, findings, api_meta


def compare_report_rss_and_api(
    kind: str,
    lang: str,
    period_key: str,
    rss_parsed: Optional[Dict[str, Any]],
    rss_path: str,
    api_path: str,
    api_result: FetchResult,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    findings: List[Dict[str, Any]] = []
    status, headers, body, elapsed_ms, err = api_result
    out: Dict[str, Any] = {
        "kind": kind,
        "lang": lang,
        "rssPath": rss_path,
        "apiPath": api_path,
        "rssLatestPeriod": None,
        "apiLatestPeriod": None,
        "match": None,
        "rssNewestUtc": None,
        "apiGeneratedUtc": None,
        "apiStatus": status,
        "apiBytes": len(body),
        "apiMs": round(elapsed_ms, 1),
    }

    if rss_parsed and rss_parsed["items"]:
        newest = rss_parsed["items"][0]
        out["rssLatestPeriod"] = extract_period(kind, newest.get("link", ""), newest.get("title", ""))
        out["rssNewestUtc"] = fmt_dt(newest.get("pubDate"))

    if err or status != 200:
        findings.append(
            make_finding("ERROR", "api_report_error", api_path, err or f"Expected HTTP 200, got HTTP {status}")
        )
        return out, findings

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        findings.append(make_finding("ERROR", "api_report_json_error", api_path, str(exc)))
        return out, findings

    report_obj = payload.get("report") if isinstance(payload, dict) else None
    if isinstance(report_obj, dict):
        api_period = report_obj.get(period_key)
        out["apiLatestPeriod"] = str(api_period) if api_period is not None else None
        out["apiGeneratedUtc"] = fmt_dt(parse_timestamp(report_obj.get("generatedAt")))

    if out["rssLatestPeriod"] and out["apiLatestPeriod"]:
        matched = out["rssLatestPeriod"] == out["apiLatestPeriod"]
        out["match"] = matched
        if not matched:
            findings.append(
                make_finding(
                    "WARN",
                    "report_rss_api_period_mismatch",
                    f"{kind}:{lang}",
                    f"{rss_path} latest period '{out['rssLatestPeriod']}' differs from {api_path} '{out['apiLatestPeriod']}'",
                    out,
                )
            )
    else:
        findings.append(
            make_finding(
                "INFO",
                "report_period_unparsed",
                f"{kind}:{lang}",
                f"Could not compare periods (rss={out['rssLatestPeriod']}, api={out['apiLatestPeriod']})",
            )
        )

    return out, findings


def audit_hot_topics(
    en_result: FetchResult,
    zh_result: FetchResult,
    en_agent_md_result: Optional[FetchResult] = None,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Compare EN vs ZH /api/v1/hot-topics for drop-offs, rank gaps, and Han leaks."""
    findings: List[Dict[str, Any]] = []
    perf_rows: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {
        "enCount": 0,
        "zhCount": 0,
        "enRanks": [],
        "zhRanks": [],
        "enBytes": 0,
        "zhBytes": 0,
        "enToZhByteRatio": None,
        "enToZhCountRatio": None,
        "enMissingRanks": [],
        "enTitleHanItems": 0,
        "agentMdTopCount": None,
    }

    parsed: Dict[str, Optional[Dict[str, Any]]] = {"en": None, "zh": None}
    for lang, res in (("en", en_result), ("zh", zh_result)):
        status, headers, body, elapsed_ms, err = res
        path = f"/api/v1/hot-topics?lang={lang}&limit=10"
        if err or status != 200:
            findings.append(
                make_finding("ERROR", "hot_topics_error", path, err or f"Expected HTTP 200, got HTTP {status}")
            )
            continue
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            findings.append(make_finding("ERROR", "hot_topics_json_error", path, str(exc)))
            continue
        parsed[lang] = data
        items = data.get("items") or []
        summary[f"{lang}Count"] = len(items)
        summary[f"{lang}Bytes"] = len(body)
        summary[f"{lang}Ranks"] = [int(it["rank"]) for it in items if isinstance(it.get("rank"), int)]
        perf_rows.append(
            {
                "surface": "hot_topics_json",
                "lang": lang,
                "path": path,
                "status": status,
                "bytes": len(body),
                "elapsedMs": round(elapsed_ms, 1),
                "itemCount": len(items),
                "bytesPerItem": round(len(body) / len(items), 1) if items else None,
                "cfCacheStatus": headers.get("cf-cache-status", ""),
                "contentType": headers.get("content-type", ""),
            }
        )

    en_ranks = summary["enRanks"]
    zh_ranks = summary["zhRanks"]
    en_count = summary["enCount"]
    zh_count = summary["zhCount"]
    if zh_count > 0:
        summary["enToZhCountRatio"] = round(en_count / zh_count, 4)
    if summary["zhBytes"] > 0:
        summary["enToZhByteRatio"] = round(summary["enBytes"] / summary["zhBytes"], 4)

    if parsed["en"] is not None:
        en_items = parsed["en"].get("items") or []
        han_titles = sum(1 for it in en_items if count_han(it.get("title") or "") > 0)
        summary["enTitleHanItems"] = han_titles
        if han_titles:
            findings.append(
                make_finding(
                    "WARN",
                    "hot_topics_en_han_leak",
                    "/api/v1/hot-topics?lang=en",
                    f"{han_titles} English hot-topic titles contain Han characters",
                )
            )
        if en_ranks:
            expected_seq = list(range(1, max(zh_count, max(en_ranks)) + 1))
            missing = [r for r in expected_seq if r not in en_ranks]
            if missing and zh_count >= en_count:
                summary["enMissingRanks"] = missing
                findings.append(
                    make_finding(
                        "WARN",
                        "hot_topics_rank_gaps",
                        "/api/v1/hot-topics?lang=en",
                        f"English hot-topics ranks are sparse ({en_ranks}); missing ranks {missing}",
                        {"enRanks": en_ranks, "missingRanks": missing, "zhCount": zh_count},
                    )
                )

    if en_count < zh_count:
        findings.append(
            make_finding(
                "WARN",
                "hot_topics_en_incomplete",
                "/api/v1/hot-topics",
                f"English hot-topics returns {en_count} items vs {zh_count} in Chinese ({summary['enBytes']}B vs {summary['zhBytes']}B)",
                {
                    "enCount": en_count,
                    "zhCount": zh_count,
                    "enBytes": summary["enBytes"],
                    "zhBytes": summary["zhBytes"],
                },
            )
        )

    if en_agent_md_result is not None:
        st, hdrs, body, ms, err = en_agent_md_result
        if not err and st == 200:
            text = body.decode("utf-8", "replace")
            m = AGENT_TOP_RE.search(text)
            top_n = int(m.group(1)) if m else None
            summary["agentMdTopCount"] = top_n
            perf_rows.append(
                {
                    "surface": "hot_topics_markdown",
                    "lang": "en",
                    "path": "/api/v1/agent/hot?lang=en&limit=10",
                    "status": st,
                    "bytes": len(body),
                    "elapsedMs": round(ms, 1),
                    "itemCount": top_n or 0,
                    "bytesPerItem": round(len(body) / top_n, 1) if top_n else None,
                    "cfCacheStatus": hdrs.get("cf-cache-status", ""),
                    "contentType": hdrs.get("content-type", ""),
                }
            )
            if top_n is not None and en_count and top_n != en_count:
                findings.append(
                    make_finding(
                        "WARN",
                        "hot_topics_agent_md_mismatch",
                        "/api/v1/agent/hot?lang=en",
                        f"Agent Markdown reports Top {top_n} while JSON API returns {en_count}",
                    )
                )

    return summary, findings, perf_rows


def make_http_fetcher(base: str, timeout: float, delay: float) -> Fetcher:
    base = base.rstrip("/")
    last_call = [0.0]

    def fetch(path_or_url: str) -> FetchResult:
        if delay > 0 and last_call[0] > 0:
            elapsed_since = time.monotonic() - last_call[0]
            if elapsed_since < delay:
                time.sleep(delay - elapsed_since)
        url = path_or_url if path_or_url.startswith(("http://", "https://")) else base + path_or_url
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read()
                ms = (time.monotonic() - t0) * 1000.0
                last_call[0] = time.monotonic()
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, hdrs, body, ms, ""
        except urllib.error.HTTPError as exc:
            body = exc.read()
            ms = (time.monotonic() - t0) * 1000.0
            last_call[0] = time.monotonic()
            hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            return exc.code, hdrs, body, ms, ""
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            ms = (time.monotonic() - t0) * 1000.0
            last_call[0] = time.monotonic()
            return None, {}, b"", ms, str(exc)

    return fetch


def make_offline_fetcher(offline_dir: Path) -> Fetcher:
    """Load fixtures from a manifest.json mapping paths to files/headers/status."""
    manifest_path = offline_dir / "manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"Offline manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    routes: Dict[str, Dict[str, Any]] = manifest.get("routes") or {}

    def fetch(path_or_url: str) -> FetchResult:
        entry = routes.get(path_or_url)
        if entry is None:
            parsed = urllib.parse.urlparse(path_or_url)
            rel = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            entry = routes.get(rel)
        if entry is None:
            return 404, {"content-type": "text/plain"}, b"fixture not found", 1.0, ""
        file_rel = entry.get("file")
        body = (offline_dir / file_rel).read_bytes() if file_rel else entry.get("body", "").encode("utf-8")
        headers = {k.lower(): str(v) for k, v in (entry.get("headers") or {}).items()}
        status = int(entry.get("status", 200))
        elapsed_ms = float(entry.get("elapsedMs", 12.0))
        return status, headers, body, elapsed_ms, entry.get("error", "")

    return fetch


def run_audit(
    base: str,
    opml_bytes: bytes,
    fetcher: Fetcher,
    items_limit: int = 50,
    category_limit: int = 20,
    skip_categories: bool = False,
    skip_atom: bool = False,
    skip_agent_md: bool = False,
    skip_reports: bool = False,
    skip_hot_topics: bool = False,
    overlap_warn_threshold: float = 0.7,
    lag_warn_seconds: int = 3600,
) -> Dict[str, Any]:
    base = base.rstrip("/")
    findings: List[Dict[str, Any]] = []
    feed_records: List[Dict[str, Any]] = []
    parsed_feeds: Dict[str, Optional[Dict[str, Any]]] = {}
    parity_rows: List[Dict[str, Any]] = []
    report_parity_rows: List[Dict[str, Any]] = []
    perf_rows: List[Dict[str, Any]] = []

    opml_feeds, opml_findings = parse_opml(opml_bytes)
    findings.extend(opml_findings)
    opml_by_path: Dict[str, Dict[str, str]] = {
        normalize_url_path(f["xmlUrl"]): f for f in opml_feeds
    }

    # 1. Core OPML bilingual feeds (curated, daily, weekly, monthly x EN/ZH)
    core_paths: List[Tuple[str, str, Optional[str]]] = []
    if opml_feeds:
        for f in opml_feeds:
            p = normalize_url_path(f["xmlUrl"])
            core_paths.append((p, f["lang"], f.get("htmlUrl") or None))
    else:
        for p, lang in (
            ("/en/feed.xml", "en"),
            ("/en/feed/daily.xml", "en"),
            ("/en/feed/weekly.xml", "en"),
            ("/en/feed/monthly.xml", "en"),
            ("/feed.xml", "zh"),
            ("/feed/daily.xml", "zh"),
            ("/feed/weekly.xml", "zh"),
            ("/feed/monthly.xml", "zh"),
        ):
            core_paths.append((p, lang, None))

    for path, lang, opml_html in core_paths:
        url = base + path
        res = fetcher(path)
        rec, fnd, pf = audit_single_feed(path, url, lang, "rss", opml_html, res)
        feed_records.append(rec)
        parsed_feeds[path] = pf
        findings.extend(fnd)
        if path in ("/en/feed.xml", "/feed.xml"):
            perf_rows.append(
                {
                    "surface": "curated_rss",
                    "lang": lang,
                    "path": path,
                    "status": rec["status"],
                    "bytes": rec["bytes"],
                    "elapsedMs": rec["elapsedMs"],
                    "itemCount": rec["itemCount"],
                    "bytesPerItem": rec["bytesPerItem"],
                    "cfCacheStatus": rec["cfCacheStatus"],
                    "contentType": rec["contentType"],
                }
            )

    # 2. Optional Atom alias routes (/en/atom.xml, /atom.xml)
    if not skip_atom:
        for path, lang in (("/en/atom.xml", "en"), ("/atom.xml", "zh")):
            url = base + path
            res = fetcher(path)
            rec, fnd, pf = audit_single_feed(path, url, lang, "atom", None, res)
            feed_records.append(rec)
            parsed_feeds[path] = pf
            findings.extend(fnd)

    # 3. Curated RSS <-> /api/v1/items parity
    for lang, rss_path in (("en", "/en/feed.xml"), ("zh", "/feed.xml")):
        api_path = f"/api/v1/items?lang={lang}&mode=selected&window=7d&limit={items_limit}"
        api_res = fetcher(api_path)
        parity, pfnd, api_meta = compare_items_and_rss(
            label=f"curated:{lang}",
            lang=lang,
            rss_parsed=parsed_feeds.get(rss_path),
            rss_path=rss_path,
            api_path=api_path,
            api_result=api_res,
            overlap_warn_threshold=overlap_warn_threshold,
            lag_warn_seconds=lag_warn_seconds,
        )
        findings.extend(pfnd)
        if parity:
            rss_rec = next((r for r in feed_records if r["path"] == rss_path), None)
            if rss_rec:
                parity["rssMs"] = rss_rec["elapsedMs"]
            parity_rows.append(parity)
        if api_meta:
            perf_rows.append(
                {
                    "surface": "curated_api_json",
                    "lang": lang,
                    "path": api_path,
                    "status": api_meta["status"],
                    "bytes": api_meta["bytes"],
                    "elapsedMs": api_meta["elapsedMs"],
                    "itemCount": api_meta["itemCount"],
                    "bytesPerItem": api_meta["bytesPerItem"],
                    "cfCacheStatus": api_meta["cfCacheStatus"],
                    "contentType": api_meta["contentType"],
                }
            )

    # Curated bilingual EN vs ZH RSS lag
    en_cur = next((r for r in feed_records if r["path"] == "/en/feed.xml"), None)
    zh_cur = next((r for r in feed_records if r["path"] == "/feed.xml"), None)
    bilingual_curated_lag_s: Optional[int] = None
    if en_cur and zh_cur and en_cur["newestUtc"] and zh_cur["newestUtc"]:
        en_dt = parse_timestamp(en_cur["newestUtc"])
        zh_dt = parse_timestamp(zh_cur["newestUtc"])
        if en_dt and zh_dt:
            bilingual_curated_lag_s = int(round((zh_dt - en_dt).total_seconds()))
            if abs(bilingual_curated_lag_s) > lag_warn_seconds:
                findings.append(
                    make_finding(
                        "WARN",
                        "bilingual_curated_rss_lag",
                        "curated_rss",
                        f"ZH vs EN curated RSS newest item differs by {bilingual_curated_lag_s}s",
                        {"enNewestUtc": en_cur["newestUtc"], "zhNewestUtc": zh_cur["newestUtc"]},
                    )
                )

    # 4. Bilingual Category RSS feeds (14 feeds) + optional API parity
    category_pairs: List[Dict[str, Any]] = []
    if not skip_categories:
        for cat in CATEGORIES:
            pair: Dict[str, Any] = {"category": cat}
            for lang, prefix in (("en", "/en"), ("zh", "")):
                rss_path = f"{prefix}/feed/category/{cat}.xml"
                res = fetcher(rss_path)
                rec, fnd, pf = audit_single_feed(rss_path, base + rss_path, lang, "rss", None, res)
                feed_records.append(rec)
                parsed_feeds[rss_path] = pf
                findings.extend(fnd)

                api_path = f"/api/v1/items?lang={lang}&mode=selected&window=7d&category={cat}&limit={category_limit}"
                api_res = fetcher(api_path)
                parity, pfnd, _ = compare_items_and_rss(
                    label=f"category:{cat}:{lang}",
                    lang=lang,
                    rss_parsed=pf,
                    rss_path=rss_path,
                    api_path=api_path,
                    api_result=api_res,
                    overlap_warn_threshold=overlap_warn_threshold,
                    lag_warn_seconds=lag_warn_seconds,
                )
                findings.extend(pfnd)
                if parity:
                    parity["rssMs"] = rec["elapsedMs"]
                    parity_rows.append(parity)

                pair[f"{lang}Count"] = rec["itemCount"]
                pair[f"{lang}NewestUtc"] = rec["newestUtc"]
                pair[f"{lang}Ms"] = rec["elapsedMs"]
                pair[f"{lang}Bytes"] = rec["bytes"]
            if pair.get("enNewestUtc") and pair.get("zhNewestUtc"):
                en_dt = parse_timestamp(pair["enNewestUtc"])
                zh_dt = parse_timestamp(pair["zhNewestUtc"])
                if en_dt and zh_dt:
                    pair["zhAheadSeconds"] = int(round((zh_dt - en_dt).total_seconds()))
            category_pairs.append(pair)

    # 5. Daily / Weekly / Monthly report RSS <-> REST API v1 parity
    if not skip_reports:
        for kind, api_base, pkey in REPORT_KINDS:
            for lang, prefix in (("en", "/en"), ("zh", "")):
                rss_path = f"{prefix}/feed/{kind}.xml"
                api_path = f"{api_base}?lang={lang}"
                api_res = fetcher(api_path)
                row, rfnd = compare_report_rss_and_api(
                    kind=kind,
                    lang=lang,
                    period_key=pkey,
                    rss_parsed=parsed_feeds.get(rss_path),
                    rss_path=rss_path,
                    api_path=api_path,
                    api_result=api_res,
                )
                report_parity_rows.append(row)
                findings.extend(rfnd)

    # 6. Agent Markdown efficiency probe
    if not skip_agent_md:
        for lang in ("en", "zh"):
            md_path = f"/api/v1/agent/latest?lang={lang}&limit=20"
            st, hdrs, body, ms, err = fetcher(md_path)
            if not err and st == 200:
                text = body.decode("utf-8", "replace")
                m = AGENT_ITEM_COUNT_RE.search(text)
                cnt = int(m.group(1)) if m else 0
                perf_rows.append(
                    {
                        "surface": "curated_agent_md",
                        "lang": lang,
                        "path": md_path,
                        "status": st,
                        "bytes": len(body),
                        "elapsedMs": round(ms, 1),
                        "itemCount": cnt,
                        "bytesPerItem": round(len(body) / cnt, 1) if cnt else None,
                        "cfCacheStatus": hdrs.get("cf-cache-status", ""),
                        "contentType": hdrs.get("content-type", ""),
                    }
                )
            else:
                findings.append(
                    make_finding("WARN", "agent_md_error", md_path, err or f"HTTP {st}")
                )

    # 7. Hot topics bilingual symmetry
    hot_summary: Optional[Dict[str, Any]] = None
    if not skip_hot_topics:
        en_ht = fetcher("/api/v1/hot-topics?lang=en&limit=10")
        zh_ht = fetcher("/api/v1/hot-topics?lang=zh&limit=10")
        en_ht_md = None if skip_agent_md else fetcher("/api/v1/agent/hot?lang=en&limit=10")
        hot_summary, hfnd, hperf = audit_hot_topics(en_ht, zh_ht, en_ht_md)
        findings.extend(hfnd)
        perf_rows.extend(hperf)

    errors = sum(1 for f in findings if f["severity"] == "ERROR")
    warnings = sum(1 for f in findings if f["severity"] == "WARN")
    infos = sum(1 for f in findings if f["severity"] == "INFO")
    status = "FAIL" if errors > 0 else ("WARN" if warnings > 0 else "PASS")

    return {
        "schemaVersion": 1,
        "generatedAt": utc_now_iso(),
        "base": base,
        "status": status,
        "summary": {
            "opmlFeeds": len(opml_feeds),
            "feedsAudited": len(feed_records),
            "categoryPairs": len(category_pairs),
            "parityChecks": len(parity_rows),
            "reportChecks": len(report_parity_rows),
            "bilingualCuratedRssLagSeconds": bilingual_curated_lag_s,
            "errors": errors,
            "warnings": warnings,
            "infos": infos,
        },
        "opmlFeeds": opml_feeds,
        "feeds": feed_records,
        "parity": parity_rows,
        "categoryPairs": category_pairs,
        "reportParity": report_parity_rows,
        "hotTopics": hot_summary,
        "payloadComparison": perf_rows,
        "findings": findings,
    }


def render_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines: List[str] = [
        f"# FinHot Feed ↔ API Parity Audit ({report['status']})",
        "",
        f"- **Base**: `{report['base']}`",
        f"- **Generated (UTC)**: `{report['generatedAt']}`",
        f"- **Feeds audited**: `{s['feedsAudited']}` (OPML: `{s['opmlFeeds']}`, category pairs: `{s['categoryPairs']}`)",
        f"- **Findings**: `{s['errors']}` error(s), `{s['warnings']}` warning(s), `{s['infos']}` info",
        f"- **Curated RSS ZH−EN lag**: `{s['bilingualCuratedRssLagSeconds']}`s",
        "",
    ]

    if report.get("hotTopics"):
        ht = report["hotTopics"]
        lines.extend(
            [
                "## Hot Topics Bilingual Symmetry",
                "",
                f"- EN: `{ht['enCount']}` items (`{ht['enBytes']}` B), ranks `{ht['enRanks']}`, missing `{ht['enMissingRanks']}`, title Han leaks `{ht['enTitleHanItems']}`",
                f"- ZH: `{ht['zhCount']}` items (`{ht['zhBytes']}` B), ranks `{ht['zhRanks']}`",
                f"- Agent Markdown EN headline count: `{ht['agentMdTopCount']}`",
                "",
            ]
        )

    if report.get("parity"):
        lines.extend(
            [
                "## RSS ↔ REST API v1 Parity",
                "",
                "| Label | RSS items | API items | Shared IDs | Overlap | API−RSS newest lag (s) | RSS ms | API ms |",
                "|---|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for row in report["parity"]:
            ov = f"{row['overlapRatio'] * 100:.1f}%" if row["overlapRatio"] is not None else "n/a"
            lines.append(
                f"| `{row['label']}` | {row['rssCount']} | {row['apiCount']} | {row['sharedIds']} | {ov} | "
                f"{row['apiAheadSeconds']} | {row['rssMs']} | {row['apiMs']} |"
            )
        lines.append("")

    if report.get("reportParity"):
        lines.extend(
            [
                "## Report RSS ↔ REST API v1 Latest Period",
                "",
                "| Kind | Lang | RSS Latest | API Latest | Match |",
                "|---|---|---|---|---|",
            ]
        )
        for row in report["reportParity"]:
            lines.append(
                f"| `{row['kind']}` | `{row['lang']}` | `{row['rssLatestPeriod']}` | `{row['apiLatestPeriod']}` | `{row['match']}` |"
            )
        lines.append("")

    if report.get("payloadComparison"):
        lines.extend(
            [
                "## Payload Efficiency & Latency Comparison",
                "",
                "| Surface | Lang | Items | Bytes | Bytes/item | Elapsed (ms) | cf-cache-status |",
                "|---|---|---:|---:|---:|---:|---|",
            ]
        )
        for row in report["payloadComparison"]:
            lines.append(
                f"| `{row['surface']}` | `{row['lang']}` | {row['itemCount']} | {row['bytes']} | "
                f"{row['bytesPerItem']} | {row['elapsedMs']} | `{row['cfCacheStatus'] or '-'}` |"
            )
        lines.append("")

    if report.get("findings"):
        lines.extend(["## Findings", ""])
        for f in report["findings"]:
            lines.append(f"- **[{f['severity']}]** `{f['code']}` (`{f['subject']}`): {f['message']}")
        lines.append("")

    return "\n".join(lines)


def write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".finhot-parity-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Audit bilingual OPML/RSS/Atom feeds against FinHot REST API v1 and Agent Markdown."
    )
    p.add_argument("--base", default=DEFAULT_BASE, help=f"Base URL (default: {DEFAULT_BASE})")
    p.add_argument(
        "--opml",
        default=None,
        help="Path to OPML file (defaults to repo finhot.opml if present next to examples/)",
    )
    p.add_argument("--offline-dir", default=None, help="Load fixtures from directory containing manifest.json")
    p.add_argument("--items-limit", type=int, default=50, help="Limit for curated /api/v1/items comparison")
    p.add_argument("--category-limit", type=int, default=20, help="Limit for category /api/v1/items comparison")
    p.add_argument("--overlap-warn", type=float, default=0.7, help="Warn if RSS/API ID overlap drops below ratio")
    p.add_argument("--lag-warn-seconds", type=int, default=3600, help="Warn if newest timestamps diverge by > seconds")
    p.add_argument("--delay", type=float, default=0.25, help="Polite minimum delay between HTTP requests (s)")
    p.add_argument("--timeout", type=float, default=20.0, help="Per-request timeout (s)")
    p.add_argument("--skip-categories", action="store_true", help="Skip the 14 bilingual category RSS feeds")
    p.add_argument("--skip-atom", action="store_true", help="Skip /en/atom.xml and /atom.xml alias checks")
    p.add_argument("--skip-agent-md", action="store_true", help="Skip Agent Markdown comparison probes")
    p.add_argument("--skip-reports", action="store_true", help="Skip daily/weekly/monthly report API comparison")
    p.add_argument("--skip-hot-topics", action="store_true", help="Skip /api/v1/hot-topics bilingual symmetry check")
    p.add_argument("--json", action="store_true", help="Emit JSON instead of Markdown")
    p.add_argument("--out", default=None, help="Atomically write formatted report to file path")
    p.add_argument("--strict", action="store_true", help="Exit nonzero on warnings as well as errors")
    return p


def resolve_opml_bytes(args: argparse.Namespace) -> bytes:
    if args.opml:
        return Path(args.opml).read_bytes()
    if args.offline_dir:
        candidate = Path(args.offline_dir) / "finhot.opml"
        if candidate.exists():
            return candidate.read_bytes()
        return b""
    repo_candidate = Path(__file__).resolve().parent.parent / DEFAULT_OPML
    if repo_candidate.exists():
        return repo_candidate.read_bytes()
    cwd_candidate = Path(DEFAULT_OPML)
    if cwd_candidate.exists():
        return cwd_candidate.read_bytes()
    return b""


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    opml_bytes = resolve_opml_bytes(args)
    if args.offline_dir:
        fetcher = make_offline_fetcher(Path(args.offline_dir))
    else:
        fetcher = make_http_fetcher(args.base, timeout=args.timeout, delay=args.delay)

    report = run_audit(
        base=args.base,
        opml_bytes=opml_bytes,
        fetcher=fetcher,
        items_limit=args.items_limit,
        category_limit=args.category_limit,
        skip_categories=args.skip_categories,
        skip_atom=args.skip_atom,
        skip_agent_md=args.skip_agent_md,
        skip_reports=args.skip_reports,
        skip_hot_topics=args.skip_hot_topics,
        overlap_warn_threshold=args.overlap_warn,
        lag_warn_seconds=args.lag_warn_seconds,
    )

    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n" if args.json else render_markdown(report) + "\n"
    if args.out:
        write_atomic(Path(args.out), rendered)
    else:
        sys.stdout.write(rendered)

    if report["summary"]["errors"] > 0:
        return 1
    if args.strict and report["summary"]["warnings"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

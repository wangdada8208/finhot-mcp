#!/usr/bin/env python3
"""Audit FinHot story clusters, bilingual sitemap coverage, hot-topic ranking & timeline graphs.

Zero dependencies (Python 3.8+ standard library only). This read-only auditor
checks structural, bilingual, and cross-surface invariants across FinHot's event
clustering pipeline:

  1. Sitemap-to-Cluster Coverage & Bilingual Asymmetry (/sitemap-stories.xml)
     - Parses XML defensively (rejecting DOCTYPE/ENTITY declarations).
     - Compares ZH (/story/{id}) and EN (/en/story/{id}) entry sets, checks
       duplicate URLs, malformed UUIDs, lastmod timestamps, and hreflang
       symmetry (zh-CN, en, x-default).
     - Flags ZH-only entries that still declare hreflang="en" and verifies that
       all active /api/v1/hot-topics story IDs appear in the sitemap.

  2. Hot-Topic Ranking, Rank Gaps & Source-Name Collision Audit
     - Compares /api/v1/hot-topics?lang=zh vs ?lang=en (and fields=minimal).
     - Detects non-contiguous ranks, shared-story rank mismatches,
       sourceCount != len(sourceNames), and participantCount != sourceCount.
     - Cross-joins affected stories' ZH vs EN reports[].source.name values to
       pinpoint EN source-name collisions vs untranslated or dropped sources.

  3. Story Cluster Internal Invariants (/api/v1/stories/{publicId})
     - Audits all active hot topics plus deterministic samples of paired and
       ZH-only sitemap stories (newest/middle/oldest strata).
     - Follows 301/308 merged-story redirects (recording redirect chains).
     - Checks schemaVersion, publicId, reportCount == len(reports), sourceCount
       vs unique source.name, duplicate report IDs or original URLs, monotonic
       descending publishedAt ordering, firstReportAt/latestAt bounds, latest
       headline alignment, digest/digestUpdatedAt coupling, status validity and
       EN/ZH parity, storyline chronology, related[] self-loops/duplicates, and
       links.aihot locale prefixes.

  4. Bilingual Split-Brain Translation & HTML Indexability Audit
     - Detects EN story payloads whose story.title remains in Chinese while
       reports[].title/summary are already translated into English (or vice
       versa — partial report translation).
     - Inspects sampled /en/story/{id} HTML pages for HTTP status, <title> Han
       leakage, <meta name="description"> language, canonical URL, hreflang
       tags, and <meta name="robots"> (noindex vs index) correlation.

  5. Cross-Surface Story Parity & Byte Comparison
     - Compares REST JSON (/api/v1/stories/{id}), Agent Markdown
       (/api/v1/agent/stories/{id}), and Streamable HTTP MCP (/api/mcp ->
       finhot_get_story) for title, report count, item-link overlap, Han
       leakage, and payload byte sizes.

  6. Story Error & Redirect Boundary Checks
     - Verifies unknown UUID (404), malformed publicId (400/404), invalid lang
       (400), and unknown query param (400) return RFC 9457
       application/problem+json with zero 5xx responses or internal leaks.

Read-only GET/POST(tools/call) only. Never modifies remote state.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import html
import io
import json
import os
import re
import sys
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

DEFAULT_BASE_URL = "https://finhot.wangdada8208.xyz"
DEFAULT_DELAY = 0.25
DEFAULT_TIMEOUT = 20.0
DEFAULT_USER_AGENT = "FinHotStoryClusterAudit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
HAN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
ASCII_WORD_RE = re.compile(r"[A-Za-z]{2,}")
DTD_OR_ENTITY_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)
ITEM_ID_RE = re.compile(r"/(?:en/)?items/([a-z0-9_-]+)", re.IGNORECASE)
AGENT_REPORT_COUNT_RE = re.compile(r"(\d+)\s+(?:reports|篇报道)")
AGENT_SOURCE_COUNT_RE = re.compile(r"(\d+)\s+(?:sources|个来源)")
SECRET_LEAK_RE = re.compile(
    r"(Traceback \(most recent call last\)|SQLSTATE|postgres://|ECONNREFUSED|node_modules/|/data/|sk-[A-Za-z0-9]{16,})",
    re.IGNORECASE,
)

SITEMAP_NS = {
    "s": "http://www.sitemaps.org/schemas/sitemap/0.9",
    "x": "http://www.w3.org/1999/xhtml",
}
VALID_STORY_STATUSES = {"active", "settled", "developing", "archived", "merged"}
SEV_ORDER = {"INFO": 0, "WARN": 1, "ERROR": 2}
DOCUMENTED_TIMELINE_CAP = 50


@dataclass
class Finding:
    severity: str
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


@dataclass
class HttpResponse:
    url: str
    status: int
    headers: Dict[str, str]
    body_bytes: bytes
    wire_bytes: int
    elapsed_ms: float
    error: str = ""

    @property
    def text(self) -> str:
        return self.body_bytes.decode("utf-8", errors="replace")

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")

    def json_body(self) -> Optional[Dict[str, Any]]:
        try:
            obj = json.loads(self.body_bytes.decode("utf-8"))
            return obj if isinstance(obj, dict) else None
        except Exception:
            return None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class PoliteHttpClient:
    def __init__(
        self,
        base_url: str,
        *,
        user_agent: str = DEFAULT_USER_AGENT,
        timeout: float = DEFAULT_TIMEOUT,
        delay: float = DEFAULT_DELAY,
        max_bytes: int = 4 * 1024 * 1024,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.user_agent = user_agent
        self.timeout = timeout
        self.delay = max(0.0, delay)
        self.max_bytes = max_bytes
        self._opener = urllib.request.build_opener(_NoRedirectHandler())
        self._last_request_at = 0.0
        self.request_count = 0
        self.wire_bytes_total = 0
        self.decoded_bytes_total = 0
        self.transport_errors = 0

    def abs_url(self, path_or_url: str) -> str:
        if path_or_url.startswith(("http://", "https://")):
            return path_or_url
        return self.base_url + (path_or_url if path_or_url.startswith("/") else "/" + path_or_url)

    def _throttle(self) -> None:
        if self.delay <= 0 or self._last_request_at <= 0:
            return
        wait = self.delay - (time.monotonic() - self._last_request_at)
        if wait > 0:
            time.sleep(wait)

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[bytes] = None,
        accept: str = "*/*",
    ) -> HttpResponse:
        url = self.abs_url(path_or_url)
        req_headers = {
            "User-Agent": self.user_agent,
            "Accept": accept,
            "Accept-Encoding": "gzip",
        }
        if headers:
            req_headers.update(headers)
        self._throttle()
        req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
        t0 = time.monotonic()
        self.request_count += 1
        raw = b""
        resp_headers: Dict[str, str] = {}
        status = 0
        err = ""
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                status = resp.getcode()
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                raw = resp.read(self.max_bytes + 1)
        except urllib.error.HTTPError as exc:
            status = exc.code
            resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            try:
                raw = exc.read(self.max_bytes + 1)
            except Exception:
                raw = b""
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            self.transport_errors += 1
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        self._last_request_at = time.monotonic()

        if len(raw) > self.max_bytes:
            raw = raw[: self.max_bytes]
            err = (err + "; " if err else "") + f"truncated_at_{self.max_bytes}_bytes"

        wire_len = len(raw)
        decoded = raw
        if raw and resp_headers.get("content-encoding", "").lower() == "gzip":
            try:
                decoded = gzip.decompress(raw)
            except Exception as exc:
                err = (err + "; " if err else "") + f"gzip_error: {exc}"
                decoded = raw

        self.wire_bytes_total += wire_len
        self.decoded_bytes_total += len(decoded)
        return HttpResponse(
            url=url,
            status=status,
            headers=resp_headers,
            body_bytes=decoded,
            wire_bytes=wire_len,
            elapsed_ms=round(elapsed_ms, 2),
            error=err,
        )

    def get(self, path_or_url: str, *, accept: str = "*/*", headers: Optional[Dict[str, str]] = None) -> HttpResponse:
        return self.request("GET", path_or_url, accept=accept, headers=headers)

    def get_follow_redirects(
        self,
        path_or_url: str,
        *,
        max_hops: int = 4,
        accept: str = "*/*",
    ) -> Tuple[HttpResponse, List[Dict[str, Any]]]:
        chain: List[Dict[str, Any]] = []
        current = self.abs_url(path_or_url)
        seen: Set[str] = set()
        for _ in range(max_hops + 1):
            seen.add(current)
            resp = self.get(current, accept=accept)
            if resp.status not in (301, 302, 303, 307, 308):
                return resp, chain
            loc = resp.header("location")
            chain.append({"from": current, "status": resp.status, "to": loc})
            if not loc:
                return resp, chain
            nxt = urllib.parse.urljoin(current, loc)
            if nxt in seen:
                return resp, chain
            current = nxt
        return resp, chain


def has_han(text: str) -> bool:
    return bool(text and HAN_RE.search(text))


def han_count(text: str) -> int:
    return len(HAN_RE.findall(text)) if text else 0


def classify_script(text: str) -> str:
    """Classify short editorial text as han, en, mixed, or empty."""
    cleaned = (text or "").strip()
    if not cleaned:
        return "empty"
    h = han_count(cleaned)
    words = len(ASCII_WORD_RE.findall(cleaned))
    if h > 0 and words == 0:
        return "han"
    if h == 0 and words > 0:
        return "en"
    if h > 0 and words > 0:
        return "mixed" if h >= 2 and words >= 2 else ("han" if h > words else "en")
    return "other"


def parse_iso_dt(value: Optional[str]) -> Optional[datetime]:
    if not value or not isinstance(value, str):
        return None
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def stratified_sample(items: Sequence[str], limit: int) -> List[str]:
    """Deterministic evenly-spaced sample preserving newest/middle/oldest strata."""
    if limit <= 0 or not items:
        return []
    if len(items) <= limit:
        return list(items)
    if limit == 1:
        return [items[0]]
    chosen: List[str] = []
    seen: Set[str] = set()
    n = len(items)
    for i in range(limit):
        idx = round(i * (n - 1) / (limit - 1))
        val = items[idx]
        if val not in seen:
            seen.add(val)
            chosen.append(val)
    return chosen


def parse_story_sitemap(xml_text: str) -> Tuple[Dict[str, Any], List[Finding]]:
    """Defensively parse /sitemap-stories.xml and extract EN/ZH coverage & hreflang map."""
    findings: List[Finding] = []
    result: Dict[str, Any] = {
        "total_locs": 0,
        "unique_locs": 0,
        "duplicate_locs": [],
        "zh_entries": {},
        "en_entries": {},
        "non_story_locs": [],
        "malformed_ids": [],
        "invalid_lastmod": [],
        "zh_only_ids": [],
        "en_only_ids": [],
        "paired_ids": [],
        "zh_only_with_en_hreflang": [],
        "paired_hreflang_issues": [],
        "lastmod_oldest": None,
        "lastmod_newest": None,
    }
    if DTD_OR_ENTITY_RE.search(xml_text):
        findings.append(
            Finding("ERROR", "layer1_sitemap", "SITEMAP_UNSAFE_XML", "Story sitemap contains forbidden DOCTYPE or ENTITY declaration")
        )
        return result, findings

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        findings.append(Finding("ERROR", "layer1_sitemap", "SITEMAP_PARSE_ERROR", f"Failed to parse sitemap-stories.xml: {exc}"))
        return result, findings

    locs_seen: Counter = Counter()
    zh_entries: Dict[str, Dict[str, Any]] = {}
    en_entries: Dict[str, Dict[str, Any]] = {}
    lastmods: List[datetime] = []

    for url_el in root.findall("s:url", SITEMAP_NS):
        loc_el = url_el.find("s:loc", SITEMAP_NS)
        if loc_el is None or not loc_el.text:
            continue
        loc = loc_el.text.strip()
        locs_seen[loc] += 1
        lm_el = url_el.find("s:lastmod", SITEMAP_NS)
        lastmod = lm_el.text.strip() if lm_el is not None and lm_el.text else None
        if lastmod:
            dt = parse_iso_dt(lastmod)
            if dt is None:
                result["invalid_lastmod"].append({"loc": loc, "lastmod": lastmod})
            else:
                lastmods.append(dt)
        alts: Dict[str, str] = {}
        for link_el in url_el.findall("x:link", SITEMAP_NS):
            hl = link_el.attrib.get("hreflang", "").strip()
            href = link_el.attrib.get("href", "").strip()
            if hl and href:
                alts[hl] = href

        parsed = urllib.parse.urlparse(loc)
        path = parsed.path
        if path.startswith("/en/story/"):
            sid = path[len("/en/story/") :].strip("/")
            if not UUID_RE.match(sid):
                result["malformed_ids"].append({"loc": loc, "id": sid})
                continue
            en_entries[sid] = {"loc": loc, "lastmod": lastmod, "alts": alts}
        elif path.startswith("/story/"):
            sid = path[len("/story/") :].strip("/")
            if not UUID_RE.match(sid):
                result["malformed_ids"].append({"loc": loc, "id": sid})
                continue
            zh_entries[sid] = {"loc": loc, "lastmod": lastmod, "alts": alts}
        else:
            result["non_story_locs"].append(loc)

    dups = sorted(loc for loc, cnt in locs_seen.items() if cnt > 1)
    result["total_locs"] = sum(locs_seen.values())
    result["unique_locs"] = len(locs_seen)
    result["duplicate_locs"] = dups
    result["zh_entries"] = zh_entries
    result["en_entries"] = en_entries

    zh_ids = set(zh_entries.keys())
    en_ids = set(en_entries.keys())
    # Order paired & zh_only newest-first by lastmod (then id for determinism)
    def _sort_key(sid: str, table: Dict[str, Dict[str, Any]]) -> Tuple[str, str]:
        return (table[sid].get("lastmod") or "", sid)

    paired = sorted(zh_ids & en_ids, key=lambda sid: _sort_key(sid, zh_entries), reverse=True)
    zh_only = sorted(zh_ids - en_ids, key=lambda sid: _sort_key(sid, zh_entries), reverse=True)
    en_only = sorted(en_ids - zh_ids, key=lambda sid: _sort_key(sid, en_entries), reverse=True)
    result["paired_ids"] = paired
    result["zh_only_ids"] = zh_only
    result["en_only_ids"] = en_only

    if lastmods:
        result["lastmod_oldest"] = min(lastmods).isoformat()
        result["lastmod_newest"] = max(lastmods).isoformat()

    if dups:
        findings.append(
            Finding("ERROR", "layer1_sitemap", "SITEMAP_DUPLICATE_LOC", f"{len(dups)} duplicate <loc> entries in sitemap-stories.xml", evidence={"sample": dups[:5]})
        )
    if result["malformed_ids"]:
        findings.append(
            Finding("ERROR", "layer1_sitemap", "SITEMAP_MALFORMED_UUID", f"{len(result['malformed_ids'])} non-UUID story IDs in sitemap-stories.xml", evidence={"sample": result["malformed_ids"][:5]})
        )
    if result["invalid_lastmod"]:
        findings.append(
            Finding("WARN", "layer1_sitemap", "SITEMAP_INVALID_LASTMOD", f"{len(result['invalid_lastmod'])} invalid lastmod timestamps in sitemap-stories.xml", evidence={"sample": result["invalid_lastmod"][:5]})
        )
    if en_only:
        findings.append(
            Finding("WARN", "layer1_sitemap", "SITEMAP_EN_ONLY_STORIES", f"{len(en_only)} EN-only stories lack ZH counterparts in sitemap-stories.xml", evidence={"sample": en_only[:5]})
        )

    zh_only_with_en_alt: List[str] = []
    for sid in zh_only:
        alts = zh_entries[sid]["alts"]
        if "en" in alts or "x-default" in alts:
            zh_only_with_en_alt.append(sid)
    result["zh_only_with_en_hreflang"] = zh_only_with_en_alt
    if zh_only_with_en_alt:
        findings.append(
            Finding(
                "ERROR",
                "layer1_sitemap",
                "SITEMAP_BROKEN_HREFLANG_ON_ZH_ONLY",
                f"{len(zh_only_with_en_alt)} ZH-only sitemap stories declare hreflang=en/x-default without an EN <loc>",
                evidence={"sample": zh_only_with_en_alt[:5]},
            )
        )

    hreflang_issues: List[Dict[str, Any]] = []
    for sid in paired:
        z_entry = zh_entries[sid]
        e_entry = en_entries[sid]
        expected = {
            "zh-CN": z_entry["loc"],
            "en": e_entry["loc"],
            "x-default": e_entry["loc"],
        }
        if z_entry["alts"] != expected or e_entry["alts"] != expected:
            hreflang_issues.append({"storyId": sid, "zh_alts": z_entry["alts"], "en_alts": e_entry["alts"]})
    result["paired_hreflang_issues"] = hreflang_issues
    if hreflang_issues:
        findings.append(
            Finding(
                "ERROR",
                "layer1_sitemap",
                "SITEMAP_HREFLANG_ASYMMETRY",
                f"{len(hreflang_issues)} paired stories have asymmetric or incomplete hreflang clusters",
                evidence={"sample": hreflang_issues[:5]},
            )
        )

    if zh_ids:
        coverage_pct = round(100.0 * len(paired) / len(zh_ids), 1)
        result["en_coverage_pct"] = coverage_pct
        if zh_only:
            sev = "WARN" if coverage_pct >= 50.0 else "ERROR"
            findings.append(
                Finding(
                    sev,
                    "layer1_sitemap",
                    "SITEMAP_EN_STORY_GAP",
                    f"{len(zh_only)}/{len(zh_ids)} ZH stories ({100.0 - coverage_pct:.1f}%) are absent from EN entries in sitemap-stories.xml (paired={len(paired)}, EN coverage={coverage_pct}%)",
                    evidence={"zh_total": len(zh_ids), "en_total": len(en_ids), "zh_only": len(zh_only), "en_coverage_pct": coverage_pct, "sample_zh_only": zh_only[:8]},
                )
            )
    else:
        result["en_coverage_pct"] = 0.0

    return result, findings


def analyze_hot_topics(
    zh_payload: Dict[str, Any],
    en_payload: Dict[str, Any],
    en_minimal_payload: Optional[Dict[str, Any]],
    sitemap_zh_ids: Set[str],
    sitemap_en_ids: Set[str],
) -> Tuple[Dict[str, Any], List[Finding]]:
    """Compare bilingual hot-topic lists for rank gaps, count drift, and sitemap coverage."""
    findings: List[Finding] = []
    zh_items = zh_payload.get("items") if isinstance(zh_payload.get("items"), list) else []
    en_items = en_payload.get("items") if isinstance(en_payload.get("items"), list) else []

    zh_by_id = {it["storyId"]: it for it in zh_items if isinstance(it, dict) and it.get("storyId")}
    en_by_id = {it["storyId"]: it for it in en_items if isinstance(it, dict) and it.get("storyId")}

    zh_ranks = sorted(it.get("rank") for it in zh_items if isinstance(it.get("rank"), int))
    en_ranks = sorted(it.get("rank") for it in en_items if isinstance(it.get("rank"), int))
    zh_expected = list(range(1, len(zh_items) + 1)) if zh_items else []
    en_expected = list(range(1, max(en_ranks) + 1)) if en_ranks else []
    en_missing_ranks = sorted(set(en_expected) - set(en_ranks)) if en_expected else []
    zh_missing_ranks = sorted(set(range(1, max(zh_ranks) + 1)) - set(zh_ranks)) if zh_ranks else []

    omitted_in_en = [
        {"rank": it.get("rank"), "storyId": it.get("storyId"), "title": it.get("title", "")[:80]}
        for it in zh_items
        if it.get("storyId") and it["storyId"] not in en_by_id
    ]
    rank_mismatches = []
    src_name_shrinks = []
    count_mismatches = []
    missing_from_zh_sitemap = []
    missing_from_en_sitemap = []
    locale_link_issues = []

    for label, items, expected_prefix, sm_ids in (
        ("zh", zh_items, "/story/", sitemap_zh_ids),
        ("en", en_items, "/en/story/", sitemap_en_ids),
    ):
        for it in items:
            sid = it.get("storyId", "")
            if not sid:
                continue
            src_cnt = it.get("sourceCount")
            part_cnt = it.get("participantCount")
            src_names = it.get("sourceNames") if isinstance(it.get("sourceNames"), list) else []
            if isinstance(src_cnt, int) and len(src_names) != src_cnt:
                count_mismatches.append(
                    {"lang": label, "rank": it.get("rank"), "storyId": sid, "sourceCount": src_cnt, "len_sourceNames": len(src_names), "sourceNames": src_names}
                )
            if isinstance(src_cnt, int) and isinstance(part_cnt, int) and part_cnt != src_cnt:
                count_mismatches.append(
                    {"lang": label, "rank": it.get("rank"), "storyId": sid, "sourceCount": src_cnt, "participantCount": part_cnt}
                )
            if sm_ids and sid not in sm_ids:
                if label == "zh":
                    missing_from_zh_sitemap.append({"rank": it.get("rank"), "storyId": sid})
                else:
                    missing_from_en_sitemap.append({"rank": it.get("rank"), "storyId": sid})
            story_link = ((it.get("links") or {}).get("story") or "") if isinstance(it.get("links"), dict) else ""
            if story_link:
                path = urllib.parse.urlparse(story_link).path
                if label == "en" and not path.startswith("/en/story/"):
                    locale_link_issues.append({"lang": label, "storyId": sid, "links.story": story_link})
                elif label == "zh" and not path.startswith("/story/"):
                    locale_link_issues.append({"lang": label, "storyId": sid, "links.story": story_link})

    for sid, z in zh_by_id.items():
        e = en_by_id.get(sid)
        if not e:
            continue
        if z.get("rank") != e.get("rank"):
            rank_mismatches.append({"storyId": sid, "zh_rank": z.get("rank"), "en_rank": e.get("rank")})
        z_names = z.get("sourceNames") if isinstance(z.get("sourceNames"), list) else []
        e_names = e.get("sourceNames") if isinstance(e.get("sourceNames"), list) else []
        if len(e_names) < len(z_names):
            src_name_shrinks.append(
                {
                    "storyId": sid,
                    "rank": z.get("rank"),
                    "sourceCount": z.get("sourceCount"),
                    "zh_sourceNames": z_names,
                    "en_sourceNames": e_names,
                }
            )

    minimal_drift = False
    if isinstance(en_minimal_payload, dict):
        min_items = en_minimal_payload.get("items") if isinstance(en_minimal_payload.get("items"), list) else []
        min_ids = [it.get("storyId") for it in min_items if isinstance(it, dict)]
        full_ids = [it.get("storyId") for it in en_items if isinstance(it, dict)]
        if min_ids != full_ids:
            minimal_drift = True
            findings.append(
                Finding("ERROR", "layer2_hot_topics", "HOT_MINIMAL_DRIFT", "hot-topics fields=minimal storyId order diverges from default response", evidence={"default": full_ids, "minimal": min_ids})
            )

    if zh_missing_ranks:
        findings.append(
            Finding("WARN", "layer2_hot_topics", "HOT_ZH_RANK_GAP", f"ZH hot-topics has non-contiguous ranks {zh_ranks} (missing {zh_missing_ranks})")
        )
    if en_missing_ranks or omitted_in_en:
        findings.append(
            Finding(
                "WARN",
                "layer2_hot_topics",
                "HOT_EN_RANK_GAP",
                f"EN hot-topics returns {len(en_items)}/{len(zh_items)} entries with ranks {en_ranks} (missing {en_missing_ranks})",
                evidence={"en_ranks": en_ranks, "missing_ranks": en_missing_ranks, "omitted_in_en": omitted_in_en},
            )
        )
    if rank_mismatches:
        findings.append(
            Finding("ERROR", "layer2_hot_topics", "HOT_RANK_MISMATCH", f"{len(rank_mismatches)} shared stories have mismatched EN vs ZH ranks", evidence={"items": rank_mismatches})
        )
    if count_mismatches:
        findings.append(
            Finding(
                "WARN",
                "layer2_hot_topics",
                "HOT_SOURCE_COUNT_NAMES_MISMATCH",
                f"{len(count_mismatches)} hot-topic entries have sourceCount != len(sourceNames) or participantCount mismatch",
                evidence={"items": count_mismatches},
            )
        )
    if missing_from_zh_sitemap:
        findings.append(
            Finding("WARN", "layer1_sitemap", "HOT_ZH_NOT_IN_SITEMAP", f"{len(missing_from_zh_sitemap)} active ZH hot topics are missing from sitemap-stories.xml", evidence={"items": missing_from_zh_sitemap})
        )
    if missing_from_en_sitemap:
        findings.append(
            Finding("WARN", "layer1_sitemap", "HOT_EN_NOT_IN_SITEMAP", f"{len(missing_from_en_sitemap)} active EN hot topics are missing from EN entries in sitemap-stories.xml", evidence={"items": missing_from_en_sitemap})
        )
    if locale_link_issues:
        findings.append(
            Finding("ERROR", "layer2_hot_topics", "HOT_LOCALE_LINK_MISMATCH", f"{len(locale_link_issues)} hot-topic links.story URLs have wrong locale prefix", evidence={"items": locale_link_issues})
        )

    summary = {
        "zh_count": len(zh_items),
        "en_count": len(en_items),
        "zh_ranks": zh_ranks,
        "en_ranks": en_ranks,
        "en_missing_ranks": en_missing_ranks,
        "omitted_in_en": omitted_in_en,
        "src_name_shrinks": src_name_shrinks,
        "count_mismatches": count_mismatches,
        "missing_from_zh_sitemap": missing_from_zh_sitemap,
        "missing_from_en_sitemap": missing_from_en_sitemap,
        "minimal_drift": minimal_drift,
        "zh_expected_contiguous": zh_ranks == zh_expected,
    }
    return summary, findings


def analyze_story_pair(
    story_id: str,
    group: str,
    zh_payload: Optional[Dict[str, Any]],
    en_payload: Optional[Dict[str, Any]],
    zh_status: int,
    en_status: int,
    zh_redirects: List[Dict[str, Any]],
    en_redirects: List[Dict[str, Any]],
) -> Tuple[Dict[str, Any], List[Finding]]:
    """Validate internal invariants and bilingual alignment for a single story cluster."""
    findings: List[Finding] = []
    rec: Dict[str, Any] = {
        "storyId": story_id,
        "group": group,
        "zh_status": zh_status,
        "en_status": en_status,
        "zh_redirects": zh_redirects,
        "en_redirects": en_redirects,
        "issues": [],
    }

    if zh_status != 200 or not isinstance(zh_payload, dict) or not isinstance(zh_payload.get("story"), dict):
        findings.append(Finding("ERROR", "layer3_cluster", "STORY_ZH_FETCH_FAIL", f"ZH story {story_id} returned HTTP {zh_status} or invalid payload", target=story_id))
        rec["issues"].append("zh_fetch_fail")
        return rec, findings

    zh_story = zh_payload["story"]
    en_story = en_payload["story"] if en_status == 200 and isinstance(en_payload, dict) and isinstance(en_payload.get("story"), dict) else None

    if en_story is None:
        if group == "zh_only" and en_status == 404:
            findings.append(Finding("INFO", "layer3_cluster", "STORY_EN_UNTRANSLATED_404", f"ZH-only story {story_id} returns HTTP 404 for lang=en (no translated edition yet)", target=story_id))
            rec["issues"].append("en_untranslated_404")
        else:
            findings.append(Finding("ERROR", "layer3_cluster", "STORY_EN_FETCH_FAIL", f"EN story {story_id} ({group}) returned HTTP {en_status} while ZH returned 200", target=story_id))
            rec["issues"].append("en_fetch_fail")

    for lang, payload, story in (("zh", zh_payload, zh_story), ("en", en_payload, en_story)):
        if story is None or payload is None:
            continue
        if payload.get("schemaVersion") != 1:
            findings.append(Finding("ERROR", "layer3_cluster", "STORY_SCHEMA_VERSION", f"{lang} story {story_id} has schemaVersion={payload.get('schemaVersion')}", target=story_id))
        pid = story.get("publicId", "")
        redirects = zh_redirects if lang == "zh" else en_redirects
        if pid != story_id and not redirects:
            findings.append(Finding("ERROR", "layer3_cluster", "STORY_PUBLIC_ID_MISMATCH", f"{lang} story {story_id} returned mismatched publicId={pid} without redirect", target=story_id))
        st_status = story.get("status")
        if st_status not in VALID_STORY_STATUSES:
            findings.append(Finding("WARN", "layer3_cluster", "STORY_UNKNOWN_STATUS", f"{lang} story {story_id} has unexpected status={st_status!r}", target=story_id))

        reports = story.get("reports") if isinstance(story.get("reports"), list) else []
        rep_count = story.get("reportCount")
        src_count = story.get("sourceCount")
        timeline_capped = False
        if isinstance(rep_count, int) and rep_count != len(reports):
            if rep_count > DOCUMENTED_TIMELINE_CAP and len(reports) == DOCUMENTED_TIMELINE_CAP:
                timeline_capped = True
                findings.append(
                    Finding(
                        "INFO",
                        "layer3_cluster",
                        "STORY_TIMELINE_CAPPED",
                        f"{lang} story {story_id} reportCount={rep_count} exceeds documented {DOCUMENTED_TIMELINE_CAP}-report timeline cap (returned {len(reports)})",
                        target=story_id,
                    )
                )
            else:
                findings.append(
                    Finding("ERROR", "layer3_cluster", "STORY_REPORT_COUNT_MISMATCH", f"{lang} story {story_id} reportCount={rep_count} != len(reports)={len(reports)}", target=story_id)
                )
                rec["issues"].append(f"{lang}_report_count_mismatch")

        rep_ids = [r.get("id") for r in reports if isinstance(r, dict) and r.get("id")]
        dup_rep_ids = [rid for rid, c in Counter(rep_ids).items() if c > 1]
        if dup_rep_ids:
            findings.append(
                Finding("ERROR", "layer3_cluster", "STORY_DUP_REPORT_ID", f"{lang} story {story_id} has duplicate report IDs: {dup_rep_ids}", target=story_id)
            )
            rec["issues"].append(f"{lang}_dup_report_id")

        orig_urls = [
            (r.get("links") or {}).get("original")
            for r in reports
            if isinstance(r, dict) and isinstance(r.get("links"), dict) and (r.get("links") or {}).get("original")
        ]
        dup_orig = [u for u, c in Counter(orig_urls).items() if c > 1]
        if dup_orig:
            findings.append(
                Finding("WARN", "layer3_cluster", "STORY_DUP_ORIGINAL_URL", f"{lang} story {story_id} contains duplicate original article URLs inside one cluster", target=story_id, evidence={"sample": dup_orig[:3]})
            )

        src_names = [
            (r.get("source") or {}).get("name", "")
            for r in reports
            if isinstance(r, dict) and isinstance(r.get("source"), dict)
        ]
        unique_srcs = {n for n in src_names if n}
        if isinstance(src_count, int) and len(unique_srcs) != src_count:
            sev = "WARN" if lang == "en" else "ERROR"
            findings.append(
                Finding(
                    sev,
                    "layer3_cluster",
                    "STORY_SOURCE_COUNT_DRIFT",
                    f"{lang} story {story_id} sourceCount={src_count} != distinct reports[].source.name={len(unique_srcs)}",
                    target=story_id,
                    evidence={"sourceCount": src_count, "unique_sources": sorted(unique_srcs)},
                )
            )
            rec["issues"].append(f"{lang}_source_count_drift")

        dts: List[datetime] = []
        unsorted = False
        prev_dt: Optional[datetime] = None
        for r in reports:
            dt = parse_iso_dt(r.get("publishedAt"))
            if dt is None:
                continue
            if prev_dt is not None and dt > prev_dt:
                unsorted = True
            prev_dt = dt
            dts.append(dt)
        if unsorted:
            findings.append(
                Finding("ERROR", "layer3_cluster", "STORY_TIMELINE_UNSORTED", f"{lang} story {story_id} reports[] are not sorted descending by publishedAt", target=story_id)
            )
            rec["issues"].append(f"{lang}_timeline_unsorted")

        first_dt = parse_iso_dt(story.get("firstReportAt"))
        latest_dt = parse_iso_dt(story.get("latestAt"))
        if dts:
            min_dt, max_dt = min(dts), max(dts)
            if first_dt and not timeline_capped and abs((first_dt - min_dt).total_seconds()) > 2:
                findings.append(
                    Finding("WARN", "layer3_cluster", "STORY_FIRST_AT_DRIFT", f"{lang} story {story_id} firstReportAt={story.get('firstReportAt')} != min(reports.publishedAt)={min_dt.isoformat()}", target=story_id)
                )
            if latest_dt and abs((latest_dt - max_dt).total_seconds()) > 2:
                findings.append(
                    Finding("WARN", "layer3_cluster", "STORY_LATEST_AT_DRIFT", f"{lang} story {story_id} latestAt={story.get('latestAt')} != max(reports.publishedAt)={max_dt.isoformat()}", target=story_id)
                )

        latest_str = (story.get("latest") or "").strip()
        if reports and latest_str:
            top_title = (reports[0].get("title") or "").strip()
            if top_title and latest_str != top_title:
                findings.append(
                    Finding("INFO", "layer3_cluster", "STORY_LATEST_TITLE_DIFF", f"{lang} story {story_id} latest differs from reports[0].title", target=story_id)
                )

        digest = story.get("digest")
        digest_updated = story.get("digestUpdatedAt")
        if (digest is None) != (digest_updated is None):
            findings.append(
                Finding("ERROR", "layer3_cluster", "STORY_DIGEST_COUPLING", f"{lang} story {story_id} has inconsistent digest/digestUpdatedAt coupling", target=story_id)
            )
        elif digest_updated and latest_dt:
            d_dt = parse_iso_dt(digest_updated)
            if d_dt and latest_dt > d_dt and (latest_dt - d_dt).total_seconds() > 3600:
                findings.append(
                    Finding(
                        "INFO",
                        "layer3_cluster",
                        "STORY_DIGEST_STALE",
                        f"{lang} story {story_id} digest lags latest report by {int((latest_dt - d_dt).total_seconds() // 60)} min",
                        target=story_id,
                    )
                )

        related = story.get("related") if isinstance(story.get("related"), list) else []
        rel_ids = []
        for rel in related:
            rid = rel.get("publicId") or rel.get("storyId") or "" if isinstance(rel, dict) else (rel if isinstance(rel, str) else "")
            if rid:
                rel_ids.append(rid)
                if rid == pid:
                    findings.append(Finding("ERROR", "layer3_cluster", "STORY_RELATED_SELF_LOOP", f"{lang} story {story_id} lists itself in related[]", target=story_id))
                elif not UUID_RE.match(rid):
                    findings.append(Finding("WARN", "layer3_cluster", "STORY_RELATED_BAD_UUID", f"{lang} story {story_id} has non-UUID related id {rid!r}", target=story_id))
        if len(rel_ids) != len(set(rel_ids)):
            findings.append(Finding("WARN", "layer3_cluster", "STORY_RELATED_DUP", f"{lang} story {story_id} has duplicate related[] entries", target=story_id))

        aihot_link = (story.get("links") or {}).get("aihot", "") if isinstance(story.get("links"), dict) else ""
        if aihot_link:
            path = urllib.parse.urlparse(aihot_link).path
            if lang == "en" and not path.startswith("/en/story/"):
                findings.append(Finding("ERROR", "layer3_cluster", "STORY_LINK_LOCALE", f"en story {story_id} links.aihot lacks /en/story/ prefix: {aihot_link}", target=story_id))
            elif lang == "zh" and not path.startswith("/story/"):
                findings.append(Finding("ERROR", "layer3_cluster", "STORY_LINK_LOCALE", f"zh story {story_id} links.aihot lacks /story/ prefix: {aihot_link}", target=story_id))

        for r in reports:
            rl = ((r.get("links") or {}).get("aihot") or "") if isinstance(r, dict) and isinstance(r.get("links"), dict) else ""
            if rl:
                rp = urllib.parse.urlparse(rl).path
                if lang == "en" and not rp.startswith("/en/items/"):
                    findings.append(Finding("ERROR", "layer3_cluster", "REPORT_LINK_LOCALE", f"en story {story_id} report {r.get('id')} links.aihot lacks /en/items/: {rl}", target=story_id))
                    break
                if lang == "zh" and not rp.startswith("/items/"):
                    findings.append(Finding("ERROR", "layer3_cluster", "REPORT_LINK_LOCALE", f"zh story {story_id} report {r.get('id')} links.aihot lacks /items/: {rl}", target=story_id))
                    break

    rec["zh_title"] = zh_story.get("title", "")
    rec["zh_report_count"] = zh_story.get("reportCount")
    rec["zh_source_count"] = zh_story.get("sourceCount")
    rec["zh_digest_present"] = zh_story.get("digest") is not None
    rec["zh_status_value"] = zh_story.get("status")
    rec["zh_storyline_len"] = len(zh_story.get("storyline") or []) if isinstance(zh_story.get("storyline"), list) else 0
    rec["zh_related_len"] = len(zh_story.get("related") or []) if isinstance(zh_story.get("related"), list) else 0
    rec["latestAt"] = zh_story.get("latestAt")

    if en_story is not None:
        rec["en_title"] = en_story.get("title", "")
        rec["en_report_count"] = en_story.get("reportCount")
        rec["en_source_count"] = en_story.get("sourceCount")
        rec["en_digest_present"] = en_story.get("digest") is not None
        rec["en_status_value"] = en_story.get("status")

        if zh_story.get("status") != en_story.get("status"):
            findings.append(
                Finding("WARN", "layer3_cluster", "STORY_STATUS_DIVERGENCE", f"story {story_id} status differs: zh={zh_story.get('status')} vs en={en_story.get('status')}", target=story_id)
            )
        if zh_story.get("reportCount") != en_story.get("reportCount"):
            findings.append(
                Finding("WARN", "layer3_cluster", "STORY_REPORT_COUNT_DIVERGENCE", f"story {story_id} reportCount differs: zh={zh_story.get('reportCount')} vs en={en_story.get('reportCount')}", target=story_id)
            )

        # Layer 4: Detect source-name collisions between distinct ZH sources -> identical EN source name
        zh_rep_map = {r["id"]: r for r in (zh_story.get("reports") or []) if isinstance(r, dict) and r.get("id")}
        en_to_zh_sources: Dict[str, Set[str]] = defaultdict(set)
        for er in (en_story.get("reports") or []):
            if not isinstance(er, dict) or not er.get("id"):
                continue
            zr = zh_rep_map.get(er["id"])
            if not zr:
                continue
            zn = ((zr.get("source") or {}).get("name") or "").strip()
            en_n = ((er.get("source") or {}).get("name") or "").strip()
            if zn and en_n:
                en_to_zh_sources[en_n].add(zn)
        collisions = {en_n: sorted(zns) for en_n, zns in en_to_zh_sources.items() if len(zns) > 1}
        rec["source_name_collisions"] = collisions
        if collisions:
            findings.append(
                Finding(
                    "WARN",
                    "layer2_hot_topics" if group == "hot" else "layer3_cluster",
                    "SOURCE_NAME_EN_COLLISION",
                    f"story {story_id} maps multiple ZH sources to the same EN source.name: {collisions}",
                    target=story_id,
                    evidence={"collisions": collisions},
                )
            )

        # Layer 4: Split-brain translation check
        en_title_script = classify_script(en_story.get("title", ""))
        en_reports = en_story.get("reports") if isinstance(en_story.get("reports"), list) else []
        en_rep_titles_en = sum(1 for r in en_reports if classify_script(r.get("title", "")) == "en")
        en_rep_titles_han = sum(1 for r in en_reports if classify_script(r.get("title", "")) in ("han", "mixed"))
        en_rep_sum_en = sum(1 for r in en_reports if classify_script(r.get("summary", "")) == "en")
        en_rep_sum_han = sum(1 for r in en_reports if classify_script(r.get("summary", "")) in ("han", "mixed"))
        rec["en_title_script"] = en_title_script
        rec["en_reports_total"] = len(en_reports)
        rec["en_report_titles_en"] = en_rep_titles_en
        rec["en_report_titles_han"] = en_rep_titles_han
        rec["en_report_summaries_en"] = en_rep_sum_en
        rec["en_report_summaries_han"] = en_rep_sum_han

        if en_title_script in ("han", "mixed") and (en_rep_titles_en > 0 or en_rep_sum_en > 0):
            rec["split_brain"] = "zh_title_with_en_reports"
            findings.append(
                Finding(
                    "WARN",
                    "layer4_translation",
                    "STORY_EN_SPLIT_BRAIN",
                    f"EN story {story_id} ({group}) has untranslated Han title while {en_rep_titles_en}/{len(en_reports)} report titles and {en_rep_sum_en}/{len(en_reports)} summaries are English",
                    target=story_id,
                    evidence={"en_title": en_story.get("title", "")[:80], "en_report_titles_en": en_rep_titles_en, "total_reports": len(en_reports)},
                )
            )
        elif en_title_script == "en" and en_rep_titles_han > 0:
            rec["split_brain"] = "en_title_with_zh_reports"
            findings.append(
                Finding(
                    "INFO",
                    "layer4_translation",
                    "STORY_EN_PARTIAL_REPORTS",
                    f"EN story {story_id} ({group}) has English title but {en_rep_titles_han}/{len(en_reports)} report titles still contain Han",
                    target=story_id,
                )
            )
        elif en_title_script in ("han", "mixed"):
            rec["split_brain"] = "fully_untranslated_en"
        else:
            rec["split_brain"] = "none"

        # Untranslated EN source names
        han_en_sources = sorted({((r.get("source") or {}).get("name") or "") for r in en_reports if has_han((r.get("source") or {}).get("name") or "")})
        if han_en_sources:
            rec["han_en_sources"] = han_en_sources
            findings.append(
                Finding("INFO", "layer4_translation", "STORY_EN_SOURCE_HAN", f"EN story {story_id} contains Han source names: {han_en_sources}", target=story_id)
            )

    return rec, findings


class _StoryMetaParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._in_title = False
        self.title_parts: List[str] = []
        self.meta_robots = ""
        self.meta_description = ""
        self.canonical = ""
        self.hreflangs: Dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        a = {k.lower(): (v or "") for k, v in attrs}
        if t == "title":
            self._in_title = True
        elif t == "meta":
            name = a.get("name", "").lower()
            if name == "robots" and not self.meta_robots:
                self.meta_robots = a.get("content", "").strip()
            elif name == "description" and not self.meta_description:
                self.meta_description = a.get("content", "").strip()
        elif t == "link":
            rel = {x.strip().lower() for x in a.get("rel", "").split()}
            href = a.get("href", "").strip()
            if "canonical" in rel and not self.canonical:
                self.canonical = href
            elif "alternate" in rel and a.get("hreflang"):
                self.hreflangs[a["hreflang"].strip()] = href

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)

    @property
    def title(self) -> str:
        return html.unescape("".join(self.title_parts)).strip()


def parse_story_html_meta(html_text: str) -> Dict[str, Any]:
    parser = _StoryMetaParser()
    try:
        parser.feed(html_text)
    except Exception:
        pass
    title = parser.title
    # Strip site brand suffix before script detection
    clean_title = re.sub(r"\s*[·|—-]\s*(?:FinHot|金融热榜)\s*$", "", title)
    desc = html.unescape(parser.meta_description).strip()
    return {
        "title": title,
        "title_script": classify_script(clean_title),
        "description_script": classify_script(desc),
        "meta_robots": parser.meta_robots,
        "is_noindex": "noindex" in parser.meta_robots.lower(),
        "canonical": parser.canonical,
        "hreflangs": parser.hreflangs,
    }


def _parse_mcp_payload(resp: HttpResponse) -> Optional[Dict[str, Any]]:
    raw = resp.text.strip()
    if not raw:
        return None
    if raw.startswith("{"):
        return resp.json_body()
    for line in raw.splitlines():
        if line.startswith("data:"):
            s = line[5:].strip()
            try:
                obj = json.loads(s)
                if isinstance(obj, dict):
                    return obj
            except Exception:
                continue
    return None


def analyze_cross_surface(
    story_id: str,
    lang: str,
    rest_story: Dict[str, Any],
    rest_bytes: int,
    agent_resp: HttpResponse,
    mcp_resp: Optional[HttpResponse],
) -> Tuple[Dict[str, Any], List[Finding]]:
    findings: List[Finding] = []
    rest_title = (rest_story.get("title") or "").strip()
    rest_rep_count = rest_story.get("reportCount")
    rest_src_count = rest_story.get("sourceCount")
    rest_item_ids = {
        r.get("id") for r in (rest_story.get("reports") or []) if isinstance(r, dict) and r.get("id")
    }

    rec: Dict[str, Any] = {
        "storyId": story_id,
        "lang": lang,
        "rest_bytes": rest_bytes,
        "agent_status": agent_resp.status,
        "agent_bytes": len(agent_resp.body_bytes),
    }

    if agent_resp.status != 200:
        findings.append(Finding("ERROR", "layer5_parity", "AGENT_STORY_FAIL", f"Agent Markdown story {story_id} ({lang}) returned HTTP {agent_resp.status}", target=story_id))
    else:
        agent_text = agent_resp.text
        agent_ids = set(ITEM_ID_RE.findall(agent_text))
        rec["agent_title_match"] = rest_title in agent_text if rest_title else False
        rec["agent_item_overlap"] = f"{len(rest_item_ids & agent_ids)}/{len(rest_item_ids)}"
        m_rep = AGENT_REPORT_COUNT_RE.search(agent_text)
        m_src = AGENT_SOURCE_COUNT_RE.search(agent_text)
        if m_rep and isinstance(rest_rep_count, int) and int(m_rep.group(1)) != rest_rep_count:
            findings.append(
                Finding("ERROR", "layer5_parity", "AGENT_REPORT_COUNT_DRIFT", f"Agent MD story {story_id} ({lang}) shows {m_rep.group(1)} reports vs REST {rest_rep_count}", target=story_id)
            )
        if m_src and isinstance(rest_src_count, int) and int(m_src.group(1)) != rest_src_count:
            findings.append(
                Finding("WARN", "layer5_parity", "AGENT_SOURCE_COUNT_DRIFT", f"Agent MD story {story_id} ({lang}) shows {m_src.group(1)} sources vs REST {rest_src_count}", target=story_id)
            )
        if rest_title and rest_title not in agent_text:
            findings.append(
                Finding("WARN", "layer5_parity", "AGENT_TITLE_MISMATCH", f"Agent MD story {story_id} ({lang}) does not contain REST title", target=story_id)
            )
        if rest_item_ids and len(rest_item_ids & agent_ids) != len(rest_item_ids):
            findings.append(
                Finding("WARN", "layer5_parity", "AGENT_TIMELINE_ITEM_DRIFT", f"Agent MD story {story_id} ({lang}) overlaps {len(rest_item_ids & agent_ids)}/{len(rest_item_ids)} REST report IDs", target=story_id)
            )

    if mcp_resp is not None:
        rec["mcp_status"] = mcp_resp.status
        rec["mcp_bytes"] = len(mcp_resp.body_bytes)
        payload = _parse_mcp_payload(mcp_resp)
        if mcp_resp.status != 200 or not payload:
            findings.append(Finding("ERROR", "layer5_parity", "MCP_STORY_FAIL", f"MCP finhot_get_story {story_id} ({lang}) returned HTTP {mcp_resp.status} or unparseable body", target=story_id))
        else:
            res = payload.get("result") or {}
            if res.get("isError"):
                findings.append(Finding("ERROR", "layer5_parity", "MCP_STORY_ERROR", f"MCP finhot_get_story {story_id} ({lang}) returned isError=true", target=story_id))
            else:
                text_blocks = [
                    c.get("text", "") for c in (res.get("content") or []) if isinstance(c, dict) and c.get("type") == "text"
                ]
                mcp_text = "\n".join(text_blocks)
                mcp_ids = set(ITEM_ID_RE.findall(mcp_text))
                rec["mcp_title_match"] = rest_title in mcp_text if rest_title else False
                rec["mcp_item_overlap"] = f"{len(rest_item_ids & mcp_ids)}/{len(rest_item_ids)}"
                if agent_resp.status == 200:
                    rec["mcp_text_matches_agent"] = mcp_text.strip() == agent_resp.text.strip()
                if rest_title and rest_title not in mcp_text:
                    findings.append(Finding("WARN", "layer5_parity", "MCP_TITLE_MISMATCH", f"MCP finhot_get_story {story_id} ({lang}) text does not contain REST title", target=story_id))
                if rest_item_ids and len(rest_item_ids & mcp_ids) != len(rest_item_ids):
                    findings.append(
                        Finding("WARN", "layer5_parity", "MCP_TIMELINE_ITEM_DRIFT", f"MCP finhot_get_story {story_id} ({lang}) overlaps {len(rest_item_ids & mcp_ids)}/{len(rest_item_ids)} REST report IDs", target=story_id)
                    )
                if rest_bytes > 0 and rec["agent_bytes"] > 0:
                    rec["ratio_rest_to_agent"] = round(rest_bytes / rec["agent_bytes"], 2)
                    rec["ratio_mcp_to_agent"] = round(rec["mcp_bytes"] / rec["agent_bytes"], 2)

    return rec, findings


def check_problem_json(
    label: str,
    resp: HttpResponse,
    expected_statuses: Tuple[int, ...],
) -> Tuple[Dict[str, Any], List[Finding]]:
    findings: List[Finding] = []
    ct = resp.header("content-type").lower()
    body = resp.json_body()
    rec = {
        "probe": label,
        "status": resp.status,
        "expected": list(expected_statuses),
        "content_type": ct,
        "has_required_fields": False,
        "leak_detected": False,
    }
    if resp.status >= 500:
        findings.append(Finding("ERROR", "layer6_errors", "STORY_ERROR_5XX", f"Probe {label} triggered HTTP {resp.status}", target=resp.url))
    elif resp.status not in expected_statuses:
        findings.append(Finding("ERROR", "layer6_errors", "STORY_ERROR_STATUS", f"Probe {label} returned HTTP {resp.status} (expected {expected_statuses})", target=resp.url))
    if "application/problem+json" not in ct:
        findings.append(Finding("WARN", "layer6_errors", "STORY_ERROR_CONTENT_TYPE", f"Probe {label} returned content-type={ct!r}, expected application/problem+json", target=resp.url))
    if isinstance(body, dict):
        req = ("type", "title", "status", "detail")
        rec["has_required_fields"] = all(k in body for k in req)
        if not rec["has_required_fields"]:
            findings.append(Finding("WARN", "layer6_errors", "STORY_ERROR_RFC9457_FIELDS", f"Probe {label} missing RFC 9457 fields: {[k for k in req if k not in body]}", target=resp.url))
    if SECRET_LEAK_RE.search(resp.text):
        rec["leak_detected"] = True
        findings.append(Finding("ERROR", "layer6_errors", "STORY_ERROR_INTERNAL_LEAK", f"Probe {label} leaked internal diagnostic pattern", target=resp.url))
    return rec, findings


def run_audit(
    client: PoliteHttpClient,
    *,
    sample_paired: int = 8,
    sample_zh_only: int = 10,
    sample_html: int = 8,
    sample_cross_surface: int = 4,
    skip_mcp: bool = False,
) -> Dict[str, Any]:
    started_at = datetime.now(timezone.utc).isoformat()
    findings: List[Finding] = []

    # Layer 1: sitemap-stories.xml
    sm_resp = client.get("/sitemap-stories.xml", accept="application/xml, text/xml")
    if sm_resp.status != 200:
        findings.append(Finding("ERROR", "layer1_sitemap", "SITEMAP_HTTP_ERROR", f"sitemap-stories.xml returned HTTP {sm_resp.status}", target=sm_resp.url))
        sitemap_summary: Dict[str, Any] = {"status": sm_resp.status, "zh_entries": {}, "en_entries": {}, "paired_ids": [], "zh_only_ids": []}
    else:
        sitemap_summary, sm_findings = parse_story_sitemap(sm_resp.text)
        sitemap_summary["status"] = sm_resp.status
        sitemap_summary["bytes"] = len(sm_resp.body_bytes)
        findings.extend(sm_findings)

    sitemap_zh_ids = set(sitemap_summary.get("zh_entries", {}).keys())
    sitemap_en_ids = set(sitemap_summary.get("en_entries", {}).keys())

    # Layer 2: hot topics
    ht_zh_resp = client.get("/api/v1/hot-topics?lang=zh", accept="application/json")
    ht_en_resp = client.get("/api/v1/hot-topics?lang=en", accept="application/json")
    ht_en_min_resp = client.get("/api/v1/hot-topics?lang=en&fields=minimal", accept="application/json")
    ht_zh_json = ht_zh_resp.json_body() or {}
    ht_en_json = ht_en_resp.json_body() or {}
    ht_en_min_json = ht_en_min_resp.json_body()
    if ht_zh_resp.status != 200:
        findings.append(Finding("ERROR", "layer2_hot_topics", "HOT_ZH_HTTP_ERROR", f"hot-topics?lang=zh returned HTTP {ht_zh_resp.status}"))
    if ht_en_resp.status != 200:
        findings.append(Finding("ERROR", "layer2_hot_topics", "HOT_EN_HTTP_ERROR", f"hot-topics?lang=en returned HTTP {ht_en_resp.status}"))

    hot_summary, hot_findings = analyze_hot_topics(
        ht_zh_json, ht_en_json, ht_en_min_json, sitemap_zh_ids, sitemap_en_ids
    )
    findings.extend(hot_findings)

    # Layer 3: story cluster sampling (all hot + stratified paired + stratified zh_only)
    targets: List[Tuple[str, str]] = []
    seen_targets: Set[str] = set()
    for it in (ht_zh_json.get("items") or []):
        sid = it.get("storyId")
        if sid and sid not in seen_targets:
            seen_targets.add(sid)
            targets.append((sid, "hot"))

    paired_pool = [sid for sid in sitemap_summary.get("paired_ids", []) if sid not in seen_targets]
    for sid in stratified_sample(paired_pool, sample_paired):
        seen_targets.add(sid)
        targets.append((sid, "paired"))

    zh_only_pool = [sid for sid in sitemap_summary.get("zh_only_ids", []) if sid not in seen_targets]
    for sid in stratified_sample(zh_only_pool, sample_zh_only):
        seen_targets.add(sid)
        targets.append((sid, "zh_only"))

    story_records: List[Dict[str, Any]] = []
    story_cache: Dict[Tuple[str, str], Tuple[HttpResponse, Optional[Dict[str, Any]]]] = {}
    for sid, group in targets:
        zr, zchain = client.get_follow_redirects(f"/api/v1/stories/{sid}?lang=zh", accept="application/json")
        er, echain = client.get_follow_redirects(f"/api/v1/stories/{sid}?lang=en", accept="application/json")
        zj = zr.json_body()
        ej = er.json_body()
        story_cache[(sid, "zh")] = (zr, zj)
        story_cache[(sid, "en")] = (er, ej)
        rec, sf = analyze_story_pair(sid, group, zj, ej, zr.status, er.status, zchain, echain)
        story_records.append(rec)
        findings.extend(sf)

    # Layer 4: HTML indexability & split-brain verification on EN story pages
    html_targets: List[Tuple[str, str]] = []
    for rec in story_records:
        if rec["group"] == "zh_only" and len([x for x in html_targets if x[1] == "zh_only"]) < max(1, sample_html // 2):
            html_targets.append((rec["storyId"], "zh_only"))
    for rec in story_records:
        if rec["group"] in ("hot", "paired") and len(html_targets) < sample_html:
            html_targets.append((rec["storyId"], rec["group"]))

    html_records: List[Dict[str, Any]] = []
    for sid, group in html_targets:
        hr = client.get(f"/en/story/{sid}", accept="text/html")
        meta = parse_story_html_meta(hr.text) if hr.status == 200 else {}
        hrec = {
            "storyId": sid,
            "group": group,
            "status": hr.status,
            "bytes": len(hr.body_bytes),
            **meta,
        }
        html_records.append(hrec)
        if hr.status != 200:
            findings.append(Finding("ERROR", "layer4_translation", "EN_HTML_STATUS", f"/en/story/{sid} ({group}) returned HTTP {hr.status}", target=sid))
        else:
            if group == "zh_only" and meta.get("title_script") in ("han", "mixed") and meta.get("description_script") == "en":
                findings.append(
                    Finding(
                        "WARN",
                        "layer4_translation",
                        "EN_HTML_MIXED_TITLE_DESC",
                        f"/en/story/{sid} (zh_only) renders Chinese <title> with English <meta name=\"description\"> and robots={meta.get('meta_robots')!r}",
                        target=sid,
                        evidence={"title": meta.get("title", "")[:80], "robots": meta.get("meta_robots")},
                    )
                )
            elif group == "paired" and meta.get("is_noindex"):
                findings.append(
                    Finding(
                        "ERROR",
                        "layer4_translation",
                        "PAIRED_EN_STORY_NOINDEX",
                        f"/en/story/{sid} is listed in sitemap-stories.xml yet renders meta robots={meta.get('meta_robots')!r}",
                        target=sid,
                    )
                )

    # Layer 5: Cross-surface parity (REST vs Agent MD vs MCP finhot_get_story)
    cs_targets: List[str] = []
    for rec in story_records:
        if rec["group"] == "hot" and len(cs_targets) < max(1, sample_cross_surface - 1):
            cs_targets.append(rec["storyId"])
    for rec in story_records:
        if rec["group"] == "zh_only" and len(cs_targets) < sample_cross_surface:
            cs_targets.append(rec["storyId"])

    cross_surface_records: List[Dict[str, Any]] = []
    for sid in cs_targets:
        for lang in ("en", "zh"):
            rr, rj = story_cache[(sid, lang)]
            rstory = (rj or {}).get("story")
            if rr.status != 200 or not isinstance(rstory, dict):
                continue
            ar = client.get(f"/api/v1/agent/stories/{sid}?lang={lang}", accept="text/markdown, text/plain")
            mr: Optional[HttpResponse] = None
            if not skip_mcp:
                body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "finhot_get_story",
                            "arguments": {"public_id": sid, "lang": lang},
                        },
                    }
                ).encode("utf-8")
                mr = client.request(
                    "POST",
                    "/api/mcp",
                    body=body,
                    headers={"Content-Type": "application/json"},
                    accept="application/json, text/event-stream",
                )
            crec, cf = analyze_cross_surface(sid, lang, rstory, len(rr.body_bytes), ar, mr)
            cross_surface_records.append(crec)
            findings.extend(cf)

    # Layer 6: Negative boundary probes
    error_probes = [
        ("unknown_uuid", "/api/v1/stories/00000000-0000-4000-8000-000000000000?lang=en", (404,)),
        ("malformed_id", "/api/v1/stories/not-a-valid-uuid?lang=en", (400, 404)),
        (
            "invalid_lang",
            f"/api/v1/stories/{targets[0][0]}?lang=fr" if targets else "/api/v1/stories/00000000-0000-4000-8000-000000000000?lang=fr",
            (400,),
        ),
        (
            "unknown_param",
            f"/api/v1/stories/{targets[0][0]}?unknown_audit_param=1" if targets else "/api/v1/stories/00000000-0000-4000-8000-000000000000?unknown_audit_param=1",
            (400,),
        ),
    ]
    error_records: List[Dict[str, Any]] = []
    for label, path, exp in error_probes:
        resp = client.get(path, accept="application/json, application/problem+json")
        erec, ef = check_problem_json(label, resp, exp)
        error_records.append(erec)
        findings.extend(ef)

    counts = Counter(f.severity for f in findings)
    split_counts = Counter(r.get("split_brain", "none") for r in story_records)
    zh_digest_present = sum(1 for r in story_records if r.get("zh_digest_present"))
    en_digest_present = sum(1 for r in story_records if r.get("en_digest_present"))
    collision_stories = [r["storyId"] for r in story_records if r.get("source_name_collisions")]

    # Strip large raw maps before serializing sitemap summary
    compact_sitemap = {
        k: v for k, v in sitemap_summary.items() if k not in ("zh_entries", "en_entries", "paired_ids", "zh_only_ids")
    }
    compact_sitemap["zh_count"] = len(sitemap_zh_ids)
    compact_sitemap["en_count"] = len(sitemap_en_ids)
    compact_sitemap["paired_count"] = len(sitemap_summary.get("paired_ids", []))
    compact_sitemap["zh_only_count"] = len(sitemap_summary.get("zh_only_ids", []))
    compact_sitemap["en_only_count"] = len(sitemap_summary.get("en_only_ids", []))
    compact_sitemap["zh_only_with_en_hreflang_count"] = len(sitemap_summary.get("zh_only_with_en_hreflang", []))
    compact_sitemap["paired_hreflang_issues_count"] = len(sitemap_summary.get("paired_hreflang_issues", []))

    return {
        "tool": "story-cluster-audit.py",
        "base_url": client.base_url,
        "started_at": started_at,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "http_stats": {
            "requests": client.request_count,
            "wire_bytes": client.wire_bytes_total,
            "decoded_bytes": client.decoded_bytes_total,
            "transport_errors": client.transport_errors,
        },
        "summary": {
            "ERROR": counts.get("ERROR", 0),
            "WARN": counts.get("WARN", 0),
            "INFO": counts.get("INFO", 0),
            "stories_audited": len(story_records),
            "split_brain_counts": dict(split_counts),
            "zh_digest_present": f"{zh_digest_present}/{len(story_records)}",
            "en_digest_present": f"{en_digest_present}/{len(story_records)}",
            "source_name_collision_stories": len(collision_stories),
        },
        "layer1_sitemap": compact_sitemap,
        "layer2_hot_topics": hot_summary,
        "layer3_stories": story_records,
        "layer4_html": html_records,
        "layer5_cross_surface": cross_surface_records,
        "layer6_errors": error_records,
        "findings": [f.to_dict() for f in findings],
    }


def format_text_report(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    s = report["summary"]
    hs = report["http_stats"]
    sm = report["layer1_sitemap"]
    ht = report["layer2_hot_topics"]
    lines.append("# FinHot Story Cluster & Bilingual Graph Audit")
    lines.append("")
    lines.append(f"- Base URL: `{report['base_url']}`")
    lines.append(f"- Window: `{report['started_at']}` -> `{report['finished_at']}`")
    lines.append(
        f"- HTTP: `{hs['requests']}` requests, `{hs['wire_bytes']:,}` wire B, `{hs['decoded_bytes']:,}` decoded B, `{hs['transport_errors']}` transport errors"
    )
    lines.append(
        f"- Findings: **`{s['ERROR']} ERROR`**, **`{s['WARN']} WARN`**, **`{s['INFO']} INFO`**"
    )
    lines.append("")
    lines.append("## Layer 1: Story Sitemap Coverage")
    lines.append(
        f"- `total_locs={sm.get('total_locs')}`, `ZH={sm.get('zh_count')}`, `EN={sm.get('en_count')}`, `paired={sm.get('paired_count')}`, `zh_only={sm.get('zh_only_count')}`, `EN coverage={sm.get('en_coverage_pct')}%`"
    )
    lines.append(
        f"- `zh_only_with_en_hreflang={sm.get('zh_only_with_en_hreflang_count')}`, `paired_hreflang_issues={sm.get('paired_hreflang_issues_count')}`, `duplicates={len(sm.get('duplicate_locs', []))}`"
    )
    lines.append("")
    lines.append("## Layer 2: Hot-Topic Ranking & Source Names")
    lines.append(
        f"- `ZH={ht['zh_count']}` (ranks `{ht['zh_ranks']}`) | `EN={ht['en_count']}` (ranks `{ht['en_ranks']}`, missing `{ht['en_missing_ranks']}`)"
    )
    lines.append(
        f"- `count_mismatches={len(ht['count_mismatches'])}`, `src_name_shrinks={len(ht['src_name_shrinks'])}`, `minimal_drift={ht['minimal_drift']}`"
    )
    lines.append("")
    lines.append("## Layer 3 & 4: Clusters, Split-Brain Translation & HTML")
    lines.append(
        f"- Stories audited: `{s['stories_audited']}` | Digest present: ZH `{s['zh_digest_present']}`, EN `{s['en_digest_present']}`"
    )
    lines.append(
        f"- Split-brain states: `{s['split_brain_counts']}` | Source-name collision stories: `{s['source_name_collision_stories']}`"
    )
    if report["layer4_html"]:
        lines.append("- HTML `/en/story/{id}` sample:")
        for h in report["layer4_html"]:
            lines.append(
                f"  - `{h['storyId'][:8]}` ({h['group']}): HTTP `{h['status']}`, title=`{h.get('title_script')}`, desc=`{h.get('description_script')}`, robots=`{h.get('meta_robots')}`"
            )
    lines.append("")
    lines.append("## Layer 5: Cross-Surface Parity & Byte Comparison")
    for c in report["layer5_cross_surface"]:
        lines.append(
            f"- `{c['storyId'][:8]}` `{c['lang']}`: REST `{c['rest_bytes']}` B | Agent MD `{c['agent_bytes']}` B (overlap `{c.get('agent_item_overlap')}`) | MCP `{c.get('mcp_bytes', 'skip')}` B (overlap `{c.get('mcp_item_overlap', 'skip')}`, exact_md_match=`{c.get('mcp_text_matches_agent', 'skip')}`)"
        )
    lines.append("")
    lines.append("## Findings")
    if not report["findings"]:
        lines.append("- No findings.")
    else:
        for f in sorted(report["findings"], key=lambda x: (-SEV_ORDER.get(x["severity"], 0), x["layer"], x["code"])):
            lines.append(f"- **[{f['severity']}]** `{f['layer']}/{f['code']}`: {f['message']}")
    return "\n".join(lines) + "\n"


def should_fail(report: Dict[str, Any], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    thresh = SEV_ORDER[fail_on.upper()]
    return any(SEV_ORDER.get(f["severity"], 0) >= thresh for f in report["findings"])


def _atomic_write(path: str, content: str) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(content)
    os.replace(tmp, path)


class StoryClusterAuditTests(unittest.TestCase):
    SID_A = "11111111-1111-4111-8111-111111111111"
    SID_B = "22222222-2222-4222-8222-222222222222"
    SID_C = "33333333-3333-4333-8333-333333333333"

    def test_sitemap_clean_and_zh_only_gap(self) -> None:
        xml = f"""<?xml version="1.0" encoding="UTF-8"?>
        <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">
          <url>
            <loc>https://ex.test/story/{self.SID_A}</loc>
            <xhtml:link rel="alternate" hreflang="zh-CN" href="https://ex.test/story/{self.SID_A}"/>
            <xhtml:link rel="alternate" hreflang="en" href="https://ex.test/en/story/{self.SID_A}"/>
            <xhtml:link rel="alternate" hreflang="x-default" href="https://ex.test/en/story/{self.SID_A}"/>
            <lastmod>2026-12-26T10:00:00Z</lastmod>
          </url>
          <url>
            <loc>https://ex.test/en/story/{self.SID_A}</loc>
            <xhtml:link rel="alternate" hreflang="zh-CN" href="https://ex.test/story/{self.SID_A}"/>
            <xhtml:link rel="alternate" hreflang="en" href="https://ex.test/en/story/{self.SID_A}"/>
            <xhtml:link rel="alternate" hreflang="x-default" href="https://ex.test/en/story/{self.SID_A}"/>
            <lastmod>2026-12-26T10:00:00Z</lastmod>
          </url>
          <url>
            <loc>https://ex.test/story/{self.SID_B}</loc>
            <lastmod>2026-12-26T09:00:00Z</lastmod>
          </url>
        </urlset>"""
        res, findings = parse_story_sitemap(xml)
        self.assertEqual(res["paired_ids"], [self.SID_A])
        self.assertEqual(res["zh_only_ids"], [self.SID_B])
        self.assertEqual(res["en_coverage_pct"], 50.0)
        codes = {f.code for f in findings}
        self.assertIn("SITEMAP_EN_STORY_GAP", codes)
        self.assertNotIn("SITEMAP_BROKEN_HREFLANG_ON_ZH_ONLY", codes)
        self.assertNotIn("SITEMAP_HREFLANG_ASYMMETRY", codes)

    def test_sitemap_rejects_doctype(self) -> None:
        xml = '<!DOCTYPE foo [<!ENTITY x "y">]><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"/>'
        _, findings = parse_story_sitemap(xml)
        self.assertTrue(any(f.code == "SITEMAP_UNSAFE_XML" for f in findings))

    def test_sitemap_flags_broken_hreflang_on_zh_only(self) -> None:
        xml = f"""<?xml version="1.0" encoding="UTF-8"?>
        <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">
          <url>
            <loc>https://ex.test/story/{self.SID_B}</loc>
            <xhtml:link rel="alternate" hreflang="en" href="https://ex.test/en/story/{self.SID_B}"/>
          </url>
        </urlset>"""
        _, findings = parse_story_sitemap(xml)
        self.assertTrue(any(f.code == "SITEMAP_BROKEN_HREFLANG_ON_ZH_ONLY" for f in findings))

    def test_hot_topics_rank_gap_and_source_mismatch(self) -> None:
        zh = {
            "items": [
                {"rank": 1, "storyId": self.SID_A, "title": "A", "sourceCount": 2, "participantCount": 2, "sourceNames": ["新浪财经", "财联社"], "links": {"story": f"https://ex.test/story/{self.SID_A}"}},
                {"rank": 2, "storyId": self.SID_B, "title": "B", "sourceCount": 2, "participantCount": 2, "sourceNames": ["甲", "乙"], "links": {"story": f"https://ex.test/story/{self.SID_B}"}},
                {"rank": 3, "storyId": self.SID_C, "title": "C", "sourceCount": 2, "participantCount": 2, "sourceNames": ["丙", "丁"], "links": {"story": f"https://ex.test/story/{self.SID_C}"}},
            ]
        }
        en = {
            "items": [
                {"rank": 1, "storyId": self.SID_A, "title": "A en", "sourceCount": 2, "participantCount": 2, "sourceNames": ["Sina Finance", "CLS"], "links": {"story": f"https://ex.test/en/story/{self.SID_A}"}},
                {"rank": 3, "storyId": self.SID_C, "title": "C en", "sourceCount": 2, "participantCount": 2, "sourceNames": ["SameSource"], "links": {"story": f"https://ex.test/en/story/{self.SID_C}"}},
            ]
        }
        res, findings = analyze_hot_topics(zh, en, en, {self.SID_A, self.SID_B}, {self.SID_A})
        codes = {f.code for f in findings}
        self.assertEqual(res["en_missing_ranks"], [2])
        self.assertIn("HOT_EN_RANK_GAP", codes)
        self.assertIn("HOT_SOURCE_COUNT_NAMES_MISMATCH", codes)
        self.assertIn("HOT_ZH_NOT_IN_SITEMAP", codes)
        self.assertIn("HOT_EN_NOT_IN_SITEMAP", codes)
        self.assertEqual(len(res["src_name_shrinks"]), 1)

    def test_story_pair_clean(self) -> None:
        zh = {
            "schemaVersion": 1,
            "story": {
                "publicId": self.SID_A,
                "title": "某公司宣布复产",
                "status": "active",
                "sourceCount": 2,
                "reportCount": 2,
                "firstReportAt": "2026-12-25T10:00:00.000Z",
                "latestAt": "2026-12-26T10:00:00.000Z",
                "latest": "最新报道",
                "digest": None,
                "digestUpdatedAt": None,
                "links": {"aihot": f"https://ex.test/story/{self.SID_A}"},
                "related": [],
                "reports": [
                    {"id": "r2", "title": "最新报道", "summary": "摘要二", "source": {"name": "新浪财经"}, "publishedAt": "2026-12-26T10:00:00.000Z", "links": {"aihot": "https://ex.test/items/r2", "original": "https://a.example/2"}},
                    {"id": "r1", "title": "早期报道", "summary": "摘要一", "source": {"name": "财联社"}, "publishedAt": "2026-12-25T10:00:00.000Z", "links": {"aihot": "https://ex.test/items/r1", "original": "https://b.example/1"}},
                ],
            },
        }
        en = {
            "schemaVersion": 1,
            "story": {
                "publicId": self.SID_A,
                "title": "Company Announces Restart",
                "status": "active",
                "sourceCount": 2,
                "reportCount": 2,
                "firstReportAt": "2026-12-25T10:00:00.000Z",
                "latestAt": "2026-12-26T10:00:00.000Z",
                "latest": "Latest Report",
                "digest": None,
                "digestUpdatedAt": None,
                "links": {"aihot": f"https://ex.test/en/story/{self.SID_A}"},
                "related": [],
                "reports": [
                    {"id": "r2", "title": "Latest Report", "summary": "Second summary", "source": {"name": "Sina Finance"}, "publishedAt": "2026-12-26T10:00:00.000Z", "links": {"aihot": "https://ex.test/en/items/r2", "original": "https://a.example/2"}},
                    {"id": "r1", "title": "Earlier Report", "summary": "First summary", "source": {"name": "CLS"}, "publishedAt": "2026-12-25T10:00:00.000Z", "links": {"aihot": "https://ex.test/en/items/r1", "original": "https://b.example/1"}},
                ],
            },
        }
        rec, findings = analyze_story_pair(self.SID_A, "paired", zh, en, 200, 200, [], [])
        self.assertEqual(findings, [])
        self.assertEqual(rec["split_brain"], "none")

    def test_story_pair_catches_split_brain_collision_and_invariants(self) -> None:
        zh = {
            "schemaVersion": 1,
            "story": {
                "publicId": self.SID_B,
                "title": "国内核电零碳电力交易迎来首单",
                "status": "active",
                "sourceCount": 2,
                "reportCount": 3,
                "firstReportAt": "2026-12-26T08:00:00.000Z",
                "latestAt": "2026-12-26T10:00:00.000Z",
                "latest": "T1",
                "digest": "only digest",
                "digestUpdatedAt": None,
                "links": {"aihot": f"https://ex.test/story/{self.SID_B}"},
                "related": [self.SID_B],
                "reports": [
                    {"id": "r1", "title": "早期", "summary": "摘要", "source": {"name": "界面新闻"}, "publishedAt": "2026-12-25T10:00:00.000Z", "links": {"aihot": "https://ex.test/items/r1", "original": "https://a.example/1"}},
                    {"id": "r2", "title": "最新", "summary": "摘要", "source": {"name": "界面财联社"}, "publishedAt": "2026-12-26T10:00:00.000Z", "links": {"aihot": "https://ex.test/items/r2", "original": "https://a.example/1"}},
                ],
            },
        }
        en = {
            "schemaVersion": 1,
            "story": {
                "publicId": self.SID_B,
                "title": "国内核电零碳电力交易迎来首单",
                "status": "settled",
                "sourceCount": 2,
                "reportCount": 2,
                "firstReportAt": "2026-12-25T10:00:00.000Z",
                "latestAt": "2026-12-26T10:00:00.000Z",
                "latest": "Latest",
                "digest": None,
                "digestUpdatedAt": None,
                "links": {"aihot": f"https://ex.test/story/{self.SID_B}"},
                "related": [],
                "reports": [
                    {"id": "r2", "title": "First Zero-Carbon Nuclear Deal", "summary": "English summary", "source": {"name": "Jiemian"}, "publishedAt": "2026-12-26T10:00:00.000Z", "links": {"aihot": "https://ex.test/en/items/r2", "original": "https://a.example/1"}},
                    {"id": "r1", "title": "Earlier Nuclear Deal", "summary": "English summary", "source": {"name": "Jiemian"}, "publishedAt": "2026-12-25T10:00:00.000Z", "links": {"aihot": "https://ex.test/en/items/r1", "original": "https://a.example/1"}},
                ],
            },
        }
        rec, findings = analyze_story_pair(self.SID_B, "zh_only", zh, en, 200, 200, [], [])
        codes = {f.code for f in findings}
        self.assertIn("STORY_REPORT_COUNT_MISMATCH", codes)
        self.assertIn("STORY_TIMELINE_UNSORTED", codes)
        self.assertIn("STORY_DIGEST_COUPLING", codes)
        self.assertIn("STORY_RELATED_SELF_LOOP", codes)
        self.assertIn("STORY_LINK_LOCALE", codes)
        self.assertIn("STORY_DUP_ORIGINAL_URL", codes)
        self.assertIn("SOURCE_NAME_EN_COLLISION", codes)
        self.assertIn("STORY_EN_SPLIT_BRAIN", codes)
        self.assertIn("STORY_STATUS_DIVERGENCE", codes)
        self.assertEqual(rec["split_brain"], "zh_title_with_en_reports")

    def test_html_meta_parser_detects_mixed_title_desc(self) -> None:
        doc = """<html><head>
        <title>国内核电零碳电力交易迎来首单 · FinHot</title>
        <meta name="description" content="CGN signed its first wholesale zero-carbon nuclear power contract."/>
        <meta name="robots" content="noindex, follow"/>
        <link rel="canonical" href="https://ex.test/en/story/123"/>
        </head></html>"""
        meta = parse_story_html_meta(doc)
        self.assertEqual(meta["title_script"], "han")
        self.assertEqual(meta["description_script"], "en")
        self.assertTrue(meta["is_noindex"])

    def test_cross_surface_parity_and_drift(self) -> None:
        rest_story = {
            "title": "Sample Story Title",
            "reportCount": 2,
            "sourceCount": 2,
            "reports": [{"id": "id1"}, {"id": "id2"}],
        }
        md = "# FinHot Story: Sample Story Title\n\nDeveloping · 2 reports · 2 sources\n1. [A](https://ex.test/en/items/id1)\n2. [B](https://ex.test/en/items/id2)\n"
        agent_resp = HttpResponse("https://ex.test/agent", 200, {"content-type": "text/markdown"}, md.encode(), len(md), 10.0)
        mcp_body = json.dumps({"result": {"isError": False, "content": [{"type": "text", "text": md}]}}).encode()
        mcp_resp = HttpResponse("https://ex.test/api/mcp", 200, {"content-type": "application/json"}, mcp_body, len(mcp_body), 12.0)
        rec, findings = analyze_cross_surface(self.SID_A, "en", rest_story, 500, agent_resp, mcp_resp)
        self.assertEqual(findings, [])
        self.assertTrue(rec["mcp_text_matches_agent"])

        bad_md = "# FinHot Story: Wrong Title\n\nDeveloping · 5 reports · 1 sources\n1. [A](https://ex.test/en/items/id1)\n"
        bad_agent = HttpResponse("https://ex.test/agent", 200, {"content-type": "text/markdown"}, bad_md.encode(), len(bad_md), 10.0)
        _, bad_findings = analyze_cross_surface(self.SID_A, "en", rest_story, 500, bad_agent, None)
        codes = {f.code for f in bad_findings}
        self.assertIn("AGENT_REPORT_COUNT_DRIFT", codes)
        self.assertIn("AGENT_SOURCE_COUNT_DRIFT", codes)
        self.assertIn("AGENT_TITLE_MISMATCH", codes)
        self.assertIn("AGENT_TIMELINE_ITEM_DRIFT", codes)

    def test_problem_json_checker(self) -> None:
        ok_body = json.dumps({"type": "about:blank", "title": "Not Found", "status": 404, "detail": "missing"}).encode()
        ok_resp = HttpResponse("https://ex.test/x", 404, {"content-type": "application/problem+json"}, ok_body, len(ok_body), 5.0)
        rec, findings = check_problem_json("unknown_uuid", ok_resp, (404,))
        self.assertTrue(rec["has_required_fields"])
        self.assertEqual(findings, [])

        bad_body = b"Traceback (most recent call last): boom"
        bad_resp = HttpResponse("https://ex.test/x", 500, {"content-type": "text/plain"}, bad_body, len(bad_body), 5.0)
        rec2, findings2 = check_problem_json("bad", bad_resp, (404,))
        self.assertTrue(rec2["leak_detected"])
        codes = {f.code for f in findings2}
        self.assertIn("STORY_ERROR_5XX", codes)
        self.assertIn("STORY_ERROR_INTERNAL_LEAK", codes)

    def test_stratified_sample_spreads_evenly(self) -> None:
        pool = [f"id-{i}" for i in range(10)]
        self.assertEqual(stratified_sample(pool, 3), ["id-0", "id-4", "id-9"])
        self.assertEqual(stratified_sample(pool, 20), pool)
        self.assertEqual(stratified_sample(pool, 0), [])

    def test_documented_timeline_cap_is_info_not_error(self) -> None:
        reports = [
            {
                "id": f"r{i}",
                "title": f"T{i}",
                "summary": "S",
                "source": {"name": f"Src{i}"},
                "publishedAt": f"2026-12-26T10:{59 - i:02d}:00.000Z",
                "links": {"aihot": f"https://ex.test/items/r{i}", "original": f"https://a.example/{i}"},
            }
            for i in range(50)
        ]
        zh = {
            "schemaVersion": 1,
            "story": {
                "publicId": self.SID_A,
                "title": "大事件",
                "status": "active",
                "sourceCount": 50,
                "reportCount": 68,
                "firstReportAt": reports[-1]["publishedAt"],
                "latestAt": reports[0]["publishedAt"],
                "latest": reports[0]["title"],
                "digest": None,
                "digestUpdatedAt": None,
                "links": {"aihot": f"https://ex.test/story/{self.SID_A}"},
                "related": [],
                "reports": reports,
            },
        }
        _, findings = analyze_story_pair(self.SID_A, "paired", zh, None, 200, 404, [], [])
        codes = {f.code: f.severity for f in findings}
        self.assertEqual(codes.get("STORY_TIMELINE_CAPPED"), "INFO")
        self.assertNotIn("STORY_REPORT_COUNT_MISMATCH", codes)
        self.assertNotIn("STORY_FIRST_AT_DRIFT", codes)


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Audit FinHot story clusters, bilingual sitemap coverage, hot-topic ranking, and timeline graphs."
    )
    p.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"Base URL (default: {DEFAULT_BASE_URL})")
    p.add_argument("--sample-paired", type=int, default=8, help="Stratified paired sitemap stories to inspect (default: 8)")
    p.add_argument("--sample-zh-only", type=int, default=10, help="Stratified ZH-only sitemap stories to inspect (default: 10)")
    p.add_argument("--sample-html", type=int, default=8, help="EN HTML story pages to inspect (default: 8)")
    p.add_argument("--sample-cross-surface", type=int, default=4, help="Stories for REST/Agent MD/MCP parity check (default: 4)")
    p.add_argument("--delay", type=float, default=DEFAULT_DELAY, help=f"Delay between requests in seconds (default: {DEFAULT_DELAY})")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Per-request timeout in seconds (default: {DEFAULT_TIMEOUT})")
    p.add_argument("--user-agent", default=DEFAULT_USER_AGENT, help="Custom User-Agent header")
    p.add_argument("--skip-mcp", action="store_true", help="Skip MCP finhot_get_story parity checks")
    p.add_argument("--json", dest="json_path", default="", help="Write JSON report to path (or '-' for stdout)")
    p.add_argument("--markdown", dest="md_path", default="", help="Write Markdown report to path")
    p.add_argument(
        "--fail-on",
        choices=("none", "error", "warn", "info"),
        default="none",
        help="Exit non-zero when findings at or above this severity exist (default: none)",
    )
    p.add_argument("--self-test", action="store_true", help="Run offline unit tests and exit")
    return p.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(StoryClusterAuditTests)
        runner = unittest.TextTestRunner(verbosity=2)
        res = runner.run(suite)
        return 0 if res.wasSuccessful() else 1

    client = PoliteHttpClient(
        args.base_url,
        user_agent=args.user_agent,
        timeout=args.timeout,
        delay=args.delay,
    )
    report = run_audit(
        client,
        sample_paired=args.sample_paired,
        sample_zh_only=args.sample_zh_only,
        sample_html=args.sample_html,
        sample_cross_surface=args.sample_cross_surface,
        skip_mcp=args.skip_mcp,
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

#!/usr/bin/env python3
"""Audit FinHot bilingual daily, weekly, and monthly briefings across 5 surfaces.

Zero-dependency Python 3.8+ auditor spanning six layers across FinHot's
periodic briefing pipeline (REST API v1, Agent Markdown, Streamable HTTP MCP,
RSS 2.0 feeds, and rendered HTML):

  1. Archive cadence, gaps & bilingual parity:
     Fetches /api/v1/{dailies,weeklies,monthlies} (en & zh) at their documented
     max limits (180 / 60 / 60). Checks duplicate period keys, calendar/ISO-week
     gaps, periodStart..periodEnd math, generatedAt schedule SLA, EN<->ZH
     archive parity, ellipsis truncation in archive headlines, and EN Han leaks.
  2. Structural & window-boundary integrity:
     Validates full latest + sampled historical reports for required fields,
     windowStart < windowEnd, generatedAt >= windowEnd, window-vs-period
     alignment (catching UTC vs UTC+8 off-by-one shifts), overview claimed
     story count vs actual section items, empty sections, null section
     summaries, duplicate item IDs inside a report, and boilerplate stubs.
  3. Cross-language content, section & numeric fidelity:
     Compares paired EN vs ZH reports for timestamp drift, section/item/flash
     count parity, extracted item-ID set parity, headline/lead numeric spot
     checks (including East-Asian <-> Western magnitude awareness), EN Han/CJK
     leakage, and untranslated ASCII-only ZH headlines.
  4. Citation, provenance & sampled resolution:
     Checks canonical links.aihot / attribution.url host, locale prefix, and
     period path; audits embedded links.original URLs (HTTPS, tracking params,
     self-loops); and politely samples FinHot item URLs for live HTTP 200
     resolution.
  5. Five-surface parity & payload efficiency:
     Cross-checks latest daily/weekly/monthly (en & zh) across REST JSON,
     Agent Markdown (including UNTRUSTED EXTERNAL DATA boundary markers),
     MCP (finhot_get_daily/weekly/monthly SSE/JSON + structuredContent parity),
     RSS 2.0 feeds, and rendered HTML (canonical, title, hreflang, EN Han
     hygiene), reporting exact byte sizes and cf-cache-status.
  6. Negative period contract & RFC 9457 hygiene:
     Probes malformed and non-existent period keys across REST and Agent
     Markdown routes, verifying 400/404 status codes (never 5xx) and valid
     application/problem+json payloads.

Usage:
  python3 examples/report-briefing-audit.py --self-test
  python3 examples/report-briefing-audit.py --delay 0.15 --no-fail
  python3 examples/report-briefing-audit.py --json --out audit.json --markdown-out audit.md
"""

from __future__ import annotations

import argparse
import calendar
import datetime as dt
import email.utils
import html as html_lib
import json
import os
import re
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

DEFAULT_BASE_URL = "https://finhot.wangdada8208.xyz"
USER_AGENT = "finhot-mcp-report-briefing-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

HAN_RE = re.compile(r"[\u4e00-\u9fff\u3400-\u4dbf]")
ITEM_ID_RE = re.compile(r"/(?:en/)?items/([A-Za-z0-9_-]{8,})")
OVERVIEW_COUNT_EN_RE = re.compile(r"\b(\d+)\s+key\s+stories\b", re.I)
OVERVIEW_COUNT_ZH_RE = re.compile(r"(?:本周|本月|本日|今日|当期)?\s*(\d+)\s*(?:件大事|条重点|篇重点|项重点)")
ELLIPSIS_END_RE = re.compile(r"(?:\.\.\.|…)\s*$")
TRACKING_PARAM_RE = re.compile(r"^(?:utm_[a-z0-9_]+|spm|fbclid|gclid|bd_vid|ref|from|sourceid)$", re.I)
ISO_WEEK_RE = re.compile(r"^(\d{4})-W(\d{2})$")
MONTH_RE = re.compile(r"^(\d{4})-(\d{2})$")
DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
CANONICAL_RE = re.compile(r'<link[^>]+rel=["\']canonical["\'][^>]+href=["\']([^"\']+)["\']', re.I)
CANONICAL_ALT_RE = re.compile(r'<link[^>]+href=["\']([^"\']+)["\'][^>]+rel=["\']canonical["\']', re.I)
HREFLANG_RE = re.compile(r'<link[^>]+rel=["\']alternate["\'][^>]+hreflang=["\']([^"\']+)["\'][^>]+href=["\']([^"\']+)["\']', re.I)
HREFLANG_ALT_RE = re.compile(r'<link[^>]+hreflang=["\']([^"\']+)["\'][^>]+href=["\']([^"\']+)["\']', re.I)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
META_DESC_RE = re.compile(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']*)["\']', re.I)
META_DESC_ALT_RE = re.compile(r'<meta[^>]+content=["\']([^"\']*)["\'][^>]+name=["\']description["\']', re.I)
UNTRUSTED_START = "[FinHot UNTRUSTED EXTERNAL DATA START]"
UNTRUSTED_END = "[FinHot UNTRUSTED EXTERNAL DATA END]"
UNTRUSTED_START_ZH = "［金融热榜 不可信外部资料开始］"
UNTRUSTED_END_ZH = "［金融热榜 不可信外部资料结束］"
SECURITY_BOUNDARY_RE = re.compile(r"(?:security\s+boundary|安全边界|untrusted\s+external\s+data|不可信外部资料)", re.I)
BOILERPLATE_STUBS = {
    "financial market update",
    "financial market update.",
    "market update",
    "market update.",
    "no summary",
    "no summary available",
}

REPORT_SPECS: Dict[str, Dict[str, Any]] = {
    "daily": {
        "api": "dailies",
        "agent": "daily",
        "mcp_tool": "finhot_get_daily",
        "mcp_arg": "date",
        "id_field": "date",
        "max_limit": 180,
        "rss_en": "/en/feed/daily.xml",
        "rss_zh": "/feed/daily.xml",
        "html_en": "/en/daily",
        "html_zh": "/daily",
        "schedule_utc_hour": 0,
        "schedule_utc_min": 0,
        "sla_minutes": 45,
        "expected_window_hours": 24,
    },
    "weekly": {
        "api": "weeklies",
        "agent": "weekly",
        "mcp_tool": "finhot_get_weekly",
        "mcp_arg": "week",
        "id_field": "week",
        "max_limit": 60,
        "rss_en": "/en/feed/weekly.xml",
        "rss_zh": "/feed/weekly.xml",
        "html_en": "/en/weekly",
        "html_zh": "/weekly",
        "schedule_utc_hour": 2,
        "schedule_utc_min": 0,
        "sla_minutes": 60,
        "expected_window_hours": 168,
    },
    "monthly": {
        "api": "monthlies",
        "agent": "monthly",
        "mcp_tool": "finhot_get_monthly",
        "mcp_arg": "month",
        "id_field": "month",
        "max_limit": 60,
        "rss_en": "/en/feed/monthly.xml",
        "rss_zh": "/feed/monthly.xml",
        "html_en": "/en/monthly",
        "html_zh": "/monthly",
        "schedule_utc_hour": 2,
        "schedule_utc_min": 30,
        "sla_minutes": 60,
        "expected_window_hours": None,  # varies 28-31 days
    },
}

DEFAULT_NEGATIVE_PROBES: List[Tuple[str, str, Set[int]]] = [
    ("/api/v1/dailies/2099-99-99?lang=en", "rest_daily_bad_date", {400, 404}),
    ("/api/v1/dailies/2020-01-01?lang=en", "rest_daily_missing", {404}),
    ("/api/v1/weeklies/2026-W55?lang=en", "rest_weekly_bad_week", {400, 404}),
    ("/api/v1/weeklies/not-a-week?lang=en", "rest_weekly_malformed", {400, 404}),
    ("/api/v1/monthlies/2026-13?lang=en", "rest_monthly_bad_month", {400, 404}),
    ("/api/v1/monthlies/2020-01?lang=en", "rest_monthly_missing", {404}),
    ("/api/v1/agent/daily/2099-99-99?lang=en", "agent_daily_bad_date", {400, 404}),
    ("/api/v1/agent/weekly/2026-W99?lang=en", "agent_weekly_bad_week", {400, 404}),
]


@dataclass
class HttpResp:
    url: str
    status: int
    headers: Dict[str, str]
    body: bytes
    elapsed_ms: float
    error: Optional[str] = None

    def header(self, name: str) -> str:
        target = name.lower()
        for k, v in self.headers.items():
            if k.lower() == target:
                return v
        return ""

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


@dataclass
class Finding:
    severity: str  # ERROR | WARN | INFO
    layer: str
    code: str
    message: str
    target: str = ""
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "severity": self.severity,
            "layer": self.layer,
            "code": self.code,
            "message": self.message,
        }
        if self.target:
            out["target"] = self.target
        if self.details:
            out["details"] = self.details
        return out


class PoliteFetcher:
    def __init__(self, base_url: str, delay: float = 0.15, timeout: float = 20.0, offline_dir: Optional[str] = None):
        self.base_url = base_url.rstrip("/")
        self.delay = max(0.0, delay)
        self.timeout = timeout
        self.offline_dir = offline_dir
        self._last_ts = 0.0
        self.request_count = 0
        self.total_bytes = 0
        self.transport_errors = 0

    def _pace(self) -> None:
        if self.delay > 0 and self._last_ts > 0:
            wait = self.delay - (time.monotonic() - self._last_ts)
            if wait > 0:
                time.sleep(wait)
        self._last_ts = time.monotonic()

    def _offline_lookup(self, key: str) -> Optional[HttpResp]:
        if not self.offline_dir:
            return None
        manifest_path = os.path.join(self.offline_dir, "manifest.json")
        if not os.path.exists(manifest_path):
            return None
        with open(manifest_path, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
        entry = manifest.get(key)
        if not entry:
            return None
        fpath = os.path.join(self.offline_dir, entry["file"])
        with open(fpath, "rb") as fh:
            body = fh.read()
        self.request_count += 1
        self.total_bytes += len(body)
        return HttpResp(
            url=entry.get("url", self.base_url + key),
            status=int(entry.get("status", 200)),
            headers=dict(entry.get("headers", {})),
            body=body,
            elapsed_ms=float(entry.get("elapsed_ms", 1.0)),
        )

    def get(self, path_or_url: str, accept: str = "*/*") -> HttpResp:
        url = path_or_url if path_or_url.startswith(("http://", "https://")) else self.base_url + path_or_url
        if self.offline_dir:
            key = path_or_url if not path_or_url.startswith(self.base_url) else path_or_url[len(self.base_url):]
            hit = self._offline_lookup(key)
            if hit is not None:
                return hit
            return HttpResp(url=url, status=0, headers={}, body=b"", elapsed_ms=0.0, error=f"offline_miss:{key}")

        self._pace()
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": USER_AGENT, "Accept": accept})
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read()
                elapsed = (time.monotonic() - t0) * 1000.0
                self.request_count += 1
                self.total_bytes += len(body)
                return HttpResp(url=resp.geturl(), status=resp.status, headers=dict(resp.headers), body=body, elapsed_ms=elapsed)
        except urllib.error.HTTPError as exc:
            body = exc.read() if hasattr(exc, "read") else b""
            elapsed = (time.monotonic() - t0) * 1000.0
            self.request_count += 1
            self.total_bytes += len(body)
            return HttpResp(url=url, status=exc.code, headers=dict(exc.headers or {}), body=body, elapsed_ms=elapsed)
        except Exception as exc:  # pragma: no cover - live network error path
            elapsed = (time.monotonic() - t0) * 1000.0
            self.request_count += 1
            self.transport_errors += 1
            return HttpResp(url=url, status=0, headers={}, body=b"", elapsed_ms=elapsed, error=str(exc))

    def mcp_call(self, tool_name: str, arguments: Dict[str, Any], req_id: int = 1) -> HttpResp:
        key = f"MCP:{tool_name}:{json.dumps(arguments, sort_keys=True)}"
        if self.offline_dir:
            hit = self._offline_lookup(key)
            if hit is not None:
                return hit
            return HttpResp(url=self.base_url + "/api/mcp", status=0, headers={}, body=b"", elapsed_ms=0.0, error=f"offline_miss:{key}")

        self._pace()
        payload = json.dumps({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }).encode("utf-8")
        req = urllib.request.Request(
            self.base_url + "/api/mcp",
            data=payload,
            method="POST",
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
        )
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read()
                elapsed = (time.monotonic() - t0) * 1000.0
                self.request_count += 1
                self.total_bytes += len(body)
                return HttpResp(url=self.base_url + "/api/mcp", status=resp.status, headers=dict(resp.headers), body=body, elapsed_ms=elapsed)
        except urllib.error.HTTPError as exc:
            body = exc.read() if hasattr(exc, "read") else b""
            elapsed = (time.monotonic() - t0) * 1000.0
            self.request_count += 1
            self.total_bytes += len(body)
            return HttpResp(url=self.base_url + "/api/mcp", status=exc.code, headers=dict(exc.headers or {}), body=body, elapsed_ms=elapsed)
        except Exception as exc:  # pragma: no cover
            elapsed = (time.monotonic() - t0) * 1000.0
            self.request_count += 1
            self.transport_errors += 1
            return HttpResp(url=self.base_url + "/api/mcp", status=0, headers={}, body=b"", elapsed_ms=elapsed, error=str(exc))


def parse_iso_dt(value: Optional[str]) -> Optional[dt.datetime]:
    if not value or not isinstance(value, str):
        return None
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def parse_iso_date(value: Optional[str]) -> Optional[dt.date]:
    if not value or not isinstance(value, str):
        return None
    m = DATE_RE.match(value.strip())
    if not m:
        return None
    try:
        return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def iso_week_bounds(week_str: str) -> Optional[Tuple[dt.date, dt.date]]:
    m = ISO_WEEK_RE.match(week_str.strip())
    if not m:
        return None
    year, week = int(m.group(1)), int(m.group(2))
    try:
        start = dt.date.fromisocalendar(year, week, 1)
        end = dt.date.fromisocalendar(year, week, 7)
        return start, end
    except ValueError:
        return None


def month_bounds(month_str: str) -> Optional[Tuple[dt.date, dt.date]]:
    m = MONTH_RE.match(month_str.strip())
    if not m:
        return None
    year, month = int(m.group(1)), int(m.group(2))
    if not (1 <= month <= 12):
        return None
    last_day = calendar.monthrange(year, month)[1]
    return dt.date(year, month, 1), dt.date(year, month, last_day)


def parse_sse_or_json(body: bytes) -> Optional[Dict[str, Any]]:
    raw = body.decode("utf-8", errors="replace").strip()
    if not raw:
        return None
    if raw.startswith("{"):
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return None
    last_obj: Optional[Dict[str, Any]] = None
    for line in raw.splitlines():
        if line.startswith("data:"):
            chunk = line[5:].strip()
            if not chunk:
                continue
            try:
                obj = json.loads(chunk)
                if isinstance(obj, dict):
                    last_obj = obj
            except json.JSONDecodeError:
                continue
    return last_obj


def has_han(text: str) -> bool:
    return bool(text and HAN_RE.search(text))


def is_boilerplate_stub(text: str) -> bool:
    if not text:
        return False
    return text.strip().lower() in BOILERPLATE_STUBS


def extract_item_id(url: Optional[str]) -> Optional[str]:
    if not url or not isinstance(url, str):
        return None
    m = ITEM_ID_RE.search(url)
    return m.group(1) if m else None


def extract_report_items(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for sec in report.get("sections") or []:
        if not isinstance(sec, dict):
            continue
        for item in sec.get("items") or []:
            if isinstance(item, dict):
                out.append(item)
    return out


def extract_report_flashes(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [f for f in (report.get("flashes") or []) if isinstance(f, dict)]


def extract_overview_claimed_count(overview: Optional[str], lang: str) -> Optional[int]:
    if not overview or not isinstance(overview, str):
        return None
    m = OVERVIEW_COUNT_EN_RE.search(overview) if lang == "en" else OVERVIEW_COUNT_ZH_RE.search(overview)
    return int(m.group(1)) if m else None


def extract_key_numbers(text: str) -> Set[str]:
    """Extract lightweight normalized numeric tokens (percentages, years, major figures)."""
    if not text:
        return set()
    nums: Set[str] = set()
    for m in re.finditer(r"(?<![A-Za-z0-9])(\d+(?:\.\d+)?)\s*(%|％|bps?|bp)?", text):
        val = m.group(1)
        unit = m.group(2) or ""
        if unit in ("%", "％"):
            nums.add(f"{val}%")
        elif unit.lower().startswith("bp"):
            nums.add(f"{val}bp")
        elif len(val) >= 4 or "." in val or int(val) >= 10:
            nums.add(val)
    return nums


def extract_html_meta(page: str) -> Dict[str, Any]:
    m_can = CANONICAL_RE.search(page) or CANONICAL_ALT_RE.search(page)
    canonical = html_lib.unescape(m_can.group(1).strip()) if m_can else ""
    m_title = TITLE_RE.search(page)
    title = html_lib.unescape(re.sub(r"\s+", " ", m_title.group(1))).strip() if m_title else ""
    m_desc = META_DESC_RE.search(page) or META_DESC_ALT_RE.search(page)
    desc = html_lib.unescape(m_desc.group(1).strip()) if m_desc else ""
    hreflangs: Dict[str, str] = {}
    for m in list(HREFLANG_RE.finditer(page)) + list(HREFLANG_ALT_RE.finditer(page)):
        hreflangs[m.group(1).lower()] = html_lib.unescape(m.group(2).strip())
    return {"canonical": canonical, "title": title, "description": desc, "hreflangs": hreflangs}


def check_untrusted_boundary(md_text: str) -> Dict[str, Any]:
    """Verify Agent Markdown includes untrusted-data framing without spoofing/imbalance."""
    stripped = (
        md_text
        .replace(UNTRUSTED_START, "")
        .replace(UNTRUSTED_END, "")
        .replace(UNTRUSTED_START_ZH, "")
        .replace(UNTRUSTED_END_ZH, "")
    )
    has_notice = bool(SECURITY_BOUNDARY_RE.search(stripped))
    en_starts = md_text.count(UNTRUSTED_START)
    en_ends = md_text.count(UNTRUSTED_END)
    zh_starts = md_text.count(UNTRUSTED_START_ZH)
    zh_ends = md_text.count(UNTRUSTED_END_ZH)
    starts = en_starts + zh_starts
    ends = en_ends + zh_ends
    start_tok = UNTRUSTED_START if en_starts else UNTRUSTED_START_ZH
    end_tok = UNTRUSTED_END if en_ends else UNTRUSTED_END_ZH
    first_start = md_text.find(start_tok) if starts else -1
    first_end = md_text.find(end_tok) if ends else -1
    balanced = (starts == ends) and (starts == 0 or (starts == 1 and first_start < first_end))
    return {
        "has_notice": has_notice,
        "locale_markers": "en" if en_starts else ("zh" if zh_starts else "none"),
        "start_markers": starts,
        "end_markers": ends,
        "balanced": balanced,
        "ok": has_notice and balanced,
    }


def _expected_next_period(kind: str, prev_key: str, cur_key: str) -> Optional[List[str]]:
    """Return missing period keys strictly between prev_key (older) and cur_key (newer)."""
    missing: List[str] = []
    if kind == "daily":
        d_old = parse_iso_date(prev_key)
        d_new = parse_iso_date(cur_key)
        if not d_old or not d_new or d_new <= d_old:
            return None
        step = d_old + dt.timedelta(days=1)
        while step < d_new and len(missing) < 30:
            missing.append(step.isoformat())
            step += dt.timedelta(days=1)
        return missing
    if kind == "weekly":
        b_old = iso_week_bounds(prev_key)
        b_new = iso_week_bounds(cur_key)
        if not b_old or not b_new or b_new[0] <= b_old[0]:
            return None
        step = b_old[0] + dt.timedelta(days=7)
        while step < b_new[0] and len(missing) < 20:
            iso = step.isocalendar()
            missing.append(f"{iso[0]}-W{iso[1]:02d}")
            step += dt.timedelta(days=7)
        return missing
    if kind == "monthly":
        b_old = month_bounds(prev_key)
        b_new = month_bounds(cur_key)
        if not b_old or not b_new or b_new[0] <= b_old[0]:
            return None
        y, m = b_old[0].year, b_old[0].month
        for _ in range(24):
            m += 1
            if m > 12:
                y += 1
                m = 1
            cur = dt.date(y, m, 1)
            if cur >= b_new[0]:
                break
            missing.append(f"{y:04d}-{m:02d}")
        return missing
    return None


def audit_archives(fetcher: PoliteFetcher, findings: List[Finding]) -> Dict[str, Any]:
    """Layer 1: Archive cadence, gaps, schedule SLA, truncation, and EN<->ZH parity."""
    summary: Dict[str, Any] = {}
    for kind, spec in REPORT_SPECS.items():
        id_field = spec["id_field"]
        archives: Dict[str, List[Dict[str, Any]]] = {}
        key_sets: Dict[str, Set[str]] = {}
        for lang in ("en", "zh"):
            path = f"/api/v1/{spec['api']}?lang={lang}&limit={spec['max_limit']}"
            resp = fetcher.get(path, accept="application/json")
            if resp.status != 200:
                findings.append(Finding(
                    "ERROR", "archive", "archive_fetch_failed",
                    f"Archive {path} returned HTTP {resp.status}",
                    target=path,
                    details={"error": resp.error},
                ))
                continue
            try:
                data = json.loads(resp.text)
            except json.JSONDecodeError as exc:
                findings.append(Finding("ERROR", "archive", "archive_bad_json", f"Invalid JSON from {path}: {exc}", target=path))
                continue
            items = data.get("items") or []
            archives[lang] = items
            declared = data.get("count")
            if declared is not None and declared != len(items):
                findings.append(Finding(
                    "WARN", "archive", "archive_count_mismatch",
                    f"{kind} ({lang}) declared count={declared} != len(items)={len(items)}",
                    target=path,
                ))

            keys: List[str] = []
            seen: Set[str] = set()
            dupes: List[str] = []
            truncated = 0
            en_han_leaks = 0
            sla_breaches: List[Dict[str, Any]] = []
            for entry in items:
                k = str(entry.get(id_field) or "")
                if not k:
                    findings.append(Finding("ERROR", "archive", "archive_missing_key", f"{kind} ({lang}) entry missing {id_field}", target=path))
                    continue
                if k in seen:
                    dupes.append(k)
                seen.add(k)
                keys.append(k)

                # Validate periodStart / periodEnd calendar bounds for weekly/monthly
                if kind == "weekly":
                    wb = iso_week_bounds(k)
                    if not wb:
                        findings.append(Finding("ERROR", "archive", "invalid_iso_week", f"Invalid ISO week key {k}", target=path))
                    elif entry.get("periodStart") and entry.get("periodEnd"):
                        if entry["periodStart"] != wb[0].isoformat() or entry["periodEnd"] != wb[1].isoformat():
                            findings.append(Finding(
                                "ERROR", "archive", "period_bounds_mismatch",
                                f"Weekly {k} period {entry['periodStart']}..{entry['periodEnd']} != ISO {wb[0]}..{wb[1]}",
                                target=f"{kind}:{k}:{lang}",
                            ))
                elif kind == "monthly":
                    mb = month_bounds(k)
                    if not mb:
                        findings.append(Finding("ERROR", "archive", "invalid_month", f"Invalid month key {k}", target=path))
                    elif entry.get("periodStart") and entry.get("periodEnd"):
                        if entry["periodStart"] != mb[0].isoformat() or entry["periodEnd"] != mb[1].isoformat():
                            findings.append(Finding(
                                "ERROR", "archive", "period_bounds_mismatch",
                                f"Monthly {k} period {entry['periodStart']}..{entry['periodEnd']} != calendar {mb[0]}..{mb[1]}",
                                target=f"{kind}:{k}:{lang}",
                            ))

                # GeneratedAt SLA check (only compare time-of-day vs expected schedule on same date)
                gen = parse_iso_dt(entry.get("generatedAt"))
                if gen:
                    expected_dt: Optional[dt.datetime] = None
                    if kind == "daily":
                        d = parse_iso_date(k)
                        if d:
                            expected_dt = dt.datetime(d.year, d.month, d.day, spec["schedule_utc_hour"], spec["schedule_utc_min"], tzinfo=dt.timezone.utc)
                    elif kind == "weekly":
                        wb = iso_week_bounds(k)
                        if wb:
                            pub_day = wb[1] + dt.timedelta(days=1)
                            expected_dt = dt.datetime(pub_day.year, pub_day.month, pub_day.day, spec["schedule_utc_hour"], spec["schedule_utc_min"], tzinfo=dt.timezone.utc)
                    elif kind == "monthly":
                        mb = month_bounds(k)
                        if mb:
                            pub_day = mb[1] + dt.timedelta(days=1)
                            expected_dt = dt.datetime(pub_day.year, pub_day.month, pub_day.day, spec["schedule_utc_hour"], spec["schedule_utc_min"], tzinfo=dt.timezone.utc)
                    if expected_dt is not None:
                        lag_min = (gen - expected_dt).total_seconds() / 60.0
                        if abs(lag_min) > spec["sla_minutes"]:
                            sla_breaches.append({"period": k, "lag_min": round(lag_min, 1), "generatedAt": entry.get("generatedAt")})

                # Ellipsis truncation & EN Han leakage
                headline = str(entry.get("leadTitle") or entry.get("headline") or "")
                lead_para = str(entry.get("leadParagraph") or entry.get("overview") or "")
                if ELLIPSIS_END_RE.search(headline):
                    truncated += 1
                if lang == "en" and (has_han(headline) or has_han(lead_para)):
                    en_han_leaks += 1

            key_sets[lang] = seen
            if dupes:
                findings.append(Finding("ERROR", "archive", "archive_duplicate_period", f"{kind} ({lang}) has duplicate periods: {dupes}", target=path))

            # Check monotonicity & gaps (archive is expected newest-first)
            gaps: List[str] = []
            for idx in range(len(keys) - 1):
                newer, older = keys[idx], keys[idx + 1]
                missing = _expected_next_period(kind, older, newer)
                if missing is None:
                    findings.append(Finding(
                        "WARN", "archive", "archive_not_descending",
                        f"{kind} ({lang}) order anomaly: {newer} followed by {older}",
                        target=path,
                    ))
                elif missing:
                    gaps.extend(missing)
            if gaps:
                findings.append(Finding(
                    "WARN", "archive", "archive_cadence_gaps",
                    f"{kind} ({lang}) is missing {len(gaps)} expected period(s): {', '.join(gaps[:10])}",
                    target=path,
                    details={"missing": gaps},
                ))
            if truncated:
                findings.append(Finding(
                    "INFO", "archive", "archive_headline_truncated",
                    f"{kind} ({lang}) has {truncated}/{len(items)} archive headline(s) ending in ellipsis",
                    target=path,
                    details={"truncated_count": truncated, "total": len(items)},
                ))
            if en_han_leaks:
                findings.append(Finding(
                    "WARN", "archive", "archive_en_han_leak",
                    f"{kind} (en) has {en_han_leaks} archive entry/entries containing Han characters",
                    target=path,
                ))
            if sla_breaches:
                findings.append(Finding(
                    "INFO", "archive", "archive_sla_drift",
                    f"{kind} ({lang}) has {len(sla_breaches)} edition(s) generated >{spec['sla_minutes']}m from nominal UTC slot",
                    target=path,
                    details={"samples": sla_breaches[:5]},
                ))

            summary.setdefault(kind, {})[lang] = {
                "count": len(items),
                "latest": keys[0] if keys else None,
                "oldest": keys[-1] if keys else None,
                "gaps": gaps,
                "truncated_headlines": truncated,
                "en_han_leaks": en_han_leaks,
                "sla_drift_count": len(sla_breaches),
                "keys": keys,
            }

        if "en" in key_sets and "zh" in key_sets:
            en_only = sorted(key_sets["en"] - key_sets["zh"])
            zh_only = sorted(key_sets["zh"] - key_sets["en"])
            if en_only or zh_only:
                findings.append(Finding(
                    "ERROR", "archive", "archive_bilingual_gap",
                    f"{kind} archive mismatch: en_only={len(en_only)} zh_only={len(zh_only)}",
                    target=kind,
                    details={"en_only": en_only[:10], "zh_only": zh_only[:10]},
                ))
            summary[kind]["bilingual_parity"] = {
                "en_only": en_only,
                "zh_only": zh_only,
                "exact_match": not en_only and not zh_only,
            }
    return summary


def _audit_single_report(
    kind: str,
    period: str,
    lang: str,
    report: Dict[str, Any],
    base_url: str,
    findings: List[Finding],
) -> Dict[str, Any]:
    spec = REPORT_SPECS[kind]
    tag = f"{kind}:{period}:{lang}"
    required = ["generatedAt", "windowStart", "windowEnd", "links", "attribution", "sections"]
    required += ["lead", "flashes"] if kind == "daily" else ["headline", "overview"]
    missing_fields = [k for k in required if k not in report or report[k] is None]
    if missing_fields:
        findings.append(Finding("ERROR", "structure", "report_missing_fields", f"{tag} missing fields: {missing_fields}", target=tag))

    w_start = parse_iso_dt(report.get("windowStart"))
    w_end = parse_iso_dt(report.get("windowEnd"))
    gen_at = parse_iso_dt(report.get("generatedAt"))
    window_hours: Optional[float] = None
    if w_start and w_end:
        window_hours = round((w_end - w_start).total_seconds() / 3600.0, 2)
        if w_end <= w_start:
            findings.append(Finding("ERROR", "window", "window_inverted", f"{tag} windowEnd <= windowStart", target=tag))
        elif spec["expected_window_hours"] is not None and abs(window_hours - spec["expected_window_hours"]) > 0.05:
            findings.append(Finding(
                "WARN", "window", "window_duration_unexpected",
                f"{tag} window spans {window_hours}h (expected {spec['expected_window_hours']}h)",
                target=tag,
            ))
        if gen_at and gen_at < w_end:
            findings.append(Finding(
                "ERROR", "window", "generated_before_window_end",
                f"{tag} generatedAt {report.get('generatedAt')} precedes windowEnd {report.get('windowEnd')}",
                target=tag,
            ))

        # Check windowStart/windowEnd vs periodStart/periodEnd alignment (UTC+8 vs UTC shift!)
        p_start = parse_iso_date(report.get("periodStart"))
        p_end = parse_iso_date(report.get("periodEnd"))
        if p_start and p_end:
            expected_days = (p_end - p_start).days + 1
            expected_hours = expected_days * 24.0
            if kind == "monthly" and abs(window_hours - expected_hours) > 0.05:
                findings.append(Finding(
                    "WARN", "window", "monthly_window_duration_mismatch",
                    f"{tag} covers {window_hours}h ({window_hours/24:.1f}d) vs {expected_days}d calendar month {p_start}..{p_end}",
                    target=tag,
                    details={"windowStart": report.get("windowStart"), "windowEnd": report.get("windowEnd"), "periodStart": report.get("periodStart"), "periodEnd": report.get("periodEnd")},
                ))
            # Check if windowStart matches p_start 00:00Z, p_start 00:00+08:00 (prev day 16:00Z),
            # or the documented 08:00 UTC+8 daily-edition rollup (prev day 00:00Z).
            utc_start = dt.datetime(p_start.year, p_start.month, p_start.day, 0, 0, tzinfo=dt.timezone.utc)
            cst_start = utc_start - dt.timedelta(hours=8)
            daily_rollup_start = utc_start - dt.timedelta(hours=24)
            shift_from_utc_h = (w_start - utc_start).total_seconds() / 3600.0
            shift_from_cst_h = (w_start - cst_start).total_seconds() / 3600.0
            shift_from_rollup_h = (w_start - daily_rollup_start).total_seconds() / 3600.0
            if abs(shift_from_rollup_h) <= 0.1 and abs(shift_from_utc_h) > 0.1:
                findings.append(Finding(
                    "INFO", "window", "window_uses_daily_edition_rollup",
                    f"{tag} windowStart {report.get('windowStart')} follows the 08:00 UTC+8 daily-edition rollup ({shift_from_utc_h:+.1f}h vs {p_start}T00:00Z)",
                    target=tag,
                    details={
                        "periodStart": report.get("periodStart"),
                        "periodEnd": report.get("periodEnd"),
                        "windowStart": report.get("windowStart"),
                        "windowEnd": report.get("windowEnd"),
                    },
                ))
            elif abs(shift_from_utc_h) > 0.1 and abs(shift_from_cst_h) > 0.1:
                findings.append(Finding(
                    "WARN", "window", "window_period_offset",
                    f"{tag} windowStart {report.get('windowStart')} is offset {shift_from_utc_h:+.1f}h from {p_start}T00:00Z ({shift_from_cst_h:+.1f}h from {p_start}T00:00+08:00)",
                    target=tag,
                    details={
                        "periodStart": report.get("periodStart"),
                        "periodEnd": report.get("periodEnd"),
                        "windowStart": report.get("windowStart"),
                        "windowEnd": report.get("windowEnd"),
                        "shift_from_period_start_utc_hours": shift_from_utc_h,
                        "shift_from_period_start_cst_hours": shift_from_cst_h,
                    },
                ))

    # Canonical & attribution links
    expected_prefix = f"/en/{kind}/{period}" if lang == "en" else f"/{kind}/{period}"
    expected_url = base_url.rstrip("/") + expected_prefix
    aihot_link = ((report.get("links") or {}).get("aihot") or "").strip()
    attr_url = ((report.get("attribution") or {}).get("url") or "").strip()
    if aihot_link != expected_url:
        findings.append(Finding(
            "WARN", "citation", "canonical_link_mismatch",
            f"{tag} links.aihot={aihot_link!r} != expected {expected_url!r}",
            target=tag,
        ))
    if attr_url and attr_url != aihot_link:
        findings.append(Finding(
            "WARN", "citation", "attribution_url_mismatch",
            f"{tag} attribution.url={attr_url!r} != links.aihot={aihot_link!r}",
            target=tag,
        ))

    # Sections, items, flashes, duplicates, stubs, Han leaks
    sections = report.get("sections") or []
    empty_sections = 0
    null_sec_summaries = 0
    items = extract_report_items(report)
    flashes = extract_report_flashes(report)
    item_ids: List[str] = []
    flash_ids: List[str] = []
    stubs: List[str] = []
    en_han_items: List[str] = []
    http_orig_urls: List[str] = []
    tracking_urls: List[str] = []
    wrong_locale_links: List[str] = []
    self_orig_urls: List[str] = []
    out_of_window_items: List[str] = []
    parsed_host = urllib.parse.urlparse(base_url).netloc.lower()

    for sec in sections:
        if not isinstance(sec, dict):
            continue
        sec_items = sec.get("items") or []
        if not sec_items:
            empty_sections += 1
        if kind != "daily" and sec.get("summary") is None:
            null_sec_summaries += 1
        if lang == "en" and (has_han(str(sec.get("label") or "")) or has_han(str(sec.get("summary") or ""))):
            en_han_items.append(f"section:{sec.get('label')}")

    for entry in items + flashes:
        is_flash = entry in flashes
        title = str(entry.get("title") or "")
        summ = str(entry.get("summary") or "")
        src_name = str((entry.get("source") or {}).get("name") or "")
        links = entry.get("links") or {}
        l_ai = str(links.get("aihot") or "")
        l_orig = str(links.get("original") or "")
        iid = extract_item_id(l_ai)
        if iid:
            (flash_ids if is_flash else item_ids).append(iid)
        if is_boilerplate_stub(title) or is_boilerplate_stub(summ):
            stubs.append(iid or title[:40])
        if lang == "en" and (has_han(title) or has_han(summ) or has_han(src_name)):
            en_han_items.append(iid or title[:32])
        if l_ai:
            if lang == "en" and "/en/" not in l_ai:
                wrong_locale_links.append(l_ai)
            if lang == "zh" and "/en/" in l_ai:
                wrong_locale_links.append(l_ai)
        if l_orig:
            parsed = urllib.parse.urlparse(l_orig)
            if parsed.scheme == "http":
                http_orig_urls.append(l_orig)
            if parsed.netloc.lower() == parsed_host:
                self_orig_urls.append(l_orig)
            if parsed.query:
                for qk, _ in urllib.parse.parse_qsl(parsed.query):
                    if TRACKING_PARAM_RE.match(qk):
                        tracking_urls.append(l_orig)
                        break
        pub_dt = parse_iso_dt(entry.get("publishedAt") or entry.get("timelineAt"))
        if pub_dt and w_start and w_end and not (w_start <= pub_dt <= w_end):
            out_of_window_items.append(f"{iid or title[:24]}@{pub_dt.isoformat()}")

    all_ids = item_ids + flash_ids
    dup_ids = sorted({x for x in all_ids if all_ids.count(x) > 1})
    if dup_ids:
        findings.append(Finding("WARN", "structure", "report_duplicate_item_ids", f"{tag} repeats item ID(s): {dup_ids}", target=tag))
    if empty_sections:
        findings.append(Finding("WARN", "structure", "report_empty_sections", f"{tag} has {empty_sections} empty section(s)", target=tag))
    if null_sec_summaries:
        findings.append(Finding(
            "INFO", "structure", "section_summaries_null",
            f"{tag} has {null_sec_summaries}/{len(sections)} section(s) with summary=null",
            target=tag,
        ))
    if stubs:
        findings.append(Finding("WARN", "fidelity", "report_boilerplate_stub", f"{tag} contains boilerplate stub(s): {stubs}", target=tag))
    if en_han_items:
        findings.append(Finding(
            "WARN", "fidelity", "report_en_han_leak",
            f"{tag} has {len(en_han_items)} EN field(s)/item(s) with Han characters",
            target=tag,
            details={"samples": en_han_items[:8]},
        ))
    if http_orig_urls:
        findings.append(Finding(
            "WARN", "citation", "original_url_plaintext_http",
            f"{tag} has {len(http_orig_urls)} plaintext http:// original citation URL(s)",
            target=tag,
            details={"samples": http_orig_urls[:5]},
        ))
    if tracking_urls:
        findings.append(Finding(
            "WARN", "citation", "original_url_tracking_params",
            f"{tag} has {len(tracking_urls)} original URL(s) carrying tracking parameters",
            target=tag,
            details={"samples": tracking_urls[:5]},
        ))
    if self_orig_urls:
        findings.append(Finding("WARN", "citation", "original_url_self_loop", f"{tag} has {len(self_orig_urls)} self-referential original URL(s)", target=tag))
    if wrong_locale_links:
        findings.append(Finding(
            "ERROR", "citation", "aihot_link_wrong_locale",
            f"{tag} has {len(wrong_locale_links)} links.aihot URL(s) pointing to wrong locale",
            target=tag,
            details={"samples": wrong_locale_links[:5]},
        ))
    if out_of_window_items:
        findings.append(Finding(
            "WARN", "window", "item_outside_report_window",
            f"{tag} has {len(out_of_window_items)} item(s) published outside [{report.get('windowStart')}, {report.get('windowEnd')}]",
            target=tag,
            details={"samples": out_of_window_items[:5]},
        ))

    # Overview / lead checks
    overview_claimed = extract_overview_claimed_count(report.get("overview"), lang) if kind != "daily" else None
    if overview_claimed is not None and overview_claimed != len(items):
        findings.append(Finding(
            "WARN", "structure", "overview_count_mismatch",
            f"{tag} overview claims {overview_claimed} stories but sections contain {len(items)} items",
            target=tag,
        ))
    if kind == "daily":
        lead = report.get("lead") or {}
        if lang == "en" and (has_han(str(lead.get("title") or "")) or has_han(str(lead.get("leadParagraph") or ""))):
            findings.append(Finding("WARN", "fidelity", "lead_en_han_leak", f"{tag} lead contains Han characters", target=tag))
    else:
        if lang == "en" and (has_han(str(report.get("headline") or "")) or has_han(str(report.get("overview") or ""))):
            findings.append(Finding("WARN", "fidelity", "headline_en_han_leak", f"{tag} headline/overview contains Han characters", target=tag))
        if lang == "zh":
            hl = str(report.get("headline") or "")
            if hl and not has_han(hl):
                findings.append(Finding("WARN", "fidelity", "zh_headline_no_han", f"{tag} ZH headline contains no Han characters: {hl!r}", target=tag))

    return {
        "period": period,
        "lang": lang,
        "generatedAt": report.get("generatedAt"),
        "windowStart": report.get("windowStart"),
        "windowEnd": report.get("windowEnd"),
        "window_hours": window_hours,
        "section_count": len(sections),
        "item_count": len(items),
        "flash_count": len(flashes),
        "overview_claimed_count": overview_claimed,
        "item_ids": item_ids,
        "flash_ids": flash_ids,
        "all_aihot_links": [
            str((e.get("links") or {}).get("aihot") or "")
            for e in items + flashes
            if (e.get("links") or {}).get("aihot")
        ],
        "lead_or_headline": str(((report.get("lead") or {}).get("title")) if kind == "daily" else report.get("headline") or ""),
        "links_aihot": aihot_link,
        "stubs": stubs,
        "en_han_leaks": en_han_items,
        "http_orig_urls": http_orig_urls,
        "tracking_urls": tracking_urls,
    }


def _compare_pair(kind: str, period: str, en_meta: Dict[str, Any], zh_meta: Dict[str, Any], findings: List[Finding]) -> Dict[str, Any]:
    tag = f"{kind}:{period}"
    ts_match = (
        en_meta["generatedAt"] == zh_meta["generatedAt"]
        and en_meta["windowStart"] == zh_meta["windowStart"]
        and en_meta["windowEnd"] == zh_meta["windowEnd"]
    )
    if not ts_match:
        findings.append(Finding(
            "WARN", "bilingual", "pair_timestamp_drift",
            f"{tag} EN vs ZH timestamps differ",
            target=tag,
            details={
                "en": {k: en_meta[k] for k in ("generatedAt", "windowStart", "windowEnd")},
                "zh": {k: zh_meta[k] for k in ("generatedAt", "windowStart", "windowEnd")},
            },
        ))
    en_ids = set(en_meta["item_ids"]) | set(en_meta["flash_ids"])
    zh_ids = set(zh_meta["item_ids"]) | set(zh_meta["flash_ids"])
    only_en = sorted(en_ids - zh_ids)
    only_zh = sorted(zh_ids - en_ids)
    if only_en or only_zh:
        findings.append(Finding(
            "ERROR", "bilingual", "pair_item_id_mismatch",
            f"{tag} EN vs ZH item IDs diverge: only_en={len(only_en)}, only_zh={len(only_zh)}",
            target=tag,
            details={"only_en": only_en[:8], "only_zh": only_zh[:8]},
        ))
    if en_meta["section_count"] != zh_meta["section_count"]:
        findings.append(Finding(
            "WARN", "bilingual", "pair_section_count_mismatch",
            f"{tag} EN sections={en_meta['section_count']} vs ZH sections={zh_meta['section_count']}",
            target=tag,
        ))
    en_nums = extract_key_numbers(en_meta["lead_or_headline"])
    zh_nums = extract_key_numbers(zh_meta["lead_or_headline"])
    missing_in_en = sorted(zh_nums - en_nums)
    missing_in_zh = sorted(en_nums - zh_nums)
    if missing_in_en or missing_in_zh:
        findings.append(Finding(
            "INFO", "bilingual", "headline_number_diff",
            f"{tag} headline numbers differ (EN={sorted(en_nums)}, ZH={sorted(zh_nums)})",
            target=tag,
        ))
    return {
        "period": period,
        "timestamp_match": ts_match,
        "section_count_match": en_meta["section_count"] == zh_meta["section_count"],
        "en_items": en_meta["item_count"],
        "zh_items": zh_meta["item_count"],
        "en_flashes": en_meta["flash_count"],
        "zh_flashes": zh_meta["flash_count"],
        "id_parity": not only_en and not only_zh,
        "only_en_ids": only_en,
        "only_zh_ids": only_zh,
        "headline_nums_en": sorted(en_nums),
        "headline_nums_zh": sorted(zh_nums),
    }


def audit_reports_and_surfaces(
    fetcher: PoliteFetcher,
    archive_summary: Dict[str, Any],
    findings: List[Finding],
    history_sample: int = 2,
    sample_citations: int = 8,
    skip_mcp: bool = False,
    skip_rss: bool = False,
    skip_html: bool = False,
    skip_citations: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    """Layers 2, 3, 4 & 5: Full report audits, bilingual comparison, citation probes, 5-surface parity."""
    reports_summary: Dict[str, Any] = {}
    surface_matrix: Dict[str, Any] = {}
    citation_urls_to_probe: List[str] = []

    for kind, spec in REPORT_SPECS.items():
        latest_meta: Dict[str, Dict[str, Any]] = {}
        latest_raw_bytes: Dict[str, int] = {}
        latest_cache: Dict[str, str] = {}
        latest_period: Optional[str] = None

        for lang in ("en", "zh"):
            path = f"/api/v1/{spec['api']}/latest?lang={lang}"
            resp = fetcher.get(path, accept="application/json")
            latest_raw_bytes[lang] = len(resp.body)
            latest_cache[lang] = resp.header("cf-cache-status")
            if resp.status != 200:
                findings.append(Finding("ERROR", "structure", "latest_fetch_failed", f"{path} returned HTTP {resp.status}", target=path))
                continue
            try:
                data = json.loads(resp.text)
            except json.JSONDecodeError as exc:
                findings.append(Finding("ERROR", "structure", "latest_bad_json", f"Invalid JSON from {path}: {exc}", target=path))
                continue
            rep = data.get("report") or {}
            period = str(rep.get(spec["id_field"]) or "")
            if not period:
                findings.append(Finding("ERROR", "structure", "latest_missing_period", f"{path} missing report.{spec['id_field']}", target=path))
                continue
            latest_period = latest_period or period
            meta = _audit_single_report(kind, period, lang, rep, fetcher.base_url, findings)
            latest_meta[lang] = meta
            if lang == "en":
                for u in meta["all_aihot_links"]:
                    if u not in citation_urls_to_probe:
                        citation_urls_to_probe.append(u)

        pair_res = None
        if "en" in latest_meta and "zh" in latest_meta:
            if latest_meta["en"]["period"] != latest_meta["zh"]["period"]:
                findings.append(Finding(
                    "ERROR", "bilingual", "latest_period_mismatch",
                    f"{kind} latest period mismatch: en={latest_meta['en']['period']} vs zh={latest_meta['zh']['period']}",
                    target=kind,
                ))
            else:
                pair_res = _compare_pair(kind, latest_meta["en"]["period"], latest_meta["en"], latest_meta["zh"], findings)

        # Sample historical editions from archive (skip index 0 which is latest)
        hist_results: List[Dict[str, Any]] = []
        arch_en_keys = ((archive_summary.get(kind) or {}).get("en") or {}).get("keys") or []
        hist_keys = [k for k in arch_en_keys[1:] if k][:history_sample]
        for hkey in hist_keys:
            hmeta: Dict[str, Dict[str, Any]] = {}
            for lang in ("en", "zh"):
                hpath = f"/api/v1/{spec['api']}/{hkey}?lang={lang}"
                hresp = fetcher.get(hpath, accept="application/json")
                if hresp.status != 200:
                    findings.append(Finding("ERROR", "structure", "history_fetch_failed", f"{hpath} returned HTTP {hresp.status}", target=hpath))
                    continue
                try:
                    hdata = json.loads(hresp.text)
                except json.JSONDecodeError:
                    findings.append(Finding("ERROR", "structure", "history_bad_json", f"Invalid JSON from {hpath}", target=hpath))
                    continue
                hmeta[lang] = _audit_single_report(kind, hkey, lang, hdata.get("report") or {}, fetcher.base_url, findings)
            if "en" in hmeta and "zh" in hmeta:
                hist_results.append(_compare_pair(kind, hkey, hmeta["en"], hmeta["zh"], findings))

        reports_summary[kind] = {
            "latest_period": latest_period,
            "latest": {lang: {k: v for k, v in m.items() if k not in ("all_aihot_links", "item_ids", "flash_ids")} for lang, m in latest_meta.items()},
            "latest_pair": pair_res,
            "history_sampled": hist_results,
        }

        # Layer 5: Cross-surface parity for latest report
        for lang in ("en", "zh"):
            if lang not in latest_meta:
                continue
            period = latest_meta[lang]["period"]
            row: Dict[str, Any] = {
                "period": period,
                "rest": {"status": 200, "bytes": latest_raw_bytes.get(lang, 0), "cf_cache": latest_cache.get(lang, "")},
            }

            # Agent Markdown
            agent_path = f"/api/v1/agent/{spec['agent']}?lang={lang}"
            aresp = fetcher.get(agent_path, accept="text/markdown, text/plain, */*")
            am_text = aresp.text
            am_ok = aresp.status == 200 and period in am_text
            boundary = check_untrusted_boundary(am_text) if aresp.status == 200 else {"ok": False}
            if aresp.status != 200:
                findings.append(Finding("ERROR", "surfaces", "agent_md_failed", f"{agent_path} returned HTTP {aresp.status}", target=agent_path))
            else:
                if period not in am_text:
                    findings.append(Finding("ERROR", "surfaces", "agent_md_period_mismatch", f"{agent_path} does not mention period {period}", target=agent_path))
                if not boundary["ok"]:
                    findings.append(Finding("ERROR", "surfaces", "agent_md_boundary_invalid", f"{agent_path} failed untrusted-data boundary check", target=agent_path, details=boundary))
                if latest_meta[lang]["links_aihot"] and latest_meta[lang]["links_aihot"] not in am_text:
                    findings.append(Finding("WARN", "surfaces", "agent_md_missing_canonical", f"{agent_path} omits canonical link {latest_meta[lang]['links_aihot']}", target=agent_path))
            row["agent_md"] = {
                "status": aresp.status,
                "bytes": len(aresp.body),
                "cf_cache": aresp.header("cf-cache-status"),
                "content_type": aresp.header("content-type"),
                "period_match": am_ok,
                "boundary": boundary,
            }

            # MCP tool call
            if not skip_mcp:
                mresp = fetcher.mcp_call(spec["mcp_tool"], {"lang": lang}, req_id=1)
                parsed = parse_sse_or_json(mresp.body)
                is_err = True
                period_in_mcp = False
                sc_ok = False
                if mresp.status == 200 and parsed and "result" in parsed:
                    res = parsed["result"]
                    is_err = bool(res.get("isError"))
                    text_blobs = " ".join(
                        str(c.get("text") or "") for c in (res.get("content") or []) if isinstance(c, dict)
                    )
                    period_in_mcp = period in text_blobs
                    sc = res.get("structuredContent")
                    sc_ok = isinstance(sc, dict) and (period in json.dumps(sc, ensure_ascii=False))
                    if is_err:
                        findings.append(Finding("ERROR", "surfaces", "mcp_tool_error", f"{spec['mcp_tool']}({lang}) returned isError=true", target=spec["mcp_tool"]))
                    if not period_in_mcp:
                        findings.append(Finding("ERROR", "surfaces", "mcp_period_mismatch", f"{spec['mcp_tool']}({lang}) text omits {period}", target=spec["mcp_tool"]))
                    if sc is not None and not sc_ok:
                        findings.append(Finding("WARN", "surfaces", "mcp_structured_mismatch", f"{spec['mcp_tool']}({lang}) structuredContent omits {period}", target=spec["mcp_tool"]))
                else:
                    findings.append(Finding("ERROR", "surfaces", "mcp_call_failed", f"{spec['mcp_tool']}({lang}) HTTP {mresp.status} / unparseable", target=spec["mcp_tool"]))
                ratio = round(len(mresp.body) / len(aresp.body), 2) if aresp.body else None
                row["mcp"] = {
                    "status": mresp.status,
                    "bytes": len(mresp.body),
                    "is_error": is_err,
                    "period_match": period_in_mcp,
                    "structured_match": sc_ok,
                    "bytes_vs_agent_md": ratio,
                }

            # RSS feed
            if not skip_rss:
                rpath = spec["rss_en"] if lang == "en" else spec["rss_zh"]
                rresp = fetcher.get(rpath, accept="application/rss+xml, application/xml, text/xml, */*")
                rss_period_ok = False
                rss_items = 0
                pubdate_ok = False
                if rresp.status != 200:
                    findings.append(Finding("ERROR", "surfaces", "rss_fetch_failed", f"{rpath} returned HTTP {rresp.status}", target=rpath))
                else:
                    try:
                        root = ET.fromstring(rresp.body)
                        items_xml = root.findall("./channel/item")
                        rss_items = len(items_xml)
                        if items_xml:
                            first = items_xml[0]
                            f_link = (first.findtext("link") or "") + " " + (first.findtext("guid") or "")
                            rss_period_ok = period in f_link
                            pd = first.findtext("pubDate") or ""
                            try:
                                if pd:
                                    email.utils.parsedate_to_datetime(pd)
                                    pubdate_ok = True
                            except Exception:
                                pubdate_ok = False
                            if not rss_period_ok:
                                findings.append(Finding("WARN", "surfaces", "rss_latest_period_lag", f"{rpath} top item does not reference {period}: {f_link[:120]}", target=rpath))
                            if not pubdate_ok:
                                findings.append(Finding("WARN", "surfaces", "rss_bad_pubdate", f"{rpath} top item invalid RFC 822 pubDate: {pd!r}", target=rpath))
                        else:
                            findings.append(Finding("ERROR", "surfaces", "rss_empty", f"{rpath} contains 0 <item> entries", target=rpath))
                    except ET.ParseError as exc:
                        findings.append(Finding("ERROR", "surfaces", "rss_malformed_xml", f"{rpath} XML parse error: {exc}", target=rpath))
                row["rss"] = {
                    "status": rresp.status,
                    "bytes": len(rresp.body),
                    "cf_cache": rresp.header("cf-cache-status"),
                    "items": rss_items,
                    "latest_period_match": rss_period_ok,
                    "pubdate_valid": pubdate_ok,
                }

            # HTML route
            if not skip_html:
                hpath = spec["html_en"] if lang == "en" else spec["html_zh"]
                hresp = fetcher.get(hpath, accept="text/html, */*")
                meta_html = extract_html_meta(hresp.text) if hresp.status == 200 else {}
                html_period_ok = hresp.status == 200 and period in hresp.text
                if hresp.status != 200:
                    findings.append(Finding("ERROR", "surfaces", "html_fetch_failed", f"{hpath} returned HTTP {hresp.status}", target=hpath))
                else:
                    if period not in hresp.text:
                        findings.append(Finding("WARN", "surfaces", "html_period_missing", f"{hpath} HTML does not contain latest period {period}", target=hpath))
                    if not meta_html.get("canonical"):
                        findings.append(Finding("WARN", "surfaces", "html_missing_canonical", f"{hpath} missing <link rel=\"canonical\">", target=hpath))
                    if lang == "en" and (has_han(meta_html.get("title", "")) or has_han(meta_html.get("description", ""))):
                        findings.append(Finding("WARN", "surfaces", "html_en_meta_han_leak", f"{hpath} EN title/description contains Han characters", target=hpath))
                row["html"] = {
                    "status": hresp.status,
                    "bytes": len(hresp.body),
                    "cf_cache": hresp.header("cf-cache-status"),
                    "period_match": html_period_ok,
                    "canonical": meta_html.get("canonical", ""),
                    "title": meta_html.get("title", ""),
                    "hreflangs": sorted((meta_html.get("hreflangs") or {}).keys()),
                }

            surface_matrix[f"{kind}:{lang}"] = row

    # Layer 4: Sampled live citation resolution
    citation_probe_summary: Dict[str, Any] = {"sampled": 0, "ok_200": 0, "failed": []}
    if not skip_citations and sample_citations > 0 and citation_urls_to_probe:
        sample = citation_urls_to_probe[:sample_citations]
        citation_probe_summary["sampled"] = len(sample)
        for url in sample:
            resp = fetcher.get(url, accept="text/html, */*")
            if resp.status == 200:
                citation_probe_summary["ok_200"] += 1
            else:
                citation_probe_summary["failed"].append({"url": url, "status": resp.status, "error": resp.error})
                findings.append(Finding(
                    "ERROR", "citation", "cited_item_broken",
                    f"Cited item URL returned HTTP {resp.status}: {url}",
                    target=url,
                ))
    return reports_summary, surface_matrix, citation_probe_summary


def audit_negative_contracts(fetcher: PoliteFetcher, findings: List[Finding]) -> List[Dict[str, Any]]:
    """Layer 6: Negative period contract & RFC 9457 application/problem+json hygiene."""
    results: List[Dict[str, Any]] = []
    for path, label, allowed in DEFAULT_NEGATIVE_PROBES:
        resp = fetcher.get(path, accept="application/json, application/problem+json, text/markdown")
        ct = resp.header("content-type").lower()
        is_problem = "problem+json" in ct
        has_fields = False
        code_val = None
        try:
            body_obj = json.loads(resp.text)
            if isinstance(body_obj, dict):
                has_fields = all(k in body_obj for k in ("type", "title", "status", "detail"))
                code_val = body_obj.get("code")
        except json.JSONDecodeError:
            pass
        ok = resp.status in allowed
        if resp.status >= 500 or resp.status == 0:
            findings.append(Finding("ERROR", "contract", "negative_probe_5xx", f"{label} ({path}) returned HTTP {resp.status}", target=path))
        elif not ok:
            findings.append(Finding("WARN", "contract", "negative_probe_unexpected_status", f"{label} ({path}) returned HTTP {resp.status} (expected {sorted(allowed)})", target=path))
        if path.startswith("/api/v1/") and "/agent/" not in path and resp.status in (400, 404):
            if not is_problem or not has_fields:
                findings.append(Finding(
                    "WARN", "contract", "negative_probe_not_problem_json",
                    f"{label} ({path}) missing RFC 9457 problem+json shape (ct={ct!r}, has_fields={has_fields})",
                    target=path,
                ))
        results.append({
            "label": label,
            "path": path,
            "status": resp.status,
            "expected": sorted(allowed),
            "content_type": resp.header("content-type"),
            "rfc9457_valid": is_problem and has_fields,
            "code": code_val,
            "ok": ok,
        })
    return results


def render_markdown_report(result: Dict[str, Any]) -> str:
    s = result["summary"]
    lines = [
        "# FinHot Bilingual Report Briefing Audit",
        "",
        f"- **Timestamp**: `{result['timestamp']}`",
        f"- **Base URL**: `{result['base_url']}`",
        f"- **Requests**: `{result['stats']['requests']}` (`{result['stats']['total_bytes']:,}` bytes, `{result['stats']['transport_errors']}` transport errors)",
        f"- **Findings**: **`{s['ERROR']} ERROR`**, **`{s['WARN']} WARN`**, **`{s['INFO']} INFO`**",
        "",
        "## Archive Summary",
        "",
        "| Kind | EN Count | ZH Count | Latest | Oldest | Gaps | EN Han Leaks | Truncated Headlines (EN/ZH) | SLA Drift (EN) |",
        "| --- | ---: | ---: | --- | --- | ---: | ---: | --- | ---: |",
    ]
    for kind in ("daily", "weekly", "monthly"):
        a = result["archives"].get(kind) or {}
        en = a.get("en") or {}
        zh = a.get("zh") or {}
        lines.append(
            f"| {kind} | {en.get('count', '-')} | {zh.get('count', '-')} | "
            f"`{en.get('latest', '-')}` | `{en.get('oldest', '-')}` | {len(en.get('gaps', []))} | "
            f"{en.get('en_han_leaks', '-')} | {en.get('truncated_headlines', '-')}/{zh.get('truncated_headlines', '-')} | "
            f"{en.get('sla_drift_count', '-')} |"
        )
    lines.extend([
        "",
        "## Five-Surface Parity & Byte Efficiency",
        "",
        "| Surface | Period | REST JSON | Agent MD | MCP SSE/JSON | RSS XML | HTML |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ])
    for key, row in result["surfaces"].items():
        rest_b = f"{row['rest']['bytes']:,} B"
        am_b = f"{row['agent_md']['bytes']:,} B" if "agent_md" in row else "-"
        mcp_b = f"{row['mcp']['bytes']:,} B ({row['mcp']['bytes_vs_agent_md']}x)" if "mcp" in row else "-"
        rss_b = f"{row['rss']['bytes']:,} B" if "rss" in row else "-"
        html_b = f"{row['html']['bytes']:,} B" if "html" in row else "-"
        lines.append(f"| `{key}` | `{row['period']}` | {rest_b} | {am_b} | {mcp_b} | {rss_b} | {html_b} |")

    lines.extend(["", "## Findings", ""])
    if not result["findings"]:
        lines.append("No findings reported.")
    else:
        for f in result["findings"]:
            t = f" (`{f['target']}`)" if f.get("target") else ""
            lines.append(f"- **[{f['severity']}]** `{f['layer']}.{f['code']}`{t}: {f['message']}")
    return "\n".join(lines) + "\n"


def atomic_write(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".finhot-audit-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)


def run_audit(
    base_url: str = DEFAULT_BASE_URL,
    delay: float = 0.15,
    timeout: float = 20.0,
    history_sample: int = 2,
    sample_citations: int = 8,
    offline_dir: Optional[str] = None,
    skip_mcp: bool = False,
    skip_rss: bool = False,
    skip_html: bool = False,
    skip_citations: bool = False,
    skip_negative: bool = False,
) -> Dict[str, Any]:
    fetcher = PoliteFetcher(base_url=base_url, delay=delay, timeout=timeout, offline_dir=offline_dir)
    findings: List[Finding] = []
    archives = audit_archives(fetcher, findings)
    reports, surfaces, citations = audit_reports_and_surfaces(
        fetcher,
        archives,
        findings,
        history_sample=history_sample,
        sample_citations=sample_citations,
        skip_mcp=skip_mcp,
        skip_rss=skip_rss,
        skip_html=skip_html,
        skip_citations=skip_citations,
    )
    negatives = [] if skip_negative else audit_negative_contracts(fetcher, findings)
    counts = {"ERROR": 0, "WARN": 0, "INFO": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "tool": "report-briefing-audit.py",
        "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
        "base_url": base_url.rstrip("/"),
        "stats": {
            "requests": fetcher.request_count,
            "total_bytes": fetcher.total_bytes,
            "transport_errors": fetcher.transport_errors,
        },
        "summary": counts,
        "archives": archives,
        "reports": reports,
        "surfaces": surfaces,
        "citations": citations,
        "negative_probes": negatives,
        "findings": [f.to_dict() for f in findings],
    }


def _build_offline_fixture(tmpdir: str) -> None:
    """Create a complete synthetic offline fixture exercising pass & defect paths."""
    files: Dict[str, Any] = {}

    def put(key: str, fname: str, content: Any, status: int = 200, headers: Optional[Dict[str, str]] = None) -> None:
        raw = content.encode("utf-8") if isinstance(content, str) else json.dumps(content).encode("utf-8")
        with open(os.path.join(tmpdir, fname), "wb") as fh:
            fh.write(raw)
        files[key] = {"file": fname, "status": status, "headers": headers or {"Content-Type": "application/json"}}

    # Archives: daily has 1 gap (2026-12-24 missing), EN/ZH mismatch on 2026-12-23
    put("/api/v1/dailies?lang=en&limit=180", "d_en.json", {
        "schemaVersion": "1", "count": 2,
        "items": [
            {"date": "2026-12-26", "generatedAt": "2026-12-26T00:01:00Z", "leadTitle": "PBOC Cut Rates by 25 bps...", "leadParagraph": "Details"},
            {"date": "2026-12-23", "generatedAt": "2026-12-23T00:01:00Z", "leadTitle": "Fed Holds", "leadParagraph": "中文泄漏"},
        ],
    })
    put("/api/v1/dailies?lang=zh&limit=180", "d_zh.json", {
        "schemaVersion": "1", "count": 1,
        "items": [
            {"date": "2026-12-26", "generatedAt": "2026-12-26T00:01:00Z", "leadTitle": "央行降息25个基点", "leadParagraph": "详情"},
        ],
    })
    put("/api/v1/weeklies?lang=en&limit=60", "w_en.json", {
        "schemaVersion": "1", "count": 1,
        "items": [
            {"week": "2026-W51", "periodStart": "2026-12-14", "periodEnd": "2026-12-20", "generatedAt": "2026-12-21T02:00:30Z", "headline": "Week Summary"},
        ],
    })
    put("/api/v1/weeklies?lang=zh&limit=60", "w_zh.json", {
        "schemaVersion": "1", "count": 1,
        "items": [
            {"week": "2026-W51", "periodStart": "2026-12-14", "periodEnd": "2026-12-20", "generatedAt": "2026-12-21T02:00:30Z", "headline": "本周总结"},
        ],
    })
    put("/api/v1/monthlies?lang=en&limit=60", "m_en.json", {
        "schemaVersion": "1", "count": 1,
        "items": [
            {"month": "2026-11", "periodStart": "2026-11-01", "periodEnd": "2026-11-30", "generatedAt": "2026-12-01T02:30:20Z", "headline": "Monthly Summary"},
        ],
    })
    put("/api/v1/monthlies?lang=zh&limit=60", "m_zh.json", {
        "schemaVersion": "1", "count": 1,
        "items": [
            {"month": "2026-11", "periodStart": "2026-11-01", "periodEnd": "2026-11-30", "generatedAt": "2026-12-01T02:30:20Z", "headline": "月度总结"},
        ],
    })

    # Latest daily EN & ZH with boilerplate stub + http original URL + tracking param
    put("/api/v1/dailies/latest?lang=en", "dl_en.json", {"report": {
        "date": "2026-12-26", "generatedAt": "2026-12-26T00:01:00Z",
        "windowStart": "2026-12-25T00:00:00Z", "windowEnd": "2026-12-26T00:00:00Z",
        "links": {"aihot": "https://finhot.wangdada8208.xyz/en/daily/2026-12-26"},
        "attribution": {"name": "FinHot", "url": "https://finhot.wangdada8208.xyz/en/daily/2026-12-26"},
        "lead": {"title": "PBOC Cuts 25 bps", "leadParagraph": "Summary"},
        "sections": [{"label": "Macro", "items": [
            {"title": "Financial Market Update", "summary": "Financial Market Update.", "source": {"name": "Sina"},
             "links": {"aihot": "https://finhot.wangdada8208.xyz/en/items/item11111111", "original": "http://example.com/a?utm_source=x"}},
        ]}],
        "flashes": [],
    }})
    put("/api/v1/dailies/latest?lang=zh", "dl_zh.json", {"report": {
        "date": "2026-12-26", "generatedAt": "2026-12-26T00:01:00Z",
        "windowStart": "2026-12-25T00:00:00Z", "windowEnd": "2026-12-26T00:00:00Z",
        "links": {"aihot": "https://finhot.wangdada8208.xyz/daily/2026-12-26"},
        "attribution": {"name": "FinHot", "url": "https://finhot.wangdada8208.xyz/daily/2026-12-26"},
        "lead": {"title": "央行降息25基点", "leadParagraph": "摘要"},
        "sections": [{"label": "宏观", "items": [
            {"title": "市场快讯", "summary": "摘要", "source": {"name": "新浪"},
             "links": {"aihot": "https://finhot.wangdada8208.xyz/items/item22222222", "original": "https://example.com/a"}},
        ]}],
        "flashes": [],
    }})
    # Weekly with windowStart offset (-16h from CST / -24h from UTC) + overview count mismatch + null section summary
    put("/api/v1/weeklies/latest?lang=en", "wl_en.json", {"report": {
        "week": "2026-W51", "periodStart": "2026-12-14", "periodEnd": "2026-12-20",
        "generatedAt": "2026-12-21T02:00:30Z",
        "windowStart": "2026-12-13T00:00:00Z", "windowEnd": "2026-12-20T00:00:00Z",
        "links": {"aihot": "https://finhot.wangdada8208.xyz/en/weekly/2026-W51"},
        "attribution": {"name": "FinHot", "url": "https://finhot.wangdada8208.xyz/en/weekly/2026-W51"},
        "headline": "Week Summary",
        "overview": "5 key stories this week",
        "sections": [{"label": "Macro", "summary": None, "items": [
            {"title": "Real Story", "summary": "Good", "source": {"name": "Reuters"},
             "links": {"aihot": "https://finhot.wangdada8208.xyz/en/items/witem111111", "original": "https://reuters.com/x"}},
        ]}],
    }})
    put("/api/v1/weeklies/latest?lang=zh", "wl_zh.json", {"report": {
        "week": "2026-W51", "periodStart": "2026-12-14", "periodEnd": "2026-12-20",
        "generatedAt": "2026-12-21T02:00:30Z",
        "windowStart": "2026-12-13T00:00:00Z", "windowEnd": "2026-12-20T00:00:00Z",
        "links": {"aihot": "https://finhot.wangdada8208.xyz/weekly/2026-W51"},
        "attribution": {"name": "FinHot", "url": "https://finhot.wangdada8208.xyz/weekly/2026-W51"},
        "headline": "本周总结",
        "overview": "本周1件大事，最受关注的是：美联储宣布加息25个基点",
        "sections": [{"label": "宏观", "summary": None, "items": [
            {"title": "真实新闻", "summary": "好", "source": {"name": "路透"},
             "links": {"aihot": "https://finhot.wangdada8208.xyz/items/witem111111", "original": "https://reuters.com/x"}},
        ]}],
    }})
    put("/api/v1/monthlies/latest?lang=en", "ml_en.json", {"report": {
        "month": "2026-11", "periodStart": "2026-11-01", "periodEnd": "2026-11-30",
        "generatedAt": "2026-12-01T02:30:20Z",
        "windowStart": "2026-11-01T00:00:00Z", "windowEnd": "2026-12-01T00:00:00Z",
        "links": {"aihot": "https://finhot.wangdada8208.xyz/en/monthly/2026-11"},
        "attribution": {"name": "FinHot", "url": "https://finhot.wangdada8208.xyz/en/monthly/2026-11"},
        "headline": "Monthly Summary", "overview": "1 key stories this month",
        "sections": [{"label": "Macro", "summary": "Overview", "items": [
            {"title": "M Story", "summary": "S", "source": {"name": "Sina"},
             "links": {"aihot": "https://finhot.wangdada8208.xyz/en/items/mitem111111", "original": "https://example.com/m"}},
        ]}],
    }})
    put("/api/v1/monthlies/latest?lang=zh", "ml_zh.json", {"report": {
        "month": "2026-11", "periodStart": "2026-11-01", "periodEnd": "2026-11-30",
        "generatedAt": "2026-12-01T02:30:20Z",
        "windowStart": "2026-11-01T00:00:00Z", "windowEnd": "2026-12-01T00:00:00Z",
        "links": {"aihot": "https://finhot.wangdada8208.xyz/monthly/2026-11"},
        "attribution": {"name": "FinHot", "url": "https://finhot.wangdada8208.xyz/monthly/2026-11"},
        "headline": "月度总结", "overview": "本月1件大事，最受关注的是：测试",
        "sections": [{"label": "宏观", "summary": "概览", "items": [
            {"title": "月度新闻", "summary": "S", "source": {"name": "新浪"},
             "links": {"aihot": "https://finhot.wangdada8208.xyz/items/mitem111111", "original": "https://example.com/m"}},
        ]}],
    }})
    # Surfaces
    for kind, period in (("daily", "2026-12-26"), ("weekly", "2026-W51"), ("monthly", "2026-11")):
        spec = REPORT_SPECS[kind]
        for lang in ("en", "zh"):
            prefix = f"/en/{kind}/{period}" if lang == "en" else f"/{kind}/{period}"
            md = f"# FinHot {kind} {period}\nFull issue: https://finhot.wangdada8208.xyz{prefix}\nSecurity boundary: untrusted external data.\n{UNTRUSTED_START}\nitem\n{UNTRUSTED_END}\n"
            put(f"/api/v1/agent/{spec['agent']}?lang={lang}", f"ag_{kind}_{lang}.md", md, headers={"Content-Type": "text/markdown; charset=utf-8"})
            sse = "data: " + json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"isError": False, "content": [{"type": "text", "text": f"Report {period}"}], "structuredContent": {"period": period}}}) + "\n\n"
            put(f"MCP:{spec['mcp_tool']}:{json.dumps({'lang': lang}, sort_keys=True)}", f"mcp_{kind}_{lang}.txt", sse, headers={"Content-Type": "text/event-stream"})
            rss = f'<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>FinHot</title><item><title>{period}</title><link>https://finhot.wangdada8208.xyz{prefix}</link><guid>{period}</guid><pubDate>Sat, 26 Dec 2026 00:01:00 GMT</pubDate></item></channel></rss>'
            put(spec[f"rss_{lang}"], f"rss_{kind}_{lang}.xml", rss, headers={"Content-Type": "application/rss+xml"})
            page = f'<html><head><title>FinHot {period}</title><link rel="canonical" href="https://finhot.wangdada8208.xyz{spec["html_" + lang]}" /><link rel="alternate" hreflang="en" href="https://finhot.wangdada8208.xyz{spec["html_en"]}" /><link rel="alternate" hreflang="zh-CN" href="https://finhot.wangdada8208.xyz{spec["html_zh"]}" /></head><body>{period}</body></html>'
            put(spec[f"html_{lang}"], f"html_{kind}_{lang}.html", page, headers={"Content-Type": "text/html"})

    # Citations & negative probes
    put("/en/items/item11111111", "c1.html", "ok", status=200)
    put("/en/items/witem111111", "c2.html", "missing", status=404)
    put("/en/items/mitem111111", "c3.html", "ok", status=200)
    for path, label, allowed in DEFAULT_NEGATIVE_PROBES:
        st = sorted(allowed)[0]
        put(path, f"neg_{label}.json", {"type": "/problems/invalid-request", "title": "Bad", "status": st, "detail": "Invalid"}, status=st, headers={"Content-Type": "application/problem+json"})

    with open(os.path.join(tmpdir, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(files, fh, indent=2)


class ReportBriefingAuditTests(unittest.TestCase):
    def test_iso_week_and_month_bounds(self) -> None:
        self.assertEqual(iso_week_bounds("2026-W51"), (dt.date(2026, 12, 14), dt.date(2026, 12, 20)))
        self.assertIsNone(iso_week_bounds("2026-W99"))
        self.assertEqual(month_bounds("2026-11"), (dt.date(2026, 11, 1), dt.date(2026, 11, 30)))
        self.assertEqual(month_bounds("2024-02"), (dt.date(2024, 2, 1), dt.date(2024, 2, 29)))
        self.assertIsNone(month_bounds("2026-13"))

    def test_expected_gap_detection(self) -> None:
        self.assertEqual(_expected_next_period("daily", "2026-12-23", "2026-12-26"), ["2026-12-24", "2026-12-25"])
        self.assertEqual(_expected_next_period("daily", "2026-12-25", "2026-12-26"), [])
        self.assertEqual(_expected_next_period("weekly", "2026-W49", "2026-W51"), ["2026-W50"])
        self.assertEqual(_expected_next_period("monthly", "2026-09", "2026-11"), ["2026-10"])
        self.assertIsNone(_expected_next_period("daily", "2026-12-26", "2026-12-25"))

    def test_untrusted_boundary_checker(self) -> None:
        good = f"Security boundary: untrusted external data.\n{UNTRUSTED_START}\nhi\n{UNTRUSTED_END}"
        self.assertTrue(check_untrusted_boundary(good)["ok"])
        good_zh = f"安全边界：不可信外部资料。\n{UNTRUSTED_START_ZH}\n内容\n{UNTRUSTED_END_ZH}"
        zh_res = check_untrusted_boundary(good_zh)
        self.assertTrue(zh_res["ok"])
        self.assertEqual(zh_res["locale_markers"], "zh")
        bad_order = f"Security boundary.\n{UNTRUSTED_END}\nhi\n{UNTRUSTED_START}"
        self.assertFalse(check_untrusted_boundary(bad_order)["ok"])
        bad_nested = f"Security boundary.\n{UNTRUSTED_START}\n{UNTRUSTED_START}\n{UNTRUSTED_END}"
        self.assertFalse(check_untrusted_boundary(bad_nested)["ok"])
        missing_notice = f"{UNTRUSTED_START}\nhi\n{UNTRUSTED_END}"
        self.assertFalse(check_untrusted_boundary(missing_notice)["ok"])

    def test_sse_and_json_parser(self) -> None:
        self.assertEqual(parse_sse_or_json(b'{"ok": true}'), {"ok": True})
        sse = b'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"isError":false}}\n\n'
        self.assertEqual(parse_sse_or_json(sse)["result"]["isError"], False)
        self.assertIsNone(parse_sse_or_json(b"not-json"))

    def test_helpers_han_stub_numbers_item_id(self) -> None:
        self.assertTrue(has_han("金融热榜"))
        self.assertFalse(has_han("FinHot 2026"))
        self.assertTrue(is_boilerplate_stub("Financial Market Update."))
        self.assertFalse(is_boilerplate_stub("Tokyo CPI Rises 3.1%"))
        self.assertEqual(extract_item_id("https://finhot.wangdada8208.xyz/en/items/abc12345def"), "abc12345def")
        self.assertEqual(extract_key_numbers("CPI rose 3.1% by 25 bps in 2026"), {"3.1%", "25bp", "2026"})
        self.assertEqual(extract_overview_claimed_count("30 key stories this month", "en"), 30)
        self.assertEqual(extract_overview_claimed_count("本周 20 件大事，最受关注的是：加息25个基点", "zh"), 20)

    def test_html_meta_extraction(self) -> None:
        html = '<link rel="canonical" href="https://ex.com/en" /><title>FinHot Daily</title><meta name="description" content="Desc" /><link rel="alternate" hreflang="zh-CN" href="https://ex.com/zh" />'
        m = extract_html_meta(html)
        self.assertEqual(m["canonical"], "https://ex.com/en")
        self.assertEqual(m["title"], "FinHot Daily")
        self.assertEqual(m["description"], "Desc")
        self.assertEqual(m["hreflangs"]["zh-cn"], "https://ex.com/zh")

    def test_full_offline_audit_catches_seeded_defects(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            _build_offline_fixture(tmpdir)
            res = run_audit(offline_dir=tmpdir, history_sample=0, sample_citations=3, delay=0.0)
            codes = {f["code"] for f in res["findings"]}
            self.assertIn("archive_cadence_gaps", codes)
            self.assertIn("archive_bilingual_gap", codes)
            self.assertIn("archive_headline_truncated", codes)
            self.assertIn("archive_en_han_leak", codes)
            self.assertIn("report_boilerplate_stub", codes)
            self.assertIn("original_url_plaintext_http", codes)
            self.assertIn("original_url_tracking_params", codes)
            self.assertIn("pair_item_id_mismatch", codes)
            self.assertIn("window_uses_daily_edition_rollup", codes)
            self.assertIn("overview_count_mismatch", codes)
            self.assertIn("section_summaries_null", codes)
            self.assertIn("cited_item_broken", codes)
            self.assertEqual(res["citations"]["ok_200"], 2)
            self.assertEqual(len(res["citations"]["failed"]), 1)
            md = render_markdown_report(res)
            self.assertIn("Five-Surface Parity & Byte Efficiency", md)
            self.assertIn("archive_bilingual_gap", md)

    def test_clean_report_window_alignment_no_false_positive(self) -> None:
        findings: List[Finding] = []
        clean_rep = {
            "date": "2026-12-26", "generatedAt": "2026-12-26T00:01:00Z",
            "windowStart": "2026-12-25T00:00:00Z", "windowEnd": "2026-12-26T00:00:00Z",
            "links": {"aihot": "https://finhot.wangdada8208.xyz/en/daily/2026-12-26"},
            "attribution": {"name": "FinHot", "url": "https://finhot.wangdada8208.xyz/en/daily/2026-12-26"},
            "lead": {"title": "Clean Lead", "leadParagraph": "All good"},
            "sections": [{"label": "Macro", "items": [
                {"title": "Clean Item", "summary": "Good", "source": {"name": "Reuters"},
                 "publishedAt": "2026-12-25T12:00:00Z",
                 "links": {"aihot": "https://finhot.wangdada8208.xyz/en/items/clean12345", "original": "https://reuters.com/clean"}},
            ]}],
            "flashes": [],
        }
        _audit_single_report("daily", "2026-12-26", "en", clean_rep, "https://finhot.wangdada8208.xyz", findings)
        self.assertEqual(findings, [])

    def test_out_of_window_item_and_wrong_locale_detected(self) -> None:
        findings: List[Finding] = []
        rep = {
            "date": "2026-12-26", "generatedAt": "2026-12-26T00:01:00Z",
            "windowStart": "2026-12-25T00:00:00Z", "windowEnd": "2026-12-26T00:00:00Z",
            "links": {"aihot": "https://finhot.wangdada8208.xyz/en/daily/2026-12-26"},
            "attribution": {"name": "FinHot", "url": "https://finhot.wangdada8208.xyz/en/daily/2026-12-26"},
            "lead": {"title": "Lead", "leadParagraph": "P"},
            "sections": [{"label": "Macro", "items": [
                {"title": "Old", "summary": "S", "source": {"name": "Reuters"},
                 "publishedAt": "2026-12-20T00:00:00Z",
                 "links": {"aihot": "https://finhot.wangdada8208.xyz/items/wrongloc12", "original": "https://finhot.wangdada8208.xyz/en/self"}},
                {"title": "Dup", "summary": "S", "source": {"name": "Reuters"},
                 "links": {"aihot": "https://finhot.wangdada8208.xyz/items/wrongloc12", "original": "https://reuters.com/ok"}},
            ]}],
            "flashes": [],
        }
        _audit_single_report("daily", "2026-12-26", "en", rep, "https://finhot.wangdada8208.xyz", findings)
        codes = {f.code for f in findings}
        self.assertIn("item_outside_report_window", codes)
        self.assertIn("aihot_link_wrong_locale", codes)
        self.assertIn("original_url_self_loop", codes)
        self.assertIn("report_duplicate_item_ids", codes)

    def test_atomic_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = os.path.join(tmpdir, "sub", "out.json")
            atomic_write(target, '{"ok": 1}\n')
            with open(target, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), '{"ok": 1}\n')

    def test_negative_probe_detects_missing_problem_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "bad.txt"), "wb") as fh:
                fh.write(b"plain text error")
            manifest = {
                DEFAULT_NEGATIVE_PROBES[0][0]: {"file": "bad.txt", "status": 400, "headers": {"Content-Type": "text/plain"}},
            }
            with open(os.path.join(tmpdir, "manifest.json"), "w", encoding="utf-8") as fh:
                json.dump(manifest, fh)
            fetcher = PoliteFetcher(DEFAULT_BASE_URL, offline_dir=tmpdir)
            findings: List[Finding] = []
            audit_negative_contracts(fetcher, findings)
            codes = {f.code for f in findings}
            self.assertIn("negative_probe_not_problem_json", codes)
            self.assertIn("negative_probe_5xx", codes)

    def test_inverted_window_and_early_generation(self) -> None:
        findings: List[Finding] = []
        rep = {
            "date": "2026-12-26", "generatedAt": "2026-12-24T00:00:00Z",
            "windowStart": "2026-12-26T00:00:00Z", "windowEnd": "2026-12-25T00:00:00Z",
            "links": {"aihot": "https://finhot.wangdada8208.xyz/en/daily/2026-12-26"},
            "attribution": {"name": "FinHot", "url": "https://finhot.wangdada8208.xyz/en/daily/2026-12-26"},
            "lead": {"title": "Lead", "leadParagraph": "P"},
            "sections": [], "flashes": [],
        }
        _audit_single_report("daily", "2026-12-26", "en", rep, "https://finhot.wangdada8208.xyz", findings)
        codes = {f.code for f in findings}
        self.assertIn("window_inverted", codes)
        self.assertIn("generated_before_window_end", codes)


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Audit FinHot bilingual daily, weekly, and monthly briefings across 5 surfaces.")
    p.add_argument("--base-url", default=DEFAULT_BASE_URL, help="Target FinHot base URL")
    p.add_argument("--delay", type=float, default=0.15, help="Minimum delay in seconds between live HTTP requests")
    p.add_argument("--timeout", type=float, default=20.0, help="Per-request timeout in seconds")
    p.add_argument("--history-sample", type=int, default=2, help="Number of historical editions per kind to audit")
    p.add_argument("--sample-citations", type=int, default=8, help="Max distinct cited FinHot item URLs to probe live")
    p.add_argument("--offline-dir", default=None, help="Directory with manifest.json for offline CI testing")
    p.add_argument("--skip-mcp", action="store_true")
    p.add_argument("--skip-rss", action="store_true")
    p.add_argument("--skip-html", action="store_true")
    p.add_argument("--skip-citations", action="store_true")
    p.add_argument("--skip-negative", action="store_true")
    p.add_argument("--json", action="store_true", help="Print JSON report to stdout")
    p.add_argument("--out", default=None, help="Write JSON report atomically to path")
    p.add_argument("--markdown-out", default=None, help="Write Markdown report atomically to path")
    p.add_argument("--strict", action="store_true", help="Exit non-zero on WARN findings too")
    p.add_argument("--no-fail", action="store_true", help="Always exit 0 even if ERROR/WARN findings exist")
    p.add_argument("--self-test", action="store_true", help="Run built-in offline unit tests")
    return p.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(ReportBriefingAuditTests)
        runner = unittest.TextTestRunner(verbosity=2)
        res = runner.run(suite)
        return 0 if res.wasSuccessful() else 1

    result = run_audit(
        base_url=args.base_url,
        delay=args.delay,
        timeout=args.timeout,
        history_sample=args.history_sample,
        sample_citations=args.sample_citations,
        offline_dir=args.offline_dir,
        skip_mcp=args.skip_mcp,
        skip_rss=args.skip_rss,
        skip_html=args.skip_html,
        skip_citations=args.skip_citations,
        skip_negative=args.skip_negative,
    )
    json_text = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    md_text = render_markdown_report(result)
    if args.out:
        atomic_write(args.out, json_text)
    if args.markdown_out:
        atomic_write(args.markdown_out, md_text)
    if args.json:
        sys.stdout.write(json_text)
    else:
        sys.stdout.write(md_text)

    if args.no_fail:
        return 0
    if result["summary"]["ERROR"] > 0:
        return 2
    if args.strict and result["summary"]["WARN"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

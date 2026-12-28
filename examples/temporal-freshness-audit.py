#!/usr/bin/env python3
"""Zero-dependency temporal semantics, timezone, freshness & lastmod auditor.

Uses only the Python 3.8+ standard library. Performs a strictly read-only,
bounded, seven-layer audit across FinHot's REST API v1, edition reports
(daily/weekly/monthly), RSS/Atom feeds, XML sitemaps, bilingual HTML pages,
JSON-LD, story timelines, and Agent Markdown endpoints:

  1. HTTP clock skew & temporal headers: parses RFC 9110 Date, Last-Modified,
     Expires, Age, and Cache-Control across HTML, REST API v1, Agent Markdown,
     RSS/Atom, and XML sitemaps. Measures |server Date - local UTC| clock skew
     and checks Last-Modified presence, non-future bounds, and Age validity.
  2. REST API v1 RFC 3339 grammar, normalization & ingestion latency: walks
     every timestamp field across /api/v1/items, /api/v1/hot-topics,
     /api/v1/selected/snapshot, latest daily/weekly/monthly reports, and
     sampled stories. Validates strict RFC 3339 syntax and real calendar dates
     (rejecting naive timestamps, spaces, or invalid leap days), tracks UTC
     offset and fractional-second precision distributions, flags future dates,
     epoch sentinels (< 2020-01-01), null publishedAt ratios, and
     discoveredAt < publishedAt inversions, checks descending monotonicity, and
     computes ingestion latency percentiles (min/p50/p90/p95/max + buckets).
  3. Edition calendar windows & archive continuity: audits daily, weekly, and
     monthly archives and /latest endpoints (EN & ZH) for duplicate keys,
     ordering, calendar/ISO-week gaps, latest-vs-archive parity, EN/ZH window
     equality, generatedAt >= windowEnd, exact UTC window durations (24h,
     168h, month days * 24h), period-label vs UTC-window offset (documented
     Shanghai edition labels backed by UTC 00:00Z daily windows), and whether
     embedded report items fall inside [windowStart, windowEnd].
  4. Syndication feed temporal hygiene (RSS 2.0 / Atom / alias checks): probes
     /en/feed.xml, /feed.xml, /en/atom.xml, and /atom.xml without following
     redirects to reveal true status, Content-Type, and root format. Validates
     RFC 2822 dates INCLUDING weekday-to-calendar-date accuracy, checks Atom
     RFC 3339 timestamps, channel lastBuildDate vs max(item pubDate), ordering
     monotonicity, future dates, freshness drift vs REST API v1, and exact
     item timestamp parity across RSS and JSON API.
  5. Sitemap index & <lastmod> accuracy: parses /sitemap.xml and discovered
     child sitemaps defensively (rejecting DTD/ENTITY declarations), validates
     W3C Datetime/ISO 8601 syntax, flags future dates and timestamp-spam
     concentration (identical stamps across most URLs), reports precision mix,
     and cross-checks sampled URLs against API, HTML meta, and JSON-LD dates.
  6. Bilingual HTML <time>, OpenGraph & JSON-LD temporal consistency: extracts
     <time datetime>, article:published_time, article:modified_time,
     og:updated_time, and JSON-LD datePublished/dateModified/uploadDate on
     paired EN/ZH routes and sampled story pages. Checks validity, timezone
     presence, dateModified >= datePublished, EN/ZH UTC instant equality, and
     HTML/JSON-LD/API parity (1-second tolerance for millisecond truncation).
  7. Story timeline monotonicity, digest lag & Agent Markdown cross-check:
     validates story report timestamps, min/max bounds vs firstAt/latestAt
     (respecting the documented 50-report timeline cap), ordering monotonicity,
     EN/ZH instant equality, and Agent Markdown embedded date/time strings
     against REST API v1 values.

Intentionally read-only and polite (--delay between requests). Supports
--self-test (offline unittest suite), --json (file or '-'), --md,
--fail-on {error,warn,none}, and atomic file writes.
"""

from __future__ import annotations

import argparse
import calendar
import collections
import datetime as dt
import email.utils
import gzip
import html.parser
import json
import math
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
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

USER_AGENT = (
    "finhot-temporal-freshness-audit/1.0 "
    "(+https://github.com/wangdada8208/finhot-mcp)"
)

DEFAULT_BASE_URL = "https://finhot.wangdada8208.xyz"
DEFAULT_DELAY = 0.20
DEFAULT_TIMEOUT = 15.0
SHANGHAI_TZ = dt.timezone(dt.timedelta(hours=8), name="CST")
SENTINEL_EPOCH = dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc)
TIMELINE_CAP = 50

RFC3339_RE = re.compile(
    r"^(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})"
    r"[Tt]"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
    r"(?:\.(?P<frac>\d+))?"
    r"(?P<tz>[Zz]|[+-]\d{2}:\d{2})$"
)
W3C_DATE_RE = re.compile(r"^(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})$")
ISO_WEEK_RE = re.compile(r"^(?P<year>\d{4})-W(?P<week>\d{2})$")
YEAR_MONTH_RE = re.compile(r"^(?P<year>\d{4})-(?P<month>\d{2})$")
RFC2822_WEEKDAY_RE = re.compile(
    r"^\s*(?P<dow>Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<year>\d{4})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2})(?::(?P<second>\d{2}))?\s+"
    r"(?P<tz>[+-]\d{4}|GMT|UTC|EST|EDT|CST|CDT|MST|MDT|PST|PDT)\s*$"
)
EMBEDDED_ISO_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}(?:[Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:[Zz]|[+-]\d{2}:?\d{2})?)?\b"
)
XML_ENTITY_DECL_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
MAX_AGE_RE = re.compile(r"\bmax-age\s*=\s*(\d+)", re.IGNORECASE)
S_MAXAGE_RE = re.compile(r"\bs-maxage\s*=\s*(\d+)", re.IGNORECASE)

MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
DOW_MAP = {"Mon": 0, "Tue": 1, "Wed": 2, "Thu": 3, "Fri": 4, "Sat": 5, "Sun": 6}
TZ_ABBR_OFFSETS = {
    "GMT": 0, "UTC": 0,
    "EST": -5 * 3600, "EDT": -4 * 3600,
    "CST": -6 * 3600, "CDT": -5 * 3600,
    "MST": -7 * 3600, "MDT": -6 * 3600,
    "PST": -8 * 3600, "PDT": -7 * 3600,
}

TIMESTAMP_KEYS = frozenset({
    "publishedAt", "discoveredAt", "latestAt", "firstAt", "updatedAt",
    "createdAt", "generatedAt", "asOf", "windowStart", "windowEnd",
    "startedAt", "endedAt", "digestGeneratedAt", "lastModified",
    "fetchedAt", "indexedAt", "expiresAt",
})
DATE_ONLY_KEYS = frozenset({"date", "periodStart", "periodEnd"})


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    severity: str  # ERROR | WARN | INFO
    layer: str
    code: str
    target: str
    message: str
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "severity": self.severity,
            "layer": self.layer,
            "code": self.code,
            "target": self.target,
            "message": self.message,
        }
        if self.details:
            out["details"] = self.details
        return out


@dataclass
class Response:
    url: str
    status: int
    headers: Dict[str, str]
    body: bytes
    wire_bytes: int
    started_at: float
    finished_at: float
    redirect_location: Optional[str] = None
    error: Optional[str] = None

    @property
    def midpoint_utc(self) -> dt.datetime:
        return dt.datetime.fromtimestamp(
            (self.started_at + self.finished_at) / 2.0, tz=dt.timezone.utc
        )

    def header(self, name: str) -> Optional[str]:
        low = name.lower()
        for k, v in self.headers.items():
            if k.lower() == low:
                return v
        return None

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Date / Time Parsing Helpers
# ---------------------------------------------------------------------------

def parse_rfc3339(raw: str) -> Tuple[Optional[dt.datetime], Optional[str], Dict[str, Any]]:
    """Strictly parse an RFC 3339 timestamp.

    Returns (aware_utc_datetime_or_None, error_reason_or_None, meta).
    """
    meta: Dict[str, Any] = {"raw": raw}
    if not isinstance(raw, str):
        return None, "not_string", meta
    s = raw.strip()
    if s != raw:
        meta["leading_or_trailing_ws"] = True
    m = RFC3339_RE.match(s)
    if not m:
        if W3C_DATE_RE.match(s):
            return None, "date_only", meta
        if re.match(r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}", s):
            if " " in s:
                return None, "space_separator", meta
            if not (s.endswith(("Z", "z")) or re.search(r"[+-]\d{2}:\d{2}$", s)):
                return None, "missing_timezone", meta
        return None, "invalid_rfc3339", meta

    year = int(m.group("year"))
    month = int(m.group("month"))
    day = int(m.group("day"))
    hour = int(m.group("hour"))
    minute = int(m.group("minute"))
    second = int(m.group("second"))
    frac = m.group("frac") or ""
    tz_raw = m.group("tz")

    if tz_raw in ("Z", "z"):
        tz = dt.timezone.utc
        tz_label = tz_raw
        offset_sec = 0
    else:
        sign = 1 if tz_raw[0] == "+" else -1
        tzh, tzm = int(tz_raw[1:3]), int(tz_raw[4:6])
        if tzh > 23 or tzm > 59:
            return None, "invalid_tz_offset", meta
        offset_sec = sign * (tzh * 3600 + tzm * 60)
        tz = dt.timezone(dt.timedelta(seconds=offset_sec))
        tz_label = tz_raw

    if second == 60:
        return None, "leap_second_unsupported", meta
    try:
        micro = int((frac + "000000")[:6]) if frac else 0
        parsed = dt.datetime(year, month, day, hour, minute, second, micro, tzinfo=tz)
    except ValueError as exc:
        return None, f"invalid_calendar_date:{exc}", meta

    meta.update({
        "tz_label": tz_label,
        "offset_sec": offset_sec,
        "frac_digits": len(frac),
        "frac_raw": frac,
        "lowercase_t": "t" in s,
    })
    return parsed.astimezone(dt.timezone.utc), None, meta


def parse_w3c_datetime(raw: str) -> Tuple[Optional[dt.datetime], bool, Optional[str], Dict[str, Any]]:
    """Parse W3C Datetime (either YYYY-MM-DD or full RFC 3339).

    Returns (utc_dt_or_None, is_date_only, error_or_None, meta).
    """
    if not isinstance(raw, str):
        return None, False, "not_string", {}
    s = raw.strip()
    md = W3C_DATE_RE.match(s)
    if md:
        try:
            d = dt.date(int(md.group("year")), int(md.group("month")), int(md.group("day")))
        except ValueError as exc:
            return None, True, f"invalid_calendar_date:{exc}", {"raw": raw}
        return dt.datetime(d.year, d.month, d.day, tzinfo=dt.timezone.utc), True, None, {
            "raw": raw, "precision": "date_only"
        }
    parsed, err, meta = parse_rfc3339(s)
    if err is None:
        meta["precision"] = f"frac_{meta.get('frac_digits', 0)}"
    return parsed, False, err, meta


def parse_rfc2822_strict(raw: str) -> Tuple[Optional[dt.datetime], List[str], Dict[str, Any]]:
    """Strictly parse RFC 2822 / RSS pubDate and verify weekday correctness."""
    issues: List[str] = []
    meta: Dict[str, Any] = {"raw": raw}
    if not isinstance(raw, str) or not raw.strip():
        return None, ["empty_date"], meta
    m = RFC2822_WEEKDAY_RE.match(raw)
    if not m:
        # Try stdlib fallback to classify issue
        try:
            fallback = email.utils.parsedate_to_datetime(raw)
            if fallback.tzinfo is None:
                issues.append("missing_timezone")
                return None, issues, meta
            issues.append("non_canonical_rfc2822")
            return fallback.astimezone(dt.timezone.utc), issues, meta
        except Exception:
            return None, ["invalid_rfc2822"], meta

    dow_str = m.group("dow")
    day = int(m.group("day"))
    month = MONTH_MAP[m.group("mon")]
    year = int(m.group("year"))
    hour = int(m.group("hour"))
    minute = int(m.group("minute"))
    second = int(m.group("second")) if m.group("second") is not None else 0
    tz_raw = m.group("tz")

    if m.group("second") is None:
        issues.append("missing_seconds")

    if tz_raw[0] in "+-":
        sign = 1 if tz_raw[0] == "+" else -1
        tzh, tzm = int(tz_raw[1:3]), int(tz_raw[3:5])
        if tzh > 23 or tzm > 59:
            return None, ["invalid_tz_offset"], meta
        offset_sec = sign * (tzh * 3600 + tzm * 60)
    else:
        offset_sec = TZ_ABBR_OFFSETS[tz_raw]

    tz = dt.timezone(dt.timedelta(seconds=offset_sec))
    try:
        parsed = dt.datetime(year, month, day, hour, minute, second, tzinfo=tz)
    except ValueError:
        return None, ["invalid_calendar_date"], meta

    actual_dow = parsed.weekday()
    declared_dow = DOW_MAP[dow_str]
    if actual_dow != declared_dow:
        inv_dow = {v: k for k, v in DOW_MAP.items()}
        issues.append(f"weekday_mismatch:declared={dow_str},actual={inv_dow[actual_dow]}")

    meta.update({
        "tz_raw": tz_raw,
        "offset_sec": offset_sec,
        "weekday_ok": actual_dow == declared_dow,
    })
    return parsed.astimezone(dt.timezone.utc), issues, meta


def parse_http_date(raw: Optional[str]) -> Optional[dt.datetime]:
    if not raw:
        return None
    try:
        parsed = email.utils.parsedate_to_datetime(raw.strip())
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except Exception:
        return None


def safe_parse_xml(body: bytes) -> Tuple[Optional[ET.Element], Optional[str]]:
    text = body.decode("utf-8", errors="replace")
    if XML_ENTITY_DECL_RE.search(text):
        return None, "xml_forbidden_doctype_or_entity"
    try:
        return ET.fromstring(body), None
    except ET.ParseError as exc:
        return None, f"xml_parse_error:{exc}"


def percentile(values: Sequence[float], pct: float) -> Optional[float]:
    if not values:
        return None
    s = sorted(values)
    idx = (len(s) - 1) * (pct / 100.0)
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return s[lo]
    return s[lo] + (s[hi] - s[lo]) * (idx - lo)


def summarize_latency(lags_sec: Sequence[float]) -> Dict[str, Any]:
    buckets = collections.Counter()
    for lag in lags_sec:
        if lag < 0:
            buckets["<0s"] += 1
        elif lag < 300:
            buckets["0-5m"] += 1
        elif lag < 1800:
            buckets["5-30m"] += 1
        elif lag < 3600:
            buckets["30-60m"] += 1
        elif lag < 6 * 3600:
            buckets["1-6h"] += 1
        elif lag < 24 * 3600:
            buckets["6-24h"] += 1
        else:
            buckets[">24h"] += 1
    if not lags_sec:
        return {"count": 0, "buckets": dict(buckets)}
    return {
        "count": len(lags_sec),
        "negative_count": buckets["<0s"],
        "min_sec": round(min(lags_sec), 2),
        "p50_sec": round(percentile(lags_sec, 50) or 0.0, 2),
        "p90_sec": round(percentile(lags_sec, 90) or 0.0, 2),
        "p95_sec": round(percentile(lags_sec, 95) or 0.0, 2),
        "max_sec": round(max(lags_sec), 2),
        "buckets": {
            k: buckets[k]
            for k in ("<0s", "0-5m", "5-30m", "30-60m", "1-6h", "6-24h", ">24h")
        },
    }


def iso_utc(ts: Optional[dt.datetime]) -> Optional[str]:
    if ts is None:
        return None
    return ts.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def parse_local_date(raw: Optional[str]) -> Optional[dt.date]:
    if not raw or not isinstance(raw, str):
        return None
    m = W3C_DATE_RE.match(raw.strip())
    if not m:
        return None
    try:
        return dt.date(int(m.group("year")), int(m.group("month")), int(m.group("day")))
    except ValueError:
        return None


def parse_iso_week(raw: Optional[str]) -> Optional[Tuple[int, int, dt.date, dt.date]]:
    if not raw or not isinstance(raw, str):
        return None
    m = ISO_WEEK_RE.match(raw.strip())
    if not m:
        return None
    y, w = int(m.group("year")), int(m.group("week"))
    try:
        mon = dt.date.fromisocalendar(y, w, 1)
        sun = dt.date.fromisocalendar(y, w, 7)
    except ValueError:
        return None
    return y, w, mon, sun


def parse_year_month(raw: Optional[str]) -> Optional[Tuple[int, int, dt.date, dt.date]]:
    if not raw or not isinstance(raw, str):
        return None
    m = YEAR_MONTH_RE.match(raw.strip())
    if not m:
        return None
    y, mo = int(m.group("year")), int(m.group("month"))
    if not (1 <= mo <= 12):
        return None
    last_day = calendar.monthrange(y, mo)[1]
    return y, mo, dt.date(y, mo, 1), dt.date(y, mo, last_day)


# ---------------------------------------------------------------------------
# HTML Temporal Metadata Parser
# ---------------------------------------------------------------------------

class HtmlTemporalParser(html.parser.HTMLParser):
    """Extracts <time>, article/og meta timestamps, and JSON-LD scripts."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.times: List[Dict[str, str]] = []
        self.meta_times: Dict[str, str] = {}
        self.jsonld_blocks: List[str] = []
        self._in_time = False
        self._time_attr: Optional[str] = None
        self._time_buf: List[str] = []
        self._in_jsonld = False
        self._jsonld_buf: List[str] = []
        self.html_lang: Optional[str] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attr = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "html" and attr.get("lang"):
            self.html_lang = attr["lang"]
        elif t == "time":
            self._in_time = True
            self._time_attr = attr.get("datetime")
            self._time_buf = []
        elif t == "meta":
            key = (attr.get("property") or attr.get("name") or "").lower()
            if key in (
                "article:published_time",
                "article:modified_time",
                "og:updated_time",
                "date",
                "publish-date",
                "last-modified",
            ) and attr.get("content"):
                self.meta_times[key] = attr["content"]
        elif t == "script":
            stype = attr.get("type", "").lower().split(";", 1)[0].strip()
            if stype == "application/ld+json":
                self._in_jsonld = True
                self._jsonld_buf = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "time" and self._in_time:
            self.times.append({
                "datetime": self._time_attr if self._time_attr is not None else "",
                "text": "".join(self._time_buf).strip()[:80],
            })
            self._in_time = False
            self._time_attr = None
            self._time_buf = []
        elif t == "script" and self._in_jsonld:
            self.jsonld_blocks.append("".join(self._jsonld_buf))
            self._in_jsonld = False
            self._jsonld_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_time:
            self._time_buf.append(data)
        if self._in_jsonld:
            self._jsonld_buf.append(data)


def extract_jsonld_dates(blocks: Sequence[str]) -> Tuple[List[Dict[str, str]], List[str]]:
    found: List[Dict[str, str]] = []
    parse_errors: List[str] = []

    def walk(obj: Any, ctx_type: str = "") -> None:
        if isinstance(obj, dict):
            typ = obj.get("@type")
            tstr = ",".join(typ) if isinstance(typ, list) else str(typ or ctx_type)
            for k in ("datePublished", "dateModified", "dateCreated", "uploadDate"):
                v = obj.get(k)
                if isinstance(v, str):
                    found.append({"type": tstr, "key": k, "value": v})
            for k, v in obj.items():
                if k not in ("datePublished", "dateModified", "dateCreated", "uploadDate"):
                    walk(v, tstr)
        elif isinstance(obj, list):
            for el in obj:
                walk(el, ctx_type)

    for idx, raw in enumerate(blocks):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            parse_errors.append(f"block[{idx}]:{exc.msg}")
            continue
        walk(data)
    return found, parse_errors


def walk_json_timestamps(
    obj: Any, path: str = "$"
) -> Tuple[List[Tuple[str, str, str]], List[Tuple[str, str]]]:
    """Return (timestamp_entries[(path, key, value)], null_published_paths[(path, key)])."""
    ts_entries: List[Tuple[str, str, str]] = []
    null_entries: List[Tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            cur = f"{path}.{k}"
            if k in TIMESTAMP_KEYS:
                if v is None:
                    null_entries.append((cur, k))
                elif isinstance(v, str):
                    ts_entries.append((cur, k, v))
                else:
                    ts_entries.append((cur, k, repr(v)))
            else:
                sub_ts, sub_null = walk_json_timestamps(v, cur)
                ts_entries.extend(sub_ts)
                null_entries.extend(sub_null)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            sub_ts, sub_null = walk_json_timestamps(item, f"{path}[{i}]")
            ts_entries.extend(sub_ts)
            null_entries.extend(sub_null)
    return ts_entries, null_entries


# ---------------------------------------------------------------------------
# Polite HTTP Client (no auto-redirects)
# ---------------------------------------------------------------------------

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class PoliteClient:
    def __init__(self, base_url: str, delay: float = DEFAULT_DELAY, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.base_url = base_url.rstrip("/")
        self.delay = delay
        self.timeout = timeout
        self.opener = urllib.request.build_opener(_NoRedirectHandler())
        self.requests = 0
        self.wire_bytes = 0
        self.decoded_bytes = 0
        self.transport_errors = 0
        self.responses: List[Response] = []
        self._last_req_ts = 0.0

    def get(self, path_or_url: str, accept: Optional[str] = None) -> Response:
        url = (
            path_or_url
            if path_or_url.startswith(("http://", "https://"))
            else self.base_url + (path_or_url if path_or_url.startswith("/") else "/" + path_or_url)
        )
        elapsed = time.monotonic() - self._last_req_ts
        if self._last_req_ts > 0 and elapsed < self.delay:
            time.sleep(self.delay - elapsed)

        headers = {
            "User-Agent": USER_AGENT,
            "Accept-Encoding": "gzip, deflate",
        }
        if accept:
            headers["Accept"] = accept
        req = urllib.request.Request(url, headers=headers, method="GET")
        self._last_req_ts = time.monotonic()
        t0 = time.time()
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read()
                t1 = time.time()
                hdrs = {k: v for k, v in resp.headers.items()}
                body = _maybe_decompress(raw, hdrs.get("Content-Encoding", ""))
                r = Response(url, resp.status, hdrs, body, len(raw), t0, t1)
        except urllib.error.HTTPError as exc:
            raw = exc.read() if exc.fp is not None else b""
            t1 = time.time()
            hdrs = {k: v for k, v in exc.headers.items()} if exc.headers else {}
            body = _maybe_decompress(raw, hdrs.get("Content-Encoding", ""))
            loc = hdrs.get("Location") or hdrs.get("location")
            r = Response(url, exc.code, hdrs, body, len(raw), t0, t1, redirect_location=loc)
        except Exception as exc:
            t1 = time.time()
            self.transport_errors += 1
            r = Response(url, 0, {}, b"", 0, t0, t1, error=str(exc))

        self.requests += 1
        self.wire_bytes += r.wire_bytes
        self.decoded_bytes += len(r.body)
        self.responses.append(r)
        return r


def _maybe_decompress(raw: bytes, encoding: str) -> bytes:
    enc = (encoding or "").lower().strip()
    if enc == "gzip":
        try:
            return gzip.decompress(raw)
        except OSError:
            return raw
    if enc == "deflate":
        try:
            return zlib.decompress(raw)
        except zlib.error:
            try:
                return zlib.decompress(raw, -zlib.MAX_WBITS)
            except zlib.error:
                return raw
    return raw


# ---------------------------------------------------------------------------
# Auditor
# ---------------------------------------------------------------------------

class TemporalAuditor:
    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        sample_stories: int = 6,
        items_limit: int = 50,
        delay: float = DEFAULT_DELAY,
        timeout: float = DEFAULT_TIMEOUT,
        skew_warn_sec: float = 60.0,
        skew_error_sec: float = 300.0,
        stale_hours: float = 12.0,
        fetcher: Optional[Callable[[str, Optional[str]], Response]] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.sample_stories = sample_stories
        self.items_limit = items_limit
        self.skew_warn_sec = skew_warn_sec
        self.skew_error_sec = skew_error_sec
        self.stale_hours = stale_hours
        self.client = PoliteClient(base_url, delay=delay, timeout=timeout)
        self._fetcher = fetcher
        self.findings: List[Finding] = []
        self.summary: Dict[str, Any] = {}
        self.started_utc = iso_utc(dt.datetime.now(dt.timezone.utc))

    def fetch(self, path: str, accept: Optional[str] = None) -> Response:
        if self._fetcher is not None:
            r = self._fetcher(path, accept)
            self.client.responses.append(r)
            self.client.requests += 1
            self.client.wire_bytes += r.wire_bytes
            self.client.decoded_bytes += len(r.body)
            return r
        return self.client.get(path, accept=accept)

    def add(
        self,
        severity: str,
        layer: str,
        code: str,
        target: str,
        message: str,
        **details: Any,
    ) -> None:
        self.findings.append(Finding(severity, layer, code, target, message, details))

    def run(self) -> Dict[str, Any]:
        # Fetch primary API surfaces first
        items_en_resp = self.fetch(f"/api/v1/items?limit={self.items_limit}&lang=en")
        items_zh_resp = self.fetch(f"/api/v1/items?limit={self.items_limit}&lang=zh")
        hot_en_resp = self.fetch("/api/v1/hot-topics?lang=en")
        hot_zh_resp = self.fetch("/api/v1/hot-topics?lang=zh")
        snap_resp = self.fetch(f"/api/v1/selected/snapshot?limit={self.items_limit}")

        api_items_en = self._json(items_en_resp)
        api_items_zh = self._json(items_zh_resp)
        hot_en = self._json(hot_en_resp)
        hot_zh = self._json(hot_zh_resp)
        snap = self._json(snap_resp)

        # Layer 3 fetches
        dailies_en_resp = self.fetch("/api/v1/dailies?limit=14&lang=en")
        dailies_zh_resp = self.fetch("/api/v1/dailies?limit=14&lang=zh")
        daily_latest_en_resp = self.fetch("/api/v1/dailies/latest?lang=en")
        daily_latest_zh_resp = self.fetch("/api/v1/dailies/latest?lang=zh")
        weeklies_en_resp = self.fetch("/api/v1/weeklies?limit=8&lang=en")
        weekly_latest_en_resp = self.fetch("/api/v1/weeklies/latest?lang=en")
        weekly_latest_zh_resp = self.fetch("/api/v1/weeklies/latest?lang=zh")
        monthlies_en_resp = self.fetch("/api/v1/monthlies?limit=6&lang=en")
        monthly_latest_en_resp = self.fetch("/api/v1/monthlies/latest?lang=en")
        monthly_latest_zh_resp = self.fetch("/api/v1/monthlies/latest?lang=zh")

        dailies_data = {
            "dailies_en": self._json(dailies_en_resp),
            "dailies_zh": self._json(dailies_zh_resp),
            "daily_latest_en": self._json(daily_latest_en_resp),
            "daily_latest_zh": self._json(daily_latest_zh_resp),
            "weeklies_en": self._json(weeklies_en_resp),
            "weekly_latest_en": self._json(weekly_latest_en_resp),
            "weekly_latest_zh": self._json(weekly_latest_zh_resp),
            "monthlies_en": self._json(monthlies_en_resp),
            "monthly_latest_en": self._json(monthly_latest_en_resp),
            "monthly_latest_zh": self._json(monthly_latest_zh_resp),
        }

        # Pick sampled story IDs from hot-topics (preferred) and items fallback
        story_ids = self._pick_story_ids(hot_en, hot_zh)
        story_pairs: Dict[str, Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]] = {}
        for sid in story_ids[: self.sample_stories]:
            r_en = self.fetch(f"/api/v1/stories/{sid}?lang=en")
            r_zh = self.fetch(f"/api/v1/stories/{sid}?lang=zh")
            story_pairs[sid] = (self._json(r_en), self._json(r_zh))

        # Layer 2: REST API RFC 3339, normalization, latency
        self.summary["api_rfc3339"] = self._audit_api_timestamps(
            items_en_resp, api_items_en,
            items_zh_resp, api_items_zh,
            hot_en_resp, hot_en,
            hot_zh_resp, hot_zh,
            snap_resp, snap,
            dailies_data,
            story_pairs,
        )

        # Layer 3: Edition calendar windows & archive continuity
        self.summary["edition_windows"] = self._audit_edition_windows(
            dailies_data,
            daily_latest_en_resp,
            weekly_latest_en_resp,
            monthly_latest_en_resp,
        )

        # Layer 4: Syndication feeds (RSS/Atom/aliases)
        latest_api_pub = self._latest_item_pub(api_items_en)
        api_item_pub_map = self._item_pub_map(api_items_en, api_items_zh)
        self.summary["feeds"] = self._audit_feeds(latest_api_pub, api_item_pub_map)

        # Layer 5: Sitemap index & <lastmod>
        self.summary["sitemaps"] = self._audit_sitemaps(story_pairs)

        # Layer 6: Bilingual HTML <time>, OG, JSON-LD
        self.summary["html_temporal"] = self._audit_html_temporal(
            dailies_data, story_pairs, self.summary["sitemaps"].get("story_lastmod", {})
        )

        # Layer 7: Story timeline monotonicity & Agent Markdown cross-check
        self.summary["story_timelines"] = self._audit_story_timelines(story_pairs)
        self.summary["agent_markdown"] = self._audit_agent_markdown(
            api_items_en, dailies_data.get("daily_latest_en"), story_pairs
        )

        # Layer 1: HTTP Clock Skew & Temporal Headers across ALL responses collected
        self.summary["http_headers"] = self._audit_http_headers(self.client.responses)

        counts = collections.Counter(f.severity for f in self.findings)
        by_layer = collections.defaultdict(lambda: collections.Counter())
        for f in self.findings:
            by_layer[f.layer][f.severity] += 1

        return {
            "tool": "temporal-freshness-audit.py",
            "base_url": self.base_url,
            "started_utc": self.started_utc,
            "finished_utc": iso_utc(dt.datetime.now(dt.timezone.utc)),
            "stats": {
                "requests": self.client.requests,
                "wire_bytes": self.client.wire_bytes,
                "decoded_bytes": self.client.decoded_bytes,
                "transport_errors": self.client.transport_errors,
            },
            "counts": {
                "ERROR": counts["ERROR"],
                "WARN": counts["WARN"],
                "INFO": counts["INFO"],
            },
            "counts_by_layer": {k: dict(v) for k, v in sorted(by_layer.items())},
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
        }

    def _json(self, resp: Response) -> Optional[Dict[str, Any]]:
        if resp.error or resp.status != 200:
            return None
        try:
            obj = json.loads(resp.body.decode("utf-8"))
            return obj if isinstance(obj, dict) else None
        except Exception:
            return None

    def _pick_story_ids(
        self, hot_en: Optional[Dict[str, Any]], hot_zh: Optional[Dict[str, Any]]
    ) -> List[str]:
        ids: List[str] = []
        seen = set()
        for doc in (hot_en, hot_zh):
            if not doc:
                continue
            for item in doc.get("items", []) or []:
                sid = item.get("storyId") or item.get("publicId") or item.get("id")
                if isinstance(sid, str) and sid not in seen:
                    seen.add(sid)
                    ids.append(sid)
        return ids

    def _latest_item_pub(self, items_doc: Optional[Dict[str, Any]]) -> Optional[dt.datetime]:
        if not items_doc:
            return None
        vals: List[dt.datetime] = []
        for it in items_doc.get("items", []) or []:
            p, err, _ = parse_rfc3339(it.get("publishedAt") or "")
            if p and err is None:
                vals.append(p)
        return max(vals) if vals else None

    def _item_pub_map(
        self, *docs: Optional[Dict[str, Any]]
    ) -> Dict[str, dt.datetime]:
        out: Dict[str, dt.datetime] = {}
        for doc in docs:
            if not doc:
                continue
            for it in doc.get("items", []) or []:
                p, err, _ = parse_rfc3339(it.get("publishedAt") or "")
                if not p or err is not None:
                    continue
                iid = it.get("id")
                if isinstance(iid, str):
                    out[iid] = p
                attr_url = (it.get("attribution") or {}).get("url")
                if isinstance(attr_url, str):
                    out[attr_url] = p
                link = it.get("link") or it.get("url")
                if isinstance(link, str):
                    out[link] = p
        return out

    # -- Layer 1 -------------------------------------------------------------

    def _audit_http_headers(self, responses: Sequence[Response]) -> Dict[str, Any]:
        skews: List[float] = []
        max_skew = 0.0
        max_skew_url = ""
        date_present = 0
        lm_present = 0
        lm_edge_synth = 0
        lm_edge_synth_samples: List[str] = []
        age_present = 0
        lm_missing_samples: List[str] = []
        by_surface = collections.defaultdict(lambda: {"total": 0, "has_last_modified": 0, "has_etag": 0, "has_age": 0})
        lm_missing_surfaces = collections.Counter()

        for r in responses:
            if r.error or r.status == 0:
                self.add("ERROR", "http_headers", "transport_error", r.url, f"Transport error: {r.error}")
                continue
            if r.status >= 400:
                continue
            parsed_url = urllib.parse.urlparse(r.url)
            p = parsed_url.path or "/"
            surf = _classify_surface(p)
            by_surface[surf]["total"] += 1

            date_raw = r.header("Date")
            srv_date = parse_http_date(date_raw)
            if srv_date is not None:
                date_present += 1
                skew = abs((srv_date - r.midpoint_utc).total_seconds())
                skews.append(skew)
                if skew > max_skew:
                    max_skew = skew
                    max_skew_url = p
                if skew > self.skew_error_sec:
                    self.add(
                        "ERROR", "http_headers", "clock_skew_error", p,
                        f"HTTP Date skew {skew:.1f}s exceeds error threshold {self.skew_error_sec:.0f}s",
                        date=date_raw, local_utc=iso_utc(r.midpoint_utc), skew_sec=round(skew, 2),
                    )
                elif skew > self.skew_warn_sec:
                    self.add(
                        "WARN", "http_headers", "clock_skew_warn", p,
                        f"HTTP Date skew {skew:.1f}s exceeds warn threshold {self.skew_warn_sec:.0f}s",
                        date=date_raw, local_utc=iso_utc(r.midpoint_utc), skew_sec=round(skew, 2),
                    )
            else:
                self.add("WARN", "http_headers", "missing_or_invalid_date_header", p, f"Missing/invalid Date header: {date_raw!r}")

            lm_raw = r.header("Last-Modified")
            age_raw = r.header("Age")
            age_val_parsed: Optional[int] = None
            if age_raw is not None:
                try:
                    age_val_parsed = int(age_raw.strip())
                except ValueError:
                    age_val_parsed = None
            if lm_raw:
                lm_present += 1
                by_surface[surf]["has_last_modified"] += 1
                lm_dt = parse_http_date(lm_raw)
                if lm_dt is None:
                    self.add("WARN", "http_headers", "invalid_last_modified", p, f"Unparseable Last-Modified: {lm_raw!r}")
                elif srv_date and (lm_dt - srv_date).total_seconds() > 5.0:
                    self.add(
                        "WARN", "http_headers", "future_last_modified", p,
                        f"Last-Modified is {(lm_dt - srv_date).total_seconds():.1f}s ahead of Date header",
                        last_modified=lm_raw, date=date_raw,
                    )
                elif srv_date and (r.header("cf-cache-status") or "").upper() in ("HIT", "REVALIDATED", "STALE", "EXPIRED", "UPDATING", "MISS"):
                    cf_st = (r.header("cf-cache-status") or "").upper()
                    est_fill = srv_date - dt.timedelta(seconds=max(age_val_parsed or 0, 0))
                    if abs((lm_dt - est_fill).total_seconds()) <= 5.0 and cf_st in ("HIT", "MISS", "REVALIDATED"):
                        lm_edge_synth += 1
                        if len(lm_edge_synth_samples) < 5:
                            lm_edge_synth_samples.append(f"{p} (cf={cf_st}, age={age_val_parsed or 0}s)")
            else:
                lm_missing_surfaces[surf] += 1
                if len(lm_missing_samples) < 8:
                    lm_missing_samples.append(p)

            if r.header("ETag"):
                by_surface[surf]["has_etag"] += 1

            if age_raw is not None:
                age_present += 1
                by_surface[surf]["has_age"] += 1
                if age_val_parsed is None:
                    self.add("WARN", "http_headers", "invalid_age", p, f"Non-integer Age header: {age_raw!r}")
                elif age_val_parsed < 0:
                    self.add("WARN", "http_headers", "negative_age", p, f"Negative Age header: {age_raw!r}")

            exp_raw = r.header("Expires")
            if exp_raw and exp_raw.strip() not in ("0", "-1"):
                if parse_http_date(exp_raw) is None:
                    self.add("WARN", "http_headers", "invalid_expires", p, f"Invalid Expires header: {exp_raw!r}")

        total_2xx = sum(v["total"] for v in by_surface.values())
        if lm_present == 0 and total_2xx > 0:
            self.add(
                "INFO", "http_headers", "no_last_modified_anywhere", self.base_url,
                f"0/{total_2xx} 2xx/3xx responses emit Last-Modified (revalidation relies on ETag/If-None-Match only; RSS/sitemaps/dated reports could expose Last-Modified for conditional IMS crawlers)",
                surfaces_missing=dict(lm_missing_surfaces),
                samples=lm_missing_samples,
            )

        if lm_edge_synth > 0:
            self.add(
                "INFO", "http_headers", "edge_synthesized_last_modified", self.base_url,
                f"{lm_edge_synth}/{lm_present} Last-Modified headers equal CDN cache-fill time (Date - Age within 5s); these reflect edge caching rather than true content modification time",
                samples=lm_edge_synth_samples,
            )

        return {
            "total_checked": total_2xx,
            "date_present": date_present,
            "last_modified_present": lm_present,
            "edge_synthesized_last_modified": lm_edge_synth,
            "age_present": age_present,
            "max_clock_skew_sec": round(max_skew, 2),
            "max_clock_skew_path": max_skew_url,
            "median_clock_skew_sec": round(percentile(skews, 50) or 0.0, 2),
            "by_surface": dict(by_surface),
        }

    # -- Layer 2 -------------------------------------------------------------

    def _audit_api_timestamps(
        self,
        items_en_resp: Response,
        api_items_en: Optional[Dict[str, Any]],
        items_zh_resp: Response,
        api_items_zh: Optional[Dict[str, Any]],
        hot_en_resp: Response,
        hot_en: Optional[Dict[str, Any]],
        hot_zh_resp: Response,
        hot_zh: Optional[Dict[str, Any]],
        snap_resp: Response,
        snap: Optional[Dict[str, Any]],
        dailies_data: Dict[str, Optional[Dict[str, Any]]],
        story_pairs: Dict[str, Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]],
    ) -> Dict[str, Any]:
        tz_labels = collections.Counter()
        frac_mix = collections.Counter()
        invalid_count = 0
        future_count = 0
        sentinel_count = 0
        total_ts = 0
        null_published = 0
        total_items = 0

        docs_to_walk: List[Tuple[str, Optional[Dict[str, Any]], Optional[dt.datetime]]] = [
            ("/api/v1/items?lang=en", api_items_en, parse_http_date(items_en_resp.header("Date")) or items_en_resp.midpoint_utc),
            ("/api/v1/items?lang=zh", api_items_zh, parse_http_date(items_zh_resp.header("Date")) or items_zh_resp.midpoint_utc),
            ("/api/v1/hot-topics?lang=en", hot_en, parse_http_date(hot_en_resp.header("Date")) or hot_en_resp.midpoint_utc),
            ("/api/v1/hot-topics?lang=zh", hot_zh, parse_http_date(hot_zh_resp.header("Date")) or hot_zh_resp.midpoint_utc),
            ("/api/v1/selected/snapshot", snap, parse_http_date(snap_resp.header("Date")) or snap_resp.midpoint_utc),
        ]
        for label, doc in dailies_data.items():
            docs_to_walk.append((f"dailies:{label}", doc, dt.datetime.now(dt.timezone.utc)))
        for sid, (s_en, s_zh) in story_pairs.items():
            docs_to_walk.append((f"/api/v1/stories/{sid}?lang=en", s_en, dt.datetime.now(dt.timezone.utc)))
            docs_to_walk.append((f"/api/v1/stories/{sid}?lang=zh", s_zh, dt.datetime.now(dt.timezone.utc)))

        for label, doc, ref_now in docs_to_walk:
            if not doc:
                continue
            entries, nulls = walk_json_timestamps(doc)
            for np, nk in nulls:
                if nk == "publishedAt":
                    null_published += 1
            for path, key, raw in entries:
                total_ts += 1
                parsed, err, meta = parse_rfc3339(raw)
                if err is not None:
                    invalid_count += 1
                    self.add(
                        "ERROR", "api_rfc3339", "invalid_rfc3339", f"{label}:{path}",
                        f"Invalid RFC 3339 timestamp for {key}: {raw!r} ({err})",
                        key=key, raw=raw, error=err,
                    )
                    continue
                tz_labels[meta["tz_label"]] += 1
                frac_mix[f"frac_{meta['frac_digits']}"] += 1
                if meta["offset_sec"] != 0:
                    self.add(
                        "INFO", "api_rfc3339", "non_utc_offset", f"{label}:{path}",
                        f"Timestamp uses non-UTC offset {meta['tz_label']}: {raw}",
                        key=key, raw=raw,
                    )
                if ref_now and (parsed - ref_now).total_seconds() > 60.0:
                    future_count += 1
                    self.add(
                        "WARN", "api_rfc3339", "future_timestamp", f"{label}:{path}",
                        f"{key} is {(parsed - ref_now).total_seconds():.0f}s in the future ({raw})",
                        key=key, raw=raw, ref_utc=iso_utc(ref_now),
                    )
                if parsed < SENTINEL_EPOCH:
                    sentinel_count += 1
                    self.add(
                        "WARN", "api_rfc3339", "sentinel_or_ancient_timestamp", f"{label}:{path}",
                        f"{key} is before 2020-01-01 ({raw})",
                        key=key, raw=raw,
                    )

        # Ingestion latency on items (EN & ZH combined deduped by id) + monotonicity
        item_lags: List[float] = []
        negative_lag_samples: List[Dict[str, Any]] = []
        seen_item_ids = set()
        items_order_stats: Dict[str, Any] = {}
        latest_pub_age_sec: Optional[float] = None
        latest_disc_age_sec: Optional[float] = None

        for lang_label, resp, doc in (
            ("en", items_en_resp, api_items_en),
            ("zh", items_zh_resp, api_items_zh),
        ):
            if not doc:
                continue
            items = doc.get("items", []) or []
            if lang_label == "en":
                total_items = len(items)
            pub_seq: List[dt.datetime] = []
            disc_seq: List[dt.datetime] = []
            ref_now = parse_http_date(resp.header("Date")) or resp.midpoint_utc
            for it in items:
                iid = it.get("id")
                p_dt, p_err, _ = parse_rfc3339(it.get("publishedAt") or "") if it.get("publishedAt") else (None, "null", {})
                d_dt, d_err, _ = parse_rfc3339(it.get("discoveredAt") or "") if it.get("discoveredAt") else (None, "null", {})
                if p_dt and p_err is None:
                    pub_seq.append(p_dt)
                if d_dt and d_err is None:
                    disc_seq.append(d_dt)
                if iid and iid not in seen_item_ids and p_dt and d_dt:
                    seen_item_ids.add(iid)
                    lag = (d_dt - p_dt).total_seconds()
                    item_lags.append(lag)
                    if lag < -60.0 and len(negative_lag_samples) < 5:
                        negative_lag_samples.append({
                            "id": iid,
                            "publishedAt": it.get("publishedAt"),
                            "discoveredAt": it.get("discoveredAt"),
                            "lag_sec": round(lag, 1),
                            "source": (it.get("source") or {}).get("name") if isinstance(it.get("source"), dict) else it.get("source"),
                        })
            pub_inversions = sum(1 for a, b in zip(pub_seq, pub_seq[1:]) if a < b)
            disc_inversions = sum(1 for a, b in zip(disc_seq, disc_seq[1:]) if a < b)
            items_order_stats[lang_label] = {
                "count": len(items),
                "pub_inversions": pub_inversions,
                "disc_inversions": disc_inversions,
            }
            if pub_inversions > 0:
                self.add(
                    "INFO", "api_rfc3339", "items_published_not_monotonic",
                    f"/api/v1/items?lang={lang_label}",
                    f"publishedAt has {pub_inversions} out-of-order steps across {len(pub_seq)} items (expected if sorted by discoveredAt or rank)",
                    pub_inversions=pub_inversions, disc_inversions=disc_inversions,
                )
            if disc_inversions > 0:
                self.add(
                    "WARN", "api_rfc3339", "items_discovered_not_monotonic",
                    f"/api/v1/items?lang={lang_label}",
                    f"discoveredAt has {disc_inversions} descending-order inversions across {len(disc_seq)} items",
                    disc_inversions=disc_inversions,
                )
            if lang_label == "en" and pub_seq:
                latest_pub_age_sec = (ref_now - max(pub_seq)).total_seconds()
                if latest_pub_age_sec > self.stale_hours * 3600:
                    self.add(
                        "WARN", "api_rfc3339", "items_stale", "/api/v1/items?lang=en",
                        f"Newest item publishedAt is {latest_pub_age_sec / 3600:.2f}h old (> {self.stale_hours:.0f}h)",
                        latest_published_at=iso_utc(max(pub_seq)),
                    )
            if lang_label == "en" and disc_seq:
                latest_disc_age_sec = (ref_now - max(disc_seq)).total_seconds()

        lag_summary = summarize_latency(item_lags)
        if negative_lag_samples:
            self.add(
                "WARN", "api_rfc3339", "negative_ingestion_lag", "/api/v1/items",
                f"{lag_summary['negative_count']} sampled items have discoveredAt < publishedAt (upstream clock skew or future pubDate)",
                samples=negative_lag_samples,
            )

        # Snapshot asOf + snapshot lag stats
        snap_as_of_delta: Optional[float] = None
        snap_lags: List[float] = []
        if snap:
            as_of_dt, err, _ = parse_rfc3339(snap.get("asOf") or "")
            ref_now = parse_http_date(snap_resp.header("Date")) or snap_resp.midpoint_utc
            if as_of_dt and err is None:
                snap_as_of_delta = (ref_now - as_of_dt).total_seconds()
                if abs(snap_as_of_delta) > 60.0:
                    self.add(
                        "INFO", "api_rfc3339", "snapshot_asof_age", "/api/v1/selected/snapshot",
                        f"Snapshot asOf differs from HTTP Date by {snap_as_of_delta:.1f}s (cached or precomputed)",
                        as_of=snap.get("asOf"), http_date=snap_resp.header("Date"),
                    )
            for it in snap.get("items", []) or []:
                p_dt, pe, _ = parse_rfc3339(it.get("publishedAt") or "") if it.get("publishedAt") else (None, "null", {})
                d_dt, de, _ = parse_rfc3339(it.get("discoveredAt") or "") if it.get("discoveredAt") else (None, "null", {})
                if p_dt and d_dt and pe is None and de is None:
                    snap_lags.append((d_dt - p_dt).total_seconds())

        hot_latest_age_sec: Optional[float] = None
        if hot_en:
            ref_now = parse_http_date(hot_en_resp.header("Date")) or hot_en_resp.midpoint_utc
            h_dates = []
            for it in hot_en.get("items", []) or []:
                dt_v, err, _ = parse_rfc3339(it.get("latestAt") or "")
                if dt_v and err is None:
                    h_dates.append(dt_v)
            if h_dates:
                hot_latest_age_sec = (ref_now - max(h_dates)).total_seconds()
                if hot_latest_age_sec > self.stale_hours * 3600:
                    self.add(
                        "WARN", "api_rfc3339", "hot_topics_stale", "/api/v1/hot-topics?lang=en",
                        f"Newest hot-topic latestAt is {hot_latest_age_sec / 3600:.2f}h old (> {self.stale_hours:.0f}h)",
                        latest_at=iso_utc(max(h_dates)),
                    )

        return {
            "total_timestamps_checked": total_ts,
            "invalid_rfc3339": invalid_count,
            "future_timestamps": future_count,
            "sentinel_timestamps": sentinel_count,
            "null_published_at_fields": null_published,
            "tz_labels": dict(tz_labels),
            "fractional_precision_mix": dict(frac_mix),
            "items_total_en": total_items,
            "items_order": items_order_stats,
            "latest_item_pub_age_sec": round(latest_pub_age_sec, 1) if latest_pub_age_sec is not None else None,
            "latest_item_disc_age_sec": round(latest_disc_age_sec, 1) if latest_disc_age_sec is not None else None,
            "hot_latest_age_sec": round(hot_latest_age_sec, 1) if hot_latest_age_sec is not None else None,
            "snapshot_as_of_delta_sec": round(snap_as_of_delta, 1) if snap_as_of_delta is not None else None,
            "ingestion_latency_items": lag_summary,
            "ingestion_latency_selected_snapshot": summarize_latency(snap_lags),
        }

    # -- Layer 3 -------------------------------------------------------------

    def _audit_edition_windows(
        self,
        dailies_data: Dict[str, Optional[Dict[str, Any]]],
        daily_resp: Response,
        weekly_resp: Response,
        monthly_resp: Response,
    ) -> Dict[str, Any]:
        out: Dict[str, Any] = {}

        # Daily archive
        d_arch_en = (dailies_data.get("dailies_en") or {}).get("items", []) or []
        d_arch_zh = (dailies_data.get("dailies_zh") or {}).get("items", []) or []
        d_dates_en = [x.get("date") for x in d_arch_en if isinstance(x.get("date"), str)]
        d_dates_zh = [x.get("date") for x in d_arch_zh if isinstance(x.get("date"), str)]
        d_gaps = self._check_daily_archive(d_dates_en, "/api/v1/dailies?lang=en")
        if d_dates_en != d_dates_zh:
            self.add(
                "WARN", "edition_windows", "daily_archive_bilingual_mismatch", "/api/v1/dailies",
                f"EN and ZH daily archive date lists differ (EN len={len(d_dates_en)}, ZH len={len(d_dates_zh)})",
                en_only=sorted(set(d_dates_en) - set(d_dates_zh)),
                zh_only=sorted(set(d_dates_zh) - set(d_dates_en)),
            )

        # Latest daily report check
        d_lat_en = (dailies_data.get("daily_latest_en") or {}).get("report")
        d_lat_zh = (dailies_data.get("daily_latest_zh") or {}).get("report")
        out["daily"] = self._check_period_report(
            "daily", d_lat_en, d_lat_zh, d_dates_en[0] if d_dates_en else None, daily_resp
        )
        out["daily"]["archive_count_en"] = len(d_dates_en)
        out["daily"]["archive_gaps"] = d_gaps

        # Weekly archive & latest
        w_arch_en = (dailies_data.get("weeklies_en") or {}).get("items", []) or []
        w_keys_en = [x.get("week") for x in w_arch_en if isinstance(x.get("week"), str)]
        w_gaps = self._check_weekly_archive(w_keys_en, "/api/v1/weeklies?lang=en")
        w_lat_en = (dailies_data.get("weekly_latest_en") or {}).get("report")
        w_lat_zh = (dailies_data.get("weekly_latest_zh") or {}).get("report")
        out["weekly"] = self._check_period_report(
            "weekly", w_lat_en, w_lat_zh, w_keys_en[0] if w_keys_en else None, weekly_resp
        )
        out["weekly"]["archive_count_en"] = len(w_keys_en)
        out["weekly"]["archive_gaps"] = w_gaps

        # Monthly archive & latest
        m_arch_en = (dailies_data.get("monthlies_en") or {}).get("items", []) or []
        m_keys_en = [x.get("month") for x in m_arch_en if isinstance(x.get("month"), str)]
        m_gaps = self._check_monthly_archive(m_keys_en, "/api/v1/monthlies?lang=en")
        m_lat_en = (dailies_data.get("monthly_latest_en") or {}).get("report")
        m_lat_zh = (dailies_data.get("monthly_latest_zh") or {}).get("report")
        out["monthly"] = self._check_period_report(
            "monthly", m_lat_en, m_lat_zh, m_keys_en[0] if m_keys_en else None, monthly_resp
        )
        out["monthly"]["archive_count_en"] = len(m_keys_en)
        out["monthly"]["archive_gaps"] = m_gaps

        return out

    def _check_daily_archive(self, dates: List[str], target: str) -> List[str]:
        if len(dates) != len(set(dates)):
            self.add("ERROR", "edition_windows", "duplicate_archive_date", target, "Duplicate dates in daily archive")
        parsed = [parse_local_date(d) for d in dates]
        valid = [d for d in parsed if d is not None]
        if valid != sorted(valid, reverse=True):
            self.add("WARN", "edition_windows", "daily_archive_unsorted", target, "Daily archive is not strictly descending")
        gaps: List[str] = []
        for a, b in zip(valid, valid[1:]):
            diff = (a - b).days
            if diff > 1:
                gaps.append(f"{b.isoformat()}..{a.isoformat()} ({diff - 1}d gap)")
        if gaps:
            self.add("WARN", "edition_windows", "daily_archive_gaps", target, f"Daily archive has {len(gaps)} gap(s)", gaps=gaps)
        return gaps

    def _check_weekly_archive(self, weeks: List[str], target: str) -> List[str]:
        if len(weeks) != len(set(weeks)):
            self.add("ERROR", "edition_windows", "duplicate_archive_week", target, "Duplicate weeks in weekly archive")
        parsed = [parse_iso_week(w) for w in weeks]
        valid = [p[2] for p in parsed if p is not None]
        if valid != sorted(valid, reverse=True):
            self.add("WARN", "edition_windows", "weekly_archive_unsorted", target, "Weekly archive is not strictly descending")
        gaps: List[str] = []
        for a, b in zip(valid, valid[1:]):
            diff = (a - b).days
            if diff > 7:
                gaps.append(f"{b.isoformat()}..{a.isoformat()} ({diff}d)")
        if gaps:
            self.add("WARN", "edition_windows", "weekly_archive_gaps", target, f"Weekly archive has {len(gaps)} gap(s)", gaps=gaps)
        return gaps

    def _check_monthly_archive(self, months: List[str], target: str) -> List[str]:
        if len(months) != len(set(months)):
            self.add("ERROR", "edition_windows", "duplicate_archive_month", target, "Duplicate months in monthly archive")
        parsed = [parse_year_month(m) for m in months]
        valid = [p[2] for p in parsed if p is not None]
        if valid != sorted(valid, reverse=True):
            self.add("WARN", "edition_windows", "monthly_archive_unsorted", target, "Monthly archive is not strictly descending")
        gaps: List[str] = []
        for (a, b) in zip(valid, valid[1:]):
            expected_prev = (a.replace(day=1) - dt.timedelta(days=1)).replace(day=1)
            if b != expected_prev:
                gaps.append(f"{b.isoformat()}..{a.isoformat()}")
        if gaps:
            self.add("WARN", "edition_windows", "monthly_archive_gaps", target, f"Monthly archive has {len(gaps)} gap(s)", gaps=gaps)
        return gaps

    def _check_period_report(
        self,
        kind: str,
        rep_en: Optional[Dict[str, Any]],
        rep_zh: Optional[Dict[str, Any]],
        newest_archive_key: Optional[str],
        resp: Response,
    ) -> Dict[str, Any]:
        target = f"/api/v1/{'dailies' if kind == 'daily' else ('weeklies' if kind == 'weekly' else 'monthlies')}/latest"
        if not rep_en:
            self.add("ERROR", "edition_windows", f"{kind}_missing", target, f"Could not load latest {kind} report")
            return {"loaded": False}

        key_field = {"daily": "date", "weekly": "week", "monthly": "month"}[kind]
        edition_key = rep_en.get(key_field)
        ws, ws_err, _ = parse_rfc3339(rep_en.get("windowStart") or "")
        we, we_err, _ = parse_rfc3339(rep_en.get("windowEnd") or "")
        gen, gen_err, _ = parse_rfc3339(rep_en.get("generatedAt") or "")

        if newest_archive_key and edition_key != newest_archive_key:
            self.add(
                "WARN", "edition_windows", f"{kind}_latest_archive_drift", target,
                f"latest {key_field}={edition_key} differs from newest archive entry {newest_archive_key}",
            )

        if rep_zh:
            for fld in (key_field, "windowStart", "windowEnd", "generatedAt"):
                if rep_en.get(fld) != rep_zh.get(fld):
                    self.add(
                        "WARN", "edition_windows", f"{kind}_bilingual_time_mismatch", target,
                        f"EN and ZH disagree on {fld}: EN={rep_en.get(fld)!r} ZH={rep_zh.get(fld)!r}",
                    )

        duration_hours: Optional[float] = None
        gen_lag_sec: Optional[float] = None
        if ws and we and ws_err is None and we_err is None:
            duration_hours = (we - ws).total_seconds() / 3600.0
            if we <= ws:
                self.add("ERROR", "edition_windows", f"{kind}_inverted_window", target, f"windowEnd {we} <= windowStart {ws}")
            if kind == "daily" and abs(duration_hours - 24.0) > 0.01:
                self.add("WARN", "edition_windows", "daily_window_duration", target, f"Daily window duration is {duration_hours:.2f}h (expected 24h)")
            elif kind == "weekly" and abs(duration_hours - 168.0) > 0.01:
                self.add("WARN", "edition_windows", "weekly_window_duration", target, f"Weekly window duration is {duration_hours:.2f}h (expected 168h)")
            elif kind == "monthly":
                pm = parse_year_month(edition_key)
                if pm:
                    exp_h = calendar.monthrange(pm[0], pm[1])[1] * 24.0
                    if abs(duration_hours - exp_h) > 0.01:
                        self.add("WARN", "edition_windows", "monthly_window_duration", target, f"Monthly window duration is {duration_hours:.2f}h (expected {exp_h:.0f}h)")

        if gen and we and gen_err is None and we_err is None:
            gen_lag_sec = (gen - we).total_seconds()
            if gen_lag_sec < 0:
                self.add(
                    "WARN", "edition_windows", f"{kind}_generated_before_window_end", target,
                    f"generatedAt ({rep_en.get('generatedAt')}) precedes windowEnd ({rep_en.get('windowEnd')}) by {-gen_lag_sec:.0f}s",
                )

        # Check Shanghai edition label vs actual UTC window semantics
        label_vs_window: Dict[str, Any] = {}
        if kind == "daily" and ws and we:
            ed_date = parse_local_date(edition_key)
            if ed_date:
                exp_ws = dt.datetime(ed_date.year, ed_date.month, ed_date.day, tzinfo=dt.timezone.utc) - dt.timedelta(days=1)
                exp_we = dt.datetime(ed_date.year, ed_date.month, ed_date.day, tzinfo=dt.timezone.utc)
                sh_we_close = dt.datetime(ed_date.year, ed_date.month, ed_date.day, tzinfo=SHANGHAI_TZ).astimezone(dt.timezone.utc)
                label_vs_window = {
                    "matches_utc_morning_edition_convention": (ws == exp_ws and we == exp_we),
                    "window_end_local_shanghai": we.astimezone(SHANGHAI_TZ).isoformat(),
                    "offset_from_shanghai_midnight_hours": round((we - sh_we_close).total_seconds() / 3600.0, 2),
                }
                if not (ws == exp_ws and we == exp_we):
                    self.add(
                        "WARN", "edition_windows", "daily_window_label_unexpected", target,
                        f"Daily {edition_key} window [{iso_utc(ws)}, {iso_utc(we)}] differs from expected UTC-day convention [{iso_utc(exp_ws)}, {iso_utc(exp_we)}]",
                    )
        elif kind in ("weekly", "monthly") and ws and we:
            ps = parse_local_date(rep_en.get("periodStart"))
            pe = parse_local_date(rep_en.get("periodEnd"))
            if ps and pe:
                # Documented in OpenAPI: "Start of the dailies' windows the issue was compiled from."
                # Shanghai midnight of periodStart = ps 00:00+08:00 = (ps-1) 16:00Z
                sh_start_utc = dt.datetime(ps.year, ps.month, ps.day, tzinfo=SHANGHAI_TZ).astimezone(dt.timezone.utc)
                sh_end_utc = dt.datetime(pe.year, pe.month, pe.day, tzinfo=SHANGHAI_TZ).astimezone(dt.timezone.utc) + dt.timedelta(days=1)
                delta_start_h = round((ws - sh_start_utc).total_seconds() / 3600.0, 2)
                delta_end_h = round((we - sh_end_utc).total_seconds() / 3600.0, 2)
                label_vs_window = {
                    "periodStart": rep_en.get("periodStart"),
                    "periodEnd": rep_en.get("periodEnd"),
                    "windowStart_utc": iso_utc(ws),
                    "windowEnd_utc": iso_utc(we),
                    "windowStart_vs_shanghai_00h_delta_h": delta_start_h,
                    "windowEnd_vs_shanghai_24h_delta_h": delta_end_h,
                    "windowEnd_local_shanghai": we.astimezone(SHANGHAI_TZ).isoformat(),
                }
                if delta_start_h != 0.0 or delta_end_h != 0.0:
                    self.add(
                        "INFO", "edition_windows", f"{kind}_label_vs_utc_window_offset", target,
                        f"{kind.title()} {edition_key} labels periodStart={ps.isoformat()}..periodEnd={pe.isoformat()} (Asia/Shanghai) while UTC window is [{iso_utc(ws)}, {iso_utc(we)}] ({delta_start_h:+.0f}h start, {delta_end_h:+.0f}h end vs Shanghai 00:00-24:00; matches daily-window compilation contract)",
                        **label_vs_window,
                    )

        # Check embedded items lie inside [windowStart, windowEnd]
        embedded_total = 0
        out_of_window_early = 0
        out_of_window_late = 0
        out_samples: List[Dict[str, Any]] = []
        if ws and we:
            for item in self._iter_report_items(rep_en):
                pub_raw = item.get("publishedAt")
                if not pub_raw:
                    continue
                embedded_total += 1
                p_dt, err, _ = parse_rfc3339(pub_raw)
                if not p_dt or err is not None:
                    continue
                if p_dt < ws:
                    out_of_window_early += 1
                    if len(out_samples) < 4:
                        out_samples.append({"publishedAt": pub_raw, "delta_sec": round((p_dt - ws).total_seconds(), 1), "side": "before_windowStart"})
                elif p_dt > we:
                    out_of_window_late += 1
                    if len(out_samples) < 4:
                        out_samples.append({"publishedAt": pub_raw, "delta_sec": round((p_dt - we).total_seconds(), 1), "side": "after_windowEnd"})
            if out_of_window_early or out_of_window_late:
                self.add(
                    "INFO", "edition_windows", f"{kind}_items_outside_window", target,
                    f"{out_of_window_early} item(s) before windowStart and {out_of_window_late} after windowEnd out of {embedded_total} embedded items (can occur with delayed/late-discovered publications or timezone-shifted original timestamps)",
                    samples=out_samples,
                )

        # Daily freshness check
        if kind == "daily" and gen:
            ref_now = parse_http_date(resp.header("Date")) or resp.midpoint_utc
            age_h = (ref_now - gen).total_seconds() / 3600.0
            if age_h > 30.0:
                self.add("WARN", "edition_windows", "daily_report_stale", target, f"Latest daily report generatedAt is {age_h:.1f}h old")

        return {
            "loaded": True,
            "edition_key": edition_key,
            "windowStart": rep_en.get("windowStart"),
            "windowEnd": rep_en.get("windowEnd"),
            "generatedAt": rep_en.get("generatedAt"),
            "duration_hours": round(duration_hours, 2) if duration_hours is not None else None,
            "generated_after_window_end_sec": round(gen_lag_sec, 1) if gen_lag_sec is not None else None,
            "embedded_items_checked": embedded_total,
            "out_of_window_early": out_of_window_early,
            "out_of_window_late": out_of_window_late,
            "label_vs_window": label_vs_window,
        }

    def _iter_report_items(self, report: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
        for fl in report.get("flashes", []) or []:
            if isinstance(fl, dict):
                yield fl
        for sec in report.get("sections", []) or []:
            if not isinstance(sec, dict):
                continue
            for it in sec.get("items", []) or []:
                if isinstance(it, dict):
                    yield it

    # -- Layer 4 -------------------------------------------------------------

    def _audit_feeds(
        self,
        latest_api_pub: Optional[dt.datetime],
        api_item_pub_map: Dict[str, dt.datetime],
    ) -> Dict[str, Any]:
        feed_paths = ["/en/feed.xml", "/feed.xml", "/en/atom.xml", "/atom.xml"]
        results: Dict[str, Any] = {}
        seen_rss_hashes: Dict[str, str] = {}

        for path in feed_paths:
            resp = self.fetch(path)
            if resp.error or resp.status != 200:
                results[path] = {"status": resp.status, "error": resp.error, "redirect": resp.redirect_location}
                if resp.status in (301, 302, 307, 308):
                    self.add(
                        "INFO", "feeds", "feed_redirect", path,
                        f"Redirects ({resp.status}) to {resp.redirect_location}",
                    )
                else:
                    self.add("WARN", "feeds", "feed_unavailable", path, f"HTTP {resp.status} for {path}")
                continue

            ctype = (resp.header("Content-Type") or "").lower()
            root, xerr = safe_parse_xml(resp.body)
            if xerr or root is None:
                self.add("ERROR", "feeds", "feed_xml_error", path, f"XML parse failure: {xerr}")
                results[path] = {"status": resp.status, "xml_error": xerr}
                continue

            root_name = strip_ns(root.tag)
            is_atom_path = path.endswith("atom.xml")
            if is_atom_path and root_name == "rss":
                self.add(
                    "INFO", "feeds", "atom_url_serves_rss2", path,
                    f"{path} returns HTTP 200 Content-Type={resp.header('Content-Type')!r} with <rss version=\"{root.attrib.get('version', '')}\"> instead of Atom 1.0 <feed> (identical alias to RSS endpoint; some strict Atom validators flag mismatched extension/root)",
                    root_tag=root_name, content_type=resp.header("Content-Type"), bytes=len(resp.body),
                )
                results[path] = {
                    "status": resp.status,
                    "root": root_name,
                    "content_type": resp.header("Content-Type"),
                    "bytes": len(resp.body),
                    "alias_rss2": True,
                }
                continue

            if root_name == "rss":
                results[path] = self._audit_rss_root(path, resp, root, latest_api_pub, api_item_pub_map)
            elif root_name == "feed":
                results[path] = self._audit_atom_root(path, resp, root, latest_api_pub)
            else:
                self.add("WARN", "feeds", "unexpected_feed_root", path, f"Unexpected root tag <{root_name}>")
                results[path] = {"status": resp.status, "root": root_name}

            seen_rss_hashes[path] = str(len(resp.body))

        return results

    def _audit_rss_root(
        self,
        path: str,
        resp: Response,
        root: ET.Element,
        latest_api_pub: Optional[dt.datetime],
        api_item_pub_map: Dict[str, dt.datetime],
    ) -> Dict[str, Any]:
        channel = None
        for ch in root:
            if strip_ns(ch.tag) == "channel":
                channel = ch
                break
        if channel is None:
            self.add("ERROR", "feeds", "rss_missing_channel", path, "RSS 2.0 missing <channel>")
            return {"status": resp.status, "root": "rss", "error": "missing_channel"}

        ref_now = parse_http_date(resp.header("Date")) or resp.midpoint_utc
        lbd_raw = None
        items: List[ET.Element] = []
        for ch in channel:
            t = strip_ns(ch.tag)
            if t == "lastBuildDate" and ch.text:
                lbd_raw = ch.text.strip()
            elif t == "item":
                items.append(ch)

        lbd_dt = None
        lbd_issues: List[str] = []
        if lbd_raw:
            lbd_dt, lbd_issues, lbd_meta = parse_rfc2822_strict(lbd_raw)
            if lbd_issues:
                sev = "ERROR" if any(x.startswith(("weekday_mismatch", "invalid_")) for x in lbd_issues) else "WARN"
                self.add(sev, "feeds", "rss_lastbuilddate_issue", path, f"lastBuildDate {lbd_raw!r}: {', '.join(lbd_issues)}")
        else:
            self.add("INFO", "feeds", "rss_missing_lastbuilddate", path, "RSS channel omits <lastBuildDate>")

        pub_dates: List[dt.datetime] = []
        invalid_items = 0
        weekday_mismatches = 0
        future_items = 0
        tz_counter = collections.Counter()
        api_parity_checked = 0
        api_parity_mismatches = 0

        for idx, it in enumerate(items):
            pub_raw = None
            link = None
            guid = None
            for ch in it:
                t = strip_ns(ch.tag)
                if t == "pubDate" and ch.text:
                    pub_raw = ch.text.strip()
                elif t == "link" and ch.text:
                    link = ch.text.strip()
                elif t == "guid" and ch.text:
                    guid = ch.text.strip()
            if not pub_raw:
                self.add("WARN", "feeds", "rss_item_missing_pubdate", f"{path}#item[{idx}]", f"Item lacks <pubDate>: {link or guid}")
                continue
            p_dt, issues, meta = parse_rfc2822_strict(pub_raw)
            if p_dt is None:
                invalid_items += 1
                self.add("ERROR", "feeds", "rss_invalid_pubdate", f"{path}#item[{idx}]", f"Invalid pubDate {pub_raw!r}: {issues}")
                continue
            if any(x.startswith("weekday_mismatch") for x in issues):
                weekday_mismatches += 1
                self.add("ERROR", "feeds", "rss_weekday_mismatch", f"{path}#item[{idx}]", f"pubDate weekday mismatch: {pub_raw!r} ({issues})")
            elif issues:
                self.add("WARN", "feeds", "rss_noncanonical_pubdate", f"{path}#item[{idx}]", f"pubDate {pub_raw!r}: {issues}")
            tz_counter[meta.get("tz_raw", "unknown")] += 1
            pub_dates.append(p_dt)
            if (p_dt - ref_now).total_seconds() > 60.0:
                future_items += 1
                self.add("WARN", "feeds", "rss_future_pubdate", f"{path}#item[{idx}]", f"RSS item pubDate is {(p_dt - ref_now).total_seconds():.0f}s in future: {pub_raw}")

            # Parity check against REST API v1 items
            api_dt = None
            for key in (link, guid):
                if key and key in api_item_pub_map:
                    api_dt = api_item_pub_map[key]
                    break
            if api_dt is not None:
                api_parity_checked += 1
                if abs((p_dt - api_dt).total_seconds()) > 1.0:
                    api_parity_mismatches += 1
                    self.add(
                        "WARN", "feeds", "rss_api_timestamp_mismatch", f"{path}#item[{idx}]",
                        f"RSS pubDate {iso_utc(p_dt)} != API publishedAt {iso_utc(api_dt)} for {link or guid}",
                    )

        inversions = sum(1 for a, b in zip(pub_dates, pub_dates[1:]) if a < b)
        if inversions > 0:
            self.add(
                "WARN", "feeds", "rss_not_monotonic", path,
                f"RSS item pubDate has {inversions} descending-order inversions across {len(pub_dates)} items",
            )

        max_item_dt = max(pub_dates) if pub_dates else None
        lbd_vs_max_sec: Optional[float] = None
        if lbd_dt and max_item_dt:
            lbd_vs_max_sec = (lbd_dt - max_item_dt).total_seconds()
            if lbd_vs_max_sec < -60.0:
                self.add(
                    "WARN", "feeds", "rss_lastbuilddate_behind_items", path,
                    f"<lastBuildDate> ({iso_utc(lbd_dt)}) is {-lbd_vs_max_sec:.0f}s OLDER than newest item ({iso_utc(max_item_dt)})",
                )

        api_delta_sec: Optional[float] = None
        if max_item_dt and latest_api_pub:
            api_delta_sec = (max_item_dt - latest_api_pub).total_seconds()
            if abs(api_delta_sec) > 900.0 and path.startswith("/en/"):
                self.add(
                    "WARN", "feeds", "rss_api_freshness_drift", path,
                    f"RSS newest item ({iso_utc(max_item_dt)}) differs from API newest item ({iso_utc(latest_api_pub)}) by {api_delta_sec:.0f}s",
                )

        return {
            "status": resp.status,
            "root": "rss",
            "bytes": len(resp.body),
            "item_count": len(items),
            "lastBuildDate": lbd_raw,
            "lastBuildDate_utc": iso_utc(lbd_dt),
            "lastBuildDate_vs_max_item_sec": round(lbd_vs_max_sec, 1) if lbd_vs_max_sec is not None else None,
            "newest_item_utc": iso_utc(max_item_dt),
            "oldest_item_utc": iso_utc(min(pub_dates)) if pub_dates else None,
            "newest_vs_api_sec": round(api_delta_sec, 1) if api_delta_sec is not None else None,
            "invalid_items": invalid_items,
            "weekday_mismatches": weekday_mismatches,
            "future_items": future_items,
            "order_inversions": inversions,
            "tz_distribution": dict(tz_counter),
            "api_parity_checked": api_parity_checked,
            "api_parity_mismatches": api_parity_mismatches,
        }

    def _audit_atom_root(
        self, path: str, resp: Response, root: ET.Element, latest_api_pub: Optional[dt.datetime]
    ) -> Dict[str, Any]:
        updated_raw = None
        entries: List[ET.Element] = []
        for ch in root:
            t = strip_ns(ch.tag)
            if t == "updated" and ch.text:
                updated_raw = ch.text.strip()
            elif t == "entry":
                entries.append(ch)
        upd_dt, upd_err, _ = parse_rfc3339(updated_raw or "") if updated_raw else (None, "missing", {})
        if updated_raw and upd_err:
            self.add("ERROR", "feeds", "atom_invalid_updated", path, f"Invalid Atom <updated>: {updated_raw!r} ({upd_err})")
        entry_dts: List[dt.datetime] = []
        for idx, e in enumerate(entries):
            eu = None
            for ch in e:
                if strip_ns(ch.tag) == "updated" and ch.text:
                    eu = ch.text.strip()
                    break
            if eu:
                dt_v, err, _ = parse_rfc3339(eu)
                if err:
                    self.add("ERROR", "feeds", "atom_invalid_entry_updated", f"{path}#entry[{idx}]", f"Invalid entry <updated>: {eu!r} ({err})")
                elif dt_v:
                    entry_dts.append(dt_v)
        return {
            "status": resp.status,
            "root": "feed",
            "entry_count": len(entries),
            "updated_utc": iso_utc(upd_dt),
            "newest_entry_utc": iso_utc(max(entry_dts)) if entry_dts else None,
        }

    # -- Layer 5 -------------------------------------------------------------

    def _audit_sitemaps(
        self,
        story_pairs: Dict[str, Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]],
    ) -> Dict[str, Any]:
        idx_resp = self.fetch("/sitemap.xml")
        if idx_resp.error or idx_resp.status != 200:
            self.add("ERROR", "sitemaps", "sitemap_index_unavailable", "/sitemap.xml", f"HTTP {idx_resp.status}")
            return {"error": f"http_{idx_resp.status}"}

        ref_now = parse_http_date(idx_resp.header("Date")) or idx_resp.midpoint_utc
        root, xerr = safe_parse_xml(idx_resp.body)
        if xerr or root is None:
            self.add("ERROR", "sitemaps", "sitemap_index_xml_error", "/sitemap.xml", f"XML error: {xerr}")
            return {"error": xerr}

        children: List[Tuple[str, Optional[str]]] = []
        for sm in root:
            if strip_ns(sm.tag) != "sitemap":
                continue
            loc = None
            lm = None
            for ch in sm:
                t = strip_ns(ch.tag)
                if t == "loc" and ch.text:
                    loc = ch.text.strip()
                elif t == "lastmod" and ch.text:
                    lm = ch.text.strip()
            if loc:
                children.append((loc, lm))

        child_stats: Dict[str, Any] = {}
        story_lastmod: Dict[str, dt.datetime] = {}
        total_urls = 0
        total_with_lastmod = 0

        for loc, idx_lm in children:
            parsed_loc = urllib.parse.urlparse(loc)
            cpath = parsed_loc.path
            if idx_lm:
                ldt, _, lerr, _ = parse_w3c_datetime(idx_lm)
                if lerr:
                    self.add("ERROR", "sitemaps", "sitemap_index_invalid_lastmod", cpath, f"Invalid index lastmod {idx_lm!r}: {lerr}")
                elif ldt and (ldt - ref_now).total_seconds() > 60.0:
                    self.add("WARN", "sitemaps", "sitemap_index_future_lastmod", cpath, f"Index lastmod {idx_lm} is in the future")

            cresp = self.fetch(cpath)
            if cresp.error or cresp.status != 200:
                self.add("ERROR", "sitemaps", "child_sitemap_unavailable", cpath, f"HTTP {cresp.status}")
                continue
            croot, cxerr = safe_parse_xml(cresp.body)
            if cxerr or croot is None:
                self.add("ERROR", "sitemaps", "child_sitemap_xml_error", cpath, f"XML error: {cxerr}")
                continue

            url_count = 0
            lm_values: List[str] = []
            lm_dts: List[dt.datetime] = []
            prec_counts = collections.Counter()
            future_lms = 0
            invalid_lms = 0
            url_lm_map: Dict[str, dt.datetime] = {}

            for u_el in croot:
                if strip_ns(u_el.tag) != "url":
                    continue
                url_count += 1
                uloc = None
                ulm = None
                for ch in u_el:
                    t = strip_ns(ch.tag)
                    if t == "loc" and ch.text:
                        uloc = ch.text.strip()
                    elif t == "lastmod" and ch.text:
                        ulm = ch.text.strip()
                if ulm:
                    lm_values.append(ulm)
                    dt_v, is_do, err, meta = parse_w3c_datetime(ulm)
                    if err:
                        invalid_lms += 1
                        if invalid_lms <= 3:
                            self.add("ERROR", "sitemaps", "sitemap_invalid_lastmod", cpath, f"Invalid lastmod {ulm!r} for {uloc}: {err}")
                    elif dt_v:
                        lm_dts.append(dt_v)
                        prec_counts[meta.get("precision", "other")] += 1
                        if (dt_v - ref_now).total_seconds() > (86400.0 if is_do else 60.0):
                            future_lms += 1
                        if uloc:
                            url_lm_map[uloc] = dt_v
                            # Keep story URLs indexed by /story/{id}
                            if "/story/" in uloc:
                                story_lastmod[uloc] = dt_v

            total_urls += url_count
            total_with_lastmod += len(lm_values)
            top_counts = collections.Counter(lm_values).most_common(1)
            top_val, top_freq = top_counts[0] if top_counts else (None, 0)
            concentration = round(top_freq / len(lm_values), 3) if lm_values else 0.0
            unique_ratio = round(len(set(lm_values)) / len(lm_values), 3) if lm_values else 0.0

            if future_lms > 0:
                self.add("WARN", "sitemaps", "sitemap_future_lastmod", cpath, f"{future_lms} URLs carry future <lastmod>")
            if len(lm_values) >= 10 and concentration >= 0.80:
                self.add(
                    "WARN", "sitemaps", "sitemap_lastmod_spam_concentration", cpath,
                    f"{top_freq}/{len(lm_values)} ({concentration * 100:.1f}%) URLs share identical lastmod {top_val!r}",
                    top_value=top_val, top_count=top_freq, total_with_lastmod=len(lm_values),
                )
            elif len(lm_values) >= 10 and len(prec_counts) > 1:
                self.add(
                    "INFO", "sitemaps", "sitemap_mixed_lastmod_precision", cpath,
                    f"Sitemap mixes lastmod precisions: {dict(prec_counts)}",
                )

            if idx_lm and lm_dts:
                idx_dt, is_idx_do, idx_err, _ = parse_w3c_datetime(idx_lm)
                max_child_dt = max(lm_dts)
                tol = 86400.0 if is_idx_do else 60.0
                if idx_dt and idx_err is None and (max_child_dt - idx_dt).total_seconds() > tol:
                    self.add(
                        "WARN", "sitemaps", "sitemap_index_lastmod_stale", cpath,
                        f"Index <lastmod> ({idx_lm}) is older than newest child URL <lastmod> ({iso_utc(max_child_dt)})",
                    )

            child_stats[cpath] = {
                "url_count": url_count,
                "lastmod_count": len(lm_values),
                "index_lastmod": idx_lm,
                "invalid_lastmod": invalid_lms,
                "future_lastmod": future_lms,
                "unique_lastmod": len(set(lm_values)),
                "unique_ratio": unique_ratio,
                "top_lastmod": top_val,
                "top_lastmod_ratio": concentration,
                "min_utc": iso_utc(min(lm_dts)) if lm_dts else None,
                "max_utc": iso_utc(max(lm_dts)) if lm_dts else None,
                "precision_mix": dict(prec_counts),
            }

        # Cross-check sampled stories' API latestAt vs sitemap <lastmod>
        cross_checked = 0
        stale_count = 0
        inflated_count = 0
        for sid, (s_en, s_zh) in story_pairs.items():
            doc = s_en or s_zh
            if not doc:
                continue
            story = doc.get("story") or {}
            latest_raw = story.get("latestAt")
            api_dt, err, _ = parse_rfc3339(latest_raw or "")
            if not api_dt or err is not None:
                continue
            for prefix in ("/en/story/", "/story/"):
                url = f"{self.base_url}{prefix}{sid}"
                sm_dt = story_lastmod.get(url)
                if sm_dt is None:
                    continue
                cross_checked += 1
                delta = (sm_dt - api_dt).total_seconds()
                if delta < -60.0:
                    stale_count += 1
                    self.add(
                        "WARN", "sitemaps", "sitemap_lastmod_older_than_api", f"{prefix}{sid}",
                        f"Sitemap <lastmod> ({iso_utc(sm_dt)}) lags story latestAt ({iso_utc(api_dt)}) by {-delta:.0f}s",
                        sitemap_lastmod=iso_utc(sm_dt), api_latestAt=iso_utc(api_dt), delta_sec=round(delta, 1),
                    )
                elif delta > 86400.0:
                    inflated_count += 1
                    self.add(
                        "INFO", "sitemaps", "sitemap_lastmod_ahead_of_api", f"{prefix}{sid}",
                        f"Sitemap <lastmod> ({iso_utc(sm_dt)}) is {delta / 3600:.1f}h ahead of story latestAt ({iso_utc(api_dt)}) (e.g. digest/re-render timestamp)",
                        sitemap_lastmod=iso_utc(sm_dt), api_latestAt=iso_utc(api_dt), delta_sec=round(delta, 1),
                    )

        return {
            "child_sitemaps": len(children),
            "total_urls": total_urls,
            "total_with_lastmod": total_with_lastmod,
            "children": child_stats,
            "story_api_cross_checked": cross_checked,
            "story_api_stale": stale_count,
            "story_api_inflated": inflated_count,
            "story_lastmod": {k: iso_utc(v) for k, v in list(story_lastmod.items())[:20]},
            "_story_lastmod_dt": story_lastmod,
        }

    # -- Layer 6 -------------------------------------------------------------

    def _audit_html_temporal(
        self,
        dailies_data: Dict[str, Optional[Dict[str, Any]]],
        story_pairs: Dict[str, Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]],
        _unused: Any,
    ) -> Dict[str, Any]:
        routes = [
            "/", "/zh",
            "/en/all", "/all",
            "/en/daily", "/daily",
        ]
        # Add up to 2 paired stories for EN/ZH HTML temporal parity
        story_routes: List[Tuple[str, str]] = []
        for sid in list(story_pairs.keys())[:2]:
            story_routes.append((sid, f"/en/story/{sid}"))
            story_routes.append((sid, f"/story/{sid}"))

        total_pages = 0
        total_time_tags = 0
        missing_datetime_attr = 0
        invalid_time_tags = 0
        naive_time_tags = 0
        total_jsonld_dates = 0
        jsonld_parse_errors = 0
        meta_seen = collections.Counter()
        page_details: Dict[str, Any] = {}
        story_html_dates: Dict[str, Dict[str, Dict[str, dt.datetime]]] = collections.defaultdict(dict)

        all_targets: List[Tuple[Optional[str], str]] = [(None, r) for r in routes] + [(sid, p) for sid, p in story_routes]
        sm_map = self.summary.get("sitemaps", {}).get("_story_lastmod_dt", {})

        for sid, path in all_targets:
            resp = self.fetch(path)
            if resp.error or resp.status != 200:
                page_details[path] = {"status": resp.status}
                continue
            total_pages += 1
            ref_now = parse_http_date(resp.header("Date")) or resp.midpoint_utc
            parser = HtmlTemporalParser()
            parser.feed(resp.text())
            parser.close()

            p_times = len(parser.times)
            total_time_tags += p_times
            p_missing = 0
            p_invalid = 0
            for t in parser.times:
                dt_attr = t["datetime"].strip()
                if not dt_attr:
                    missing_datetime_attr += 1
                    p_missing += 1
                    continue
                if W3C_DATE_RE.match(dt_attr):
                    # Valid date-only <time datetime="YYYY-MM-DD">
                    _, _, err, _ = parse_w3c_datetime(dt_attr)
                    if err:
                        invalid_time_tags += 1
                        p_invalid += 1
                else:
                    parsed, err, _ = parse_rfc3339(dt_attr)
                    if err == "missing_timezone":
                        naive_time_tags += 1
                        if naive_time_tags <= 5:
                            self.add("WARN", "html_temporal", "naive_time_element", path, f"<time datetime={dt_attr!r}> omits timezone offset")
                    elif err is not None:
                        invalid_time_tags += 1
                        p_invalid += 1
                        if invalid_time_tags <= 5:
                            self.add("WARN", "html_temporal", "invalid_time_element", path, f"Invalid <time datetime={dt_attr!r}> ({err})")

            if p_missing > 0:
                self.add("WARN", "html_temporal", "time_missing_datetime", path, f"{p_missing}/{p_times} <time> tags lack datetime attribute")

            # Meta tags
            parsed_meta: Dict[str, dt.datetime] = {}
            for mk, mv in parser.meta_times.items():
                meta_seen[mk] += 1
                pdt, is_do, merr, _ = parse_w3c_datetime(mv)
                if merr:
                    self.add("WARN", "html_temporal", "invalid_meta_timestamp", path, f"<meta {mk}> invalid: {mv!r} ({merr})")
                elif pdt:
                    parsed_meta[mk] = pdt
                    if (pdt - ref_now).total_seconds() > (86400.0 if is_do else 60.0):
                        self.add("WARN", "html_temporal", "future_meta_timestamp", path, f"<meta {mk}> is in future: {mv!r}")

            if "article:published_time" in parsed_meta and "article:modified_time" in parsed_meta:
                if parsed_meta["article:modified_time"] < parsed_meta["article:published_time"] - dt.timedelta(seconds=1):
                    self.add(
                        "ERROR", "html_temporal", "meta_modified_before_published", path,
                        f"article:modified_time ({iso_utc(parsed_meta['article:modified_time'])}) < article:published_time ({iso_utc(parsed_meta['article:published_time'])})",
                    )

            # JSON-LD dates
            jdates, jerrs = extract_jsonld_dates(parser.jsonld_blocks)
            jsonld_parse_errors += len(jerrs)
            for je in jerrs:
                self.add("ERROR", "html_temporal", "jsonld_parse_error", path, f"JSON-LD parse failure: {je}")
            j_parsed_by_key: Dict[str, dt.datetime] = {}
            for jd in jdates:
                total_jsonld_dates += 1
                pdt, is_do, jerr, _ = parse_w3c_datetime(jd["value"])
                if jerr:
                    self.add("ERROR", "html_temporal", "invalid_jsonld_date", path, f"JSON-LD {jd['type']}.{jd['key']} invalid: {jd['value']!r} ({jerr})")
                elif pdt:
                    j_parsed_by_key.setdefault(jd["key"], pdt)
                    if (pdt - ref_now).total_seconds() > (86400.0 if is_do else 60.0):
                        self.add("WARN", "html_temporal", "future_jsonld_date", path, f"JSON-LD {jd['type']}.{jd['key']} is in future: {jd['value']!r}")
            if "datePublished" in j_parsed_by_key and "dateModified" in j_parsed_by_key:
                if j_parsed_by_key["dateModified"] < j_parsed_by_key["datePublished"] - dt.timedelta(seconds=1):
                    self.add(
                        "ERROR", "html_temporal", "jsonld_modified_before_published", path,
                        f"JSON-LD dateModified ({iso_utc(j_parsed_by_key['dateModified'])}) < datePublished ({iso_utc(j_parsed_by_key['datePublished'])})",
                    )

            if sid:
                lang_key = "en" if path.startswith("/en/") else "zh"
                combined: Dict[str, dt.datetime] = {}
                for k, v in parsed_meta.items():
                    combined[f"meta:{k}"] = v
                for k, v in j_parsed_by_key.items():
                    combined[f"jsonld:{k}"] = v
                story_html_dates[sid][lang_key] = combined

                # Cross-check against API story latestAt & sitemap lastmod
                api_pair = story_pairs.get(sid, (None, None))
                api_doc = api_pair[0] if lang_key == "en" else api_pair[1]
                if api_doc:
                    api_lat, err, _ = parse_rfc3339((api_doc.get("story") or {}).get("latestAt") or "")
                    if api_lat and err is None:
                        mod_dt = j_parsed_by_key.get("dateModified") or parsed_meta.get("article:modified_time")
                        if mod_dt and abs((mod_dt - api_lat).total_seconds()) > 60.0:
                            self.add(
                                "INFO", "html_temporal", "html_modified_vs_api_latest", path,
                                f"HTML modified ({iso_utc(mod_dt)}) differs from API latestAt ({iso_utc(api_lat)}) by {(mod_dt - api_lat).total_seconds():.0f}s",
                            )
                full_url = self.base_url + path
                if full_url in sm_map and "dateModified" in j_parsed_by_key:
                    sm_dt = sm_map[full_url]
                    delta = (j_parsed_by_key["dateModified"] - sm_dt).total_seconds()
                    if abs(delta) > 60.0:
                        self.add(
                            "WARN", "html_temporal", "jsonld_vs_sitemap_lastmod_drift", path,
                            f"JSON-LD dateModified ({iso_utc(j_parsed_by_key['dateModified'])}) differs from sitemap <lastmod> ({iso_utc(sm_dt)}) by {delta:.0f}s",
                        )

            page_details[path] = {
                "status": resp.status,
                "html_lang": parser.html_lang,
                "time_tags": p_times,
                "missing_datetime": p_missing,
                "invalid_time_tags": p_invalid,
                "meta_times": dict(parser.meta_times),
                "jsonld_date_count": len(jdates),
                "jsonld_keys": sorted(j_parsed_by_key.keys()),
            }

        # EN/ZH parity for story HTML dates
        for sid, langs in story_html_dates.items():
            if "en" in langs and "zh" in langs:
                common = set(langs["en"].keys()) & set(langs["zh"].keys())
                for k in sorted(common):
                    if abs((langs["en"][k] - langs["zh"][k]).total_seconds()) > 1.0:
                        self.add(
                            "WARN", "html_temporal", "html_bilingual_timestamp_mismatch", sid,
                            f"EN and ZH disagree on {k}: EN={iso_utc(langs['en'][k])} ZH={iso_utc(langs['zh'][k])}",
                        )

        # Strip internal dict from sitemaps summary before returning JSON
        if "sitemaps" in self.summary and "_story_lastmod_dt" in self.summary["sitemaps"]:
            del self.summary["sitemaps"]["_story_lastmod_dt"]

        return {
            "pages_checked": total_pages,
            "time_tags_total": total_time_tags,
            "missing_datetime_attr": missing_datetime_attr,
            "invalid_time_tags": invalid_time_tags,
            "naive_time_tags": naive_time_tags,
            "meta_tags_seen": dict(meta_seen),
            "jsonld_dates_total": total_jsonld_dates,
            "jsonld_parse_errors": jsonld_parse_errors,
            "pages": page_details,
        }

    # -- Layer 7 -------------------------------------------------------------

    def _audit_story_timelines(
        self,
        story_pairs: Dict[str, Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]],
    ) -> Dict[str, Any]:
        checked = 0
        bilingual_mismatches = 0
        order_inversions = 0
        negative_lags = 0
        capped_stories = 0
        all_lags: List[float] = []

        for sid, (s_en, s_zh) in story_pairs.items():
            doc = s_en or s_zh
            if not doc:
                continue
            checked += 1
            story = doc.get("story") or {}
            reports = doc.get("reports") or story.get("reports") or []
            report_count = story.get("reportCount")
            if isinstance(report_count, int) and report_count > len(reports) and len(reports) >= TIMELINE_CAP:
                capped_stories += 1

            pub_seq: List[dt.datetime] = []
            for r in reports:
                p_dt, pe, _ = parse_rfc3339(r.get("publishedAt") or "") if r.get("publishedAt") else (None, "null", {})
                d_dt, de, _ = parse_rfc3339(r.get("discoveredAt") or "") if r.get("discoveredAt") else (None, "null", {})
                if p_dt and pe is None:
                    pub_seq.append(p_dt)
                if p_dt and d_dt and pe is None and de is None:
                    lag = (d_dt - p_dt).total_seconds()
                    all_lags.append(lag)
                    if lag < -60.0:
                        negative_lags += 1

            # Story reports may be ascending OR descending — check strictness against either
            desc_inv = sum(1 for a, b in zip(pub_seq, pub_seq[1:]) if a < b)
            asc_inv = sum(1 for a, b in zip(pub_seq, pub_seq[1:]) if a > b)
            best_inv = min(desc_inv, asc_inv)
            if best_inv > 0:
                order_inversions += best_inv
                self.add(
                    "INFO", "story_timelines", "timeline_not_strictly_monotonic", sid,
                    f"Story timeline ({len(pub_seq)} reports) has {best_inv} out-of-order steps (desc_inv={desc_inv}, asc_inv={asc_inv})",
                )

            lat_dt, le, _ = parse_rfc3339(story.get("latestAt") or "")
            if lat_dt and le is None and pub_seq:
                mx = max(pub_seq)
                if (mx - lat_dt).total_seconds() > 60.0:
                    self.add(
                        "WARN", "story_timelines", "story_latest_older_than_report", sid,
                        f"story.latestAt ({iso_utc(lat_dt)}) lags newest report ({iso_utc(mx)}) by {(mx - lat_dt).total_seconds():.0f}s",
                    )

            # EN vs ZH timestamp parity
            if s_en and s_zh:
                en_lat = (s_en.get("story") or {}).get("latestAt")
                zh_lat = (s_zh.get("story") or {}).get("latestAt")
                if en_lat != zh_lat:
                    bilingual_mismatches += 1
                    self.add(
                        "WARN", "story_timelines", "story_bilingual_latest_mismatch", sid,
                        f"EN latestAt ({en_lat}) != ZH latestAt ({zh_lat})",
                    )

        return {
            "stories_checked": checked,
            "capped_at_50_reports": capped_stories,
            "bilingual_latest_mismatches": bilingual_mismatches,
            "timeline_order_inversions": order_inversions,
            "report_negative_lags": negative_lags,
            "report_latency": summarize_latency(all_lags),
        }

    def _audit_agent_markdown(
        self,
        api_items_en: Optional[Dict[str, Any]],
        daily_latest_en: Optional[Dict[str, Any]],
        story_pairs: Dict[str, Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]],
    ) -> Dict[str, Any]:
        endpoints = ["/api/v1/agent/latest?lang=en", "/api/v1/agent/daily?lang=en"]
        for sid in list(story_pairs.keys())[:2]:
            endpoints.append(f"/api/v1/agent/stories/{sid}?lang=en")

        checked = 0
        tz_labeled = 0
        bare_dates = 0
        samples: Dict[str, Any] = {}

        for path in endpoints:
            resp = self.fetch(path)
            if resp.error or resp.status != 200:
                samples[path] = {"status": resp.status}
                continue
            checked += 1
            text = resp.text()
            matches = EMBEDDED_ISO_RE.findall(text)
            with_tz = sum(1 for m in matches if m.endswith(("Z", "z")) or re.search(r"[+-]\d{2}:?\d{2}$", m))
            naive_dt = sum(1 for m in matches if ("T" in m or " " in m) and not (m.endswith(("Z", "z")) or re.search(r"[+-]\d{2}:?\d{2}$", m)))
            date_only = sum(1 for m in matches if "T" not in m and " " not in m)
            has_tz_word = bool(re.search(r"\b(?:UTC|GMT|CST|Asia/Shanghai|UTC\+8)\b", text))
            if has_tz_word or with_tz > 0:
                tz_labeled += 1
            bare_dates += naive_dt
            if naive_dt > 0 and not has_tz_word:
                self.add(
                    "INFO", "agent_markdown", "agent_md_naive_timestamps", path,
                    f"Agent Markdown emits {naive_dt} datetime string(s) without inline timezone offset or UTC/CST legend",
                    sample=[m for m in matches if ("T" in m or " " in m)][0:3],
                )
            samples[path] = {
                "status": resp.status,
                "bytes": len(resp.body),
                "iso_like_matches": len(matches),
                "with_explicit_tz": with_tz,
                "naive_datetimes": naive_dt,
                "date_only_tokens": date_only,
                "mentions_tz_legend": has_tz_word,
            }

            # Verify daily edition date appears in /api/v1/agent/daily
            if path.startswith("/api/v1/agent/daily") and daily_latest_en:
                ed = (daily_latest_en.get("report") or {}).get("date")
                if ed and ed not in text:
                    self.add(
                        "WARN", "agent_markdown", "agent_daily_date_missing", path,
                        f"Agent daily Markdown does not contain latest edition date {ed}",
                    )

        return {
            "endpoints_checked": checked,
            "endpoints_with_tz_signal": tz_labeled,
            "total_naive_datetimes": bare_dates,
            "endpoints": samples,
        }


def _classify_surface(path: str) -> str:
    if path.startswith("/api/v1/agent"):
        return "agent_markdown"
    if path.startswith("/api/v1/"):
        return "rest_api"
    if "feed.xml" in path or "atom.xml" in path:
        return "syndication"
    if "sitemap" in path:
        return "sitemap"
    return "html"


# ---------------------------------------------------------------------------
# Rendering & Atomic Writes
# ---------------------------------------------------------------------------

def render_markdown(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    st = report["stats"]
    cnt = report["counts"]
    lines.append("# FinHot Temporal, Timezone, Freshness & `<lastmod>` Audit")
    lines.append("")
    lines.append(f"- **Target:** `{report['base_url']}`")
    lines.append(f"- **Started (UTC):** `{report['started_utc']}`")
    lines.append(f"- **Finished (UTC):** `{report['finished_utc']}`")
    lines.append(
        f"- **Requests / Wire bytes / Decoded bytes / Transport errors:** "
        f"`{st['requests']}` / `{st['wire_bytes']:,}` B / `{st['decoded_bytes']:,}` B / `{st['transport_errors']}`"
    )
    lines.append(
        f"- **Findings:** **`{cnt['ERROR']} ERROR`**, **`{cnt['WARN']} WARN`**, **`{cnt['INFO']} INFO`**"
    )
    lines.append("")

    # Summary highlights
    hdr = report["summary"].get("http_headers", {})
    api = report["summary"].get("api_rfc3339", {})
    lag = api.get("ingestion_latency_items", {})
    snap_lag = api.get("ingestion_latency_selected_snapshot", {})
    ed = report["summary"].get("edition_windows", {})
    sm = report["summary"].get("sitemaps", {})
    ht = report["summary"].get("html_temporal", {})
    tl = report["summary"].get("story_timelines", {})

    lines.append("## Layer Highlights")
    lines.append("")
    lines.append(f"- **Layer 1 (HTTP Clock Skew & Headers):** `{hdr.get('date_present', 0)}/{hdr.get('total_checked', 0)}` responses have valid `Date`; max skew `{hdr.get('max_clock_skew_sec', 0)}s` (median `{hdr.get('median_clock_skew_sec', 0)}s`); `Last-Modified` present on `{hdr.get('last_modified_present', 0)}/{hdr.get('total_checked', 0)}` responses (`{hdr.get('edge_synthesized_last_modified', 0)}` edge-synthesized fill time); `Age` on `{hdr.get('age_present', 0)}`.")
    lines.append(f"- **Layer 2 (REST API RFC 3339 & Ingestion Lag):** `{api.get('total_timestamps_checked', 0)}` timestamps checked (`{api.get('invalid_rfc3339', 0)}` invalid, `{api.get('future_timestamps', 0)}` future, `{api.get('sentinel_timestamps', 0)}` ancient, `{api.get('null_published_at_fields', 0)}` null `publishedAt`); offsets `{api.get('tz_labels', {})}`; precision `{api.get('fractional_precision_mix', {})}`.")
    if lag.get("count"):
        lines.append(f"  - Items ingestion lag (`discoveredAt - publishedAt`, n=`{lag['count']}`): min `{lag['min_sec']}s`, p50 `{lag['p50_sec']}s`, p90 `{lag['p90_sec']}s`, p95 `{lag['p95_sec']}s`, max `{lag['max_sec']}s`, negative `{lag['negative_count']}`.")
    if snap_lag.get("count"):
        lines.append(f"  - Selected snapshot lag (n=`{snap_lag['count']}`): p50 `{snap_lag['p50_sec']}s`, p90 `{snap_lag['p90_sec']}s`, max `{snap_lag['max_sec']}s`.")
    for kind in ("daily", "weekly", "monthly"):
        k = ed.get(kind, {})
        if k.get("loaded"):
            lines.append(
                f"- **Layer 3 ({kind.title()} Window):** `{k.get('edition_key')}` duration `{k.get('duration_hours')}h`, "
                f"`generatedAt` +`{k.get('generated_after_window_end_sec')}s` after `windowEnd`, "
                f"out-of-window `{k.get('out_of_window_early', 0)}` early / `{k.get('out_of_window_late', 0)}` late of `{k.get('embedded_items_checked', 0)}` items, "
                f"archive count `{k.get('archive_count_en', 0)}`, gaps `{len(k.get('archive_gaps', []))}`."
            )
    lines.append(f"- **Layer 5 (Sitemaps):** `{sm.get('child_sitemaps', 0)}` child sitemaps, `{sm.get('total_urls', 0)}` URLs (`{sm.get('total_with_lastmod', 0)}` with `<lastmod>`); story API cross-check `{sm.get('story_api_cross_checked', 0)}` checked, `{sm.get('story_api_stale', 0)}` stale, `{sm.get('story_api_inflated', 0)}` ahead.")
    lines.append(f"- **Layer 6 (HTML/OG/JSON-LD):** `{ht.get('pages_checked', 0)}` pages, `{ht.get('time_tags_total', 0)}` `<time>` tags (`{ht.get('missing_datetime_attr', 0)}` missing `datetime`, `{ht.get('invalid_time_tags', 0)}` invalid, `{ht.get('naive_time_tags', 0)}` naive), `{ht.get('jsonld_dates_total', 0)}` JSON-LD dates (`{ht.get('jsonld_parse_errors', 0)}` parse errors).")
    lines.append(f"- **Layer 7 (Story Timelines):** `{tl.get('stories_checked', 0)}` stories checked (`{tl.get('capped_at_50_reports', 0)}` capped at 50), `{tl.get('bilingual_latest_mismatches', 0)}` EN/ZH `latestAt` mismatches, `{tl.get('timeline_order_inversions', 0)}` ordering inversions, `{tl.get('report_negative_lags', 0)}` negative lags.")
    lines.append("")

    # Findings table
    lines.append("## Findings")
    lines.append("")
    if not report["findings"]:
        lines.append("No findings recorded.")
    else:
        lines.append("| Severity | Layer | Code | Target | Message |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in report["findings"]:
            msg = f["message"].replace("|", "\\|")
            lines.append(f"| `{f['severity']}` | `{f['layer']}` | `{f['code']}` | `{f['target']}` | {msg} |")
    lines.append("")
    return "\n".join(lines)


def write_atomic(path: str, content: str) -> None:
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-temporal-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        os.replace(tmp, path)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


# ---------------------------------------------------------------------------
# Offline Unit Tests (--self-test)
# ---------------------------------------------------------------------------

class TemporalAuditSelfTest(unittest.TestCase):
    def test_parse_rfc3339_valid_variants(self) -> None:
        dt1, err1, m1 = parse_rfc3339("2026-12-28T02:12:12.191Z")
        self.assertIsNone(err1)
        self.assertEqual(dt1, dt.datetime(2026, 12, 28, 2, 12, 12, 191000, tzinfo=dt.timezone.utc))
        self.assertEqual(m1["tz_label"], "Z")
        self.assertEqual(m1["frac_digits"], 3)

        dt2, err2, m2 = parse_rfc3339("2026-12-28T10:12:12+08:00")
        self.assertIsNone(err2)
        self.assertEqual(dt2, dt.datetime(2026, 12, 28, 2, 12, 12, tzinfo=dt.timezone.utc))
        self.assertEqual(m2["offset_sec"], 8 * 3600)

    def test_parse_rfc3339_rejects_bad_inputs(self) -> None:
        for raw, expected_prefix in [
            ("2026-12-28T10:00:00", "missing_timezone"),
            ("2026-12-28 10:00:00Z", "space_separator"),
            ("2026-12-28", "date_only"),
            ("2025-02-29T00:00:00Z", "invalid_calendar_date"),
            ("2026-12-28T00:00:00+25:00", "invalid_tz_offset"),
            ("2026-12-28T23:59:60Z", "leap_second_unsupported"),
        ]:
            parsed, err, _ = parse_rfc3339(raw)
            self.assertIsNone(parsed, raw)
            self.assertTrue((err or "").startswith(expected_prefix), f"{raw} -> {err}")

    def test_parse_rfc2822_weekday_check(self) -> None:
        # 2026-12-28 is a Monday
        d_ok, issues_ok, meta_ok = parse_rfc2822_strict("Mon, 28 Dec 2026 02:00:00 GMT")
        self.assertIsNotNone(d_ok)
        self.assertEqual(issues_ok, [])
        self.assertTrue(meta_ok["weekday_ok"])

        d_bad, issues_bad, meta_bad = parse_rfc2822_strict("Tue, 28 Dec 2026 02:00:00 +0000")
        self.assertIsNotNone(d_bad)
        self.assertTrue(any("weekday_mismatch:declared=Tue,actual=Mon" in x for x in issues_bad))
        self.assertFalse(meta_bad["weekday_ok"])

    def test_parse_rfc2822_missing_seconds_and_tz(self) -> None:
        _, issues, _ = parse_rfc2822_strict("Mon, 28 Dec 2026 02:00 GMT")
        self.assertIn("missing_seconds", issues)
        parsed, issues2, _ = parse_rfc2822_strict("Mon, 28 Dec 2026 02:00:00")
        self.assertIsNone(parsed)
        self.assertIn("missing_timezone", issues2)

    def test_safe_parse_xml_blocks_entity_declaration(self) -> None:
        evil = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "bar">]><rss/>'
        root, err = safe_parse_xml(evil)
        self.assertIsNone(root)
        self.assertEqual(err, "xml_forbidden_doctype_or_entity")

    def test_summarize_latency_percentiles_and_buckets(self) -> None:
        summary = summarize_latency([-120.0, 60.0, 600.0, 2400.0, 7200.0, 90000.0])
        self.assertEqual(summary["count"], 6)
        self.assertEqual(summary["negative_count"], 1)
        self.assertEqual(summary["buckets"]["<0s"], 1)
        self.assertEqual(summary["buckets"]["0-5m"], 1)
        self.assertEqual(summary["buckets"]["5-30m"], 1)
        self.assertEqual(summary["buckets"]["30-60m"], 1)
        self.assertEqual(summary["buckets"]["1-6h"], 1)
        self.assertEqual(summary["buckets"][">24h"], 1)

    def test_html_temporal_parser_and_jsonld_extraction(self) -> None:
        sample = """<!DOCTYPE html><html lang="en-US"><head>
        <meta property="article:published_time" content="2026-12-27T10:00:00Z"/>
        <meta property="article:modified_time" content="2026-12-27T12:00:00Z"/>
        <script type="application/ld+json">{"@type":"NewsArticle","datePublished":"2026-12-27T10:00:00Z","dateModified":"2026-12-27T12:00:00Z"}</script>
        </head><body><time datetime="2026-12-27T10:00:00Z">Dec 27</time><time>No attr</time></body></html>"""
        p = HtmlTemporalParser()
        p.feed(sample)
        p.close()
        self.assertEqual(p.html_lang, "en-US")
        self.assertEqual(len(p.times), 2)
        self.assertEqual(p.times[0]["datetime"], "2026-12-27T10:00:00Z")
        self.assertEqual(p.times[1]["datetime"], "")
        jdates, jerrs = extract_jsonld_dates(p.jsonld_blocks)
        self.assertEqual(jerrs, [])
        self.assertEqual(len(jdates), 2)

    def test_walk_json_timestamps_handles_nulls(self) -> None:
        doc = {"items": [{"publishedAt": None, "discoveredAt": "2026-12-28T01:00:00Z"}]}
        entries, nulls = walk_json_timestamps(doc)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0][1], "discoveredAt")
        self.assertEqual(len(nulls), 1)
        self.assertEqual(nulls[0][1], "publishedAt")

    def test_parse_iso_week_and_year_month(self) -> None:
        yw = parse_iso_week("2026-W52")
        self.assertIsNotNone(yw)
        self.assertEqual(yw[2], dt.date(2026, 12, 21))
        self.assertEqual(yw[3], dt.date(2026, 12, 27))
        self.assertIsNone(parse_iso_week("2026-W99"))

        ym = parse_year_month("2026-11")
        self.assertIsNotNone(ym)
        self.assertEqual(ym[2], dt.date(2026, 11, 1))
        self.assertEqual(ym[3], dt.date(2026, 11, 30))

    def test_full_mocked_audit_detects_real_defects(self) -> None:
        now = dt.datetime(2026, 12, 28, 3, 0, 0, tzinfo=dt.timezone.utc)
        now_ts = now.timestamp()
        http_date = email.utils.format_datetime(now, usegmt=True)

        fixtures: Dict[str, Tuple[int, Dict[str, str], bytes]] = {
            "/api/v1/items?limit=50&lang=en": (
                200, {"Content-Type": "application/json", "Date": http_date},
                json.dumps({"items": [
                    {"id": "i1", "publishedAt": "2026-12-28T04:00:00Z", "discoveredAt": "2026-12-28T02:00:00Z", "attribution": {"url": "https://ex/i1"}},
                ]}).encode(),
            ),
            "/api/v1/items?limit=50&lang=zh": (
                200, {"Content-Type": "application/json", "Date": http_date},
                json.dumps({"items": []}).encode(),
            ),
            "/api/v1/hot-topics?lang=en": (
                200, {"Content-Type": "application/json", "Date": http_date},
                json.dumps({"items": [{"publicId": "s1", "latestAt": "2026-12-28T02:00:00Z"}]}).encode(),
            ),
            "/api/v1/hot-topics?lang=zh": (200, {"Content-Type": "application/json", "Date": http_date}, b'{"items":[]}'),
            "/api/v1/selected/snapshot?limit=50": (
                200, {"Content-Type": "application/json", "Date": http_date},
                json.dumps({"asOf": "2026-12-28T03:00:00Z", "items": []}).encode(),
            ),
            "/api/v1/dailies?limit=14&lang=en": (200, {"Date": http_date}, b'{"items":[{"date":"2026-12-28"},{"date":"2026-12-26"}]}'),
            "/api/v1/dailies?limit=14&lang=zh": (200, {"Date": http_date}, b'{"items":[{"date":"2026-12-28"},{"date":"2026-12-26"}]}'),
            "/api/v1/dailies/latest?lang=en": (
                200, {"Date": http_date},
                json.dumps({"report": {
                    "date": "2026-12-28",
                    "windowStart": "2026-12-27T00:00:00.000Z",
                    "windowEnd": "2026-12-28T00:00:00.000Z",
                    "generatedAt": "2026-12-28T00:00:40.000Z",
                    "flashes": [], "sections": [],
                }}).encode(),
            ),
            "/api/v1/dailies/latest?lang=zh": (
                200, {"Date": http_date},
                json.dumps({"report": {
                    "date": "2026-12-28",
                    "windowStart": "2026-12-27T00:00:00.000Z",
                    "windowEnd": "2026-12-28T00:00:00.000Z",
                    "generatedAt": "2026-12-28T00:00:40.000Z",
                }}).encode(),
            ),
            "/api/v1/weeklies?limit=8&lang=en": (200, {"Date": http_date}, b'{"items":[{"week":"2026-W52"}]}'),
            "/api/v1/weeklies/latest?lang=en": (
                200, {"Date": http_date},
                json.dumps({"report": {
                    "week": "2026-W52", "periodStart": "2026-12-21", "periodEnd": "2026-12-27",
                    "windowStart": "2026-12-20T00:00:00.000Z", "windowEnd": "2026-12-27T00:00:00.000Z",
                    "generatedAt": "2026-12-28T02:00:10.000Z", "sections": [],
                }}).encode(),
            ),
            "/api/v1/weeklies/latest?lang=zh": (
                200, {"Date": http_date},
                json.dumps({"report": {
                    "week": "2026-W52", "periodStart": "2026-12-21", "periodEnd": "2026-12-27",
                    "windowStart": "2026-12-20T00:00:00.000Z", "windowEnd": "2026-12-27T00:00:00.000Z",
                    "generatedAt": "2026-12-28T02:00:10.000Z", "sections": [],
                }}).encode(),
            ),
            "/api/v1/monthlies?limit=6&lang=en": (200, {"Date": http_date}, b'{"items":[{"month":"2026-11"}]}'),
            "/api/v1/monthlies/latest?lang=en": (
                200, {"Date": http_date},
                json.dumps({"report": {
                    "month": "2026-11", "periodStart": "2026-11-01", "periodEnd": "2026-11-30",
                    "windowStart": "2026-10-31T00:00:00.000Z", "windowEnd": "2026-11-30T00:00:00.000Z",
                    "generatedAt": "2026-12-01T02:30:00.000Z", "sections": [],
                }}).encode(),
            ),
            "/api/v1/monthlies/latest?lang=zh": (
                200, {"Date": http_date},
                json.dumps({"report": {
                    "month": "2026-11", "periodStart": "2026-11-01", "periodEnd": "2026-11-30",
                    "windowStart": "2026-10-31T00:00:00.000Z", "windowEnd": "2026-11-30T00:00:00.000Z",
                    "generatedAt": "2026-12-01T02:30:00.000Z", "sections": [],
                }}).encode(),
            ),
            "/api/v1/stories/s1?lang=en": (
                200, {"Date": http_date},
                json.dumps({"story": {"latestAt": "2026-12-28T02:00:00Z", "reportCount": 1}, "reports": [{"publishedAt": "2026-12-28T02:00:00Z", "discoveredAt": "2026-12-28T02:05:00Z"}]}).encode(),
            ),
            "/api/v1/stories/s1?lang=zh": (
                200, {"Date": http_date},
                json.dumps({"story": {"latestAt": "2026-12-28T02:00:00Z", "reportCount": 1}, "reports": [{"publishedAt": "2026-12-28T02:00:00Z", "discoveredAt": "2026-12-28T02:05:00Z"}]}).encode(),
            ),
            "/en/feed.xml": (
                200, {"Content-Type": "application/rss+xml; charset=utf-8", "Date": http_date},
                b'<?xml version="1.0"?><rss version="2.0"><channel><lastBuildDate>Mon, 28 Dec 2026 01:00:00 GMT</lastBuildDate><item><link>https://ex/i1</link><pubDate>Tue, 28 Dec 2026 02:00:00 GMT</pubDate></item></channel></rss>',
            ),
            "/feed.xml": (
                200, {"Content-Type": "application/rss+xml; charset=utf-8", "Date": http_date},
                b'<?xml version="1.0"?><rss version="2.0"><channel><lastBuildDate>Mon, 28 Dec 2026 02:00:00 GMT</lastBuildDate></channel></rss>',
            ),
            "/en/atom.xml": (
                200, {"Content-Type": "application/rss+xml; charset=utf-8", "Date": http_date},
                b'<?xml version="1.0"?><rss version="2.0"><channel/></rss>',
            ),
            "/atom.xml": (
                200, {"Content-Type": "application/rss+xml; charset=utf-8", "Date": http_date},
                b'<?xml version="1.0"?><rss version="2.0"><channel/></rss>',
            ),
            "/sitemap.xml": (
                200, {"Content-Type": "application/xml", "Date": http_date},
                b'<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>https://ex/sitemap-stories.xml</loc><lastmod>2026-12-27T00:00:00Z</lastmod></sitemap></sitemapindex>',
            ),
            "/sitemap-stories.xml": (
                200, {"Content-Type": "application/xml", "Date": http_date},
                b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://ex/en/story/s1</loc><lastmod>2026-12-27T00:00:00Z</lastmod></url></urlset>',
            ),
            "/en/story/s1": (
                200, {"Content-Type": "text/html", "Date": http_date},
                b'<html lang="en"><head><script type="application/ld+json">{"@type":"NewsArticle","datePublished":"2026-12-28T02:00:00Z","dateModified":"2026-12-27T00:00:00Z"}</script></head><body><time datetime="2026-12-28T02:00:00Z">x</time></body></html>',
            ),
            "/story/s1": (
                200, {"Content-Type": "text/html", "Date": http_date},
                b'<html lang="zh"><head><meta property="article:published_time" content="2026-12-28T02:00:00Z"/></head><body></body></html>',
            ),
        }

        def fake_fetch(path: str, accept: Optional[str] = None) -> Response:
            st, hdrs, body = fixtures.get(path, (200, {"Date": http_date}, b"<html></html>"))
            return Response("https://ex" + path, st, hdrs, body, len(body), now_ts, now_ts)

        auditor = TemporalAuditor(base_url="https://ex", fetcher=fake_fetch, sample_stories=1)
        rep = auditor.run()
        codes = {f["code"] for f in rep["findings"]}
        self.assertIn("future_timestamp", codes)
        self.assertIn("negative_ingestion_lag", codes)
        self.assertIn("daily_archive_gaps", codes)
        self.assertIn("rss_weekday_mismatch", codes)
        self.assertIn("rss_lastbuilddate_behind_items", codes)
        self.assertIn("atom_url_serves_rss2", codes)
        self.assertIn("sitemap_lastmod_older_than_api", codes)
        self.assertIn("jsonld_modified_before_published", codes)
        # Documented UTC-day convention on daily should NOT emit WARN
        self.assertNotIn("daily_window_label_unexpected", codes)

    def test_document_no_false_positive_for_shanghai_daily_convention(self) -> None:
        now = dt.datetime(2026, 12, 28, 3, 0, 0, tzinfo=dt.timezone.utc)
        aud = TemporalAuditor(base_url="https://ex")
        resp = Response("https://ex/api/v1/dailies/latest", 200, {"Date": email.utils.format_datetime(now, usegmt=True)}, b"{}", 2, now.timestamp(), now.timestamp())
        res = aud._check_period_report(
            "daily",
            {
                "date": "2026-12-28",
                "windowStart": "2026-12-27T00:00:00.000Z",
                "windowEnd": "2026-12-28T00:00:00.000Z",
                "generatedAt": "2026-12-28T00:00:40.002Z",
                "flashes": [], "sections": [],
            },
            {
                "date": "2026-12-28",
                "windowStart": "2026-12-27T00:00:00.000Z",
                "windowEnd": "2026-12-28T00:00:00.000Z",
                "generatedAt": "2026-12-28T00:00:40.002Z",
            },
            "2026-12-28",
            resp,
        )
        self.assertTrue(res["label_vs_window"]["matches_utc_morning_edition_convention"])
        self.assertEqual(len([f for f in aud.findings if f.severity in ("WARN", "ERROR")]), 0)

    def test_sitemap_concentration_warning(self) -> None:
        now = dt.datetime(2026, 12, 28, 3, 0, 0, tzinfo=dt.timezone.utc)
        hd = email.utils.format_datetime(now, usegmt=True)
        urls = "".join(f"<url><loc>https://ex/p/{i}</loc><lastmod>2026-12-27T00:00:00Z</lastmod></url>" for i in range(12))
        sm_xml = f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>'.encode()
        idx_xml = b'<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>https://ex/s1.xml</loc></sitemap></sitemapindex>'
        def fake_fetch(path: str, accept: Optional[str] = None) -> Response:
            body = idx_xml if path == "/sitemap.xml" else sm_xml
            return Response("https://ex" + path, 200, {"Date": hd}, body, len(body), now.timestamp(), now.timestamp())
        aud = TemporalAuditor(base_url="https://ex", fetcher=fake_fetch)
        aud._audit_sitemaps({})
        self.assertTrue(any(f.code == "sitemap_lastmod_spam_concentration" for f in aud.findings))


    def test_detects_edge_synthesized_last_modified(self) -> None:
        now = dt.datetime(2026, 12, 28, 3, 0, 20, tzinfo=dt.timezone.utc)
        fill = now - dt.timedelta(seconds=20)
        aud = TemporalAuditor(base_url="https://ex")
        r = Response(
            "https://ex/en/story/s1", 200,
            {
                "Date": email.utils.format_datetime(now, usegmt=True),
                "Last-Modified": email.utils.format_datetime(fill, usegmt=True),
                "Age": "20",
                "cf-cache-status": "HIT",
            },
            b"<html></html>", 13, now.timestamp(), now.timestamp(),
        )
        res = aud._audit_http_headers([r])
        self.assertEqual(res["edge_synthesized_last_modified"], 1)
        self.assertTrue(any(f.code == "edge_synthesized_last_modified" for f in aud.findings))


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Zero-dependency temporal, timezone, freshness & lastmod auditor.")
    ap.add_argument("--base-url", default=DEFAULT_BASE_URL)
    ap.add_argument("--sample-stories", type=int, default=6)
    ap.add_argument("--items-limit", type=int, default=50)
    ap.add_argument("--delay", type=float, default=DEFAULT_DELAY)
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    ap.add_argument("--skew-warn-sec", type=float, default=60.0)
    ap.add_argument("--skew-error-sec", type=float, default=300.0)
    ap.add_argument("--stale-hours", type=float, default=12.0)
    ap.add_argument("--json", dest="json_out", default=None, help="Output JSON report path (or '-' for stdout)")
    ap.add_argument("--md", dest="md_out", default=None, help="Output Markdown summary path")
    ap.add_argument("--fail-on", choices=("error", "warn", "none"), default="error")
    ap.add_argument("--self-test", action="store_true", help="Run offline unit tests and exit")
    args = ap.parse_args(argv)

    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(TemporalAuditSelfTest)
        runner = unittest.TextTestRunner(verbosity=2)
        res = runner.run(suite)
        return 0 if res.wasSuccessful() else 1

    auditor = TemporalAuditor(
        base_url=args.base_url,
        sample_stories=args.sample_stories,
        items_limit=args.items_limit,
        delay=args.delay,
        timeout=args.timeout,
        skew_warn_sec=args.skew_warn_sec,
        skew_error_sec=args.skew_error_sec,
        stale_hours=args.stale_hours,
    )
    report = auditor.run()
    md = render_markdown(report)

    if args.json_out == "-":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif args.json_out:
        write_atomic(args.json_out, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    if args.md_out:
        write_atomic(args.md_out, md)
    if args.json_out != "-":
        print(md)

    err_n = report["counts"]["ERROR"]
    warn_n = report["counts"]["WARN"]
    if args.fail_on == "error" and err_n > 0:
        return 2
    if args.fail_on == "warn" and (err_n > 0 or warn_n > 0):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

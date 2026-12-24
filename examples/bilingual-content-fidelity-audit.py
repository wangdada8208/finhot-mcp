#!/usr/bin/env python3
"""Audit bilingual content fidelity, financial-entity parity & translation drift.

Zero dependencies (Python 3.8+ standard library only). This read-only auditor
compares paired English and Chinese editions across REST API v1, Agent
Markdown, and rendered HTML <main> prose — targeting semantic and editorial
defects that head-tag, link-graph, and schema validators miss:

  1. Cross-Locale Coverage & Story Lifecycle Alignment:
     Compares EN vs ZH editions across /api/v1/hot-topics (rank gaps & missing
     rank #1), /api/v1/items, /api/v1/dailies (archive & latest-date parity),
     and sampled /api/v1/stories/{id} (detecting 404 asymmetric editions,
     status divergence such as active vs settled, reportCount gaps, and
     latestAt staleness drift).
  2. Financial Numeric, Magnitude, Currency & Entity Parity:
     Normalizes percentages, basis points, currencies with East-Asian vs
     Western magnitude scaling (e.g. $1.2B <-> 12亿美元, 1.5万亿元 <-> 1.5T),
     plain scaled numbers, years, ISO/calendar dates, quarters, and major
     central-bank/index aliases. Flags dropped figures and 10x/0.1x scale-shift
     errors between paired EN and ZH summaries or lead paragraphs.
  3. Bilingual Script, Punctuation & Leakage Hygiene:
     Scans English API text fields (excluding originalTitle), Agent Markdown,
     and HTML <main> prose (skipping explicit lang="zh*" elements) for residual
     Han characters and unambiguous CJK full-width punctuation, and flags
     untranslated all-ASCII headlines/summaries in Chinese editions.
  4. Text Quality, Boilerplate, Artifacts & Truncation:
     Detects replacement characters (U+FFFD), control chars, double-escaped
     HTML entities, raw HTML tags inside JSON text, leaked Markdown in HTML
     prose, template/serialization leaks, translation placeholders, scraper
     attribution prefixes (plus source-name mismatches), trailing truncation
     ellipses, repeated sentences, and double whitespace.
  5. Length / Information-Density Ratio & Translation-Direction Outliers:
     Computes EN-words / ZH-Han-char ratios across paired summaries and daily
     leads, tags likely translation direction (en_to_zh vs zh_to_en) via
     originalTitle script, flags asymmetric empty summaries, and reports
     corpus median/IQR plus extreme compression or bloat outliers.
  6. Cross-Surface Parity (EN/ZH API <-> Agent Markdown <-> HTML <main>):
     Verifies matching publishedAt/generatedAt/window timestamps and exact
     links.original URLs across EN/ZH pairs, checks REST API vs Agent Markdown
     headline/count parity for hot topics, latest daily, and sampled stories,
     and verifies rendered HTML <main> contains the live API headline.

Supports --offline-dir (fixtures.json) for deterministic CI testing, --json,
--markdown-out, --out (atomic writes), --strict (non-zero on warnings too),
and --no-fail. Read-only GET only; HTTPS enforced by default (--allow-http
overrides). Never prints credentials.
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import datetime as dt
import html as html_lib
import html.parser
import json
import math
import os
import re
import ssl
import statistics
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

DEFAULT_BASE = "https://finhot.wangdada8208.xyz"
DEFAULT_TIMEOUT = 20.0
MAX_TIMEOUT = 60.0
MAX_BODY_BYTES = 2 * 1024 * 1024
USER_AGENT = (
    "finhot-bilingual-content-fidelity-audit/1.0 "
    "(+https://github.com/wangdada8208/finhot-mcp)"
)

SEVERITY_ERROR = "ERROR"
SEVERITY_WARN = "WARN"
SEVERITY_INFO = "INFO"

HAN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
CJK_PUNCT_RE = re.compile(r"[，。；：！？（）【】《》、]")
ASCII_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9'’-]*")
CTRL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
DOUBLE_ENTITY_RE = re.compile(
    r"&(?:amp;(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);|"
    r"lt;/?(?:p|br|div|span|a|b|strong|em|h[1-6]|ul|ol|li|script|style)\b)",
    re.IGNORECASE,
)
RAW_HTML_TAG_RE = re.compile(
    r"</?(?:p|br|div|span|a|strong|em|b|i|ul|ol|li|table|tr|td|script|style|img|iframe)\b[^>]*>",
    re.IGNORECASE,
)
LEAKED_MD_RE = re.compile(r"(?:\*\*[^*\n]{2,80}\*\*|\[[^\]\n]{2,80}\]\(https?://[^\s)]+\))")
TEMPLATE_LEAK_RE = re.compile(
    r"(\[object Object\]|\{\{[^}]{1,60}\}\}|\[translation pending\]|"
    r"\b(?:TODO|TBD)\b|翻译中|待翻译)",
    re.IGNORECASE,
)
ZH_BOILERPLATE_RE = re.compile(
    r"^\s*(?:文章来源|来源|转自|原标题|综合整理|摘编自)\s*[:：]\s*([^\s，。；|]{1,20})"
)
EN_BOILERPLATE_RE = re.compile(
    r"^\s*(?:source|via|originally published at|original title)\s*:\s*([^\n,;]{1,30})",
    re.IGNORECASE,
)
TRUNCATION_RE = re.compile(r"(?:\.{3}|…)\s*$")
MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")

# Numeric / financial entity extraction patterns
PCT_EN_RE = re.compile(r"(?<![A-Za-z0-9])(\d+(?:\.\d+)?)\s*(?:%|percent\b|pct\b)", re.IGNORECASE)
PCT_ZH_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(?:%|个百分点|百分点)")
BPS_EN_RE = re.compile(r"(?<![A-Za-z0-9])(\d+(?:\.\d+)?)\s*(?:bps?|basis\s+points?)\b", re.IGNORECASE)
BPS_ZH_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(?:个基点|基点)")

CURRENCY_EN_PREFIX_RE = re.compile(
    r"(US\$|\$|€|£|¥|USD|EUR|GBP|CNY|RMB|HKD|JPY)\s*"
    r"(\d{1,3}(?:,\d{3})+|\d+(?:\.\d+)?)\s*"
    r"(trillion|billion|million|thousand|tn|bn|mn|t|b|m|k)?\b",
    re.IGNORECASE,
)
CURRENCY_EN_SUFFIX_RE = re.compile(
    r"\b(\d{1,3}(?:,\d{3})+|\d+(?:\.\d+)?)\s*"
    r"(trillion|billion|million|thousand|tn|bn|mn)\s*"
    r"(dollars?|usd|yuan|renminbi|rmb|cny|euros?|eur|pounds?|gbp|yen|jpy)\b",
    re.IGNORECASE,
)
CURRENCY_ZH_RE = re.compile(
    r"(\d+(?:\.\d+)?)\s*(万亿|亿|千万|百万|万)?\s*(美元|美金|人民币|元|欧元|英镑|日元|港元)"
)
SCALED_NUM_EN_RE = re.compile(
    r"(?<![A-Za-z0-9$€£¥.])(\d+(?:\.\d+)?)\s*(trillion|billion|million|tn|bn|mn)\b",
    re.IGNORECASE,
)
SCALED_NUM_ZH_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(万亿|亿|千万|百万)(?!(?:美元|美金|人民币|元|欧元|英镑|日元|港元))")

ISO_DATE_RE = re.compile(r"\b(20\d{2})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\b")
ZH_DATE_RE = re.compile(r"(20\d{2})\s*年\s*(\d{1,2})\s*月\s*(\d{1,2})\s*日")
EN_MONTH_MAP = {
    "jan": 1, "january": 1, "feb": 2, "february": 2, "mar": 3, "march": 3,
    "apr": 4, "april": 4, "may": 5, "jun": 6, "june": 6,
    "jul": 7, "july": 7, "aug": 8, "august": 8, "sep": 9, "sept": 9,
    "september": 9, "oct": 10, "october": 10, "nov": 11, "november": 11,
    "dec": 12, "december": 12,
}
EN_DATE_RE = re.compile(
    r"\b(" + "|".join(sorted(EN_MONTH_MAP.keys(), key=len, reverse=True)) +
    r")\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(20\d{2})\b",
    re.IGNORECASE,
)
YEAR_RE = re.compile(r"(?<!\d)(20[1-3]\d)(?!\d)")
QUARTER_EN_RE = re.compile(r"\bQ([1-4])\s*(?:20)?(\d{2})\b|\b(20\d{2})\s*Q([1-4])\b", re.IGNORECASE)
QUARTER_ZH_RE = re.compile(r"(20\d{2})\s*年?\s*(?:Q([1-4])|第([一二三四1-4])季度)")

EN_SCALE = {
    "": 1.0,
    "k": 1e3, "thousand": 1e3,
    "m": 1e6, "mn": 1e6, "million": 1e6,
    "b": 1e9, "bn": 1e9, "billion": 1e9,
    "t": 1e12, "tn": 1e12, "trillion": 1e12,
}
ZH_SCALE = {
    "": 1.0,
    "万": 1e4,
    "百万": 1e6,
    "千万": 1e7,
    "亿": 1e8,
    "万亿": 1e12,
}
CURRENCY_NORM = {
    "$": "USD", "us$": "USD", "usd": "USD", "dollar": "USD", "dollars": "USD",
    "美元": "USD", "美金": "USD",
    "€": "EUR", "eur": "EUR", "euro": "EUR", "euros": "EUR", "欧元": "EUR",
    "£": "GBP", "gbp": "GBP", "pound": "GBP", "pounds": "GBP", "英镑": "GBP",
    "cny": "CNY", "rmb": "CNY", "yuan": "CNY", "renminbi": "CNY",
    "人民币": "CNY", "元": "CNY", "¥": "CNY_OR_JPY",
    "jpy": "JPY", "yen": "JPY", "日元": "JPY",
    "hkd": "HKD", "港元": "HKD",
}
ZH_QUARTER_MAP = {"一": "1", "二": "2", "三": "3", "四": "4", "1": "1", "2": "2", "3": "3", "4": "4"}

# Major financial institutions / indices / megacap entities (canonical_key -> (en_pats, zh_pats))
ENTITY_ALIASES: List[Tuple[str, Sequence[str], Sequence[str]]] = [
    ("FED", [r"\bfederal reserve\b", r"\bfed\b"], ["美联储"]),
    ("PBOC", [r"\bpboc\b", r"\bpeople'?s bank of china\b"], ["中国人民银行", "中国央行", "央行"]),
    ("CSRC", [r"\bcsrc\b", r"\bchina securities regulatory commission\b"], ["证监会"]),
    ("ECB", [r"\becb\b", r"\beuropean central bank\b"], ["欧洲央行", "欧央行"]),
    ("BOJ", [r"\bboj\b", r"\bbank of japan\b"], ["日本央行", "日央行"]),
    ("BOE", [r"\bboe\b", r"\bbank of england\b"], ["英国央行", "英央行"]),
    ("SEC", [r"\bsec\b"], ["美国证监会", "美国证券交易委员会"]),
    ("OPEC", [r"\bopec\+?\b"], ["欧佩克"]),
    ("IMF", [r"\bimf\b"], ["国际货币基金组织"]),
    ("NVIDIA", [r"\bnvidia\b", r"\bnvda\b"], ["英伟达"]),
    ("APPLE", [r"\bapple\b", r"\baapl\b"], ["苹果"]),
    ("MICROSOFT", [r"\bmicrosoft\b", r"\bmsft\b"], ["微软"]),
    ("TESLA", [r"\btesla\b", r"\btsla\b"], ["特斯拉"]),
    ("SP500", [r"\bs&p\s*500\b"], ["标普500", "标普"]),
    ("CSI300", [r"\bcsi\s*300\b"], ["沪深300"]),
    ("NASDAQ", [r"\bnasdaq\b"], ["纳斯达克", "纳指"]),
    ("SPACEX", [r"\bspacex\b"], ["spacex"]),
    ("MORNINGSTAR", [r"\bmorningstar\b"], ["晨星"]),
    ("GOLDMAN", [r"\bgoldman\s+sachs\b", r"\bgoldman\b"], ["高盛"]),
    ("JPMORGAN", [r"\bj\.?p\.?\s*morgan\b", r"\bjpmorgan\b"], ["摩根大通"]),
    ("JANUS_HENDERSON", [r"\bjanus\s+henderson\b"], ["骏利亨德森", "janus henderson"]),
]

# Source name alias normalization for boilerplate mismatch detection
SOURCE_ALIAS_GROUPS = [
    ("wallstreetcn", "华尔街见闻", "wscn"),
    ("sina", "新浪财经", "新浪"),
    ("fx678", "汇通财经", "汇通"),
    ("eastmoney", "东方财富", "东财"),
    ("cls", "财联社"),
    ("csrc", "证监会", "中国证监会"),
    ("reuters", "路透社", "路透"),
    ("bloomberg", "彭博社", "彭博"),
    ("oilprice", "oilprice 能源"),
]


@dataclasses.dataclass
class Finding:
    severity: str
    layer: str
    code: str
    target: str
    message: str
    detail: Dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class FetchResult:
    url: str
    status: Optional[int]
    headers: Dict[str, str]
    body: str
    elapsed_ms: int
    error: Optional[str] = None


class HttpClient:
    """Bounded, read-only HTTP GET client with optional offline fixture support."""

    def __init__(
        self,
        base_url: str,
        timeout: float = DEFAULT_TIMEOUT,
        allow_http: bool = False,
        offline_dir: Optional[str] = None,
    ) -> None:
        self.base_url = validate_base_url(base_url, allow_http=allow_http)
        self.timeout = max(1.0, min(float(timeout), MAX_TIMEOUT))
        self.offline_dir = offline_dir
        self.fixtures: Dict[str, Any] = {}
        self.requests_made = 0
        self.bytes_received = 0
        self._cache: Dict[str, FetchResult] = {}
        self._ssl_ctx = ssl.create_default_context()
        if offline_dir:
            fixtures_path = os.path.join(offline_dir, "fixtures.json")
            with open(fixtures_path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
            if not isinstance(raw, dict):
                raise ValueError("fixtures.json must be a JSON object")
            self.fixtures = raw

    def get(self, path_or_url: str, accept: str = "*/*") -> FetchResult:
        if path_or_url.startswith("http://") or path_or_url.startswith("https://"):
            url = path_or_url
            parsed = urllib.parse.urlparse(url)
            rel = parsed.path + (("?" + parsed.query) if parsed.query else "")
        else:
            rel = path_or_url if path_or_url.startswith("/") else "/" + path_or_url
            url = self.base_url + rel

        cache_key = f"{url}|{accept}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        if self.offline_dir is not None:
            res = self._get_offline(url, rel)
            self._cache[cache_key] = res
            return res

        t0 = time.monotonic()
        self.requests_made += 1
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "User-Agent": USER_AGENT,
                "Accept": accept,
                "Accept-Encoding": "identity",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self._ssl_ctx) as resp:
                data = resp.read(MAX_BODY_BYTES + 1)
                truncated = len(data) > MAX_BODY_BYTES
                if truncated:
                    data = data[:MAX_BODY_BYTES]
                self.bytes_received += len(data)
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                body = data.decode("utf-8", errors="replace")
                res = FetchResult(
                    url=url,
                    status=resp.status,
                    headers=hdrs,
                    body=body,
                    elapsed_ms=int((time.monotonic() - t0) * 1000),
                    error="body_truncated" if truncated else None,
                )
        except urllib.error.HTTPError as exc:
            raw = b""
            try:
                raw = exc.read(MAX_BODY_BYTES)
            except Exception:
                pass
            self.bytes_received += len(raw)
            hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            res = FetchResult(
                url=url,
                status=exc.code,
                headers=hdrs,
                body=raw.decode("utf-8", errors="replace"),
                elapsed_ms=int((time.monotonic() - t0) * 1000),
                error=f"http_{exc.code}",
            )
        except Exception as exc:
            res = FetchResult(
                url=url,
                status=None,
                headers={},
                body="",
                elapsed_ms=int((time.monotonic() - t0) * 1000),
                error=f"{type(exc).__name__}: {exc}",
            )
        self._cache[cache_key] = res
        return res

    def _get_offline(self, url: str, rel: str) -> FetchResult:
        entry = self.fixtures.get(rel)
        if entry is None:
            entry = self.fixtures.get(url)
        if entry is None:
            return FetchResult(url=url, status=404, headers={}, body="", elapsed_ms=0, error="http_404")
        if isinstance(entry, str):
            body = entry
            status = 200
            hdrs = {"content-type": "text/plain; charset=utf-8"}
        elif isinstance(entry, dict):
            status = int(entry.get("status", 200))
            hdrs = {str(k).lower(): str(v) for k, v in (entry.get("headers") or {}).items()}
            raw_body = entry.get("body", "")
            if isinstance(raw_body, (dict, list)):
                body = json.dumps(raw_body, ensure_ascii=False)
                hdrs.setdefault("content-type", "application/json; charset=utf-8")
            else:
                body = str(raw_body)
        else:
            raise ValueError(f"Invalid fixture entry for {rel}")
        self.requests_made += 1
        self.bytes_received += len(body.encode("utf-8"))
        return FetchResult(url=url, status=status, headers=hdrs, body=body, elapsed_ms=0)


class MainProseExtractor(html.parser.HTMLParser):
    """Extract visible prose from <main>, skipping explicit foreign-lang subtrees."""

    SKIP_TAGS = {"script", "style", "noscript", "svg", "template"}

    def __init__(self, page_lang: str) -> None:
        super().__init__(convert_charrefs=True)
        self.page_lang = page_lang.lower()
        self._stack: List[Tuple[str, bool, bool]] = []  # (tag, in_skip, in_foreign_lang)
        self._main_depth = 0
        self.has_main = False
        self.chunks: List[str] = []
        self.all_chunks: List[str] = []
        self.html_lang: Optional[str] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t == "html" and not self.html_lang:
            self.html_lang = attr_map.get("lang", "").strip()
        if t == "main":
            self._main_depth += 1
            self.has_main = True

        parent_skip = self._stack[-1][1] if self._stack else False
        parent_foreign = self._stack[-1][2] if self._stack else False
        in_skip = parent_skip or (t in self.SKIP_TAGS)
        lang_attr = attr_map.get("lang", "").strip().lower()
        in_foreign = parent_foreign
        if lang_attr:
            if self.page_lang.startswith("en") and lang_attr.startswith("zh"):
                in_foreign = True
            elif self.page_lang.startswith("zh") and lang_attr.startswith("en"):
                in_foreign = True
        self._stack.append((t, in_skip, in_foreign))

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "main" and self._main_depth > 0:
            self._main_depth -= 1
        while self._stack:
            popped, _, _ = self._stack.pop()
            if popped == t:
                break

    def handle_data(self, data: str) -> None:
        if not data or not data.strip():
            return
        in_skip = self._stack[-1][1] if self._stack else False
        in_foreign = self._stack[-1][2] if self._stack else False
        if in_skip or in_foreign:
            return
        self.all_chunks.append(data)
        if self._main_depth > 0:
            self.chunks.append(data)

    def prose(self) -> str:
        target = self.chunks if self.has_main and self.chunks else self.all_chunks
        return re.sub(r"\s+", " ", " ".join(target)).strip()


def validate_base_url(base_url: str, allow_http: bool = False) -> str:
    cleaned = base_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("https", "http"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if parsed.scheme == "http" and not allow_http:
        raise ValueError("HTTPS is required by default (pass --allow-http to override)")
    if not parsed.netloc:
        raise ValueError(f"Missing host in base URL: {base_url!r}")
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")


def count_han(text: str) -> int:
    return len(HAN_RE.findall(text or ""))


def count_en_words(text: str) -> int:
    return len(ASCII_WORD_RE.findall(text or ""))


def han_sample(text: str, limit: int = 24) -> str:
    chars = HAN_RE.findall(text or "")
    return "".join(chars[:limit])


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


def safe_json(res: FetchResult) -> Optional[Dict[str, Any]]:
    if res.status != 200 or not res.body:
        return None
    try:
        data = json.loads(res.body)
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        return None


def norm_url(url: Optional[str]) -> str:
    if not url or not isinstance(url, str):
        return ""
    s = url.strip()
    parsed = urllib.parse.urlparse(s)
    if not parsed.scheme or not parsed.netloc:
        return s
    path = parsed.path.rstrip("/") or "/"
    return urllib.parse.urlunparse(
        (parsed.scheme.lower(), parsed.netloc.lower(), path, "", parsed.query, "")
    )


def canonical_source_group(name: str) -> Optional[str]:
    low = (name or "").strip().lower()
    if not low:
        return None
    for group in SOURCE_ALIAS_GROUPS:
        for alias in group:
            if alias in low:
                return group[0]
    return None


@dataclasses.dataclass
class ExtractedEntities:
    pct: Set[float] = dataclasses.field(default_factory=set)
    bps: Set[float] = dataclasses.field(default_factory=set)
    money: List[Tuple[str, float, str]] = dataclasses.field(default_factory=list)  # (ccy, val, raw)
    scaled_nums: List[Tuple[float, str]] = dataclasses.field(default_factory=list)
    dates: Set[str] = dataclasses.field(default_factory=set)
    quarters: Set[str] = dataclasses.field(default_factory=set)
    years: Set[str] = dataclasses.field(default_factory=set)
    orgs: Set[str] = dataclasses.field(default_factory=set)


def extract_entities(text: str, lang: str) -> ExtractedEntities:
    ent = ExtractedEntities()
    if not text:
        return ent

    if lang == "en":
        for m in PCT_EN_RE.finditer(text):
            ent.pct.add(round(float(m.group(1)), 4))
        for m in BPS_EN_RE.finditer(text):
            ent.bps.add(round(float(m.group(1)), 4))
        for m in CURRENCY_EN_PREFIX_RE.finditer(text):
            raw_ccy = m.group(1).lower()
            num = float(m.group(2).replace(",", ""))
            scale = EN_SCALE.get((m.group(3) or "").lower(), 1.0)
            ccy = CURRENCY_NORM.get(raw_ccy, raw_ccy.upper())
            if scale >= 1e3 or num >= 100 or raw_ccy in ("$", "us$", "€", "£", "¥"):
                ent.money.append((ccy, num * scale, m.group(0)))
        for m in CURRENCY_EN_SUFFIX_RE.finditer(text):
            num = float(m.group(1).replace(",", ""))
            scale = EN_SCALE.get(m.group(2).lower(), 1.0)
            ccy = CURRENCY_NORM.get(m.group(3).lower(), m.group(3).upper())
            ent.money.append((ccy, num * scale, m.group(0)))
        for m in SCALED_NUM_EN_RE.finditer(text):
            num = float(m.group(1))
            scale = EN_SCALE.get(m.group(2).lower(), 1.0)
            ent.scaled_nums.append((num * scale, m.group(0)))
        for m in EN_DATE_RE.finditer(text):
            mm = EN_MONTH_MAP[m.group(1).lower()]
            dd = int(m.group(2))
            yy = int(m.group(3))
            if 1 <= dd <= 31:
                ent.dates.add(f"{yy:04d}-{mm:02d}-{dd:02d}")
        for m in QUARTER_EN_RE.finditer(text):
            if m.group(1):
                ent.quarters.add(f"20{m.group(2)}-Q{m.group(1)}")
            else:
                ent.quarters.add(f"{m.group(3)}-Q{m.group(4)}")
    else:
        for m in PCT_ZH_RE.finditer(text):
            ent.pct.add(round(float(m.group(1)), 4))
        for m in BPS_ZH_RE.finditer(text):
            ent.bps.add(round(float(m.group(1)), 4))
        for m in CURRENCY_ZH_RE.finditer(text):
            num = float(m.group(1))
            scale = ZH_SCALE.get(m.group(2) or "", 1.0)
            ccy = CURRENCY_NORM.get(m.group(3), m.group(3))
            if scale >= 1e4 or num >= 100:
                ent.money.append((ccy, num * scale, m.group(0)))
        for m in SCALED_NUM_ZH_RE.finditer(text):
            num = float(m.group(1))
            scale = ZH_SCALE.get(m.group(2) or "", 1.0)
            ent.scaled_nums.append((num * scale, m.group(0)))
        for m in ZH_DATE_RE.finditer(text):
            yy, mm, dd = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if 1 <= mm <= 12 and 1 <= dd <= 31:
                ent.dates.add(f"{yy:04d}-{mm:02d}-{dd:02d}")
        for m in QUARTER_ZH_RE.finditer(text):
            q = m.group(2) or ZH_QUARTER_MAP.get(m.group(3) or "", "")
            if q:
                ent.quarters.add(f"{m.group(1)}-Q{q}")

    for m in ISO_DATE_RE.finditer(text):
        ent.dates.add(f"{m.group(1)}-{m.group(2)}-{m.group(3)}")
    for m in YEAR_RE.finditer(text):
        ent.years.add(m.group(1))

    low = text.lower()
    for canon, en_pats, zh_pats in ENTITY_ALIASES:
        if lang == "en":
            if any(re.search(p, low) for p in en_pats):
                ent.orgs.add(canon)
        else:
            if any(p in low for p in zh_pats):
                ent.orgs.add(canon)
    return ent


def _close_num(a: float, b: float, rel_tol: float = 0.025) -> bool:
    if a == b:
        return True
    denom = max(abs(a), abs(b), 1e-9)
    return abs(a - b) / denom <= rel_tol


def _is_power10_shift(a: float, b: float) -> Optional[str]:
    if a <= 0 or b <= 0:
        return None
    ratio = b / a
    for factor, label in ((10.0, "10x"), (0.1, "0.1x"), (100.0, "100x"), (0.01, "0.01x")):
        if abs(ratio - factor) / factor <= 0.02:
            return label
    return None


def _currency_compatible(c1: str, c2: str) -> bool:
    if c1 == c2:
        return True
    if c1 == "CNY_OR_JPY" and c2 in ("CNY", "JPY"):
        return True
    if c2 == "CNY_OR_JPY" and c1 in ("CNY", "JPY"):
        return True
    return False


def compare_entities(
    target: str,
    en_text: str,
    zh_text: str,
    direction: str,
    findings: List[Finding],
    stats: Dict[str, Any],
) -> None:
    en_e = extract_entities(en_text, "en")
    zh_e = extract_entities(zh_text, "zh")

    has_any = any(
        (
            en_e.pct, zh_e.pct, en_e.bps, zh_e.bps,
            en_e.money, zh_e.money, en_e.dates, zh_e.dates,
            en_e.quarters, zh_e.quarters, en_e.orgs, zh_e.orgs,
        )
    )
    if not has_any:
        return
    stats["pairs_with_entities"] += 1

    # 1. Currency magnitude comparison (deduplicate repeated figures across title + summary!)
    def _dedup_money(items: List[Tuple[str, float, str]]) -> List[Tuple[str, float, str]]:
        out: List[Tuple[str, float, str]] = []
        for c, v, raw in items:
            if not any(_currency_compatible(c, oc) and _close_num(v, ov, 0.01) for oc, ov, _ in out):
                out.append((c, v, raw))
        return out

    en_money = _dedup_money(en_e.money)
    zh_money = _dedup_money(zh_e.money)
    scale_errors: List[Dict[str, Any]] = []
    matched_en_money: Set[int] = set()
    matched_zh_money: Set[int] = set()
    for i, (c1, v1, r1) in enumerate(en_money):
        for j, (c2, v2, r2) in enumerate(zh_money):
            if j in matched_zh_money or not _currency_compatible(c1, c2):
                continue
            if _close_num(v1, v2):
                matched_en_money.add(i)
                matched_zh_money.add(j)
                break
            shift = _is_power10_shift(v2, v1)
            if shift:
                scale_errors.append({"en": r1, "zh": r2, "en_val": v1, "zh_val": v2, "shift": shift})
                matched_en_money.add(i)
                matched_zh_money.add(j)
                break

    for err in scale_errors:
        stats["scale_errors"] += 1
        findings.append(Finding(
            severity=SEVERITY_ERROR,
            layer="entities",
            code="CURRENCY_SCALE_MISMATCH",
            target=target,
            message=(
                f"Currency magnitude {err['shift']} mismatch: EN '{err['en']}' vs ZH '{err['zh']}' "
                "(common 亿=1e8 vs billion=1e9 conversion error)"
            ),
            detail={**err, "direction": direction},
        ))

    # 2. Percentages & basis points parity
    missing_pct_in_en = sorted(p for p in zh_e.pct if not any(_close_num(p, q, 0.01) for q in en_e.pct))
    missing_pct_in_zh = sorted(p for p in en_e.pct if not any(_close_num(p, q, 0.01) for q in zh_e.pct))
    missing_bps_in_en = sorted(p for p in zh_e.bps if not any(_close_num(p, q, 0.01) for q in en_e.bps))
    missing_bps_in_zh = sorted(p for p in en_e.bps if not any(_close_num(p, q, 0.01) for q in zh_e.bps))

    # Check direction-aware severity
    if missing_pct_in_en:
        stats["dropped_pct_in_en"] += len(missing_pct_in_en)
        findings.append(Finding(
            severity=SEVERITY_WARN,
            layer="entities",
            code="DROPPED_PERCENTAGE_IN_EN",
            target=target,
            message=f"EN edition omits {len(missing_pct_in_en)} percentage(s) present in ZH: {missing_pct_in_en}",
            detail={"missing": missing_pct_in_en, "en_pct": sorted(en_e.pct), "zh_pct": sorted(zh_e.pct), "direction": direction},
        ))
    if missing_pct_in_zh:
        stats["dropped_pct_in_zh"] += len(missing_pct_in_zh)
        findings.append(Finding(
            severity=SEVERITY_WARN,
            layer="entities",
            code="DROPPED_PERCENTAGE_IN_ZH",
            target=target,
            message=f"ZH edition omits {len(missing_pct_in_zh)} percentage(s) present in EN: {missing_pct_in_zh}",
            detail={"missing": missing_pct_in_zh, "en_pct": sorted(en_e.pct), "zh_pct": sorted(zh_e.pct), "direction": direction},
        ))
    if missing_bps_in_en:
        findings.append(Finding(
            severity=SEVERITY_WARN,
            layer="entities",
            code="DROPPED_BPS_IN_EN",
            target=target,
            message=f"EN edition omits basis-point value(s) from ZH: {missing_bps_in_en}",
            detail={"missing": missing_bps_in_en, "direction": direction},
        ))
    if missing_bps_in_zh:
        findings.append(Finding(
            severity=SEVERITY_WARN,
            layer="entities",
            code="DROPPED_BPS_IN_ZH",
            target=target,
            message=f"ZH edition omits basis-point value(s) from EN: {missing_bps_in_zh}",
            detail={"missing": missing_bps_in_zh, "direction": direction},
        ))

    # 3. Unmatched currency figures (only flag when the other side omits them)
    unmatched_en_money = [en_money[i][2] for i in range(len(en_money)) if i not in matched_en_money]
    unmatched_zh_money = [zh_money[j][2] for j in range(len(zh_money)) if j not in matched_zh_money]
    if unmatched_zh_money:
        stats["dropped_money_in_en"] += len(unmatched_zh_money)
        findings.append(Finding(
            severity=SEVERITY_WARN,
            layer="entities",
            code="DROPPED_CURRENCY_IN_EN",
            target=target,
            message=f"EN edition omits currency figure(s) from ZH: {unmatched_zh_money}",
            detail={"missing": unmatched_zh_money, "en_money": [x[2] for x in en_money], "direction": direction},
        ))
    if unmatched_en_money:
        stats["dropped_money_in_zh"] += len(unmatched_en_money)
        findings.append(Finding(
            severity=SEVERITY_WARN,
            layer="entities",
            code="DROPPED_CURRENCY_IN_ZH",
            target=target,
            message=f"ZH edition omits currency figure(s) from EN: {unmatched_en_money}",
            detail={"missing": unmatched_en_money, "zh_money": [x[2] for x in zh_money], "direction": direction},
        ))

    # 4. Explicit ISO/calendar date mismatches & quarters
    missing_dates_en = sorted(zh_e.dates - en_e.dates)
    missing_dates_zh = sorted(en_e.dates - zh_e.dates)
    if missing_dates_en:
        findings.append(Finding(
            severity=SEVERITY_INFO,
            layer="entities",
            code="DATE_OMITTED_IN_EN",
            target=target,
            message=f"EN edition omits explicit date(s) from ZH: {missing_dates_en}",
            detail={"missing": missing_dates_en, "direction": direction},
        ))
    if missing_dates_zh:
        findings.append(Finding(
            severity=SEVERITY_INFO,
            layer="entities",
            code="DATE_OMITTED_IN_ZH",
            target=target,
            message=f"ZH edition omits explicit date(s) from EN: {missing_dates_zh}",
            detail={"missing": missing_dates_zh, "direction": direction},
        ))

    # 5. Major institution/entity omissions (INFO for editorial awareness)
    missing_orgs_en = sorted(zh_e.orgs - en_e.orgs)
    missing_orgs_zh = sorted(en_e.orgs - zh_e.orgs)
    if missing_orgs_en:
        findings.append(Finding(
            severity=SEVERITY_INFO,
            layer="entities",
            code="ORG_OMITTED_IN_EN",
            target=target,
            message=f"EN edition omits entity/institution alias(es) from ZH: {missing_orgs_en}",
            detail={"missing": missing_orgs_en, "direction": direction},
        ))
    if missing_orgs_zh:
        findings.append(Finding(
            severity=SEVERITY_INFO,
            layer="entities",
            code="ORG_OMITTED_IN_ZH",
            target=target,
            message=f"ZH edition omits entity/institution alias(es) from EN: {missing_orgs_zh}",
            detail={"missing": missing_orgs_zh, "direction": direction},
        ))


def check_text_hygiene(
    target: str,
    field: str,
    text: str,
    lang: str,
    findings: List[Finding],
    stats: Dict[str, Any],
    source_name: Optional[str] = None,
    is_html_prose: bool = False,
    allow_han_in_en: bool = False,
) -> None:
    if not text:
        return

    # Script hygiene
    if lang == "en" and not allow_han_in_en:
        n_han = count_han(text)
        if n_han > 0:
            stats["en_han_leaks"] += 1
            findings.append(Finding(
                severity=SEVERITY_ERROR,
                layer="script_hygiene",
                code="EN_HAN_LEAKAGE",
                target=f"{target}::{field}",
                message=f"English field contains {n_han} Han character(s): '{han_sample(text)}'",
                detail={"han_count": n_han, "sample": han_sample(text, 32)},
            ))
        cjk_p = CJK_PUNCT_RE.findall(text)
        if cjk_p:
            stats["en_cjk_punct_leaks"] += 1
            findings.append(Finding(
                severity=SEVERITY_WARN,
                layer="script_hygiene",
                code="EN_CJK_PUNCTUATION_LEAK",
                target=f"{target}::{field}",
                message=f"English field contains {len(cjk_p)} full-width CJK punctuation char(s): {''.join(cjk_p[:12])}",
                detail={"count": len(cjk_p), "chars": "".join(cjk_p[:20])},
            ))
    elif lang == "zh" and field in ("title", "leadTitle", "summary", "leadParagraph"):
        if count_han(text) == 0 and len(text.strip()) >= 25 and count_en_words(text) >= 4:
            stats["zh_untranslated"] += 1
            findings.append(Finding(
                severity=SEVERITY_WARN,
                layer="script_hygiene",
                code="ZH_UNTRANSLATED_ASCII",
                target=f"{target}::{field}",
                message=f"Chinese field has 0 Han characters and {count_en_words(text)} English words (likely untranslated)",
                detail={"snippet": text.strip()[:100]},
            ))

    # Text quality & corruption artifacts
    if "\ufffd" in text:
        findings.append(Finding(
            severity=SEVERITY_ERROR,
            layer="text_quality",
            code="MOJIBAKE_REPLACEMENT_CHAR",
            target=f"{target}::{field}",
            message="Replacement character U+FFFD detected (encoding corruption)",
        ))
    if CTRL_CHAR_RE.search(text):
        findings.append(Finding(
            severity=SEVERITY_ERROR,
            layer="text_quality",
            code="CONTROL_CHAR_IN_TEXT",
            target=f"{target}::{field}",
            message="Unexpected ASCII control character detected in text field",
        ))
    m_ent = DOUBLE_ENTITY_RE.search(text)
    if m_ent:
        findings.append(Finding(
            severity=SEVERITY_WARN,
            layer="text_quality",
            code="DOUBLE_ESCAPED_ENTITY",
            target=f"{target}::{field}",
            message=f"Double-escaped HTML entity detected: {m_ent.group(0)!r}",
        ))
    if not is_html_prose:
        m_tag = RAW_HTML_TAG_RE.search(text)
        if m_tag:
            findings.append(Finding(
                severity=SEVERITY_WARN,
                layer="text_quality",
                code="RAW_HTML_TAG_IN_TEXT",
                target=f"{target}::{field}",
                message=f"Raw HTML tag leaked into text field: {m_tag.group(0)!r}",
            ))
    else:
        m_md = LEAKED_MD_RE.search(text)
        if m_md:
            findings.append(Finding(
                severity=SEVERITY_WARN,
                layer="text_quality",
                code="LEAKED_MARKDOWN_IN_HTML",
                target=f"{target}::{field}",
                message=f"Unrendered Markdown syntax detected in HTML prose: {m_md.group(0)[:60]!r}",
            ))

    m_tpl = TEMPLATE_LEAK_RE.search(text)
    if m_tpl:
        findings.append(Finding(
            severity=SEVERITY_ERROR,
            layer="text_quality",
            code="TEMPLATE_OR_PLACEHOLDER_LEAK",
            target=f"{target}::{field}",
            message=f"Placeholder/template artifact detected: {m_tpl.group(0)!r}",
        ))

    # Boilerplate attribution prefix & source mismatch
    if lang == "zh" and field in ("summary", "leadParagraph"):
        m_bp = ZH_BOILERPLATE_RE.search(text)
        if m_bp:
            extracted_src = m_bp.group(1).strip()
            stats["boilerplate_prefixes"] += 1
            findings.append(Finding(
                severity=SEVERITY_WARN,
                layer="text_quality",
                code="SCRAPER_BOILERPLATE_PREFIX",
                target=f"{target}::{field}",
                message=f"Summary begins with scraper attribution prefix: '{m_bp.group(0).strip()}'",
                detail={"prefix": m_bp.group(0).strip(), "source_name": source_name},
            ))
            if source_name:
                g_ext = canonical_source_group(extracted_src)
                g_src = canonical_source_group(source_name)
                if g_ext and g_src and g_ext != g_src:
                    stats["source_attribution_mismatches"] += 1
                    findings.append(Finding(
                        severity=SEVERITY_WARN,
                        layer="text_quality",
                        code="SOURCE_ATTRIBUTION_MISMATCH",
                        target=f"{target}::{field}",
                        message=(
                            f"Body prefix attributes '{extracted_src}' ({g_ext}) while "
                            f"source.name reports '{source_name}' ({g_src})"
                        ),
                        detail={"body_source": extracted_src, "metadata_source": source_name},
                    ))
    elif lang == "en" and field in ("summary", "leadParagraph"):
        m_bp = EN_BOILERPLATE_RE.search(text)
        if m_bp:
            stats["boilerplate_prefixes"] += 1
            findings.append(Finding(
                severity=SEVERITY_WARN,
                layer="text_quality",
                code="SCRAPER_BOILERPLATE_PREFIX",
                target=f"{target}::{field}",
                message=f"Summary begins with attribution prefix: '{m_bp.group(0).strip()}'",
            ))

    # Truncation & repeated sentences
    if field in ("title", "leadTitle", "summary", "leadParagraph") and TRUNCATION_RE.search(text.strip()):
        stats["truncated_fields"] += 1
        findings.append(Finding(
            severity=SEVERITY_INFO,
            layer="text_quality",
            code="TRUNCATED_ELLIPSIS_ENDING",
            target=f"{target}::{field}",
            message="Text ends with trailing ellipsis ('...' or '…'), indicating possible truncation",
            detail={"tail": text.strip()[-40:]},
        ))

    if field in ("summary", "leadParagraph") and len(text) >= 60:
        if MULTI_SPACE_RE.search(text):
            findings.append(Finding(
                severity=SEVERITY_INFO,
                layer="text_quality",
                code="DOUBLE_WHITESPACE",
                target=f"{target}::{field}",
                message="Repeated consecutive spaces detected in summary text",
            ))
        sep = r"[。！？；]" if lang == "zh" else r"(?<=[.!?])\s+"
        sents = [s.strip() for s in re.split(sep, text) if len(s.strip()) >= 18]
        for idx in range(1, len(sents)):
            if sents[idx].lower() == sents[idx - 1].lower():
                findings.append(Finding(
                    severity=SEVERITY_WARN,
                    layer="text_quality",
                    code="REPEATED_CONSECUTIVE_SENTENCE",
                    target=f"{target}::{field}",
                    message=f"Repeated consecutive sentence detected: '{sents[idx][:60]}'",
                ))
                break


def detect_direction(en_item: Dict[str, Any], zh_item: Dict[str, Any]) -> str:
    zh_orig = zh_item.get("originalTitle") or ""
    en_orig = en_item.get("originalTitle") or ""
    if zh_orig and count_han(zh_orig) == 0 and count_en_words(zh_orig) >= 3:
        return "en_to_zh"
    if en_orig and count_han(en_orig) >= 2:
        return "zh_to_en"
    return "zh_to_en_inferred"


def check_length_ratio(
    target: str,
    en_text: str,
    zh_text: str,
    direction: str,
    findings: List[Finding],
    ratios: List[float],
    kind: str = "summary",
) -> Optional[float]:
    en_t = (en_text or "").strip()
    zh_t = (zh_text or "").strip()
    if bool(en_t) != bool(zh_t):
        missing_lang = "EN" if not en_t else "ZH"
        findings.append(Finding(
            severity=SEVERITY_WARN,
            layer="length_ratio",
            code="ASYMMETRIC_EMPTY_FIELD",
            target=target,
            message=f"{missing_lang} {kind} is empty while paired edition is populated",
            detail={"en_len": len(en_t), "zh_len": len(zh_t), "direction": direction},
        ))
        return None
    if not en_t or not zh_t:
        return None
    en_w = count_en_words(en_t)
    zh_h = count_han(zh_t)
    if zh_h == 0 or en_w == 0:
        return None
    ratio = round(en_w / zh_h, 3)
    if kind == "summary" and (zh_h >= 15 or en_w >= 12):
        ratios.append(ratio)
        if ratio < 0.22:
            findings.append(Finding(
                severity=SEVERITY_WARN,
                layer="length_ratio",
                code="LENGTH_RATIO_EN_TOO_SHORT",
                target=target,
                message=f"EN/ZH word-to-Han ratio {ratio:.3f} is very low ({en_w} EN words vs {zh_h} ZH Han chars; possible truncation)",
                detail={"en_words": en_w, "zh_han": zh_h, "ratio": ratio, "direction": direction},
            ))
        elif ratio > 1.35:
            sev = SEVERITY_INFO if direction == "en_to_zh" else SEVERITY_WARN
            findings.append(Finding(
                severity=sev,
                layer="length_ratio",
                code="LENGTH_RATIO_EN_MUCH_LONGER",
                target=target,
                message=(
                    f"EN/ZH word-to-Han ratio {ratio:.3f} is very high ({en_w} EN words vs {zh_h} ZH Han chars"
                    + ("; native EN source condensed in ZH)" if direction == "en_to_zh" else "; possible ZH truncation or EN bloat)")
                ),
                detail={"en_words": en_w, "zh_han": zh_h, "ratio": ratio, "direction": direction},
            ))
    return ratio


def check_md_boundary_and_parity(
    target: str,
    md_text: str,
    lang: str,
    expected_titles: Sequence[str],
    findings: List[Finding],
    stats: Dict[str, Any],
) -> None:
    if not md_text.strip():
        findings.append(Finding(
            severity=SEVERITY_ERROR,
            layer="cross_surface",
            code="EMPTY_AGENT_MARKDOWN",
            target=target,
            message="Agent Markdown endpoint returned empty body",
        ))
        return
    # Scan Markdown body lines for EN Han leakage
    if lang == "en":
        n_han = count_han(md_text)
        if n_han > 0:
            stats["en_han_leaks"] += 1
            findings.append(Finding(
                severity=SEVERITY_ERROR,
                layer="script_hygiene",
                code="EN_AGENT_MD_HAN_LEAKAGE",
                target=target,
                message=f"English Agent Markdown contains {n_han} Han character(s): '{han_sample(md_text)}'",
                detail={"han_count": n_han, "sample": han_sample(md_text, 32)},
            ))
    low_md = md_text.lower()
    missing = [t for t in expected_titles if t and t.strip().lower()[:40] not in low_md]
    if missing:
        findings.append(Finding(
            severity=SEVERITY_WARN,
            layer="cross_surface",
            code="AGENT_MD_TITLE_MISSING",
            target=target,
            message=f"Agent Markdown omits {len(missing)}/{len(expected_titles)} API headline(s)",
            detail={"missing_sample": missing[:3]},
        ))
    check_text_hygiene(target, "markdown", md_text, lang, findings, stats, allow_han_in_en=(lang == "en"))


def normalize_ratio_stats(ratios: List[float]) -> Dict[str, Any]:
    if not ratios:
        return {"count": 0}
    s = sorted(ratios)
    n = len(s)
    p25 = s[int(0.25 * (n - 1))]
    p75 = s[int(0.75 * (n - 1))]
    return {
        "count": n,
        "min": round(s[0], 3),
        "p25": round(p25, 3),
        "median": round(statistics.median(s), 3),
        "p75": round(p75, 3),
        "max": round(s[-1], 3),
        "iqr": round(p75 - p25, 3),
    }


def run_audit(
    base_url: str = DEFAULT_BASE,
    item_limit: int = 30,
    hot_limit: int = 10,
    daily_limit: int = 5,
    story_sample: int = 6,
    timeout: float = DEFAULT_TIMEOUT,
    allow_http: bool = False,
    offline_dir: Optional[str] = None,
) -> Dict[str, Any]:
    started_at = dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")
    client = HttpClient(base_url, timeout=timeout, allow_http=allow_http, offline_dir=offline_dir)
    findings: List[Finding] = []
    ratios: List[float] = []
    stats: Dict[str, Any] = {
        "pairs_with_entities": 0,
        "scale_errors": 0,
        "dropped_pct_in_en": 0,
        "dropped_pct_in_zh": 0,
        "dropped_money_in_en": 0,
        "dropped_money_in_zh": 0,
        "en_han_leaks": 0,
        "en_cjk_punct_leaks": 0,
        "zh_untranslated": 0,
        "boilerplate_prefixes": 0,
        "source_attribution_mismatches": 0,
        "truncated_fields": 0,
    }
    coverage: Dict[str, Any] = {}
    paired_samples: List[Dict[str, Any]] = []

    # 1. Hot topics coverage, rank continuity & bilingual pairing
    hot_en_res = client.get(f"/api/v1/hot-topics?lang=en&limit={hot_limit}", accept="application/json")
    hot_zh_res = client.get(f"/api/v1/hot-topics?lang=zh&limit={hot_limit}", accept="application/json")
    hot_en_json = safe_json(hot_en_res) or {}
    hot_zh_json = safe_json(hot_zh_res) or {}
    hot_en = hot_en_json.get("items") if isinstance(hot_en_json.get("items"), list) else []
    hot_zh = hot_zh_json.get("items") if isinstance(hot_zh_json.get("items"), list) else []
    en_ranks = sorted(int(x["rank"]) for x in hot_en if isinstance(x.get("rank"), int))
    zh_ranks = sorted(int(x["rank"]) for x in hot_zh if isinstance(x.get("rank"), int))
    rank_gaps_en = [r for r in range(1, (max(en_ranks) + 1) if en_ranks else 1) if r not in en_ranks]
    hot_en_ids = {x.get("storyId") for x in hot_en if x.get("storyId")}
    hot_zh_ids = {x.get("storyId") for x in hot_zh if x.get("storyId")}
    coverage["hot_topics"] = {
        "en_status": hot_en_res.status,
        "zh_status": hot_zh_res.status,
        "en_count": len(hot_en),
        "zh_count": len(hot_zh),
        "en_ranks": en_ranks,
        "zh_ranks": zh_ranks,
        "en_rank_gaps": rank_gaps_en,
        "missing_en_story_ids": sorted(hot_zh_ids - hot_en_ids),
        "paired_story_ids": sorted(hot_en_ids & hot_zh_ids),
    }
    if hot_en_res.status != 200 or hot_zh_res.status != 200:
        findings.append(Finding(
            severity=SEVERITY_ERROR,
            layer="coverage",
            code="HOT_TOPICS_ENDPOINT_ERROR",
            target="/api/v1/hot-topics",
            message=f"Hot topics endpoint status mismatch: EN={hot_en_res.status}, ZH={hot_zh_res.status}",
        ))
    if len(hot_zh) > len(hot_en):
        sev = SEVERITY_ERROR if (1 in zh_ranks and 1 not in en_ranks) else SEVERITY_WARN
        findings.append(Finding(
            severity=sev,
            layer="coverage",
            code="HOT_TOPICS_EN_COVERAGE_GAP",
            target="/api/v1/hot-topics",
            message=(
                f"EN hot topics returns {len(hot_en)}/{len(hot_zh)} ZH entries"
                + (" (rank #1 missing in EN)" if (1 in zh_ranks and 1 not in en_ranks) else "")
                + (f"; EN rank gaps={rank_gaps_en}" if rank_gaps_en else "")
            ),
            detail={"en_ranks": en_ranks, "zh_ranks": zh_ranks, "en_rank_gaps": rank_gaps_en},
        ))
    for item in hot_en:
        sid = item.get("storyId") or item.get("id") or "?"
        check_text_hygiene(f"hot:en:{sid}", "title", item.get("title", ""), "en", findings, stats)
        src_name = (item.get("source") or {}).get("name", "") if isinstance(item.get("source"), dict) else ""
        check_text_hygiene(f"hot:en:{sid}", "source.name", src_name, "en", findings, stats)
        for sn in (item.get("sourceNames") or []):
            check_text_hygiene(f"hot:en:{sid}", "sourceNames", str(sn), "en", findings, stats)
    for item in hot_zh:
        sid = item.get("storyId") or item.get("id") or "?"
        check_text_hygiene(f"hot:zh:{sid}", "title", item.get("title", ""), "zh", findings, stats)

    # Check paired hot topic metadata
    hot_en_by_sid = {x["storyId"]: x for x in hot_en if x.get("storyId")}
    hot_zh_by_sid = {x["storyId"]: x for x in hot_zh if x.get("storyId")}
    for sid in sorted(hot_en_ids & hot_zh_ids):
        e, z = hot_en_by_sid[sid], hot_zh_by_sid[sid]
        if e.get("sourceCount") != z.get("sourceCount") or e.get("participantCount") != z.get("participantCount"):
            findings.append(Finding(
                severity=SEVERITY_WARN,
                layer="cross_surface",
                code="HOT_TOPIC_COUNT_DIVERGENCE",
                target=f"hot:{sid}",
                message=(
                    f"Hot topic source/participant counts diverge: EN=({e.get('sourceCount')}/{e.get('participantCount')}) "
                    f"vs ZH=({z.get('sourceCount')}/{z.get('participantCount')})"
                ),
            ))
        e_orig = norm_url((e.get("links") or {}).get("original"))
        z_orig = norm_url((z.get("links") or {}).get("original"))
        if e_orig and z_orig and e_orig != z_orig:
            findings.append(Finding(
                severity=SEVERITY_WARN,
                layer="cross_surface",
                code="ORIGINAL_URL_MISMATCH",
                target=f"hot:{sid}",
                message=f"links.original differs between EN and ZH hot topic entries",
                detail={"en_original": e_orig, "zh_original": z_orig},
            ))

    # 2. Items bilingual pairing, entity parity, script hygiene & length ratios
    items_en_res = client.get(f"/api/v1/items?lang=en&limit={item_limit}", accept="application/json")
    items_zh_res = client.get(f"/api/v1/items?lang=zh&limit={item_limit}", accept="application/json")
    items_en = (safe_json(items_en_res) or {}).get("items") or []
    items_zh = (safe_json(items_zh_res) or {}).get("items") or []
    en_items_by_id = {x["id"]: x for x in items_en if isinstance(x, dict) and x.get("id")}
    zh_items_by_id = {x["id"]: x for x in items_zh if isinstance(x, dict) and x.get("id")}
    paired_item_ids = sorted(set(en_items_by_id) & set(zh_items_by_id))
    coverage["items"] = {
        "en_status": items_en_res.status,
        "zh_status": items_zh_res.status,
        "en_count": len(items_en),
        "zh_count": len(items_zh),
        "paired_count": len(paired_item_ids),
        "en_only_count": len(set(en_items_by_id) - set(zh_items_by_id)),
        "zh_only_count": len(set(zh_items_by_id) - set(en_items_by_id)),
    }
    if items_en_res.status != 200 or items_zh_res.status != 200:
        findings.append(Finding(
            severity=SEVERITY_ERROR,
            layer="coverage",
            code="ITEMS_ENDPOINT_ERROR",
            target="/api/v1/items",
            message=f"Items endpoint status mismatch: EN={items_en_res.status}, ZH={items_zh_res.status}",
        ))
    elif len(paired_item_ids) == 0 and (items_en or items_zh):
        findings.append(Finding(
            severity=SEVERITY_WARN,
            layer="coverage",
            code="NO_OVERLAPPING_ITEMS",
            target="/api/v1/items",
            message=f"Zero overlapping item IDs between EN ({len(items_en)}) and ZH ({len(items_zh)}) top-{item_limit} lists",
        ))

    for iid, e in en_items_by_id.items():
        esrc = (e.get("source") or {}).get("name", "") if isinstance(e.get("source"), dict) else ""
        check_text_hygiene(f"item:en:{iid}", "title", e.get("title", ""), "en", findings, stats, esrc)
        check_text_hygiene(f"item:en:{iid}", "summary", e.get("summary", ""), "en", findings, stats, esrc)
        check_text_hygiene(f"item:en:{iid}", "source.name", esrc, "en", findings, stats)
    for iid, z in zh_items_by_id.items():
        zsrc = (z.get("source") or {}).get("name", "") if isinstance(z.get("source"), dict) else ""
        check_text_hygiene(f"item:zh:{iid}", "title", z.get("title", ""), "zh", findings, stats, zsrc)
        check_text_hygiene(f"item:zh:{iid}", "summary", z.get("summary", ""), "zh", findings, stats, zsrc)

    direction_counts: Dict[str, int] = collections.Counter()
    for iid in paired_item_ids:
        e, z = en_items_by_id[iid], zh_items_by_id[iid]
        direction = detect_direction(e, z)
        direction_counts[direction] += 1
        en_combo = f"{e.get('title', '')}. {e.get('summary', '')}"
        zh_combo = f"{z.get('title', '')}。{z.get('summary', '')}"
        compare_entities(f"item:{iid}", en_combo, zh_combo, direction, findings, stats)
        r = check_length_ratio(f"item:{iid}", e.get("summary", ""), z.get("summary", ""), direction, findings, ratios, "summary")
        if len(paired_samples) < 12:
            paired_samples.append({
                "kind": "item",
                "id": iid,
                "direction": direction,
                "en_title": e.get("title", ""),
                "zh_title": z.get("title", ""),
                "en_summary_words": count_en_words(e.get("summary", "")),
                "zh_summary_han": count_han(z.get("summary", "")),
                "ratio": r,
            })
        if e.get("publishedAt") and z.get("publishedAt") and e.get("publishedAt") != z.get("publishedAt"):
            findings.append(Finding(
                severity=SEVERITY_WARN,
                layer="cross_surface",
                code="PUBLISHED_AT_MISMATCH",
                target=f"item:{iid}",
                message=f"publishedAt differs: EN={e.get('publishedAt')} vs ZH={z.get('publishedAt')}",
            ))
        e_orig = norm_url((e.get("links") or {}).get("original"))
        z_orig = norm_url((z.get("links") or {}).get("original"))
        if e_orig != z_orig:
            findings.append(Finding(
                severity=SEVERITY_WARN,
                layer="cross_surface",
                code="ORIGINAL_URL_MISMATCH",
                target=f"item:{iid}",
                message="links.original URL differs between EN and ZH editions",
                detail={"en_original": e_orig, "zh_original": z_orig},
            ))
    coverage["items"]["directions"] = dict(direction_counts)

    # 3. Daily briefings (archive + latest detailed sections)
    dailies_en_res = client.get(f"/api/v1/dailies?lang=en&limit={daily_limit}", accept="application/json")
    dailies_zh_res = client.get(f"/api/v1/dailies?lang=zh&limit={daily_limit}", accept="application/json")
    d_en_list = (safe_json(dailies_en_res) or {}).get("items") or []
    d_zh_list = (safe_json(dailies_zh_res) or {}).get("items") or []
    d_en_dates = {x["date"]: x for x in d_en_list if isinstance(x, dict) and x.get("date")}
    d_zh_dates = {x["date"]: x for x in d_zh_list if isinstance(x, dict) and x.get("date")}
    coverage["dailies"] = {
        "en_count": len(d_en_list),
        "zh_count": len(d_zh_list),
        "paired_dates": sorted(set(d_en_dates) & set(d_zh_dates), reverse=True),
        "en_only_dates": sorted(set(d_en_dates) - set(d_zh_dates), reverse=True),
        "zh_only_dates": sorted(set(d_zh_dates) - set(d_en_dates), reverse=True),
    }
    if set(d_zh_dates) - set(d_en_dates):
        findings.append(Finding(
            severity=SEVERITY_WARN,
            layer="coverage",
            code="DAILY_MISSING_EN_EDITION",
            target="/api/v1/dailies",
            message=f"ZH daily archive contains dates missing in EN: {sorted(set(d_zh_dates) - set(d_en_dates))}",
        ))
    for ddate in sorted(set(d_en_dates) & set(d_zh_dates), reverse=True):
        ed, zd = d_en_dates[ddate], d_zh_dates[ddate]
        check_text_hygiene(f"daily:en:{ddate}", "leadTitle", ed.get("leadTitle", ""), "en", findings, stats)
        check_text_hygiene(f"daily:en:{ddate}", "leadParagraph", ed.get("leadParagraph", ""), "en", findings, stats)
        check_text_hygiene(f"daily:zh:{ddate}", "leadTitle", zd.get("leadTitle", ""), "zh", findings, stats)
        check_text_hygiene(f"daily:zh:{ddate}", "leadParagraph", zd.get("leadParagraph", ""), "zh", findings, stats)
        compare_entities(
            f"daily:{ddate}",
            f"{ed.get('leadTitle', '')}. {ed.get('leadParagraph', '')}",
            f"{zd.get('leadTitle', '')}。{zd.get('leadParagraph', '')}",
            "zh_to_en_inferred",
            findings,
            stats,
        )
        check_length_ratio(
            f"daily:{ddate}",
            ed.get("leadParagraph", ""),
            zd.get("leadParagraph", ""),
            "zh_to_en_inferred",
            findings,
            ratios,
            "leadParagraph",
        )

    latest_en_res = client.get("/api/v1/dailies/latest?lang=en", accept="application/json")
    latest_zh_res = client.get("/api/v1/dailies/latest?lang=zh", accept="application/json")
    rep_en = (safe_json(latest_en_res) or {}).get("report") or {}
    rep_zh = (safe_json(latest_zh_res) or {}).get("report") or {}
    if rep_en and rep_zh:
        if rep_en.get("date") != rep_zh.get("date"):
            findings.append(Finding(
                severity=SEVERITY_ERROR,
                layer="coverage",
                code="LATEST_DAILY_DATE_LAG",
                target="/api/v1/dailies/latest",
                message=f"Latest daily date diverges: EN={rep_en.get('date')} vs ZH={rep_zh.get('date')}",
            ))
        if rep_en.get("windowStart") != rep_zh.get("windowStart") or rep_en.get("windowEnd") != rep_zh.get("windowEnd"):
            findings.append(Finding(
                severity=SEVERITY_WARN,
                layer="cross_surface",
                code="DAILY_WINDOW_MISMATCH",
                target="/api/v1/dailies/latest",
                message="Latest daily windowStart/windowEnd differs between EN and ZH",
            ))
        sec_en = rep_en.get("sections") or []
        sec_zh = rep_zh.get("sections") or []
        cnt_en = sum(len(s.get("items") or []) for s in sec_en if isinstance(s, dict))
        cnt_zh = sum(len(s.get("items") or []) for s in sec_zh if isinstance(s, dict))
        coverage["latest_daily"] = {
            "en_date": rep_en.get("date"),
            "zh_date": rep_zh.get("date"),
            "en_sections": len(sec_en),
            "zh_sections": len(sec_zh),
            "en_items": cnt_en,
            "zh_items": cnt_zh,
        }
        if len(sec_en) != len(sec_zh) or cnt_en != cnt_zh:
            findings.append(Finding(
                severity=SEVERITY_WARN,
                layer="coverage",
                code="DAILY_SECTION_ITEM_COUNT_MISMATCH",
                target=f"daily:latest:{rep_en.get('date')}",
                message=f"Daily structure differs: EN=({len(sec_en)} sections, {cnt_en} items) vs ZH=({len(sec_zh)} sections, {cnt_zh} items)",
            ))
        for si, sec in enumerate(sec_en):
            if not isinstance(sec, dict):
                continue
            check_text_hygiene(f"daily:latest:en:s{si}", "section.label", sec.get("label", ""), "en", findings, stats)
            for ii, it in enumerate(sec.get("items") or []):
                if not isinstance(it, dict):
                    continue
                isrc = (it.get("source") or {}).get("name", "") if isinstance(it.get("source"), dict) else ""
                check_text_hygiene(f"daily:latest:en:s{si}i{ii}", "title", it.get("title", ""), "en", findings, stats, isrc)
                check_text_hygiene(f"daily:latest:en:s{si}i{ii}", "summary", it.get("summary", ""), "en", findings, stats, isrc)
        for si, sec in enumerate(sec_zh):
            if not isinstance(sec, dict):
                continue
            for ii, it in enumerate(sec.get("items") or []):
                if not isinstance(it, dict):
                    continue
                isrc = (it.get("source") or {}).get("name", "") if isinstance(it.get("source"), dict) else ""
                check_text_hygiene(f"daily:latest:zh:s{si}i{ii}", "summary", it.get("summary", ""), "zh", findings, stats, isrc)

    # 4. Story lifecycle & staleness drift across paired/hot story IDs
    candidate_story_ids: List[str] = []
    for sid in list(hot_zh_ids | hot_en_ids):
        if sid and sid not in candidate_story_ids:
            candidate_story_ids.append(sid)
    candidate_story_ids = candidate_story_ids[: max(0, story_sample)]
    story_audit: List[Dict[str, Any]] = []
    for sid in candidate_story_ids:
        se_res = client.get(f"/api/v1/stories/{sid}?lang=en", accept="application/json")
        sz_res = client.get(f"/api/v1/stories/{sid}?lang=zh", accept="application/json")
        se = (safe_json(se_res) or {}).get("story") or {}
        sz = (safe_json(sz_res) or {}).get("story") or {}
        rec: Dict[str, Any] = {
            "storyId": sid,
            "en_status": se_res.status,
            "zh_status": sz_res.status,
        }
        story_audit.append(rec)
        if sz_res.status == 200 and se_res.status == 404:
            findings.append(Finding(
                severity=SEVERITY_ERROR,
                layer="coverage",
                code="STORY_MISSING_EN_EDITION",
                target=f"story:{sid}",
                message=f"ZH story '{sz.get('title', '')[:40]}' is HTTP 200 while EN edition returns HTTP 404",
                detail={"zh_title": sz.get("title"), "zh_reports": sz.get("reportCount")},
            ))
            continue
        if se_res.status == 200 and sz_res.status == 404:
            findings.append(Finding(
                severity=SEVERITY_WARN,
                layer="coverage",
                code="STORY_MISSING_ZH_EDITION",
                target=f"story:{sid}",
                message=f"EN story '{se.get('title', '')[:40]}' is HTTP 200 while ZH edition returns HTTP 404",
            ))
            continue
        if not se or not sz:
            continue

        rec.update({
            "en_title": se.get("title"),
            "zh_title": sz.get("title"),
            "en_lifecycle": se.get("status"),
            "zh_lifecycle": sz.get("status"),
            "en_reports": se.get("reportCount"),
            "zh_reports": sz.get("reportCount"),
            "en_latestAt": se.get("latestAt"),
            "zh_latestAt": sz.get("latestAt"),
        })
        check_text_hygiene(f"story:en:{sid}", "title", se.get("title", ""), "en", findings, stats)
        check_text_hygiene(f"story:en:{sid}", "latest", se.get("latest", ""), "en", findings, stats)
        check_text_hygiene(f"story:zh:{sid}", "title", sz.get("title", ""), "zh", findings, stats)
        if se.get("status") != sz.get("status"):
            findings.append(Finding(
                severity=SEVERITY_ERROR,
                layer="coverage",
                code="STORY_STATUS_DIVERGENCE",
                target=f"story:{sid}",
                message=f"Story lifecycle status diverges: EN='{se.get('status')}' vs ZH='{sz.get('status')}'",
                detail={"en_status": se.get("status"), "zh_status": sz.get("status")},
            ))
        e_rep, z_rep = se.get("reportCount"), sz.get("reportCount")
        if isinstance(e_rep, int) and isinstance(z_rep, int) and abs(e_rep - z_rep) >= 2:
            ratio_rep = round(e_rep / max(z_rep, 1), 3)
            rec["report_count_ratio"] = ratio_rep
            sev = SEVERITY_ERROR if (z_rep - e_rep >= 5 or e_rep < z_rep * 0.5) else SEVERITY_WARN
            findings.append(Finding(
                severity=sev,
                layer="coverage",
                code="STORY_REPORT_COUNT_DRIFT",
                target=f"story:{sid}",
                message=f"Story reportCount diverges sharply: EN={e_rep} vs ZH={z_rep} (ratio {ratio_rep})",
                detail={"en_reports": e_rep, "zh_reports": z_rep, "en_sources": se.get("sourceCount"), "zh_sources": sz.get("sourceCount")},
            ))
        dt_e = parse_iso_dt(se.get("latestAt"))
        dt_z = parse_iso_dt(sz.get("latestAt"))
        if dt_e and dt_z:
            lag_hours = round((dt_z - dt_e).total_seconds() / 3600.0, 1)
            rec["en_lag_hours"] = lag_hours
            if abs(lag_hours) >= 24.0:
                findings.append(Finding(
                    severity=SEVERITY_ERROR,
                    layer="coverage",
                    code="STORY_LATEST_AT_STALE",
                    target=f"story:{sid}",
                    message=f"Story latestAt lags by {lag_hours:+.1f}h (EN={se.get('latestAt')} vs ZH={sz.get('latestAt')})",
                    detail={"lag_hours": lag_hours, "en_latestAt": se.get("latestAt"), "zh_latestAt": sz.get("latestAt")},
                ))
            elif abs(lag_hours) >= 6.0:
                findings.append(Finding(
                    severity=SEVERITY_WARN,
                    layer="coverage",
                    code="STORY_LATEST_AT_LAG",
                    target=f"story:{sid}",
                    message=f"Story latestAt lags by {lag_hours:+.1f}h",
                    detail={"lag_hours": lag_hours},
                ))
    coverage["stories_sampled"] = story_audit

    # 5. Cross-surface parity: API <-> Agent Markdown
    md_checks = [
        ("agent_md:daily:en", "/api/v1/agent/daily?lang=en", "en", [((rep_en.get("lead") or {}).get("title") or "")]),
        ("agent_md:daily:zh", "/api/v1/agent/daily?lang=zh", "zh", [((rep_zh.get("lead") or {}).get("title") or "")]),
        ("agent_md:hot:en", f"/api/v1/agent/hot?lang=en&limit={hot_limit}", "en", [x.get("title", "") for x in hot_en[:3]]),
        ("agent_md:hot:zh", f"/api/v1/agent/hot?lang=zh&limit={hot_limit}", "zh", [x.get("title", "") for x in hot_zh[:3]]),
    ]
    md_summary: Dict[str, Any] = {}
    for label, path, lang, expected in md_checks:
        res = client.get(path, accept="text/markdown, text/plain;q=0.8")
        md_summary[label] = {"status": res.status, "bytes": len(res.body.encode("utf-8"))}
        if res.status != 200:
            findings.append(Finding(
                severity=SEVERITY_ERROR,
                layer="cross_surface",
                code="AGENT_MD_FETCH_ERROR",
                target=label,
                message=f"Agent Markdown endpoint returned HTTP {res.status}",
            ))
        else:
            check_md_boundary_and_parity(label, res.body, lang, [t for t in expected if t], findings, stats)
    coverage["agent_markdown"] = md_summary

    # 6. Cross-surface parity: API <-> rendered HTML <main> prose
    html_targets: List[Tuple[str, str, str, Optional[str]]] = [
        ("html:/en/daily", "/en/daily", "en", ((rep_en.get("lead") or {}).get("title"))),
        ("html:/daily", "/daily", "zh", ((rep_zh.get("lead") or {}).get("title"))),
    ]
    for rec in story_audit[:2]:
        if rec.get("en_status") == 200 and rec.get("en_title"):
            html_targets.append((f"html:/en/story/{rec['storyId']}", f"/en/story/{rec['storyId']}", "en", rec["en_title"]))
        if rec.get("zh_status") == 200 and rec.get("zh_title"):
            html_targets.append((f"html:/story/{rec['storyId']}", f"/story/{rec['storyId']}", "zh", rec["zh_title"]))

    html_summary: Dict[str, Any] = {}
    for label, path, lang, expected_title in html_targets:
        res = client.get(path, accept="text/html")
        parser = MainProseExtractor(page_lang=lang)
        if res.status == 200 and res.body:
            parser.feed(res.body)
        prose = parser.prose()
        html_summary[label] = {
            "status": res.status,
            "has_main": parser.has_main,
            "html_lang": parser.html_lang,
            "prose_chars": len(prose),
            "en_han_in_main": count_han(prose) if lang == "en" else None,
        }
        if res.status != 200:
            findings.append(Finding(
                severity=SEVERITY_ERROR,
                layer="cross_surface",
                code="HTML_PAGE_FETCH_ERROR",
                target=label,
                message=f"HTML page returned HTTP {res.status}",
            ))
            continue
        if lang == "en" and count_han(prose) > 0:
            stats["en_han_leaks"] += 1
            findings.append(Finding(
                severity=SEVERITY_ERROR,
                layer="script_hygiene",
                code="EN_HTML_MAIN_HAN_LEAKAGE",
                target=label,
                message=f"EN HTML <main> prose contains {count_han(prose)} Han char(s) outside lang='zh*' elements: '{han_sample(prose)}'",
                detail={"han_count": count_han(prose), "sample": han_sample(prose, 32)},
            ))
        check_text_hygiene(label, "main_prose", prose, lang, findings, stats, is_html_prose=True, allow_han_in_en=(lang == "en"))
        if expected_title:
            snippet = expected_title.strip().lower()[:32]
            if snippet and snippet not in prose.lower():
                findings.append(Finding(
                    severity=SEVERITY_WARN,
                    layer="cross_surface",
                    code="HTML_MAIN_MISSING_API_TITLE",
                    target=label,
                    message=f"Rendered HTML <main> does not contain live API headline prefix: '{expected_title[:48]}'",
                ))
    coverage["html_pages"] = html_summary

    sev_counts = collections.Counter(f.severity for f in findings)
    code_counts = collections.Counter(f.code for f in findings)
    return {
        "tool": "bilingual-content-fidelity-audit.py",
        "base_url": client.base_url,
        "started_at": started_at,
        "requests_made": client.requests_made,
        "bytes_received": client.bytes_received,
        "summary": {
            "errors": sev_counts.get(SEVERITY_ERROR, 0),
            "warnings": sev_counts.get(SEVERITY_WARN, 0),
            "info": sev_counts.get(SEVERITY_INFO, 0),
            "total_findings": len(findings),
            "by_code": dict(code_counts.most_common()),
        },
        "stats": stats,
        "length_ratio_distribution": normalize_ratio_stats(ratios),
        "coverage": coverage,
        "paired_samples": paired_samples,
        "findings": [f.to_dict() for f in findings],
    }


def render_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    st = report["stats"]
    lr = report["length_ratio_distribution"]
    cov = report["coverage"]
    lines = [
        "# Bilingual Content Fidelity Audit Report",
        "",
        f"- **Base URL**: `{report['base_url']}`",
        f"- **Started At**: `{report['started_at']}`",
        f"- **Requests**: `{report['requests_made']}` ({report['bytes_received']:,} bytes)",
        f"- **Findings**: **{s['errors']} ERROR**, **{s['warnings']} WARN**, **{s['info']} INFO**",
        "",
        "## Coverage Snapshot",
        "",
    ]
    ht = cov.get("hot_topics", {})
    if ht:
        lines.append(
            f"- **Hot Topics**: EN `{ht.get('en_count')}` (ranks `{ht.get('en_ranks')}`) vs "
            f"ZH `{ht.get('zh_count')}` (ranks `{ht.get('zh_ranks')}`); "
            f"EN rank gaps: `{ht.get('en_rank_gaps')}`"
        )
    it = cov.get("items", {})
    if it:
        lines.append(
            f"- **Items**: EN `{it.get('en_count')}`, ZH `{it.get('zh_count')}`, "
            f"paired `{it.get('paired_count')}`, directions `{it.get('directions')}`"
        )
    dl = cov.get("latest_daily", {})
    if dl:
        lines.append(
            f"- **Latest Daily**: EN `{dl.get('en_date')}` ({dl.get('en_sections')}s/{dl.get('en_items')}i) vs "
            f"ZH `{dl.get('zh_date')}` ({dl.get('zh_sections')}s/{dl.get('zh_items')}i)"
        )
    if lr.get("count"):
        lines.append(
            f"- **EN/ZH Summary Ratio (words / Han chars)**: n=`{lr['count']}`, "
            f"min=`{lr['min']}`, p25=`{lr['p25']}`, median=`{lr['median']}`, "
            f"p75=`{lr['p75']}`, max=`{lr['max']}`"
        )
    lines.extend([
        "",
        "## Key Metrics",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
    ])
    for k, v in st.items():
        lines.append(f"| `{k}` | {v} |")

    stories = cov.get("stories_sampled") or []
    if stories:
        lines.extend([
            "",
            "## Sampled Story Lifecycle Parity",
            "",
            "| Story ID | EN/ZH HTTP | EN/ZH Lifecycle | EN/ZH Reports | EN Lag (h) |",
            "| --- | --- | --- | --- | ---: |",
        ])
        for rec in stories:
            lines.append(
                f"| `{rec['storyId'][:8]}…` | {rec['en_status']}/{rec['zh_status']} | "
                f"{rec.get('en_lifecycle','-')}/{rec.get('zh_lifecycle','-')} | "
                f"{rec.get('en_reports','-')}/{rec.get('zh_reports','-')} | "
                f"{rec.get('en_lag_hours','-')} |"
            )

    lines.extend(["", "## Findings by Code", "", "| Code | Count |", "| --- | ---: |"])
    for code, cnt in (s.get("by_code") or {}).items():
        lines.append(f"| `{code}` | {cnt} |")

    lines.extend(["", "## Detailed Findings", ""])
    for f in report["findings"]:
        lines.append(f"- **[{f['severity']}] `{f['code']}`** (`{f['target']}`): {f['message']}")
    lines.append("")
    return "\n".join(lines)


def atomic_write(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=os.path.basename(path) + ".", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Audit bilingual content fidelity, financial-entity parity & translation drift (zero dependencies)."
    )
    p.add_argument("--base", default=DEFAULT_BASE, help=f"Base HTTPS URL (default: {DEFAULT_BASE})")
    p.add_argument("--item-limit", type=int, default=30, help="Max items fetched per language (default: 30)")
    p.add_argument("--hot-limit", type=int, default=10, help="Max hot topics fetched per language (default: 10)")
    p.add_argument("--daily-limit", type=int, default=5, help="Max archived dailies fetched per language (default: 5)")
    p.add_argument("--story-sample", type=int, default=6, help="Max story IDs probed across EN/ZH (default: 6)")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Request timeout seconds (default: {DEFAULT_TIMEOUT})")
    p.add_argument("--allow-http", action="store_true", help="Allow plain http:// base URL (e.g. localhost tests)")
    p.add_argument("--offline-dir", help="Directory containing fixtures.json for deterministic offline testing")
    p.add_argument("--json", action="store_true", help="Emit JSON report to stdout")
    p.add_argument("--out", help="Atomically write JSON report to path")
    p.add_argument("--markdown-out", help="Atomically write Markdown report to path")
    p.add_argument("--strict", action="store_true", help="Exit non-zero on WARN findings as well as ERROR")
    p.add_argument("--no-fail", action="store_true", help="Always exit 0 even when findings occur")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = run_audit(
            base_url=args.base,
            item_limit=max(1, min(args.item_limit, 100)),
            hot_limit=max(1, min(args.hot_limit, 50)),
            daily_limit=max(1, min(args.daily_limit, 30)),
            story_sample=max(0, min(args.story_sample, 20)),
            timeout=args.timeout,
            allow_http=args.allow_http,
            offline_dir=args.offline_dir,
        )
    except Exception as exc:
        sys.stderr.write(f"bilingual-content-fidelity-audit: error: {exc}\n")
        return 2

    if args.out:
        atomic_write(args.out, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    md = render_markdown(report)
    if args.markdown_out:
        atomic_write(args.markdown_out, md)

    if args.json:
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    else:
        sys.stdout.write(md)

    if args.no_fail:
        return 0
    s = report["summary"]
    if s["errors"] > 0 or (args.strict and s["warnings"] > 0):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

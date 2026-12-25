#!/usr/bin/env python3
"""Audit source attribution, outbound citation hygiene, and provenance integrity.

Zero dependencies (Python 3.8+ standard library only). This read-only auditor
checks how a bilingual news API, RSS feed, Agent Markdown surface, and rendered
HTML pages attribute and link back to original publishers:

  1. Provenance registry & syndication mismatch: learns source.name <->
     publisher domain families across REST API v1 items, hot topics, dailies,
     and stories; detects unexpected cross-domain drift, Han/locale suffixes
     in English source names, missing source names, and syndicated boilerplate
     attributions (e.g. "文章来源：汇通财经" or "Source: Reuters") disagreeing
     with source.name.
  2. Outbound citation URL hygiene: flags insecure http:// citations, malformed
     or CJK-punctuated URLs, IP literals, URL shorteners, tracking query params
     (utm_*, spm, fbclid, gclid, bd_vid, etc.), self-referential citations, and
     duplicate normalized original URLs across distinct item IDs.
  3. Cross-locale (EN <-> ZH) citation parity: compares paired items, hot
     topics, and daily brief entries for original URL mismatches, http/https
     scheme drift, publisher domain divergence, and one-sided missing URLs.
  4. Cross-surface citation parity & HTML anchor hygiene: checks RSS feeds
     (/en/feed.xml, /feed.xml), Agent Markdown (/api/v1/agent/daily & hot),
     and sampled rendered HTML item/story pages for citation presence,
     security-boundary markers, target="_blank" tabnabbing protection
     (rel="noopener"), and insecure http:// outbound anchors.
  5. Story evidence diversity & concentration: samples /api/v1/stories/{id} to
     measure distinct publisher domains vs reportCount, duplicate evidence URLs
     within a story, single-source concentration, and citation time spans.
  6. Polite live outbound reachability & redirect integrity: deduplicates
     outbound citations across publisher domains (capped by --max-outbound,
     disable with --skip-outbound), traces redirects manually without
     auto-follow, classifies 4xx/5xx vs auth/WAF/bot-blocks (401/403/406/429/503) vs
     timeouts/TLS failures, and detects HTTPS->HTTP downgrades, un-upgraded
     http:// links, cross-domain redirects, and dead-article homepage
     redirects.

Usage:
  python3 examples/source-attribution-audit.py --no-fail
  python3 examples/source-attribution-audit.py --skip-outbound --json
  python3 examples/source-attribution-audit.py --self-test
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import gzip
import html as html_lib
import ipaddress
import json
import os
import re
import ssl
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from html.parser import HTMLParser
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

DEFAULT_BASE_URL = "https://finhot.wangdada8208.xyz"
USER_AGENT = (
    "finhot-mcp-source-attribution-audit/1.0 "
    "(+https://github.com/wangdada8208/finhot-mcp)"
)
OUTBOUND_UA = (
    "Mozilla/5.0 (compatible; finhot-mcp-source-attribution-audit/1.0; "
    "+https://github.com/wangdada8208/finhot-mcp)"
)

SEVERITY_ERROR = "ERROR"
SEVERITY_WARN = "WARN"
SEVERITY_INFO = "INFO"

HAN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
CJK_TRAILING_PUNCT = "。、，；：！？）】》」』”’"

TRACKING_PARAM_PREFIXES = ("utm_", "mtm_", "pk_", "hsa_")
TRACKING_PARAM_EXACT = frozenset({
    "fbclid", "gclid", "dclid", "msclkid", "yclid", "twclid",
    "mc_cid", "mc_eid", "spm", "bd_vid", "from", "isappinstalled",
    "ref", "ref_src", "ref_url", "igshid", "si", "feature",
})

SHORTENER_DOMAINS = frozenset({
    "t.co", "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "dlvr.it", "dwz.cn", "t.cn", "suo.im", "url.cn",
})

TWO_LEVEL_PUBLIC_SUFFIXES = frozenset({
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "co.uk", "org.uk", "gov.uk", "ac.uk",
    "co.jp", "ne.jp", "or.jp", "go.jp",
    "com.hk", "org.hk", "gov.hk",
    "com.tw", "org.tw", "gov.tw",
    "com.sg", "com.au", "co.kr",
})

# Known publisher brand aliases mapped to canonical source family key.
# Used to detect syndicated boilerplate attribution mismatches cleanly.
BRAND_ALIASES: Dict[str, str] = {
    "eastmoney": "eastmoney",
    "east money": "eastmoney",
    "东方财富": "eastmoney",
    "东方财富网": "eastmoney",
    "sina": "sina",
    "sina finance": "sina",
    "新浪财经": "sina",
    "新浪": "sina",
    "wallstreetcn": "wallstreetcn",
    "华尔街见闻": "wallstreetcn",
    "pboc": "pboc",
    "pbc": "pboc",
    "中国人民银行": "pboc",
    "央行": "pboc",
    "csrc": "csrc",
    "证监会": "csrc",
    "中国证监会": "csrc",
    "safe": "safe",
    "国家外汇管理局": "safe",
    "nbs": "nbs",
    "国家统计局": "nbs",
    "cninfo": "cninfo",
    "巨潮资讯": "cninfo",
    "oilprice": "oilprice",
    "cnbc": "cnbc",
    "reuters": "reuters",
    "路透": "reuters",
    "路透社": "reuters",
    "bloomberg": "bloomberg",
    "彭博": "bloomberg",
    "彭博社": "bloomberg",
    "ft": "ft",
    "financial times": "ft",
    "金融时报": "ft",
    "wsj": "wsj",
    "wall street journal": "wsj",
    "华尔街日报": "wsj",
    "fx678": "fx678",
    "汇通财经": "fx678",
    "汇通网": "fx678",
    "cls": "cls",
    "财联社": "cls",
    "caixin": "caixin",
    "财新": "caixin",
    "财新网": "caixin",
    "yicai": "yicai",
    "第一财经": "yicai",
    "jiemian": "jiemian",
    "界面新闻": "jiemian",
    "证券时报": "stcn",
    "stcn": "stcn",
    "中国证券报": "cs",
    "上海证券报": "cnstock",
    "每日经济新闻": "nbd",
    "21世纪经济报道": "21jingji",
    "经济观察报": "eeo",
    "央视新闻": "cctv",
    "新华社": "xinhua",
    "sec": "sec",
    "fed": "fed",
    "federal reserve": "fed",
    "金十数据": "jin10",
    "格隆汇": "gelonghui",
    "同花顺": "10jqka",
    "智通财经": "zhitongcaijing",
    "澎湃新闻": "thepaper",
}

DOMAIN_FAMILY_MAP: Dict[str, str] = {
    "eastmoney.com": "eastmoney",
    "sina.com.cn": "sina",
    "wallstreetcn.com": "wallstreetcn",
    "pbc.gov.cn": "pboc",
    "csrc.gov.cn": "csrc",
    "safe.gov.cn": "safe",
    "stats.gov.cn": "nbs",
    "cninfo.com.cn": "cninfo",
    "oilprice.com": "oilprice",
    "cnbc.com": "cnbc",
    "reuters.com": "reuters",
    "bloomberg.com": "bloomberg",
    "ft.com": "ft",
    "wsj.com": "wsj",
    "fx678.com": "fx678",
    "cls.cn": "cls",
    "caixin.com": "caixin",
    "yicai.com": "yicai",
    "jiemian.com": "jiemian",
    "stcn.com": "stcn",
    "cs.com.cn": "cs",
    "cnstock.com": "cnstock",
    "nbd.com.cn": "nbd",
    "21jingji.com": "21jingji",
    "eeo.com.cn": "eeo",
    "news.cn": "xinhua",
    "xinhuanet.com": "xinhua",
    "sec.gov": "sec",
    "federalreserve.gov": "fed",
    "jin10.com": "jin10",
    "gelonghui.com": "gelonghui",
    "10jqka.com.cn": "10jqka",
    "zhitongcaijing.com": "zhitongcaijing",
    "thepaper.cn": "thepaper",
    "cctv.com": "cctv",
}

SYNDICATION_ZH_RE = re.compile(
    r"^\s*(?:文章来源|新闻来源|稿源|来源)\s*[:：]\s*([^\s，。；、|｜/()（）]{2,20})"
)
SYNDICATION_EN_RE = re.compile(
    r"^\s*(?:Source|Via|Reprinted from|Originally published by)\s*[:：-]\s*"
    r"([A-Za-z][A-Za-z0-9.&']*(?:\s+(?!-|–|—)[A-Za-z0-9.&']+){0,4})"
    r"(?=\s+(?:[-–—]|[|])|[.;,\n]|$)",
    re.IGNORECASE,
)
MD_LINK_RE = re.compile(r"\[[^\]]*\]\((https?://[^)\s]+)\)")
BARE_URL_RE = re.compile(r"https?://[^\s<>()\[\]\"']+")
WAF_HINT_RE = re.compile(
    r"(just a moment|attention required|cf-browser-verification|captcha|"
    r"access denied|enable javascript|机器人验证|安全验证|访问受限|请开启javascript)",
    re.IGNORECASE,
)


@dataclasses.dataclass
class Finding:
    severity: str
    layer: str
    code: str
    subject: str
    message: str
    evidence: Dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class HttpResult:
    url: str
    status: int
    headers: Dict[str, str]
    body: bytes
    elapsed_ms: int
    error: Optional[str] = None
    final_url: Optional[str] = None
    hops: List[Dict[str, Any]] = dataclasses.field(default_factory=list)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _AnchorParser(HTMLParser):
    """Extract outbound <a href> metadata from rendered HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: List[Dict[str, str]] = []
        self._cur: Optional[Dict[str, str]] = None
        self._text: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag.lower() == "a":
            d = {k.lower(): (v or "") for k, v in attrs}
            if "href" in d:
                self._cur = {
                    "href": d.get("href", "").strip(),
                    "target": d.get("target", "").strip(),
                    "rel": d.get("rel", "").strip(),
                }
                self._text = []

    def handle_data(self, data: str) -> None:
        if self._cur is not None:
            self._text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._cur is not None:
            self._cur["text"] = " ".join("".join(self._text).split())[:120]
            self.anchors.append(self._cur)
            self._cur = None
            self._text = []


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def registrable_domain(host: str) -> str:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return ""
    if ":" in h and not h.startswith("["):
        h = h.split(":", 1)[0]
    try:
        ipaddress.ip_address(h.strip("[]"))
        return h
    except ValueError:
        pass
    parts = [p for p in h.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    tail2 = ".".join(parts[-2:])
    if tail2 in TWO_LEVEL_PUBLIC_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def is_ip_host(host: str) -> bool:
    h = (host or "").strip().lower().strip("[]")
    if ":" in h and h.count(":") == 1 and "." in h:
        h = h.split(":", 1)[0]
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def strip_cjk_trailing(url: str) -> Tuple[str, str]:
    cleaned = url.strip()
    removed = ""
    while cleaned and cleaned[-1] in CJK_TRAILING_PUNCT:
        removed = cleaned[-1] + removed
        cleaned = cleaned[:-1]
    return cleaned, removed


def normalize_url(url: str) -> Tuple[str, List[str]]:
    """Normalize URL for comparison and return tracking parameter names found."""
    raw = (url or "").strip()
    if not raw:
        return "", []
    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    if scheme == "http" and netloc.endswith(":80"):
        netloc = netloc[:-3]
    elif scheme == "https" and netloc.endswith(":443"):
        netloc = netloc[:-4]
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    tracking: List[str] = []
    kept_params: List[Tuple[str, str]] = []
    for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        kl = k.lower()
        if kl in TRACKING_PARAM_EXACT or any(kl.startswith(p) for p in TRACKING_PARAM_PREFIXES):
            tracking.append(k)
        else:
            kept_params.append((k, v))
    kept_params.sort()
    query = urllib.parse.urlencode(kept_params)
    norm = urllib.parse.urlunsplit((scheme, netloc, path, query, ""))
    return norm, tracking


def canonical_source_family(source_name: str, domain: str = "") -> str:
    """Resolve source.name or domain to a canonical brand key when known."""
    dom = registrable_domain(domain)
    if dom in DOMAIN_FAMILY_MAP:
        return DOMAIN_FAMILY_MAP[dom]
    name = (source_name or "").strip().lower()
    if not name:
        return dom or "unknown"
    # Strip trailing parenthetical feed qualifiers like （全球快讯）
    base = re.split(r"[（(]", name, maxsplit=1)[0].strip()
    for candidate in (name, base):
        if candidate in BRAND_ALIASES:
            return BRAND_ALIASES[candidate]
    for alias, fam in sorted(BRAND_ALIASES.items(), key=lambda kv: -len(kv[0])):
        if len(alias) >= 2 and alias in base:
            return fam
    return dom or base


def extract_syndicated_outlet(text: str) -> Optional[Tuple[str, str]]:
    """Return (raw_outlet_label, canonical_family) if text opens with syndication credit."""
    if not text:
        return None
    m_zh = SYNDICATION_ZH_RE.match(text)
    if m_zh:
        raw = m_zh.group(1).strip()
        fam = canonical_source_family(raw)
        return raw, fam
    m_en = SYNDICATION_EN_RE.match(text)
    if m_en:
        raw = m_en.group(1).strip()
        fam = canonical_source_family(raw)
        return raw, fam
    return None


def is_homepage_path(path: str) -> bool:
    p = (path or "").strip().lower()
    return p in ("", "/", "/index.html", "/index.htm", "/index.shtml", "/home")


def parse_iso_utc(value: Optional[str]) -> Optional[dt.datetime]:
    if not value or not isinstance(value, str):
        return None
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _decode_body(raw: bytes, headers: Dict[str, str]) -> bytes:
    enc = headers.get("content-encoding", "").lower()
    if "gzip" in enc and raw:
        try:
            return gzip.decompress(raw)
        except OSError:
            return raw
    return raw


def _build_no_redirect_opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _NoRedirectHandler(),
    )


class Fetcher:
    """Rate-limited stdlib HTTP fetcher with optional offline fixture support."""

    def __init__(
        self,
        base_url: str,
        timeout: float = 12.0,
        outbound_timeout: float = 8.0,
        delay: float = 0.15,
        offline_dir: Optional[str] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.base_host = urllib.parse.urlsplit(self.base_url).netloc.lower()
        self.timeout = timeout
        self.outbound_timeout = outbound_timeout
        self.delay = delay
        self.offline_dir = offline_dir
        self._last_base_req = 0.0
        self.base_requests = 0
        self.base_bytes = 0
        self.outbound_requests = 0
        self.outbound_bytes = 0
        self._opener = _build_no_redirect_opener()
        self._offline_map: Dict[str, Dict[str, Any]] = {}
        if offline_dir:
            self._load_offline(offline_dir)

    def _load_offline(self, offline_dir: str) -> None:
        manifest_path = os.path.join(offline_dir, "manifest.json")
        if not os.path.isfile(manifest_path):
            raise FileNotFoundError(f"Offline manifest not found: {manifest_path}")
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
        for key, entry in manifest.items():
            body_bytes = b""
            if "file" in entry:
                with open(os.path.join(offline_dir, entry["file"]), "rb") as bf:
                    body_bytes = bf.read()
            elif "body" in entry:
                raw = entry["body"]
                body_bytes = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
            self._offline_map[key] = {
                "status": int(entry.get("status", 200)),
                "headers": {k.lower(): str(v) for k, v in (entry.get("headers") or {}).items()},
                "body": body_bytes,
                "error": entry.get("error"),
                "final_url": entry.get("final_url"),
                "hops": entry.get("hops") or [],
            }

    def get_base(self, path: str, accept: Optional[str] = None) -> HttpResult:
        url = path if path.startswith("http") else f"{self.base_url}{path}"
        if self.offline_dir:
            self.base_requests += 1
            hit = self._offline_map.get(path) or self._offline_map.get(url)
            if hit is None:
                return HttpResult(url=url, status=404, headers={}, body=b"", elapsed_ms=0, error="offline_miss")
            self.base_bytes += len(hit["body"])
            return HttpResult(
                url=url,
                status=hit["status"],
                headers=hit["headers"],
                body=hit["body"],
                elapsed_ms=0,
                error=hit["error"],
                final_url=hit["final_url"] or url,
                hops=list(hit["hops"]),
            )

        if self.delay > 0:
            wait = self.delay - (time.monotonic() - self._last_base_req)
            if wait > 0:
                time.sleep(wait)
        self._last_base_req = time.monotonic()
        self.base_requests += 1

        headers = {
            "User-Agent": USER_AGENT,
            "Accept-Encoding": "gzip",
        }
        if accept:
            headers["Accept"] = accept
        req = urllib.request.Request(url, method="GET", headers=headers)
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                raw = resp.read()
                self.base_bytes += len(raw)
                body = _decode_body(raw, hdrs)
                return HttpResult(
                    url=url,
                    status=resp.status,
                    headers=hdrs,
                    body=body,
                    elapsed_ms=round((time.monotonic() - t0) * 1000),
                    final_url=resp.url,
                )
        except urllib.error.HTTPError as e:
            hdrs = {k.lower(): v for k, v in e.headers.items()}
            raw = e.read()
            self.base_bytes += len(raw)
            body = _decode_body(raw, hdrs)
            return HttpResult(
                url=url,
                status=e.code,
                headers=hdrs,
                body=body,
                elapsed_ms=round((time.monotonic() - t0) * 1000),
                final_url=e.url,
            )
        except Exception as e:
            return HttpResult(
                url=url,
                status=0,
                headers={},
                body=b"",
                elapsed_ms=round((time.monotonic() - t0) * 1000),
                error=f"{type(e).__name__}: {e}",
            )

    def probe_outbound(self, url: str, max_hops: int = 5) -> HttpResult:
        """Manually follow redirects up to max_hops using HEAD then bounded GET fallback."""
        if self.offline_dir:
            self.outbound_requests += 1
            hit = self._offline_map.get(url)
            if hit is None:
                return HttpResult(url=url, status=0, headers={}, body=b"", elapsed_ms=0, error="offline_miss")
            self.outbound_bytes += len(hit["body"])
            return HttpResult(
                url=url,
                status=hit["status"],
                headers=hit["headers"],
                body=hit["body"],
                elapsed_ms=0,
                error=hit["error"],
                final_url=hit["final_url"] or url,
                hops=list(hit["hops"]),
            )

        hops: List[Dict[str, Any]] = []
        cur = url
        seen: Set[str] = set()
        t0 = time.monotonic()
        last_status = 0
        last_hdrs: Dict[str, str] = {}
        last_body = b""
        last_err: Optional[str] = None

        for hop_idx in range(max_hops + 1):
            if cur in seen:
                last_err = "redirect_loop"
                break
            seen.add(cur)
            method = "HEAD"
            res_status, res_hdrs, res_body, res_err = self._single_outbound(cur, method)
            # Fall back to bounded GET when HEAD is rejected, returns 404 (some SPAs/WAFs reject HEAD), or errors
            if res_status in (400, 403, 404, 405, 501) or (res_status == 0 and res_err):
                method = "GET"
                res_status, res_hdrs, res_body, res_err = self._single_outbound(cur, method, read_limit=8192)
            last_status, last_hdrs, last_body, last_err = res_status, res_hdrs, res_body, res_err

            if res_status in (301, 302, 303, 307, 308):
                loc = res_hdrs.get("location", "").strip()
                if not loc:
                    hops.append({"url": cur, "method": method, "status": res_status, "location": ""})
                    last_err = "redirect_missing_location"
                    break
                nxt = urllib.parse.urljoin(cur, loc)
                hops.append({"url": cur, "method": method, "status": res_status, "location": nxt})
                if hop_idx >= max_hops:
                    last_err = f"max_redirects_exceeded({max_hops})"
                    cur = nxt
                    break
                cur = nxt
                continue
            hops.append({"url": cur, "method": method, "status": res_status})
            break

        return HttpResult(
            url=url,
            status=last_status,
            headers=last_hdrs,
            body=last_body,
            elapsed_ms=round((time.monotonic() - t0) * 1000),
            error=last_err,
            final_url=cur,
            hops=hops,
        )

    def _single_outbound(
        self, url: str, method: str, read_limit: int = 0
    ) -> Tuple[int, Dict[str, str], bytes, Optional[str]]:
        self.outbound_requests += 1
        req = urllib.request.Request(
            url,
            method=method,
            headers={
                "User-Agent": OUTBOUND_UA,
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            },
        )
        try:
            with self._opener.open(req, timeout=self.outbound_timeout) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                body = resp.read(read_limit) if (method == "GET" and read_limit > 0) else b""
                self.outbound_bytes += len(body)
                return resp.status, hdrs, body, None
        except urllib.error.HTTPError as e:
            hdrs = {k.lower(): v for k, v in e.headers.items()}
            body = b""
            if method == "GET" and read_limit > 0:
                try:
                    body = e.read(read_limit)
                except Exception:
                    body = b""
            self.outbound_bytes += len(body)
            return e.code, hdrs, body, None
        except Exception as e:
            return 0, {}, b"", f"{type(e).__name__}: {e}"


def parse_json_body(res: HttpResult) -> Optional[Dict[str, Any]]:
    if res.status != 200 or not res.body:
        return None
    try:
        obj = json.loads(res.body.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def audit_url_hygiene(
    records: Sequence[Dict[str, Any]],
    base_host: str,
    findings: List[Finding],
) -> Dict[str, Any]:
    """Layer 2: inspect outbound links.original syntax, TLS, tracking params, duplicates."""
    schemes: Counter[str] = Counter()
    tracking_hits = 0
    http_hits = 0
    malformed_hits = 0
    shortener_hits = 0
    ip_hits = 0
    self_ref_hits = 0
    seen_norm_per_locale: Dict[Tuple[str, str], List[str]] = defaultdict(list)

    for rec in records:
        url = (rec.get("original_url") or "").strip()
        rid = rec["record_id"]
        locale = rec["locale"]
        if not url:
            findings.append(Finding(
                SEVERITY_WARN, "hygiene", "MISSING_ORIGINAL_URL", rid,
                "Record has empty or missing links.original citation URL.",
                {"locale": locale, "surface": rec["surface"]},
            ))
            continue

        cleaned, trailing = strip_cjk_trailing(url)
        if trailing:
            malformed_hits += 1
            findings.append(Finding(
                SEVERITY_ERROR, "hygiene", "MALFORMED_CITATION_URL", rid,
                f"Citation URL ends with CJK punctuation ({trailing!r}).",
                {"url": url},
            ))
            url = cleaned

        if any(ch.isspace() or ord(ch) < 32 for ch in url):
            malformed_hits += 1
            findings.append(Finding(
                SEVERITY_ERROR, "hygiene", "MALFORMED_CITATION_URL", rid,
                "Citation URL contains whitespace or control characters.",
                {"url": url},
            ))
            continue

        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        host = parsed.netloc.lower()
        if scheme not in ("http", "https") or not host:
            malformed_hits += 1
            findings.append(Finding(
                SEVERITY_ERROR, "hygiene", "MALFORMED_CITATION_URL", rid,
                f"Citation URL has invalid scheme ({scheme!r}) or missing host.",
                {"url": url},
            ))
            continue

        schemes[scheme] += 1
        if scheme == "http":
            http_hits += 1
            findings.append(Finding(
                SEVERITY_WARN, "hygiene", "INSECURE_HTTP_CITATION", rid,
                f"Citation uses plaintext http:// instead of https:// ({host}).",
                {"url": url, "source": rec.get("source_name")},
            ))

        if is_ip_host(host):
            ip_hits += 1
            findings.append(Finding(
                SEVERITY_WARN, "hygiene", "IP_LITERAL_CITATION", rid,
                f"Citation points to raw IP literal host {host}.",
                {"url": url},
            ))

        reg_dom = registrable_domain(host)
        if reg_dom in SHORTENER_DOMAINS:
            shortener_hits += 1
            findings.append(Finding(
                SEVERITY_WARN, "hygiene", "URL_SHORTENER_CITATION", rid,
                f"Citation uses URL shortener {reg_dom} instead of canonical publisher URL.",
                {"url": url},
            ))

        if host == base_host:
            self_ref_hits += 1
            findings.append(Finding(
                SEVERITY_ERROR, "hygiene", "SELF_REFERENTIAL_CITATION", rid,
                f"links.original points back to FinHot host ({base_host}) instead of external source.",
                {"url": url},
            ))

        norm, tracking = normalize_url(url)
        if tracking:
            tracking_hits += 1
            findings.append(Finding(
                SEVERITY_WARN, "hygiene", "TRACKING_QUERY_PARAMS", rid,
                f"Citation retains tracking query parameter(s): {', '.join(sorted(set(tracking)))}.",
                {"url": url, "params": sorted(set(tracking))},
            ))

        if rec["surface"] == "items" and rec.get("item_id"):
            seen_norm_per_locale[(locale, norm)].append(rec["item_id"])

    dup_groups = 0
    for (locale, norm), ids in seen_norm_per_locale.items():
        uniq = sorted(set(ids))
        if len(uniq) > 1:
            dup_groups += 1
            findings.append(Finding(
                SEVERITY_WARN, "hygiene", "DUPLICATE_ORIGINAL_URL_ACROSS_ITEMS",
                f"items:{locale}:{norm[:80]}",
                f"{len(uniq)} distinct item IDs share the same normalized original URL.",
                {"locale": locale, "normalized_url": norm, "item_ids": uniq[:10]},
            ))

    return {
        "total_checked": len(records),
        "schemes": dict(schemes),
        "http_citations": http_hits,
        "malformed_urls": malformed_hits,
        "tracking_param_urls": tracking_hits,
        "shortener_urls": shortener_hits,
        "ip_literal_urls": ip_hits,
        "self_referential_urls": self_ref_hits,
        "duplicate_item_url_groups": dup_groups,
    }


def audit_provenance(
    records: Sequence[Dict[str, Any]],
    findings: List[Finding],
) -> Dict[str, Any]:
    """Layer 1: source.name <-> domain family registry, locale hygiene & syndication checks."""
    source_domains: Dict[str, Set[str]] = defaultdict(set)
    source_families: Dict[str, Set[str]] = defaultdict(set)
    en_han_sources: Set[str] = set()
    syndication_checked = 0
    syndication_mismatches = 0
    missing_source_name = 0

    for rec in records:
        rid = rec["record_id"]
        locale = rec["locale"]
        src_name = (rec.get("source_name") or "").strip()
        url = (rec.get("original_url") or "").strip()
        host = urllib.parse.urlsplit(url).netloc.lower() if url else ""
        reg_dom = registrable_domain(host)

        if not src_name:
            missing_source_name += 1
            findings.append(Finding(
                SEVERITY_ERROR, "provenance", "SOURCE_MISSING_NAME", rid,
                "Record lacks source.name attribution.",
                {"url": url, "surface": rec["surface"]},
            ))
            continue

        if reg_dom:
            source_domains[src_name].add(reg_dom)
            source_families[src_name].add(canonical_source_family(src_name, reg_dom))

        if locale == "en" and HAN_RE.search(src_name):
            en_han_sources.add(src_name)
            findings.append(Finding(
                SEVERITY_WARN, "provenance", "SOURCE_NAME_LOCALE_DRIFT",
                f"source:en:{src_name}",
                f"English edition exposes Han characters inside source.name: {src_name!r}.",
                {"record_id": rid, "source_name": src_name},
            ))

        # Check explicit brand mismatch against URL domain family (only when both are known brands)
        if reg_dom and reg_dom in DOMAIN_FAMILY_MAP:
            dom_fam = DOMAIN_FAMILY_MAP[reg_dom]
            name_fam = canonical_source_family(src_name)
            if name_fam in DOMAIN_FAMILY_MAP.values() and name_fam != dom_fam:
                findings.append(Finding(
                    SEVERITY_ERROR, "provenance", "SOURCE_DOMAIN_CONFLICT", rid,
                    f"source.name {src_name!r} ({name_fam}) conflicts with citation domain {reg_dom} ({dom_fam}).",
                    {"source_name": src_name, "domain": reg_dom, "url": url},
                ))

        # Syndication boilerplate check in summary/title
        summary = (rec.get("summary") or "").strip()
        if summary:
            syndication_checked += 1
            ext = extract_syndicated_outlet(summary)
            if ext is not None:
                raw_outlet, ext_fam = ext
                declared_fam = canonical_source_family(src_name, reg_dom)
                if ext_fam and ext_fam != declared_fam:
                    syndication_mismatches += 1
                    findings.append(Finding(
                        SEVERITY_WARN, "provenance", "SYNDICATED_ATTRIBUTION_MISMATCH", rid,
                        f"Summary credits {raw_outlet!r} ({ext_fam}) while source.name reports {src_name!r} ({declared_fam}).",
                        {"raw_credit": raw_outlet, "source_name": src_name, "url": url},
                    ))

    # Flag source.name spanning multiple unrelated registrable domains
    multi_domain_sources: Dict[str, List[str]] = {}
    for src_name, doms in sorted(source_domains.items()):
        if len(doms) > 1:
            multi_domain_sources[src_name] = sorted(doms)
            findings.append(Finding(
                SEVERITY_INFO, "provenance", "SOURCE_MULTI_DOMAIN",
                f"source:{src_name}",
                f"source.name {src_name!r} maps to {len(doms)} registrable domains: {', '.join(sorted(doms))}.",
                {"domains": sorted(doms)},
            ))

    return {
        "distinct_source_names": len(source_domains),
        "missing_source_name": missing_source_name,
        "en_han_source_names": sorted(en_han_sources),
        "syndication_summaries_checked": syndication_checked,
        "syndication_mismatches": syndication_mismatches,
        "multi_domain_sources": multi_domain_sources,
        "registry": {k: sorted(v) for k, v in sorted(source_domains.items())},
    }


def audit_bilingual_parity(
    records: Sequence[Dict[str, Any]],
    findings: List[Finding],
) -> Dict[str, Any]:
    """Layer 3: compare EN <-> ZH citations for paired items, hot topics, and dailies."""
    by_pair: Dict[Tuple[str, str], Dict[str, Dict[str, Any]]] = defaultdict(dict)
    for rec in records:
        pk = rec.get("pair_key")
        if pk:
            by_pair[(rec["surface"], pk)][rec["locale"]] = rec

    paired = 0
    url_mismatches = 0
    scheme_drifts = 0
    domain_drifts = 0
    one_side_missing = 0

    for (surface, pk), sides in sorted(by_pair.items()):
        if "en" not in sides or "zh" not in sides:
            continue
        paired += 1
        en_url = (sides["en"].get("original_url") or "").strip()
        zh_url = (sides["zh"].get("original_url") or "").strip()
        if bool(en_url) != bool(zh_url):
            one_side_missing += 1
            findings.append(Finding(
                SEVERITY_ERROR, "bilingual_parity", "LOCALE_ORIGINAL_URL_MISSING_ONE_SIDE",
                f"{surface}:{pk}",
                "Original citation URL is present in one locale but missing in the other.",
                {"en_url": en_url, "zh_url": zh_url},
            ))
            continue
        if not en_url:
            continue

        en_norm, _ = normalize_url(en_url)
        zh_norm, _ = normalize_url(zh_url)
        en_p = urllib.parse.urlsplit(en_norm)
        zh_p = urllib.parse.urlsplit(zh_norm)
        if en_p.netloc != zh_p.netloc:
            domain_drifts += 1
            findings.append(Finding(
                SEVERITY_ERROR, "bilingual_parity", "LOCALE_SOURCE_DOMAIN_DRIFT",
                f"{surface}:{pk}",
                f"EN citation domain ({en_p.netloc}) differs from ZH ({zh_p.netloc}).",
                {"en_url": en_url, "zh_url": zh_url},
            ))
        elif en_p.scheme != zh_p.scheme:
            scheme_drifts += 1
            findings.append(Finding(
                SEVERITY_WARN, "bilingual_parity", "LOCALE_URL_SCHEME_DRIFT",
                f"{surface}:{pk}",
                f"EN citation scheme ({en_p.scheme}) differs from ZH ({zh_p.scheme}) for same publisher path.",
                {"en_url": en_url, "zh_url": zh_url},
            ))
        elif en_norm != zh_norm:
            url_mismatches += 1
            findings.append(Finding(
                SEVERITY_ERROR, "bilingual_parity", "LOCALE_ORIGINAL_URL_MISMATCH",
                f"{surface}:{pk}",
                "EN and ZH paired records link to different normalized original URLs.",
                {"en_url": en_url, "zh_url": zh_url},
            ))

    return {
        "paired_records": paired,
        "url_mismatches": url_mismatches,
        "scheme_drifts": scheme_drifts,
        "domain_drifts": domain_drifts,
        "one_side_missing": one_side_missing,
    }


def _extract_rss_items(xml_bytes: bytes) -> Tuple[List[Dict[str, str]], Optional[str]]:
    try:
        text = xml_bytes.decode("utf-8", errors="replace")
        if re.search(r"<!DOCTYPE|<!ENTITY", text, re.IGNORECASE):
            return [], "unsafe_dtd_or_entity"
        root = ET.fromstring(text)
    except ET.ParseError as e:
        return [], f"xml_parse_error: {e}"
    items: List[Dict[str, str]] = []
    for el in root.iter():
        tag = el.tag.split("}")[-1].lower()
        if tag == "item":
            row: Dict[str, str] = {}
            for ch in el:
                ctag = ch.tag.split("}")[-1].lower()
                if ctag in ("title", "link", "guid", "description"):
                    row[ctag] = (ch.text or "").strip()
                elif ctag == "source":
                    row["source"] = (ch.text or "").strip()
                    row["source_url"] = (ch.attrib.get("url") or "").strip()
            # Extract outbound citation embedded inside RSS description HTML
            desc = row.get("description", "")
            if desc:
                m_orig = re.search(
                    r'href=["\'](https?://[^"\']+)["\'][^>]*>\s*(?:Read original|阅读原文|查看原文|原文)',
                    desc,
                    re.IGNORECASE,
                )
                if m_orig:
                    row["embedded_original_url"] = html_lib.unescape(m_orig.group(1).strip())
            items.append(row)
    return items, None


def audit_cross_surface(
    fetcher: Fetcher,
    api_items_en: Sequence[Dict[str, Any]],
    stories_sampled: Sequence[Tuple[str, Dict[str, Any]]],
    html_sample: int,
    findings: List[Finding],
) -> Dict[str, Any]:
    """Layer 4: RSS feeds, Agent Markdown, and rendered HTML outbound anchor hygiene."""
    summary: Dict[str, Any] = {
        "rss": {},
        "agent_markdown": {},
        "html_pages_checked": 0,
        "html_outbound_anchors": 0,
        "html_missing_noopener": 0,
        "html_http_anchors": 0,
        "html_api_url_matched": 0,
        "html_api_url_missing": 0,
    }

    # 4a. RSS feeds
    for label, path in [("en", "/en/feed.xml"), ("zh", "/feed.xml")]:
        res = fetcher.get_base(path)
        if res.status != 200:
            findings.append(Finding(
                SEVERITY_ERROR, "cross_surface", "RSS_FETCH_FAILED", path,
                f"RSS feed {path} returned HTTP {res.status} ({res.error or 'no body'}).",
            ))
            summary["rss"][label] = {"status": res.status, "items": 0}
            continue
        ritems, err = _extract_rss_items(res.body)
        if err:
            findings.append(Finding(
                SEVERITY_ERROR, "cross_surface", "RSS_PARSE_ERROR", path,
                f"RSS feed {path} failed parsing: {err}.",
            ))
            summary["rss"][label] = {"status": res.status, "error": err}
            continue
        http_links = sum(1 for x in ritems if x.get("link", "").lower().startswith("http://"))
        http_embedded_orig = sum(1 for x in ritems if x.get("embedded_original_url", "").lower().startswith("http://"))
        has_embedded_orig = sum(1 for x in ritems if x.get("embedded_original_url"))
        no_source = sum(1 for x in ritems if not x.get("source"))
        dup_links = sum(1 for c in Counter(x.get("link", "") for x in ritems if x.get("link")).values() if c > 1)
        if http_links:
            findings.append(Finding(
                SEVERITY_WARN, "cross_surface", "RSS_HTTP_LINK", path,
                f"RSS feed {path} contains {http_links} plaintext http:// item link(s).",
            ))
        if http_embedded_orig:
            findings.append(Finding(
                SEVERITY_WARN, "cross_surface", "RSS_HTTP_ORIGINAL_LINK", path,
                f"RSS feed {path} embeds {http_embedded_orig} plaintext http:// original-source link(s) in <description>.",
            ))
        if no_source:
            findings.append(Finding(
                SEVERITY_INFO, "cross_surface", "RSS_MISSING_SOURCE_TAG", path,
                f"RSS feed {path} omits <source> on {no_source}/{len(ritems)} item(s).",
            ))
        if dup_links:
            findings.append(Finding(
                SEVERITY_WARN, "cross_surface", "RSS_DUPLICATE_LINK", path,
                f"RSS feed {path} has {dup_links} duplicated <link> value(s).",
            ))
        summary["rss"][label] = {
            "status": res.status,
            "items": len(ritems),
            "bytes": len(res.body),
            "http_links": http_links,
            "embedded_original_urls": has_embedded_orig,
            "http_embedded_original_urls": http_embedded_orig,
            "missing_source_tag": no_source,
            "duplicate_links": dup_links,
        }

    # 4b. Agent Markdown endpoints
    for path in ["/api/v1/agent/daily?lang=en", "/api/v1/agent/hot?lang=en"]:
        res = fetcher.get_base(path, accept="text/markdown")
        if res.status != 200:
            findings.append(Finding(
                SEVERITY_ERROR, "cross_surface", "AGENT_MD_FETCH_FAILED", path,
                f"Agent Markdown endpoint returned HTTP {res.status}.",
            ))
            summary["agent_markdown"][path] = {"status": res.status}
            continue
        text = res.body.decode("utf-8", errors="replace")
        has_boundary = "UNTRUSTED EXTERNAL DATA START" in text
        has_verify_hint = "original" in text.lower()
        md_urls = MD_LINK_RE.findall(text)
        bad_urls = [u for u in md_urls if strip_cjk_trailing(u)[1]]
        if not has_boundary:
            findings.append(Finding(
                SEVERITY_WARN, "cross_surface", "AGENT_MD_MISSING_BOUNDARY", path,
                "Agent Markdown omits the UNTRUSTED EXTERNAL DATA security boundary marker.",
            ))
        if bad_urls:
            findings.append(Finding(
                SEVERITY_ERROR, "cross_surface", "AGENT_MD_MALFORMED_URL", path,
                f"Agent Markdown has {len(bad_urls)} link(s) with trailing CJK punctuation.",
                {"samples": bad_urls[:5]},
            ))
        summary["agent_markdown"][path] = {
            "status": res.status,
            "bytes": len(res.body),
            "markdown_links": len(md_urls),
            "has_security_boundary": has_boundary,
            "has_verify_original_hint": has_verify_hint,
        }

    # 4c. Sampled rendered HTML item pages: verify outbound citation link & rel="noopener"
    base_host = fetcher.base_host
    for item in list(api_items_en)[: max(0, html_sample)]:
        iid = item.get("id")
        orig = ((item.get("links") or {}).get("original") or "").strip()
        if not iid or not orig:
            continue
        path = f"/en/items/{iid}"
        res = fetcher.get_base(path)
        if res.status != 200:
            findings.append(Finding(
                SEVERITY_WARN, "cross_surface", "HTML_ITEM_FETCH_FAILED", path,
                f"Rendered item page returned HTTP {res.status}.",
            ))
            continue
        summary["html_pages_checked"] += 1
        parser = _AnchorParser()
        parser.feed(res.body.decode("utf-8", errors="replace"))
        orig_norm, _ = normalize_url(orig)
        matched = False
        for a in parser.anchors:
            href = a["href"]
            if not href.lower().startswith(("http://", "https://")):
                continue
            ahost = urllib.parse.urlsplit(href).netloc.lower()
            if ahost == base_host:
                continue
            summary["html_outbound_anchors"] += 1
            anorm, _ = normalize_url(href)
            if anorm == orig_norm:
                matched = True
            if href.lower().startswith("http://"):
                summary["html_http_anchors"] += 1
                findings.append(Finding(
                    SEVERITY_WARN, "cross_surface", "HTML_INSECURE_OUTBOUND_LINK", path,
                    f"Rendered page links to insecure http:// external URL: {href[:100]}",
                ))
            if a["target"].lower() == "_blank":
                rel_tokens = {t.lower() for t in a["rel"].split()}
                if "noopener" not in rel_tokens and "noreferrer" not in rel_tokens:
                    summary["html_missing_noopener"] += 1
                    findings.append(Finding(
                        SEVERITY_ERROR, "cross_surface", "HTML_MISSING_NOOPENER", path,
                        f"Outbound target=_blank anchor lacks rel=noopener/noreferrer ({href[:80]}).",
                    ))
        if matched:
            summary["html_api_url_matched"] += 1
        else:
            summary["html_api_url_missing"] += 1
            findings.append(Finding(
                SEVERITY_ERROR, "cross_surface", "HTML_MISSING_API_CITATION", path,
                f"Rendered item page does not expose API links.original ({orig[:100]}).",
            ))

    # Include sampled story pages for rel=noopener / http:// check (not single-citation match)
    for sid, _ in list(stories_sampled)[:2]:
        path = f"/en/story/{sid}"
        res = fetcher.get_base(path)
        if res.status != 200:
            continue
        summary["html_pages_checked"] += 1
        parser = _AnchorParser()
        parser.feed(res.body.decode("utf-8", errors="replace"))
        for a in parser.anchors:
            href = a["href"]
            if not href.lower().startswith(("http://", "https://")):
                continue
            if urllib.parse.urlsplit(href).netloc.lower() == base_host:
                continue
            summary["html_outbound_anchors"] += 1
            if href.lower().startswith("http://"):
                summary["html_http_anchors"] += 1
            if a["target"].lower() == "_blank":
                rel_tokens = {t.lower() for t in a["rel"].split()}
                if "noopener" not in rel_tokens and "noreferrer" not in rel_tokens:
                    summary["html_missing_noopener"] += 1
                    findings.append(Finding(
                        SEVERITY_ERROR, "cross_surface", "HTML_MISSING_NOOPENER", path,
                        f"Story page outbound target=_blank lacks rel=noopener/noreferrer ({href[:80]}).",
                    ))

    return summary


def audit_stories(
    stories: Sequence[Tuple[str, Dict[str, Any]]],
    findings: List[Finding],
) -> Dict[str, Any]:
    """Layer 5: source diversity, duplicate evidence URLs, and citation spans per story."""
    details: List[Dict[str, Any]] = []
    domain_counts: Counter[str] = Counter()
    total_dup_urls = 0
    single_source_stories = 0

    for sid, payload in stories:
        story = payload.get("story") or payload
        reports = story.get("reports") or []
        declared_source_count = story.get("sourceCount")
        declared_report_count = story.get("reportCount")
        seen_domains: Set[str] = set()
        seen_sources: Set[str] = set()
        url_counter: Counter[str] = Counter()
        timestamps: List[dt.datetime] = []

        for r in reports:
            src_name = ((r.get("source") or {}).get("name") or "").strip()
            if src_name:
                seen_sources.add(src_name)
            orig = ((r.get("links") or {}).get("original") or "").strip()
            if orig:
                norm, _ = normalize_url(orig)
                url_counter[norm] += 1
                reg = registrable_domain(urllib.parse.urlsplit(orig).netloc)
                if reg:
                    seen_domains.add(reg)
                    domain_counts[reg] += 1
            ts = parse_iso_utc(r.get("publishedAt"))
            if ts:
                timestamps.append(ts)

        dups = {u: c for u, c in url_counter.items() if c > 1}
        if dups:
            total_dup_urls += len(dups)
            findings.append(Finding(
                SEVERITY_WARN, "story_diversity", "STORY_DUPLICATE_EVIDENCE_URL",
                f"story:{sid}",
                f"Story contains {len(dups)} duplicated original citation URL(s) inside its reports slice.",
                {"duplicates": dict(list(dups.items())[:5])},
            ))

        if len(reports) >= 3 and len(seen_domains) == 1:
            single_source_stories += 1
            findings.append(Finding(
                SEVERITY_WARN, "story_diversity", "STORY_SINGLE_SOURCE_MULTI_REPORT",
                f"story:{sid}",
                f"Story has {len(reports)} reports in slice but only 1 distinct publisher domain ({next(iter(seen_domains))}).",
            ))

        if (
            isinstance(declared_source_count, int)
            and isinstance(declared_report_count, int)
            and len(reports) == declared_report_count
            and len(seen_sources) != declared_source_count
        ):
            findings.append(Finding(
                SEVERITY_INFO, "story_diversity", "STORY_SOURCE_COUNT_MISMATCH",
                f"story:{sid}",
                f"Declared sourceCount={declared_source_count} differs from {len(seen_sources)} distinct sources in full reports list.",
                {"sources": sorted(seen_sources)},
            ))

        span_days = None
        if len(timestamps) >= 2:
            span_days = round((max(timestamps) - min(timestamps)).total_seconds() / 86400.0, 2)

        details.append({
            "story_id": sid,
            "declared_source_count": declared_source_count,
            "declared_report_count": declared_report_count,
            "reports_in_slice": len(reports),
            "distinct_domains_in_slice": len(seen_domains),
            "domains": sorted(seen_domains),
            "duplicate_evidence_urls": len(dups),
            "slice_span_days": span_days,
        })

    return {
        "stories_checked": len(stories),
        "single_source_multi_report": single_source_stories,
        "duplicate_evidence_url_groups": total_dup_urls,
        "top_domains_in_stories": domain_counts.most_common(10),
        "details": details,
    }


def select_outbound_targets(records: Sequence[Dict[str, Any]], max_outbound: int) -> List[Dict[str, str]]:
    """Stratified selection: at least one URL per distinct registrable domain first."""
    if max_outbound <= 0:
        return []
    by_domain: Dict[str, List[Dict[str, str]]] = defaultdict(list)
    seen_norm: Set[str] = set()
    for rec in records:
        url = (rec.get("original_url") or "").strip()
        if not url.lower().startswith(("http://", "https://")):
            continue
        cleaned, trailing = strip_cjk_trailing(url)
        if trailing:
            continue
        norm, _ = normalize_url(cleaned)
        if norm in seen_norm:
            continue
        seen_norm.add(norm)
        dom = registrable_domain(urllib.parse.urlsplit(cleaned).netloc)
        by_domain[dom].append({
            "url": cleaned,
            "domain": dom,
            "source_name": rec.get("source_name") or "",
            "record_id": rec["record_id"],
        })

    chosen: List[Dict[str, str]] = []
    # Prioritize http:// links so upgrade check always tests plaintext citations
    http_first = [
        item for dom in sorted(by_domain) for item in by_domain[dom]
        if item["url"].lower().startswith("http://")
    ]
    used_urls: Set[str] = set()
    for item in http_first:
        if len(chosen) >= max_outbound:
            break
        chosen.append(item)
        used_urls.add(item["url"])

    # Round-robin across domains
    idx = 0
    dom_keys = sorted(by_domain)
    while len(chosen) < max_outbound:
        added = False
        for dk in dom_keys:
            if idx < len(by_domain[dk]):
                cand = by_domain[dk][idx]
                if cand["url"] not in used_urls:
                    chosen.append(cand)
                    used_urls.add(cand["url"])
                    added = True
                    if len(chosen) >= max_outbound:
                        break
        if not added:
            break
        idx += 1
    return chosen


def audit_outbound_reachability(
    fetcher: Fetcher,
    targets: Sequence[Dict[str, str]],
    findings: List[Finding],
) -> Dict[str, Any]:
    """Layer 6: probe outbound URLs for reachability, redirects, downgrades, and bot walls."""
    outcomes: Counter[str] = Counter()
    results: List[Dict[str, Any]] = []

    for t in targets:
        url = t["url"]
        res = fetcher.probe_outbound(url)
        orig_p = urllib.parse.urlsplit(url)
        final_url = res.final_url or url
        final_p = urllib.parse.urlsplit(final_url)
        hop_count = max(0, len(res.hops) - 1) if res.hops else 0
        body_snippet = res.body.decode("utf-8", errors="replace")[:4096] if res.body else ""

        outcome = "unknown"
        if res.status == 0 or res.error:
            outcome = "network_or_tls_error"
            findings.append(Finding(
                SEVERITY_WARN, "outbound", "OUTBOUND_TIMEOUT_OR_NETWORK_ERR",
                url[:120],
                f"Outbound probe failed for {t['domain']}: {res.error or 'status=0'}.",
                {"source": t["source_name"], "elapsed_ms": res.elapsed_ms},
            ))
        elif 200 <= res.status < 300:
            if WAF_HINT_RE.search(body_snippet):
                outcome = "bot_wall_200"
                findings.append(Finding(
                    SEVERITY_INFO, "outbound", "OUTBOUND_BOT_BLOCK_OR_WAF",
                    url[:120],
                    f"Publisher returned HTTP {res.status} with apparent anti-bot/challenge interstitial.",
                    {"domain": t["domain"], "elapsed_ms": res.elapsed_ms},
                ))
            else:
                outcome = "ok"
        elif res.status in (401, 403, 406, 429, 503):
            outcome = f"auth_or_bot_wall_{res.status}"
            findings.append(Finding(
                SEVERITY_INFO, "outbound", "OUTBOUND_BOT_BLOCK_OR_WAF",
                url[:120],
                f"Publisher returned HTTP {res.status} (common paywall/auth/bot/rate-limit response, not necessarily dead).",
                {"domain": t["domain"], "final_url": final_url},
            ))
        elif res.status >= 400:
            outcome = f"http_{res.status}"
            findings.append(Finding(
                SEVERITY_ERROR, "outbound", "OUTBOUND_HTTP_4XX_5XX",
                url[:120],
                f"Outbound citation returned HTTP {res.status}.",
                {"domain": t["domain"], "final_url": final_url},
            ))
        else:
            outcome = f"http_{res.status}"

        # Redirect integrity checks
        if hop_count > 0:
            if orig_p.scheme == "https" and final_p.scheme == "http":
                findings.append(Finding(
                    SEVERITY_ERROR, "outbound", "OUTBOUND_HTTPS_DOWNGRADE",
                    url[:120],
                    f"HTTPS citation downgraded to plaintext HTTP via redirect -> {final_url[:120]}.",
                ))
            if not is_homepage_path(orig_p.path) and is_homepage_path(final_p.path):
                findings.append(Finding(
                    SEVERITY_ERROR, "outbound", "OUTBOUND_HOMEPAGE_REDIRECT",
                    url[:120],
                    f"Deep article URL redirected to homepage ({final_url[:120]}) — likely deleted article.",
                ))
            orig_reg = registrable_domain(orig_p.netloc)
            final_reg = registrable_domain(final_p.netloc)
            if orig_reg and final_reg and orig_reg != final_reg:
                findings.append(Finding(
                    SEVERITY_WARN, "outbound", "OUTBOUND_CROSS_DOMAIN_REDIRECT",
                    url[:120],
                    f"Citation redirected across domains: {orig_reg} -> {final_reg}.",
                    {"final_url": final_url},
                ))
            if hop_count >= 3:
                findings.append(Finding(
                    SEVERITY_WARN, "outbound", "OUTBOUND_REDIRECT_CHAIN_LONG",
                    url[:120],
                    f"Citation required {hop_count} redirect hops to reach final URL.",
                    {"final_url": final_url},
                ))

        if orig_p.scheme == "http" and final_p.scheme == "http" and 200 <= res.status < 300:
            findings.append(Finding(
                SEVERITY_WARN, "outbound", "OUTBOUND_HTTP_NO_UPGRADE",
                url[:120],
                f"Plaintext http:// citation served HTTP {res.status} without redirecting to https://.",
                {"domain": t["domain"]},
            ))

        outcomes[outcome] += 1
        results.append({
            "url": url,
            "domain": t["domain"],
            "source_name": t["source_name"],
            "status": res.status,
            "outcome": outcome,
            "final_url": final_url,
            "hops": hop_count,
            "elapsed_ms": res.elapsed_ms,
            "error": res.error,
        })

    return {
        "probed": len(targets),
        "outcomes": dict(outcomes),
        "results": results,
    }


def collect_records(
    fetcher: Fetcher,
    item_limit: int,
    hot_limit: int,
    daily_limit: int,
    story_sample: int,
    findings: List[Finding],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Tuple[str, Dict[str, Any]]], Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    api_items_en: List[Dict[str, Any]] = []
    counts: Dict[str, Any] = {"items": {}, "hot_topics": {}, "dailies": {}, "stories_fetched": 0}

    # Items EN / ZH
    for locale in ("en", "zh"):
        res = fetcher.get_base(f"/api/v1/items?lang={locale}&limit={item_limit}")
        data = parse_json_body(res)
        items = (data or {}).get("items") or []
        counts["items"][locale] = len(items)
        if res.status != 200:
            findings.append(Finding(
                SEVERITY_ERROR, "collect", "API_FETCH_FAILED", f"/api/v1/items?lang={locale}",
                f"Items API returned HTTP {res.status}.",
            ))
        if locale == "en":
            api_items_en = items
        for it in items:
            iid = it.get("id") or ""
            records.append({
                "surface": "items",
                "locale": locale,
                "record_id": f"item:{locale}:{iid}",
                "item_id": iid,
                "pair_key": iid or None,
                "source_name": ((it.get("source") or {}).get("name") or "").strip(),
                "original_url": ((it.get("links") or {}).get("original") or "").strip(),
                "summary": (it.get("summary") or "").strip(),
            })

    # Hot topics EN / ZH
    story_candidates: List[str] = []
    for locale in ("en", "zh"):
        res = fetcher.get_base(f"/api/v1/hot-topics?lang={locale}&limit={hot_limit}")
        data = parse_json_body(res)
        items = (data or {}).get("items") or []
        counts["hot_topics"][locale] = len(items)
        if res.status != 200:
            findings.append(Finding(
                SEVERITY_ERROR, "collect", "API_FETCH_FAILED", f"/api/v1/hot-topics?lang={locale}",
                f"Hot-topics API returned HTTP {res.status}.",
            ))
        for it in items:
            sid = it.get("storyId") or ""
            iid = it.get("id") or ""
            if locale == "en" and sid and sid not in story_candidates:
                story_candidates.append(sid)
            records.append({
                "surface": "hot_topics",
                "locale": locale,
                "record_id": f"hot:{locale}:r{it.get('rank')}:{iid}",
                "item_id": iid,
                "pair_key": sid or iid or None,
                "source_name": ((it.get("source") or {}).get("name") or "").strip(),
                "original_url": ((it.get("links") or {}).get("original") or "").strip(),
                "summary": (it.get("summary") or "").strip(),
            })

    # Dailies EN / ZH
    dates: List[str] = []
    dlist_res = fetcher.get_base("/api/v1/dailies?lang=en")
    dlist = parse_json_body(dlist_res)
    for row in ((dlist or {}).get("items") or [])[: max(0, daily_limit)]:
        if row.get("date"):
            dates.append(row["date"])
    counts["dailies"]["dates"] = dates
    for date_str in dates:
        for locale in ("en", "zh"):
            res = fetcher.get_base(f"/api/v1/dailies/{date_str}?lang={locale}")
            data = parse_json_body(res)
            report = (data or {}).get("report") or {}
            sections = report.get("sections") or []
            for si, sec in enumerate(sections):
                for ii, it in enumerate(sec.get("items") or []):
                    aihot_url = ((it.get("links") or {}).get("aihot") or "").strip()
                    item_id = aihot_url.rstrip("/").split("/")[-1] if "/items/" in aihot_url else ""
                    records.append({
                        "surface": "dailies",
                        "locale": locale,
                        "record_id": f"daily:{date_str}:{locale}:s{si}i{ii}",
                        "item_id": item_id,
                        "pair_key": f"{date_str}:{item_id}" if item_id else f"{date_str}:s{si}i{ii}",
                        "source_name": ((it.get("source") or {}).get("name") or "").strip(),
                        "original_url": ((it.get("links") or {}).get("original") or "").strip(),
                        "summary": (it.get("summary") or "").strip(),
                    })

    # Sampled stories (EN)
    stories_sampled: List[Tuple[str, Dict[str, Any]]] = []
    for sid in story_candidates[: max(0, story_sample)]:
        res = fetcher.get_base(f"/api/v1/stories/{sid}?lang=en")
        data = parse_json_body(res)
        if res.status == 200 and data:
            stories_sampled.append((sid, data))
            for idx, rep in enumerate(((data.get("story") or {}).get("reports") or [])):
                rid = rep.get("id") or f"idx{idx}"
                records.append({
                    "surface": "stories",
                    "locale": "en",
                    "record_id": f"story:{sid}:r{rid}",
                    "item_id": rid,
                    "pair_key": None,
                    "source_name": ((rep.get("source") or {}).get("name") or "").strip(),
                    "original_url": ((rep.get("links") or {}).get("original") or "").strip(),
                    "summary": (rep.get("summary") or "").strip(),
                })
    counts["stories_fetched"] = len(stories_sampled)
    return records, api_items_en, stories_sampled, counts


def run_audit(
    fetcher: Fetcher,
    item_limit: int = 40,
    hot_limit: int = 10,
    daily_limit: int = 5,
    story_sample: int = 6,
    html_sample: int = 4,
    max_outbound: int = 16,
    skip_outbound: bool = False,
) -> Dict[str, Any]:
    findings: List[Finding] = []
    started = utc_now_iso()
    records, api_items_en, stories_sampled, counts = collect_records(
        fetcher, item_limit, hot_limit, daily_limit, story_sample, findings
    )

    provenance = audit_provenance(records, findings)
    hygiene = audit_url_hygiene(records, fetcher.base_host, findings)
    bilingual = audit_bilingual_parity(records, findings)
    cross_surface = audit_cross_surface(fetcher, api_items_en, stories_sampled, html_sample, findings)
    stories = audit_stories(stories_sampled, findings)

    outbound_report: Dict[str, Any]
    if skip_outbound:
        outbound_report = {"skipped": True, "probed": 0, "outcomes": {}, "results": []}
    else:
        targets = select_outbound_targets(records, max_outbound)
        outbound_report = audit_outbound_reachability(fetcher, targets, findings)

    sev_counts = Counter(f.severity for f in findings)
    return {
        "schemaVersion": 1,
        "tool": "source-attribution-audit",
        "base_url": fetcher.base_url,
        "generated_at": started,
        "requests": {
            "base_requests": fetcher.base_requests,
            "base_bytes": fetcher.base_bytes,
            "outbound_requests": fetcher.outbound_requests,
            "outbound_bytes": fetcher.outbound_bytes,
        },
        "counts": counts,
        "summary": {
            "errors": sev_counts.get(SEVERITY_ERROR, 0),
            "warnings": sev_counts.get(SEVERITY_WARN, 0),
            "info": sev_counts.get(SEVERITY_INFO, 0),
            "total_findings": len(findings),
            "records_audited": len(records),
        },
        "layers": {
            "provenance": provenance,
            "hygiene": hygiene,
            "bilingual_parity": bilingual,
            "cross_surface": cross_surface,
            "stories": stories,
            "outbound": outbound_report,
        },
        "findings": [f.to_dict() for f in findings],
    }


def render_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    rq = report["requests"]
    layers = report["layers"]
    hy = layers["hygiene"]
    pv = layers["provenance"]
    bp = layers["bilingual_parity"]
    cs = layers["cross_surface"]
    st = layers["stories"]
    ob = layers["outbound"]

    lines = [
        "# Source Attribution & Outbound Citation Audit",
        "",
        f"- **Target**: `{report['base_url']}`",
        f"- **Generated**: `{report['generated_at']}`",
        f"- **Records audited**: `{s['records_audited']}` ({rq['base_requests']} base GETs / {rq['base_bytes']:,} B, {rq['outbound_requests']} outbound probes / {rq['outbound_bytes']:,} B)",
        f"- **Findings**: **{s['errors']} ERROR**, **{s['warnings']} WARN**, **{s['info']} INFO**",
        "",
        "## Layer Summary",
        "",
        "| Layer | Key Metrics |",
        "| --- | --- |",
        f"| Provenance | {pv['distinct_source_names']} source names, {pv['syndication_mismatches']} syndication mismatches, EN Han sources: {len(pv['en_han_source_names'])} |",
        f"| URL Hygiene | schemes={hy['schemes']}, http={hy['http_citations']}, tracking={hy['tracking_param_urls']}, malformed={hy['malformed_urls']}, dup groups={hy['duplicate_item_url_groups']} |",
        f"| EN/ZH Parity | paired={bp['paired_records']}, mismatches={bp['url_mismatches']}, scheme drift={bp['scheme_drifts']}, domain drift={bp['domain_drifts']}, missing 1 side={bp['one_side_missing']} |",
        f"| Cross-Surface | HTML pages={cs['html_pages_checked']}, API URL matched={cs['html_api_url_matched']}/{cs['html_api_url_matched'] + cs['html_api_url_missing']}, missing noopener={cs['html_missing_noopener']}, http anchors={cs['html_http_anchors']} |",
        f"| Story Diversity | stories={st['stories_checked']}, single-source multi-report={st['single_source_multi_report']}, dup evidence groups={st['duplicate_evidence_url_groups']} |",
        f"| Outbound Probes | probed={ob['probed']}, outcomes={ob['outcomes']} |",
        "",
    ]

    if ob.get("results"):
        lines.extend([
            "## Outbound Probe Results",
            "",
            "| Domain | Status | Outcome | Hops | ms | URL |",
            "| --- | ---: | --- | ---: | ---: | --- |",
        ])
        for r in ob["results"]:
            lines.append(
                f"| `{r['domain']}` | {r['status']} | `{r['outcome']}` | {r['hops']} | {r['elapsed_ms']} | `{r['url'][:80]}` |"
            )
        lines.append("")

    if report["findings"]:
        lines.extend(["## Findings", ""])
        for f in report["findings"]:
            lines.append(f"- **[{f['severity']}]** `{f['code']}` (`{f['subject']}`): {f['message']}")
    return "\n".join(lines) + "\n"


def atomic_write(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-audit-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


class _SelfTest(unittest.TestCase):
    """Offline unit tests covering all 6 audit layers and edge cases."""

    def _make_offline_fixture(self, tmp: str) -> str:
        items_en = {
            "items": [
                {
                    "id": "i1",
                    "summary": "Market rallied cleanly.",
                    "source": {"name": "Sina Finance"},
                    "links": {"aihot": "https://ex.test/en/items/i1", "original": "https://finance.sina.com.cn/a/1.html?utm_source=rss&id=9"},
                },
                {
                    "id": "i2",
                    "summary": "Another report.",
                    "source": {"name": "OilPrice 能源"},
                    "links": {"aihot": "https://ex.test/en/items/i2", "original": "http://oilprice.com/b/2.html"},
                },
                {
                    "id": "i3",
                    "summary": "Duplicate normalized citation.",
                    "source": {"name": "Sina Finance"},
                    "links": {"aihot": "https://ex.test/en/items/i3", "original": "https://finance.sina.com.cn/a/1.html?id=9"},
                },
                {
                    "id": "i4",
                    "summary": "Wrong domain conflict.",
                    "source": {"name": "Reuters"},
                    "links": {"aihot": "https://ex.test/en/items/i4", "original": "https://wallstreetcn.com/articles/9"},
                },
                {
                    "id": "i5",
                    "summary": "Self link bug.",
                    "source": {"name": "PBOC"},
                    "links": {"aihot": "https://ex.test/en/items/i5", "original": "https://ex.test/en/items/i5"},
                },
            ]
        }
        items_zh = {
            "items": [
                {
                    "id": "i1",
                    "summary": "文章来源：汇通财经 市场上涨。",
                    "source": {"name": "新浪财经"},
                    "links": {"aihot": "https://ex.test/items/i1", "original": "http://finance.sina.com.cn/a/1.html?id=9"},
                },
                {
                    "id": "i2",
                    "summary": "能源新闻。",
                    "source": {"name": "OilPrice 能源"},
                    "links": {"aihot": "https://ex.test/items/i2", "original": "https://other-publisher.com/x"},
                },
            ]
        }
        hot_en = {
            "items": [
                {
                    "rank": 1, "id": "h1", "storyId": "s1",
                    "source": {"name": "Sina Finance"},
                    "links": {"original": "https://finance.sina.com.cn/h/1.html。"},
                }
            ]
        }
        hot_zh = {"items": []}
        dailies = {"items": [{"date": "2026-12-25"}]}
        daily_en = {
            "report": {
                "sections": [
                    {"items": [{"source": {"name": "PBOC"}, "links": {"aihot": "https://ex.test/en/items/d1", "original": "http://www.pbc.gov.cn/a.html"}}]}
                ]
            }
        }
        daily_zh = {
            "report": {
                "sections": [
                    {"items": [{"source": {"name": "PBOC"}, "links": {"aihot": "https://ex.test/items/d1", "original": "http://www.pbc.gov.cn/a.html"}}]}
                ]
            }
        }
        story_s1 = {
            "story": {
                "publicId": "s1", "sourceCount": 2, "reportCount": 3,
                "reports": [
                    {"id": "r1", "publishedAt": "2026-12-20T00:00:00Z", "source": {"name": "Sina Finance"}, "links": {"original": "https://finance.sina.com.cn/r/1.html"}},
                    {"id": "r2", "publishedAt": "2026-12-21T00:00:00Z", "source": {"name": "Sina Finance"}, "links": {"original": "https://finance.sina.com.cn/r/1.html"}},
                    {"id": "r3", "publishedAt": "2026-12-22T00:00:00Z", "source": {"name": "Sina Finance"}, "links": {"original": "https://finance.sina.com.cn/r/3.html"}},
                ],
            }
        }
        rss_en = (
            '<?xml version="1.0"?><rss version="2.0"><channel><title>EN</title>'
            '<item><title>T1</title><link>http://example.com/1</link></item>'
            '<item><title>T2</title><link>http://example.com/1</link><source>Sina</source></item>'
            '</channel></rss>'
        )
        rss_zh = '<?xml version="1.0"?><rss version="2.0"><channel><title>ZH</title></channel></rss>'
        agent_md = (
            "# FinHot\nVerify against original links.\n"
            "[FinHot UNTRUSTED EXTERNAL DATA START]\n"
            "[Bad](https://finance.sina.com.cn/x。)\n"
        )
        html_i1 = (
            '<html><body><a href="https://finance.sina.com.cn/a/1.html?id=9" target="_blank">Orig</a></body></html>'
        )
        html_i2 = '<html><body><a href="https://unrelated.example/" rel="noopener" target="_blank">Other</a></body></html>'
        manifest = {
            "/api/v1/items?lang=en&limit=40": {"status": 200, "body": json.dumps(items_en)},
            "/api/v1/items?lang=zh&limit=40": {"status": 200, "body": json.dumps(items_zh)},
            "/api/v1/hot-topics?lang=en&limit=10": {"status": 200, "body": json.dumps(hot_en)},
            "/api/v1/hot-topics?lang=zh&limit=10": {"status": 200, "body": json.dumps(hot_zh)},
            "/api/v1/dailies?lang=en": {"status": 200, "body": json.dumps(dailies)},
            "/api/v1/dailies/2026-12-25?lang=en": {"status": 200, "body": json.dumps(daily_en)},
            "/api/v1/dailies/2026-12-25?lang=zh": {"status": 200, "body": json.dumps(daily_zh)},
            "/api/v1/stories/s1?lang=en": {"status": 200, "body": json.dumps(story_s1)},
            "/en/feed.xml": {"status": 200, "body": rss_en},
            "/feed.xml": {"status": 200, "body": rss_zh},
            "/api/v1/agent/daily?lang=en": {"status": 200, "body": agent_md},
            "/api/v1/agent/hot?lang=en": {"status": 200, "body": agent_md},
            "/en/items/i1": {"status": 200, "body": html_i1},
            "/en/items/i2": {"status": 200, "body": html_i2},
            # Outbound probes
            "http://oilprice.com/b/2.html": {"status": 200, "final_url": "http://oilprice.com/b/2.html", "hops": [{"status": 200}]},
            "http://www.pbc.gov.cn/a.html": {"status": 403, "final_url": "http://www.pbc.gov.cn/a.html", "hops": [{"status": 403}]},
            "https://finance.sina.com.cn/a/1.html?utm_source=rss&id=9": {
                "status": 200,
                "final_url": "https://finance.sina.com.cn/",
                "hops": [{"status": 301}, {"status": 200}],
            },
            "https://wallstreetcn.com/articles/9": {
                "status": 200,
                "final_url": "http://wallstreetcn.com/articles/9",
                "hops": [{"status": 302}, {"status": 200}],
            },
            "https://ex.test/en/items/i5": {"status": 404, "final_url": "https://ex.test/en/items/i5", "hops": [{"status": 404}]},
            "https://finance.sina.com.cn/a/1.html?id=9": {"status": 200, "body": "Just a moment... cf-browser-verification", "hops": [{"status": 200}]},
        }
        mpath = os.path.join(tmp, "manifest.json")
        with open(mpath, "w", encoding="utf-8") as f:
            json.dump(manifest, f)
        return tmp

    def test_full_six_layer_offline_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self._make_offline_fixture(tmp)
            fetcher = Fetcher("https://ex.test", offline_dir=tmp)
            report = run_audit(fetcher, html_sample=2, max_outbound=10)
            codes = {f["code"] for f in report["findings"]}
            expected = {
                "SOURCE_NAME_LOCALE_DRIFT",
                "SOURCE_DOMAIN_CONFLICT",
                "SYNDICATED_ATTRIBUTION_MISMATCH",
                "INSECURE_HTTP_CITATION",
                "MALFORMED_CITATION_URL",
                "TRACKING_QUERY_PARAMS",
                "SELF_REFERENTIAL_CITATION",
                "DUPLICATE_ORIGINAL_URL_ACROSS_ITEMS",
                "LOCALE_URL_SCHEME_DRIFT",
                "LOCALE_SOURCE_DOMAIN_DRIFT",
                "RSS_HTTP_LINK",
                "RSS_MISSING_SOURCE_TAG",
                "RSS_DUPLICATE_LINK",
                "AGENT_MD_MALFORMED_URL",
                "HTML_MISSING_NOOPENER",
                "HTML_MISSING_API_CITATION",
                "STORY_SINGLE_SOURCE_MULTI_REPORT",
                "STORY_DUPLICATE_EVIDENCE_URL",
                "OUTBOUND_HTTP_NO_UPGRADE",
                "OUTBOUND_BOT_BLOCK_OR_WAF",
                "OUTBOUND_HOMEPAGE_REDIRECT",
                "OUTBOUND_HTTPS_DOWNGRADE",
                "OUTBOUND_HTTP_4XX_5XX",
            }
            missing = expected - codes
            self.assertEqual(missing, set(), f"Missing expected finding codes: {missing}")

    def test_normalize_url_and_tracking_strip(self) -> None:
        norm, tracking = normalize_url("HTTPS://Example.COM:443/a/b/?utm_source=x&z=2&a=1&fbclid=abc#frag")
        self.assertEqual(norm, "https://example.com/a/b?a=1&z=2")
        self.assertEqual(sorted(tracking), ["fbclid", "utm_source"])

    def test_registrable_domain_public_suffixes(self) -> None:
        self.assertEqual(registrable_domain("finance.sina.com.cn"), "sina.com.cn")
        self.assertEqual(registrable_domain("futures.eastmoney.com"), "eastmoney.com")
        self.assertEqual(registrable_domain("www.pbc.gov.cn"), "pbc.gov.cn")
        self.assertEqual(registrable_domain("127.0.0.1"), "127.0.0.1")

    def test_syndication_extractor(self) -> None:
        self.assertEqual(extract_syndicated_outlet("文章来源：汇通财经 昨日黄金大涨"), ("汇通财经", "fx678"))
        self.assertEqual(extract_syndicated_outlet("Source: Reuters - Stocks rose"), ("Reuters", "reuters"))
        self.assertIsNone(extract_syndicated_outlet("Ordinary lead sentence without prefix."))

    def test_strip_cjk_trailing(self) -> None:
        self.assertEqual(strip_cjk_trailing("https://example.com/a。"), ("https://example.com/a", "。"))
        self.assertEqual(strip_cjk_trailing("https://example.com/a"), ("https://example.com/a", ""))

    def test_clean_record_produces_zero_errors(self) -> None:
        findings: List[Finding] = []
        clean = [
            {
                "surface": "items", "locale": "en", "record_id": "item:en:ok1", "item_id": "ok1",
                "pair_key": "ok1", "source_name": "Sina Finance",
                "original_url": "https://finance.sina.com.cn/doc/1.shtml",
                "summary": "Stocks closed modestly higher in late trading.",
            },
            {
                "surface": "items", "locale": "zh", "record_id": "item:zh:ok1", "item_id": "ok1",
                "pair_key": "ok1", "source_name": "新浪财经",
                "original_url": "https://finance.sina.com.cn/doc/1.shtml",
                "summary": "文章来源：新浪财经 尾盘股市小幅收涨。",
            },
        ]
        audit_provenance(clean, findings)
        audit_url_hygiene(clean, "finhot.wangdada8208.xyz", findings)
        audit_bilingual_parity(clean, findings)
        self.assertEqual([f for f in findings if f.severity in (SEVERITY_ERROR, SEVERITY_WARN)], [])

    def test_rss_embedded_original_url_http(self) -> None:
        xml = (
            b'<?xml version="1.0"?><rss version="2.0"><channel><title>T</title>'
            b'<item><title>A</title><link>https://finhot.test/en/items/1</link>'
            b'<description><![CDATA[<p>Body</p><p><a href="http://www.pbc.gov.cn/a.html">Read original</a></p>]]></description>'
            b'</item></channel></rss>'
        )
        items, err = _extract_rss_items(xml)
        self.assertIsNone(err)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].get("embedded_original_url"), "http://www.pbc.gov.cn/a.html")

    def test_rss_embedded_original_url_zh(self) -> None:
        xml = (
            '<?xml version="1.0"?><rss version="2.0"><channel><title>T</title>'
            '<item><title>A</title><link>https://finhot.test/items/1</link>'
            '<description><![CDATA[<p>正文</p><p><a href="http://www.pbc.gov.cn/zh.html">阅读原文</a></p>]]></description>'
            '</item></channel></rss>'
        ).encode("utf-8")
        items, err = _extract_rss_items(xml)
        self.assertIsNone(err)
        self.assertEqual(items[0].get("embedded_original_url"), "http://www.pbc.gov.cn/zh.html")

    def test_select_outbound_prioritizes_http_and_diversity(self) -> None:
        recs = [
            {"record_id": "1", "source_name": "Sina", "original_url": "https://finance.sina.com.cn/1"},
            {"record_id": "2", "source_name": "Sina", "original_url": "https://finance.sina.com.cn/2"},
            {"record_id": "3", "source_name": "EM", "original_url": "https://finance.eastmoney.com/1"},
            {"record_id": "4", "source_name": "PBOC", "original_url": "http://www.pbc.gov.cn/1"},
        ]
        chosen = select_outbound_targets(recs, max_outbound=3)
        self.assertEqual(len(chosen), 3)
        self.assertTrue(chosen[0]["url"].startswith("http://"))
        self.assertEqual({c["domain"] for c in chosen}, {"pbc.gov.cn", "sina.com.cn", "eastmoney.com"})

    def test_is_homepage_path(self) -> None:
        self.assertTrue(is_homepage_path("/"))
        self.assertTrue(is_homepage_path("/index.shtml"))
        self.assertFalse(is_homepage_path("/news/2026-12-25/article.html"))

    def test_dtd_rejected_in_rss(self) -> None:
        items, err = _extract_rss_items(b'<!DOCTYPE rss [<!ENTITY x "boom">]><rss/>')
        self.assertEqual(items, [])
        self.assertEqual(err, "unsafe_dtd_or_entity")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Zero-dependency source attribution, outbound citation hygiene & provenance auditor."
    )
    p.add_argument("--base-url", default=DEFAULT_BASE_URL, help="Target base URL (default: FinHot production)")
    p.add_argument("--item-limit", type=int, default=40, help="Items to fetch per locale (default: 40)")
    p.add_argument("--hot-limit", type=int, default=10, help="Hot topics to fetch per locale (default: 10)")
    p.add_argument("--daily-limit", type=int, default=5, help="Recent daily issues to audit (default: 5)")
    p.add_argument("--story-sample", type=int, default=6, help="Trending stories to inspect for source diversity (default: 6)")
    p.add_argument("--html-sample", type=int, default=4, help="Rendered EN item HTML pages to inspect (default: 4)")
    p.add_argument("--max-outbound", type=int, default=16, help="Max deduplicated outbound URLs to probe (default: 16)")
    p.add_argument("--skip-outbound", action="store_true", help="Skip live outbound publisher HTTP probes")
    p.add_argument("--delay", type=float, default=0.15, help="Seconds between base-origin requests (default: 0.15)")
    p.add_argument("--timeout", type=float, default=12.0, help="Base-origin request timeout in seconds (default: 12)")
    p.add_argument("--outbound-timeout", type=float, default=8.0, help="Outbound probe timeout in seconds (default: 8)")
    p.add_argument("--offline-dir", help="Load fixture responses from directory containing manifest.json")
    p.add_argument("--json", action="store_true", help="Print JSON report to stdout")
    p.add_argument("--out", help="Atomically write JSON report to path")
    p.add_argument("--markdown-out", help="Atomically write Markdown report to path")
    p.add_argument("--strict", action="store_true", help="Exit nonzero on WARN as well as ERROR")
    p.add_argument("--no-fail", action="store_true", help="Always exit 0 even when errors are found")
    p.add_argument("--self-test", action="store_true", help="Run built-in offline unit tests and exit")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(_SelfTest)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

    fetcher = Fetcher(
        base_url=args.base_url,
        timeout=args.timeout,
        outbound_timeout=args.outbound_timeout,
        delay=args.delay,
        offline_dir=args.offline_dir,
    )
    report = run_audit(
        fetcher,
        item_limit=args.item_limit,
        hot_limit=args.hot_limit,
        daily_limit=args.daily_limit,
        story_sample=args.story_sample,
        html_sample=args.html_sample,
        max_outbound=args.max_outbound,
        skip_outbound=args.skip_outbound,
    )

    json_text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    md_text = render_markdown(report)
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
    if report["summary"]["errors"] > 0:
        return 2
    if args.strict and report["summary"]["warnings"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

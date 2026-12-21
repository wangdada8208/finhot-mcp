#!/usr/bin/env python3
"""Audit RFC 9309 robots.txt, sitemap index/child XMLs, and bilingual hreflang symmetry.

Zero dependencies (Python 3.8+ standard library only). This read-only auditor
validates crawlability and sitemap hygiene across the entire site:
  1. RFC 9309 robots.txt parsing and matching (User-agent group merging,
     longest-match octet precedence, Allow-wins-on-tie, '*' and '$' wildcards,
     empty Disallow no-op, UTF-8 BOM stripping, 500 KiB size check, and
     duplicate Sitemap declaration checks).
  2. robots.txt <-> <sitemapindex> parity check (missing or orphan child
     sitemaps) plus optional allow/disallow path assertions.
  3. Per-sitemap and cross-sitemap URL hygiene: XML namespace and DTD rejection,
     50,000-URL and 50 MiB limits, HTTPS/host/fragment checks, within-sitemap
     and cross-sitemap duplicate <loc> detection, ISO-8601 lastmod validation,
     future-date detection, and freshness statistics.
  4. robots.txt vs. sitemap contradiction check: tests every single <url><loc>
     against the parsed RFC 9309 rules (for '*' and any --bot agents).
  5. Corpus-wide bilingual xhtml:link rel="alternate" integrity: self-reference,
     in-corpus target reachability, reciprocal links, x-default consistency,
     duplicate hreflang codes, /en path-vs-hreflang alignment, and unpaired URL
     counts per child sitemap.
  6. Optional bounded --probe-sample live check (manual redirect detection,
     HTTP 200 verification, X-Robots-Tag and HTML meta robots noindex checks).

Supports --offline-dir for deterministic offline CI/unit-test runs. It never
modifies remote state or prints credentials.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html.parser
import http.client
import json
import os
import random
import re
import socket
import statistics
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

DEFAULT_BASE = "https://finhot.wangdada8208.xyz"
DEFAULT_ROBOTS_PATH = "/robots.txt"
DEFAULT_SITEMAP_INDEX = "/sitemap.xml"
USER_AGENT = "finhot-mcp-sitemap-robots-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

SITEMAP_NS = "http://www.sitemaps.org/schemas/sitemap/0.9"
XHTML_NS = "http://www.w3.org/1999/xhtml"

ROBOTS_MAX_BYTES = 500 * 1024
SITEMAP_MAX_BYTES = 50 * 1024 * 1024
SITEMAP_MAX_URLS = 50_000
MAX_HTTP_BYTES = 20 * 1024 * 1024
HTML_HEAD_READ_BYTES = 64 * 1024
FUTURE_TOLERANCE_HOURS = 24

DEFAULT_FINHOT_ALLOW = ("/api/v1/hot-topics", "/api/mcp", "/", "/en", "/zh")
DEFAULT_FINHOT_DISALLOW = (
    "/api/internal/health",
    "/admin/",
    "/starred",
    "/en/starred",
    "/feedback",
    "/en/feedback",
)

DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ISO_DT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})$"
)
XML_DTD_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
PERCENT_ESCAPE_RE = re.compile(r"%([0-9a-fA-F]{2})")
UNRESERVED_BYTES = set(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)


@dataclass(frozen=True)
class RobotsRule:
    directive: str  # "allow" or "disallow"
    pattern: str
    raw_pattern: str
    line_no: int
    group_agents: Tuple[str, ...]


@dataclass
class RobotsDocument:
    groups: List[Tuple[List[str], List[RobotsRule]]] = field(default_factory=list)
    sitemaps: List[str] = field(default_factory=list)
    duplicate_sitemaps: List[str] = field(default_factory=list)
    crawl_delays: Dict[str, str] = field(default_factory=dict)
    unknown_directives: List[Dict[str, Any]] = field(default_factory=list)
    orphan_rules: List[Dict[str, Any]] = field(default_factory=list)
    had_bom: bool = False
    byte_length: int = 0

    def _select_rules(self, user_agent: str) -> Tuple[Optional[str], List[RobotsRule]]:
        """Select and merge matching RFC 9309 groups for user_agent."""
        target = user_agent.strip().lower()
        # Extract product token prefix per RFC 9309 §2.2.1
        product_match = re.match(r"^[a-zA-Z_-]+", target)
        target_token = product_match.group(0).lower() if product_match else target

        best_len = 0
        matched_groups: List[Tuple[str, List[RobotsRule]]] = []
        wildcard_rules: List[RobotsRule] = []

        for agents, rules in self.groups:
            group_best_len = 0
            group_matched_agent = None
            has_wildcard = False
            for agent in agents:
                a_norm = agent.strip().lower()
                if a_norm == "*":
                    has_wildcard = True
                    continue
                if a_norm and (
                    target_token.startswith(a_norm) or target.startswith(a_norm)
                ):
                    if len(a_norm) > group_best_len:
                        group_best_len = len(a_norm)
                        group_matched_agent = a_norm
            if group_best_len > 0 and group_matched_agent is not None:
                if group_best_len > best_len:
                    best_len = group_best_len
                    matched_groups = [(group_matched_agent, rules)]
                elif group_best_len == best_len:
                    matched_groups.append((group_matched_agent, rules))
            elif has_wildcard:
                wildcard_rules.extend(rules)

        if matched_groups:
            merged: List[RobotsRule] = []
            for _, rules in matched_groups:
                merged.extend(rules)
            return matched_groups[0][0], merged
        if wildcard_rules:
            return "*", wildcard_rules
        return None, []

    def evaluate(
        self, path_or_url: str, user_agent: str = "*"
    ) -> Tuple[bool, Optional[RobotsRule], Optional[str]]:
        """Evaluate whether user_agent may fetch path_or_url under RFC 9309."""
        path = _extract_robots_target(path_or_url)
        matched_agent, rules = self._select_rules(user_agent)
        if not rules:
            return True, None, matched_agent

        best_rule: Optional[RobotsRule] = None
        best_len = -1
        for rule in rules:
            if not rule.pattern:
                # RFC 9309: empty Disallow/Allow matches nothing
                continue
            if _rfc9309_match(rule.pattern, path):
                plen = len(rule.pattern.encode("utf-8"))
                if plen > best_len:
                    best_len = plen
                    best_rule = rule
                elif (
                    plen == best_len
                    and rule.directive == "allow"
                    and best_rule is not None
                    and best_rule.directive == "disallow"
                ):
                    # RFC 9309 §2.2.2: Allow wins on equal-length tie
                    best_rule = rule

        if best_rule is None:
            return True, None, matched_agent
        return best_rule.directive == "allow", best_rule, matched_agent


def _normalize_robots_pattern(pattern: str) -> str:
    """Normalize percent-encoding case and preserve RFC 9309 wildcards."""
    def repl(match: re.Match[str]) -> str:
        hex_pair = match.group(1).upper()
        b = int(hex_pair, 16)
        if b in UNRESERVED_BYTES:
            return chr(b)
        return "%" + hex_pair

    collapsed = PERCENT_ESCAPE_RE.sub(repl, pattern)
    # Collapse consecutive '*' to keep matching linear and canonical
    # while preserving pattern specificity only if we track raw separately.
    return collapsed


def _extract_robots_target(path_or_url: str) -> str:
    """Return normalized path[?query] starting with '/' for RFC 9309 matching."""
    parsed = urllib.parse.urlsplit(path_or_url)
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    target = path + ("?" + parsed.query if parsed.query else "")
    return _normalize_robots_pattern(target)


def _rfc9309_match(pattern: str, target: str) -> bool:
    """Match an RFC 9309 rule pattern against target using '*' and trailing '$'."""
    end_anchored = pattern.endswith("$")
    pat = pattern[:-1] if end_anchored else pattern
    pat_len = len(pat)
    tgt_len = len(target)

    # Classic linear-time two-pointer wildcard matcher (backtracks only to last '*')
    pi = 0
    ti = 0
    star_pi = -1
    star_ti = -1

    while ti < tgt_len:
        if not end_anchored and pi == pat_len:
            return True
        if pi < pat_len and pat[pi] == target[ti]:
            pi += 1
            ti += 1
        elif pi < pat_len and pat[pi] == "*":
            star_pi = pi
            star_ti = ti
            pi += 1
        elif star_pi != -1:
            pi = star_pi + 1
            star_ti += 1
            ti = star_ti
        else:
            return False

    while pi < pat_len and pat[pi] == "*":
        pi += 1

    return pi == pat_len


def parse_robots_txt(raw_bytes: bytes) -> RobotsDocument:
    """Parse robots.txt bytes according to RFC 9309."""
    doc = RobotsDocument(byte_length=len(raw_bytes))
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        doc.had_bom = True
        raw_bytes = raw_bytes[3:]

    text = raw_bytes.decode("utf-8", errors="replace")
    lines = re.split(r"\r\n|\r|\n", text)

    current_agents: List[str] = []
    current_rules: List[RobotsRule] = []
    in_rule_section = False
    seen_sitemaps: Set[str] = set()

    def flush_group() -> None:
        nonlocal current_agents, current_rules, in_rule_section
        if current_agents:
            doc.groups.append((list(current_agents), list(current_rules)))
        current_agents = []
        current_rules = []
        in_rule_section = False

    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if ":" not in line:
            doc.unknown_directives.append(
                {"line": line_no, "raw": raw_line.strip(), "reason": "missing ':'"}
            )
            continue
        key, val = line.split(":", 1)
        directive = key.strip().lower()
        value = val.strip()

        if directive == "user-agent":
            if in_rule_section:
                flush_group()
            if value:
                current_agents.append(value)
        elif directive in ("allow", "disallow"):
            if not current_agents:
                doc.orphan_rules.append(
                    {"line": line_no, "directive": directive, "value": value}
                )
                continue
            in_rule_section = True
            norm_pat = _normalize_robots_pattern(value)
            current_rules.append(
                RobotsRule(
                    directive=directive,
                    pattern=norm_pat,
                    raw_pattern=value,
                    line_no=line_no,
                    group_agents=tuple(current_agents),
                )
            )
        elif directive == "sitemap":
            if value in seen_sitemaps:
                doc.duplicate_sitemaps.append(value)
            else:
                seen_sitemaps.add(value)
                doc.sitemaps.append(value)
        elif directive == "crawl-delay":
            if current_agents:
                in_rule_section = True
                for agent in current_agents:
                    doc.crawl_delays[agent.lower()] = value
            else:
                doc.orphan_rules.append(
                    {"line": line_no, "directive": directive, "value": value}
                )
        else:
            doc.unknown_directives.append(
                {"line": line_no, "directive": directive, "value": value}
            )

    flush_group()
    return doc


@dataclass
class AlternateLink:
    hreflang: str
    href: str


@dataclass
class SitemapUrlEntry:
    sitemap_url: str
    loc: str
    lastmod: Optional[str] = None
    lastmod_dt: Optional[dt.datetime] = None
    changefreq: Optional[str] = None
    priority: Optional[str] = None
    alternates: List[AlternateLink] = field(default_factory=list)
    bad_alternates: List[str] = field(default_factory=list)


@dataclass
class ParsedSitemap:
    url: str
    kind: str  # "sitemapindex" or "urlset"
    byte_length: int
    namespace_ok: bool
    child_sitemaps: List[Tuple[str, Optional[str]]] = field(default_factory=list)
    urls: List[SitemapUrlEntry] = field(default_factory=list)
    parse_error: Optional[str] = None


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _tag_namespace(tag: str) -> str:
    if tag.startswith("{") and "}" in tag:
        return tag[1 : tag.index("}")]
    return ""


def parse_iso_lastmod(raw: str) -> Optional[dt.datetime]:
    """Parse sitemaps.org W3C Datetime (date-only or ISO-8601 with TZ)."""
    value = raw.strip()
    if DATE_ONLY_RE.match(value):
        try:
            d = dt.date.fromisoformat(value)
            return dt.datetime(d.year, d.month, d.day, tzinfo=dt.timezone.utc)
        except ValueError:
            return None
    if ISO_DT_RE.match(value):
        norm = value[:-1] + "+00:00" if value.endswith("Z") else value
        # Python 3.8-3.10 fromisoformat accepts at most 3 or 6 fractional digits
        frac_match = re.match(r"^(.*T\d{2}:\d{2}:\d{2})\.(\d+)([+-]\d{2}:\d{2})$", norm)
        if frac_match:
            prefix, frac, tz = frac_match.groups()
            frac_padded = (frac + "000000")[:6]
            norm = f"{prefix}.{frac_padded}{tz}"
        try:
            parsed = dt.datetime.fromisoformat(norm)
            return parsed.astimezone(dt.timezone.utc)
        except ValueError:
            return None
    return None


def parse_sitemap_xml(url: str, raw_bytes: bytes) -> ParsedSitemap:
    """Safely parse a sitemapindex or urlset XML document."""
    try:
        head_text = raw_bytes[:4096].decode("utf-8", errors="ignore")
        if XML_DTD_RE.search(head_text):
            return ParsedSitemap(
                url=url,
                kind="unknown",
                byte_length=len(raw_bytes),
                namespace_ok=False,
                parse_error="rejected DTD/ENTITY declaration in XML",
            )
        root = ET.fromstring(raw_bytes)
    except ET.ParseError as exc:
        return ParsedSitemap(
            url=url,
            kind="unknown",
            byte_length=len(raw_bytes),
            namespace_ok=False,
            parse_error=f"XML parse error: {exc}",
        )

    kind = _local_name(root.tag)
    ns_ok = _tag_namespace(root.tag) == SITEMAP_NS
    parsed = ParsedSitemap(
        url=url, kind=kind, byte_length=len(raw_bytes), namespace_ok=ns_ok
    )

    if kind == "sitemapindex":
        for child in root:
            if _local_name(child.tag) != "sitemap":
                continue
            loc = None
            lastmod = None
            for sub in child:
                lname = _local_name(sub.tag)
                if lname == "loc" and sub.text is not None:
                    loc = sub.text.strip()
                elif lname == "lastmod" and sub.text is not None:
                    lastmod = sub.text.strip()
            if loc:
                parsed.child_sitemaps.append((loc, lastmod))
            else:
                parsed.child_sitemaps.append(("", lastmod))
    elif kind == "urlset":
        for child in root:
            if _local_name(child.tag) != "url":
                continue
            entry = SitemapUrlEntry(sitemap_url=url, loc="")
            for sub in child:
                lname = _local_name(sub.tag)
                ns = _tag_namespace(sub.tag)
                if lname == "loc" and sub.text is not None:
                    entry.loc = sub.text.strip()
                elif lname == "lastmod" and sub.text is not None:
                    entry.lastmod = sub.text.strip()
                    entry.lastmod_dt = parse_iso_lastmod(entry.lastmod)
                elif lname == "changefreq" and sub.text is not None:
                    entry.changefreq = sub.text.strip()
                elif lname == "priority" and sub.text is not None:
                    entry.priority = sub.text.strip()
                elif lname == "link" and (ns == XHTML_NS or ns == ""):
                    rel = (sub.attrib.get("rel") or "").strip().lower()
                    if rel != "alternate":
                        continue
                    hreflang = (sub.attrib.get("hreflang") or "").strip()
                    href = (sub.attrib.get("href") or "").strip()
                    if not hreflang or not href:
                        entry.bad_alternates.append(
                            f"missing hreflang/href (hreflang={hreflang!r}, href={href!r})"
                        )
                    else:
                        entry.alternates.append(AlternateLink(hreflang=hreflang, href=href))
            parsed.urls.append(entry)
    else:
        parsed.parse_error = f"unexpected root element <{kind}>"

    return parsed


class MetaRobotsParser(html.parser.HTMLParser):
    """Extract meta robots directives from an HTML head snippet."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.meta_robots: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag.lower() != "meta":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        name = attr_map.get("name", "").strip().lower()
        if name in ("robots", "googlebot"):
            content = attr_map.get("content", "").strip()
            if content:
                self.meta_robots.append(f"{name}:{content}")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


@dataclass
class FetchResult:
    url: str
    status: int
    headers: Dict[str, str]
    body: bytes
    error: Optional[str] = None
    redirect_location: Optional[str] = None
    elapsed_ms: float = 0.0


def _read_bounded(resp: Any, limit: int) -> bytes:
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            chunks.append(chunk[: limit - (total - len(chunk))])
            break
        chunks.append(chunk)
    return b"".join(chunks)


def http_fetch(
    url: str,
    *,
    timeout: float = 20.0,
    max_bytes: int = MAX_HTTP_BYTES,
    follow_redirects: bool = True,
    retries_429: int = 2,
) -> FetchResult:
    """Read-only HTTP GET with bounded reads and polite 429 retry."""
    opener = (
        urllib.request.build_opener()
        if follow_redirects
        else urllib.request.build_opener(_NoRedirectHandler())
    )
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"},
    )
    attempt = 0
    while True:
        t0 = time.monotonic()
        try:
            with opener.open(req, timeout=timeout) as resp:
                data = _read_bounded(resp, max_bytes)
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return FetchResult(
                    url=resp.geturl(),
                    status=getattr(resp, "status", 200),
                    headers=hdrs,
                    body=data,
                    elapsed_ms=round((time.monotonic() - t0) * 1000, 1),
                )
        except urllib.error.HTTPError as exc:
            hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            if exc.code == 429 and attempt < retries_429:
                attempt += 1
                ra = hdrs.get("retry-after", "")
                sleep_s = float(ra) if ra.isdigit() else 1.5 * attempt
                time.sleep(min(sleep_s, 10.0))
                continue
            body = b""
            try:
                body = _read_bounded(exc, min(max_bytes, 4096))
            except Exception:
                pass
            return FetchResult(
                url=url,
                status=exc.code,
                headers=hdrs,
                body=body,
                redirect_location=hdrs.get("location"),
                elapsed_ms=round((time.monotonic() - t0) * 1000, 1),
            )
        except (urllib.error.URLError, socket.timeout, http.client.HTTPException, OSError) as exc:
            return FetchResult(
                url=url,
                status=0,
                headers={},
                body=b"",
                error=str(exc),
                elapsed_ms=round((time.monotonic() - t0) * 1000, 1),
            )


def _offline_fetch(offline_dir: str, url: str) -> FetchResult:
    parsed = urllib.parse.urlsplit(url)
    rel = parsed.path.lstrip("/") or "index.xml"
    candidate = os.path.join(offline_dir, os.path.basename(rel))
    if not os.path.isfile(candidate):
        return FetchResult(
            url=url,
            status=404,
            headers={},
            body=b"",
            error=f"offline file not found: {candidate}",
        )
    with open(candidate, "rb") as fh:
        data = fh.read()
    ct = "text/plain; charset=utf-8" if candidate.endswith(".txt") else "application/xml"
    return FetchResult(
        url=url,
        status=200,
        headers={"content-type": ct},
        body=data,
        elapsed_ms=0.0,
    )


def _append_sample(bucket: List[Any], item: Any, limit: int) -> None:
    if len(bucket) < limit:
        bucket.append(item)


def _is_valid_abs_url(url: str, expected_host: str) -> Tuple[bool, Optional[str]]:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        return False, f"expected https scheme, got {parsed.scheme!r}"
    if not parsed.netloc:
        return False, "missing host"
    if parsed.netloc.lower() != expected_host.lower():
        return False, f"host mismatch: {parsed.netloc!r} != {expected_host!r}"
    if parsed.fragment:
        return False, f"contains fragment '#{parsed.fragment}'"
    if any(ch.isspace() for ch in url):
        return False, "contains whitespace"
    return True, None


def run_audit(
    *,
    base: str,
    robots_path: str = DEFAULT_ROBOTS_PATH,
    sitemap_index_path: str = DEFAULT_SITEMAP_INDEX,
    offline_dir: Optional[str] = None,
    bots: Sequence[str] = ("*",),
    assert_allow: Sequence[str] = (),
    assert_disallow: Sequence[str] = (),
    probe_sample: int = 0,
    seed: int = 120,
    delay: float = 0.4,
    stale_days: int = 14,
    max_examples: int = 10,
    timeout: float = 20.0,
    now: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """Execute the full robots.txt + sitemap + bilingual hreflang audit."""
    base_clean = base.rstrip("/")
    parsed_base = urllib.parse.urlsplit(base_clean)
    expected_host = parsed_base.netloc
    ref_now = now or dt.datetime.now(dt.timezone.utc)

    def fetch(url: str, **kwargs: Any) -> FetchResult:
        if offline_dir is not None:
            return _offline_fetch(offline_dir, url)
        return http_fetch(url, timeout=timeout, **kwargs)

    errors: List[str] = []
    warnings: List[str] = []

    # 1. Fetch and parse robots.txt
    robots_url = base_clean + (robots_path if robots_path.startswith("/") else "/" + robots_path)
    robots_res = fetch(robots_url)
    robots_doc = RobotsDocument()
    robots_summary: Dict[str, Any] = {
        "url": robots_url,
        "status": robots_res.status,
        "contentType": robots_res.headers.get("content-type", ""),
        "cacheControl": robots_res.headers.get("cache-control", ""),
        "cfCacheStatus": robots_res.headers.get("cf-cache-status", ""),
        "bytes": len(robots_res.body),
        "elapsedMs": robots_res.elapsed_ms,
        "within500KiBLimit": len(robots_res.body) <= ROBOTS_MAX_BYTES,
    }
    if robots_res.status != 200 or robots_res.error:
        errors.append(f"robots.txt fetch failed: status={robots_res.status} error={robots_res.error}")
    else:
        ct = robots_summary["contentType"].lower()
        if "text/plain" not in ct:
            warnings.append(f"robots.txt unexpected Content-Type: {ct!r}")
        if not robots_summary["within500KiBLimit"]:
            errors.append(f"robots.txt exceeds 500 KiB RFC 9309 limit ({len(robots_res.body)} bytes)")
        robots_doc = parse_robots_txt(robots_res.body)
        if robots_doc.had_bom:
            warnings.append("robots.txt starts with UTF-8 BOM")
        if robots_doc.duplicate_sitemaps:
            warnings.append(
                f"robots.txt has {len(robots_doc.duplicate_sitemaps)} duplicate Sitemap line(s)"
            )
        if robots_doc.orphan_rules:
            warnings.append(
                f"robots.txt has {len(robots_doc.orphan_rules)} rule(s) before any User-agent"
            )
        if robots_doc.unknown_directives:
            warnings.append(
                f"robots.txt has {len(robots_doc.unknown_directives)} unknown/malformed line(s)"
            )
        robots_summary.update(
            {
                "hadBom": robots_doc.had_bom,
                "groupCount": len(robots_doc.groups),
                "userAgents": [agents for agents, _ in robots_doc.groups],
                "ruleCount": sum(len(r) for _, r in robots_doc.groups),
                "declaredSitemaps": robots_doc.sitemaps,
                "duplicateSitemaps": robots_doc.duplicate_sitemaps,
                "orphanRules": robots_doc.orphan_rules[:max_examples],
                "unknownDirectives": robots_doc.unknown_directives[:max_examples],
            }
        )

    # Path assertions against RFC 9309 matcher
    path_assertions: List[Dict[str, Any]] = []
    for path in assert_allow:
        allowed, rule, agent = robots_doc.evaluate(path, user_agent=bots[0] if bots else "*")
        rec = {
            "path": path,
            "expected": "allow",
            "actual": "allow" if allowed else "disallow",
            "ok": allowed,
            "matchedAgent": agent,
            "matchedRule": f"{rule.directive}:{rule.pattern}" if rule else None,
        }
        path_assertions.append(rec)
        if not allowed:
            errors.append(
                f"robots.txt assertion failed: expected ALLOW for {path}, matched {rec['matchedRule']}"
            )
    for path in assert_disallow:
        allowed, rule, agent = robots_doc.evaluate(path, user_agent=bots[0] if bots else "*")
        rec = {
            "path": path,
            "expected": "disallow",
            "actual": "allow" if allowed else "disallow",
            "ok": not allowed,
            "matchedAgent": agent,
            "matchedRule": f"{rule.directive}:{rule.pattern}" if rule else None,
        }
        path_assertions.append(rec)
        if allowed:
            errors.append(
                f"robots.txt assertion failed: expected DISALLOW for {path}, got ALLOW"
            )
    robots_summary["pathAssertions"] = path_assertions

    # 2. Fetch and parse sitemap index
    index_url = base_clean + (
        sitemap_index_path if sitemap_index_path.startswith("/") else "/" + sitemap_index_path
    )
    if offline_dir is None and delay > 0:
        time.sleep(delay)
    index_res = fetch(index_url)
    index_summary: Dict[str, Any] = {
        "url": index_url,
        "status": index_res.status,
        "contentType": index_res.headers.get("content-type", ""),
        "bytes": len(index_res.body),
        "elapsedMs": index_res.elapsed_ms,
        "cfCacheStatus": index_res.headers.get("cf-cache-status", ""),
        "childSitemaps": [],
    }
    child_urls: List[str] = []
    if index_res.status != 200 or index_res.error:
        errors.append(f"sitemap index fetch failed: status={index_res.status} error={index_res.error}")
    else:
        parsed_index = parse_sitemap_xml(index_url, index_res.body)
        index_summary["kind"] = parsed_index.kind
        index_summary["namespaceOk"] = parsed_index.namespace_ok
        if parsed_index.parse_error:
            errors.append(f"sitemap index parse error: {parsed_index.parse_error}")
        elif parsed_index.kind != "sitemapindex":
            errors.append(f"expected <sitemapindex>, got <{parsed_index.kind}>")
        else:
            if not parsed_index.namespace_ok:
                warnings.append(f"{index_url} missing standard sitemaps.org namespace")
            seen_children: Set[str] = set()
            for loc, lastmod in parsed_index.child_sitemaps:
                if not loc:
                    errors.append("sitemap index contains empty <sitemap><loc>")
                    continue
                ok_url, reason = _is_valid_abs_url(loc, expected_host)
                if not ok_url:
                    errors.append(f"invalid child sitemap loc {loc!r}: {reason}")
                if loc in seen_children:
                    warnings.append(f"duplicate child sitemap in index: {loc}")
                else:
                    seen_children.add(loc)
                    child_urls.append(loc)
            index_summary["childSitemaps"] = child_urls

    # 3. robots.txt <-> sitemapindex parity
    robots_children = [u for u in robots_doc.sitemaps if u != index_url]
    in_robots_not_index = sorted(set(robots_children) - set(child_urls))
    in_index_not_robots = sorted(set(child_urls) - set(robots_children))
    if robots_res.status == 200 and not robots_doc.sitemaps:
        warnings.append("robots.txt declares zero Sitemap: directives")
    if in_robots_not_index:
        warnings.append(
            f"{len(in_robots_not_index)} child sitemap(s) in robots.txt missing from sitemap index"
        )
    if in_index_not_robots:
        warnings.append(
            f"{len(in_index_not_robots)} child sitemap(s) in sitemap index missing from robots.txt"
        )
    parity = {
        "indexDeclaredInRobots": index_url in robots_doc.sitemaps,
        "inRobotsNotIndex": in_robots_not_index,
        "inIndexNotRobots": in_index_not_robots,
    }

    # 4. Fetch & validate every child sitemap
    sitemap_reports: List[Dict[str, Any]] = []
    corpus_entries: Dict[str, SitemapUrlEntry] = {}
    url_to_sitemaps: Dict[str, List[str]] = {}
    cross_sitemap_duplicates: List[Dict[str, Any]] = []
    blocked_by_robots: List[Dict[str, Any]] = []
    all_entries_by_sitemap: Dict[str, List[SitemapUrlEntry]] = {}

    total_urls = 0
    total_bytes = 0
    total_with_lastmod = 0
    total_invalid_lastmod = 0
    total_future_lastmod = 0
    total_stale_lastmod = 0
    total_with_changefreq = 0
    total_with_priority = 0

    for c_url in child_urls:
        if offline_dir is None and delay > 0:
            time.sleep(delay)
        res = fetch(c_url)
        total_bytes += len(res.body)
        sm_rep: Dict[str, Any] = {
            "url": c_url,
            "path": urllib.parse.urlsplit(c_url).path,
            "status": res.status,
            "contentType": res.headers.get("content-type", ""),
            "cacheControl": res.headers.get("cache-control", ""),
            "cfCacheStatus": res.headers.get("cf-cache-status", ""),
            "bytes": len(res.body),
            "elapsedMs": res.elapsed_ms,
        }
        if res.status != 200 or res.error:
            errors.append(f"child sitemap fetch failed {c_url}: status={res.status} error={res.error}")
            sitemap_reports.append(sm_rep)
            continue

        ct = sm_rep["contentType"].lower()
        if "xml" not in ct:
            warnings.append(f"{sm_rep['path']} unexpected Content-Type: {ct!r}")
        if len(res.body) > SITEMAP_MAX_BYTES:
            errors.append(f"{sm_rep['path']} exceeds 50 MiB limit ({len(res.body)} bytes)")

        parsed = parse_sitemap_xml(c_url, res.body)
        if parsed.parse_error or parsed.kind != "urlset":
            errors.append(
                f"{sm_rep['path']} invalid sitemap: {parsed.parse_error or parsed.kind}"
            )
            sm_rep["parseError"] = parsed.parse_error
            sitemap_reports.append(sm_rep)
            continue
        if not parsed.namespace_ok:
            warnings.append(f"{sm_rep['path']} missing standard sitemaps.org namespace")
        if len(parsed.urls) > SITEMAP_MAX_URLS:
            errors.append(f"{sm_rep['path']} exceeds 50,000 URL limit ({len(parsed.urls)})")

        seen_local: Set[str] = set()
        dup_local = 0
        invalid_urls: List[str] = []
        missing_lastmod = 0
        invalid_lastmod = 0
        future_lastmod = 0
        stale_lastmod = 0
        ages_days: List[float] = []
        oldest_dt: Optional[dt.datetime] = None
        newest_dt: Optional[dt.datetime] = None
        with_changefreq = 0
        with_priority = 0
        with_alternates = 0
        without_alternates: List[str] = []
        blocked_local = 0
        bad_alt_count = 0

        all_entries_by_sitemap[c_url] = parsed.urls
        for entry in parsed.urls:
            total_urls += 1
            if not entry.loc:
                _append_sample(invalid_urls, "<empty loc>", max_examples)
                continue
            ok_url, reason = _is_valid_abs_url(entry.loc, expected_host)
            if not ok_url:
                _append_sample(invalid_urls, f"{entry.loc} ({reason})", max_examples)

            if entry.loc in seen_local:
                dup_local += 1
            else:
                seen_local.add(entry.loc)

            url_to_sitemaps.setdefault(entry.loc, []).append(sm_rep["path"])
            if entry.loc not in corpus_entries:
                corpus_entries[entry.loc] = entry

            # lastmod checks
            if entry.lastmod is None:
                missing_lastmod += 1
            elif entry.lastmod_dt is None:
                invalid_lastmod += 1
                total_invalid_lastmod += 1
            else:
                total_with_lastmod += 1
                age_hours = (ref_now - entry.lastmod_dt).total_seconds() / 3600.0
                if age_hours < -FUTURE_TOLERANCE_HOURS:
                    future_lastmod += 1
                    total_future_lastmod += 1
                age_d = max(0.0, age_hours / 24.0)
                ages_days.append(age_d)
                if age_d > stale_days:
                    stale_lastmod += 1
                    total_stale_lastmod += 1
                if oldest_dt is None or entry.lastmod_dt < oldest_dt:
                    oldest_dt = entry.lastmod_dt
                if newest_dt is None or entry.lastmod_dt > newest_dt:
                    newest_dt = entry.lastmod_dt

            if entry.changefreq:
                with_changefreq += 1
                total_with_changefreq += 1
            if entry.priority:
                with_priority += 1
                total_with_priority += 1

            if entry.alternates:
                with_alternates += 1
            else:
                without_alternates.append(entry.loc)
            if entry.bad_alternates:
                bad_alt_count += len(entry.bad_alternates)

            # robots.txt contradiction check for every configured bot
            for bot in bots:
                allowed, rule, agent = robots_doc.evaluate(entry.loc, user_agent=bot)
                if not allowed:
                    blocked_local += 1
                    _append_sample(
                        blocked_by_robots,
                        {
                            "sitemap": sm_rep["path"],
                            "loc": entry.loc,
                            "bot": bot,
                            "matchedAgent": agent,
                            "matchedRule": f"{rule.directive}:{rule.pattern}" if rule else None,
                        },
                        max_examples * 3,
                    )

        if invalid_urls:
            errors.append(f"{sm_rep['path']} has invalid URL(s): {invalid_urls[:3]}")
        if dup_local > 0:
            errors.append(f"{sm_rep['path']} has {dup_local} duplicate <loc> entries")
        if invalid_lastmod > 0:
            errors.append(f"{sm_rep['path']} has {invalid_lastmod} invalid <lastmod> value(s)")
        if future_lastmod > 0:
            warnings.append(f"{sm_rep['path']} has {future_lastmod} future-dated <lastmod> value(s)")
        if blocked_local > 0:
            errors.append(
                f"{sm_rep['path']} has {blocked_local} URL(s) blocked by robots.txt"
            )
        if bad_alt_count > 0:
            errors.append(f"{sm_rep['path']} has {bad_alt_count} malformed xhtml:link element(s)")

        sm_rep.update(
            {
                "kind": parsed.kind,
                "namespaceOk": parsed.namespace_ok,
                "urlCount": len(parsed.urls),
                "withinUrlLimit": len(parsed.urls) <= SITEMAP_MAX_URLS,
                "withinByteLimit": len(res.body) <= SITEMAP_MAX_BYTES,
                "duplicateLocs": dup_local,
                "invalidUrls": invalid_urls,
                "lastmod": {
                    "present": len(parsed.urls) - missing_lastmod - invalid_lastmod,
                    "missing": missing_lastmod,
                    "invalid": invalid_lastmod,
                    "future": future_lastmod,
                    f"olderThan{stale_days}d": stale_lastmod,
                    "oldest": oldest_dt.isoformat() if oldest_dt else None,
                    "newest": newest_dt.isoformat() if newest_dt else None,
                    "medianAgeDays": round(statistics.median(ages_days), 2) if ages_days else None,
                },
                "deprecatedHints": {
                    "changefreqCount": with_changefreq,
                    "priorityCount": with_priority,
                },
                "alternates": {
                    "urlsWithAlternates": with_alternates,
                    "urlsWithoutAlternates": len(without_alternates),
                    "withoutAlternatesSample": [
                        urllib.parse.urlsplit(u).path or "/"
                        for u in without_alternates[:max_examples]
                    ],
                    "malformedLinks": bad_alt_count,
                },
                "blockedByRobots": blocked_local,
            }
        )
        sitemap_reports.append(sm_rep)

    # Cross-sitemap duplicate URL check
    for loc, maps in sorted(url_to_sitemaps.items()):
        unique_maps = sorted(set(maps))
        if len(unique_maps) > 1:
            cross_sitemap_duplicates.append({"loc": loc, "sitemaps": unique_maps})
    if cross_sitemap_duplicates:
        errors.append(
            f"found {len(cross_sitemap_duplicates)} cross-sitemap duplicate <loc> URL(s)"
        )

    # 5. Corpus-wide bilingual xhtml:link rel="alternate" symmetry check
    alt_map: Dict[str, Dict[str, str]] = {}
    duplicate_hreflangs: List[Dict[str, Any]] = []
    invalid_alt_hrefs: List[Dict[str, Any]] = []
    missing_self_refs: List[Dict[str, Any]] = []
    dangling_targets: List[Dict[str, Any]] = []
    non_reciprocal: List[Dict[str, Any]] = []
    missing_x_default: List[str] = []
    path_lang_mismatches: List[Dict[str, Any]] = []
    x_default_targets_en = 0
    x_default_targets_zh = 0
    x_default_targets_other = 0
    urls_with_alternates_total = 0
    urls_without_alternates_total = 0
    urls_without_alt_en_path = 0
    urls_without_alt_zh_path = 0

    for loc, entry in sorted(corpus_entries.items()):
        if not entry.alternates:
            urls_without_alternates_total += 1
            path = urllib.parse.urlsplit(loc).path or "/"
            if path == "/en" or path.startswith("/en/"):
                urls_without_alt_en_path += 1
            else:
                urls_without_alt_zh_path += 1
            continue
        urls_with_alternates_total += 1
        lang_to_href: Dict[str, str] = {}
        for alt in entry.alternates:
            ok_alt, reason = _is_valid_abs_url(alt.href, expected_host)
            if not ok_alt:
                _append_sample(
                    invalid_alt_hrefs,
                    {"loc": loc, "hreflang": alt.hreflang, "href": alt.href, "reason": reason},
                    max_examples,
                )
            if alt.hreflang in lang_to_href:
                _append_sample(
                    duplicate_hreflangs,
                    {"loc": loc, "hreflang": alt.hreflang, "hrefs": [lang_to_href[alt.hreflang], alt.href]},
                    max_examples,
                )
            lang_to_href[alt.hreflang] = alt.href
        alt_map[loc] = lang_to_href

        # x-default stats
        if "x-default" not in lang_to_href:
            _append_sample(missing_x_default, loc, max_examples)
        else:
            xd_path = urllib.parse.urlsplit(lang_to_href["x-default"]).path or "/"
            if xd_path == "/" or xd_path == "/en" or xd_path.startswith("/en/"):
                x_default_targets_en += 1
            elif xd_path == "/zh" or xd_path.startswith("/zh/"):
                x_default_targets_zh += 1
            else:
                x_default_targets_other += 1

        # Self-reference check (any hreflang pointing to self)
        if loc not in lang_to_href.values():
            _append_sample(
                missing_self_refs,
                {"loc": loc, "alternates": lang_to_href},
                max_examples,
            )

        # Path vs self hreflang alignment check
        path = urllib.parse.urlsplit(loc).path or "/"
        is_en_route = path == "/en" or path.startswith("/en/")
        for hlang, href in lang_to_href.items():
            if hlang == "x-default" or href != loc:
                continue
            if is_en_route and not hlang.lower().startswith("en"):
                _append_sample(
                    path_lang_mismatches,
                    {"loc": loc, "selfHreflang": hlang, "reason": "/en route declared non-en"},
                    max_examples,
                )
            if not is_en_route and path != "/" and hlang.lower().startswith("en"):
                _append_sample(
                    path_lang_mismatches,
                    {"loc": loc, "selfHreflang": hlang, "reason": "non-/en route declared en"},
                    max_examples,
                )

    # Second pass: in-corpus target & reciprocity check
    for loc, lang_to_href in sorted(alt_map.items()):
        for hlang, target in lang_to_href.items():
            if target == loc:
                continue
            if target not in corpus_entries:
                _append_sample(
                    dangling_targets,
                    {"loc": loc, "hreflang": hlang, "target": target},
                    max_examples,
                )
                continue
            target_alts = alt_map.get(target, {})
            if loc not in target_alts.values():
                _append_sample(
                    non_reciprocal,
                    {"loc": loc, "hreflang": hlang, "target": target},
                    max_examples,
                )

    # Full counts (not truncated to max_examples)
    dangling_total = sum(
        1
        for loc, lmap in alt_map.items()
        for target in lmap.values()
        if target != loc and target not in corpus_entries
    )
    non_reciprocal_total = sum(
        1
        for loc, lmap in alt_map.items()
        for target in lmap.values()
        if target != loc and target in corpus_entries and loc not in alt_map.get(target, {}).values()
    )
    missing_self_total = sum(
        1 for loc, lmap in alt_map.items() if loc not in lmap.values()
    )
    missing_x_default_total = sum(
        1 for lmap in alt_map.values() if "x-default" not in lmap
    )

    if duplicate_hreflangs:
        errors.append(f"found {len(duplicate_hreflangs)}+ URL(s) with duplicate hreflang codes")
    if invalid_alt_hrefs:
        errors.append(f"found {len(invalid_alt_hrefs)}+ invalid xhtml:link href URL(s)")
    if dangling_total:
        errors.append(f"found {dangling_total} dangling xhtml:link target(s) not present in sitemap corpus")
    if non_reciprocal_total:
        errors.append(f"found {non_reciprocal_total} non-reciprocal xhtml:link edge(s)")
    if missing_self_total:
        warnings.append(f"found {missing_self_total} URL(s) with xhtml:link missing self-reference")
    if missing_x_default_total:
        warnings.append(f"found {missing_x_default_total} URL(s) with xhtml:link missing x-default")
    if path_lang_mismatches:
        warnings.append(f"found {len(path_lang_mismatches)}+ route/hreflang alignment mismatch(es)")
    if urls_without_alternates_total:
        warnings.append(
            f"{urls_without_alternates_total}/{len(corpus_entries)} sitemap URL(s) omit xhtml:link alternates "
            f"(en={urls_without_alt_en_path}, non-en={urls_without_alt_zh_path})"
        )

    hreflang_summary = {
        "urlsWithAlternates": urls_with_alternates_total,
        "urlsWithoutAlternates": urls_without_alternates_total,
        "urlsWithoutAlternatesByRoute": {
            "en": urls_without_alt_en_path,
            "nonEn": urls_without_alt_zh_path,
        },
        "duplicateHreflangCount": len(duplicate_hreflangs),
        "duplicateHreflangSample": duplicate_hreflangs,
        "invalidAltHrefSample": invalid_alt_hrefs,
        "missingSelfRefCount": missing_self_total,
        "missingSelfRefSample": missing_self_refs,
        "danglingTargetCount": dangling_total,
        "danglingTargetSample": dangling_targets,
        "nonReciprocalEdgeCount": non_reciprocal_total,
        "nonReciprocalSample": non_reciprocal,
        "missingXDefaultCount": missing_x_default_total,
        "missingXDefaultSample": missing_x_default,
        "xDefaultTargetBreakdown": {
            "enOrRoot": x_default_targets_en,
            "zh": x_default_targets_zh,
            "other": x_default_targets_other,
        },
        "pathLangMismatchSample": path_lang_mismatches,
    }

    # 6. Optional bounded live URL probe (--probe-sample K)
    probe_results: List[Dict[str, Any]] = []
    if probe_sample > 0 and offline_dir is None and all_entries_by_sitemap:
        rng = random.Random(seed)
        sampled_locs: List[Tuple[str, str]] = []
        smap_keys = sorted(all_entries_by_sitemap.keys())
        # Stratified round-robin pick so every child sitemap is represented
        pools: Dict[str, List[str]] = {}
        for k in smap_keys:
            locs = [e.loc for e in all_entries_by_sitemap[k] if e.loc]
            rng.shuffle(locs)
            pools[k] = locs
        while len(sampled_locs) < probe_sample and any(pools.values()):
            for k in smap_keys:
                if len(sampled_locs) >= probe_sample:
                    break
                if pools[k]:
                    sampled_locs.append((urllib.parse.urlsplit(k).path, pools[k].pop()))

        for sm_path, loc in sampled_locs:
            if delay > 0:
                time.sleep(delay)
            pr = http_fetch(
                loc, timeout=timeout, max_bytes=HTML_HEAD_READ_BYTES, follow_redirects=False
            )
            x_robots = pr.headers.get("x-robots-tag", "")
            meta_directives: List[str] = []
            if pr.status == 200 and "text/html" in pr.headers.get("content-type", "").lower():
                parser = MetaRobotsParser()
                try:
                    parser.feed(pr.body.decode("utf-8", errors="ignore"))
                    meta_directives = parser.meta_robots
                except Exception:
                    pass
            has_noindex = "noindex" in x_robots.lower() or any(
                "noindex" in m.lower() for m in meta_directives
            )
            ok_probe = pr.status == 200 and not has_noindex and not pr.error
            if not ok_probe:
                errors.append(
                    f"sitemap probe failed for {loc}: status={pr.status} "
                    f"redirect={pr.redirect_location} noindex={has_noindex} error={pr.error}"
                )
            probe_results.append(
                {
                    "sitemap": sm_path,
                    "loc": loc,
                    "status": pr.status,
                    "elapsedMs": pr.elapsed_ms,
                    "cfCacheStatus": pr.headers.get("cf-cache-status", ""),
                    "redirectLocation": pr.redirect_location,
                    "xRobotsTag": x_robots,
                    "metaRobots": meta_directives,
                    "hasNoindex": has_noindex,
                    "ok": ok_probe,
                }
            )

    summary = {
        "totalSitemaps": len(child_urls),
        "totalSitemapUrls": total_urls,
        "uniqueSitemapUrls": len(corpus_entries),
        "totalSitemapBytes": total_bytes,
        "crossSitemapDuplicates": len(cross_sitemap_duplicates),
        "blockedByRobots": len(blocked_by_robots),
        "lastmodPresent": total_with_lastmod,
        "lastmodInvalid": total_invalid_lastmod,
        "lastmodFuture": total_future_lastmod,
        f"lastmodOlderThan{stale_days}d": total_stale_lastmod,
        "changefreqDeclared": total_with_changefreq,
        "priorityDeclared": total_with_priority,
        "probedUrls": len(probe_results),
        "probePassed": sum(1 for r in probe_results if r["ok"]),
        "errorCount": len(errors),
        "warningCount": len(warnings),
    }

    return {
        "tool": "sitemap-robots-audit",
        "base": base_clean,
        "checkedAt": ref_now.isoformat(),
        "bots": list(bots),
        "seed": seed,
        "offlineDir": offline_dir,
        "summary": summary,
        "robots": robots_summary,
        "sitemapIndex": index_summary,
        "parity": parity,
        "sitemaps": sitemap_reports,
        "crossSitemapDuplicates": cross_sitemap_duplicates[:max_examples],
        "blockedByRobots": blocked_by_robots,
        "hreflang": hreflang_summary,
        "probes": probe_results,
        "errors": errors,
        "warnings": warnings,
        "passed": len(errors) == 0,
    }


def render_markdown(report: Dict[str, Any]) -> str:
    """Render a concise human-readable Markdown summary."""
    s = report["summary"]
    h = report["hreflang"]
    lines = [
        f"# Sitemap & robots.txt Audit — {report['base']}",
        "",
        f"- Checked at: `{report['checkedAt']}`",
        f"- Result: **{'PASS' if report['passed'] else 'FAIL'}** "
        f"(`{s['errorCount']}` errors, `{s['warningCount']}` warnings)",
        f"- robots.txt: HTTP `{report['robots']['status']}`, `{report['robots']['bytes']}` bytes, "
        f"`{report['robots'].get('groupCount', 0)}` group(s), `{report['robots'].get('ruleCount', 0)}` rule(s)",
        f"- Sitemaps: `{s['totalSitemaps']}` child files, `{s['uniqueSitemapUrls']}` unique URLs "
        f"(`{s['totalSitemapUrls']}` total, `{s['totalSitemapBytes']}` bytes)",
        f"- Cross-sitemap duplicates: `{s['crossSitemapDuplicates']}` | Blocked by robots.txt: `{s['blockedByRobots']}`",
        f"- Hreflang alternates: `{h['urlsWithAlternates']}` paired, `{h['urlsWithoutAlternates']}` unpaired "
        f"(en={h['urlsWithoutAlternatesByRoute']['en']}, non-en={h['urlsWithoutAlternatesByRoute']['nonEn']}), "
        f"dangling=`{h['danglingTargetCount']}`, non-reciprocal=`{h['nonReciprocalEdgeCount']}`, "
        f"missing-self=`{h['missingSelfRefCount']}`, missing-x-default=`{h['missingXDefaultCount']}`",
        "",
        "| Child Sitemap | HTTP | URLs | Bytes | With `xhtml:link` | Unpaired | Blocked | Dup |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for sm in report["sitemaps"]:
        alt = sm.get("alternates", {})
        lines.append(
            f"| `{sm.get('path', sm['url'])}` | {sm['status']} | {sm.get('urlCount', 0)} | "
            f"{sm['bytes']} | {alt.get('urlsWithAlternates', 0)} | "
            f"{alt.get('urlsWithoutAlternates', 0)} | {sm.get('blockedByRobots', 0)} | "
            f"{sm.get('duplicateLocs', 0)} |"
        )
    if report["probes"]:
        lines.extend(
            [
                "",
                f"## Live URL Probes (`{s['probePassed']}/{s['probedUrls']}` passed)",
                "",
                "| Sitemap | URL | HTTP | Cache | `noindex` |",
                "|---|---|---:|---|---|",
            ]
        )
        for pr in report["probes"]:
            path = urllib.parse.urlsplit(pr["loc"]).path or "/"
            lines.append(
                f"| `{pr['sitemap']}` | `{path}` | {pr['status']} | "
                f"`{pr['cfCacheStatus'] or '-'}` | {'YES' if pr['hasNoindex'] else 'no'} |"
            )
    if report["errors"]:
        lines.extend(["", "## Errors", ""])
        lines.extend(f"- {err}" for err in report["errors"])
    if report["warnings"]:
        lines.extend(["", "## Warnings", ""])
        lines.extend(f"- {warn}" for warn in report["warnings"])
    return "\n".join(lines) + "\n"


def atomic_write(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".sitemap-robots-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Zero-dependency RFC 9309 robots.txt, sitemap index, and bilingual hreflang auditor."
    )
    p.add_argument("--base", default=DEFAULT_BASE, help=f"Base site URL (default: {DEFAULT_BASE})")
    p.add_argument("--robots-path", default=DEFAULT_ROBOTS_PATH, help="robots.txt path")
    p.add_argument("--sitemap-index", default=DEFAULT_SITEMAP_INDEX, help="sitemap index path")
    p.add_argument("--offline-dir", default=None, help="Read robots.txt and XML files locally")
    p.add_argument(
        "--bot",
        action="append",
        dest="bots",
        help="User-agent token to evaluate (repeatable; default: '*')",
    )
    p.add_argument(
        "--assert-allow",
        action="append",
        default=[],
        help="Path that must be ALLOWED by robots.txt (repeatable)",
    )
    p.add_argument(
        "--assert-disallow",
        action="append",
        default=[],
        help="Path that must be DISALLOWED by robots.txt (repeatable)",
    )
    p.add_argument(
        "--skip-default-assertions",
        action="store_true",
        help="Do not add FinHot's default allow/disallow path assertions",
    )
    p.add_argument(
        "--probe-sample",
        type=int,
        default=0,
        help="Stratified sample size of live sitemap URLs to probe (0 disables)",
    )
    p.add_argument("--seed", type=int, default=120, help="Random seed for --probe-sample")
    p.add_argument("--delay", type=float, default=0.4, help="Delay seconds between live HTTP requests")
    p.add_argument("--stale-days", type=int, default=14, help="Age threshold for stale lastmod stats")
    p.add_argument("--max-examples", type=int, default=10, help="Max sample entries per finding")
    p.add_argument("--timeout", type=float, default=20.0, help="Per-request HTTP timeout in seconds")
    p.add_argument("--json", action="store_true", help="Print JSON report instead of Markdown")
    p.add_argument("--out", default=None, help="Atomically write output report to file")
    p.add_argument("--strict", action="store_true", help="Exit nonzero on warnings too")
    p.add_argument("--no-fail", action="store_true", help="Always exit 0 after printing report")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    bots = args.bots if args.bots else ["*"]
    assert_allow = list(args.assert_allow)
    assert_disallow = list(args.assert_disallow)
    if (
        not args.skip_default_assertions
        and not assert_allow
        and not assert_disallow
        and args.offline_dir is None
        and args.base.rstrip("/") == DEFAULT_BASE
    ):
        assert_allow = list(DEFAULT_FINHOT_ALLOW)
        assert_disallow = list(DEFAULT_FINHOT_DISALLOW)

    report = run_audit(
        base=args.base,
        robots_path=args.robots_path,
        sitemap_index_path=args.sitemap_index,
        offline_dir=args.offline_dir,
        bots=bots,
        assert_allow=assert_allow,
        assert_disallow=assert_disallow,
        probe_sample=args.probe_sample,
        seed=args.seed,
        delay=args.delay,
        stale_days=args.stale_days,
        max_examples=args.max_examples,
        timeout=args.timeout,
    )

    rendered = (
        json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        if args.json
        else render_markdown(report)
    )
    if args.out:
        atomic_write(args.out, rendered)
    else:
        sys.stdout.write(rendered)

    if args.no_fail:
        return 0
    if report["errors"]:
        return 1
    if args.strict and report["warnings"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

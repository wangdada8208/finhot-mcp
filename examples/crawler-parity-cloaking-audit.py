#!/usr/bin/env python3
"""Zero-dependency crawler UA parity, cloaking, AI-bot readiness & robots enforcement auditor.

Uses only the Python 3.8+ standard library. Performs a strictly read-only,
bounded, seven-layer audit across FinHot's bilingual HTML pages, REST API v1,
RSS feeds, llms.txt, sitemaps, and RFC 9727 api-catalog:

  1. robots.txt RFC 9309 policy evaluation: parses User-agent groups (including
     multi-agent shared groups, longest-match Allow/Disallow precedence, ties
     going to Allow, and '*' / '$' path anchors), checks Content-Type,
     Sitemap directives, Crawl-delay, prefix-overlap rules (/api/ vs /api/v1/
     and /api/mcp), and explicit AI-crawler policy transparency.
  2. Cross-UA HTTP access & challenge detection: probes search bots (Googlebot,
     Bingbot, Applebot, DuckDuckBot, Baiduspider), AI search/training crawlers
     (OAI-SearchBot, GPTBot, ChatGPT-User, ClaudeBot, PerplexityBot,
     Google-Extended, Bytespider, CCBot), social link-preview bots (Twitterbot,
     facebookexternalhit, LinkedInBot, Slackbot, Discordbot), and programmatic
     UAs (curl, Python-urllib, HeadlessChrome, empty UA) against a desktop
     Chrome baseline. Detects 403/429/503 blocks, Cloudflare cf-mitigated /
     Turnstile / JS-challenge interstitials, and robots.txt-vs-live-HTTP
     enforcement mismatches.
  3. Unintended cloaking & HTML SEO-signal parity: compares every bot response
     against the Chrome baseline across HTTP status, redirect Location,
     <meta name="robots"> / X-Robots-Tag, <link rel="canonical">, <html lang>,
     hreflang link map, <title>, <h1>, JSON-LD @type sets, and visible-text
     length & token Jaccard similarity (handling dynamic cache rolls cleanly).
  4. Social link-preview bot SSR metadata completeness: verifies social bots
     receive complete zero-JS OpenGraph and Twitter Card tags (og:title,
     og:description, og:image, og:url, twitter:card, twitter:title,
     twitter:image) with absolute HTTPS image URLs matching canonical/og:url.
  5. Machine-readable & AI surface parity: checks /llms.txt, /en/feed.xml,
     /api/v1/items, /.well-known/api-catalog, and /sitemap.xml for status,
     Content-Type, charset, XML/JSON validity (rejecting DTD/ENTITY), byte
     drift, and "200 text/html challenge page" failures across bot UAs.
  6. Vary header & CDN cache-key hygiene: preserves duplicate Vary headers via
     stdlib http.client to catch Vary: User-Agent or Vary: * cache
     fragmentation, unexpected Vary: Accept-Language on URL-prefixed locales,
     cf-cache-status/Age divergence, and Set-Cookie leaks on bot requests.
  7. Accept-Language negotiation stability & verification boundaries: probes
     en-US, zh-CN, ja-JP, and omitted Accept-Language with redirects disabled
     to verify URL-prefixed routes stay locale-locked and explicit ?lang=en
     query parameters win over browser headers. Explicitly documents the
     caveat that UA-string simulation tests WAF/origin/header parity, not
     reverse-DNS/ASN-verified crawler IP allowlists.

Intentionally strictly read-only (GET only, no cookies stored, redirects not
followed by default, robots-disallowed paths skipped unless explicitly opted
in). Supports --self-test (offline unittest + local HTTP server), --json
(file or '-'), --md, --fail-on {error,warn,none}, polite --delay, and atomic
file writes.
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import gzip
import html
import html.parser
import http.client
import http.server
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

DEFAULT_BASE_URL = "https://finhot.wangdada8208.xyz"
DEFAULT_DELAY = 0.15
DEFAULT_TIMEOUT = 15.0
MAX_BODY_BYTES = 2 * 1024 * 1024

HAN_RE = re.compile(r"[\u4e00-\u9fff\u3400-\u4dbf]")
WORD_OR_HAN_RE = re.compile(r"[\u4e00-\u9fff\u3400-\u4dbf]|[A-Za-z0-9]+")
WHITESPACE_RE = re.compile(r"\s+")
DTD_ENTITY_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)

CHALLENGE_HEADER_NAMES = (
    "cf-mitigated",
    "x-datadome",
    "x-captcha",
    "x-amzn-waf-action",
    "x-sucuri-block",
    "x-px-blocked",
)

CHALLENGE_BODY_MARKERS = (
    ("cf-challenge-platform", re.compile(r"/cdn-cgi/challenge-platform/", re.IGNORECASE)),
    ("cf-browser-verification", re.compile(r"cf-browser-verification|cf_chl_opt", re.IGNORECASE)),
    ("just-a-moment", re.compile(r"<title>\s*Just a moment\.{0,3}\s*</title>", re.IGNORECASE)),
    ("enable-js-cookies", re.compile(r"enable javascript and cookies to continue", re.IGNORECASE)),
    ("turnstile", re.compile(r"challenges\.cloudflare\.com/turnstile", re.IGNORECASE)),
    ("recaptcha", re.compile(r"g-recaptcha|h-captcha", re.IGNORECASE)),
    ("bot-access-denied", re.compile(r"access denied.*(automated|bot|suspicious|security)", re.IGNORECASE | re.DOTALL)),
)

AI_POLICY_TOKENS = (
    "gptbot",
    "oai-searchbot",
    "chatgpt-user",
    "claudebot",
    "claude-searchbot",
    "anthropic-ai",
    "perplexitybot",
    "google-extended",
    "bytespider",
    "ccbot",
    "amazonbot",
    "meta-externalagent",
)

DEFAULT_CANARY_PATHS = (
    "/admin/",
    "/api/internal-check",
    "/en/starred",
    "/starred",
    "/api/v1/items?lang=en&limit=3",
    "/api/mcp",
)

ACCEPT_LANGUAGE_PROBES = (
    ("en-US", "en-US,en;q=0.9"),
    ("zh-CN", "zh-CN,zh;q=0.9,en;q=0.5"),
    ("ja-JP", "ja-JP,ja;q=0.9"),
    ("omitted", None),
)


@dataclasses.dataclass(frozen=True)
class UAProfile:
    key: str
    group: str  # baseline | search | ai | social | cli
    robots_token: str
    user_agent: str
    label: str
    accept: str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"


UA_PROFILES: Tuple[UAProfile, ...] = (
    UAProfile(
        "chrome_desktop",
        "baseline",
        "*",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "Chrome 131 Desktop",
    ),
    # Search engine crawlers
    UAProfile(
        "googlebot_desktop",
        "search",
        "Googlebot",
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        "Googlebot Desktop",
    ),
    UAProfile(
        "googlebot_mobile",
        "search",
        "Googlebot",
        "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.85 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        "Googlebot Smartphone",
    ),
    UAProfile(
        "bingbot",
        "search",
        "bingbot",
        "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
        "Bingbot",
    ),
    UAProfile(
        "applebot",
        "search",
        "Applebot",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
        "Applebot",
    ),
    UAProfile(
        "duckduckbot",
        "search",
        "DuckDuckBot",
        "DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)",
        "DuckDuckBot",
    ),
    UAProfile(
        "baiduspider",
        "search",
        "Baiduspider",
        "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)",
        "Baiduspider",
    ),
    # AI search & training crawlers
    UAProfile(
        "oai_searchbot",
        "ai",
        "OAI-SearchBot",
        "Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)",
        "OAI-SearchBot",
    ),
    UAProfile(
        "gptbot",
        "ai",
        "GPTBot",
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot",
        "GPTBot",
    ),
    UAProfile(
        "chatgpt_user",
        "ai",
        "ChatGPT-User",
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot",
        "ChatGPT-User",
    ),
    UAProfile(
        "claudebot",
        "ai",
        "ClaudeBot",
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
        "ClaudeBot",
    ),
    UAProfile(
        "perplexitybot",
        "ai",
        "PerplexityBot",
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
        "PerplexityBot",
    ),
    UAProfile(
        "google_extended",
        "ai",
        "Google-Extended",
        "Mozilla/5.0 (compatible; Google-Extended/1.0; +https://developers.google.com/search/docs/crawling-indexing/overview-google-crawlers)",
        "Google-Extended",
    ),
    UAProfile(
        "bytespider",
        "ai",
        "Bytespider",
        "Mozilla/5.0 (compatible; Bytespider; spider-feedback@bytedance.com)",
        "Bytespider",
    ),
    UAProfile(
        "ccbot",
        "ai",
        "CCBot",
        "CCBot/2.0 (https://commoncrawl.org/faq/)",
        "CCBot",
    ),
    # Social & messaging link-preview bots
    UAProfile(
        "twitterbot",
        "social",
        "Twitterbot",
        "Twitterbot/1.0",
        "Twitterbot",
    ),
    UAProfile(
        "facebookexternalhit",
        "social",
        "facebookexternalhit",
        "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
        "Facebook External Hit",
    ),
    UAProfile(
        "linkedinbot",
        "social",
        "LinkedInBot",
        "LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)",
        "LinkedInBot",
    ),
    UAProfile(
        "slackbot",
        "social",
        "Slackbot-LinkExpanding",
        "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
        "Slackbot-LinkExpanding",
    ),
    UAProfile(
        "discordbot",
        "social",
        "Discordbot",
        "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
        "Discordbot",
    ),
    # Programmatic / CLI / headless / empty UA
    UAProfile(
        "curl",
        "cli",
        "*",
        "curl/8.7.1",
        "curl 8.7.1",
        accept="*/*",
    ),
    UAProfile(
        "python_urllib",
        "cli",
        "*",
        "Python-urllib/3.11",
        "Python-urllib 3.11",
        accept="*/*",
    ),
    UAProfile(
        "headless_chrome",
        "cli",
        "*",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.6778.85 Safari/537.36",
        "HeadlessChrome 131",
    ),
    UAProfile(
        "empty_ua",
        "cli",
        "*",
        "",
        "Empty User-Agent",
        accept="*/*",
    ),
)

UA_BY_KEY: Dict[str, UAProfile] = {p.key: p for p in UA_PROFILES}


@dataclasses.dataclass(frozen=True)
class RouteSpec:
    path: str
    kind: str  # html | json | text | xml | api-catalog
    ua_keys: Tuple[str, ...]
    expected_lang: Optional[str] = None
    check_social_meta: bool = False
    check_accept_language: bool = False
    accept_override: Optional[str] = None


DEFAULT_ROUTES: Tuple[RouteSpec, ...] = (
    RouteSpec(
        path="/",
        kind="html",
        ua_keys=tuple(p.key for p in UA_PROFILES),
        expected_lang="en",
        check_social_meta=True,
        check_accept_language=True,
    ),
    RouteSpec(
        path="/zh",
        kind="html",
        ua_keys=(
            "chrome_desktop",
            "googlebot_mobile",
            "bingbot",
            "oai_searchbot",
            "claudebot",
            "perplexitybot",
            "twitterbot",
            "facebookexternalhit",
        ),
        expected_lang="zh",
        check_social_meta=True,
        check_accept_language=True,
    ),
    RouteSpec(
        path="/en/agent",
        kind="html",
        ua_keys=(
            "chrome_desktop",
            "googlebot_desktop",
            "oai_searchbot",
            "gptbot",
            "claudebot",
            "perplexitybot",
            "curl",
        ),
        expected_lang="en",
        check_social_meta=True,
        check_accept_language=True,
    ),
    RouteSpec(
        path="/api/v1/items?lang=en&limit=3",
        kind="json",
        ua_keys=(
            "chrome_desktop",
            "googlebot_desktop",
            "oai_searchbot",
            "claudebot",
            "chatgpt_user",
            "python_urllib",
            "empty_ua",
        ),
        expected_lang="en",
        check_accept_language=True,
        accept_override="application/json",
    ),
    RouteSpec(
        path="/llms.txt",
        kind="text",
        ua_keys=(
            "chrome_desktop",
            "googlebot_desktop",
            "oai_searchbot",
            "gptbot",
            "claudebot",
            "perplexitybot",
            "curl",
        ),
        accept_override="text/plain,*/*;q=0.8",
    ),
    RouteSpec(
        path="/en/feed.xml",
        kind="xml",
        ua_keys=(
            "chrome_desktop",
            "googlebot_desktop",
            "oai_searchbot",
            "curl",
            "empty_ua",
        ),
        accept_override="application/rss+xml,application/xml;q=0.9,*/*;q=0.8",
    ),
    RouteSpec(
        path="/.well-known/api-catalog",
        kind="api-catalog",
        ua_keys=(
            "chrome_desktop",
            "oai_searchbot",
            "claudebot",
            "curl",
            "empty_ua",
        ),
        accept_override="application/linkset+json,application/json;q=0.9,*/*;q=0.8",
    ),
    RouteSpec(
        path="/sitemap.xml",
        kind="xml",
        ua_keys=(
            "chrome_desktop",
            "googlebot_desktop",
            "bingbot",
            "oai_searchbot",
        ),
        accept_override="application/xml,text/xml;q=0.9,*/*;q=0.8",
    ),
)


@dataclasses.dataclass
class Finding:
    severity: str  # ERROR | WARN | INFO
    layer: str
    code: str
    message: str
    url: str = ""
    ua_key: str = ""
    evidence: Dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class HttpResult:
    url: str
    path: str
    ua_key: str
    status: int
    raw_headers: List[Tuple[str, str]]
    headers: Dict[str, str]
    multi_headers: Dict[str, List[str]]
    wire_bytes: int
    body: bytes
    elapsed_ms: float
    content_encoding: str = ""
    error: Optional[str] = None
    accept_language: Optional[str] = None

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def header_values(self, name: str) -> List[str]:
        return self.multi_headers.get(name.lower(), [])

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Layer 1: RFC 9309 robots.txt parser
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class RobotsRule:
    allow: bool
    pattern: str


@dataclasses.dataclass
class RobotsGroup:
    agents: List[str] = dataclasses.field(default_factory=list)
    rules: List[RobotsRule] = dataclasses.field(default_factory=list)
    crawl_delay: Optional[str] = None


@dataclasses.dataclass
class RobotsPolicy:
    groups: List[RobotsGroup] = dataclasses.field(default_factory=list)
    sitemaps: List[str] = dataclasses.field(default_factory=list)
    other_directives: List[Tuple[str, str]] = dataclasses.field(default_factory=list)

    def explicit_agents(self) -> List[str]:
        seen: List[str] = []
        for g in self.groups:
            for a in g.agents:
                if a not in seen:
                    seen.append(a)
        return seen

    def _matching_groups(self, agent_token: str) -> Tuple[List[RobotsGroup], str]:
        tok = agent_token.strip().lower()
        exact: List[RobotsGroup] = []
        wildcard: List[RobotsGroup] = []
        for g in self.groups:
            for a in g.agents:
                if a == tok and tok != "*":
                    exact.append(g)
                    break
                if a == "*":
                    wildcard.append(g)
        if exact:
            return exact, tok
        if wildcard:
            return wildcard, "*"
        return [], "none"

    def evaluate(self, agent_token: str, raw_path: str) -> Dict[str, Any]:
        groups, matched_group = self._matching_groups(agent_token)
        parsed = urllib.parse.urlsplit(raw_path)
        target = parsed.path or "/"
        if parsed.query:
            target = f"{target}?{parsed.query}"
        if not groups:
            return {
                "allowed": True,
                "matched_group": "none",
                "matched_rule": None,
                "reason": "no_matching_group_default_allow",
            }
        best_len = -1
        best_allow = True
        best_rule: Optional[RobotsRule] = None
        for g in groups:
            for rule in g.rules:
                if not rule.pattern:
                    continue
                if _robots_pattern_match(rule.pattern, target):
                    # RFC 9309: match length is the byte length of the pattern
                    # (Wait: '*' does not add specificity in some checkers, RFC 9309 §2.2.2
                    # compares raw octet length; ties favor Allow.)
                    mlen = len(rule.pattern.encode("utf-8"))
                    if mlen > best_len or (mlen == best_len and rule.allow and not best_allow):
                        best_len = mlen
                        best_allow = rule.allow
                        best_rule = rule
        return {
            "allowed": best_allow,
            "matched_group": matched_group,
            "matched_rule": (
                f"{'Allow' if best_rule.allow else 'Disallow'}: {best_rule.pattern}"
                if best_rule
                else None
            ),
            "reason": "rule_match" if best_rule else "no_rule_match_default_allow",
        }


def _robots_pattern_match(pattern: str, target: str) -> bool:
    anchored = pattern.endswith("$")
    core = pattern[:-1] if anchored else pattern
    parts = [re.escape(p) for p in core.split("*")]
    regex = "^" + ".*".join(parts) + ("$" if anchored else "")
    return re.match(regex, target) is not None


def parse_robots_txt(text: str) -> RobotsPolicy:
    policy = RobotsPolicy()
    current: Optional[RobotsGroup] = None
    saw_non_ua_in_group = False

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        field_raw, value_raw = line.split(":", 1)
        field = field_raw.strip().lower()
        value = value_raw.strip()
        if field == "user-agent":
            if current is None or saw_non_ua_in_group:
                current = RobotsGroup()
                policy.groups.append(current)
                saw_non_ua_in_group = False
            if value:
                current.agents.append(value.lower())
        elif field in ("allow", "disallow"):
            if current is None:
                continue
            saw_non_ua_in_group = True
            if value:
                current.rules.append(RobotsRule(allow=(field == "allow"), pattern=value))
        elif field == "crawl-delay":
            if current is not None:
                saw_non_ua_in_group = True
                current.crawl_delay = value
        elif field == "sitemap":
            if value:
                policy.sitemaps.append(value)
        else:
            policy.other_directives.append((field, value))
    return policy


# ---------------------------------------------------------------------------
# HTML SEO & Social metadata extractor (zero-dependency stdlib HTMLParser)
# ---------------------------------------------------------------------------

VOID_ELEMENTS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
})

SKIP_TEXT_TAGS = frozenset({"script", "style", "noscript", "svg", "template"})


@dataclasses.dataclass
class HtmlSnapshot:
    html_lang: str = ""
    title: str = ""
    meta_robots: List[str] = dataclasses.field(default_factory=list)
    canonicals: List[str] = dataclasses.field(default_factory=list)
    hreflangs: Dict[str, str] = dataclasses.field(default_factory=dict)
    h1s: List[str] = dataclasses.field(default_factory=list)
    og: Dict[str, str] = dataclasses.field(default_factory=dict)
    twitter: Dict[str, str] = dataclasses.field(default_factory=dict)
    jsonld_count: int = 0
    jsonld_types: List[str] = dataclasses.field(default_factory=list)
    jsonld_parse_errors: int = 0
    visible_text: str = ""
    visible_chars: int = 0
    han_chars: int = 0
    script_count: int = 0

    def is_noindex(self) -> bool:
        return any("noindex" in val.lower() for val in self.meta_robots)


class _HtmlSignalParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.snap = HtmlSnapshot()
        self._skip_stack: List[str] = []
        self._in_title = False
        self._title_parts: List[str] = []
        self._in_h1 = False
        self._h1_parts: List[str] = []
        self._in_jsonld = False
        self._jsonld_parts: List[str] = []
        self._text_parts: List[str] = []

    def handle_starttag(self, tag: str, attrs_list: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        attrs: Dict[str, str] = {}
        for k, v in attrs_list:
            kl = k.lower()
            if kl not in attrs:
                attrs[kl] = "" if v is None else v

        if t == "html" and not self.snap.html_lang:
            self.snap.html_lang = attrs.get("lang", "").strip()
        elif t == "title":
            self._in_title = True
            self._title_parts = []
        elif t == "h1":
            self._in_h1 = True
            self._h1_parts = []
        elif t == "meta":
            name = attrs.get("name", "").strip().lower()
            prop = attrs.get("property", "").strip().lower()
            content = attrs.get("content", "").strip()
            if name in ("robots", "googlebot", "bingbot"):
                if content:
                    self.snap.meta_robots.append(f"{name}:{content}")
            if prop.startswith("og:") and content and prop not in self.snap.og:
                self.snap.og[prop] = content
            if name.startswith("twitter:") and content and name not in self.snap.twitter:
                self.snap.twitter[name] = content
            elif prop.startswith("twitter:") and content and prop not in self.snap.twitter:
                self.snap.twitter[prop] = content
        elif t == "link":
            rel_tokens = set(attrs.get("rel", "").lower().split())
            href = attrs.get("href", "").strip()
            if "canonical" in rel_tokens and href:
                self.snap.canonicals.append(href)
            if "alternate" in rel_tokens and "hreflang" in attrs and href:
                hl = attrs["hreflang"].strip().lower()
                if hl and hl not in self.snap.hreflangs:
                    self.snap.hreflangs[hl] = href
        elif t == "script":
            self.snap.script_count += 1
            stype = attrs.get("type", "").split(";", 1)[0].strip().lower()
            if stype == "application/ld+json":
                self._in_jsonld = True
                self._jsonld_parts = []

        if t in SKIP_TEXT_TAGS:
            self._skip_stack.append(t)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title" and self._in_title:
            self._in_title = False
            self.snap.title = WHITESPACE_RE.sub(" ", "".join(self._title_parts)).strip()
        elif t == "h1" and self._in_h1:
            self._in_h1 = False
            val = WHITESPACE_RE.sub(" ", "".join(self._h1_parts)).strip()
            if val:
                self.snap.h1s.append(val)
        elif t == "script" and self._in_jsonld:
            self._in_jsonld = False
            raw = "".join(self._jsonld_parts).strip()
            self.snap.jsonld_count += 1
            if raw:
                try:
                    data = json.loads(raw)
                    self.snap.jsonld_types.extend(_extract_jsonld_types(data))
                except json.JSONDecodeError:
                    self.snap.jsonld_parse_errors += 1

        if t in self._skip_stack:
            while self._skip_stack:
                popped = self._skip_stack.pop()
                if popped == t:
                    break

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)
        if self._in_jsonld:
            self._jsonld_parts.append(data)
        if self._in_h1 and not self._skip_stack:
            self._h1_parts.append(data)
        if not self._skip_stack:
            self._text_parts.append(data)


def _extract_jsonld_types(node: Any) -> List[str]:
    found: List[str] = []
    if isinstance(node, list):
        for item in node:
            found.extend(_extract_jsonld_types(item))
    elif isinstance(node, dict):
        t = node.get("@type")
        if isinstance(t, str):
            found.append(t)
        elif isinstance(t, list):
            found.extend(str(x) for x in t if isinstance(x, str))
        graph = node.get("@graph")
        if isinstance(graph, list):
            for item in graph:
                found.extend(_extract_jsonld_types(item))
    return found


def extract_html_snapshot(html_text: str) -> HtmlSnapshot:
    parser = _HtmlSignalParser()
    parser.feed(html_text)
    parser.close()
    snap = parser.snap
    vis = WHITESPACE_RE.sub(" ", " ".join(parser._text_parts)).strip()
    snap.visible_text = vis
    snap.visible_chars = len(vis)
    snap.han_chars = len(HAN_RE.findall(vis))
    snap.jsonld_types = sorted(set(snap.jsonld_types))
    return snap


def token_jaccard(text_a: str, text_b: str) -> float:
    sa = {t.lower() for t in WORD_OR_HAN_RE.findall(text_a)}
    sb = {t.lower() for t in WORD_OR_HAN_RE.findall(text_b)}
    if not sa and not sb:
        return 1.0
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


# ---------------------------------------------------------------------------
# HTTP Client (stdlib http.client preserving duplicate headers, no redirects)
# ---------------------------------------------------------------------------

def _decode_body(raw: bytes, content_encoding: str) -> bytes:
    enc = content_encoding.strip().lower()
    if enc == "gzip" and raw:
        try:
            return gzip.decompress(raw)
        except OSError:
            return raw
    return raw


def _parse_vary_tokens(values: Sequence[str]) -> List[str]:
    tokens: List[str] = []
    seen: Set[str] = set()
    for val in values:
        for part in val.split(","):
            tok = part.strip().lower()
            if tok and tok not in seen:
                seen.add(tok)
                tokens.append(tok)
    return tokens


def _content_type_base(value: str) -> str:
    return value.split(";", 1)[0].strip().lower()


def _has_charset(value: str) -> bool:
    return bool(re.search(r";\s*charset\s*=", value, re.IGNORECASE))


def _x_robots_noindex(values: Sequence[str]) -> bool:
    return any("noindex" in v.lower() for v in values)


class PoliteHttpClient:
    def __init__(self, base_url: str, delay: float = DEFAULT_DELAY, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.base_url = base_url.rstrip("/")
        parsed = urllib.parse.urlsplit(self.base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid base URL: {base_url}")
        self.scheme = parsed.scheme
        self.host = parsed.hostname
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.delay = max(0.0, delay)
        self.timeout = timeout
        self._last_req_ts = 0.0
        self.request_count = 0
        self.total_wire_bytes = 0
        self.total_decoded_bytes = 0

    def fetch(
        self,
        path: str,
        ua_profile: UAProfile,
        accept_override: Optional[str] = None,
        accept_language: Optional[str] = "en-US,en;q=0.9",
        omit_accept_language: bool = False,
    ) -> HttpResult:
        if self.delay > 0 and self._last_req_ts > 0:
            wait = self.delay - (time.monotonic() - self._last_req_ts)
            if wait > 0:
                time.sleep(wait)

        url = f"{self.base_url}{path}"
        req_headers: Dict[str, str] = {
            "Accept": accept_override or ua_profile.accept,
            "Accept-Encoding": "gzip",
            "Connection": "close",
        }
        # Deliberately omit User-Agent header when user_agent == "" to test empty UA handling.
        if ua_profile.user_agent != "":
            req_headers["User-Agent"] = ua_profile.user_agent
        if not omit_accept_language and accept_language is not None:
            req_headers["Accept-Language"] = accept_language

        start = time.monotonic()
        self._last_req_ts = start
        self.request_count += 1
        conn: Optional[http.client.HTTPConnection] = None
        try:
            if self.scheme == "https":
                ctx = ssl.create_default_context()
                conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            # Send empty User-Agent explicitly if empty_ua so stdlib doesn't inject Python-urllib.
            skip_accept_encoding = True
            conn.putrequest("GET", path, skip_accept_encoding=skip_accept_encoding)
            for k, v in req_headers.items():
                conn.putheader(k, v)
            if ua_profile.user_agent == "":
                conn.putheader("User-Agent", "")
            conn.endheaders()
            resp = conn.getresponse()
            raw_headers = [(k, v) for k, v in resp.getheaders()]
            headers_lower: Dict[str, str] = {}
            multi_headers: Dict[str, List[str]] = collections.defaultdict(list)
            for k, v in raw_headers:
                kl = k.lower()
                multi_headers[kl].append(v)
                if kl not in headers_lower:
                    headers_lower[kl] = v
                else:
                    headers_lower[kl] = f"{headers_lower[kl]}, {v}"
            raw_body = resp.read(MAX_BODY_BYTES + 1)
            elapsed_ms = (time.monotonic() - start) * 1000.0
            enc = headers_lower.get("content-encoding", "")
            wire_len = len(raw_body)
            decoded = _decode_body(raw_body, enc)
            self.total_wire_bytes += wire_len
            self.total_decoded_bytes += len(decoded)
            return HttpResult(
                url=url,
                path=path,
                ua_key=ua_profile.key,
                status=resp.status,
                raw_headers=raw_headers,
                headers=headers_lower,
                multi_headers=dict(multi_headers),
                wire_bytes=wire_len,
                body=decoded,
                elapsed_ms=round(elapsed_ms, 1),
                content_encoding=enc,
                accept_language=None if omit_accept_language else accept_language,
            )
        except (OSError, http.client.HTTPException, ssl.SSLError, socket.timeout) as exc:
            elapsed_ms = (time.monotonic() - start) * 1000.0
            return HttpResult(
                url=url,
                path=path,
                ua_key=ua_profile.key,
                status=0,
                raw_headers=[],
                headers={},
                multi_headers={},
                wire_bytes=0,
                body=b"",
                elapsed_ms=round(elapsed_ms, 1),
                error=f"{type(exc).__name__}: {exc}",
                accept_language=None if omit_accept_language else accept_language,
            )
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# Analysis helpers
# ---------------------------------------------------------------------------

def detect_challenge(resp: HttpResult) -> Optional[Dict[str, str]]:
    for hname in CHALLENGE_HEADER_NAMES:
        val = resp.header(hname)
        if val:
            return {"kind": "header", "signal": f"{hname}:{val}"}
    ctype = _content_type_base(resp.header("content-type"))
    if resp.status in (403, 429, 503, 520, 521, 522, 523, 524, 525, 526) or ctype == "text/html":
        snippet = resp.text()[:20000]
        for label, rx in CHALLENGE_BODY_MARKERS:
            if rx.search(snippet):
                return {"kind": "body", "signal": label}
    return None


def _percentile(values: Sequence[float], pct: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 1)
    idx = (len(ordered) - 1) * (pct / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(ordered) - 1)
    frac = idx - lo
    return round(ordered[lo] + (ordered[hi] - ordered[lo]) * frac, 1)


def _check_robots_layer(
    robots_resp: HttpResult,
    routes: Sequence[RouteSpec],
    findings: List[Finding],
) -> Tuple[Optional[RobotsPolicy], Dict[str, Any]]:
    if robots_resp.error or robots_resp.status != 200:
        findings.append(Finding(
            severity="ERROR",
            layer="robots_policy",
            code="robots_unreachable",
            message=f"/robots.txt returned status {robots_resp.status} ({robots_resp.error or 'non-200'})",
            url=robots_resp.url,
            ua_key=robots_resp.ua_key,
        ))
        return None, {"status": robots_resp.status, "error": robots_resp.error}

    ctype = robots_resp.header("content-type")
    base_ct = _content_type_base(ctype)
    if base_ct != "text/plain":
        findings.append(Finding(
            severity="WARN",
            layer="robots_policy",
            code="robots_unexpected_content_type",
            message=f"/robots.txt served Content-Type '{ctype}' instead of text/plain",
            url=robots_resp.url,
            ua_key=robots_resp.ua_key,
        ))
    elif not _has_charset(ctype):
        findings.append(Finding(
            severity="INFO",
            layer="robots_policy",
            code="robots_missing_charset",
            message=f"/robots.txt Content-Type '{ctype}' omits explicit charset=utf-8",
            url=robots_resp.url,
            ua_key=robots_resp.ua_key,
        ))

    policy = parse_robots_txt(robots_resp.text())
    explicit_agents = policy.explicit_agents()
    ai_explicit = [a for a in explicit_agents if a in AI_POLICY_TOKENS]
    if not ai_explicit:
        findings.append(Finding(
            severity="INFO",
            layer="robots_policy",
            code="robots_no_explicit_ai_groups",
            message="robots.txt defines no explicit AI-crawler groups; all AI search and training bots inherit the wildcard '*' policy",
            url=robots_resp.url,
            evidence={"explicit_agents": explicit_agents},
        ))
    if not policy.sitemaps:
        findings.append(Finding(
            severity="WARN",
            layer="robots_policy",
            code="robots_missing_sitemap",
            message="robots.txt declares no Sitemap directives",
            url=robots_resp.url,
        ))

    crawl_delays = [
        {"agents": g.agents, "crawl_delay": g.crawl_delay}
        for g in policy.groups
        if g.crawl_delay is not None
    ]
    if crawl_delays:
        findings.append(Finding(
            severity="INFO",
            layer="robots_policy",
            code="robots_crawl_delay_present",
            message=f"robots.txt specifies non-standard Crawl-delay ({len(crawl_delays)} group(s)); Googlebot ignores Crawl-delay",
            url=robots_resp.url,
            evidence={"crawl_delays": crawl_delays},
        ))

    # Prefix-overlap diagnostic for Allow/Disallow rules inside any group
    prefix_overlaps: List[Dict[str, Any]] = []
    for g in policy.groups:
        allows = [r.pattern for r in g.rules if r.allow]
        disallows = [r.pattern for r in g.rules if not r.allow]
        for dis in disallows:
            for alw in allows:
                if alw.startswith(dis) and alw != dis:
                    prefix_overlaps.append({"agents": g.agents, "disallow": dis, "allow": alw})
    if prefix_overlaps:
        findings.append(Finding(
            severity="INFO",
            layer="robots_policy",
            code="robots_prefix_override_rules",
            message=f"robots.txt uses {len(prefix_overlaps)} Allow override(s) nested inside broader Disallow prefixes (verify non-RFC-9309 parsers honor longest-match)",
            url=robots_resp.url,
            evidence={"overlaps": prefix_overlaps},
        ))

    canary_matrix: Dict[str, Dict[str, Any]] = {}
    for canary in DEFAULT_CANARY_PATHS:
        canary_matrix[canary] = {
            "wildcard": policy.evaluate("*", canary),
            "Googlebot": policy.evaluate("Googlebot", canary),
            "OAI-SearchBot": policy.evaluate("OAI-SearchBot", canary),
            "GPTBot": policy.evaluate("GPTBot", canary),
            "ClaudeBot": policy.evaluate("ClaudeBot", canary),
        }

    route_policy: Dict[str, Dict[str, bool]] = {}
    for spec in routes:
        route_policy[spec.path] = {
            uk: policy.evaluate(UA_BY_KEY[uk].robots_token, spec.path)["allowed"]
            for uk in spec.ua_keys
        }

    return policy, {
        "status": robots_resp.status,
        "content_type": ctype,
        "bytes": len(robots_resp.body),
        "explicit_agents": explicit_agents,
        "ai_explicit_agents": ai_explicit,
        "sitemaps": policy.sitemaps,
        "group_count": len(policy.groups),
        "rule_count": sum(len(g.rules) for g in policy.groups),
        "prefix_overlaps": prefix_overlaps,
        "canary_matrix": canary_matrix,
        "route_policy": route_policy,
    }


def _check_html_parity(
    spec: RouteSpec,
    baseline_resp: HttpResult,
    baseline_snap: HtmlSnapshot,
    resp: HttpResult,
    findings: List[Finding],
) -> Dict[str, Any]:
    snap = extract_html_snapshot(resp.text())
    sim = token_jaccard(baseline_snap.visible_text, snap.visible_text)
    len_ratio = (
        round(snap.visible_chars / baseline_snap.visible_chars, 3)
        if baseline_snap.visible_chars > 0
        else 1.0
    )
    base_x_noindex = _x_robots_noindex(baseline_resp.header_values("x-robots-tag"))
    cur_x_noindex = _x_robots_noindex(resp.header_values("x-robots-tag"))
    base_noindex = baseline_snap.is_noindex() or base_x_noindex
    cur_noindex = snap.is_noindex() or cur_x_noindex

    diffs: List[str] = []
    if base_noindex != cur_noindex:
        diffs.append("noindex")
        findings.append(Finding(
            severity="ERROR",
            layer="cloaking_parity",
            code="cloaking_noindex_mismatch",
            message=f"{spec.path} flips noindex between Chrome ({base_noindex}) and {resp.ua_key} ({cur_noindex})",
            url=resp.url,
            ua_key=resp.ua_key,
            evidence={"baseline_noindex": base_noindex, "bot_noindex": cur_noindex},
        ))
    if baseline_snap.canonicals != snap.canonicals:
        diffs.append("canonical")
        findings.append(Finding(
            severity="ERROR",
            layer="cloaking_parity",
            code="cloaking_canonical_mismatch",
            message=f"{spec.path} serves different canonical URL to {resp.ua_key}: {snap.canonicals} vs Chrome {baseline_snap.canonicals}",
            url=resp.url,
            ua_key=resp.ua_key,
            evidence={"baseline": baseline_snap.canonicals, "bot": snap.canonicals},
        ))
    if baseline_snap.html_lang != snap.html_lang:
        diffs.append("html_lang")
        findings.append(Finding(
            severity="ERROR",
            layer="cloaking_parity",
            code="cloaking_lang_mismatch",
            message=f"{spec.path} serves <html lang='{snap.html_lang}'> to {resp.ua_key} vs '{baseline_snap.html_lang}' to Chrome",
            url=resp.url,
            ua_key=resp.ua_key,
        ))
    if baseline_snap.title != snap.title:
        diffs.append("title")
        findings.append(Finding(
            severity="WARN",
            layer="cloaking_parity",
            code="cloaking_title_mismatch",
            message=f"{spec.path} serves different <title> to {resp.ua_key}",
            url=resp.url,
            ua_key=resp.ua_key,
            evidence={"baseline": baseline_snap.title, "bot": snap.title},
        ))
    if baseline_snap.h1s != snap.h1s:
        diffs.append("h1")
        findings.append(Finding(
            severity="WARN",
            layer="cloaking_parity",
            code="cloaking_h1_mismatch",
            message=f"{spec.path} serves different <h1> to {resp.ua_key}",
            url=resp.url,
            ua_key=resp.ua_key,
            evidence={"baseline": baseline_snap.h1s, "bot": snap.h1s},
        ))
    if baseline_snap.hreflangs != snap.hreflangs:
        diffs.append("hreflang")
        findings.append(Finding(
            severity="WARN",
            layer="cloaking_parity",
            code="cloaking_hreflang_mismatch",
            message=f"{spec.path} serves different hreflang alternates to {resp.ua_key}",
            url=resp.url,
            ua_key=resp.ua_key,
            evidence={
                "baseline_keys": sorted(baseline_snap.hreflangs),
                "bot_keys": sorted(snap.hreflangs),
            },
        ))
    if baseline_snap.jsonld_types != snap.jsonld_types:
        diffs.append("jsonld_types")
        findings.append(Finding(
            severity="WARN",
            layer="cloaking_parity",
            code="cloaking_jsonld_mismatch",
            message=f"{spec.path} serves different JSON-LD @type set to {resp.ua_key}: {snap.jsonld_types} vs {baseline_snap.jsonld_types}",
            url=resp.url,
            ua_key=resp.ua_key,
        ))
    if len_ratio < 0.80 or len_ratio > 1.25:
        diffs.append("visible_length")
        findings.append(Finding(
            severity="ERROR" if len_ratio < 0.50 else "WARN",
            layer="cloaking_parity",
            code="cloaking_text_length_drift",
            message=f"{spec.path} visible text length ratio for {resp.ua_key} is {len_ratio:.3f} ({snap.visible_chars} vs {baseline_snap.visible_chars} chars)",
            url=resp.url,
            ua_key=resp.ua_key,
            evidence={"ratio": len_ratio, "jaccard": round(sim, 3)},
        ))
    elif sim < 0.80:
        # Check if edge cache status/age changed (benign rolling news update vs cloaking)
        cache_shifted = (
            baseline_resp.header("cf-cache-status") != resp.header("cf-cache-status")
            or baseline_resp.header("etag") != resp.header("etag")
        )
        diffs.append("visible_similarity")
        findings.append(Finding(
            severity="INFO" if cache_shifted else "WARN",
            layer="cloaking_parity",
            code="cloaking_text_similarity_drift",
            message=(
                f"{spec.path} token Jaccard similarity for {resp.ua_key} is {sim:.3f}"
                + (" (cache/ETag rotated mid-audit)" if cache_shifted else "")
            ),
            url=resp.url,
            ua_key=resp.ua_key,
            evidence={"jaccard": round(sim, 3), "cache_shifted": cache_shifted},
        ))

    return {
        "html_lang": snap.html_lang,
        "title": snap.title,
        "canonical": snap.canonicals,
        "noindex": cur_noindex,
        "hreflang_count": len(snap.hreflangs),
        "h1_count": len(snap.h1s),
        "jsonld_types": snap.jsonld_types,
        "visible_chars": snap.visible_chars,
        "len_ratio": len_ratio,
        "jaccard": round(sim, 4),
        "diffs": diffs,
    }


def _check_social_meta(
    spec: RouteSpec,
    resp: HttpResult,
    snap: HtmlSnapshot,
    findings: List[Finding],
) -> Dict[str, Any]:
    required_og = ("og:title", "og:description", "og:image", "og:url")
    required_tw = ("twitter:card", "twitter:title", "twitter:image")
    missing_og = [k for k in required_og if k not in snap.og]
    missing_tw = [k for k in required_tw if k not in snap.twitter]
    if missing_og:
        findings.append(Finding(
            severity="WARN",
            layer="social_preview",
            code="social_missing_og_tags",
            message=f"{spec.path} for {resp.ua_key} is missing OpenGraph tags: {missing_og}",
            url=resp.url,
            ua_key=resp.ua_key,
        ))
    if missing_tw:
        findings.append(Finding(
            severity="WARN",
            layer="social_preview",
            code="social_missing_twitter_tags",
            message=f"{spec.path} for {resp.ua_key} is missing Twitter Card tags: {missing_tw}",
            url=resp.url,
            ua_key=resp.ua_key,
        ))
    og_img = snap.og.get("og:image", "")
    if og_img and not og_img.startswith("https://"):
        findings.append(Finding(
            severity="WARN",
            layer="social_preview",
            code="social_og_image_not_https",
            message=f"{spec.path} for {resp.ua_key} uses non-HTTPS og:image: {og_img}",
            url=resp.url,
            ua_key=resp.ua_key,
        ))
    tw_img = snap.twitter.get("twitter:image", "")
    if tw_img and not tw_img.startswith("https://"):
        findings.append(Finding(
            severity="WARN",
            layer="social_preview",
            code="social_twitter_image_not_https",
            message=f"{spec.path} for {resp.ua_key} uses non-HTTPS twitter:image: {tw_img}",
            url=resp.url,
            ua_key=resp.ua_key,
        ))
    og_url = snap.og.get("og:url", "")
    if og_url and snap.canonicals and og_url != snap.canonicals[0]:
        findings.append(Finding(
            severity="WARN",
            layer="social_preview",
            code="social_og_url_canonical_mismatch",
            message=f"{spec.path} for {resp.ua_key} og:url ({og_url}) differs from canonical ({snap.canonicals[0]})",
            url=resp.url,
            ua_key=resp.ua_key,
        ))
    return {
        "missing_og": missing_og,
        "missing_twitter": missing_tw,
        "og_image": og_img,
        "og_url": og_url,
        "twitter_card": snap.twitter.get("twitter:card", ""),
    }


def _validate_machine_body(spec: RouteSpec, resp: HttpResult) -> Tuple[bool, str]:
    text = resp.text()
    if spec.kind in ("json", "api-catalog"):
        try:
            data = json.loads(text)
            if not isinstance(data, (dict, list)):
                return False, "json_not_object_or_array"
            return True, "valid_json"
        except json.JSONDecodeError as exc:
            return False, f"invalid_json:{exc.msg}"
    if spec.kind == "xml":
        if DTD_ENTITY_RE.search(text[:2048]):
            return False, "xml_contains_dtd_or_entity"
        try:
            ET.fromstring(resp.body)
            return True, "valid_xml"
        except ET.ParseError as exc:
            return False, f"invalid_xml:{exc}"
    if spec.kind == "text":
        if len(text.strip()) == 0:
            return False, "empty_text"
        if "<html" in text[:400].lower():
            return False, "html_returned_for_text"
        return True, "valid_text"
    return True, "unchecked"


def _check_machine_parity(
    spec: RouteSpec,
    baseline_resp: HttpResult,
    resp: HttpResult,
    findings: List[Finding],
) -> Dict[str, Any]:
    ok, parse_state = _validate_machine_body(spec, resp)
    base_ct = _content_type_base(baseline_resp.header("content-type"))
    cur_ct = _content_type_base(resp.header("content-type"))
    len_ratio = (
        round(len(resp.body) / len(baseline_resp.body), 3)
        if len(baseline_resp.body) > 0
        else 1.0
    )
    if not ok:
        findings.append(Finding(
            severity="ERROR",
            layer="machine_surface_parity",
            code="machine_body_invalid",
            message=f"{spec.path} for {resp.ua_key} failed {spec.kind} validation ({parse_state})",
            url=resp.url,
            ua_key=resp.ua_key,
            evidence={"content_type": resp.header("content-type"), "parse_state": parse_state},
        ))
    if base_ct != cur_ct:
        findings.append(Finding(
            severity="ERROR",
            layer="machine_surface_parity",
            code="machine_content_type_mismatch",
            message=f"{spec.path} serves Content-Type '{cur_ct}' to {resp.ua_key} vs '{base_ct}' to Chrome",
            url=resp.url,
            ua_key=resp.ua_key,
        ))
    if len_ratio < 0.80 or len_ratio > 1.25:
        findings.append(Finding(
            severity="WARN",
            layer="machine_surface_parity",
            code="machine_size_drift",
            message=f"{spec.path} decoded size ratio for {resp.ua_key} is {len_ratio:.3f} ({len(resp.body)} vs {len(baseline_resp.body)} B)",
            url=resp.url,
            ua_key=resp.ua_key,
        ))
    return {
        "valid": ok,
        "parse_state": parse_state,
        "content_type_base": cur_ct,
        "decoded_bytes": len(resp.body),
        "len_ratio": len_ratio,
    }


def _check_vary_and_cache(
    spec: RouteSpec,
    responses: Sequence[HttpResult],
    findings: List[Finding],
) -> Dict[str, Any]:
    reported_vary_ua = False
    reported_vary_al = False
    reported_missing_charset = False
    cache_statuses: Dict[str, int] = collections.Counter()
    vary_sets: Dict[str, int] = collections.Counter()
    set_cookie_uas: List[str] = []
    missing_ae_when_compressed = False

    for resp in responses:
        if resp.error or resp.status == 0:
            continue
        vary_tokens = _parse_vary_tokens(resp.header_values("vary"))
        vary_key = ", ".join(vary_tokens) if vary_tokens else "(none)"
        vary_sets[vary_key] += 1

        if ("user-agent" in vary_tokens or "*" in vary_tokens) and not reported_vary_ua:
            reported_vary_ua = True
            findings.append(Finding(
                severity="WARN",
                layer="vary_cache_hygiene",
                code="vary_fragments_cache",
                message=f"{spec.path} emits Vary: {vary_key}, which fragments or disables CDN edge caching across user agents",
                url=resp.url,
                ua_key=resp.ua_key,
                evidence={"vary": vary_tokens},
            ))
        if "accept-language" in vary_tokens and spec.kind == "html" and not reported_vary_al:
            reported_vary_al = True
            findings.append(Finding(
                severity="INFO",
                layer="vary_cache_hygiene",
                code="vary_accept_language_on_fixed_locale",
                message=f"{spec.path} emits Vary: Accept-Language despite URL-fixed locale routing",
                url=resp.url,
                ua_key=resp.ua_key,
            ))
        if resp.content_encoding and "accept-encoding" not in vary_tokens and not missing_ae_when_compressed:
            missing_ae_when_compressed = True
            findings.append(Finding(
                severity="WARN",
                layer="vary_cache_hygiene",
                code="compressed_missing_vary_accept_encoding",
                message=f"{spec.path} serves Content-Encoding: {resp.content_encoding} without Vary: Accept-Encoding",
                url=resp.url,
                ua_key=resp.ua_key,
                evidence={"vary": vary_tokens, "content_encoding": resp.content_encoding},
            ))
        ctype = resp.header("content-type")
        if (
            resp.status == 200
            and ctype
            and not _has_charset(ctype)
            and _content_type_base(ctype) in ("text/html", "text/plain", "application/rss+xml", "application/xml")
            and not reported_missing_charset
        ):
            reported_missing_charset = True
            findings.append(Finding(
                severity="INFO",
                layer="vary_cache_hygiene",
                code="content_type_missing_charset",
                message=f"{spec.path} serves Content-Type '{ctype}' without explicit charset=utf-8",
                url=resp.url,
                ua_key=resp.ua_key,
            ))

        cs = resp.header("cf-cache-status") or "(none)"
        cache_statuses[cs] += 1
        if resp.header("set-cookie"):
            cc = resp.header("cache-control").lower()
            if "public" in cc or "s-maxage" in cc:
                set_cookie_uas.append(resp.ua_key)

    if set_cookie_uas:
        findings.append(Finding(
            severity="ERROR",
            layer="vary_cache_hygiene",
            code="set_cookie_on_public_cache",
            message=f"{spec.path} emits Set-Cookie on a publicly cacheable response for UA(s): {set_cookie_uas}",
            url=responses[0].url if responses else spec.path,
            evidence={"ua_keys": set_cookie_uas},
        ))

    if "HIT" in cache_statuses and ("BYPASS" in cache_statuses or "DYNAMIC" in cache_statuses):
        findings.append(Finding(
            severity="WARN",
            layer="vary_cache_hygiene",
            code="cache_status_divergence_across_uas",
            message=f"{spec.path} shows mixed edge HIT vs BYPASS/DYNAMIC across UAs: {dict(cache_statuses)}",
            url=responses[0].url if responses else spec.path,
            evidence={"cf_cache_status": dict(cache_statuses)},
        ))

    return {
        "cf_cache_status": dict(cache_statuses),
        "vary_sets": dict(vary_sets),
        "set_cookie_uas": set_cookie_uas,
    }


def _check_accept_language(
    client: PoliteHttpClient,
    routes: Sequence[RouteSpec],
    findings: List[Finding],
) -> Dict[str, Any]:
    chrome = UA_BY_KEY["chrome_desktop"]
    results: Dict[str, List[Dict[str, Any]]] = {}

    for spec in routes:
        if not spec.check_accept_language:
            continue
        rows: List[Dict[str, Any]] = []
        base_title: Optional[str] = None
        base_canonical: Optional[List[str]] = None
        for label, header_val in ACCEPT_LANGUAGE_PROBES:
            resp = client.fetch(
                spec.path,
                chrome,
                accept_override=spec.accept_override,
                accept_language=header_val,
                omit_accept_language=(header_val is None),
            )
            row: Dict[str, Any] = {
                "probe": label,
                "accept_language": header_val,
                "status": resp.status,
                "location": resp.header("location"),
                "content_language": resp.header("content-language"),
                "vary": _parse_vary_tokens(resp.header_values("vary")),
                "cf_cache_status": resp.header("cf-cache-status"),
                "error": resp.error,
            }
            if resp.error:
                findings.append(Finding(
                    severity="ERROR",
                    layer="accept_language",
                    code="accept_language_transport_error",
                    message=f"{spec.path} Accept-Language={label} failed: {resp.error}",
                    url=resp.url,
                ))
            elif resp.status in (301, 302, 303, 307, 308):
                findings.append(Finding(
                    severity="WARN",
                    layer="accept_language",
                    code="accept_language_redirect",
                    message=f"{spec.path} redirected ({resp.status} -> {resp.header('location')}) under Accept-Language={label}; breaks edge caching and crawler predictability",
                    url=resp.url,
                    evidence={"probe": label, "location": resp.header("location")},
                ))
            elif resp.status != 200:
                findings.append(Finding(
                    severity="ERROR",
                    layer="accept_language",
                    code="accept_language_unexpected_status",
                    message=f"{spec.path} returned HTTP {resp.status} under Accept-Language={label}",
                    url=resp.url,
                ))
            elif spec.kind == "html":
                snap = extract_html_snapshot(resp.text())
                row["html_lang"] = snap.html_lang
                row["canonical"] = snap.canonicals
                if spec.expected_lang and not snap.html_lang.lower().startswith(spec.expected_lang):
                    findings.append(Finding(
                        severity="ERROR",
                        layer="accept_language",
                        code="accept_language_locale_flip",
                        message=f"{spec.path} flipped <html lang='{snap.html_lang}'> (expected '{spec.expected_lang}*') under Accept-Language={label}",
                        url=resp.url,
                    ))
                if base_title is None:
                    base_title = snap.title
                    base_canonical = snap.canonicals
                else:
                    if snap.title != base_title:
                        findings.append(Finding(
                            severity="WARN",
                            layer="accept_language",
                            code="accept_language_title_drift",
                            message=f"{spec.path} changed <title> under Accept-Language={label}",
                            url=resp.url,
                            evidence={"baseline": base_title, "probe_title": snap.title},
                        ))
                    if snap.canonicals != base_canonical:
                        findings.append(Finding(
                            severity="ERROR",
                            layer="accept_language",
                            code="accept_language_canonical_drift",
                            message=f"{spec.path} changed canonical under Accept-Language={label}",
                            url=resp.url,
                        ))
            elif spec.kind == "json":
                try:
                    data = json.loads(resp.text())
                    items = data.get("items") if isinstance(data, dict) else None
                    if isinstance(items, list) and spec.expected_lang == "en":
                        han_titles = sum(
                            1 for it in items if isinstance(it, dict) and HAN_RE.search(str(it.get("title", "")))
                        )
                        row["item_count"] = len(items)
                        row["han_title_count"] = han_titles
                        if han_titles > 0:
                            findings.append(Finding(
                                severity="WARN",
                                layer="accept_language",
                                code="accept_language_api_han_leak",
                                message=f"{spec.path} returned {han_titles}/{len(items)} Han titles under Accept-Language={label} despite ?lang=en",
                                url=resp.url,
                            ))
                except json.JSONDecodeError:
                    findings.append(Finding(
                        severity="ERROR",
                        layer="accept_language",
                        code="accept_language_invalid_json",
                        message=f"{spec.path} returned invalid JSON under Accept-Language={label}",
                        url=resp.url,
                    ))
            rows.append(row)
        results[spec.path] = rows
    return results


# ---------------------------------------------------------------------------
# Main audit runner
# ---------------------------------------------------------------------------

def run_audit(
    base_url: str = DEFAULT_BASE_URL,
    delay: float = DEFAULT_DELAY,
    timeout: float = DEFAULT_TIMEOUT,
    routes: Sequence[RouteSpec] = DEFAULT_ROUTES,
    skip_accept_language: bool = False,
    ua_groups: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    client = PoliteHttpClient(base_url, delay=delay, timeout=timeout)
    findings: List[Finding] = []

    # Layer 1: robots.txt
    robots_resp = client.fetch("/robots.txt", UA_BY_KEY["chrome_desktop"], accept_override="text/plain,*/*;q=0.8")
    policy, robots_summary = _check_robots_layer(robots_resp, routes, findings)

    # Filter routes' UA keys if --ua-groups is given (always keep baseline)
    active_routes: List[RouteSpec] = []
    for spec in routes:
        if ua_groups:
            keys = tuple(k for k in spec.ua_keys if k == "chrome_desktop" or UA_BY_KEY[k].group in ua_groups)
        else:
            keys = spec.ua_keys
        active_routes.append(dataclasses.replace(spec, ua_keys=keys))

    route_reports: Dict[str, Any] = {}
    social_reports: Dict[str, Any] = {}
    latency_all: List[float] = []
    latency_by_group: Dict[str, List[float]] = collections.defaultdict(list)
    challenge_hits: List[Dict[str, Any]] = []

    for spec in active_routes:
        resps: List[HttpResult] = []
        resp_by_ua: Dict[str, HttpResult] = {}
        for uk in spec.ua_keys:
            profile = UA_BY_KEY[uk]
            r = client.fetch(spec.path, profile, accept_override=spec.accept_override)
            resps.append(r)
            resp_by_ua[uk] = r
            if r.elapsed_ms > 0:
                latency_all.append(r.elapsed_ms)
                latency_by_group[profile.group].append(r.elapsed_ms)

        baseline = resp_by_ua.get("chrome_desktop")
        if baseline is None:
            continue

        baseline_snap: Optional[HtmlSnapshot] = None
        if spec.kind == "html" and baseline.status == 200 and not baseline.error:
            baseline_snap = extract_html_snapshot(baseline.text())

        ua_rows: List[Dict[str, Any]] = []
        for uk in spec.ua_keys:
            profile = UA_BY_KEY[uk]
            r = resp_by_ua[uk]
            allowed_by_robots = (
                policy.evaluate(profile.robots_token, spec.path)["allowed"] if policy else True
            )
            challenge = detect_challenge(r)
            row: Dict[str, Any] = {
                "ua_key": uk,
                "group": profile.group,
                "label": profile.label,
                "robots_allowed": allowed_by_robots,
                "status": r.status,
                "wire_bytes": r.wire_bytes,
                "decoded_bytes": len(r.body),
                "content_encoding": r.content_encoding,
                "content_type": r.header("content-type"),
                "cf_cache_status": r.header("cf-cache-status"),
                "age": r.header("age"),
                "vary": _parse_vary_tokens(r.header_values("vary")),
                "location": r.header("location"),
                "elapsed_ms": r.elapsed_ms,
                "challenge": challenge,
                "error": r.error,
            }

            if r.error:
                findings.append(Finding(
                    severity="ERROR",
                    layer="access_challenge",
                    code="transport_error",
                    message=f"{spec.path} failed for {uk}: {r.error}",
                    url=r.url,
                    ua_key=uk,
                ))
            elif challenge:
                challenge_hits.append({"path": spec.path, "ua_key": uk, "status": r.status, "challenge": challenge})
                findings.append(Finding(
                    severity="ERROR" if allowed_by_robots else "INFO",
                    layer="access_challenge",
                    code="bot_challenge_detected" if allowed_by_robots else "disallowed_bot_challenged",
                    message=(
                        f"{spec.path} returned challenge ({challenge['kind']}:{challenge['signal']}, HTTP {r.status}) "
                        f"to {uk} despite robots.txt {'ALLOW' if allowed_by_robots else 'DISALLOW'}"
                    ),
                    url=r.url,
                    ua_key=uk,
                    evidence=challenge,
                ))
            elif r.status in (403, 429, 503) and allowed_by_robots:
                findings.append(Finding(
                    severity="ERROR" if r.status == 403 else "WARN",
                    layer="access_challenge",
                    code="robots_allow_http_blocked",
                    message=f"{spec.path} returned HTTP {r.status} to {uk} even though robots.txt allows it",
                    url=r.url,
                    ua_key=uk,
                ))
            elif baseline.status == 200 and r.status != baseline.status:
                findings.append(Finding(
                    severity="ERROR",
                    layer="cloaking_parity",
                    code="cloaking_status_mismatch",
                    message=f"{spec.path} returned HTTP {r.status} to {uk} vs {baseline.status} to Chrome",
                    url=r.url,
                    ua_key=uk,
                    evidence={"baseline_status": baseline.status, "bot_status": r.status, "location": r.header("location")},
                ))
            elif r.status != baseline.status and r.header("location") != baseline.header("location"):
                findings.append(Finding(
                    severity="WARN",
                    layer="cloaking_parity",
                    code="cloaking_redirect_mismatch",
                    message=f"{spec.path} redirect target differs for {uk}: {r.header('location')} vs {baseline.header('location')}",
                    url=r.url,
                    ua_key=uk,
                ))

            if r.status == 200 and not r.error and not challenge:
                if spec.kind == "html" and baseline_snap is not None:
                    if uk == "chrome_desktop":
                        row["parity"] = {
                            "html_lang": baseline_snap.html_lang,
                            "title": baseline_snap.title,
                            "canonical": baseline_snap.canonicals,
                            "noindex": baseline_snap.is_noindex() or _x_robots_noindex(baseline.header_values("x-robots-tag")),
                            "hreflang_count": len(baseline_snap.hreflangs),
                            "h1_count": len(baseline_snap.h1s),
                            "jsonld_types": baseline_snap.jsonld_types,
                            "visible_chars": baseline_snap.visible_chars,
                            "len_ratio": 1.0,
                            "jaccard": 1.0,
                            "diffs": [],
                        }
                        if spec.check_social_meta:
                            social_reports.setdefault(spec.path, {})[uk] = _check_social_meta(spec, r, baseline_snap, findings)
                    else:
                        row["parity"] = _check_html_parity(spec, baseline, baseline_snap, r, findings)
                        if spec.check_social_meta and profile.group == "social":
                            cur_snap = extract_html_snapshot(r.text())
                            social_reports.setdefault(spec.path, {})[uk] = _check_social_meta(spec, r, cur_snap, findings)
                elif spec.kind != "html":
                    if uk == "chrome_desktop":
                        ok, state = _validate_machine_body(spec, r)
                        row["machine"] = {
                            "valid": ok,
                            "parse_state": state,
                            "content_type_base": _content_type_base(r.header("content-type")),
                            "decoded_bytes": len(r.body),
                            "len_ratio": 1.0,
                        }
                        if not ok:
                            findings.append(Finding(
                                severity="ERROR",
                                layer="machine_surface_parity",
                                code="machine_body_invalid",
                                message=f"{spec.path} baseline failed {spec.kind} validation ({state})",
                                url=r.url,
                                ua_key=uk,
                            ))
                    else:
                        row["machine"] = _check_machine_parity(spec, baseline, r, findings)
            ua_rows.append(row)

        cache_summary = _check_vary_and_cache(spec, resps, findings)
        route_reports[spec.path] = {
            "kind": spec.kind,
            "ua_count": len(spec.ua_keys),
            "cache_summary": cache_summary,
            "rows": ua_rows,
        }

    accept_language_summary: Dict[str, Any] = {}
    if not skip_accept_language:
        accept_language_summary = _check_accept_language(client, active_routes, findings)

    # Deduplicate baseline/repeated findings count
    counts = collections.Counter(f.severity for f in findings)
    group_latency_stats = {
        g: {
            "count": len(vals),
            "min_ms": round(min(vals), 1),
            "p50_ms": _percentile(vals, 50),
            "max_ms": round(max(vals), 1),
        }
        for g, vals in sorted(latency_by_group.items())
    }

    return {
        "tool": "crawler-parity-cloaking-audit.py",
        "version": "1.0.0",
        "base_url": client.base_url,
        "started_at": started_at,
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "verification_boundary": (
            "User-Agent string probes test edge WAF UA rules, origin cloaking, "
            "Vary/cache-key behavior, SSR social metadata, and Accept-Language "
            "stability. They do NOT prove reverse-DNS or ASN-verified IP allowlists "
            "for Googlebot, Bingbot, or official AI crawlers."
        ),
        "metrics": {
            "requests": client.request_count,
            "wire_bytes": client.total_wire_bytes,
            "decoded_bytes": client.total_decoded_bytes,
            "latency_min_ms": round(min(latency_all), 1) if latency_all else None,
            "latency_p50_ms": _percentile(latency_all, 50),
            "latency_p95_ms": _percentile(latency_all, 95),
            "latency_max_ms": round(max(latency_all), 1) if latency_all else None,
            "latency_by_group": group_latency_stats,
            "challenge_hits": len(challenge_hits),
        },
        "summary": {
            "ERROR": counts.get("ERROR", 0),
            "WARN": counts.get("WARN", 0),
            "INFO": counts.get("INFO", 0),
            "total_findings": len(findings),
            "routes_audited": len(active_routes),
            "ua_profiles_defined": len(UA_PROFILES),
        },
        "robots": robots_summary,
        "routes": route_reports,
        "social_preview": social_reports,
        "accept_language": accept_language_summary,
        "findings": [f.to_dict() for f in findings],
    }


def render_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    m = report["metrics"]
    lines = [
        "# Crawler Parity, Cloaking & AI-Bot Readiness Audit",
        "",
        f"- **Base URL**: `{report['base_url']}`",
        f"- **Run UTC**: `{report['started_at']}` -> `{report['finished_at']}`",
        f"- **Requests**: `{m['requests']}` (wire `{m['wire_bytes']:,}` B / decoded `{m['decoded_bytes']:,}` B)",
        f"- **Latency (ms)**: min `{m['latency_min_ms']}` / p50 `{m['latency_p50_ms']}` / p95 `{m['latency_p95_ms']}` / max `{m['latency_max_ms']}`",
        f"- **Findings**: `ERROR={s['ERROR']}`, `WARN={s['WARN']}`, `INFO={s['INFO']}` (`{s['total_findings']}` total)",
        f"- **Challenge hits**: `{m['challenge_hits']}`",
        "",
        "> **Verification boundary**: " + report["verification_boundary"],
        "",
        "## Route Summary",
        "",
        "| Route | Kind | UAs | 200 OK | Cache Statuses | Vary |",
        "| --- | --- | ---: | ---: | --- | --- |",
    ]
    for path, info in report["routes"].items():
        ok_cnt = sum(1 for r in info["rows"] if r["status"] == 200 and not r["challenge"] and not r["error"])
        cs = ", ".join(f"{k}:{v}" for k, v in info["cache_summary"]["cf_cache_status"].items())
        vs = "; ".join(f"{k}" for k in info["cache_summary"]["vary_sets"])
        lines.append(f"| `{path}` | {info['kind']} | {info['ua_count']} | {ok_cnt}/{info['ua_count']} | {cs} | `{vs}` |")

    lines.extend(["", "## Findings", ""])
    if not report["findings"]:
        lines.append("No findings.")
    else:
        for f in report["findings"]:
            target = f" `{f['url']}`" if f.get("url") else ""
            ua = f" [{f['ua_key']}]" if f.get("ua_key") else ""
            lines.append(f"- **[{f['severity']}]** `{f['layer']}/{f['code']}`{ua}{target} — {f['message']}")
    lines.append("")
    return "\n".join(lines)


def _atomic_write(path: str, content: str) -> None:
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".crawler-audit-", dir=directory)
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


def _exit_code(report: Dict[str, Any], fail_on: str) -> int:
    s = report["summary"]
    if fail_on == "none":
        return 0
    if fail_on == "warn":
        return 1 if (s["ERROR"] > 0 or s["WARN"] > 0) else 0
    return 1 if s["ERROR"] > 0 else 0


# ---------------------------------------------------------------------------
# Offline unit tests (--self-test)
# ---------------------------------------------------------------------------

class _MockAuditTests(unittest.TestCase):
    def test_robots_rfc9309_shared_group_and_longest_match(self) -> None:
        raw = (
            "User-agent: GPTBot\n"
            "User-agent: ClaudeBot\n"
            "Disallow: /\n"
            "Allow: /llms.txt$\n"
            "\n"
            "User-agent: *\n"
            "Allow: /api/v1/\n"
            "Allow: /api/mcp\n"
            "Disallow: /api/\n"
            "Disallow: /admin/\n"
            "Sitemap: https://example.test/sitemap.xml\n"
        )
        p = parse_robots_txt(raw)
        self.assertFalse(p.evaluate("GPTBot", "/")["allowed"])
        self.assertTrue(p.evaluate("ClaudeBot", "/llms.txt")["allowed"])
        self.assertFalse(p.evaluate("ClaudeBot", "/llms.txt?x=1")["allowed"])
        self.assertTrue(p.evaluate("Googlebot", "/api/v1/items")["allowed"])
        self.assertTrue(p.evaluate("OAI-SearchBot", "/api/mcp")["allowed"])
        self.assertFalse(p.evaluate("OAI-SearchBot", "/api/internal")["allowed"])
        self.assertEqual(p.sitemaps, ["https://example.test/sitemap.xml"])

    def test_robots_allow_wins_tie(self) -> None:
        raw = "User-agent: *\nDisallow: /foo\nAllow: /foo\n"
        p = parse_robots_txt(raw)
        self.assertTrue(p.evaluate("Googlebot", "/foo")["allowed"])

    def test_html_snapshot_and_jaccard(self) -> None:
        doc = (
            '<html lang="en"><head>'
            '<title>FinHot Live</title>'
            '<meta name="robots" content="index, follow">'
            '<link rel="canonical" href="https://example.test/">'
            '<link rel="alternate" hreflang="zh-CN" href="https://example.test/zh">'
            '<meta property="og:title" content="FinHot Live">'
            '<meta property="og:image" content="https://example.test/og.png">'
            '<meta name="twitter:card" content="summary_large_image">'
            '<script type="application/ld+json">{"@type":"WebSite"}</script>'
            '<style>.hide{display:none}</style>'
            '</head><body><h1>Global Finance Feed</h1><p>Fed holds rates steady.</p></body></html>'
        )
        snap = extract_html_snapshot(doc)
        self.assertEqual(snap.html_lang, "en")
        self.assertEqual(snap.title, "FinHot Live")
        self.assertEqual(snap.canonicals, ["https://example.test/"])
        self.assertEqual(snap.hreflangs, {"zh-cn": "https://example.test/zh"})
        self.assertEqual(snap.jsonld_types, ["WebSite"])
        self.assertFalse(snap.is_noindex())
        self.assertNotIn(".hide", snap.visible_text)
        self.assertGreater(token_jaccard("Fed holds rates steady", "Fed holds rates"), 0.7)

    def test_live_local_server_positive_and_negative_regressions(self) -> None:
        base_html = (
            '<!doctype html><html lang="en"><head>'
            '<title>Test Finance</title>'
            '<meta property="og:title" content="Test Finance">'
            '<meta property="og:description" content="Desc">'
            '<meta property="og:image" content="https://example.test/og.png">'
            '<meta property="og:url" content="http://127.0.0.1/">'
            '<meta name="twitter:card" content="summary_large_image">'
            '<meta name="twitter:title" content="Test Finance">'
            '<meta name="twitter:image" content="https://example.test/og.png">'
            '<link rel="canonical" href="http://127.0.0.1/">'
            '<link rel="alternate" hreflang="en" href="http://127.0.0.1/">'
            '<link rel="alternate" hreflang="zh-CN" href="http://127.0.0.1/zh">'
            '<script type="application/ld+json">{"@type":"NewsMediaOrganization"}</script>'
            '</head><body><h1>Test Finance</h1>'
            '<p>Central banks hold policy rates steady across major markets today.</p>'
            '</body></html>'
        )
        cloaked_html = base_html.replace(
            '<link rel="canonical" href="http://127.0.0.1/">',
            '<meta name="robots" content="noindex"><link rel="canonical" href="http://evil.test/">',
        )
        challenge_html = "<html><head><title>Just a moment...</title></head><body>/cdn-cgi/challenge-platform/</body></html>"

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                ua = self.headers.get("User-Agent", "")
                al = self.headers.get("Accept-Language", "")
                if self.path == "/robots.txt":
                    body = b"User-agent: *\nAllow: /api/v1/\nDisallow: /api/\nSitemap: http://127.0.0.1/sitemap.xml\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/good":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Cache-Control", "public, max-age=60, s-maxage=300")
                    self.send_header("CF-Cache-Status", "HIT")
                    self.end_headers()
                    self.wfile.write(base_html.encode("utf-8"))
                    return
                if self.path == "/bad":
                    if "GPTBot" in ua:
                        self.send_response(403)
                        self.send_header("Content-Type", "text/html")
                        self.send_header("cf-mitigated", "challenge")
                        self.end_headers()
                        self.wfile.write(challenge_html.encode("utf-8"))
                        return
                    if "Googlebot" in ua:
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html; charset=utf-8")
                        self.send_header("Vary", "User-Agent")
                        self.send_header("Set-Cookie", "sid=secret; Path=/")
                        self.send_header("Cache-Control", "public, s-maxage=60")
                        self.end_headers()
                        self.wfile.write(cloaked_html.encode("utf-8"))
                        return
                    if "Twitterbot" in ua:
                        no_og = "<!doctype html><html lang='en'><head><title>Test Finance</title></head><body><h1>Test Finance</h1><p>Central banks hold policy rates steady across major markets today.</p></body></html>"
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html; charset=utf-8")
                        self.end_headers()
                        self.wfile.write(no_og.encode("utf-8"))
                        return
                    if "zh-CN" in al:
                        self.send_response(302)
                        self.send_header("Location", "/zh")
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Cache-Control", "public, s-maxage=60")
                    self.end_headers()
                    self.wfile.write(base_html.encode("utf-8"))
                    return
                if self.path == "/api/v1/items":
                    if "ClaudeBot" in ua:
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html")
                        self.end_headers()
                        self.wfile.write(b"<html><body>generic interstitial</body></html>")
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(b'{"items":[{"title":"Fed holds rates"}]}')
                    return
                if self.path == "/feed.xml":
                    body = b'<?xml version="1.0"?><rss version="2.0"><channel><title>Fin</title></channel></rss>'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/rss+xml; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            good_routes = (
                RouteSpec(
                    path="/good",
                    kind="html",
                    ua_keys=("chrome_desktop", "googlebot_desktop", "oai_searchbot", "twitterbot"),
                    expected_lang="en",
                    check_social_meta=True,
                    check_accept_language=True,
                ),
                RouteSpec(
                    path="/feed.xml",
                    kind="xml",
                    ua_keys=("chrome_desktop", "googlebot_desktop", "empty_ua"),
                ),
            )
            good_report = run_audit(base, delay=0.0, routes=good_routes)
            self.assertEqual(good_report["summary"]["ERROR"], 0, good_report["findings"])
            self.assertEqual(good_report["summary"]["WARN"], 0, good_report["findings"])
            self.assertEqual(_exit_code(good_report, "error"), 0)

            bad_routes = (
                RouteSpec(
                    path="/bad",
                    kind="html",
                    ua_keys=("chrome_desktop", "googlebot_desktop", "gptbot", "twitterbot"),
                    expected_lang="en",
                    check_social_meta=True,
                    check_accept_language=True,
                ),
                RouteSpec(
                    path="/api/v1/items",
                    kind="json",
                    ua_keys=("chrome_desktop", "claudebot"),
                ),
            )
            bad_report = run_audit(base, delay=0.0, routes=bad_routes)
            codes = {f["code"] for f in bad_report["findings"]}
            self.assertIn("bot_challenge_detected", codes)
            self.assertIn("cloaking_noindex_mismatch", codes)
            self.assertIn("cloaking_canonical_mismatch", codes)
            self.assertIn("vary_fragments_cache", codes)
            self.assertIn("set_cookie_on_public_cache", codes)
            self.assertIn("social_missing_og_tags", codes)
            self.assertIn("accept_language_redirect", codes)
            self.assertIn("machine_content_type_mismatch", codes)
            self.assertIn("machine_body_invalid", codes)
            self.assertEqual(_exit_code(bad_report, "error"), 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_xml_dtd_rejected(self) -> None:
        resp = HttpResult(
            url="http://127.0.0.1/feed.xml",
            path="/feed.xml",
            ua_key="chrome_desktop",
            status=200,
            raw_headers=[],
            headers={"content-type": "application/xml"},
            multi_headers={},
            wire_bytes=64,
            body=b'<!DOCTYPE foo [<!ENTITY xxe "boom">]><rss/>',
            elapsed_ms=1.0,
        )
        ok, state = _validate_machine_body(RouteSpec("/feed.xml", "xml", ("chrome_desktop",)), resp)
        self.assertFalse(ok)
        self.assertEqual(state, "xml_contains_dtd_or_entity")

    def test_vary_and_gzip_missing_accept_encoding(self) -> None:
        findings: List[Finding] = []
        resp = HttpResult(
            url="http://127.0.0.1/",
            path="/",
            ua_key="chrome_desktop",
            status=200,
            raw_headers=[("Vary", "User-Agent"), ("Content-Encoding", "gzip")],
            headers={"vary": "User-Agent", "content-encoding": "gzip", "content-type": "text/html"},
            multi_headers={"vary": ["User-Agent"]},
            wire_bytes=100,
            body=b"<html></html>",
            elapsed_ms=5.0,
            content_encoding="gzip",
        )
        _check_vary_and_cache(RouteSpec("/", "html", ("chrome_desktop",)), [resp], findings)
        codes = {f.code for f in findings}
        self.assertIn("vary_fragments_cache", codes)
        self.assertIn("compressed_missing_vary_accept_encoding", codes)
        self.assertIn("content_type_missing_charset", codes)

    def test_empty_ua_omission_and_parse_vary_multi(self) -> None:
        self.assertEqual(_parse_vary_tokens(["Accept-Encoding, Origin", "origin, Accept"]), ["accept-encoding", "origin", "accept"])
        self.assertEqual(UA_BY_KEY["empty_ua"].user_agent, "")

    def test_accept_language_han_leak_detected(self) -> None:
        class ApiHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                al = self.headers.get("Accept-Language", "")
                if self.path == "/robots.txt":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(b"User-agent: *\nAllow: /\nSitemap: http://127.0.0.1/sitemap.xml\n")
                    return
                if "zh-CN" in al:
                    payload = '{"items":[{"title":"央行维持利率不变"}]}'
                else:
                    payload = '{"items":[{"title":"Central bank holds rates"}]}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(payload.encode("utf-8"))

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ApiHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            routes = (
                RouteSpec(
                    path="/api/v1/items?lang=en&limit=1",
                    kind="json",
                    ua_keys=("chrome_desktop",),
                    expected_lang="en",
                    check_accept_language=True,
                ),
            )
            rep = run_audit(f"http://127.0.0.1:{port}", delay=0.0, routes=routes)
            codes = {f["code"] for f in rep["findings"]}
            self.assertIn("accept_language_api_han_leak", codes)
        finally:
            server.shutdown()
            server.server_close()

    def test_robots_prefix_overlap_and_missing_ai_groups(self) -> None:
        findings: List[Finding] = []
        resp = HttpResult(
            url="https://example.test/robots.txt",
            path="/robots.txt",
            ua_key="chrome_desktop",
            status=200,
            raw_headers=[],
            headers={"content-type": "text/plain"},
            multi_headers={},
            wire_bytes=50,
            body=b"User-agent: *\nAllow: /api/v1/\nDisallow: /api/\nSitemap: https://example.test/s.xml\n",
            elapsed_ms=2.0,
        )
        _, summary = _check_robots_layer(resp, (), findings)
        codes = {f.code for f in findings}
        self.assertIn("robots_missing_charset", codes)
        self.assertIn("robots_no_explicit_ai_groups", codes)
        self.assertIn("robots_prefix_override_rules", codes)
        self.assertEqual(len(summary["prefix_overlaps"]), 1)

    def test_challenge_header_and_body_detection(self) -> None:
        r_hdr = HttpResult(
            url="https://example.test/",
            path="/",
            ua_key="gptbot",
            status=403,
            raw_headers=[],
            headers={"cf-mitigated": "challenge", "content-type": "text/html"},
            multi_headers={},
            wire_bytes=10,
            body=b"",
            elapsed_ms=1.0,
        )
        self.assertEqual(detect_challenge(r_hdr), {"kind": "header", "signal": "cf-mitigated:challenge"})
        r_turn = HttpResult(
            url="https://example.test/",
            path="/",
            ua_key="claudebot",
            status=200,
            raw_headers=[],
            headers={"content-type": "text/html"},
            multi_headers={},
            wire_bytes=100,
            body=b'<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>',
            elapsed_ms=1.0,
        )
        self.assertEqual(detect_challenge(r_turn), {"kind": "body", "signal": "turnstile"})

    def test_dynamic_cache_roll_similarity_downgraded_to_info(self) -> None:
        findings: List[Finding] = []
        base = HttpResult(
            url="https://example.test/",
            path="/",
            ua_key="chrome_desktop",
            status=200,
            raw_headers=[],
            headers={"cf-cache-status": "HIT", "etag": '"a"'},
            multi_headers={},
            wire_bytes=100,
            body=b"",
            elapsed_ms=1.0,
        )
        bot = HttpResult(
            url="https://example.test/",
            path="/",
            ua_key="googlebot_desktop",
            status=200,
            raw_headers=[],
            headers={"cf-cache-status": "MISS", "etag": '"b"'},
            multi_headers={},
            wire_bytes=100,
            body=b'<html lang="en"><head><title>T</title><link rel="canonical" href="https://example.test/"></head><body><h1>H</h1><p>one two three four five six seven eight</p></body></html>',
            elapsed_ms=1.0,
        )
        base_snap = extract_html_snapshot(
            '<html lang="en"><head><title>T</title><link rel="canonical" href="https://example.test/"></head><body><h1>H</h1><p>alpha beta gamma delta epsilon zeta eta theta</p></body></html>'
        )
        _check_html_parity(RouteSpec("/", "html", ("chrome_desktop", "googlebot_desktop")), base, base_snap, bot, findings)
        sim_findings = [f for f in findings if f.code == "cloaking_text_similarity_drift"]
        self.assertEqual(len(sim_findings), 1)
        self.assertEqual(sim_findings[0].severity, "INFO")

    def test_social_og_url_canonical_mismatch(self) -> None:
        findings: List[Finding] = []
        resp = HttpResult(
            url="https://example.test/",
            path="/",
            ua_key="twitterbot",
            status=200,
            raw_headers=[],
            headers={},
            multi_headers={},
            wire_bytes=10,
            body=b"",
            elapsed_ms=1.0,
        )
        snap = extract_html_snapshot(
            '<html lang="en"><head><link rel="canonical" href="https://example.test/">'
            '<meta property="og:title" content="T"><meta property="og:description" content="D">'
            '<meta property="og:image" content="http://example.test/i.png">'
            '<meta property="og:url" content="https://example.test/other">'
            '<meta name="twitter:card" content="summary"><meta name="twitter:title" content="T">'
            '<meta name="twitter:image" content="https://example.test/i.png"></head></html>'
        )
        _check_social_meta(RouteSpec("/", "html", ("twitterbot",)), resp, snap, findings)
        codes = {f.code for f in findings}
        self.assertIn("social_og_image_not_https", codes)
        self.assertIn("social_og_url_canonical_mismatch", codes)


def _run_self_tests() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(_MockAuditTests)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Zero-dependency crawler UA parity, cloaking, AI-bot readiness & robots enforcement auditor."
    )
    ap.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"Base URL to audit (default: {DEFAULT_BASE_URL})")
    ap.add_argument("--delay", type=float, default=DEFAULT_DELAY, help=f"Polite delay in seconds between requests (default: {DEFAULT_DELAY})")
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Socket timeout in seconds (default: {DEFAULT_TIMEOUT})")
    ap.add_argument("--ua-groups", default="", help="Comma-separated UA groups to include (search,ai,social,cli); empty=all")
    ap.add_argument("--skip-accept-language", action="store_true", help="Skip Accept-Language stability probes")
    ap.add_argument("--json", dest="json_out", default="", help="Write JSON report to file path, or '-' for stdout")
    ap.add_argument("--md", dest="md_out", default="", help="Write Markdown report to file path, or '-' for stdout")
    ap.add_argument("--fail-on", choices=("error", "warn", "none"), default="error", help="Exit non-zero threshold (default: error)")
    ap.add_argument("--self-test", action="store_true", help="Run offline unit tests (no network access)")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        return _run_self_tests()

    ua_groups: Optional[Set[str]] = None
    if args.ua_groups.strip():
        allowed_groups = {"search", "ai", "social", "cli"}
        ua_groups = {g.strip().lower() for g in args.ua_groups.split(",") if g.strip()}
        unknown = ua_groups - allowed_groups
        if unknown:
            print(f"Unknown --ua-groups: {sorted(unknown)}", file=sys.stderr)
            return 2

    report = run_audit(
        base_url=args.base_url,
        delay=args.delay,
        timeout=args.timeout,
        skip_accept_language=args.skip_accept_language,
        ua_groups=ua_groups,
    )

    if args.json_out == "-":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif args.json_out:
        _atomic_write(args.json_out, json.dumps(report, indent=2, ensure_ascii=False) + "\n")

    md = render_markdown(report)
    if args.md_out == "-":
        print(md)
    elif args.md_out:
        _atomic_write(args.md_out, md)
    elif args.json_out != "-":
        print(md)

    return _exit_code(report, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())

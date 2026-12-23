#!/usr/bin/env python3
"""Zero-dependency cross-manifest AI & crawler discovery surface auditor.

Uses only the Python 3.8+ standard library. Performs a read-only, six-layer
audit spanning crawler discovery, LLM discovery, RFC 9727/APIs.json catalogs,
OpenAPI 3.1, MCP well-known & repo manifests, OPML feeds, and RFC 9116
security.txt:

  1. Core surface fetch & transport hygiene: probes /robots.txt, /sitemap.xml
     (plus child sitemaps), /llms.txt, /en/llms.txt, /llms-full.txt,
     /en/llms-full.txt, /.well-known/mcp.json, /.well-known/api-catalog
     (RFC 9727 Linkset + Link header + profile), /.well-known/apis.json vs
     /apis.json SHA-256 alias parity, /.well-known/bounty-mcp-registry.txt,
     /.well-known/security.txt (RFC 9116), and /openapi-v1.json. Rejects
     XML DTD/ENTITY declarations.
  2. Repo manifest & OPML parity (--repo-dir): inspects server.json,
     plugin.json, gemini-extension.json, .grok-plugin/plugin.json, mcp.json,
     .mcp.json, finhot.opml, and llms-install.md. Checks MCP endpoint URL,
     repository URL, bounty registry identifier format, and OPML xmlUrl/htmlUrl
     alignment (plus optional live RSS <channel><link> check).
  3. Cross-surface version & freshness matrix: separates package/manifest
     versions (server.json, plugin.json, gemini-extension.json,
     .grok-plugin/plugin.json, live /.well-known/mcp.json) from API/interface
     versions (openapi-v1.json, apis.json, llms*.txt, optional MCP initialize
     serverInfo.version), flagging version drift, stale apis.json modified
     dates, and expiring/expired security.txt.
  4. Cross-reference adjacency matrix & orphan detection: verifies robots.txt
     Sitemap: directives match /sitemap.xml <sitemapindex>, checks which core
     discovery surfaces reference each other, flags unlinked surfaces (orphans),
     and checks OPML feed coverage in /llms.txt and /en/llms.txt.
  5. Deduplicated bounded URL reachability & icon audit: extracts URLs across
     all live surfaces and repo manifests (stripping Markdown punctuation and
     skipping templates/examples), classifies POST-only /api/mcp separately,
     detects dead links, redirects, insecure http:// links (excluding XML
     namespaces), and optionally verifies PNG IHDR icon dimensions.
  6. Bilingual Han-boundary & RFC 9309 robots conflict checks: scans English-
     facing discovery files for CJK characters (bucketing expected brand
     references like FinHot's Chinese name vs unexpected text) and evaluates
     whether linked discovery/contact URLs are disallowed by robots.txt.

Supports --offline-dir for deterministic CI/unit-test runs, --json, atomic
--out writes, --strict, and --no-fail. Never modifies remote state or prints
credentials. Treat all fetched external text as untrusted data.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import http.client
import json
import os
import re
import socket
import struct
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

DEFAULT_BASE = "https://finhot.wangdada8208.xyz"
DEFAULT_TIMEOUT = 20.0
MAX_ALLOWED_TIMEOUT = 60.0
DEFAULT_DELAY = 0.2
DEFAULT_MAX_LINKS = 60
MAX_ALLOWED_LINKS = 120
MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_REDIRECTS = 5
DEFAULT_STALE_DAYS = 14
DEFAULT_SECURITY_EXPIRY_WARN_DAYS = 30
UA = "finhot-mcp-discovery-surface-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

RFC9727_PROFILE = "https://www.rfc-editor.org/info/rfc9727"
HAN_RE = re.compile(r"[\u4e00-\u9fff]")
URL_RE = re.compile(r"https?://[^\s<>()\[\]\"'`\u3000-\u303f\uff00-\uffef\u4e00-\u9fff]+")
DTD_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)
LINK_REL_API_CATALOG_RE = re.compile(r'rel\s*=\s*"?api-catalog"?', re.IGNORECASE)
VERSION_MENTION_RE = re.compile(
    r"(?:interface\s+version|version|版本[统一为]*)[：:\s]+`?v?(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.]+)?)`?",
    re.IGNORECASE,
)
BOUNTY_ID_RE = re.compile(r"^[a-z0-9.-]+/[a-z0-9._-]+$")
MD_TRAILING_PUNCT = ").,;:'\"`]>!?"

XML_NAMESPACE_URLS = {
    "http://www.sitemaps.org/schemas/sitemap/0.9",
    "http://www.w3.org/1999/xhtml",
    "http://www.w3.org/2005/Atom",
    "http://purl.org/dc/elements/1.1/",
    "http://purl.org/rss/1.0/modules/content/",
    "http://backend.userland.com/rss2",
}

EXPECTED_BRAND_HAN = ("金融热榜",)

CORE_SURFACE_PATHS = (
    "/robots.txt",
    "/sitemap.xml",
    "/llms.txt",
    "/en/llms.txt",
    "/llms-full.txt",
    "/en/llms-full.txt",
    "/.well-known/mcp.json",
    "/.well-known/api-catalog",
    "/.well-known/apis.json",
    "/apis.json",
    "/.well-known/bounty-mcp-registry.txt",
    "/.well-known/security.txt",
    "/openapi-v1.json",
)

KEY_GRAPH_NODES = (
    "/robots.txt",
    "/sitemap.xml",
    "/llms.txt",
    "/en/llms.txt",
    "/llms-full.txt",
    "/en/llms-full.txt",
    "/.well-known/mcp.json",
    "/.well-known/api-catalog",
    "/.well-known/apis.json",
    "/openapi-v1.json",
    "/.well-known/bounty-mcp-registry.txt",
    "/.well-known/security.txt",
    "/api/mcp",
    "/feed.xml",
    "/en/feed.xml",
)

REPO_JSON_MANIFESTS = (
    "server.json",
    "plugin.json",
    "gemini-extension.json",
    ".grok-plugin/plugin.json",
    "mcp.json",
    ".mcp.json",
)

PACKAGE_MANIFEST_SOURCES = (
    "repo:server.json",
    "repo:plugin.json",
    "repo:gemini-extension.json",
    "repo:.grok-plugin/plugin.json",
    "live:/.well-known/mcp.json",
)

API_VERSION_SOURCES = (
    "live:/openapi-v1.json",
    "live:/.well-known/apis.json",
    "live:/llms.txt",
    "live:/en/llms.txt",
    "live:/llms-full.txt",
    "live:/en/llms-full.txt",
    "live:mcp:initialize",
)


class AuditError(RuntimeError):
    """Configuration or fixture error."""


@dataclasses.dataclass
class HttpResponse:
    url: str
    method: str
    status: Optional[int]
    headers: Dict[str, str]
    body: bytes
    error: str = ""
    redirect_chain: List[Dict[str, Any]] = dataclasses.field(default_factory=list)
    truncated: bool = False


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_base_url(raw: str, *, allow_http: bool = False, label: str = "--base") -> str:
    parsed = urllib.parse.urlparse(raw.strip())
    if parsed.scheme not in (("https", "http") if allow_http else ("https",)):
        allowed = "https:// or http://" if allow_http else "https://"
        raise AuditError(f"{label} must use {allowed} (got {raw!r})")
    if not parsed.netloc:
        raise AuditError(f"{label} must include a host (got {raw!r})")
    if parsed.username or parsed.password:
        raise AuditError(f"{label} must not embed credentials")
    if parsed.query or parsed.fragment:
        raise AuditError(f"{label} must not include query or fragment")
    return raw.strip().rstrip("/")


def normalize_url_for_graph(url: str) -> str:
    parsed = urllib.parse.urlparse(url.strip())
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    if scheme == "https" and netloc.endswith(":443"):
        netloc = netloc[:-4]
    elif scheme == "http" and netloc.endswith(":80"):
        netloc = netloc[:-3]
    path = parsed.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    return urllib.parse.urlunparse((scheme, netloc, path, "", parsed.query, ""))


def clean_extracted_url(raw: str) -> Optional[str]:
    url = raw.strip()
    while url and url[-1] in MD_TRAILING_PUNCT:
        if url[-1] == ")" and url.count("(") >= url.count(")"):
            break
        url = url[:-1]
    if not url or not url.startswith(("http://", "https://")):
        return None
    if any(ch in url for ch in ("{", "}", "<", ">", "*", "\\")):
        return None
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host or "." not in host:
        return None
    if host.endswith(".example") or host in {"example.com", "example.org", "example.net"}:
        return None
    return url


def extract_urls(text: str) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for match in URL_RE.findall(text):
        cleaned = clean_extracted_url(match)
        if not cleaned or cleaned in XML_NAMESPACE_URLS:
            continue
        if cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    return out


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_iso_datetime(value: str) -> Optional[dt.datetime]:
    raw = value.strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(raw)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        pass
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        try:
            d = dt.date.fromisoformat(raw)
            return dt.datetime(d.year, d.month, d.day, tzinfo=dt.timezone.utc)
        except ValueError:
            return None
    return None


def parse_png_ihdr(data: bytes) -> Optional[Tuple[int, int]]:
    if len(data) < 24:
        return None
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    if data[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", data[16:24])
    return int(width), int(height)


def has_xml_dtd_or_entity(raw_bytes: bytes) -> bool:
    head = raw_bytes[:8192].decode("utf-8", errors="ignore")
    return bool(DTD_RE.search(head))


def local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def parse_rfc9309_robots(text: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Parse robots.txt groups for User-agent matching and Sitemap directives."""
    sitemaps: List[str] = []
    groups: List[Dict[str, Any]] = []
    current_agents: List[str] = []
    current_rules: List[Tuple[str, str]] = []
    seen_rule_in_group = False

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        field = key.strip().lower()
        value = val.strip()
        if field == "sitemap":
            if value:
                sitemaps.append(value)
        elif field == "user-agent":
            if seen_rule_in_group and current_agents:
                groups.append({"agents": current_agents, "rules": current_rules})
                current_agents = []
                current_rules = []
                seen_rule_in_group = False
            if value:
                current_agents.append(value.lower())
        elif field in ("allow", "disallow"):
            if current_agents:
                seen_rule_in_group = True
                if value:
                    current_rules.append((field, value))
    if current_agents:
        groups.append({"agents": current_agents, "rules": current_rules})
    return groups, sitemaps


def _robots_pattern_matches(pattern: str, target: str) -> Tuple[bool, int]:
    """Linear-time RFC 9309 wildcard/end-anchor matching returning (matched, length)."""
    anchored_end = pattern.endswith("$")
    core = pattern[:-1] if anchored_end else pattern
    parts = core.split("*")
    pos = 0
    if parts[0]:
        if not target.startswith(parts[0]):
            return False, 0
        pos = len(parts[0])
    for part in parts[1:-1]:
        if not part:
            continue
        idx = target.find(part, pos)
        if idx == -1:
            return False, 0
        pos = idx + len(part)
    last = parts[-1]
    if len(parts) > 1:
        if anchored_end:
            if not target.endswith(last) or len(target) - len(last) < pos:
                return False, 0
        else:
            if last and target.find(last, pos) == -1:
                return False, 0
    else:
        if anchored_end and len(target) != len(parts[0]):
            return False, 0
    return True, len(pattern)


def robots_is_allowed(groups: Sequence[Mapping[str, Any]], path_and_query: str, user_agent: str = "*") -> Tuple[bool, Optional[Tuple[str, str]]]:
    ua_l = user_agent.lower()
    best_rules: List[Tuple[str, str]] = []
    best_agent_len = -1
    for grp in groups:
        for agent in grp["agents"]:
            if agent == ua_l or (ua_l != "*" and agent != "*" and ua_l.startswith(agent)):
                if len(agent) > best_agent_len:
                    best_agent_len = len(agent)
                    best_rules = list(grp["rules"])
    if best_agent_len == -1:
        for grp in groups:
            if "*" in grp["agents"]:
                best_rules.extend(grp["rules"])
    if not best_rules:
        return True, None

    matched_len = -1
    matched_action = "allow"
    matched_rule: Optional[Tuple[str, str]] = None
    for action, pattern in best_rules:
        ok, pat_len = _robots_pattern_matches(pattern, path_and_query)
        if not ok:
            continue
        if pat_len > matched_len or (pat_len == matched_len and action == "allow" and matched_action == "disallow"):
            matched_len = pat_len
            matched_action = action
            matched_rule = (action, pattern)
    return matched_action != "disallow", matched_rule


def parse_security_txt(text: str) -> Dict[str, List[str]]:
    fields: Dict[str, List[str]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        fields.setdefault(key.strip().lower(), []).append(val.strip())
    return fields


def parse_sse_or_json(body: bytes, content_type: str) -> Optional[Dict[str, Any]]:
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return None
    if "text/event-stream" in content_type.lower() or text.startswith("event:") or text.startswith("data:"):
        data_lines: List[str] = []
        for line in text.splitlines():
            if line.startswith("data:"):
                data_lines.append(line[5:].strip())
        if data_lines:
            try:
                parsed = json.loads("\n".join(data_lines))
                return parsed if isinstance(parsed, dict) else None
            except ValueError:
                pass
            for dl in reversed(data_lines):
                try:
                    parsed = json.loads(dl)
                    if isinstance(parsed, dict):
                        return parsed
                except ValueError:
                    continue
        return None
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except ValueError:
        return None


def classify_han_hits(text: str) -> Dict[str, Any]:
    brand_hits = 0
    remaining = text
    for brand in EXPECTED_BRAND_HAN:
        count = remaining.count(brand)
        if count:
            brand_hits += count
            remaining = remaining.replace(brand, "")
    unexpected_chars = HAN_RE.findall(remaining)
    snippets: List[str] = []
    if unexpected_chars:
        for line in text.splitlines():
            line_no_brand = line
            for brand in EXPECTED_BRAND_HAN:
                line_no_brand = line_no_brand.replace(brand, "")
            if HAN_RE.search(line_no_brand):
                snippets.append(line.strip()[:120])
                if len(snippets) >= 3:
                    break
    return {
        "brandHits": brand_hits,
        "unexpectedCount": len(unexpected_chars),
        "samples": snippets,
    }


def _collect_json_strings(obj: Any, path: str = "$") -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((path, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_collect_json_strings(v, f"{path}.{k}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            out.extend(_collect_json_strings(item, f"{path}[{idx}]"))
    return out


class Transport:
    def request(
        self,
        url: str,
        method: str = "GET",
        headers: Optional[Mapping[str, str]] = None,
        body: Optional[bytes] = None,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        raise NotImplementedError


def _encode_request_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    try:
        ascii_host = host.encode("idna").decode("ascii") if host else ""
    except UnicodeError:
        ascii_host = host
    netloc = ascii_host
    if parsed.port is not None:
        netloc = f"{ascii_host}:{parsed.port}"
    path = urllib.parse.quote(parsed.path, safe="/:@!$&'()*+,;=-._~%")
    query = urllib.parse.quote(parsed.query, safe="=&/:@!$'()*+,;-._~%?")
    return urllib.parse.urlunsplit((parsed.scheme, netloc, path, query, ""))


class LiveTransport(Transport):
    def __init__(self, timeout: float = DEFAULT_TIMEOUT, delay: float = DEFAULT_DELAY) -> None:
        self.timeout = min(max(timeout, 1.0), MAX_ALLOWED_TIMEOUT)
        self.delay = max(delay, 0.0)
        self._last_req = 0.0
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    def _throttle(self) -> None:
        if self.delay <= 0:
            return
        elapsed = time.monotonic() - self._last_req
        if elapsed < self.delay:
            time.sleep(self.delay - elapsed)
        self._last_req = time.monotonic()

    def request(
        self,
        url: str,
        method: str = "GET",
        headers: Optional[Mapping[str, str]] = None,
        body: Optional[bytes] = None,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        current = url
        chain: List[Dict[str, Any]] = []
        req_headers = {"User-Agent": UA}
        if headers:
            req_headers.update(headers)

        for _ in range(MAX_REDIRECTS + 1):
            self._throttle()
            safe_url = _encode_request_url(current)
            req = urllib.request.Request(safe_url, data=body, headers=req_headers, method=method)
            try:
                with self._opener.open(req, timeout=self.timeout) as resp:
                    raw = resp.read(MAX_BODY_BYTES + 1)
                    truncated = len(raw) > MAX_BODY_BYTES
                    if truncated:
                        raw = raw[:MAX_BODY_BYTES]
                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                    return HttpResponse(
                        url=current,
                        method=method,
                        status=int(resp.status),
                        headers=resp_headers,
                        body=raw,
                        redirect_chain=chain,
                        truncated=truncated,
                    )
            except urllib.error.HTTPError as exc:
                resp_headers = {k.lower(): v for k, v in exc.headers.items()}
                location = resp_headers.get("location", "")
                if follow_redirects and exc.code in (301, 302, 303, 307, 308) and location:
                    next_url = urllib.parse.urljoin(current, location)
                    chain.append({"status": int(exc.code), "from": current, "to": next_url})
                    current = next_url
                    continue
                try:
                    raw = exc.read(MAX_BODY_BYTES + 1)
                except Exception:
                    raw = b""
                truncated = len(raw) > MAX_BODY_BYTES
                if truncated:
                    raw = raw[:MAX_BODY_BYTES]
                return HttpResponse(
                    url=current,
                    method=method,
                    status=int(exc.code),
                    headers=resp_headers,
                    body=raw,
                    redirect_chain=chain,
                    truncated=truncated,
                )
            except (urllib.error.URLError, http.client.HTTPException, socket.timeout, OSError, UnicodeError, ValueError) as exc:
                return HttpResponse(
                    url=current,
                    method=method,
                    status=None,
                    headers={},
                    body=b"",
                    error=str(exc),
                    redirect_chain=chain,
                )
        return HttpResponse(
            url=current,
            method=method,
            status=None,
            headers={},
            body=b"",
            error=f"Exceeded {MAX_REDIRECTS} redirects",
            redirect_chain=chain,
        )


class OfflineTransport(Transport):
    """Serves fixtures defined in <offline_dir>/manifest.json."""

    def __init__(self, offline_dir: Path) -> None:
        manifest_path = offline_dir / "manifest.json"
        if not manifest_path.is_file():
            raise AuditError(f"Offline manifest not found: {manifest_path}")
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise AuditError(f"Invalid offline manifest JSON: {exc}") from exc
        if not isinstance(manifest, dict):
            raise AuditError("Offline manifest must be a JSON object")
        self.offline_dir = offline_dir
        self.routes: Dict[Tuple[str, str], Mapping[str, Any]] = {}
        self.default_status: Optional[int] = manifest.get("defaultStatus", 404)
        entries = manifest.get("responses", {})
        if not isinstance(entries, dict):
            raise AuditError("Offline manifest 'responses' must be an object")
        for key, spec in entries.items():
            if not isinstance(spec, dict):
                continue
            if " " in key and key.split(" ", 1)[0].isupper():
                meth, target = key.split(" ", 1)
                self.routes[(meth.upper(), target.strip())] = spec
            else:
                self.routes[("GET", key.strip())] = spec
                self.routes[("HEAD", key.strip())] = spec

    def request(
        self,
        url: str,
        method: str = "GET",
        headers: Optional[Mapping[str, str]] = None,
        body: Optional[bytes] = None,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        meth = method.upper()
        parsed = urllib.parse.urlparse(url)
        path_only = parsed.path or "/"
        candidates = [
            (meth, url),
            (meth, path_only),
            ("GET", url) if meth == "HEAD" else (meth, url),
            ("GET", path_only) if meth == "HEAD" else (meth, path_only),
        ]
        spec = None
        for key in candidates:
            if key in self.routes:
                spec = self.routes[key]
                break
        if spec is None:
            return HttpResponse(url=url, method=meth, status=self.default_status, headers={}, body=b"")
        resp_headers = {str(k).lower(): str(v) for k, v in (spec.get("headers") or {}).items()}
        payload = b""
        if "file" in spec:
            fpath = self.offline_dir / str(spec["file"])
            payload = fpath.read_bytes()
        elif "body" in spec:
            raw_body = spec["body"]
            if isinstance(raw_body, (dict, list)):
                payload = json.dumps(raw_body, ensure_ascii=False).encode("utf-8")
            else:
                payload = str(raw_body).encode("utf-8")
        if meth == "HEAD":
            payload = b""
        chain = list(spec.get("redirectChain") or [])
        return HttpResponse(
            url=str(spec.get("finalUrl", url)),
            method=meth,
            status=spec.get("status", 200),
            headers=resp_headers,
            body=payload,
            error=str(spec.get("error", "")),
            redirect_chain=chain,
        )


def _add_finding(
    findings: List[Dict[str, Any]],
    severity: str,
    code: str,
    subject: str,
    message: str,
) -> None:
    findings.append({
        "severity": severity,
        "code": code,
        "subject": subject,
        "message": message,
    })


def _extract_openapi_versions_and_han(spec: Mapping[str, Any]) -> Tuple[Optional[str], List[Tuple[str, str]]]:
    info = spec.get("info") if isinstance(spec.get("info"), dict) else {}
    version = str(info["version"]) if isinstance(info.get("version"), str) else None
    han_fields: List[Tuple[str, str]] = []
    for path, val in _collect_json_strings(spec):
        if HAN_RE.search(val):
            han_fields.append((path, val))
    return version, han_fields


def _extract_llms_version(text: str) -> Optional[str]:
    match = VERSION_MENTION_RE.search(text)
    return match.group(1) if match else None


def _load_repo_manifests(repo_dir: Optional[Path], findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "repoDir": str(repo_dir) if repo_dir else None,
        "manifests": {},
        "opml": None,
        "llmsInstall": None,
    }
    if not repo_dir or not repo_dir.is_dir():
        return data

    for rel in REPO_JSON_MANIFESTS:
        fpath = repo_dir / rel
        if not fpath.is_file():
            continue
        raw = fpath.read_text(encoding="utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            _add_finding(findings, "ERROR", "repo_manifest_invalid_json", rel, f"Invalid JSON: {exc}")
            data["manifests"][rel] = {"ok": False, "error": str(exc)}
            continue

        mcp_urls: List[str] = []
        if isinstance(parsed.get("remotes"), list):
            for r in parsed["remotes"]:
                if isinstance(r, dict) and isinstance(r.get("url"), str):
                    mcp_urls.append(r["url"])
        if isinstance(parsed.get("mcpServers"), dict):
            for srv in parsed["mcpServers"].values():
                if isinstance(srv, dict) and isinstance(srv.get("url"), str):
                    mcp_urls.append(srv["url"])

        repo_url = None
        if isinstance(parsed.get("repository"), dict):
            repo_url = parsed["repository"].get("url")
        elif isinstance(parsed.get("repository"), str):
            repo_url = parsed["repository"]

        icons = []
        if isinstance(parsed.get("icons"), list):
            for icon in parsed["icons"]:
                if isinstance(icon, dict) and isinstance(icon.get("src"), str):
                    icons.append({
                        "src": icon["src"],
                        "mimeType": icon.get("mimeType"),
                        "sizes": icon.get("sizes") or [],
                    })

        data["manifests"][rel] = {
            "ok": True,
            "name": parsed.get("name"),
            "version": parsed.get("version"),
            "mcpUrls": mcp_urls,
            "repositoryUrl": repo_url,
            "homepage": parsed.get("homepage") or parsed.get("websiteUrl"),
            "icons": icons,
            "urls": extract_urls(raw),
            "han": classify_han_hits(raw),
        }

    opml_path = repo_dir / "finhot.opml"
    if opml_path.is_file():
        raw_bytes = opml_path.read_bytes()
        if has_xml_dtd_or_entity(raw_bytes):
            _add_finding(findings, "ERROR", "opml_dtd_rejected", "finhot.opml", "XML contains forbidden DTD/ENTITY")
            data["opml"] = {"ok": False, "error": "DTD/ENTITY rejected"}
        else:
            try:
                root = ET.fromstring(raw_bytes)
                feeds: List[Dict[str, str]] = []
                for elem in root.iter():
                    if local_tag(elem.tag) == "outline" and elem.attrib.get("xmlUrl"):
                        feeds.append({
                            "title": elem.attrib.get("title") or elem.attrib.get("text") or "",
                            "xmlUrl": elem.attrib.get("xmlUrl", ""),
                            "htmlUrl": elem.attrib.get("htmlUrl", ""),
                            "type": elem.attrib.get("type", ""),
                        })
                data["opml"] = {
                    "ok": True,
                    "version": root.attrib.get("version", ""),
                    "feedCount": len(feeds),
                    "feeds": feeds,
                }
            except ET.ParseError as exc:
                _add_finding(findings, "ERROR", "opml_invalid_xml", "finhot.opml", f"Invalid XML: {exc}")
                data["opml"] = {"ok": False, "error": str(exc)}

    install_path = repo_dir / "llms-install.md"
    if install_path.is_file():
        text = install_path.read_text(encoding="utf-8", errors="replace")
        data["llmsInstall"] = {
            "bytes": len(text.encode("utf-8")),
            "urls": extract_urls(text),
            "han": classify_han_hits(text),
        }

    return data


def _extract_sitemap_locs(xml_bytes: bytes, label: str, findings: List[Dict[str, Any]]) -> Tuple[str, List[str]]:
    if has_xml_dtd_or_entity(xml_bytes):
        _add_finding(findings, "ERROR", "xml_dtd_rejected", label, "XML contains forbidden DTD/ENTITY")
        return "invalid", []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        _add_finding(findings, "ERROR", "xml_parse_error", label, f"Invalid XML: {exc}")
        return "invalid", []
    kind = local_tag(root.tag)
    locs: List[str] = []
    for elem in root.iter():
        if local_tag(elem.tag) == "loc" and elem.text:
            locs.append(elem.text.strip())
    return kind, locs


def _extract_rss_channel_link(xml_bytes: bytes) -> Optional[str]:
    if has_xml_dtd_or_entity(xml_bytes):
        return None
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return None
    root_name = local_tag(root.tag)
    if root_name == "rss":
        for child in root:
            if local_tag(child.tag) == "channel":
                for sub in child:
                    if local_tag(sub.tag) == "link" and sub.text:
                        return sub.text.strip()
    elif root_name == "feed":
        for child in root:
            if local_tag(child.tag) == "link" and child.attrib.get("rel", "alternate") == "alternate":
                if child.attrib.get("href"):
                    return child.attrib["href"].strip()
    return None


def run_audit(
    base: str,
    transport: Transport,
    *,
    repo_dir: Optional[Path] = None,
    max_links: int = DEFAULT_MAX_LINKS,
    check_icons: bool = False,
    check_mcp: bool = False,
    check_opml_live: bool = False,
    stale_days: int = DEFAULT_STALE_DAYS,
    now_utc: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    now = now_utc or dt.datetime.now(dt.timezone.utc)
    findings: List[Dict[str, Any]] = []
    surfaces: Dict[str, Dict[str, Any]] = {}
    raw_texts: Dict[str, str] = {}
    parsed_docs: Dict[str, Any] = {}
    urls_by_source: Dict[str, List[str]] = {}
    icon_candidates: List[Dict[str, Any]] = []

    # --- Layer 1: Core Discovery Surface Fetch & Hygiene ---
    for path in CORE_SURFACE_PATHS:
        url = base + path
        resp = transport.request(url, method="GET")
        ct = resp.headers.get("content-type", "")
        link_hdr = resp.headers.get("link", "")
        entry: Dict[str, Any] = {
            "url": url,
            "status": resp.status,
            "bytes": len(resp.body),
            "sha256": sha256_hex(resp.body) if resp.body else "",
            "contentType": ct,
            "linkHeader": link_hdr,
            "cacheControl": resp.headers.get("cache-control", ""),
            "redirects": len(resp.redirect_chain),
            "error": resp.error,
        }
        surfaces[path] = entry
        if resp.error:
            _add_finding(findings, "ERROR", "surface_fetch_error", path, f"Fetch failed: {resp.error}")
            continue
        if resp.status != 200:
            _add_finding(findings, "ERROR", "surface_non_200", path, f"Expected HTTP 200, got {resp.status}")
            continue
        if resp.truncated:
            _add_finding(findings, "WARN", "surface_truncated", path, f"Response exceeded {MAX_BODY_BYTES} bytes")

        text = resp.body.decode("utf-8", errors="replace")
        raw_texts[path] = text
        urls_by_source[f"live:{path}"] = extract_urls(text)

        if path in ("/.well-known/mcp.json", "/.well-known/api-catalog", "/.well-known/apis.json", "/apis.json", "/openapi-v1.json"):
            try:
                parsed_docs[path] = json.loads(text)
            except ValueError as exc:
                _add_finding(findings, "ERROR", "surface_invalid_json", path, f"Invalid JSON: {exc}")

    # Alias SHA-256 parity: /.well-known/apis.json vs /apis.json
    apis_wk = surfaces.get("/.well-known/apis.json", {})
    apis_root = surfaces.get("/apis.json", {})
    apis_alias_match = bool(
        apis_wk.get("status") == 200
        and apis_root.get("status") == 200
        and apis_wk.get("sha256") == apis_root.get("sha256")
    )
    if apis_wk.get("status") == 200 and apis_root.get("status") == 200 and not apis_alias_match:
        _add_finding(
            findings,
            "ERROR",
            "apis_json_alias_drift",
            "/apis.json",
            "/.well-known/apis.json and /apis.json bytes differ (SHA-256 mismatch)",
        )

    # RFC 9727 api-catalog checks
    api_cat_meta = surfaces.get("/.well-known/api-catalog", {})
    api_cat_doc = parsed_docs.get("/.well-known/api-catalog")
    if api_cat_meta.get("status") == 200:
        ct_l = api_cat_meta.get("contentType", "").lower()
        if "application/linkset+json" not in ct_l:
            _add_finding(findings, "WARN", "api_catalog_content_type", "/.well-known/api-catalog", f"Expected application/linkset+json, got {api_cat_meta.get('contentType')!r}")
        if RFC9727_PROFILE not in ct_l:
            _add_finding(findings, "WARN", "api_catalog_profile_missing", "/.well-known/api-catalog", f"Missing RFC 9727 profile parameter in Content-Type: {api_cat_meta.get('contentType')!r}")
        if not LINK_REL_API_CATALOG_RE.search(api_cat_meta.get("linkHeader", "")):
            _add_finding(findings, "WARN", "api_catalog_link_header_missing", "/.well-known/api-catalog", "Missing Link: <...>; rel=\"api-catalog\" header")
        if not isinstance(api_cat_doc, dict) or not isinstance(api_cat_doc.get("linkset"), list):
            _add_finding(findings, "ERROR", "api_catalog_invalid_linkset", "/.well-known/api-catalog", "Missing 'linkset' array in api-catalog JSON")

    # robots.txt & sitemap.xml parity
    robots_groups: List[Dict[str, Any]] = []
    robots_sitemaps: List[str] = []
    if "/robots.txt" in raw_texts:
        robots_groups, robots_sitemaps = parse_rfc9309_robots(raw_texts["/robots.txt"])

    sitemap_children: List[str] = []
    sitemap_child_status: Dict[str, Dict[str, Any]] = {}
    if "/sitemap.xml" in raw_texts:
        kind, locs = _extract_sitemap_locs(raw_texts["/sitemap.xml"].encode("utf-8"), "/sitemap.xml", findings)
        if kind == "sitemapindex":
            sitemap_children = locs
        elif kind == "urlset":
            sitemap_children = [base + "/sitemap.xml"]
        else:
            _add_finding(findings, "ERROR", "sitemap_root_unexpected", "/sitemap.xml", f"Unexpected root element: {kind}")

        # Verify child sitemaps return 200 and valid XML
        for child_url in sitemap_children[:20]:
            if child_url == base + "/sitemap.xml":
                continue
            cresp = transport.request(child_url, method="GET")
            ckind, clocs = ("invalid", [])
            if cresp.status == 200 and not cresp.error:
                ckind, clocs = _extract_sitemap_locs(cresp.body, child_url, findings)
            else:
                _add_finding(findings, "ERROR", "child_sitemap_unreachable", child_url, f"Status={cresp.status} err={cresp.error}")
            sitemap_child_status[child_url] = {
                "status": cresp.status,
                "kind": ckind,
                "urlCount": len(clocs),
                "bytes": len(cresp.body),
            }

    norm_robots_sm = {normalize_url_for_graph(u) for u in robots_sitemaps}
    norm_index_sm = {normalize_url_for_graph(u) for u in sitemap_children}
    expected_robots_sm = norm_index_sm | {normalize_url_for_graph(base + "/sitemap.xml")}
    extra_in_robots = sorted(norm_robots_sm - expected_robots_sm)
    missing_in_robots = sorted(norm_index_sm - norm_robots_sm)
    if extra_in_robots:
        _add_finding(findings, "WARN", "robots_sitemap_extra", "/robots.txt", f"Declared in robots.txt but absent from sitemap.xml: {extra_in_robots}")
    if missing_in_robots:
        _add_finding(findings, "WARN", "robots_sitemap_missing", "/robots.txt", f"In sitemap.xml but not listed in robots.txt: {missing_in_robots}")

    # bounty-mcp-registry.txt validation
    bounty_id = ""
    if "/.well-known/bounty-mcp-registry.txt" in raw_texts:
        bounty_id = raw_texts["/.well-known/bounty-mcp-registry.txt"].strip()
        if not BOUNTY_ID_RE.match(bounty_id):
            _add_finding(findings, "WARN", "bounty_registry_format", "/.well-known/bounty-mcp-registry.txt", f"Unexpected identifier format: {bounty_id!r}")

    # security.txt RFC 9116 validation
    security_info: Dict[str, Any] = {}
    if "/.well-known/security.txt" in raw_texts:
        sec_fields = parse_security_txt(raw_texts["/.well-known/security.txt"])
        contacts = sec_fields.get("contact", [])
        expires_list = sec_fields.get("expires", [])
        canonical_list = sec_fields.get("canonical", [])
        policy_list = sec_fields.get("policy", [])
        expires_dt = parse_iso_datetime(expires_list[0]) if expires_list else None
        days_until_expiry: Optional[int] = None
        if not contacts:
            _add_finding(findings, "ERROR", "security_txt_missing_contact", "/.well-known/security.txt", "RFC 9116 requires Contact field")
        if not expires_dt:
            _add_finding(findings, "ERROR", "security_txt_invalid_expires", "/.well-known/security.txt", f"Missing or invalid Expires field: {expires_list}")
        else:
            days_until_expiry = int((expires_dt - now).total_seconds() // 86400)
            if days_until_expiry < 0:
                _add_finding(findings, "ERROR", "security_txt_expired", "/.well-known/security.txt", f"Expired {abs(days_until_expiry)} days ago ({expires_list[0]})")
            elif days_until_expiry < DEFAULT_SECURITY_EXPIRY_WARN_DAYS:
                _add_finding(findings, "WARN", "security_txt_expiring_soon", "/.well-known/security.txt", f"Expires in {days_until_expiry} days ({expires_list[0]})")
        if canonical_list and normalize_url_for_graph(canonical_list[0]) != normalize_url_for_graph(base + "/.well-known/security.txt"):
            _add_finding(findings, "WARN", "security_txt_canonical_mismatch", "/.well-known/security.txt", f"Canonical {canonical_list[0]!r} does not match {base}/.well-known/security.txt")
        security_info = {
            "contacts": contacts,
            "expires": expires_list[0] if expires_list else None,
            "daysUntilExpiry": days_until_expiry,
            "canonical": canonical_list,
            "policy": policy_list,
            "preferredLanguages": sec_fields.get("preferred-languages", []),
        }

    # --- Layer 2: Repo Manifest & OPML Parity ---
    repo_info = _load_repo_manifests(repo_dir, findings)
    mcp_wk = parsed_docs.get("/.well-known/mcp.json") if isinstance(parsed_docs.get("/.well-known/mcp.json"), dict) else {}

    # Bounty registry ID vs server.json name (informational if namespaces differ)
    server_manifest = repo_info["manifests"].get("server.json", {}) if repo_info.get("manifests") else {}
    if bounty_id and server_manifest.get("name"):
        if bounty_id != server_manifest["name"]:
            _add_finding(
                findings,
                "INFO",
                "bounty_id_distinct_namespace",
                "/.well-known/bounty-mcp-registry.txt",
                f"Uses '{bounty_id}' while server.json uses '{server_manifest['name']}' (expected when registry namespaces differ).",
            )

    # Repo MCP endpoint URLs & repo URLs parity
    expected_mcp_urls: Set[str] = set()
    if isinstance(mcp_wk.get("remotes"), list):
        for r in mcp_wk["remotes"]:
            if isinstance(r, dict) and isinstance(r.get("url"), str):
                expected_mcp_urls.add(normalize_url_for_graph(r["url"]))
    if isinstance(mcp_wk.get("icons"), list):
        for icon in mcp_wk["icons"]:
            if isinstance(icon, dict) and isinstance(icon.get("src"), str):
                icon_candidates.append({"source": "live:/.well-known/mcp.json", **icon})

    repo_urls_seen: Dict[str, str] = {}
    for rel, minfo in (repo_info.get("manifests") or {}).items():
        if not minfo.get("ok"):
            continue
        for u in minfo.get("mcpUrls") or []:
            norm_u = normalize_url_for_graph(u)
            if expected_mcp_urls and norm_u not in expected_mcp_urls:
                _add_finding(findings, "ERROR", "manifest_mcp_url_mismatch", rel, f"MCP URL {u!r} differs from live /.well-known/mcp.json {sorted(expected_mcp_urls)}")
        if minfo.get("repositoryUrl"):
            repo_urls_seen[rel] = normalize_url_for_graph(str(minfo["repositoryUrl"]))
        for icon in minfo.get("icons") or []:
            icon_candidates.append({"source": f"repo:{rel}", **icon})
        if minfo.get("urls"):
            urls_by_source[f"repo:{rel}"] = minfo["urls"]

    if len(set(repo_urls_seen.values())) > 1:
        _add_finding(findings, "WARN", "manifest_repo_url_drift", "repo", f"Inconsistent repository URLs across manifests: {repo_urls_seen}")

    # Optional OPML live <channel><link> parity
    opml_live_checks: List[Dict[str, Any]] = []
    opml_data = repo_info.get("opml")
    if opml_data and opml_data.get("ok"):
        opml_urls = []
        for f in opml_data["feeds"]:
            opml_urls.extend([f["xmlUrl"], f["htmlUrl"]])
        urls_by_source["repo:finhot.opml"] = [u for u in opml_urls if u]
        if check_opml_live:
            for f in opml_data["feeds"]:
                fresp = transport.request(f["xmlUrl"], method="GET")
                live_link = _extract_rss_channel_link(fresp.body) if (fresp.status == 200 and not fresp.error) else None
                match = bool(
                    live_link
                    and normalize_url_for_graph(live_link) == normalize_url_for_graph(f["htmlUrl"])
                )
                opml_live_checks.append({
                    "title": f["title"],
                    "xmlUrl": f["xmlUrl"],
                    "declaredHtmlUrl": f["htmlUrl"],
                    "liveChannelLink": live_link,
                    "status": fresp.status,
                    "match": match,
                })
                if fresp.status != 200:
                    _add_finding(findings, "ERROR", "opml_feed_unreachable", f["xmlUrl"], f"Feed returned status={fresp.status} err={fresp.error}")
                elif live_link and not match:
                    _add_finding(findings, "WARN", "opml_htmlurl_drift", f["xmlUrl"], f"OPML htmlUrl={f['htmlUrl']!r} != live <channel><link>={live_link!r}")

    if repo_info.get("llmsInstall"):
        urls_by_source["repo:llms-install.md"] = repo_info["llmsInstall"]["urls"]

    # Optional single safe MCP initialize probe
    mcp_init_info: Dict[str, Any] = {"checked": False}
    if check_mcp:
        mcp_url = base + "/api/mcp"
        payload = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "discovery-surface-audit", "version": "1.0"},
            },
        }).encode("utf-8")
        mresp = transport.request(
            mcp_url,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            body=payload,
        )
        mjson = parse_sse_or_json(mresp.body, mresp.headers.get("content-type", ""))
        result_obj = (mjson or {}).get("result") if isinstance((mjson or {}).get("result"), dict) else {}
        server_info = result_obj.get("serverInfo") if isinstance(result_obj.get("serverInfo"), dict) else {}
        mcp_init_info = {
            "checked": True,
            "status": mresp.status,
            "contentType": mresp.headers.get("content-type", ""),
            "protocolVersion": result_obj.get("protocolVersion"),
            "serverName": server_info.get("name"),
            "serverVersion": server_info.get("version"),
        }
        if mresp.status != 200 or not server_info.get("version"):
            _add_finding(findings, "WARN", "mcp_initialize_probe_incomplete", "/api/mcp", f"status={mresp.status} serverInfo={server_info}")

    # --- Layer 3: Cross-Surface Version & Freshness Matrix ---
    version_matrix: Dict[str, Optional[str]] = {}
    for rel, minfo in (repo_info.get("manifests") or {}).items():
        if minfo.get("ok") and minfo.get("version"):
            version_matrix[f"repo:{rel}"] = str(minfo["version"])
    if mcp_wk.get("version"):
        version_matrix["live:/.well-known/mcp.json"] = str(mcp_wk["version"])

    openapi_doc = parsed_docs.get("/openapi-v1.json") if isinstance(parsed_docs.get("/openapi-v1.json"), dict) else {}
    apis_doc = parsed_docs.get("/.well-known/apis.json") if isinstance(parsed_docs.get("/.well-known/apis.json"), dict) else {}
    if isinstance(openapi_doc.get("info"), dict) and openapi_doc["info"].get("version"):
        version_matrix["live:/openapi-v1.json"] = str(openapi_doc["info"]["version"])
    if isinstance(apis_doc.get("apis"), list):
        for api_entry in apis_doc["apis"]:
            if isinstance(api_entry, dict) and api_entry.get("version"):
                version_matrix.setdefault("live:/.well-known/apis.json", str(api_entry["version"]))
            if isinstance(api_entry, dict) and isinstance(api_entry.get("image"), str):
                icon_candidates.append({"source": "live:/.well-known/apis.json", "src": api_entry["image"], "sizes": []})
    if isinstance(apis_doc.get("image"), str):
        icon_candidates.append({"source": "live:/.well-known/apis.json:root", "src": apis_doc["image"], "sizes": []})

    for lpath in ("/llms.txt", "/en/llms.txt", "/llms-full.txt", "/en/llms-full.txt"):
        if lpath in raw_texts:
            ver = _extract_llms_version(raw_texts[lpath])
            if ver:
                version_matrix[f"live:{lpath}"] = ver
    if mcp_init_info.get("serverVersion"):
        version_matrix["live:mcp:initialize"] = str(mcp_init_info["serverVersion"])

    # Compare package/manifest tier versions
    pkg_versions = {k: version_matrix[k] for k in PACKAGE_MANIFEST_SOURCES if k in version_matrix and version_matrix[k]}
    unique_pkg_versions = sorted(set(pkg_versions.values()))
    if len(unique_pkg_versions) > 1:
        _add_finding(
            findings,
            "WARN",
            "manifest_version_drift",
            "/.well-known/mcp.json",
            f"Package/manifest version mismatch: {pkg_versions}",
        )

    # Compare API/interface tier versions
    api_versions = {k: version_matrix[k] for k in API_VERSION_SOURCES if k in version_matrix and version_matrix[k]}
    unique_api_versions = sorted(set(api_versions.values()))
    if len(unique_api_versions) > 1:
        _add_finding(
            findings,
            "WARN",
            "api_version_drift",
            "openapi/apis/llms",
            f"API/interface version mismatch: {api_versions}",
        )

    if unique_pkg_versions and unique_api_versions and unique_pkg_versions != unique_api_versions:
        _add_finding(
            findings,
            "INFO",
            "package_vs_runtime_version_distinct",
            "version-matrix",
            f"Manifest/package versions ({unique_pkg_versions}) are distinct from API/runtime versions ({unique_api_versions}).",
        )

    # apis.json modified date staleness check
    apis_dates: Dict[str, Any] = {}
    if apis_doc:
        modified_raw = str(apis_doc.get("modified", "")).strip()
        created_raw = str(apis_doc.get("created", "")).strip()
        mod_dt = parse_iso_datetime(modified_raw) if modified_raw else None
        age_days = int((now - mod_dt).total_seconds() // 86400) if mod_dt else None
        apis_dates = {"created": created_raw or None, "modified": modified_raw or None, "modifiedAgeDays": age_days}
        if age_days is not None and age_days > stale_days:
            _add_finding(
                findings,
                "INFO",
                "apis_json_modified_stale",
                "/.well-known/apis.json",
                f"modified='{modified_raw}' is {age_days} days old (threshold={stale_days}d).",
            )

    # --- Layer 4: Cross-Reference Adjacency Matrix & Orphan Detection ---
    base_norm = normalize_url_for_graph(base).rstrip("/")
    graph: Dict[str, List[str]] = {}
    inbound_refs: Dict[str, Set[str]] = {node: set() for node in KEY_GRAPH_NODES}

    def _url_to_node(url: str) -> Optional[str]:
        nu = normalize_url_for_graph(url)
        if nu != base_norm and not nu.startswith(base_norm + "/"):
            return None
        rel = nu[len(base_norm):] or "/"
        parsed_rel = urllib.parse.urlparse(rel).path or "/"
        return parsed_rel if parsed_rel in inbound_refs else None

    for src_label, ulist in urls_by_source.items():
        if not src_label.startswith("live:"):
            continue
        src_path = src_label[len("live:"):]
        targets: Set[str] = set()
        for u in ulist:
            node = _url_to_node(u)
            if node and node != src_path:
                targets.add(node)
                inbound_refs[node].add(src_path)
        graph[src_path] = sorted(targets)

    # Check specific unlinked core surfaces (orphans relative to other live discovery files)
    orphan_candidates = (
        "/.well-known/mcp.json",
        "/.well-known/bounty-mcp-registry.txt",
        "/.well-known/security.txt",
        "/llms-full.txt",
        "/en/llms-full.txt",
    )
    orphans = [n for n in orphan_candidates if surfaces.get(n, {}).get("status") == 200 and not inbound_refs.get(n)]
    for orph in orphans:
        _add_finding(
            findings,
            "INFO",
            "discovery_surface_unlinked",
            orph,
            f"Live HTTP 200 surface has 0 inbound links from the other audited discovery documents.",
        )

    # Check OPML feed coverage in /llms.txt and /en/llms.txt
    opml_coverage: Dict[str, Any] = {}
    if opml_data and opml_data.get("ok"):
        llms_zh_norm = {normalize_url_for_graph(u) for u in urls_by_source.get("live:/llms.txt", [])}
        llms_en_norm = {normalize_url_for_graph(u) for u in urls_by_source.get("live:/en/llms.txt", [])}
        all_llms_norm = llms_zh_norm | llms_en_norm
        missing_in_llms: List[str] = []
        for f in opml_data["feeds"]:
            if normalize_url_for_graph(f["xmlUrl"]) not in all_llms_norm:
                missing_in_llms.append(f["xmlUrl"])
        opml_coverage = {
            "opmlFeedCount": len(opml_data["feeds"]),
            "missingInLlmsTxt": missing_in_llms,
        }
        if missing_in_llms:
            _add_finding(
                findings,
                "WARN",
                "opml_feed_missing_from_llms",
                "finhot.opml",
                f"{len(missing_in_llms)} OPML feed(s) not referenced in /llms.txt or /en/llms.txt: {missing_in_llms}",
            )

    # --- Layer 5: Deduplicated Bounded URL Reachability & Icon Dimensions ---
    all_urls_map: Dict[str, Set[str]] = {}
    insecure_http_urls: Set[str] = set()
    for src, ulist in urls_by_source.items():
        for u in ulist:
            if u.startswith("http://"):
                insecure_http_urls.add(u)
            all_urls_map.setdefault(u, set()).add(src)
    for u in sorted(insecure_http_urls):
        _add_finding(findings, "WARN", "insecure_http_link", u, f"Non-HTTPS link referenced by {sorted(all_urls_map[u])}")

    # Probe URLs (skip already-fetched core GET surfaces and POST-only /api/mcp)
    already_fetched = {normalize_url_for_graph(base + p) for p in CORE_SURFACE_PATHS}
    already_fetched.update(normalize_url_for_graph(u) for u in sitemap_children)
    mcp_endpoint_norm = normalize_url_for_graph(base + "/api/mcp")
    to_probe: List[str] = []
    skipped_post_only: List[str] = []
    skipped_already_checked = 0

    for u in sorted(all_urls_map.keys()):
        nu = normalize_url_for_graph(u)
        if nu == mcp_endpoint_norm:
            skipped_post_only.append(u)
            continue
        if nu in already_fetched:
            skipped_already_checked += 1
            continue
        to_probe.append(u)

    bounded_limit = min(max(max_links, 0), MAX_ALLOWED_LINKS)
    probe_targets = to_probe[:bounded_limit]
    probe_results: List[Dict[str, Any]] = []
    broken_links = 0
    redirected_links = 0

    for u in probe_targets:
        resp = transport.request(u, method="HEAD", follow_redirects=True)
        # Fallback to GET if HEAD rejected, blocked, or errored
        if resp.status in (400, 403, 405, 501) or resp.status is None:
            resp = transport.request(u, method="GET", follow_redirects=True)
        ok = bool(resp.status is not None and 200 <= resp.status < 300)
        if not ok:
            broken_links += 1
            _add_finding(
                findings,
                "ERROR",
                "broken_discovery_link",
                u,
                f"status={resp.status} err={resp.error} refs={sorted(all_urls_map[u])[:4]}",
            )
        elif resp.redirect_chain:
            redirected_links += 1
            first_to = resp.redirect_chain[-1]["to"]
            _add_finding(
                findings,
                "INFO",
                "redirected_discovery_link",
                u,
                f"{len(resp.redirect_chain)} hop(s) -> {first_to}",
            )
        probe_results.append({
            "url": u,
            "method": resp.method,
            "status": resp.status,
            "finalUrl": resp.url,
            "hops": len(resp.redirect_chain),
            "ok": ok,
            "error": resp.error,
        })

    # Optional icon PNG IHDR check
    icon_results: List[Dict[str, Any]] = []
    if check_icons:
        seen_icons: Set[str] = set()
        for icon in icon_candidates:
            src_url = str(icon.get("src", ""))
            if not src_url or src_url in seen_icons:
                continue
            seen_icons.add(src_url)
            iresp = transport.request(src_url, method="GET", follow_redirects=True)
            ihdr = parse_png_ihdr(iresp.body) if iresp.status == 200 else None
            declared = icon.get("sizes") or []
            dim_match = True
            if ihdr and declared:
                actual_str = f"{ihdr[0]}x{ihdr[1]}"
                dim_match = actual_str in declared
            icon_results.append({
                "source": icon.get("source"),
                "url": src_url,
                "status": iresp.status,
                "bytes": len(iresp.body),
                "contentType": iresp.headers.get("content-type", ""),
                "declaredSizes": declared,
                "pngDimensions": f"{ihdr[0]}x{ihdr[1]}" if ihdr else None,
                "dimensionsMatch": dim_match if ihdr else None,
            })
            if iresp.status != 200:
                _add_finding(findings, "ERROR", "icon_unreachable", src_url, f"Icon returned status={iresp.status} err={iresp.error}")
            elif declared and ihdr and not dim_match:
                _add_finding(findings, "WARN", "icon_dimension_mismatch", src_url, f"Declared {declared} vs PNG IHDR {ihdr[0]}x{ihdr[1]}")

    # --- Layer 6: Bilingual Han-Boundary & Robots Conflict Checks ---
    han_audit: Dict[str, Dict[str, Any]] = {}
    english_surfaces = (
        "/en/llms.txt",
        "/en/llms-full.txt",
        "/.well-known/mcp.json",
        "/.well-known/api-catalog",
        "/.well-known/apis.json",
    )
    for ep in english_surfaces:
        if ep not in raw_texts:
            continue
        res = classify_han_hits(raw_texts[ep])
        han_audit[f"live:{ep}"] = res
        if res["unexpectedCount"] > 0:
            _add_finding(
                findings,
                "WARN",
                "en_discovery_han_leak",
                ep,
                f"{res['unexpectedCount']} unexpected Han char(s) (brandHits={res['brandHits']}). Sample: {res['samples'][:2]}",
            )

    if openapi_doc:
        _, oa_han = _extract_openapi_versions_and_han(openapi_doc)
        brand_only = sum(1 for _, v in oa_han if all(b in v for b in EXPECTED_BRAND_HAN) and classify_han_hits(v)["unexpectedCount"] == 0)
        unexp_entries = [{"path": p, "sample": v[:100]} for p, v in oa_han if classify_han_hits(v)["unexpectedCount"] > 0]
        han_audit["live:/openapi-v1.json"] = {
            "totalStringHits": len(oa_han),
            "brandOnlyHits": brand_only,
            "unexpectedCount": len(unexp_entries),
            "samples": unexp_entries[:3],
        }
        if unexp_entries:
            _add_finding(
                findings,
                "INFO",
                "openapi_han_strings",
                "/openapi-v1.json",
                f"{len(unexp_entries)} string field(s) contain non-brand Han chars (inspect if intentional ZH examples).",
            )

    for rel, minfo in (repo_info.get("manifests") or {}).items():
        if minfo.get("ok") and minfo.get("han"):
            han_audit[f"repo:{rel}"] = minfo["han"]
            if minfo["han"]["unexpectedCount"] > 0:
                _add_finding(findings, "WARN", "repo_manifest_han_leak", rel, f"Unexpected Han chars in {rel}: {minfo['han']['samples'][:2]}")

    if repo_info.get("llmsInstall"):
        han_audit["repo:llms-install.md"] = repo_info["llmsInstall"]["han"]

    # Robots conflict check across URLs linked from key discovery surfaces
    robots_conflicts: List[Dict[str, Any]] = []
    if robots_groups:
        checked_paths: Set[str] = set()
        for src in (
            "live:/.well-known/security.txt",
            "live:/.well-known/api-catalog",
            "live:/.well-known/apis.json",
            "live:/llms.txt",
            "live:/en/llms.txt",
            "live:/.well-known/mcp.json",
        ):
            for u in urls_by_source.get(src, []):
                nu = normalize_url_for_graph(u)
                if nu != base_norm and not nu.startswith(base_norm + "/"):
                    continue
                parsed_u = urllib.parse.urlparse(nu[len(base_norm):] or "/")
                target_pq = parsed_u.path or "/"
                if parsed_u.query:
                    target_pq += f"?{parsed_u.query}"
                if target_pq in checked_paths:
                    continue
                checked_paths.add(target_pq)
                allowed, rule = robots_is_allowed(robots_groups, target_pq, "*")
                if not allowed:
                    robots_conflicts.append({
                        "url": u,
                        "path": target_pq,
                        "source": src,
                        "rule": f"{rule[0]}: {rule[1]}" if rule else None,
                    })
                    _add_finding(
                        findings,
                        "INFO",
                        "discovery_url_robots_disallowed",
                        target_pq,
                        f"Linked from {src} but disallowed by robots.txt ({rule[0]}: {rule[1]}). Note: intentional for /feedback or /starred contact/user pages.",
                    )

    summary = {"ERROR": 0, "WARN": 0, "INFO": 0}
    for f in findings:
        sev = f["severity"]
        summary[sev] = summary.get(sev, 0) + 1

    return {
        "schemaVersion": "1.0",
        "generatedAt": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "base": base,
        "summary": summary,
        "surfaces": surfaces,
        "apisAliasParity": apis_alias_match,
        "apisDates": apis_dates,
        "robots": {
            "sitemapDirectives": robots_sitemaps,
            "sitemapIndexChildren": sitemap_children,
            "extraInRobots": extra_in_robots,
            "missingInRobots": missing_in_robots,
            "childSitemapStatus": sitemap_child_status,
            "conflicts": robots_conflicts,
        },
        "securityTxt": security_info,
        "bountyRegistryId": bounty_id or None,
        "mcpInitialize": mcp_init_info,
        "repo": {
            "dir": repo_info.get("repoDir"),
            "manifestCount": len(repo_info.get("manifests") or {}),
            "manifests": repo_info.get("manifests") or {},
            "opml": repo_info.get("opml"),
            "opmlLiveChecks": opml_live_checks,
            "opmlCoverage": opml_coverage,
        },
        "versionMatrix": {
            "all": version_matrix,
            "packageTier": pkg_versions,
            "apiTier": api_versions,
            "packageDrift": len(unique_pkg_versions) > 1,
            "apiDrift": len(unique_api_versions) > 1,
        },
        "crossReference": {
            "adjacency": graph,
            "inboundCounts": {k: len(v) for k, v in inbound_refs.items()},
            "orphans": orphans,
        },
        "links": {
            "uniqueTotal": len(all_urls_map),
            "alreadyCheckedCore": skipped_already_checked,
            "skippedPostOnly": skipped_post_only,
            "probed": len(probe_results),
            "truncated": max(0, len(to_probe) - len(probe_targets)),
            "broken": broken_links,
            "redirected": redirected_links,
            "insecureHttp": sorted(insecure_http_urls),
            "results": probe_results,
        },
        "icons": icon_results,
        "hanAudit": han_audit,
        "findings": findings,
        "hubLinks": {
            "agent_en": f"{base}/en/agent",
            "home_en": f"{base}/en",
            "daily_en": f"{base}/en/daily",
            "weekly_en": f"{base}/en/weekly",
            "monthly_en": f"{base}/en/monthly",
            "hot_en": f"{base}/en/hot",
            "topics_en": f"{base}/en/topics",
        },
    }


def render_markdown(report: Mapping[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# FinHot Discovery Surface Cross-Manifest Audit",
        "",
        f"- **Generated:** `{report['generatedAt']}`",
        f"- **Base:** `{report['base']}`",
        f"- **Summary:** `{s['ERROR']} ERROR · {s['WARN']} WARN · {s['INFO']} INFO`",
        f"- **APIs.json alias SHA-256 parity:** `{report['apisAliasParity']}`",
        f"- **Bounty registry ID:** `{report['bountyRegistryId'] or 'n/a'}`",
        "",
        "## 1. Core Discovery Surfaces",
        "",
        "| Path | Status | Bytes | Content-Type | SHA-256 (12) |",
        "|---|---:|---:|---|---|",
    ]
    for path, meta in report["surfaces"].items():
        lines.append(
            f"| `{path}` | `{meta['status']}` | `{meta['bytes']}` | `{meta['contentType']}` | `{meta['sha256'][:12]}` |"
        )

    vm = report["versionMatrix"]
    lines.extend([
        "",
        "## 2. Cross-Surface Version & Freshness Matrix",
        "",
        f"- **Package/manifest drift:** `{vm['packageDrift']}` · **API/interface drift:** `{vm['apiDrift']}`",
    ])
    ad = report.get("apisDates") or {}
    if ad:
        lines.append(f"- **`/.well-known/apis.json` dates:** created=`{ad.get('created')}`, modified=`{ad.get('modified')}` (`{ad.get('modifiedAgeDays')}` days old)")
    st = report.get("securityTxt") or {}
    if st:
        lines.append(f"- **`/.well-known/security.txt` expires:** `{st.get('expires')}` (`{st.get('daysUntilExpiry')}` days remaining)")
    lines.extend(["", "| Source | Version | Tier |", "|---|---|---|"])
    for src, ver in vm["all"].items():
        tier = "package/manifest" if src in vm["packageTier"] else "api/interface"
        lines.append(f"| `{src}` | `{ver}` | {tier} |")

    rb = report["robots"]
    lines.extend([
        "",
        "## 3. Robots.txt, Sitemaps & Cross-Reference Graph",
        "",
        f"- **robots.txt `Sitemap:` count:** `{len(rb['sitemapDirectives'])}` · **sitemapindex children:** `{len(rb['sitemapIndexChildren'])}`",
        f"- **Extra in robots.txt:** `{rb['extraInRobots'] or '[]'}` · **Missing in robots.txt:** `{rb['missingInRobots'] or '[]'}`",
        f"- **Unlinked core surfaces (orphans):** `{report['crossReference']['orphans'] or '[]'}`",
        f"- **Robots-disallowed linked paths:** `{len(rb['conflicts'])}`",
    ])
    if rb["childSitemapStatus"]:
        lines.extend(["", "| Child Sitemap | Status | Kind | URLs | Bytes |", "|---|---:|---|---:|---:|"])
        for u, info in rb["childSitemapStatus"].items():
            lines.append(f"| `{u}` | `{info['status']}` | `{info['kind']}` | `{info['urlCount']}` | `{info['bytes']}` |")

    lines.extend(["", "| Target Surface | Inbound Refs (from other live discovery docs) |", "|---|---:|"])
    for node, cnt in report["crossReference"]["inboundCounts"].items():
        lines.append(f"| `{node}` | `{cnt}` |")

    ln = report["links"]
    lines.extend([
        "",
        "## 4. Deduplicated Link Reachability & Icons",
        "",
        f"- **Unique URLs found:** `{ln['uniqueTotal']}` · **Already checked core:** `{ln['alreadyCheckedCore']}` · **Skipped POST-only:** `{len(ln['skippedPostOnly'])}`",
        f"- **Probed:** `{ln['probed']}` (truncated: `{ln['truncated']}`) · **Broken:** `{ln['broken']}` · **Redirected:** `{ln['redirected']}` · **Insecure `http://`:** `{len(ln['insecureHttp'])}`",
    ])
    if report["icons"]:
        lines.extend(["", "| Source | Icon URL | Status | Bytes | Declared | PNG IHDR | Match |", "|---|---|---:|---:|---|---|---|"])
        for ic in report["icons"]:
            lines.append(
                f"| `{ic['source']}` | `{ic['url']}` | `{ic['status']}` | `{ic['bytes']}` | `{ic['declaredSizes']}` | `{ic['pngDimensions']}` | `{ic['dimensionsMatch']}` |"
            )

    opml_live = report["repo"].get("opmlLiveChecks") or []
    if opml_live:
        lines.extend(["", "## 5. OPML Live `<channel><link>` Parity", "", "| Feed | Status | Declared `htmlUrl` | Live `<channel><link>` | Match |", "|---|---:|---|---|---|"])
        for oc in opml_live:
            lines.append(f"| {oc['title']} | `{oc['status']}` | `{oc['declaredHtmlUrl']}` | `{oc['liveChannelLink']}` | `{oc['match']}` |")

    lines.extend(["", "## 6. Bilingual Han-Boundary Summary", "", "| Surface | Brand Hits | Unexpected |", "|---|---:|---:|"])
    for src, h in report["hanAudit"].items():
        brand_h = h.get("brandHits", h.get("brandOnlyHits", 0))
        lines.append(f"| `{src}` | `{brand_h}` | `{h.get('unexpectedCount', 0)}` |")

    lines.extend(["", "## Findings", ""])
    if not report["findings"]:
        lines.append("No findings.")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity']}] `{f['code']}`** ({f['subject']}): {f['message']}")

    hub = report["hubLinks"]
    lines.extend([
        "",
        "## Canonical FinHot Pages",
        "",
        f"- [Agent & MCP Guide]({hub['agent_en']}) · [English Home]({hub['home_en']}) · [Daily Brief]({hub['daily_en']}) · [Weekly Review]({hub['weekly_en']}) · [Monthly Synthesis]({hub['monthly_en']}) · [Hot Ranking]({hub['hot_en']}) · [Topic Hubs]({hub['topics_en']})",
        "",
    ])
    return "\n".join(lines)


def atomic_write(path: str, content: str) -> None:
    target = Path(path).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Zero-dependency cross-manifest AI & crawler discovery surface auditor."
    )
    parser.add_argument("--base", default=DEFAULT_BASE, help=f"Base site URL (default: {DEFAULT_BASE})")
    parser.add_argument("--repo-dir", default=None, help="Local finhot-mcp repo dir (auto-detected if running from repo)")
    parser.add_argument("--offline-dir", default=None, help="Read HTTP fixtures from offline directory manifest.json")
    parser.add_argument("--max-links", type=int, default=DEFAULT_MAX_LINKS, help=f"Max discovered URLs to probe (default: {DEFAULT_MAX_LINKS}, max: {MAX_ALLOWED_LINKS})")
    parser.add_argument("--check-icons", action="store_true", help="Fetch declared icon URLs and verify PNG IHDR dimensions")
    parser.add_argument("--check-mcp", action="store_true", help="Send one read-only MCP initialize POST probe to compare serverInfo.version")
    parser.add_argument("--check-opml-live", action="store_true", help="Fetch each finhot.opml feed and verify <channel><link> matches htmlUrl")
    parser.add_argument("--stale-days", type=int, default=DEFAULT_STALE_DAYS, help=f"Age threshold for apis.json modified date INFO (default: {DEFAULT_STALE_DAYS})")
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY, help=f"Delay between live requests in seconds (default: {DEFAULT_DELAY})")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"HTTP timeout in seconds (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--allow-http", action="store_true", help="Allow http:// URLs (local testing only)")
    parser.add_argument("--json", action="store_true", help="Emit JSON report instead of Markdown")
    parser.add_argument("--out", default=None, help="Atomically write report to file path")
    parser.add_argument("--strict", action="store_true", help="Exit nonzero on WARN as well as ERROR")
    parser.add_argument("--no-fail", action="store_true", help="Always exit 0 even when findings are present")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    try:
        base = validate_base_url(args.base, allow_http=args.allow_http, label="--base")
        repo_dir: Optional[Path] = None
        if args.repo_dir:
            repo_dir = Path(args.repo_dir)
        else:
            candidate = Path(__file__).resolve().parent.parent
            if (candidate / "server.json").is_file():
                repo_dir = candidate

        if args.offline_dir:
            off_dir = Path(args.offline_dir)
            if not args.repo_dir and (off_dir / "repo").is_dir():
                repo_dir = off_dir / "repo"
            transport: Transport = OfflineTransport(off_dir)
        else:
            transport = LiveTransport(timeout=args.timeout, delay=args.delay)

        report = run_audit(
            base,
            transport,
            repo_dir=repo_dir,
            max_links=args.max_links,
            check_icons=bool(args.check_icons),
            check_mcp=bool(args.check_mcp),
            check_opml_live=bool(args.check_opml_live),
            stale_days=args.stale_days,
        )
    except AuditError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    output = json.dumps(report, indent=2, ensure_ascii=False) + "\n" if args.json else render_markdown(report)
    if args.out:
        atomic_write(args.out, output)
    else:
        sys.stdout.write(output)

    if args.no_fail:
        return 0
    if report["summary"]["ERROR"] > 0:
        return 1
    if args.strict and report["summary"]["WARN"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

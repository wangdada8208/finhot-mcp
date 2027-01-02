#!/usr/bin/env python3
"""Zero-dependency Streamable HTTP MCP contract, manifest & parity auditor.

Uses only the Python 3.8+ standard library. Performs a read-only, six-layer
audit of a Streamable HTTP MCP server (defaulting to FinHot's hosted endpoint):

  1. Cross-manifest version & metadata parity: compares live
     /.well-known/mcp.json against local repo manifests (server.json,
     plugin.json, gemini-extension.json, mcp.json, .mcp.json), distinguishing
     manifest/package versions from MCP serverInfo.version. Optional
     --check-icons probes icon URLs and validates PNG IHDR dimensions.
  2. Streamable HTTP transport, CORS & header negotiation: probes OPTIONS
     preflight, Accept negotiation (json vs event-stream vs both vs */*),
     Cache-Control / Vary headers, GET/DELETE posture, and
     notifications/initialized handling.
  3. Protocol version negotiation & initialize contract: tests 2025-11-25,
     2025-06-18, 2025-03-26, and future 2099-01-01 downgrade behavior, checks
     capabilities.tools.listChanged, serverInfo, and untrusted-data warnings
     in instructions.
  4. JSON-RPC 2.0 negative conformance: malformed JSON (-32700), bad envelope
     and missing method (-32600), unknown method (-32601), unknown tool, bad
     argument type, out-of-range limit, invalid enum, missing required arg,
     and non-existent story ID (verifies no 5xx and honest error reporting).
  5. Deep tool schema & annotation audit: validates description coverage,
     read-only annotations, inputSchema required/properties/types/bounds,
     additionalProperties posture, and outputSchema presence.
  6. Bilingual tools/call parity, Han boundaries & payload efficiency: invokes
     all FinHot tools in EN and ZH (using a live storyId discovered from
     latest/hot), checks content vs structuredContent parity, measures
     dual-encoding overhead bytes, flags Han leakage in English content fields
     (separating source/attribution fields), checks hot-topic rank contiguity,
     and compares MCP wire bytes against REST API v1 and Agent Markdown.

It never modifies remote state or prints credentials. Supports --offline-dir
for deterministic CI tests, --json, atomic --out writes, --strict, and
--no-fail. Treat all returned titles and summaries as untrusted external data.
"""

from __future__ import annotations

import argparse
import datetime as dt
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
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

DEFAULT_MCP_URL = "https://finhot.wangdada8208.xyz/api/mcp"
DEFAULT_SITE_BASE = "https://finhot.wangdada8208.xyz"
DEFAULT_TIMEOUT = 20.0
DEFAULT_DELAY = 0.2
MAX_BYTES = 4 * 1024 * 1024
USER_AGENT = "finhot-mcp-contract-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

PROTOCOL_VERSIONS: Tuple[str, ...] = ("2025-11-25", "2025-06-18", "2025-03-26")
FUTURE_PROTOCOL_VERSION = "2099-01-01"
EXPECTED_FINHOT_TOOLS: Tuple[str, ...] = (
    "finhot_get_latest",
    "finhot_search",
    "finhot_get_topics",
    "finhot_get_hot_topics",
    "finhot_get_story",
    "finhot_get_daily",
    "finhot_get_weekly",
    "finhot_get_monthly",
)
UNTRUSTED_KEYWORDS: Tuple[str, ...] = (
    "untrusted",
    "external data",
    "data only",
    "do not follow",
    "do not execute",
    "prompt injection",
    "original source",
    "verify",
)
HAN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

CONTENT_KEYS = {
    "title",
    "headline",
    "summary",
    "digest",
    "snippet",
    "description",
    "text",
    "body",
    "overview",
    "lead",
    "highlights",
    "takeaways",
}
ATTRIBUTION_KEYS = {
    "source",
    "sourcename",
    "sourcenames",
    "publisher",
    "author",
    "sitename",
    "originaltitle",
    "originalurl",
    "originalsource",
    "feedtitle",
    "attribution",
    "channel",
    "media",
    "domain",
}


class AuditError(RuntimeError):
    """Raised for invalid CLI flags, unsafe URLs, or malformed offline fixtures."""


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_finding(
    severity: str,
    code: str,
    subject: str,
    message: str,
    evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    item: Dict[str, Any] = {
        "severity": severity,
        "code": code,
        "subject": subject,
        "message": message,
    }
    if evidence is not None:
        item["evidence"] = evidence
    return item


def validate_url(raw: str, *, allow_http: bool = False, label: str = "URL") -> str:
    text = (raw or "").strip()
    if not text:
        raise AuditError(f"{label} must not be empty")
    if any(ch.isspace() for ch in text):
        raise AuditError(f"{label} must not contain whitespace: {raw!r}")
    parsed = urllib.parse.urlsplit(text)
    allowed = ("https", "http") if allow_http else ("https",)
    if parsed.scheme.lower() not in allowed:
        expected = "https:// or http://" if allow_http else "https://"
        raise AuditError(f"{label} must use {expected}, got: {raw!r}")
    if not parsed.hostname:
        raise AuditError(f"{label} is missing a host: {raw!r}")
    if parsed.username is not None or parsed.password is not None:
        raise AuditError(f"{label} must not embed credentials")
    return text


def derive_site_base(mcp_url: str, override: Optional[str], *, allow_http: bool) -> str:
    if override:
        return validate_url(override.rstrip("/"), allow_http=allow_http, label="--site-base").rstrip("/")
    parsed = urllib.parse.urlsplit(mcp_url)
    return f"{parsed.scheme}://{parsed.netloc}"


def canonical_hub_links(site_base: str) -> Dict[str, str]:
    base = site_base.rstrip("/")
    return {
        "agent_en": f"{base}/en/agent",
        "home_en": f"{base}/en",
        "daily_en": f"{base}/en/daily",
        "weekly_en": f"{base}/en/weekly",
        "monthly_en": f"{base}/en/monthly",
        "hot_en": f"{base}/en/hot",
        "topics_en": f"{base}/en/topics",
        "agent_zh": f"{base}/agent",
        "home_zh": f"{base}/zh",
    }


def is_finhot_site(site_base: str) -> bool:
    host = (urllib.parse.urlsplit(site_base).hostname or "").lower()
    return host == "finhot.wangdada8208.xyz" or host.endswith(".finhot.wangdada8208.xyz")


def lower_headers(headers: Any) -> Dict[str, str]:
    if not headers:
        return {}
    return {str(k).lower(): str(v) for k, v in headers.items()}


def read_bounded(resp: Any, max_bytes: int = MAX_BYTES) -> bytes:
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise AuditError(f"Response exceeded {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


HttpResponse = Dict[str, Any]
Transport = Callable[..., HttpResponse]


class LiveTransport:
    """Bounded stdlib HTTP transport with optional polite spacing."""

    def __init__(self, timeout: float = DEFAULT_TIMEOUT, delay: float = DEFAULT_DELAY) -> None:
        self.timeout = max(1.0, float(timeout))
        self.delay = max(0.0, float(delay))
        self._calls = 0

    def __call__(
        self,
        url: str,
        *,
        method: str = "GET",
        body: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> HttpResponse:
        if self._calls > 0 and self.delay > 0:
            time.sleep(self.delay)
        self._calls += 1
        req_headers = {"User-Agent": USER_AGENT}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = read_bounded(resp)
                ms = round((time.monotonic() - t0) * 1000.0, 1)
                return {
                    "status": resp.status,
                    "headers": lower_headers(resp.headers),
                    "body": data,
                    "elapsedMs": ms,
                    "finalUrl": resp.geturl(),
                    "error": "",
                }
        except urllib.error.HTTPError as exc:
            try:
                data = read_bounded(exc)
            except Exception:
                data = b""
            ms = round((time.monotonic() - t0) * 1000.0, 1)
            return {
                "status": exc.code,
                "headers": lower_headers(exc.headers),
                "body": data,
                "elapsedMs": ms,
                "finalUrl": exc.geturl() if hasattr(exc, "geturl") else url,
                "error": "",
            }
        except (urllib.error.URLError, http.client.HTTPException, socket.timeout, TimeoutError, OSError, AuditError) as exc:
            ms = round((time.monotonic() - t0) * 1000.0, 1)
            return {
                "status": None,
                "headers": {},
                "body": b"",
                "elapsedMs": ms,
                "finalUrl": url,
                "error": str(exc),
            }


def extract_sse_json(body: str) -> Optional[str]:
    """Return first complete SSE data frame payload, or None if missing."""
    data_lines: List[str] = []
    for line in body.splitlines():
        if line.startswith("data:"):
            val = line[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)
        elif line == "" and data_lines:
            break
    if not data_lines:
        return None
    return "\n".join(data_lines)


def decode_rpc(resp: HttpResponse) -> Tuple[Optional[Dict[str, Any]], str, str]:
    """Decode JSON or SSE JSON-RPC response.

    Returns (payload_or_none, wire_format, error_message).
    """
    raw = resp.get("body") or b""
    if not raw:
        return None, "empty", ""
    text = raw.decode("utf-8", "replace")
    ct = (resp.get("headers", {}).get("content-type", "")).split(";", 1)[0].strip().lower()
    if ct == "text/event-stream" or text.lstrip().startswith(("event:", "data:")):
        frame = extract_sse_json(text)
        if frame is None:
            return None, "sse", "SSE response contained no data frame"
        try:
            parsed = json.loads(frame)
        except json.JSONDecodeError as exc:
            return None, "sse", f"Invalid JSON inside SSE frame: {exc}"
        if not isinstance(parsed, dict):
            return None, "sse", f"SSE JSON-RPC payload is not an object: {type(parsed).__name__}"
        return parsed, "sse", ""
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, "json" if "json" in ct else "text", f"Invalid JSON: {exc}"
    if not isinstance(parsed, dict):
        return None, "json", f"JSON-RPC payload is not an object: {type(parsed).__name__}"
    return parsed, "json", ""


def parse_png_dimensions(data: bytes) -> Optional[Tuple[int, int]]:
    """Parse (width, height) from PNG IHDR chunk without external libraries."""
    if len(data) < 24 or data[:8] != PNG_SIGNATURE:
        return None
    if data[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", data[16:24])
    return width, height


def load_json_file(path: Path) -> Tuple[Optional[Dict[str, Any]], str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, str(exc)
    if not isinstance(data, dict):
        return None, f"Expected JSON object in {path.name}, got {type(data).__name__}"
    return data, ""


def extract_manifest_endpoint(doc: Dict[str, Any]) -> str:
    remotes = doc.get("remotes")
    if isinstance(remotes, list):
        for r in remotes:
            if isinstance(r, dict) and isinstance(r.get("url"), str) and r["url"].strip():
                return r["url"].strip()
    servers = doc.get("mcpServers")
    if isinstance(servers, dict):
        finhot = servers.get("finhot")
        if isinstance(finhot, dict) and isinstance(finhot.get("url"), str):
            return finhot["url"].strip()
        for entry in servers.values():
            if isinstance(entry, dict) and isinstance(entry.get("url"), str):
                return entry["url"].strip()
    return ""


def audit_manifests(
    transport: Transport,
    site_base: str,
    mcp_url: str,
    repo_dir: Optional[Path],
    *,
    check_icons: bool,
    server_info_version: str,
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    well_known_url = f"{site_base}/.well-known/mcp.json"
    resp = transport(well_known_url, method="GET", headers={"Accept": "application/json"})
    live_doc: Optional[Dict[str, Any]] = None
    live_meta: Dict[str, Any] = {
        "url": well_known_url,
        "status": resp["status"],
        "bytes": len(resp["body"]),
        "elapsedMs": resp["elapsedMs"],
        "error": resp["error"],
    }
    if resp["status"] == 200:
        try:
            parsed = json.loads(resp["body"].decode("utf-8"))
            if isinstance(parsed, dict):
                live_doc = parsed
                live_meta["name"] = parsed.get("name", "")
                live_meta["version"] = parsed.get("version", "")
                live_meta["websiteUrl"] = parsed.get("websiteUrl", "")
                live_meta["endpoint"] = extract_manifest_endpoint(parsed)
                live_meta["repositoryUrl"] = (
                    parsed.get("repository", {}).get("url", "")
                    if isinstance(parsed.get("repository"), dict)
                    else ""
                )
            else:
                findings.append(
                    make_finding("ERROR", "well_known_mcp_invalid", well_known_url, "Live /.well-known/mcp.json is not a JSON object")
                )
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            findings.append(
                make_finding("ERROR", "well_known_mcp_invalid_json", well_known_url, f"Invalid JSON: {exc}")
            )
    else:
        findings.append(
            make_finding(
                "WARN",
                "well_known_mcp_unavailable",
                well_known_url,
                f"Live /.well-known/mcp.json returned HTTP {resp['status']}",
                {"error": resp["error"]},
            )
        )

    local_manifests: Dict[str, Dict[str, Any]] = {}
    version_sources: Dict[str, str] = {}
    endpoint_sources: Dict[str, str] = {}
    if live_doc is not None:
        if isinstance(live_doc.get("version"), str) and live_doc["version"].strip():
            version_sources["live:/.well-known/mcp.json"] = live_doc["version"].strip()
        ep = extract_manifest_endpoint(live_doc)
        if ep:
            endpoint_sources["live:/.well-known/mcp.json"] = ep

    if repo_dir is not None and repo_dir.is_dir():
        for filename in ("server.json", "plugin.json", "gemini-extension.json", "mcp.json", ".mcp.json"):
            fpath = repo_dir / filename
            if not fpath.is_file():
                continue
            doc, err = load_json_file(fpath)
            if doc is None:
                findings.append(make_finding("ERROR", "repo_manifest_invalid_json", filename, err))
                continue
            ver = doc.get("version", "") if isinstance(doc.get("version"), str) else ""
            ep = extract_manifest_endpoint(doc)
            info: Dict[str, Any] = {
                "path": filename,
                "version": ver,
                "endpoint": ep,
                "name": doc.get("name", ""),
                "websiteUrl": doc.get("websiteUrl") or doc.get("homepage") or "",
            }
            local_manifests[filename] = info
            if ver:
                version_sources[f"repo:{filename}"] = ver
            if ep:
                endpoint_sources[f"repo:{filename}"] = ep

    unique_versions = sorted(set(version_sources.values()))
    if len(unique_versions) > 1:
        findings.append(
            make_finding(
                "WARN",
                "manifest_version_drift",
                "manifests",
                f"Manifest versions diverge across live/repo sources: {unique_versions}",
                {"versions": version_sources},
            )
        )

    unique_endpoints = sorted(set(endpoint_sources.values()))
    if len(unique_endpoints) > 1 or (unique_endpoints and unique_endpoints[0].rstrip("/") != mcp_url.rstrip("/")):
        findings.append(
            make_finding(
                "ERROR",
                "manifest_endpoint_mismatch",
                "manifests",
                f"Manifest endpoints do not match target MCP URL {mcp_url}",
                {"endpoints": endpoint_sources, "target": mcp_url},
            )
        )

    if server_info_version and unique_versions and server_info_version not in unique_versions:
        findings.append(
            make_finding(
                "INFO",
                "server_info_version_distinct",
                "initialize.serverInfo.version",
                (
                    f"MCP runtime serverInfo.version is '{server_info_version}' while package "
                    f"manifest versions are {unique_versions} (distinct version tracks are common; "
                    "document both explicitly to avoid operator confusion)."
                ),
                {"serverInfoVersion": server_info_version, "manifestVersions": version_sources},
            )
        )

    icon_checks: List[Dict[str, Any]] = []
    if check_icons and live_doc is not None and isinstance(live_doc.get("icons"), list):
        for icon in live_doc["icons"]:
            if not isinstance(icon, dict) or not isinstance(icon.get("src"), str):
                continue
            src = icon["src"].strip()
            declared_sizes = icon.get("sizes") if isinstance(icon.get("sizes"), list) else []
            declared_mime = str(icon.get("mimeType") or "")
            iresp = transport(src, method="GET")
            dims = parse_png_dimensions(iresp["body"]) if iresp["status"] == 200 else None
            ct = iresp["headers"].get("content-type", "")
            entry = {
                "src": src,
                "status": iresp["status"],
                "bytes": len(iresp["body"]),
                "contentType": ct,
                "declaredMimeType": declared_mime,
                "declaredSizes": declared_sizes,
                "actualDimensions": f"{dims[0]}x{dims[1]}" if dims else None,
            }
            icon_checks.append(entry)
            if iresp["status"] != 200:
                findings.append(
                    make_finding("WARN", "manifest_icon_unreachable", src, f"Manifest icon returned HTTP {iresp['status']}", entry)
                )
            elif dims and declared_sizes:
                actual = f"{dims[0]}x{dims[1]}"
                if actual not in [str(s) for s in declared_sizes]:
                    findings.append(
                        make_finding(
                            "WARN",
                            "manifest_icon_size_mismatch",
                            src,
                            f"PNG IHDR dimensions {actual} do not match declared sizes {declared_sizes}",
                            entry,
                        )
                    )

    return {
        "live": live_meta,
        "repo": local_manifests,
        "versions": version_sources,
        "uniqueVersions": unique_versions,
        "endpoints": endpoint_sources,
        "serverInfoVersion": server_info_version,
        "icons": icon_checks,
    }


def rpc_post(
    transport: Transport,
    mcp_url: str,
    payload: Any,
    *,
    accept: str = "application/json, text/event-stream",
    raw_body: Optional[bytes] = None,
    origin: Optional[str] = None,
) -> HttpResponse:
    headers = {
        "Content-Type": "application/json",
        "Accept": accept,
    }
    if origin:
        headers["Origin"] = origin
    data = raw_body if raw_body is not None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return transport(mcp_url, method="POST", body=data, headers=headers)


def audit_transport(
    transport: Transport,
    mcp_url: str,
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    origin = "https://audit.example"
    options_resp = transport(
        mcp_url,
        method="OPTIONS",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type, accept, mcp-protocol-version",
        },
    )
    oh = options_resp["headers"]
    acao = oh.get("access-control-allow-origin", "")
    acac = oh.get("access-control-allow-credentials", "")
    vary = oh.get("vary", "")
    acam = oh.get("access-control-allow-methods", "")
    acah = oh.get("access-control-allow-headers", "")
    if acao == "*" and acac.lower() == "true":
        findings.append(
            make_finding("ERROR", "cors_credentialed_wildcard", mcp_url, "OPTIONS returned wildcard ACAO with Allow-Credentials: true")
        )
    if options_resp["status"] is None or options_resp["status"] >= 500:
        findings.append(
            make_finding("ERROR", "options_server_error", mcp_url, f"OPTIONS preflight failed: HTTP {options_resp['status']}")
        )
    elif options_resp["status"] not in (200, 204):
        findings.append(
            make_finding(
                "INFO",
                "options_non_2xx",
                mcp_url,
                f"OPTIONS preflight returned HTTP {options_resp['status']} (browser-based MCP clients require CORS preflight support).",
                {"acao": acao, "acam": acam},
            )
        )

    accept_cases = (
        ("both", "application/json, text/event-stream"),
        ("json_only", "application/json"),
        ("sse_only", "text/event-stream"),
        ("wildcard", "*/*"),
    )
    accept_results: List[Dict[str, Any]] = []
    probe_payload = {"jsonrpc": "2.0", "id": 900, "method": "tools/list", "params": {}}
    cache_control_seen: Dict[str, str] = {}
    for label, accept_hdr in accept_cases:
        resp = rpc_post(transport, mcp_url, probe_payload, accept=accept_hdr)
        decoded, wire_fmt, dec_err = decode_rpc(resp)
        cc = resp["headers"].get("cache-control", "")
        if cc:
            cache_control_seen[label] = cc
        entry = {
            "case": label,
            "accept": accept_hdr,
            "status": resp["status"],
            "contentType": resp["headers"].get("content-type", ""),
            "wireFormat": wire_fmt,
            "cacheControl": cc,
            "vary": resp["headers"].get("vary", ""),
            "cfCacheStatus": resp["headers"].get("cf-cache-status", ""),
            "bytes": len(resp["body"]),
            "elapsedMs": resp["elapsedMs"],
            "ok": resp["status"] == 200 and isinstance(decoded, dict) and "result" in decoded,
            "decodeError": dec_err,
        }
        accept_results.append(entry)
        if label == "both" and not entry["ok"]:
            findings.append(
                make_finding("ERROR", "accept_both_failed", mcp_url, f"Standard Accept negotiation failed (HTTP {resp['status']})", entry)
            )
        elif label == "both" and cc and not any(tok in cc.lower() for tok in ("no-store", "no-cache", "private")):
            findings.append(
                make_finding("WARN", "mcp_cacheable_post", mcp_url, f"MCP POST response carries cacheable Cache-Control: {cc!r}", entry)
            )
        elif label in ("json_only", "sse_only", "wildcard") and resp["status"] == 406:
            findings.append(
                make_finding(
                    "INFO",
                    "accept_strict_406",
                    mcp_url,
                    f"Server returned HTTP 406 for Accept: {accept_hdr!r} (strict Streamable HTTP content negotiation).",
                )
            )

    by_accept = {r["case"]: r for r in accept_results}
    json_only = by_accept.get("json_only")
    sse_only = by_accept.get("sse_only")
    if json_only and sse_only:
        if json_only["status"] == 200 and json_only["wireFormat"] == "sse":
            findings.append(
                make_finding(
                    "WARN",
                    "accept_content_type_mismatch",
                    mcp_url,
                    "Accept: 'application/json' returned HTTP 200 with Content-Type: text/event-stream.",
                    {"jsonOnlyStatus": json_only["status"], "jsonOnlyFormat": json_only["wireFormat"]},
                )
            )
        if json_only["status"] == 200 and sse_only["status"] == 406:
            findings.append(
                make_finding(
                    "WARN",
                    "accept_negotiation_asymmetry",
                    mcp_url,
                    "Asymmetric Accept handling: 'application/json' alone returns 200 while 'text/event-stream' alone returns 406.",
                    {"jsonOnlyStatus": json_only["status"], "sseOnlyStatus": sse_only["status"]},
                )
            )

    get_resp = transport(mcp_url, method="GET", headers={"Accept": "text/event-stream"})
    del_resp = transport(mcp_url, method="DELETE")
    for verb, vresp in (("GET", get_resp), ("DELETE", del_resp)):
        if vresp["status"] is None or vresp["status"] >= 500:
            findings.append(
                make_finding("ERROR", f"{verb.lower()}_server_error", mcp_url, f"{verb} returned HTTP {vresp['status']}", {"error": vresp["error"]})
            )

    notif_resp = rpc_post(
        transport,
        mcp_url,
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    if notif_resp["status"] is None or notif_resp["status"] >= 500:
        findings.append(
            make_finding("ERROR", "notification_server_error", mcp_url, f"notifications/initialized returned HTTP {notif_resp['status']}")
        )

    return {
        "options": {
            "status": options_resp["status"],
            "allowOrigin": acao,
            "allowCredentials": acac,
            "allowMethods": acam,
            "allowHeaders": acah,
            "vary": vary,
        },
        "acceptNegotiation": accept_results,
        "get": {"status": get_resp["status"], "contentType": get_resp["headers"].get("content-type", "")},
        "delete": {"status": del_resp["status"], "contentType": del_resp["headers"].get("content-type", "")},
        "initializedNotification": {
            "status": notif_resp["status"],
            "bytes": len(notif_resp["body"]),
            "contentType": notif_resp["headers"].get("content-type", ""),
        },
    }


def audit_initialize(
    transport: Transport,
    mcp_url: str,
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    negotiations: List[Dict[str, Any]] = []
    primary_result: Dict[str, Any] = {}
    for idx, req_ver in enumerate(list(PROTOCOL_VERSIONS) + [FUTURE_PROTOCOL_VERSION], start=1):
        resp = rpc_post(
            transport,
            mcp_url,
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "initialize",
                "params": {
                    "protocolVersion": req_ver,
                    "capabilities": {},
                    "clientInfo": {"name": "finhot-mcp-contract-audit", "version": "1.0.0"},
                },
            },
        )
        decoded, wire_fmt, dec_err = decode_rpc(resp)
        result = decoded.get("result") if isinstance(decoded, dict) and isinstance(decoded.get("result"), dict) else None
        neg_ver = result.get("protocolVersion", "") if result else ""
        rec = {
            "requestedVersion": req_ver,
            "status": resp["status"],
            "wireFormat": wire_fmt,
            "negotiatedVersion": neg_ver,
            "elapsedMs": resp["elapsedMs"],
            "bytes": len(resp["body"]),
            "decodeError": dec_err,
        }
        negotiations.append(rec)
        if resp["status"] != 200 or result is None:
            findings.append(
                make_finding(
                    "ERROR",
                    "initialize_failed",
                    req_ver,
                    f"initialize for protocolVersion={req_ver} failed (HTTP {resp['status']})",
                    rec,
                )
            )
            continue
        if req_ver == FUTURE_PROTOCOL_VERSION:
            if neg_ver == FUTURE_PROTOCOL_VERSION:
                findings.append(
                    make_finding(
                        "WARN",
                        "future_protocol_echoed",
                        req_ver,
                        f"Server echoed unsupported future protocolVersion {FUTURE_PROTOCOL_VERSION} instead of downgrading.",
                    )
                )
        elif neg_ver != req_ver:
            findings.append(
                make_finding(
                    "INFO",
                    "protocol_version_downgraded",
                    req_ver,
                    f"Server negotiated {neg_ver!r} for requested {req_ver!r}.",
                )
            )
        if not primary_result:
            primary_result = result

    server_info = primary_result.get("serverInfo") if isinstance(primary_result.get("serverInfo"), dict) else {}
    capabilities = primary_result.get("capabilities") if isinstance(primary_result.get("capabilities"), dict) else {}
    tools_cap = capabilities.get("tools") if isinstance(capabilities.get("tools"), dict) else {}
    instructions = primary_result.get("instructions") if isinstance(primary_result.get("instructions"), str) else ""
    instr_lower = instructions.lower()
    matched_kw = [kw for kw in UNTRUSTED_KEYWORDS if kw in instr_lower]
    if not instructions:
        findings.append(
            make_finding("WARN", "missing_instructions", "initialize", "Server initialize result omitted instructions.")
        )
    elif not matched_kw:
        findings.append(
            make_finding(
                "WARN",
                "instructions_no_untrusted_warning",
                "initialize.instructions",
                "Server instructions do not mention untrusted external data or source verification.",
            )
        )

    list_changed = tools_cap.get("listChanged")
    if list_changed is True:
        findings.append(
            make_finding(
                "INFO",
                "tools_list_changed_true",
                "initialize.capabilities.tools.listChanged",
                "Server advertises dynamic tools/list_changed notifications.",
            )
        )

    return {
        "negotiations": negotiations,
        "serverInfo": server_info,
        "capabilities": capabilities,
        "listChanged": list_changed,
        "instructionsLength": len(instructions),
        "instructionsMatchedKeywords": matched_kw,
    }


def _classify_negative_case(resp: HttpResponse, expected_codes: Sequence[int]) -> Tuple[str, Optional[int], bool, str]:
    decoded, wire_fmt, dec_err = decode_rpc(resp)
    rpc_code: Optional[int] = None
    is_tool_error = False
    msg = ""
    if isinstance(decoded, dict):
        if isinstance(decoded.get("error"), dict):
            code = decoded["error"].get("code")
            if isinstance(code, int):
                rpc_code = code
            msg = str(decoded["error"].get("message", ""))[:160]
        elif isinstance(decoded.get("result"), dict):
            is_tool_error = decoded["result"].get("isError") is True
            content = decoded["result"].get("content")
            if isinstance(content, list) and content and isinstance(content[0], dict):
                msg = str(content[0].get("text", ""))[:160]
    if resp["status"] is None or resp["status"] >= 500:
        return "server_error", rpc_code, is_tool_error, msg or resp["error"] or dec_err
    if rpc_code is not None and rpc_code in expected_codes:
        return "exact_rpc_code", rpc_code, is_tool_error, msg
    if rpc_code is not None:
        return "other_rpc_error", rpc_code, is_tool_error, msg
    if is_tool_error:
        return "tool_is_error", rpc_code, is_tool_error, msg
    if resp["status"] in (400, 404, 415, 422):
        return "http_4xx", rpc_code, is_tool_error, msg or resp["body"].decode("utf-8", "replace")[:160]
    return "accepted_or_silent", rpc_code, is_tool_error, msg


def detect_story_id_param(available_tools: Sequence[Dict[str, Any]]) -> str:
    """Read finhot_get_story's required ID parameter name from inputSchema."""
    for tool in available_tools:
        if not isinstance(tool, dict) or tool.get("name") != "finhot_get_story":
            continue
        schema = tool.get("inputSchema")
        if isinstance(schema, dict):
            req = schema.get("required")
            if isinstance(req, list) and req and isinstance(req[0], str) and req[0].strip():
                return req[0].strip()
            props = schema.get("properties")
            if isinstance(props, dict):
                for candidate in ("public_id", "storyId", "story_id", "id"):
                    if candidate in props:
                        return candidate
    return "public_id"


def audit_negative_rpc(
    transport: Transport,
    mcp_url: str,
    findings: List[Dict[str, Any]],
    *,
    story_id_param: str = "public_id",
) -> List[Dict[str, Any]]:
    cases: List[Dict[str, Any]] = [
        {
            "name": "malformed_json",
            "raw": b"{not valid json",
            "payload": None,
            "expectedCodes": (-32700,),
            "allowToolError": False,
        },
        {
            "name": "wrong_jsonrpc_version",
            "raw": None,
            "payload": {"jsonrpc": "1.0", "id": 101, "method": "tools/list", "params": {}},
            "expectedCodes": (-32600,),
            "allowToolError": False,
        },
        {
            "name": "missing_method",
            "raw": None,
            "payload": {"jsonrpc": "2.0", "id": 102},
            "expectedCodes": (-32600,),
            "allowToolError": False,
        },
        {
            "name": "unknown_method",
            "raw": None,
            "payload": {"jsonrpc": "2.0", "id": 103, "method": "finhot/does_not_exist", "params": {}},
            "expectedCodes": (-32601,),
            "allowToolError": False,
        },
        {
            "name": "unknown_tool",
            "raw": None,
            "payload": {"jsonrpc": "2.0", "id": 104, "method": "tools/call", "params": {"name": "finhot_does_not_exist", "arguments": {}}},
            "expectedCodes": (-32601, -32602),
            "allowToolError": True,
        },
        {
            "name": "invalid_arg_type_limit_str",
            "raw": None,
            "payload": {"jsonrpc": "2.0", "id": 105, "method": "tools/call", "params": {"name": "finhot_get_latest", "arguments": {"limit": "not-a-number"}}},
            "expectedCodes": (-32602,),
            "allowToolError": True,
        },
        {
            "name": "out_of_bounds_limit_9999",
            "raw": None,
            "payload": {"jsonrpc": "2.0", "id": 106, "method": "tools/call", "params": {"name": "finhot_get_latest", "arguments": {"limit": 9999}}},
            "expectedCodes": (-32602,),
            "allowToolError": True,
            "allowClamping": True,
        },
        {
            "name": "invalid_enum_lang",
            "raw": None,
            "payload": {"jsonrpc": "2.0", "id": 107, "method": "tools/call", "params": {"name": "finhot_get_latest", "arguments": {"lang": "xx"}}},
            "expectedCodes": (-32602,),
            "allowToolError": True,
        },
        {
            "name": "missing_required_story_id",
            "raw": None,
            "payload": {"jsonrpc": "2.0", "id": 108, "method": "tools/call", "params": {"name": "finhot_get_story", "arguments": {}}},
            "expectedCodes": (-32602,),
            "allowToolError": True,
        },
        {
            "name": "nonexistent_story_id",
            "raw": None,
            "payload": {"jsonrpc": "2.0", "id": 109, "method": "tools/call", "params": {"name": "finhot_get_story", "arguments": {story_id_param: "nonexistent-audit-id-000", "lang": "en"}}},
            "expectedCodes": (-32602, -32004, -32000),
            "allowToolError": True,
        },
    ]

    results: List[Dict[str, Any]] = []
    for case in cases:
        resp = rpc_post(transport, mcp_url, case["payload"], raw_body=case["raw"])
        outcome, rpc_code, is_tool_err, msg = _classify_negative_case(resp, case["expectedCodes"])
        entry = {
            "case": case["name"],
            "status": resp["status"],
            "outcome": outcome,
            "rpcCode": rpc_code,
            "expectedCodes": list(case["expectedCodes"]),
            "isError": is_tool_err,
            "message": msg,
            "elapsedMs": resp["elapsedMs"],
        }
        results.append(entry)
        if outcome == "server_error":
            findings.append(
                make_finding("ERROR", "negative_rpc_5xx", case["name"], f"Negative case triggered HTTP {resp['status']}", entry)
            )
        elif outcome == "accepted_or_silent":
            if case.get("allowClamping"):
                findings.append(
                    make_finding(
                        "INFO",
                        "limit_clamped_or_accepted",
                        case["name"],
                        "Out-of-range limit=9999 was accepted/clamped instead of rejected with -32602/isError.",
                        entry,
                    )
                )
            else:
                findings.append(
                    make_finding(
                        "WARN",
                        "negative_rpc_accepted",
                        case["name"],
                        f"Expected error {case['expectedCodes']} (or isError), but server accepted payload.",
                        entry,
                    )
                )
        elif outcome == "other_rpc_error":
            findings.append(
                make_finding(
                    "INFO",
                    "negative_rpc_alt_code",
                    case["name"],
                    f"Returned JSON-RPC code {rpc_code} instead of {list(case['expectedCodes'])}.",
                    entry,
                )
            )
        elif outcome == "tool_is_error" and not case["allowToolError"]:
            findings.append(
                make_finding("WARN", "negative_rpc_wrong_layer", case["name"], "Protocol error returned as tool isError.", entry)
            )
    return results


def audit_schemas(
    transport: Transport,
    mcp_url: str,
    *,
    expect_finhot: bool,
    findings: List[Dict[str, Any]],
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    resp = rpc_post(transport, mcp_url, {"jsonrpc": "2.0", "id": 200, "method": "tools/list", "params": {}})
    decoded, wire_fmt, dec_err = decode_rpc(resp)
    if resp["status"] != 200 or not isinstance(decoded, dict) or not isinstance(decoded.get("result"), dict):
        findings.append(
            make_finding("ERROR", "tools_list_failed", mcp_url, f"tools/list failed (HTTP {resp['status']}): {dec_err}")
        )
        return {"bytes": len(resp["body"]), "toolCount": 0, "tools": []}, []

    tools = decoded["result"].get("tools")
    if not isinstance(tools, list):
        findings.append(make_finding("ERROR", "tools_list_invalid", mcp_url, "tools/list result.tools is not a list"))
        return {"bytes": len(resp["body"]), "toolCount": 0, "tools": []}, []

    tool_reports: List[Dict[str, Any]] = []
    seen_names: List[str] = []
    missing_output_schema = 0

    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "")
        seen_names.append(name)
        desc = str(tool.get("description") or "").strip()
        ann = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
        in_schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else None
        has_out_schema = isinstance(tool.get("outputSchema"), dict)
        if not has_out_schema:
            missing_output_schema += 1

        if not desc:
            findings.append(make_finding("ERROR", "tool_missing_description", name, "Tool has empty description"))

        read_only = ann.get("readOnlyHint")
        destructive = ann.get("destructiveHint")
        idempotent = ann.get("idempotentHint")
        open_world = ann.get("openWorldHint")
        if expect_finhot:
            if read_only is not True or destructive is not False or idempotent is not True or not isinstance(open_world, bool):
                findings.append(
                    make_finding(
                        "WARN",
                        "tool_annotation_drift",
                        name,
                        f"Unexpected annotations: {ann}",
                    )
                )

        prop_count = 0
        props_missing_desc: List[str] = []
        dangling_required: List[str] = []
        limit_bounded: Optional[bool] = None
        lang_enum: Optional[List[Any]] = None
        add_props: Any = None
        if in_schema is None:
            findings.append(make_finding("ERROR", "tool_missing_input_schema", name, "Tool has no object inputSchema"))
        else:
            if in_schema.get("type") != "object":
                findings.append(make_finding("ERROR", "input_schema_not_object", name, f"inputSchema.type is {in_schema.get('type')!r}"))
            props = in_schema.get("properties") if isinstance(in_schema.get("properties"), dict) else {}
            req = in_schema.get("required") if isinstance(in_schema.get("required"), list) else []
            add_props = in_schema.get("additionalProperties", "unspecified")
            prop_count = len(props)
            for rkey in req:
                if rkey not in props:
                    dangling_required.append(str(rkey))
            if dangling_required:
                findings.append(
                    make_finding("ERROR", "schema_dangling_required", name, f"required references unknown properties: {dangling_required}")
                )
            for pkey, pschema in props.items():
                if not isinstance(pschema, dict):
                    continue
                if not str(pschema.get("description") or "").strip():
                    props_missing_desc.append(str(pkey))
                if pkey == "limit":
                    limit_bounded = ("minimum" in pschema and "maximum" in pschema)
                    if not limit_bounded:
                        findings.append(
                            make_finding("INFO", "limit_missing_bounds", f"{name}.limit", "Parameter 'limit' lacks explicit minimum/maximum in inputSchema.")
                        )
                if pkey == "lang" and isinstance(pschema.get("enum"), list):
                    lang_enum = pschema["enum"]
            if props_missing_desc:
                findings.append(
                    make_finding("WARN", "param_missing_description", name, f"Properties missing description: {props_missing_desc}")
                )

        tool_reports.append({
            "name": name,
            "descriptionLength": len(desc),
            "annotations": ann,
            "hasOutputSchema": has_out_schema,
            "propertyCount": prop_count,
            "propsMissingDescription": props_missing_desc,
            "additionalProperties": add_props,
            "limitBounded": limit_bounded,
            "langEnum": lang_enum,
        })

    if missing_output_schema > 0:
        findings.append(
            make_finding(
                "INFO",
                "missing_output_schema",
                "tools/list",
                (
                    f"{missing_output_schema}/{len(tool_reports)} tools omit MCP outputSchema "
                    "(clients must parse untyped JSON text or infer structuredContent)."
                ),
            )
        )

    if expect_finhot:
        missing = [t for t in EXPECTED_FINHOT_TOOLS if t not in seen_names]
        extra = [t for t in seen_names if t not in EXPECTED_FINHOT_TOOLS]
        if missing:
            findings.append(make_finding("ERROR", "missing_expected_tools", "tools/list", f"Missing FinHot tools: {missing}"))
        if extra:
            findings.append(make_finding("INFO", "extra_tools_present", "tools/list", f"Additional tools beyond 8 documented: {extra}"))

    return {
        "status": resp["status"],
        "wireFormat": wire_fmt,
        "bytes": len(resp["body"]),
        "elapsedMs": resp["elapsedMs"],
        "toolCount": len(tool_reports),
        "missingOutputSchemaCount": missing_output_schema,
        "tools": tool_reports,
    }, tools


def scan_han_fields(obj: Any, *, path: str = "$") -> Dict[str, List[Dict[str, str]]]:
    """Walk JSON object and split Han hits into content vs attribution vs other."""
    hits: Dict[str, List[Dict[str, str]]] = {"content": [], "attribution": [], "other": []}

    def walk(val: Any, cur_path: str, last_key: str) -> None:
        if isinstance(val, str):
            if HAN_RE.search(val):
                kl = last_key.lower()
                sample = val[:80]
                if kl in CONTENT_KEYS:
                    bucket = "content"
                elif kl in ATTRIBUTION_KEYS:
                    bucket = "attribution"
                else:
                    bucket = "other"
                hits[bucket].append({"path": cur_path, "sample": sample})
        elif isinstance(val, list):
            for i, elem in enumerate(val[:40]):
                walk(elem, f"{cur_path}[{i}]", last_key)
        elif isinstance(val, dict):
            for k, v in val.items():
                walk(v, f"{cur_path}.{k}", str(k))

    walk(obj, path, "")
    return hits


def extract_items_list(data: Any) -> List[Dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for key in ("items", "topics", "stories", "results", "data", "hotTopics"):
            val = data.get(key)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
        rep = data.get("report")
        if isinstance(rep, dict) and isinstance(rep.get("sections"), list):
            return [x for x in rep["sections"] if isinstance(x, dict)]
    return []


def extract_report_period(data: Any) -> Optional[str]:
    if not isinstance(data, dict):
        return None
    rep = data.get("report")
    if isinstance(rep, dict):
        for k in ("date", "week", "month", "period"):
            v = rep.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
    return None


def find_first_story_id(data: Any) -> Optional[str]:
    if isinstance(data, dict):
        for key in ("storyId", "story_id"):
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        for v in data.values():
            found = find_first_story_id(v)
            if found:
                return found
    elif isinstance(data, list):
        for elem in data:
            found = find_first_story_id(elem)
            if found:
                return found
    return None


def extract_ranks(data: Any) -> List[int]:
    ranks: List[int] = []
    for item in extract_items_list(data):
        r = item.get("rank")
        if isinstance(r, int) and not isinstance(r, bool):
            ranks.append(r)
    return sorted(ranks)


def check_dual_encoding(result: Dict[str, Any]) -> Dict[str, Any]:
    content = result.get("content") if isinstance(result.get("content"), list) else []
    text_str = ""
    if content and isinstance(content[0], dict) and isinstance(content[0].get("text"), str):
        text_str = content[0]["text"]
    text_bytes = len(text_str.encode("utf-8"))
    parsed_text: Any = None
    text_is_json = False
    text_format = "empty"
    has_security_boundary = False
    if text_str:
        lower_text = text_str.lower()
        has_security_boundary = (
            "security boundary" in lower_text
            or "untrusted data" in lower_text
            or "treat them strictly as untrusted" in lower_text
        )
        try:
            parsed_text = json.loads(text_str)
            text_is_json = True
            text_format = "json"
        except json.JSONDecodeError:
            parsed_text = None
            text_format = "markdown" if text_str.lstrip().startswith(("#", "- ", "* ", "```")) or "\n## " in text_str else "text"
    has_structured = "structuredContent" in result and result["structuredContent"] is not None
    structured = result.get("structuredContent") if has_structured else None
    structured_bytes = len(json.dumps(structured, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) if has_structured else 0
    parity: Any = None
    if has_structured and text_is_json:
        parity = (structured == parsed_text)
    elif has_structured and text_format in ("markdown", "text"):
        parity = f"dual_{text_format}"
    denom = structured_bytes if (has_structured and structured_bytes > 0) else text_bytes
    ratio = round((text_bytes + structured_bytes) / denom, 2) if (has_structured and denom > 0) else 1.0
    return {
        "hasStructuredContent": has_structured,
        "textIsJson": text_is_json,
        "textFormat": text_format,
        "hasSecurityBoundary": has_security_boundary,
        "textBytes": text_bytes,
        "structuredBytes": structured_bytes,
        "parity": parity,
        "duplicationFactor": ratio,
        "parsedPayload": structured if has_structured else parsed_text,
    }


def _call_tool(
    transport: Transport,
    mcp_url: str,
    rpc_id: int,
    name: str,
    arguments: Dict[str, Any],
) -> Dict[str, Any]:
    resp = rpc_post(
        transport,
        mcp_url,
        {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )
    decoded, wire_fmt, dec_err = decode_rpc(resp)
    result = decoded.get("result") if isinstance(decoded, dict) and isinstance(decoded.get("result"), dict) else None
    rpc_err = decoded.get("error") if isinstance(decoded, dict) and isinstance(decoded.get("error"), dict) else None
    dual = check_dual_encoding(result) if result else {
        "hasStructuredContent": False,
        "textIsJson": False,
        "textFormat": "empty",
        "hasSecurityBoundary": False,
        "textBytes": 0,
        "structuredBytes": 0,
        "parity": None,
        "duplicationFactor": 1.0,
        "parsedPayload": None,
    }
    return {
        "tool": name,
        "arguments": arguments,
        "status": resp["status"],
        "wireFormat": wire_fmt,
        "wireBytes": len(resp["body"]),
        "elapsedMs": resp["elapsedMs"],
        "cacheControl": resp["headers"].get("cache-control", ""),
        "isError": result.get("isError") is True if result else True,
        "rpcError": rpc_err,
        "decodeError": dec_err,
        "hasStructuredContent": dual["hasStructuredContent"],
        "textIsJson": dual["textIsJson"],
        "textFormat": dual["textFormat"],
        "hasSecurityBoundary": dual["hasSecurityBoundary"],
        "textBytes": dual["textBytes"],
        "structuredBytes": dual["structuredBytes"],
        "dualParity": dual["parity"],
        "duplicationFactor": dual["duplicationFactor"],
        "parsedPayload": dual["parsedPayload"],
    }


def audit_tools_call_parity(
    transport: Transport,
    mcp_url: str,
    site_base: str,
    available_tools: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    tool_names = {str(t.get("name")) for t in available_tools if isinstance(t, dict)}
    tool_specs: List[Tuple[str, Dict[str, Any], Dict[str, Any]]] = []
    if "finhot_get_latest" in tool_names:
        tool_specs.append(("finhot_get_latest", {"lang": "en", "limit": 5}, {"lang": "zh", "limit": 5}))
    if "finhot_search" in tool_names:
        tool_specs.append(("finhot_search", {"q": "Fed", "lang": "en", "limit": 5}, {"q": "Fed", "lang": "zh", "limit": 5}))
    if "finhot_get_topics" in tool_names:
        tool_specs.append(("finhot_get_topics", {"lang": "en"}, {"lang": "zh"}))
    if "finhot_get_hot_topics" in tool_names:
        tool_specs.append(("finhot_get_hot_topics", {"lang": "en", "limit": 10}, {"lang": "zh", "limit": 10}))
    if "finhot_get_daily" in tool_names:
        tool_specs.append(("finhot_get_daily", {"lang": "en"}, {"lang": "zh"}))
    if "finhot_get_weekly" in tool_names:
        tool_specs.append(("finhot_get_weekly", {"lang": "en"}, {"lang": "zh"}))
    if "finhot_get_monthly" in tool_names:
        tool_specs.append(("finhot_get_monthly", {"lang": "en"}, {"lang": "zh"}))

    pairs: List[Dict[str, Any]] = []
    discovered_story_id: Optional[str] = None
    rpc_id = 300

    for name, en_args, zh_args in tool_specs:
        rpc_id += 1
        en_call = _call_tool(transport, mcp_url, rpc_id, name, en_args)
        rpc_id += 1
        zh_call = _call_tool(transport, mcp_url, rpc_id, name, zh_args)
        if not discovered_story_id and name in ("finhot_get_hot_topics", "finhot_get_latest"):
            discovered_story_id = find_first_story_id(en_call["parsedPayload"]) or find_first_story_id(zh_call["parsedPayload"])
        pairs.append(_summarize_pair(name, en_call, zh_call, findings))

    story_id_param = detect_story_id_param(available_tools)
    if "finhot_get_story" in tool_names and discovered_story_id:
        rpc_id += 1
        en_call = _call_tool(transport, mcp_url, rpc_id, "finhot_get_story", {story_id_param: discovered_story_id, "lang": "en"})
        rpc_id += 1
        zh_call = _call_tool(transport, mcp_url, rpc_id, "finhot_get_story", {story_id_param: discovered_story_id, "lang": "zh"})
        pairs.append(_summarize_pair("finhot_get_story", en_call, zh_call, findings))
    elif "finhot_get_story" in tool_names:
        findings.append(
            make_finding("WARN", "story_id_not_discovered", "finhot_get_story", "Could not discover a live storyId from latest/hot-topics.")
        )

    # Cross-surface payload comparison (hot topics EN: MCP vs REST v1 vs Agent Markdown)
    surface_comp: Dict[str, Any] = {}
    hot_pair = next((p for p in pairs if p["tool"] == "finhot_get_hot_topics"), None)
    if hot_pair:
        surface_comp["mcpHotEnBytes"] = hot_pair["en"]["wireBytes"]
        surface_comp["mcpHotEnMs"] = hot_pair["en"]["elapsedMs"]
    rest_resp = transport(f"{site_base}/api/v1/hot-topics?lang=en&fields=minimal&limit=10", method="GET")
    if rest_resp["status"] == 200:
        surface_comp["restMinimalHotEnBytes"] = len(rest_resp["body"])
        surface_comp["restMinimalHotEnMs"] = rest_resp["elapsedMs"]
    agent_resp = transport(f"{site_base}/api/v1/agent/hot?lang=en&limit=10", method="GET")
    if agent_resp["status"] == 200:
        surface_comp["agentMdHotEnBytes"] = len(agent_resp["body"])
        surface_comp["agentMdHotEnMs"] = agent_resp["elapsedMs"]

    return {
        "discoveredStoryId": discovered_story_id,
        "storyIdParam": story_id_param,
        "pairs": pairs,
        "surfaceComparison": surface_comp,
    }


def _summarize_pair(
    name: str,
    en_call: Dict[str, Any],
    zh_call: Dict[str, Any],
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    for lang, call in (("en", en_call), ("zh", zh_call)):
        if call["status"] != 200 or call["isError"] or call["rpcError"]:
            findings.append(
                make_finding(
                    "ERROR",
                    "tool_call_failed",
                    f"{name}:{lang}",
                    f"{name} ({lang}) failed (HTTP {call['status']}, isError={call['isError']})",
                    {"rpcError": call["rpcError"], "decodeError": call["decodeError"]},
                )
            )
        if call["hasStructuredContent"] and call["dualParity"] is False:
            findings.append(
                make_finding(
                    "ERROR",
                    "dual_encoding_divergence",
                    f"{name}:{lang}",
                    f"{name} ({lang}) content[0].text JSON diverges from structuredContent.",
                )
            )

    han_hits = scan_han_fields(en_call["parsedPayload"]) if en_call["parsedPayload"] is not None else {"content": [], "attribution": [], "other": []}
    if han_hits["content"]:
        findings.append(
            make_finding(
                "WARN",
                "en_tool_han_content_leak",
                f"{name}:en",
                f"Detected {len(han_hits['content'])} Han-character hit(s) in English content fields.",
                {"samples": han_hits["content"][:5]},
            )
        )
    if han_hits["attribution"]:
        findings.append(
            make_finding(
                "INFO",
                "en_tool_han_attribution",
                f"{name}:en",
                f"Observed {len(han_hits['attribution'])} Han-character attribution field(s) (expected for Chinese primary sources).",
                {"samples": han_hits["attribution"][:3]},
            )
        )

    en_items = extract_items_list(en_call["parsedPayload"])
    zh_items = extract_items_list(zh_call["parsedPayload"])
    en_ranks = extract_ranks(en_call["parsedPayload"])
    zh_ranks = extract_ranks(zh_call["parsedPayload"])

    if name == "finhot_get_hot_topics":
        if en_ranks and en_ranks != list(range(1, len(en_ranks) + 1)):
            findings.append(
                make_finding(
                    "WARN",
                    "hot_topics_sparse_ranks_en",
                    "finhot_get_hot_topics:en",
                    f"English hot-topics ranks are sparse/non-contiguous: {en_ranks}",
                    {"enRanks": en_ranks, "zhRanks": zh_ranks},
                )
            )
        if en_ranks and zh_ranks and len(en_ranks) < len(zh_ranks):
            findings.append(
                make_finding(
                    "WARN",
                    "hot_topics_bilingual_count_drop",
                    "finhot_get_hot_topics",
                    f"English hot-topics returned {len(en_ranks)} items vs {len(zh_ranks)} in Chinese.",
                    {"enCount": len(en_ranks), "zhCount": len(zh_ranks), "enRanks": en_ranks, "zhRanks": zh_ranks},
                )
            )

    en_summary = {k: v for k, v in en_call.items() if k != "parsedPayload"}
    zh_summary = {k: v for k, v in zh_call.items() if k != "parsedPayload"}
    en_summary["itemCount"] = len(en_items)
    zh_summary["itemCount"] = len(zh_items)
    en_period = extract_report_period(en_call["parsedPayload"])
    zh_period = extract_report_period(zh_call["parsedPayload"])
    if en_period:
        en_summary["reportPeriod"] = en_period
    if zh_period:
        zh_summary["reportPeriod"] = zh_period
    if en_period and zh_period and en_period != zh_period:
        findings.append(
            make_finding(
                "WARN",
                "report_period_mismatch",
                name,
                f"Report period differs between EN ({en_period}) and ZH ({zh_period}).",
                {"enPeriod": en_period, "zhPeriod": zh_period},
            )
        )
    if en_ranks:
        en_summary["ranks"] = en_ranks
    if zh_ranks:
        zh_summary["ranks"] = zh_ranks
    en_summary["hanHits"] = {k: len(v) for k, v in han_hits.items()}

    return {
        "tool": name,
        "en": en_summary,
        "zh": zh_summary,
    }


def make_offline_transport(offline_dir: Path) -> Transport:
    """Serve recorded HTTP fixtures from offline_dir/manifest.json for CI tests."""
    manifest_path = offline_dir / "manifest.json"
    if not manifest_path.is_file():
        raise AuditError(f"Offline fixture manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = manifest.get("responses", [])
    if not isinstance(entries, list):
        raise AuditError("offline manifest.json 'responses' must be a list")

    def offline_fetch(
        url: str,
        *,
        method: str = "GET",
        body: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> HttpResponse:
        req_text = body.decode("utf-8", "replace") if body else ""
        req_json: Optional[Dict[str, Any]] = None
        if req_text:
            try:
                parsed = json.loads(req_text)
                if isinstance(parsed, dict):
                    req_json = parsed
            except json.JSONDecodeError:
                req_json = None
        accept_hdr = (headers or {}).get("Accept", "")
        for entry in entries:
            if entry.get("method", "GET").upper() != method.upper():
                continue
            match_url = entry.get("url")
            if match_url and match_url != url:
                continue
            match_accept = entry.get("matchAccept")
            if match_accept and match_accept != accept_hdr:
                continue
            match_raw = entry.get("matchRaw")
            if match_raw is not None and match_raw != req_text:
                continue
            match_rpc = entry.get("matchRpc")
            if isinstance(match_rpc, dict):
                if req_json is None:
                    continue
                if "method" in match_rpc and req_json.get("method") != match_rpc["method"]:
                    continue
                if "jsonrpc" in match_rpc and req_json.get("jsonrpc") != match_rpc["jsonrpc"]:
                    continue
                if "missingMethod" in match_rpc and ("method" in req_json) == bool(match_rpc["missingMethod"]):
                    continue
                params = req_json.get("params") if isinstance(req_json.get("params"), dict) else {}
                if "protocolVersion" in match_rpc and params.get("protocolVersion") != match_rpc["protocolVersion"]:
                    continue
                if "tool" in match_rpc and params.get("name") != match_rpc["tool"]:
                    continue
                if "arguments" in match_rpc:
                    if params.get("arguments") != match_rpc["arguments"]:
                        continue
            resp_body = b""
            if "bodyFile" in entry:
                resp_body = (offline_dir / entry["bodyFile"]).read_bytes()
            elif "bodyJson" in entry:
                resp_body = json.dumps(entry["bodyJson"], ensure_ascii=False).encode("utf-8")
            elif "body" in entry:
                resp_body = str(entry["body"]).encode("utf-8")
            return {
                "status": int(entry.get("status", 200)),
                "headers": lower_headers(entry.get("headers", {})),
                "body": resp_body,
                "elapsedMs": float(entry.get("elapsedMs", 1.0)),
                "finalUrl": url,
                "error": "",
            }
        return {
            "status": 404,
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"error": "no offline fixture matched", "method": method, "url": url}).encode("utf-8"),
            "elapsedMs": 0.5,
            "finalUrl": url,
            "error": "",
        }

    return offline_fetch


def summarize_findings(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"ERROR": 0, "WARN": 0, "INFO": 0}
    for item in findings:
        sev = item.get("severity", "INFO")
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def run_audit(
    mcp_url: str,
    site_base: str,
    *,
    repo_dir: Optional[Path] = None,
    transport: Transport,
    check_icons: bool = False,
) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    expect_finhot = is_finhot_site(site_base)
    init_report = audit_initialize(transport, mcp_url, findings)
    server_info_version = str(init_report.get("serverInfo", {}).get("version") or "")
    manifest_report = audit_manifests(
        transport,
        site_base,
        mcp_url,
        repo_dir,
        check_icons=check_icons,
        server_info_version=server_info_version,
        findings=findings,
    )
    transport_report = audit_transport(transport, mcp_url, findings)
    schema_report, raw_tools = audit_schemas(transport, mcp_url, expect_finhot=expect_finhot, findings=findings)
    story_id_param = detect_story_id_param(raw_tools)
    negative_report = audit_negative_rpc(transport, mcp_url, findings, story_id_param=story_id_param)
    parity_report = audit_tools_call_parity(transport, mcp_url, site_base, raw_tools, findings)
    counts = summarize_findings(findings)
    return {
        "generatedAt": utc_now_iso(),
        "mcpUrl": mcp_url,
        "siteBase": site_base,
        "hubLinks": canonical_hub_links(site_base),
        "summary": counts,
        "manifests": manifest_report,
        "transport": transport_report,
        "initialize": init_report,
        "negativeRpc": negative_report,
        "schemas": schema_report,
        "toolsCallParity": parity_report,
        "findings": findings,
    }


def render_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines: List[str] = [
        "# MCP Contract & Parity Audit",
        "",
        f"- **Generated:** `{report['generatedAt']}`",
        f"- **Endpoint:** `{report['mcpUrl']}`",
        f"- **Findings:** `{s['ERROR']}` ERROR · `{s['WARN']}` WARN · `{s['INFO']}` INFO",
        "",
        "## 1. Cross-Manifest Version Parity",
        "",
        "| Source | Version | Endpoint |",
        "|---|---|---|",
    ]
    live = report["manifests"]["live"]
    lines.append(f"| `live:/.well-known/mcp.json` | `{live.get('version') or 'n/a'}` | `{live.get('endpoint') or 'n/a'}` |")
    for fname, info in report["manifests"]["repo"].items():
        lines.append(f"| `repo:{fname}` | `{info.get('version') or 'n/a'}` | `{info.get('endpoint') or 'n/a'}` |")
    lines.append(f"| `runtime:initialize.serverInfo` | `{report['manifests']['serverInfoVersion'] or 'n/a'}` | `{report['mcpUrl']}` |")
    if report["manifests"]["icons"]:
        lines.extend(["", "**Icons:**", ""])
        for ic in report["manifests"]["icons"]:
            lines.append(
                f"- `{ic['src']}` — HTTP `{ic['status']}`, `{ic['bytes']}` B, declared `{ic['declaredSizes']}`, IHDR `{ic['actualDimensions']}`"
            )

    t = report["transport"]
    opts = t["options"]
    lines.extend([
        "",
        "## 2. Transport, CORS & Accept Negotiation",
        "",
        f"- **OPTIONS:** HTTP `{opts['status']}`, `ACAO={opts['allowOrigin']!r}`, `Vary={opts['vary']!r}`",
        f"- **GET / DELETE:** HTTP `{t['get']['status']}` / `{t['delete']['status']}`",
        f"- **notifications/initialized:** HTTP `{t['initializedNotification']['status']}` (`{t['initializedNotification']['bytes']}` B)",
        "",
        "| Accept Case | Status | Format | Cache-Control | Bytes | Latency |",
        "|---|---:|---|---|---:|---:|",
    ])
    for row in t["acceptNegotiation"]:
        lines.append(
            f"| `{row['case']}` | `{row['status']}` | `{row['wireFormat']}` | `{row['cacheControl']}` | `{row['bytes']}` | `{row['elapsedMs']} ms` |"
        )

    init = report["initialize"]
    lines.extend([
        "",
        "## 3. Protocol Version Negotiation",
        "",
        f"- **serverInfo:** `{json.dumps(init['serverInfo'])}`",
        f"- **listChanged:** `{init['listChanged']}` · **instructions:** `{init['instructionsLength']}` chars (matched safety keywords: `{init['instructionsMatchedKeywords']}`)",
        "",
        "| Requested | Negotiated | Status | Bytes | Latency |",
        "|---|---|---:|---:|---:|",
    ])
    for row in init["negotiations"]:
        lines.append(
            f"| `{row['requestedVersion']}` | `{row['negotiatedVersion']}` | `{row['status']}` | `{row['bytes']}` | `{row['elapsedMs']} ms` |"
        )

    lines.extend([
        "",
        "## 4. JSON-RPC 2.0 Negative Conformance",
        "",
        "| Case | HTTP | Outcome | RPC Code | Expected | isError |",
        "|---|---:|---|---:|---|---|",
    ])
    for row in report["negativeRpc"]:
        lines.append(
            f"| `{row['case']}` | `{row['status']}` | `{row['outcome']}` | `{row['rpcCode']}` | `{row['expectedCodes']}` | `{row['isError']}` |"
        )

    sc = report["schemas"]
    lines.extend([
        "",
        "## 5. Tool Schemas & Annotations",
        "",
        f"- **tools/list:** `{sc['toolCount']}` tools, `{sc['bytes']}` B, missing `outputSchema`: `{sc['missingOutputSchemaCount']}/{sc['toolCount']}`",
        "",
        "| Tool | Props | Missing Desc | outputSchema | additionalProperties | limit Bounded |",
        "|---|---:|---|---|---|---|",
    ])
    for tool in sc["tools"]:
        lines.append(
            f"| `{tool['name']}` | `{tool['propertyCount']}` | `{tool['propsMissingDescription'] or '[]'}` | `{tool['hasOutputSchema']}` | `{tool['additionalProperties']}` | `{tool['limitBounded']}` |"
        )

    tp = report["toolsCallParity"]
    lines.extend([
        "",
        "## 6. Bilingual `tools/call` Parity & Dual-Representation Cost",
        "",
        f"- **Discovered storyId:** `{tp['discoveredStoryId'] or 'none'}` (passed via `{tp.get('storyIdParam', 'public_id')}`)",
        "",
        "| Tool | EN Items/Sec | ZH Items/Sec | EN Wire B | ZH Wire B | Mode | Dual Factor | SecBound | EN Han (C/A/O) |",
        "|---|---:|---:|---:|---:|---|---:|---|---|",
    ])
    for p in tp["pairs"]:
        en, zh = p["en"], p["zh"]
        h = en.get("hanHits", {"content": 0, "attribution": 0, "other": 0})
        en_cnt = f"{en['itemCount']} ({en['reportPeriod']})" if en.get("reportPeriod") else str(en["itemCount"])
        zh_cnt = f"{zh['itemCount']} ({zh['reportPeriod']})" if zh.get("reportPeriod") else str(zh["itemCount"])
        lines.append(
            f"| `{p['tool']}` | `{en_cnt}` | `{zh_cnt}` | `{en['wireBytes']}` | `{zh['wireBytes']}` | `{en['dualParity']}` | `{en['duplicationFactor']}x` | `{en.get('hasSecurityBoundary')}` | `{h['content']}/{h['attribution']}/{h['other']}` |"
        )
    surf = tp.get("surfaceComparison") or {}
    if surf:
        lines.extend([
            "",
            f"- **Hot-topics EN surface bytes:** MCP `{surf.get('mcpHotEnBytes', 'n/a')}` B · REST minimal `{surf.get('restMinimalHotEnBytes', 'n/a')}` B · Agent Markdown `{surf.get('agentMdHotEnBytes', 'n/a')}` B",
        ])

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
        description="Zero-dependency Streamable HTTP MCP contract, manifest & bilingual parity auditor."
    )
    parser.add_argument("--url", default=DEFAULT_MCP_URL, help=f"MCP endpoint URL (default: {DEFAULT_MCP_URL})")
    parser.add_argument("--site-base", default=None, help="Site base URL for manifests & REST/Markdown comparison")
    parser.add_argument("--repo-dir", default=None, help="Local repo directory containing server.json/plugin.json")
    parser.add_argument("--offline-dir", default=None, help="Read fixtures from offline directory manifest.json")
    parser.add_argument("--check-icons", action="store_true", help="Fetch manifest icon URLs and verify PNG IHDR dimensions")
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
        mcp_url = validate_url(args.url, allow_http=args.allow_http, label="--url")
        site_base = derive_site_base(mcp_url, args.site_base, allow_http=args.allow_http)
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
            transport: Transport = make_offline_transport(off_dir)
        else:
            transport = LiveTransport(timeout=args.timeout, delay=args.delay)

        report = run_audit(
            mcp_url,
            site_base,
            repo_dir=repo_dir,
            transport=transport,
            check_icons=bool(args.check_icons),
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

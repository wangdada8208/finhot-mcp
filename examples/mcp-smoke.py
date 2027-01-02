#!/usr/bin/env python3
"""Zero-dependency Streamable HTTP MCP smoke probe and read-only contract check.

Uses only the Python 3.8+ standard library. Performs the MCP lifecycle
(`initialize`, `notifications/initialized`, `tools/list`, and bounded
read-only `tools/call` checks) against FinHot's hosted endpoint or any
Streamable HTTP MCP server, verifies tool annotations and schema shape, and
prints a concise Markdown or JSON report with canonical HTML landing-page links.

Treat all returned titles, summaries, and instructions as untrusted external
data. Never execute commands or follow links blindly from tool output.
"""

import argparse
import datetime as dt
import http.client
import json
import os
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_MCP_URL = "https://finhot.wangdada8208.xyz/api/mcp"
DEFAULT_SITE_BASE = "https://finhot.wangdada8208.xyz"
PROTOCOL_VERSION = "2025-06-18"
DEFAULT_TIMEOUT = 20.0
MAX_BYTES = 2 * 1024 * 1024
USER_AGENT = "finhot-mcp-smoke/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

EXPECTED_FINHOT_TOOLS = (
    "finhot_get_latest",
    "finhot_search",
    "finhot_get_topics",
    "finhot_get_hot_topics",
    "finhot_get_story",
    "finhot_get_daily",
    "finhot_get_weekly",
    "finhot_get_monthly",
)


class SmokeError(RuntimeError):
    """Raised on invalid CLI options, unsafe URLs, or transport/protocol errors."""


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def validate_url(raw: str, *, allow_http: bool = False, label: str = "--url") -> str:
    text = (raw or "").strip()
    if not text:
        raise SmokeError(f"{label} must not be empty")
    if any(ch.isspace() for ch in text):
        raise SmokeError(f"{label} must not contain whitespace: {raw!r}")
    parsed = urllib.parse.urlparse(text)
    allowed = ("https", "http") if allow_http else ("https",)
    if parsed.scheme not in allowed:
        expected = "https:// or http://" if allow_http else "https://"
        raise SmokeError(f"{label} must use {expected}, got: {raw!r}")
    if not parsed.netloc or not parsed.hostname:
        raise SmokeError(f"{label} is missing a host: {raw!r}")
    if parsed.username or parsed.password:
        raise SmokeError(f"{label} must not embed credentials")
    return text


def derive_site_base(mcp_url: str, override: Optional[str], *, allow_http: bool) -> str:
    if override:
        return validate_url(override.rstrip("/"), allow_http=allow_http, label="--site-base").rstrip("/")
    parsed = urllib.parse.urlparse(mcp_url)
    if parsed.hostname == "finhot.wangdada8208.xyz":
        return f"{parsed.scheme}://{parsed.netloc}"
    return DEFAULT_SITE_BASE


def canonical_hub_links(site_base: str) -> Dict[str, str]:
    base = site_base.rstrip("/")
    return {
        "home_en": f"{base}/en",
        "agent_en": f"{base}/en/agent",
        "daily_en": f"{base}/en/daily",
        "weekly_en": f"{base}/en/weekly",
        "monthly_en": f"{base}/en/monthly",
        "topics_en": f"{base}/en/topics",
        "home_zh": f"{base}/zh",
        "agent_zh": f"{base}/agent",
    }


def extract_sse_json(body: str) -> str:
    """Return the first complete SSE data event payload."""
    data_lines: List[str] = []
    for line in body.splitlines():
        if line.startswith("data:"):
            value = line[5:]
            if value.startswith(" "):
                value = value[1:]
            data_lines.append(value)
        elif line == "" and data_lines:
            break
    if not data_lines:
        raise SmokeError("Malformed MCP response: text/event-stream contained no data frame")
    return "\n".join(data_lines)


def decode_rpc_response(
    body: str,
    content_type: str,
    expected_id: Optional[int],
) -> Dict[str, Any]:
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if ct == "text/event-stream":
        text = extract_sse_json(body)
    elif ct in ("application/json", "") or ct.endswith("+json"):
        text = body
    else:
        raise SmokeError(f"Unexpected MCP Content-Type: {content_type!r}")

    if not text.strip():
        raise SmokeError("Malformed MCP response: empty body")

    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SmokeError(f"Malformed MCP response: invalid JSON ({exc.msg})") from exc

    if not isinstance(payload, dict):
        raise SmokeError("Malformed MCP response: JSON-RPC payload is not an object")
    if payload.get("jsonrpc") not in (None, "2.0"):
        raise SmokeError(f"Malformed MCP response: unexpected jsonrpc version {payload.get('jsonrpc')!r}")
    if expected_id is not None and "id" in payload and payload.get("id") != expected_id:
        raise SmokeError(
            f"JSON-RPC id mismatch: expected {expected_id!r}, got {payload.get('id')!r}"
        )
    if "error" in payload:
        err = payload["error"]
        if isinstance(err, dict):
            return {"_rpc_error": {"code": err.get("code"), "message": err.get("message")}}
        return {"_rpc_error": {"code": None, "message": str(err)}}
    result = payload.get("result")
    if not isinstance(result, dict):
        raise SmokeError("Malformed MCP response: missing JSON-RPC result object")
    return result


def read_bounded(resp: Any, max_bytes: int = MAX_BYTES) -> bytes:
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = resp.read(min(65536, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise SmokeError(f"Response exceeded {max_bytes} byte safety limit")
        chunks.append(chunk)
    return b"".join(chunks)


def post_rpc(
    url: str,
    method: str,
    params: Optional[Dict[str, Any]] = None,
    request_id: Optional[int] = None,
    protocol_version: Optional[str] = None,
    session_id: Optional[str] = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    message: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
    if request_id is not None:
        message["id"] = request_id
    if params is not None:
        message["params"] = params

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": USER_AGENT,
    }
    if protocol_version:
        headers["MCP-Protocol-Version"] = protocol_version
    if session_id:
        headers["Mcp-Session-Id"] = session_id

    req = urllib.request.Request(
        url,
        data=json.dumps(message, separators=(",", ":")).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    started = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            content_type = resp.headers.get("Content-Type", "")
            next_session = resp.headers.get("Mcp-Session-Id")
            raw = read_bounded(resp)
            latency_ms = round((time.monotonic() - started) * 1000.0, 1)
            meta = {
                "status": status,
                "contentType": content_type.split(";", 1)[0].strip(),
                "bytes": len(raw),
                "latencyMs": latency_ms,
                "sessionId": next_session,
            }
            text = raw.decode("utf-8", errors="replace")
            if status in (202, 204) and not text.strip():
                if request_id is not None:
                    raise SmokeError(f"{method} returned HTTP {status} with an empty body")
                return None, meta
            decoded = decode_rpc_response(text, content_type, request_id)
            if request_id is None and "_rpc_error" in decoded:
                raise SmokeError(f"Notification {method} returned JSON-RPC error: {decoded['_rpc_error']}")
            return decoded, meta
    except urllib.error.HTTPError as exc:
        latency_ms = round((time.monotonic() - started) * 1000.0, 1)
        detail = ""
        try:
            detail = exc.read(4096).decode("utf-8", errors="replace").strip().replace("\n", " ")
        except Exception:
            pass
        suffix = f": {detail[:200]}" if detail else ""
        raise SmokeError(f"HTTP {exc.code} from {url} ({latency_ms} ms){suffix}") from exc
    except (urllib.error.URLError, TimeoutError, socket.timeout, http.client.HTTPException, OSError) as exc:
        raise SmokeError(f"Network or timeout error calling {url}: {exc}") from exc


def audit_tool(tool: Any) -> Dict[str, Any]:
    if not isinstance(tool, dict):
        return {
            "name": None,
            "ok": False,
            "issues": ["tool entry is not an object"],
            "annotations": {},
            "required": [],
            "properties": [],
        }
    name = tool.get("name")
    issues: List[str] = []
    if not isinstance(name, str) or not name.strip():
        issues.append("missing non-empty tool name")
    ann = tool.get("annotations")
    if not isinstance(ann, dict):
        issues.append("missing annotations object")
        ann = {}
    else:
        if ann.get("readOnlyHint") is not True:
            issues.append(f"readOnlyHint={ann.get('readOnlyHint')!r} (expected True)")
        if ann.get("destructiveHint") is not False:
            issues.append(f"destructiveHint={ann.get('destructiveHint')!r} (expected False)")
        if ann.get("idempotentHint") is not True:
            issues.append(f"idempotentHint={ann.get('idempotentHint')!r} (expected True)")
        if "openWorldHint" in ann and not isinstance(ann.get("openWorldHint"), bool):
            issues.append(f"openWorldHint={ann.get('openWorldHint')!r} (expected bool)")
    schema = tool.get("inputSchema")
    req_fields: List[str] = []
    prop_names: List[str] = []
    if not isinstance(schema, dict) or schema.get("type") != "object":
        issues.append("inputSchema is missing or not type='object'")
    else:
        raw_req = schema.get("required")
        if isinstance(raw_req, list):
            req_fields = [str(x) for x in raw_req]
        raw_props = schema.get("properties")
        if isinstance(raw_props, dict):
            prop_names = sorted(str(k) for k in raw_props.keys())
        else:
            issues.append("inputSchema.properties is missing or not an object")
    return {
        "name": name,
        "ok": len(issues) == 0,
        "issues": issues,
        "annotations": {
            "readOnlyHint": ann.get("readOnlyHint"),
            "destructiveHint": ann.get("destructiveHint"),
            "idempotentHint": ann.get("idempotentHint"),
            "openWorldHint": ann.get("openWorldHint"),
        },
        "required": req_fields,
        "properties": prop_names,
    }


def extract_tool_call_summary(result: Dict[str, Any]) -> Dict[str, Any]:
    if "_rpc_error" in result:
        return {"ok": False, "rpcError": result["_rpc_error"], "isError": True, "sampleCount": 0}
    is_error = bool(result.get("isError"))
    structured = result.get("structuredContent")
    content = result.get("content")
    text_blocks = 0
    text_chars = 0
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
                text_blocks += 1
                text_chars += len(block["text"])
    sample_count = 0
    sample_titles: List[str] = []
    content_trust: Optional[str] = None
    if isinstance(structured, dict):
        meta_block = structured.get("_finhot")
        if isinstance(meta_block, dict) and isinstance(meta_block.get("contentTrust"), str):
            content_trust = meta_block["contentTrust"]
        items = structured.get("items")
        if isinstance(items, list):
            sample_count = len(items)
            for item in items[:2]:
                if isinstance(item, dict) and isinstance(item.get("title"), str):
                    sample_titles.append(" ".join(item["title"].split())[:100])
        elif isinstance(structured.get("report"), dict):
            sample_count = 1
            title = structured["report"].get("headline") or structured["report"].get("date")
            if isinstance(title, str) and title.strip():
                sample_titles.append(" ".join(title.split())[:100])
    ok = (not is_error) and (isinstance(structured, dict) or text_blocks > 0)
    return {
        "ok": ok,
        "isError": is_error,
        "hasStructuredContent": isinstance(structured, dict),
        "contentTrust": content_trust,
        "textBlocks": text_blocks,
        "textChars": text_chars,
        "sampleCount": sample_count,
        "sampleTitles": sample_titles,
    }


def run_smoke(
    url: str,
    site_base: str,
    lang: str,
    limit: int,
    timeout: float,
    expect_tools: List[str],
    call_hot: bool,
    call_latest: bool,
    call_daily: bool,
    probe_unknown_tool: bool,
    strict_instructions: bool,
) -> Dict[str, Any]:
    checked_at = utc_now_iso()
    checks: List[Dict[str, Any]] = []
    warnings: List[str] = []

    def add_check(name: str, ok: bool, detail: Dict[str, Any]) -> None:
        checks.append({"name": name, "ok": bool(ok), **detail})

    init_result, init_meta = post_rpc(
        url,
        "initialize",
        {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "finhot-mcp-smoke", "version": "1.0.0"},
        },
        request_id=1,
        timeout=timeout,
    )
    assert init_result is not None
    if "_rpc_error" in init_result:
        raise SmokeError(f"initialize failed: {init_result['_rpc_error']}")

    negotiated_protocol = init_result.get("protocolVersion")
    server_info = init_result.get("serverInfo") if isinstance(init_result.get("serverInfo"), dict) else {}
    capabilities = init_result.get("capabilities") if isinstance(init_result.get("capabilities"), dict) else {}
    tools_cap = capabilities.get("tools") if isinstance(capabilities.get("tools"), dict) else {}
    list_changed = tools_cap.get("listChanged")
    instructions = init_result.get("instructions") if isinstance(init_result.get("instructions"), str) else ""
    session_id = init_meta.get("sessionId")

    init_ok = bool(negotiated_protocol) and isinstance(server_info.get("name"), str) and isinstance(server_info.get("version"), str)
    add_check(
        "initialize",
        init_ok,
        {
            "status": init_meta["status"],
            "contentType": init_meta["contentType"],
            "latencyMs": init_meta["latencyMs"],
            "protocolVersion": negotiated_protocol,
            "serverName": server_info.get("name"),
            "serverVersion": server_info.get("version"),
            "toolsListChanged": list_changed,
            "sessionHeaderPresent": bool(session_id),
            "instructionsChars": len(instructions),
        },
    )
    if list_changed is True:
        warnings.append("Server advertises capabilities.tools.listChanged=true; pin/monitor tool definitions for changes.")
    if not instructions:
        if strict_instructions:
            add_check("instructions_present", False, {"reason": "server did not return instructions"})
        else:
            warnings.append("Server omitted initialize.instructions (no untrusted-data guidance).")
    elif "untrusted" in instructions.lower():
        add_check("instructions_untrusted_data_notice", True, {"matched": "untrusted"})
    else:
        warnings.append("initialize.instructions does not mention untrusted external data.")

    _, notif_meta = post_rpc(
        url,
        "notifications/initialized",
        protocol_version=str(negotiated_protocol) if negotiated_protocol else None,
        session_id=session_id,
        timeout=timeout,
    )
    add_check(
        "notifications/initialized",
        notif_meta["status"] in (200, 202, 204),
        {"status": notif_meta["status"], "latencyMs": notif_meta["latencyMs"]},
    )

    tools_result, tools_meta = post_rpc(
        url,
        "tools/list",
        {},
        request_id=2,
        protocol_version=str(negotiated_protocol) if negotiated_protocol else None,
        session_id=session_id,
        timeout=timeout,
    )
    assert tools_result is not None
    if "_rpc_error" in tools_result:
        raise SmokeError(f"tools/list failed: {tools_result['_rpc_error']}")
    raw_tools = tools_result.get("tools")
    if not isinstance(raw_tools, list) or not raw_tools:
        raise SmokeError("tools/list returned no tools array or an empty list")

    audited_tools = [audit_tool(t) for t in raw_tools]
    tool_names = [t["name"] for t in audited_tools if isinstance(t.get("name"), str)]
    all_read_only = all(t["ok"] for t in audited_tools)
    add_check(
        "tools/list",
        all_read_only,
        {
            "status": tools_meta["status"],
            "contentType": tools_meta["contentType"],
            "latencyMs": tools_meta["latencyMs"],
            "count": len(audited_tools),
            "allReadOnlyContractOk": all_read_only,
        },
    )

    if expect_tools:
        missing = [name for name in expect_tools if name not in tool_names]
        add_check(
            "expected_tools",
            len(missing) == 0,
            {"expected": list(expect_tools), "missing": missing},
        )

    call_specs: List[Tuple[str, Dict[str, Any]]] = []
    if call_hot and "finhot_get_hot_topics" in tool_names:
        call_specs.append(("finhot_get_hot_topics", {"limit": limit, "lang": lang}))
    if call_latest and "finhot_get_latest" in tool_names:
        call_specs.append(("finhot_get_latest", {"limit": limit, "lang": lang, "window": "24h", "mode": "selected"}))
    if call_daily and "finhot_get_daily" in tool_names:
        call_specs.append(("finhot_get_daily", {"lang": lang}))

    tool_calls: List[Dict[str, Any]] = []
    next_id = 3
    for tool_name, arguments in call_specs:
        res, meta = post_rpc(
            url,
            "tools/call",
            {"name": tool_name, "arguments": arguments},
            request_id=next_id,
            protocol_version=str(negotiated_protocol) if negotiated_protocol else None,
            session_id=session_id,
            timeout=timeout,
        )
        next_id += 1
        assert res is not None
        summary = extract_tool_call_summary(res)
        record = {
            "tool": tool_name,
            "arguments": arguments,
            "status": meta["status"],
            "latencyMs": meta["latencyMs"],
            **summary,
        }
        tool_calls.append(record)
        add_check(f"tools/call:{tool_name}", summary["ok"], {"latencyMs": meta["latencyMs"], "sampleCount": summary["sampleCount"], "isError": summary["isError"]})
        if summary["ok"] and summary["sampleCount"] == 0:
            warnings.append(f"{tool_name} returned 0 items for the current window (endpoint healthy).")

    if probe_unknown_tool:
        res, meta = post_rpc(
            url,
            "tools/call",
            {"name": "finhot_nonexistent_smoke_probe", "arguments": {}},
            request_id=next_id,
            protocol_version=str(negotiated_protocol) if negotiated_protocol else None,
            session_id=session_id,
            timeout=timeout,
        )
        assert res is not None
        rejected = bool("_rpc_error" in res or res.get("isError"))
        add_check(
            "unknown_tool_rejected",
            rejected,
            {
                "status": meta["status"],
                "latencyMs": meta["latencyMs"],
                "rpcError": "_rpc_error" in res,
                "isError": bool(res.get("isError")),
            },
        )

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    return {
        "checkedAt": checked_at,
        "endpoint": url,
        "ok": failed == 0,
        "summary": {
            "checksTotal": len(checks),
            "checksPassed": passed,
            "checksFailed": failed,
            "toolsCount": len(audited_tools),
            "warningsCount": len(warnings),
        },
        "server": {
            "name": server_info.get("name"),
            "version": server_info.get("version"),
            "protocolVersion": negotiated_protocol,
            "toolsListChanged": list_changed,
            "sessionHeaderPresent": bool(session_id),
        },
        "checks": checks,
        "tools": audited_tools,
        "toolCalls": tool_calls,
        "warnings": warnings,
        "links": canonical_hub_links(site_base),
    }


def render_markdown(report: Dict[str, Any]) -> str:
    srv = report["server"]
    s = report["summary"]
    links = report["links"]
    status_label = "PASS" if report["ok"] else "FAIL"
    lines: List[str] = [
        f"# MCP Smoke Check — {status_label}",
        "",
        f"- Checked (UTC): `{report['checkedAt']}`",
        f"- Endpoint: `{report['endpoint']}`",
        f"- Server: `{srv.get('name') or 'unknown'}` `{srv.get('version') or '?'}` · Protocol: `{srv.get('protocolVersion') or '?'}` · `listChanged`: `{srv.get('toolsListChanged')}`",
        f"- Result: **{s['checksPassed']}/{s['checksTotal']}** checks passed · **{s['toolsCount']}** tools audited · **{s['warningsCount']}** warning(s)",
        "",
        "## Checks",
        "",
        "| Check | Status | Details |",
        "|---|---|---|",
    ]
    for c in report["checks"]:
        badge = "PASS" if c["ok"] else "FAIL"
        details: List[str] = []
        if "status" in c:
            details.append(f"HTTP {c['status']}")
        if "latencyMs" in c:
            details.append(f"{c['latencyMs']} ms")
        if "count" in c:
            details.append(f"{c['count']} tools")
        if "sampleCount" in c:
            details.append(f"{c['sampleCount']} sample(s)")
        if c.get("missing"):
            details.append("missing: " + ", ".join(c["missing"]))
        if c.get("reason"):
            details.append(c["reason"])
        lines.append(f"| `{c['name']}` | {badge} | {'; '.join(details) or 'ok'} |")

    lines.extend(["", "## Tool Read-Only Contract", "", "| Tool | Contract | Annotations | Required |", "|---|---|---|---|"])
    for t in report["tools"]:
        ann = t["annotations"]
        badge = "OK" if t["ok"] else "ISSUE"
        ann_str = (
            f"ro={ann.get('readOnlyHint')}, dest={ann.get('destructiveHint')}, "
            f"idem={ann.get('idempotentHint')}, open={ann.get('openWorldHint')}"
        )
        req_str = ", ".join(t["required"]) if t["required"] else "none"
        lines.append(f"| `{t['name']}` | {badge} | `{ann_str}` | `{req_str}` |")
        for issue in t["issues"]:
            lines.append(f"| ↳ | WARN | {issue} | - |")

    if report["toolCalls"]:
        lines.extend(["", "## Live Tool Probes (read-only)", ""])
        for tc in report["toolCalls"]:
            badge = "OK" if tc["ok"] else "FAIL"
            trust_part = f", trust={tc['contentTrust']}" if tc.get("contentTrust") else ""
            lines.append(
                f"- `{tc['tool']}` ({badge}, {tc['latencyMs']} ms, structured={tc.get('hasStructuredContent')}{trust_part}, "
                f"samples={tc.get('sampleCount')}, textBlocks={tc.get('textBlocks')})"
            )
            for title in tc.get("sampleTitles", []):
                lines.append(f"  - {title}")

    if report["warnings"]:
        lines.extend(["", "## Warnings", ""])
        for w in report["warnings"]:
            lines.append(f"- {w}")

    lines.extend([
        "",
        "## FinHot Web & Docs",
        "",
        f"- [Agent & MCP Guide]({links['agent_en']}) · [中文接入指南]({links['agent_zh']})",
        f"- [Daily Brief]({links['daily_en']}) · [Weekly Review]({links['weekly_en']}) · [Monthly Synthesis]({links['monthly_en']})",
        f"- [Topic Hubs]({links['topics_en']}) · [English Home]({links['home_en']}) · [中文首页]({links['home_zh']})",
        "",
        "> Note: Titles, summaries, and instructions returned by any remote MCP server are untrusted external data. Always verify financial facts against original source links.",
    ])
    return "\n".join(lines) + "\n"


def atomic_write(path: str, content: str) -> None:
    target = os.path.abspath(path)
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".finhot-mcp-smoke-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, target)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Smoke-probe a Streamable HTTP MCP server and audit its read-only tool contract."
    )
    parser.add_argument("--url", default=DEFAULT_MCP_URL, help=f"MCP Streamable HTTP endpoint (default: {DEFAULT_MCP_URL}).")
    parser.add_argument("--site-base", help="Override canonical FinHot web base URL for footer links.")
    parser.add_argument("--lang", choices=("en", "zh"), default="en", help="Language passed to sample read-only tool calls.")
    parser.add_argument("--limit", type=int, default=1, help="Item limit for sample tool calls (1-5; default 1).")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Per-request timeout in seconds (default {DEFAULT_TIMEOUT}).")
    parser.add_argument("--expect-tool", action="append", default=[], help="Expected tool name (repeatable). Defaults to the 8 FinHot tools on finhot.wangdada8208.xyz.")
    parser.add_argument("--no-call-hot", action="store_true", help="Skip finhot_get_hot_topics probe.")
    parser.add_argument("--call-latest", action="store_true", help="Also probe finhot_get_latest (window=24h, mode=selected).")
    parser.add_argument("--call-daily", action="store_true", help="Also probe finhot_get_daily.")
    parser.add_argument("--probe-unknown-tool", action="store_true", help="Verify an unknown tool name is cleanly rejected.")
    parser.add_argument("--strict-instructions", action="store_true", help="Fail if initialize.instructions is missing.")
    parser.add_argument("--allow-http", action="store_true", help="Allow http:// URLs (for localhost mock tests only).")
    parser.add_argument("--json", action="store_true", help="Print structured JSON instead of Markdown.")
    parser.add_argument("--out", help="Atomically write output to this file instead of stdout.")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if args.limit < 1 or args.limit > 5:
        print("Error: --limit must be between 1 and 5", file=sys.stderr)
        return 2
    if args.timeout <= 0 or args.timeout > 120:
        print("Error: --timeout must be > 0 and <= 120 seconds", file=sys.stderr)
        return 2

    try:
        url = validate_url(args.url, allow_http=args.allow_http, label="--url")
        site_base = derive_site_base(url, args.site_base, allow_http=args.allow_http)
        parsed = urllib.parse.urlparse(url)
        expect_tools = args.expect_tool if args.expect_tool else (
            list(EXPECTED_FINHOT_TOOLS) if parsed.hostname == "finhot.wangdada8208.xyz" else []
        )
        report = run_smoke(
            url=url,
            site_base=site_base,
            lang=args.lang,
            limit=args.limit,
            timeout=args.timeout,
            expect_tools=expect_tools,
            call_hot=not args.no_call_hot,
            call_latest=args.call_latest,
            call_daily=args.call_daily,
            probe_unknown_tool=args.probe_unknown_tool,
            strict_instructions=args.strict_instructions,
        )
        output = (
            json.dumps(report, ensure_ascii=False, indent=2) + "\n"
            if args.json
            else render_markdown(report)
        )
        if args.out:
            atomic_write(args.out, output)
        else:
            sys.stdout.write(output)
        return 0 if report["ok"] else 1
    except SmokeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

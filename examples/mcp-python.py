#!/usr/bin/env python3
"""Use FinHot's hosted MCP endpoint with only the Python standard library.

Demonstrates the Streamable HTTP MCP lifecycle: initialize, initialized,
tools/list, and a read-only finhot_get_hot_topics call.
"""

import json
import socket
import sys
import urllib.error
import urllib.request

MCP_URL = "https://finhot.wangdada8208.xyz/api/mcp"
PROTOCOL_VERSION = "2025-06-18"
TIMEOUT_SECONDS = 20
USER_AGENT = "finhot-mcp-python-example/1.0 (+https://github.com/wangdada8208/finhot-mcp)"


class McpError(RuntimeError):
    pass


def sse_data(body: str) -> str:
    data_lines = []
    for line in body.splitlines():
        if line.startswith("data:"):
            value = line[5:]
            if value.startswith(" "):
                value = value[1:]
            data_lines.append(value)
        elif line == "" and data_lines:
            break
    if not data_lines:
        raise McpError("malformed MCP response: SSE stream has no data frame")
    return "\n".join(data_lines)


def decode_result(body: str, content_type) -> dict:
    text = sse_data(body) if content_type and content_type.lower().startswith("text/event-stream") else body
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise McpError(f"malformed MCP response: invalid JSON ({exc.msg})") from exc
    if not isinstance(payload, dict):
        raise McpError("malformed MCP response: JSON-RPC payload is not an object")
    if "error" in payload:
        error = payload["error"]
        if isinstance(error, dict):
            raise McpError(f"JSON-RPC error {error.get('code')}: {error.get('message')}")
        raise McpError(f"JSON-RPC error: {error}")
    result = payload.get("result")
    if not isinstance(result, dict):
        raise McpError("malformed MCP response: missing JSON-RPC result object")
    return result


def rpc(method: str, params=None, request_id=None, protocol_version=None, session_id=None):
    message = {"jsonrpc": "2.0", "method": method}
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
        MCP_URL,
        data=json.dumps(message, separators=(",", ":")).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS) as resp:
            body = resp.read().decode("utf-8", "replace")
            next_session_id = resp.headers.get("Mcp-Session-Id")
            if resp.status in (202, 204) and not body:
                if request_id is not None:
                    raise McpError(f"malformed MCP response: {method} returned no result")
                return None, next_session_id
            return decode_result(body, resp.headers.get("Content-Type")), next_session_id
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace").strip().replace("\n", " ")
        suffix = f": {detail[:240]}" if detail else ""
        raise McpError(f"HTTP {exc.code} from MCP endpoint{suffix}") from exc
    except (urllib.error.URLError, TimeoutError, socket.timeout) as exc:
        raise McpError(f"MCP endpoint unreachable or timed out: {exc}") from exc


def require_tool_shape(tool) -> None:
    if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not isinstance(tool.get("annotations"), dict):
        raise McpError("malformed tools/list result: tool is missing name or annotations")


def main() -> None:
    init, session_id = rpc(
        "initialize",
        {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "finhot-mcp-python-example", "version": "1.0.0"},
        },
        1,
    )
    protocol = init.get("protocolVersion")
    if protocol != PROTOCOL_VERSION:
        raise McpError(f"unsupported negotiated MCP protocol version: {protocol!r}")
    server_info = init.get("serverInfo")
    if not isinstance(server_info, dict) or not isinstance(server_info.get("name"), str) or not isinstance(server_info.get("version"), str):
        raise McpError("malformed initialize result: missing serverInfo.name or serverInfo.version")
    print(f"Server: {server_info['name']} {server_info['version']} (protocol {protocol})")

    rpc("notifications/initialized", protocol_version=protocol, session_id=session_id)

    tools_result, _ = rpc("tools/list", {}, 2, protocol, session_id)
    tools = tools_result.get("tools")
    if not isinstance(tools, list):
        raise McpError("malformed tools/list result: missing tools array")
    print(f"\nTools ({len(tools)}):")
    for tool in tools:
        require_tool_shape(tool)
        annotations = tool["annotations"]
        print(
            f"- {tool['name']}: "
            f"readOnlyHint={annotations.get('readOnlyHint')}, "
            f"destructiveHint={annotations.get('destructiveHint')}, "
            f"idempotentHint={annotations.get('idempotentHint')}, "
            f"openWorldHint={annotations.get('openWorldHint')}"
        )

    hot, _ = rpc(
        "tools/call",
        {"name": "finhot_get_hot_topics", "arguments": {"limit": 2, "lang": "en"}},
        3,
        protocol,
        session_id,
    )
    structured = hot.get("structuredContent")
    items = structured.get("items") if isinstance(structured, dict) else None
    if not isinstance(items, list):
        raise McpError("malformed tools/call result: missing structuredContent.items")
    print(f"\nHot topics (lang=en, limit=2; {len(items)} returned):")
    for item in items:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("rank"), int)
            or not isinstance(item.get("id"), str)
            or not isinstance(item.get("storyId"), str)
            or not isinstance(item.get("title"), str)
        ):
            raise McpError("malformed hot-topic item: missing rank, id, storyId, or title")
        print(f"{item['rank']}. {item['title']}")
        print(f"   id: {item['id']}")
        print(f"   storyId: {item['storyId']}")


if __name__ == "__main__":
    try:
        main()
    except McpError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)

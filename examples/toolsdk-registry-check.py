#!/usr/bin/env python3
"""Check FinHot's ToolSDK MCP Registry distribution evidence.

Zero dependencies. The example verifies the public registry index, the published
package metadata, and the hosted MCP initialize handshake. It writes no state.
"""

import hashlib
import json
import socket
import sys
import urllib.error
import urllib.request

INDEX_URL = "https://toolsdk-ai.github.io/toolsdk-mcp-registry/indexes/packages-list.json"
PACKAGE_BASE_URL = "https://toolsdk-ai.github.io/toolsdk-mcp-registry/packages/"
KEY = "@toolsdk-remote/finhot"
CATEGORY = "finance-fintech"
PACKAGE_PATH = "finance-fintech/finhot.json"
REPOSITORY_URL = "https://github.com/wangdada8208/finhot-mcp"
ENDPOINT = "https://finhot.wangdada8208.xyz/api/mcp"
PROTOCOL_VERSION = "2025-06-18"
TIMEOUT_SECONDS = 20
USER_AGENT = "finhot-toolsdk-registry-check/1.0 (+https://github.com/wangdada8208/finhot-mcp)"


class CheckError(RuntimeError):
    pass


def fetch(url, payload=None):
    headers = {"User-Agent": USER_AGENT}
    data = None
    if payload is not None:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json, text/event-stream"
    request = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            return response.read(), response.headers.get("Content-Type", "")
    except urllib.error.HTTPError as exc:
        raise CheckError(f"{url} returned HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
        raise CheckError(f"{url} could not be fetched: {exc}") from exc


def parse_json(body, label):
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CheckError(f"{label} is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise CheckError(f"{label} is not a JSON object")
    return value


def first_sse_or_json(body, content_type):
    text = body.decode("utf-8", "replace")
    is_sse = content_type.lower().startswith("text/event-stream") or text.lstrip().startswith(("event:", "data:"))
    if is_sse:
        data_lines = []
        for line in text.splitlines():
            if line.startswith("data:"):
                value = line[5:]
                if value.startswith(" "):
                    value = value[1:]
                data_lines.append(value)
            elif line == "" and data_lines:
                break
        if not data_lines:
            raise CheckError("MCP initialize response was SSE but had no data frame")
        text = "\n".join(data_lines)
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CheckError(f"MCP initialize response is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise CheckError("MCP initialize response is not a JSON object")
    if "error" in payload:
        raise CheckError(f"MCP initialize returned a JSON-RPC error: {payload['error']}")
    result = payload.get("result")
    if not isinstance(result, dict):
        raise CheckError("MCP initialize response has no JSON-RPC result object")
    return result


def require(condition, message):
    if not condition:
        raise CheckError(message)


def main():
    index_body, _ = fetch(INDEX_URL)
    index = parse_json(index_body, "ToolSDK package index")
    entry = index.get(KEY)
    require(isinstance(entry, dict), f"ToolSDK index does not contain {KEY}")
    require(entry.get("category") == CATEGORY, f"ToolSDK category mismatch: {entry.get('category')!r}")
    require(entry.get("path") == PACKAGE_PATH, f"ToolSDK package path mismatch: {entry.get('path')!r}")

    package_body, _ = fetch(PACKAGE_BASE_URL + PACKAGE_PATH)
    package = parse_json(package_body, "ToolSDK finhot package")
    require(package.get("type") == "mcp-server", f"ToolSDK package type mismatch: {package.get('type')!r}")
    require(package.get("packageName") == KEY, f"ToolSDK packageName mismatch: {package.get('packageName')!r}")
    require(package.get("url") == REPOSITORY_URL, f"ToolSDK repository URL mismatch: {package.get('url')!r}")
    require(package.get("env") == {}, f"ToolSDK env is not empty: {package.get('env')!r}")
    remotes = package.get("remotes")
    require(isinstance(remotes, list), "ToolSDK package remotes is not a list")
    require(
        any(isinstance(remote, dict) and remote.get("type") == "streamable-http" and remote.get("url") == ENDPOINT for remote in remotes),
        f"ToolSDK package has no streamable-http remote exactly {ENDPOINT}",
    )

    initialize = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "toolsdk-registry-check", "version": "1.0"},
        },
    }
    initialize_body, content_type = fetch(ENDPOINT, initialize)
    result = first_sse_or_json(initialize_body, content_type)
    server_info = result.get("serverInfo")
    require(isinstance(server_info, dict), "MCP initialize result has no serverInfo object")
    require(server_info.get("name") == "finhot", f"MCP server name mismatch: {server_info.get('name')!r}")
    require(result.get("protocolVersion") == PROTOCOL_VERSION, f"MCP protocol mismatch: {result.get('protocolVersion')!r}")

    evidence = {
        "ok": True,
        "indexEntryCount": len(index),
        "key": KEY,
        "category": CATEGORY,
        "path": PACKAGE_PATH,
        "endpoint": ENDPOINT,
        "serverInfo": server_info,
        "protocolVersion": result.get("protocolVersion"),
        "indexSha256": hashlib.sha256(index_body).hexdigest(),
        "packageSha256": hashlib.sha256(package_body).hexdigest(),
    }
    print(json.dumps(evidence, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except CheckError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)

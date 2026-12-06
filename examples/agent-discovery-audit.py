#!/usr/bin/env python3
"""Audit FinHot's public agent-discovery surface.

Zero dependencies. This example checks the machine-readable documents and API
behaviors an agent needs before integration: discovery files, bilingual feeds,
compact hot topics, CORS, conservative response headers, and the live MCP
handshake. It is a client-side audit; it does not modify the service.
"""

import argparse
import hashlib
import json
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

BASE = "https://finhot.wangdada8208.xyz"
UA = "finhot-mcp-agent-discovery-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"


def fetch(base, path, method="GET", payload=None, accept=None):
    headers = {"User-Agent": UA}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if accept:
        headers["Accept"] = accept
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read(), ""
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read(), ""
    except Exception as exc:
        return None, {}, b"", str(exc)


def parse_json(body):
    try:
        return json.loads(body.decode("utf-8")), ""
    except Exception as exc:
        return None, str(exc)


def record(checks, name, ok, evidence):
    checks.append({"name": name, "ok": bool(ok), "evidence": evidence})


def check_document(checks, base, path, needle=None):
    status, headers, body, error = fetch(base, path)
    text = body.decode("utf-8", "replace")
    ok = status == 200 and (needle is None or needle in text)
    evidence = {"status": status, "bytes": len(body), "contentType": headers.get("content-type", "")}
    if needle is not None:
        evidence["needlePresent"] = needle in text
    if error:
        evidence["error"] = error
    record(checks, f"document {path}", ok, evidence)
    return status, headers, body


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default=BASE, help="FinHot base URL")
    parser.add_argument("--json", action="store_true", help="print the full audit as JSON")
    args = parser.parse_args()
    base = args.base.rstrip("/")
    checks = []

    status, headers, body, error = fetch(base, "/api/health")
    data, json_error = parse_json(body)
    record(checks, "health endpoint", status == 200 and isinstance(data, dict) and data.get("ok") is True and data.get("db") == "ok", {
        "status": status,
        "ok": data.get("ok") if isinstance(data, dict) else None,
        "db": data.get("db") if isinstance(data, dict) else None,
        "error": error or json_error,
    })

    status, headers, body, error = fetch(base, "/openapi-v1.json")
    data, json_error = parse_json(body)
    paths = data.get("paths", {}) if isinstance(data, dict) else {}
    record(checks, "OpenAPI 3.1 document", status == 200 and str(data.get("openapi", "")).startswith("3.1") and len(paths) >= 20, {
        "status": status,
        "openapi": data.get("openapi") if isinstance(data, dict) else None,
        "pathCount": len(paths),
        "cors": headers.get("access-control-allow-origin", ""),
        "error": error or json_error,
    })

    status, headers, body, error = fetch(base, "/.well-known/api-catalog")
    data, json_error = parse_json(body)
    linkset = data.get("linkset", []) if isinstance(data, dict) else []
    links = []
    for entry in linkset:
        for rel_values in entry.values():
            if isinstance(rel_values, list):
                links.extend(item.get("href", "") for item in rel_values if isinstance(item, dict))
    record(checks, "RFC 9727 API catalog", status == 200 and len(set(links)) >= 10, {
        "status": status,
        "contexts": len(linkset),
        "uniqueLinks": len(set(links)),
        "contentType": headers.get("content-type", ""),
        "error": error or json_error,
    })

    status_a, headers_a, body_a, error_a = fetch(base, "/.well-known/apis.json")
    status_b, headers_b, body_b, error_b = fetch(base, "/apis.json")
    same_body = hashlib.sha256(body_a).hexdigest() == hashlib.sha256(body_b).hexdigest()
    data, json_error = parse_json(body_a)
    apis = data.get("apis", []) if isinstance(data, dict) else []
    record(checks, "APIs.json inventory aliases", status_a == 200 and status_b == 200 and same_body and len(apis) >= 1, {
        "wellKnownStatus": status_a,
        "aliasStatus": status_b,
        "sameBody": same_body,
        "apiCount": len(apis),
        "error": error_a or error_b or json_error,
    })

    for path in ("/llms.txt", "/en/llms.txt", "/llms-full.txt", "/en/llms-full.txt"):
        check_document(checks, base, path, "https://finhot.wangdada8208.xyz/api/mcp")
    for path in ("/feed.xml", "/en/feed.xml"):
        status, headers, body = check_document(checks, base, path, "<rss")
        try:
            root = ET.fromstring(body)
            checks[-1]["evidence"]["rssRoot"] = root.tag == "rss"
            checks[-1]["ok"] = checks[-1]["ok"] and root.tag == "rss"
        except Exception as exc:
            checks[-1]["ok"] = False
            checks[-1]["evidence"]["xmlError"] = str(exc)

    status, headers, body, error = fetch(base, "/api/v1/hot-topics?lang=en&limit=2&fields=minimal")
    data, json_error = parse_json(body)
    items = data.get("items", []) if isinstance(data, dict) else []
    first = items[0] if items else {}
    first_links = first.get("links") or {}
    security_headers = {
        "x-content-type-options": headers.get("x-content-type-options", ""),
        "referrer-policy": headers.get("referrer-policy", ""),
        "cross-origin-resource-policy": headers.get("cross-origin-resource-policy", ""),
    }
    record(checks, "compact hot-topics API", status == 200 and len(items) == 2 and bool(first.get("storyId")) and bool(first_links.get("storyApi")), {
        "status": status,
        "count": len(items),
        "storyIdPresent": bool(first.get("storyId")),
        "storyApiPresent": bool(first_links.get("storyApi")),
        "cors": headers.get("access-control-allow-origin", ""),
        "securityHeaders": security_headers,
        "error": error or json_error,
    })

    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "agent-discovery-audit", "version": "1.0"},
        },
    }
    status, headers, body, error = fetch(base, "/api/mcp", method="POST", payload=payload, accept="application/json, text/event-stream")
    text = body.decode("utf-8", "replace")
    server_name = '"name":"finhot"' in text.replace(" ", "") or '"name": "finhot"' in text
    protocol = "2025-06-18" in text
    record(checks, "live MCP initialize handshake", status == 200 and server_name and protocol, {
        "status": status,
        "serverFinHot": server_name,
        "protocol2025-06-18": protocol,
        "contentType": headers.get("content-type", ""),
        "error": error,
    })

    passed = sum(1 for check in checks if check["ok"])
    result = {"base": base, "passed": passed, "total": len(checks), "ok": passed == len(checks), "checks": checks}
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"FinHot agent discovery audit: {passed}/{len(checks)} checks passed")
        for check in checks:
            mark = "PASS" if check["ok"] else "FAIL"
            evidence = json.dumps(check["evidence"], ensure_ascii=False, separators=(",", ":"))
            print(f"{mark} {check['name']} {evidence}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

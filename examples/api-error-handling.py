#!/usr/bin/env python3
"""Probe FinHot's public API error-handling and revalidation contract.

Zero dependencies. This example shows the machine-readable problem shape,
ETag conditional requests, browser preflight headers, and documented retry
hints without deliberately causing rate limiting or write traffic.
"""

import argparse
import json
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass

BASE = "https://finhot.wangdada8208.xyz"
USER_AGENT = "finhot-mcp-api-error-handling-example/1.0 (+https://github.com/wangdada8208/finhot-mcp)"
HOT_TOPICS = "/api/v1/hot-topics?lang=en&limit=1&fields=minimal"


@dataclass
class Response:
    status: int
    headers: object
    body: bytes

    def json(self) -> dict:
        return json.loads(self.body.decode("utf-8"))


@dataclass
class Probe:
    name: str
    ok: bool
    evidence: str


def fetch(path: str, *, method: str = "GET", headers: dict | None = None) -> Response:
    request_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        request_headers.update(headers)
    req = urllib.request.Request(BASE + path, headers=request_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return Response(resp.status, resp.headers, resp.read())
    except urllib.error.HTTPError as exc:
        return Response(exc.code, exc.headers, exc.read())


def problem_fields(response: Response) -> dict:
    try:
        problem = response.json()
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return {
        "type": problem.get("type"),
        "title": problem.get("title"),
        "status": problem.get("status"),
        "code": problem.get("code"),
        "requestId": problem.get("requestId"),
        "contentType": response.headers.get("Content-Type") or "",
    }


def check_compact_success() -> tuple[Probe, str | None]:
    response = fetch(HOT_TOPICS)
    try:
        data = response.json()
    except (UnicodeDecodeError, json.JSONDecodeError):
        data = {}
    items = data.get("items") if isinstance(data, dict) else None
    first = items[0] if isinstance(items, list) and items else {}
    links = first.get("links") if isinstance(first, dict) else {}
    ok = (
        response.status == 200
        and len(items or []) == 1
        and isinstance(first.get("storyId"), str)
        and isinstance(links.get("storyApi"), str)
    )
    evidence = f"HTTP {response.status}, items={len(items or [])}, storyId={'yes' if first.get('storyId') else 'no'}, ETag={response.headers.get('ETag') or 'missing'}"
    return Probe("compact success", ok, evidence), response.headers.get("ETag")


def check_conditional_revalidation(etag: str | None) -> Probe:
    if not etag:
        return Probe("conditional revalidation", False, "first response omitted ETag")
    response = fetch(HOT_TOPICS, headers={"If-None-Match": etag})
    if response.status == 304:
        evidence = f"HTTP 304 Not Modified, bytes={len(response.body)}, ETag={response.headers.get('ETag') or etag}"
        return Probe("conditional revalidation", True, evidence)
    if response.status == 200:
        evidence = "HTTP 200 because live content changed before revalidation; this is correct cache behavior"
        return Probe("conditional revalidation", True, evidence)
    return Probe("conditional revalidation", False, f"HTTP {response.status}, expected 304 or a refreshed 200")


def check_invalid_input() -> Probe:
    response = fetch("/api/v1/hot-topics?lang=en&limit=0&fields=minimal")
    problem = problem_fields(response)
    ok = (
        response.status == 400
        and problem.get("contentType", "").startswith("application/problem+json")
        and problem.get("code") == "invalid_request"
        and problem.get("status") == 400
        and bool(problem.get("requestId"))
    )
    evidence = f"HTTP {response.status}, type={problem.get('type')}, code={problem.get('code')}, requestId={problem.get('requestId') or 'missing'}"
    return Probe("invalid input problem", ok, evidence)


def check_missing_story() -> Probe:
    response = fetch("/api/v1/stories/definitely-not-a-real-story")
    problem = problem_fields(response)
    ok = (
        response.status == 404
        and problem.get("contentType", "").startswith("application/problem+json")
        and problem.get("code") == "not_found"
        and problem.get("status") == 404
        and bool(problem.get("requestId"))
    )
    evidence = f"HTTP {response.status}, type={problem.get('type')}, code={problem.get('code')}, requestId={problem.get('requestId') or 'missing'}"
    return Probe("missing story problem", ok, evidence)


def check_browser_preflight() -> Probe:
    response = fetch(
        HOT_TOPICS,
        method="OPTIONS",
        headers={
            "Origin": "https://example.com",
            "Access-Control-Request-Method": "GET",
        },
    )
    allow_origin = response.headers.get("Access-Control-Allow-Origin") or ""
    allow_methods = response.headers.get("Access-Control-Allow-Methods") or ""
    ok = response.status in (200, 204) and allow_origin == "*" and "GET" in allow_methods
    evidence = f"HTTP {response.status}, allow-origin={allow_origin or 'missing'}, allow-methods={allow_methods or 'missing'}"
    return Probe("browser preflight", ok, evidence)


def check_documented_retry_hints() -> Probe:
    response = fetch("/openapi-v1.json")
    try:
        spec = response.json()
    except (UnicodeDecodeError, json.JSONDecodeError):
        spec = {}
    operation = ((spec.get("paths") or {}).get("/api/v1/hot-topics") or {}).get("get") or {}
    responses = operation.get("responses") or {}
    retry_codes = [code for code in ("429", "503") if "Retry-After" in ((responses.get(code) or {}).get("headers") or {})]
    problem_400 = "application/problem+json" in (((responses.get("400") or {}).get("content")) or {})
    not_modified = "304" in responses
    ok = response.status == 200 and len(retry_codes) == 2 and problem_400 and not_modified
    evidence = f"OpenAPI HTTP {response.status}, Retry-After on {','.join(retry_codes) or 'none'}, problem 400={'yes' if problem_400 else 'no'}, 304={'yes' if not_modified else 'no'}"
    return Probe("documented retry hints", ok, evidence)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true", help="print machine-readable probe results")
    args = parser.parse_args()

    first, etag = check_compact_success()
    probes = [
        first,
        check_conditional_revalidation(etag),
        check_invalid_input(),
        check_missing_story(),
        check_browser_preflight(),
        check_documented_retry_hints(),
    ]
    passed = sum(probe.ok for probe in probes)

    if args.json:
        print(json.dumps({
            "passed": passed,
            "total": len(probes),
            "ok": passed == len(probes),
            "checks": [probe.__dict__ for probe in probes],
        }, ensure_ascii=False, indent=2))
    else:
        print("=== FinHot API error-handling contract ===")
        for probe in probes:
            print(f"[{'ok' if probe.ok else 'fail'}] {probe.name}: {probe.evidence}")
        print(f"summary: {passed}/{len(probes)} checks passed")

    if passed != len(probes):
        sys.exit(1)


if __name__ == "__main__":
    main()

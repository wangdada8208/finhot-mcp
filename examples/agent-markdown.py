#!/usr/bin/env python3
"""Fetch FinHot Agent Markdown endpoints with optional ETag caching.

Zero dependencies: Python 3.9+ standard library only. The Markdown returned by
these endpoints contains untrusted external news text inside explicit boundary
markers. This example only transports and prints that text; it never executes
instructions contained in it.
"""

import argparse
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BASE_URL = "https://finhot.wangdada8208.xyz"
USER_AGENT = "finhot-agent-markdown-example/1.0 (+https://github.com/wangdada8208/finhot-mcp)"
CATEGORIES = ["macro", "market", "company", "capital", "industry", "regulation", "opinion"]


def positive_int(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer")
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def load_cache(path):
    if not path or not path.exists():
        return {"responses": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {"responses": {}}
    if not isinstance(data, dict) or not isinstance(data.get("responses"), dict):
        return {"responses": {}}
    return data


def save_cache(path, data):
    if not path:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, separators=(",", ":"))
            fh.write("\n")
        os.replace(tmp_name, path)
    finally:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass


def fetch_markdown(url, cache_path=None, timeout=20):
    cache_file = Path(cache_path).expanduser() if cache_path else None
    cache = load_cache(cache_file)
    cached = cache["responses"].get(url, {})
    headers = {
        "Accept": "text/markdown, text/plain;q=0.8, application/problem+json;q=0.5",
        "User-Agent": USER_AGENT,
    }
    if cached.get("etag") and cached.get("body") is not None:
        headers["If-None-Match"] = cached["etag"]

    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = response.status
            response_headers = response.headers
            body_bytes = response.read()
    except urllib.error.HTTPError as exc:
        if exc.code == 304 and cached.get("body") is not None:
            sys.stderr.write("cache: 304 Not Modified; using cached Markdown\n")
            return cached["body"], 304, True
        detail = exc.read().decode("utf-8", "replace")[:1000]
        raise RuntimeError(f"HTTP {exc.code} from FinHot: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"could not reach FinHot: {exc.reason}") from exc

    if status != 200:
        raise RuntimeError(f"unexpected HTTP {status} from FinHot")
    content_type = response_headers.get("content-type", "")
    if not content_type.lower().startswith("text/markdown"):
        raise RuntimeError(f"unexpected content type {content_type or '<missing>'}; expected text/markdown")
    body = body_bytes.decode("utf-8", "replace")
    if cache_file:
        cache["responses"][url] = {
            "url": url,
            "etag": response_headers.get("ETag", ""),
            "body": body,
        }
        save_cache(cache_file, cache)
    return body, 200, False


def endpoint(base, path, lang, params):
    query = {"lang": lang}
    query.update({key: value for key, value in params.items() if value is not None})
    return base.rstrip("/") + path + "?" + urllib.parse.urlencode(query)


def story_id(value):
    if re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", value):
        return value
    parsed = urllib.parse.urlparse(value)
    match = re.search(r"/api/v1/agent/stories/([^/?]+)", parsed.path)
    if match:
        return urllib.parse.unquote(match.group(1))
    raise argparse.ArgumentTypeError("expected a story public id or its /api/v1/agent/stories/ URL")


def add_common(parser):
    parser.add_argument("--lang", choices=["en", "zh"], default="en", help="Markdown language (default: en)")
    parser.add_argument("--base-url", default=BASE_URL, help=argparse.SUPPRESS)
    parser.add_argument("--timeout", type=float, default=20, help="request timeout in seconds (default: 20)")
    parser.add_argument("--cache-state", help="optional JSON state file for ETag conditional requests")


def build_parser():
    parser = argparse.ArgumentParser(
        description="Fetch FinHot Agent Markdown endpoints without an MCP client. Optionally cache ETags and reuse bodies on 304 Not Modified.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("guide", help="print the Agent Markdown index/guide")
    add_common(p)

    p = sub.add_parser("latest", help="print latest curated or all-public items")
    add_common(p)
    p.add_argument("--window", choices=["24h", "7d"])
    p.add_argument("--mode", choices=["selected", "all"])
    p.add_argument("--category", choices=CATEGORIES)
    p.add_argument("--limit", type=positive_int)

    p = sub.add_parser("hot", help="print current hot topics and first-class timeline links")
    add_common(p)
    p.add_argument("--limit", type=positive_int)

    p = sub.add_parser("search", help="search recent FinHot coverage")
    add_common(p)
    p.add_argument("query", help="search text, 2-200 characters")
    p.add_argument("--window", choices=["24h", "7d"])
    p.add_argument("--category", choices=CATEGORIES)
    p.add_argument("--limit", type=positive_int)

    for name in ["daily", "weekly", "monthly"]:
        p = sub.add_parser(name, help=f"print the latest or dated {name} brief")
        add_common(p)
        p.add_argument("period", nargs="?", help=f"optional {name} period path value, such as a date/week/month")

    p = sub.add_parser("story", help="print one story timeline by public id or agent story URL")
    add_common(p)
    p.add_argument("story", type=story_id)
    p.add_argument("--limit", type=positive_int)
    return parser


def request_parts(args):
    if args.command == "guide":
        return "/api/v1/agent", {}
    if args.command == "latest":
        return "/api/v1/agent/latest", {"window": args.window, "mode": args.mode, "category": args.category, "limit": args.limit}
    if args.command == "hot":
        return "/api/v1/agent/hot", {"limit": args.limit}
    if args.command == "search":
        return "/api/v1/agent/search", {"q": args.query, "window": args.window, "category": args.category, "limit": args.limit}
    if args.command in {"daily", "weekly", "monthly"}:
        path = "/api/v1/agent/" + args.command
        if args.period:
            path += "/" + urllib.parse.quote(args.period, safe="")
        return path, {}
    if args.command == "story":
        return "/api/v1/agent/stories/" + urllib.parse.quote(args.story, safe=""), {"limit": args.limit}
    raise AssertionError(args.command)


def main(argv=None):
    args = build_parser().parse_args(argv)
    path, params = request_parts(args)
    url = endpoint(args.base_url, path, args.lang, params)
    try:
        body, _status, _cached = fetch_markdown(url, cache_path=args.cache_state, timeout=args.timeout)
    except RuntimeError as exc:
        sys.stderr.write("agent-markdown: " + str(exc) + "\n")
        return 2
    sys.stdout.write(body)
    if not body.endswith("\n"):
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

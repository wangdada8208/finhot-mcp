#!/usr/bin/env python3
"""Search FinHot REST API v1 items once.

Zero dependencies. This example demonstrates the q, mode, region, window,
category, limit, and cursor query parameters. It fetches one page only.
Use watchlist-alerts.py for bounded polling and new-item alerts.
"""

import argparse
import json
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://finhot.wangdada8208.xyz"
USER_AGENT = "finhot-mcp-search-items-example/1.0 (+https://github.com/wangdada8208/finhot-mcp)"
CATEGORIES = ("macro", "market", "company", "capital", "industry", "regulation", "opinion")


def limit_value(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer")
    if not 1 <= number <= 100:
        raise argparse.ArgumentTypeError("must be between 1 and 100")
    return number


def fetch_search(args):
    params = {
        "q": args.query,
        "mode": args.mode,
        "region": args.region,
        "window": args.window,
        "limit": args.limit,
        "lang": args.lang,
    }
    if args.category:
        params["category"] = args.category
    if args.cursor:
        params["cursor"] = args.cursor
    url = BASE + "/api/v1/items?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            try:
                return json.loads(resp.read().decode("utf-8"))
            except json.JSONDecodeError as exc:
                raise SystemExit("malformed FinHot items response: invalid JSON") from exc
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            problem = json.loads(body)
        except json.JSONDecodeError:
            problem = {}
        detail = problem.get("detail") or problem.get("title") or body[:200] or exc.reason
        code = problem.get("code") or "http_error"
        request_id = problem.get("requestId")
        suffix = f" (request {request_id})" if request_id else ""
        raise SystemExit(f"HTTP {exc.code} {code}: {detail}{suffix}") from exc
    except (urllib.error.URLError, TimeoutError, socket.timeout) as exc:
        raise SystemExit(f"FinHot API unreachable or timed out: {exc}") from exc


def print_item(index, item):
    source = (item.get("source") or {}).get("name") or "unknown source"
    links = item.get("links") or {}
    print(f"{index}. [{item.get('category') or '-'}] {item.get('title') or '(untitled)'}")
    print(f"   id: {item.get('id')}")
    print(f"   source: {source}")
    print(f"   publishedAt: {item.get('publishedAt') or '-'}")
    print(f"   discoveredAt: {item.get('discoveredAt') or '-'}")
    print(f"   finhot: {links.get('aihot') or '-'}")
    print(f"   original: {links.get('original') or '-'}")


def main():
    parser = argparse.ArgumentParser(description="Search FinHot items once through REST API v1.")
    parser.add_argument("query", help="search text, 2 to 200 characters after trimming")
    parser.add_argument("--mode", choices=("selected", "all"), default="selected")
    parser.add_argument(
        "--region",
        choices=("all", "global", "china", "cn"),
        default="all",
        help="editorial market scope; cn is an alias for china",
    )
    parser.add_argument("--window", choices=("24h", "7d"), default="7d")
    parser.add_argument("--category", choices=CATEGORIES)
    parser.add_argument("--limit", type=limit_value, default=5, metavar="1-100")
    parser.add_argument("--lang", choices=("en", "zh"), default="en")
    parser.add_argument("--cursor", help="opaque nextCursor from a previous response for the same query")
    args = parser.parse_args()

    args.query = args.query.strip()
    if not 2 <= len(args.query) <= 200:
        parser.error("query must contain 2 to 200 characters after trimming")

    data = fetch_search(args)
    items = data.get("items")
    page = data.get("page") if isinstance(data.get("page"), dict) else {}
    if (
        data.get("schemaVersion") != 1
        or not isinstance(items, list)
        or any(not isinstance(item, dict) or not isinstance(item.get("id"), str) for item in items)
    ):
        raise SystemExit("unexpected FinHot items response shape")

    normalized = data.get("query") or {}
    print(
        f"FinHot search: q={args.query!r} mode={args.mode} region={args.region} "
        f"window={args.window} lang={args.lang}"
    )
    print(
        "Normalized by API: "
        f"q={normalized.get('q')!r} mode={normalized.get('mode')} region={normalized.get('region')} "
        f"window={normalized.get('window')} by={normalized.get('by')}"
    )
    print(f"Results: {len(items)}; hasMore={page.get('hasMore')}")
    if page.get("nextCursor"):
        print(f"nextCursor: {page['nextCursor']}")
        print(
            "cursor note: pass nextCursor unchanged as cursor for the next page; "
            "do not parse or persist it across days"
        )
    for index, item in enumerate(items, 1):
        print_item(index, item)


if __name__ == "__main__":
    sys.exit(main())

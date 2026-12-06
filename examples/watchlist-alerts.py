#!/usr/bin/env python3
"""Poll a FinHot watchlist query and emit alerts for newly seen items.

Zero dependencies. The first run for a query seeds current matches without
printing them as alerts unless --emit-existing is passed. Later runs print only
item ids that are not already in the state file.
"""

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = "https://finhot.wangdada8208.xyz"
USER_AGENT = "finhot-mcp-watchlist-alerts-example/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

# Polling follows the API's newest-first timeline until it reaches a known id.
# The page cap keeps a broad or misconfigured query from turning cron into a crawler.
MAX_PAGES_PER_RUN = 10
# The API window never exceeds 7 days. Keeping sightings for 14 days prevents
# duplicates across window overlap, while the count cap avoids pathological growth.
SEEN_RETENTION_DAYS = 14
MAX_SEEN_ITEMS = 5000


class ApiError(Exception):
    def __init__(self, status: int, problem: dict):
        self.status = status
        self.problem = problem
        detail = problem.get("detail") or problem.get("title") or "api error"
        code = problem.get("code") or "unknown_error"
        request_id = problem.get("requestId")
        message = f"HTTP {status} {code}: {detail}"
        if request_id:
            message += f" (request {request_id})"
        super().__init__(message)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def retry_delay(headers, attempt: int) -> float:
    retry_after = headers.get("Retry-After")
    if retry_after:
        try:
            return min(float(retry_after), 30.0)
        except ValueError:
            pass
    return min(2.0 * (attempt + 1), 6.0)


def read_problem(exc: urllib.error.HTTPError) -> dict:
    body = exc.read().decode("utf-8", "replace")
    try:
        problem = json.loads(body)
    except json.JSONDecodeError:
        problem = {"title": body[:200] or str(exc.reason)}
    return problem if isinstance(problem, dict) else {"title": str(problem)[:200]}


def fetch_page(params: dict, etag: str | None = None) -> tuple[int, str | None, dict | None]:
    url = BASE + "/api/v1/items?" + urllib.parse.urlencode(params)
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if etag:
        headers["If-None-Match"] = etag
    req = urllib.request.Request(url, headers=headers)
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, resp.headers.get("ETag"), json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                exc.read()
                return 304, exc.headers.get("ETag") or etag, None
            problem = read_problem(exc)
            if exc.code in (429, 503) and attempt < 2:
                time.sleep(retry_delay(exc.headers, attempt))
                continue
            raise ApiError(exc.code, problem) from exc
    raise RuntimeError("unreachable")


def query_params(args: argparse.Namespace) -> dict:
    params = {
        "q": args.q,
        "window": args.window,
        "mode": args.mode,
        "lang": args.lang,
        "limit": args.limit,
        "by": "timeline",
    }
    if args.category:
        params["category"] = args.category
    return params


def query_fingerprint(args: argparse.Namespace) -> str:
    canonical = json.dumps(query_params(args), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_state(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"cannot read state file {path}: {exc}") from exc
    seen = state.get("seen") if isinstance(state, dict) else None
    if (
        not isinstance(state, dict)
        or state.get("schemaVersion") != 1
        or not isinstance(state.get("queryFingerprint"), str)
        or not isinstance(seen, dict)
        or not all(isinstance(item_id, str) and isinstance(seen_at, str) for item_id, seen_at in seen.items())
        or (state.get("etag") is not None and not isinstance(state.get("etag"), str))
    ):
        raise SystemExit(f"unsupported or corrupt state file: {path}")
    return state


def prune_seen(seen: dict) -> dict:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=SEEN_RETENTION_DAYS)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    pruned = {item_id: seen_at for item_id, seen_at in seen.items() if seen_at >= cutoff}
    if len(pruned) <= MAX_SEEN_ITEMS:
        return pruned
    newest_first = sorted(pruned.items(), key=lambda pair: pair[1], reverse=True)
    return dict(newest_first[:MAX_SEEN_ITEMS])


def save_state(path: Path, state: dict) -> None:
    state["updatedAt"] = utc_now()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    os.replace(tmp, path)


def collect_new_items(args: argparse.Namespace, seen_ids: set, etag: str | None) -> tuple[list, str | None, int, bool, bool]:
    collected = []
    collected_ids = set()
    cursor = None
    first_page_etag = None
    pages = 0
    truncated = False

    while pages < MAX_PAGES_PER_RUN:
        params = query_params(args)
        if cursor:
            params["cursor"] = cursor
        status, response_etag, data = fetch_page(params, etag if pages == 0 else None)
        if status == 304:
            return [], etag, 0, False, True
        if data.get("schemaVersion") != 1:
            raise RuntimeError("unexpected items schemaVersion")
        if pages == 0:
            first_page_etag = response_etag

        reached_known_item = False
        for item in data.get("items", []):
            item_id = item.get("id")
            if not item_id:
                continue
            if item_id in seen_ids:
                reached_known_item = True
                break
            if item_id not in collected_ids:
                collected.append(item)
                collected_ids.add(item_id)

        pages += 1
        if reached_known_item:
            break
        page = data.get("page") or {}
        if not page.get("hasMore"):
            break
        cursor = page.get("nextCursor")
        if not cursor:
            raise RuntimeError("items response said hasMore=true but omitted nextCursor")
        if pages >= MAX_PAGES_PER_RUN:
            truncated = True

    return collected, first_page_etag, pages, truncated, False


def alert_object(item: dict) -> dict:
    source = item.get("source") or {}
    links = item.get("links") or {}
    return {
        "id": item.get("id"),
        "title": item.get("title"),
        "sourceName": source.get("name"),
        "category": item.get("category"),
        "publishedAt": item.get("publishedAt"),
        "discoveredAt": item.get("discoveredAt"),
        "finhotLink": links.get("aihot"),
        "originalLink": links.get("original"),
    }


def append_jsonl(path: Path, alerts: list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as out:
        for alert in alerts:
            out.write(json.dumps(alert, ensure_ascii=False, separators=(",", ":")) + "\n")
            out.flush()


def print_alert(alert: dict) -> None:
    print(f"NEW {alert['id']} | {alert.get('category') or '-'} | {alert.get('sourceName') or '-'}")
    print(f"  title: {alert.get('title') or '(untitled)'}")
    print(f"  publishedAt: {alert.get('publishedAt') or '-'}")
    print(f"  discoveredAt: {alert.get('discoveredAt') or '-'}")
    print(f"  finhot: {alert.get('finhotLink') or '-'}")
    if alert.get("originalLink"):
        print(f"  original: {alert['originalLink']}")


def emit_alerts(items: list, jsonl_path: Path | None) -> None:
    alerts = [alert_object(item) for item in items]
    if jsonl_path:
        append_jsonl(jsonl_path, alerts)
    for alert in alerts:
        print_alert(alert)


def main() -> int:
    parser = argparse.ArgumentParser(description="Poll a FinHot watchlist query and alert only on newly seen items.")
    parser.add_argument("--q", required=True, help="watchlist query, 2 to 200 characters after trimming")
    parser.add_argument("--window", choices=("24h", "7d"), default="24h")
    parser.add_argument("--mode", choices=("selected", "all"), default="selected")
    parser.add_argument("--category", help="optional category such as macro, market, company, capital, industry, regulation, or opinion")
    parser.add_argument("--lang", choices=("en", "zh"), default="en")
    parser.add_argument("--limit", type=int, default=50, help="API page size, 1 to 100")
    parser.add_argument("--state", required=True, type=Path, help="JSON state file for ETag and seen item ids")
    parser.add_argument("--emit-existing", action="store_true", help="print current matches when seeding a new or changed query")
    parser.add_argument("--jsonl", type=Path, help="append each alert as one JSON object per line")
    args = parser.parse_args()

    args.q = args.q.strip()
    if not 2 <= len(args.q) <= 200:
        parser.error("--q must contain 2 to 200 characters after trimming")
    if not 1 <= args.limit <= 100:
        parser.error("--limit must be between 1 and 100")
    if args.category is not None:
        args.category = args.category.strip() or None

    fingerprint = query_fingerprint(args)
    state = load_state(args.state)
    seeding = state is None or state.get("queryFingerprint") != fingerprint
    if seeding:
        if state is not None:
            print("query options changed; reseeding state", file=sys.stderr)
        state = {
            "schemaVersion": 1,
            "queryFingerprint": fingerprint,
            "etag": None,
            "seen": {},
            "createdAt": utc_now(),
        }

    try:
        new_items, etag, pages, truncated, not_modified = collect_new_items(args, set(state["seen"]), state.get("etag"))
    except ApiError as exc:
        print(f"FinHot API error: {exc}", file=sys.stderr)
        return 1
    except (urllib.error.URLError, TimeoutError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"FinHot request failed: {exc}", file=sys.stderr)
        return 1

    if not_modified:
        print("no changes: 304 Not Modified")
        return 0

    now = utc_now()
    for item in new_items:
        state["seen"][item["id"]] = now
    state["queryFingerprint"] = fingerprint
    state["etag"] = etag
    state["seen"] = prune_seen(state["seen"])

    if seeding and not args.emit_existing:
        print(f"seeded {len(new_items)} existing item(s) across {pages} page(s); no alerts emitted")
    elif new_items:
        emit_alerts(new_items, args.jsonl)
    else:
        print("no new items")

    if truncated:
        print(f"warning: stopped at the {MAX_PAGES_PER_RUN}-page safety limit; narrow --q or raise --limit", file=sys.stderr)

    try:
        save_state(args.state, state)
    except OSError as exc:
        print(f"cannot write state file {args.state}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

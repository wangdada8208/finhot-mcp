#!/usr/bin/env python3
"""Zero-dependency selected-set mirror demo for the public FinHot REST API v1.

First run bootstraps `/api/v1/selected/snapshot`. Later runs follow
`/api/v1/selected/changes` from the saved cursor and apply upserts/removals.
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

BASE = "https://finhot.wangdada8208.xyz"
USER_AGENT = "finhot-mcp-selected-mirror-example/1.0 (+https://github.com/wangdada8208/finhot-mcp)"


class ApiError(Exception):
    def __init__(self, status: int, problem: dict):
        self.status = status
        self.problem = problem
        super().__init__(f"HTTP {status}: {problem.get('code') or problem.get('title') or 'api error'}")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def fetch_json(path: str, params: dict) -> dict:
    url = BASE + path + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")
            try:
                problem = json.loads(body)
            except json.JSONDecodeError:
                problem = {"title": body[:200]}
            if exc.code in (429, 503) and attempt < 2:
                retry_after = exc.headers.get("Retry-After")
                try:
                    delay = min(float(retry_after), 10.0) if retry_after else 2.0 * (attempt + 1)
                except ValueError:
                    delay = 2.0 * (attempt + 1)
                time.sleep(delay)
                continue
            raise ApiError(exc.code, problem) from exc
    raise RuntimeError("unreachable")


def load_state(path: Path) -> dict | None:
    if not path.exists():
        return None
    state = json.loads(path.read_text(encoding="utf-8"))
    if state.get("schemaVersion") != 1 or not isinstance(state.get("items"), dict):
        raise SystemExit(f"unsupported or corrupt state file: {path}")
    return state


def save_state(path: Path, state: dict) -> None:
    state["updatedAt"] = utc_now()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    os.replace(tmp, path)


def bootstrap(args: argparse.Namespace) -> dict:
    items = {}
    page = None
    cursor = None
    pages = 0
    while True:
        params = {"lang": args.lang, "fields": args.fields}
        if page:
            params["page"] = page
        else:
            params["limit"] = args.limit
        data = fetch_json("/api/v1/selected/snapshot", params)
        if data.get("schemaVersion") != 1:
            raise SystemExit("unexpected snapshot schemaVersion")
        if cursor is None:
            cursor = data["cursor"]
        for item in data.get("items", []):
            items[item["id"]] = item
        pages += 1
        if not data.get("hasMore"):
            break
        page = data.get("nextPage")
        if not page:
            raise SystemExit("snapshot said hasMore=true but omitted nextPage")
    return {
        "schemaVersion": 1,
        "lang": args.lang,
        "fields": args.fields,
        "cursor": cursor,
        "items": items,
        "bootstrapPages": pages,
        "updatedAt": utc_now(),
    }


def apply_changes(state: dict, args: argparse.Namespace) -> tuple[int, int, int]:
    pages = upserts = removals = 0
    while True:
        data = fetch_json(
            "/api/v1/selected/changes",
            {"lang": args.lang, "limit": 100, "cursor": state["cursor"]},
        )
        if data.get("schemaVersion") != 1:
            raise SystemExit("unexpected changes schemaVersion")
        for change in data.get("changes", []):
            if change.get("op") == "upsert" and isinstance(change.get("item"), dict):
                state["items"][change["item"]["id"]] = change["item"]
                upserts += 1
            elif change.get("op") == "remove" and change.get("id"):
                state["items"].pop(change["id"], None)
                removals += 1
        state["cursor"] = data["cursor"]
        pages += 1
        save_state(args.state, state)
        if not data.get("hasMore"):
            return pages, upserts, removals


def main() -> int:
    parser = argparse.ArgumentParser(description="Mirror FinHot selected items with snapshot/changes cursors.")
    parser.add_argument("--state", type=Path, default=Path("finhot-selected-mirror.json"), help="local mirror state file")
    parser.add_argument("--lang", choices=("en", "zh"), default="en")
    parser.add_argument("--fields", choices=("minimal", "default"), default="minimal", help="minimal is about 4x smaller")
    parser.add_argument("--limit", type=int, default=1000, help="snapshot page size, max 1000")
    parser.add_argument("--rebootstrap", action="store_true", help="discard the saved cursor and bootstrap again")
    args = parser.parse_args()
    if not 1 <= args.limit <= 1000:
        parser.error("--limit must be between 1 and 1000")

    state = None if args.rebootstrap else load_state(args.state)
    if state and (state.get("lang") != args.lang or state.get("fields") != args.fields):
        print("state file uses different lang/fields; use --rebootstrap or another --state file", file=sys.stderr)
        return 2

    if state is None:
        state = bootstrap(args)
        save_state(args.state, state)
        print(
            f"bootstrap complete: {len(state['items'])} items in {state['bootstrapPages']} page(s); "
            f"cursor saved in {args.state}"
        )
        return 0

    try:
        pages, upserts, removals = apply_changes(state, args)
    except ApiError as exc:
        if exc.status == 409 and exc.problem.get("code") == "snapshot_required":
            print("server requires a fresh snapshot; rebootstrapping")
            state = bootstrap(args)
            save_state(args.state, state)
            print(f"rebootstrap complete: {len(state['items'])} items; cursor saved in {args.state}")
            return 0
        raise

    print(f"sync complete: {pages} change page(s), {upserts} upsert(s), {removals} removal(s), {len(state['items'])} items mirrored")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

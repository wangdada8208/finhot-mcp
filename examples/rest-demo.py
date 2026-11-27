#!/usr/bin/env python3
"""Minimal zero-dependency Python 3 demo for the public FinHot REST API v1."""

import json
import urllib.request

BASE = "https://finhot.wangdada8208.xyz"


def fetch_json(path: str) -> dict:
    req = urllib.request.Request(
        BASE + path,
        headers={"User-Agent": "finhot-mcp-example/1.0"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    curated = fetch_json("/api/v1/items?lang=en&limit=5")
    print("=== Latest 5 Curated Financial Updates (EN) ===")
    for item in curated.get("items", []):
        src = (item.get("source") or {}).get("name", "")
        print(f"- [{src}] {item.get('title')}")
        print(f"  {(item.get('links') or {}).get('aihot', '')}")

    hot = fetch_json("/api/v1/hot-topics?lang=en")
    stories = hot.get("items") or hot.get("stories") or hot.get("topics") or []
    print(f"\n=== Trending Financial Stories ({len(stories)}) ===")
    for idx, story in enumerate(stories[:5], 1):
        print(f"{idx}. {story.get('title')}")


if __name__ == "__main__":
    main()

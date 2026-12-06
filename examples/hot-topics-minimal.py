#!/usr/bin/env python3
"""Fetch minimal FinHot hot topics and their canonical story links.

Zero dependencies. This demonstrates the compact `limit` and `fields=minimal`
API shape plus the first-class `storyId` and `links.storyApi` fields intended
for agents and small automation jobs.
"""

import argparse
import json
import urllib.request

BASE = "https://finhot.wangdada8208.xyz"


def fetch_json(path: str) -> dict:
    req = urllib.request.Request(
        BASE + path,
        headers={"User-Agent": "finhot-mcp-hot-topics-example/1.0"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lang", choices=("en", "zh"), default="en")
    parser.add_argument("--limit", type=int, default=5, choices=range(1, 11), metavar="1-10")
    parser.add_argument("--story", action="store_true", help="also fetch the first story detail")
    args = parser.parse_args()

    data = fetch_json(f"/api/v1/hot-topics?lang={args.lang}&limit={args.limit}&fields=minimal")
    items = data.get("items", [])
    print(f"=== FinHot hot topics ({args.lang}, minimal, {len(items)}) ===")
    for item in items:
        links = item.get("links") or {}
        print(f"{item.get('rank')}. {item.get('title')}")
        print(f"   storyId: {item.get('storyId')}")
        print(f"   story:   {links.get('story')}")
        print(f"   api:     {links.get('storyApi')}")

    if args.story and items:
        story_api = ((items[0].get("links") or {}).get("storyApi") or "").replace(BASE, "")
        if story_api:
            detail = fetch_json(story_api)
            story = detail.get("story") or detail
            print("\n=== First story detail keys ===")
            print(json.dumps({
                "id": story.get("id") or story.get("publicId"),
                "title": story.get("title"),
                "canonical": (story.get("links") or {}).get("aihot"),
                "digestUpdatedAt": story.get("digestUpdatedAt"),
            }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

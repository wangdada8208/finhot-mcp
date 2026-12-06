#!/usr/bin/env python3
"""Monitor FinHot RSS feeds and emit only newly observed items as JSONL.

Zero dependencies. The first run for each feed seeds current items without
printing them unless --emit-existing is passed. Later runs use per-feed ETag
conditional requests and print item objects only for item identities that are
not already in the atomic JSON state file.
"""

import argparse
import hashlib
import http.client
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import xml.parsers.expat
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import Message
from pathlib import Path

USER_AGENT = "finhot-mcp-rss-feed-monitor-example/1.0 (+https://github.com/wangdada8208/finhot-mcp)"
TIMEOUT_SECONDS = 20.0
MAX_FEEDS = 32
MAX_FEED_BYTES = 2 * 1024 * 1024
MAX_OPML_BYTES = 1024 * 1024
MAX_SEEN_ITEMS_PER_FEED = 200

DEFAULT_FEEDS = (
    ("en-curated", "https://finhot.wangdada8208.xyz/en/feed.xml"),
    ("en-daily", "https://finhot.wangdada8208.xyz/en/feed/daily.xml"),
    ("en-weekly", "https://finhot.wangdada8208.xyz/en/feed/weekly.xml"),
    ("zh-curated", "https://finhot.wangdada8208.xyz/feed.xml"),
    ("zh-daily", "https://finhot.wangdada8208.xyz/feed/daily.xml"),
    ("zh-weekly", "https://finhot.wangdada8208.xyz/feed/weekly.xml"),
)


class FeedMonitorError(Exception):
    pass


class FeedSelectionError(FeedMonitorError):
    pass


class FeedHTTPError(FeedMonitorError):
    def __init__(self, status: int, reason: str, retry_after: str | None):
        self.status = status
        self.retry_after = retry_after
        super().__init__(f"HTTP {status}: {reason}")


class FeedNetworkError(FeedMonitorError):
    pass


class FeedParseError(FeedMonitorError):
    pass


class StateFileError(FeedMonitorError):
    pass


@dataclass(frozen=True)
class FeedSpec:
    label: str
    url: str


@dataclass(frozen=True)
class FeedResponse:
    status: int
    final_url: str
    headers: Message
    body: bytes


@dataclass(frozen=True)
class FeedItem:
    key: str
    guid: str | None
    title: str | None
    link: str | None
    pub_date: str | None
    categories: tuple[str, ...]


@dataclass(frozen=True)
class ParsedFeed:
    channel_title: str | None
    channel_link: str | None
    items: tuple[FeedItem, ...]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def local_name(tag) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def direct_children(element: ET.Element, name: str) -> list[ET.Element]:
    return [child for child in element if local_name(child.tag) == name]


def child_text(element: ET.Element, name: str) -> str | None:
    for child in direct_children(element, name):
        value = (child.text or "").strip()
        return value or None
    return None


def compact_text(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    value = " ".join(value.split())
    if not value:
        return None
    return value[:limit]


def validate_feed_url(raw_url: str) -> str:
    url = raw_url.strip()
    if not url or len(url) > 2048 or any(ch.isspace() for ch in url):
        raise FeedSelectionError("feed URLs must be 1 to 2048 characters without whitespace")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise FeedSelectionError("feed URLs must not contain control characters")
    try:
        url.encode("ascii")
    except UnicodeEncodeError as exc:
        raise FeedSelectionError("feed URLs must be ASCII; percent-encode non-ASCII characters") from exc
    try:
        parsed = urllib.parse.urlsplit(url)
        hostname = parsed.hostname
        username = parsed.username
        password = parsed.password
    except ValueError as exc:
        raise FeedSelectionError(f"feed URL is invalid: {url}: {exc}") from exc
    if parsed.scheme not in ("https", "http"):
        raise FeedSelectionError(f"feed URL must use http or https: {url}")
    if not hostname:
        raise FeedSelectionError(f"feed URL must include a host: {url}")
    if username is not None or password is not None:
        raise FeedSelectionError("feed URLs must not contain credentials")
    if parsed.fragment:
        raise FeedSelectionError("feed URLs must not contain a fragment")
    return url


def label_from_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    path = parsed.path or "/"
    label = parsed.netloc + path
    if parsed.query:
        label += "?" + parsed.query
    return label[:120]


def clean_label(value: str | None, fallback: str) -> str:
    label = compact_text(value, 120)
    return label or fallback


def parse_xml_bytes(data: bytes, label: str) -> ET.Element:
    def reject_declaration(*args):
        raise FeedParseError(f"{label} contains a DOCTYPE or entity declaration")

    security_parser = xml.parsers.expat.ParserCreate()
    security_parser.StartDoctypeDeclHandler = reject_declaration
    security_parser.EntityDeclHandler = reject_declaration
    security_parser.UnparsedEntityDeclHandler = reject_declaration
    security_parser.ExternalEntityRefHandler = reject_declaration
    try:
        security_parser.Parse(data, True)
    except FeedParseError:
        raise
    except xml.parsers.expat.ExpatError as exc:
        raise FeedParseError(f"{label} is malformed XML: {exc}") from exc

    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise FeedParseError(f"{label} is malformed XML: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise FeedParseError(f"{label} is not valid XML text") from exc


def parse_opml(path: Path) -> list[FeedSpec]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise FeedSelectionError(f"cannot read OPML file {path}: {exc}") from exc
    if not data:
        raise FeedSelectionError(f"OPML file is empty: {path}")
    if len(data) > MAX_OPML_BYTES:
        raise FeedSelectionError(f"OPML file exceeds {MAX_OPML_BYTES} bytes: {path}")
    try:
        root = parse_xml_bytes(data, f"OPML file {path}")
    except FeedParseError as exc:
        raise FeedSelectionError(str(exc)) from exc
    if local_name(root.tag) != "opml":
        raise FeedSelectionError(f"OPML file root is not <opml>: {path}")

    feeds = []
    for element in root.iter():
        if local_name(element.tag) != "outline":
            continue
        xml_url = element.attrib.get("xmlUrl")
        outline_type = (element.attrib.get("type") or "").strip().lower()
        if not xml_url or outline_type != "rss":
            continue
        url = validate_feed_url(xml_url)
        fallback = label_from_url(url)
        label = clean_label(element.attrib.get("title") or element.attrib.get("text"), fallback)
        feeds.append(FeedSpec(label, url))
    if not feeds:
        raise FeedSelectionError(f"OPML file contains no RSS outlines: {path}")
    return feeds


def selected_feeds(args: argparse.Namespace) -> list[FeedSpec]:
    feeds = []
    if not args.opml and not args.feed_url:
        feeds.extend(FeedSpec(label, url) for label, url in DEFAULT_FEEDS)
    for opml_path in args.opml or []:
        feeds.extend(parse_opml(opml_path))
    for raw_url in args.feed_url or []:
        url = validate_feed_url(raw_url)
        feeds.append(FeedSpec(label_from_url(url), url))

    unique = {}
    for feed in feeds:
        if feed.url not in unique:
            unique[feed.url] = feed
    selected = list(unique.values())
    if not selected:
        raise FeedSelectionError("no feeds selected")
    if len(selected) > MAX_FEEDS:
        raise FeedSelectionError(f"too many feeds selected ({len(selected)}); the safety limit is {MAX_FEEDS}")
    return selected


def fetch_feed(feed: FeedSpec, etag: str | None, timeout: float) -> FeedResponse:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/rss+xml, application/xml;q=0.9, text/xml;q=0.8",
        "Accept-Encoding": "identity",
    }
    if etag:
        headers["If-None-Match"] = etag
    request = urllib.request.Request(feed.url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(MAX_FEED_BYTES + 1)
            if len(body) > MAX_FEED_BYTES:
                raise FeedParseError(f"feed exceeds {MAX_FEED_BYTES} bytes")
            return FeedResponse(response.status, response.geturl(), response.headers, body)
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            exc.close()
            return FeedResponse(304, feed.url, exc.headers, b"")
        retry_after = exc.headers.get("Retry-After")
        reason = str(exc.reason or "HTTP error")
        try:
            exc.read(2048)
        finally:
            exc.close()
        raise FeedHTTPError(exc.code, reason, retry_after) from exc
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
        raise FeedNetworkError(str(exc)) from exc


def item_key(guid: str | None, link: str | None, title: str | None, pub_date: str | None) -> str | None:
    if guid:
        return "guid:" + guid[:512]
    if link:
        return "link:" + link[:1024]
    material = "\x1f".join((title or "", link or "", pub_date or ""))
    if not material.strip("\x1f"):
        return None
    return "hash:" + hashlib.sha256(material.encode("utf-8")).hexdigest()


def parse_feed(body: bytes) -> ParsedFeed:
    if not body:
        raise FeedParseError("feed body is empty")
    root = parse_xml_bytes(body, "feed")
    if local_name(root.tag) != "rss":
        raise FeedParseError("feed root is not <rss>")
    channels = direct_children(root, "channel")
    if not channels:
        raise FeedParseError("feed has no <channel>")
    channel = channels[0]
    channel_title = compact_text(child_text(channel, "title"), 300)
    channel_link = child_text(channel, "link")

    items = []
    for item_element in direct_children(channel, "item"):
        title = compact_text(child_text(item_element, "title"), 500)
        link = child_text(item_element, "link")
        guid = compact_text(child_text(item_element, "guid"), 512)
        pub_date = compact_text(child_text(item_element, "pubDate"), 120)
        categories = []
        for category in direct_children(item_element, "category"):
            value = compact_text(category.text, 160)
            if value and value not in categories:
                categories.append(value)
        key = item_key(guid, link, title, pub_date)
        if key is None:
            continue
        items.append(FeedItem(key, guid, title, link, pub_date, tuple(categories)))
    return ParsedFeed(channel_title, channel_link, tuple(items))


def valid_seen(value) -> bool:
    return isinstance(value, dict) and all(isinstance(key, str) and isinstance(seen_at, str) for key, seen_at in value.items())


def valid_feed_state(value) -> bool:
    if not isinstance(value, dict):
        return False
    return (
        isinstance(value.get("url"), str)
        and isinstance(value.get("label"), str)
        and (value.get("etag") is None or isinstance(value.get("etag"), str))
        and type(value.get("lastStatus")) is int
        and isinstance(value.get("lastCheckedAt"), str)
        and (value.get("channelTitle") is None or isinstance(value.get("channelTitle"), str))
        and (value.get("channelLink") is None or isinstance(value.get("channelLink"), str))
        and type(value.get("itemCount")) is int
        and valid_seen(value.get("seen"))
    )


def load_state(path: Path) -> dict:
    if not path.exists():
        return {"schemaVersion": 1, "createdAt": utc_now(), "feeds": {}}
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise StateFileError(f"cannot read state file {path}: {exc}") from exc
    feeds = state.get("feeds") if isinstance(state, dict) else None
    if (
        not isinstance(state, dict)
        or state.get("schemaVersion") != 1
        or not isinstance(state.get("createdAt"), str)
        or not isinstance(feeds, dict)
        or not all(isinstance(url, str) and valid_feed_state(feed_state) and feed_state.get("url") == url for url, feed_state in feeds.items())
    ):
        raise StateFileError(f"unsupported or corrupt state file: {path}")
    return state


def prune_seen(seen: dict) -> dict:
    if len(seen) <= MAX_SEEN_ITEMS_PER_FEED:
        return seen
    newest_first = sorted(seen.items(), key=lambda pair: pair[1], reverse=True)
    return dict(newest_first[:MAX_SEEN_ITEMS_PER_FEED])


def save_state(path: Path, state: dict) -> None:
    if len(state["feeds"]) > MAX_FEEDS:
        newest_first = sorted(
            state["feeds"].items(),
            key=lambda pair: pair[1].get("lastCheckedAt", ""),
            reverse=True,
        )
        state["feeds"] = dict(newest_first[:MAX_FEEDS])
    state["updatedAt"] = utc_now()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def print_jsonl(obj: dict) -> None:
    print(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))


def item_object(item: FeedItem, feed: FeedSpec, event: str) -> dict:
    return {
        "type": "item",
        "event": event,
        "feed": feed.label,
        "feedUrl": feed.url,
        "id": item.key,
        "guid": item.guid,
        "title": item.title,
        "link": item.link,
        "pubDate": item.pub_date,
        "categories": list(item.categories),
    }


def process_feed(feed: FeedSpec, state: dict, emit_existing: bool, timeout: float, now: str) -> tuple[dict, list[dict], dict]:
    previous = state["feeds"].get(feed.url)
    seeding = previous is None
    etag = previous.get("etag") if previous else None
    response = fetch_feed(feed, etag, timeout)

    if response.status == 304:
        response_etag = response.headers.get("ETag") or etag
        if previous is None:
            raise FeedParseError("feed returned 304 before any feed state existed")
        feed_state = dict(previous)
        feed_state.update({
            "label": feed.label,
            "etag": response_etag,
            "lastStatus": 304,
            "lastCheckedAt": now,
        })
        summary = {
            "type": "feed",
            "feed": feed.label,
            "url": feed.url,
            "result": "not_modified",
            "httpStatus": 304,
            "etag": response_etag,
            "items": previous.get("itemCount", 0),
            "newItems": 0,
        }
        return summary, [], feed_state

    if response.status != 200:
        raise FeedParseError(f"feed returned unexpected HTTP {response.status}")

    response_etag = response.headers.get("ETag")
    parsed = parse_feed(response.body)
    seen = dict(previous.get("seen", {})) if previous else {}
    unseen = []
    for item in parsed.items:
        if item.key not in seen:
            unseen.append(item)
            seen[item.key] = now

    if seeding:
        emitted = list(parsed.items) if emit_existing else []
        event = "existing"
        new_count = 0
    else:
        emitted = unseen
        event = "new"
        new_count = len(unseen)

    item_objects = [item_object(item, feed, event) for item in emitted]
    feed_state = {
        "url": feed.url,
        "label": feed.label,
        "etag": response_etag,
        "lastStatus": 200,
        "lastCheckedAt": now,
        "channelTitle": parsed.channel_title,
        "channelLink": parsed.channel_link,
        "itemCount": len(parsed.items),
        "seen": prune_seen(seen),
    }
    summary = {
        "type": "feed",
        "feed": feed.label,
        "url": feed.url,
        "result": "ok",
        "httpStatus": 200,
        "etag": response_etag,
        "channelTitle": parsed.channel_title,
        "channelLink": parsed.channel_link,
        "items": len(parsed.items),
        "newItems": new_count,
        "seeded": seeding,
        "existingItems": len(parsed.items) if seeding else 0,
    }
    if response.final_url != feed.url:
        summary["finalUrl"] = response.final_url
    return summary, item_objects, feed_state


def error_summary(feed: FeedSpec, exc: FeedMonitorError) -> dict:
    summary = {
        "type": "feed",
        "feed": feed.label,
        "url": feed.url,
        "result": "error",
        "error": str(exc),
    }
    if isinstance(exc, FeedHTTPError):
        summary["httpStatus"] = exc.status
        if exc.retry_after:
            summary["retryAfter"] = exc.retry_after
    return summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Monitor FinHot RSS feeds and print only newly observed items as JSONL.",
    )
    parser.add_argument("--state", required=True, type=Path, help="small JSON state file written atomically")
    parser.add_argument("--opml", type=Path, action="append", help="read RSS feed URLs from an OPML file such as finhot.opml; repeatable")
    parser.add_argument("--feed-url", action="append", help="add one RSS feed URL; repeatable and combinable with --opml")
    parser.add_argument("--emit-existing", action="store_true", help="when a feed is first seeded, print its current items as existing items")
    parser.add_argument("--timeout", type=float, default=TIMEOUT_SECONDS, help="per-feed HTTP timeout in seconds, 1 to 120 (default: 20)")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if not 1 <= args.timeout <= 120:
        parser.error("--timeout must be between 1 and 120 seconds")

    try:
        feeds = selected_feeds(args)
        state = load_state(args.state)
    except (FeedSelectionError, StateFileError) as exc:
        print(f"rss-feed-monitor: {exc}", file=sys.stderr)
        return 2

    now = utc_now()
    fetched = 0
    not_modified = 0
    errors = 0
    new_items = 0
    any_success = False

    for feed in feeds:
        try:
            summary, item_objects, feed_state = process_feed(feed, state, args.emit_existing, args.timeout, now)
        except FeedMonitorError as exc:
            summary = error_summary(feed, exc)
            errors += 1
            print_jsonl(summary)
            continue
        print_jsonl(summary)
        for item in item_objects:
            print_jsonl(item)
        state["feeds"][feed.url] = feed_state
        any_success = True
        if summary["result"] == "ok":
            fetched += 1
            new_items += summary["newItems"]
        elif summary["result"] == "not_modified":
            not_modified += 1

    state_written = False
    if any_success:
        try:
            save_state(args.state, state)
            state_written = True
        except OSError as exc:
            errors += 1
            print_jsonl({"type": "state", "result": "error", "error": f"cannot write state file {args.state}: {exc}"})

    result = "ok" if errors == 0 else "error"
    print_jsonl({
        "type": "run",
        "result": result,
        "feeds": len(feeds),
        "fetched": fetched,
        "notModified": not_modified,
        "errors": errors,
        "newItems": new_items,
        "stateWritten": state_written,
    })
    return 0 if errors == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Check RSS feed health and print one compact JSON report.

Zero dependencies. By default the checker reads the repository's finhot.opml,
fetches every listed feed read-only, validates the response and RSS structure,
and exits nonzero when any feed cannot be fetched or parsed. Use --no-fail for
exploratory runs that should always exit zero after the report is printed.
"""

import argparse
import http.client
import json
import math
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import xml.parsers.expat
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import Message
from email.utils import parsedate_to_datetime
from pathlib import Path

USER_AGENT = "finhot-mcp-feed-health-check/1.0 (+https://github.com/wangdada8208/finhot-mcp)"
DEFAULT_TIMEOUT_SECONDS = 15.0
MAX_FEEDS = 32
MAX_FEED_BYTES = 2 * 1024 * 1024
MAX_OPML_BYTES = 1024 * 1024


class FeedCheckError(Exception):
    pass


class FeedSelectionError(FeedCheckError):
    pass


class FeedHTTPError(FeedCheckError):
    def __init__(self, status: int, reason: str, headers: Message | None):
        self.status = status
        self.headers = headers
        super().__init__(f"HTTP {status}: {reason}")


class FeedNetworkError(FeedCheckError):
    pass


class FeedParseError(FeedCheckError):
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
    title: str | None
    link: str | None
    guid: str | None
    date: str | None
    parsed_date: datetime | None


@dataclass(frozen=True)
class ParsedFeed:
    channel_title: str | None
    channel_link: str | None
    items: tuple[FeedItem, ...]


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


def issue(code: str, message: str, **fields) -> dict:
    result = {"code": code, "message": message}
    result.update(fields)
    return result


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
    label = parsed.netloc + (parsed.path or "/")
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


def default_opml_path() -> Path:
    return Path(__file__).resolve().parent.parent / "finhot.opml"


def selected_feeds(args: argparse.Namespace) -> list[FeedSpec]:
    opml_path = Path(args.opml) if args.opml else default_opml_path()
    feeds = parse_opml(opml_path)
    for raw_url in args.feed_url or []:
        url = validate_feed_url(raw_url)
        feeds.append(FeedSpec(label_from_url(url), url))

    unique = {}
    for feed in feeds:
        if feed.url not in unique:
            unique[feed.url] = feed
    selected = list(unique.values())
    if len(selected) > MAX_FEEDS:
        raise FeedSelectionError(f"too many feeds selected ({len(selected)}); the safety limit is {MAX_FEEDS}")
    return selected


def fetch_feed(feed: FeedSpec, timeout: float) -> FeedResponse:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/rss+xml, application/xml;q=0.9, text/xml;q=0.8",
        "Accept-Encoding": "identity",
    }
    request = urllib.request.Request(feed.url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(MAX_FEED_BYTES + 1)
            if len(body) > MAX_FEED_BYTES:
                raise FeedParseError(f"feed exceeds {MAX_FEED_BYTES} bytes")
            return FeedResponse(response.status, response.geturl(), response.headers, body)
    except urllib.error.HTTPError as exc:
        reason = str(exc.reason or "HTTP error")
        headers = exc.headers
        exc.close()
        raise FeedHTTPError(exc.code, reason, headers) from exc
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
        raise FeedNetworkError(str(exc)) from exc


def parse_item_date(value: str | None) -> datetime | None:
    if not value:
        return None
    raw = value.strip()
    try:
        parsed = parsedate_to_datetime(raw)
        if parsed is not None:
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        pass

    iso_raw = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        parsed = datetime.fromisoformat(iso_raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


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

    items = []
    for item_element in direct_children(channel, "item"):
        title = compact_text(child_text(item_element, "title"), 500)
        link = compact_text(child_text(item_element, "link"), 1024)
        guid = compact_text(child_text(item_element, "guid"), 512)
        date = compact_text(child_text(item_element, "pubDate") or child_text(item_element, "date"), 120)
        items.append(FeedItem(title, link, guid, date, parse_item_date(date)))
    return ParsedFeed(
        compact_text(child_text(channel, "title"), 300),
        compact_text(child_text(channel, "link"), 1024),
        tuple(items),
    )


def valid_web_link(value: str) -> bool:
    if any(ch.isspace() for ch in value):
        return False
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.hostname)


def duplicate_issue(values: list[str | None], code: str, noun: str) -> dict | None:
    counts = Counter(value for value in values if value)
    duplicated = sorted((value, count) for value, count in counts.items() if count > 1)
    if not duplicated:
        return None
    affected = sum(count for _value, count in duplicated)
    samples = [compact_text(value, 120) for value, _count in duplicated[:3]]
    return issue(
        code,
        f"{len(duplicated)} duplicate {noun} values affect {affected} items",
        duplicateValues=len(duplicated),
        affectedItems=affected,
        samples=samples,
    )


def isoformat_z(value: datetime) -> str:
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def elapsed_ms(started: float) -> int:
    return max(0, round((time.monotonic() - started) * 1000))


def empty_feed_report(feed: FeedSpec) -> dict:
    return {
        "label": feed.label,
        "url": feed.url,
        "status": "fail",
        "httpStatus": None,
        "finalUrl": None,
        "contentType": None,
        "latencyMs": None,
        "bytes": 0,
        "channelTitle": None,
        "channelLink": None,
        "itemCount": 0,
        "latestItem": None,
        "revalidation": {"etag": None, "lastModified": None, "cacheControl": None},
        "warnings": [],
        "errors": [],
    }


def finish_feed_report(report: dict, started: float) -> dict:
    report["latencyMs"] = elapsed_ms(started)
    if report["errors"]:
        report["status"] = "fail"
    elif report["warnings"]:
        report["status"] = "warn"
    else:
        report["status"] = "pass"
    return report


def is_xml_content_type(value: str | None) -> bool:
    if not value:
        return False
    media_type = value.split(";", 1)[0].strip().lower()
    return media_type in ("application/rss+xml", "application/xml", "text/xml") or media_type.endswith("+xml")


def check_feed(feed: FeedSpec, timeout: float) -> dict:
    started = time.monotonic()
    report = empty_feed_report(feed)
    try:
        response = fetch_feed(feed, timeout)
    except FeedHTTPError as exc:
        report["httpStatus"] = exc.status
        if exc.headers is not None:
            report["contentType"] = compact_text(exc.headers.get("Content-Type"), 200)
        report["errors"].append(issue("http-status", str(exc), status=exc.status))
        return finish_feed_report(report, started)
    except FeedCheckError as exc:
        report["errors"].append(issue("fetch-error", str(exc)))
        return finish_feed_report(report, started)

    report["httpStatus"] = response.status
    report["finalUrl"] = response.final_url
    report["bytes"] = len(response.body)
    content_type = compact_text(response.headers.get("Content-Type"), 200)
    report["contentType"] = content_type
    report["revalidation"] = {
        "etag": compact_text(response.headers.get("ETag"), 200),
        "lastModified": compact_text(response.headers.get("Last-Modified"), 120),
        "cacheControl": compact_text(response.headers.get("Cache-Control"), 200),
    }

    if response.status != 200:
        report["errors"].append(issue("http-status", f"feed returned HTTP {response.status}", status=response.status))
        return finish_feed_report(report, started)

    if not content_type:
        report["warnings"].append(issue("missing-content-type", "response has no Content-Type header"))
    elif not is_xml_content_type(content_type):
        report["warnings"].append(
            issue("unexpected-content-type", "response Content-Type is not an XML feed type", contentType=content_type)
        )

    if not report["revalidation"]["etag"] and not report["revalidation"]["lastModified"]:
        report["warnings"].append(
            issue("missing-revalidation-headers", "response has neither ETag nor Last-Modified")
        )

    try:
        parsed = parse_feed(response.body)
    except FeedParseError as exc:
        report["errors"].append(issue("parse-error", str(exc)))
        return finish_feed_report(report, started)

    report["channelTitle"] = parsed.channel_title
    report["channelLink"] = parsed.channel_link
    report["itemCount"] = len(parsed.items)

    if not parsed.channel_title:
        report["errors"].append(issue("missing-channel-title", "RSS channel has no non-empty <title>"))
    if not parsed.channel_link:
        report["errors"].append(issue("missing-channel-link", "RSS channel has no non-empty <link>"))
    elif not valid_web_link(parsed.channel_link):
        report["errors"].append(
            issue("invalid-channel-link", "RSS channel link is not a valid http or https URL", link=parsed.channel_link)
        )

    if not parsed.items:
        report["warnings"].append(issue("empty-feed", "RSS channel contains no items"))

    guid_issue = duplicate_issue([item.guid for item in parsed.items], "duplicate-guids", "GUID")
    if guid_issue:
        report["warnings"].append(guid_issue)
    link_issue = duplicate_issue([item.link for item in parsed.items], "duplicate-links", "link")
    if link_issue:
        report["warnings"].append(link_issue)

    missing_dates = sum(1 for item in parsed.items if not item.date)
    bad_dates = sum(1 for item in parsed.items if item.date and item.parsed_date is None)
    parseable_dates = sum(1 for item in parsed.items if item.parsed_date is not None)
    if parsed.items and parseable_dates == 0:
        report["warnings"].append(issue("no-parseable-item-dates", "no item has a parseable publication date"))
    elif bad_dates:
        report["warnings"].append(
            issue("unparseable-item-dates", f"{bad_dates} items have unparseable publication dates", count=bad_dates)
        )
    if missing_dates:
        report["warnings"].append(
            issue("missing-item-dates", f"{missing_dates} items have no publication date", count=missing_dates)
        )

    latest = None
    dated_items = [item for item in parsed.items if item.parsed_date is not None]
    if dated_items:
        latest = max(dated_items, key=lambda item: item.parsed_date)
    elif parsed.items:
        latest = parsed.items[0]
    if latest:
        report["latestItem"] = {
            "title": latest.title,
            "date": latest.date,
            "dateParsed": isoformat_z(latest.parsed_date) if latest.parsed_date else None,
        }

    return finish_feed_report(report, started)


def positive_timeout(value: str) -> float:
    try:
        timeout = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timeout must be a number of seconds") from exc
    if not math.isfinite(timeout) or timeout <= 0 or timeout > 120:
        raise argparse.ArgumentTypeError("timeout must be greater than 0 and at most 120 seconds")
    return timeout


def summarize(reports: list[dict]) -> dict:
    passed = sum(1 for report in reports if report["status"] == "pass")
    warned = sum(1 for report in reports if report["status"] == "warn")
    failed = sum(1 for report in reports if report["status"] == "fail")
    warning_count = sum(len(report["warnings"]) for report in reports)
    error_count = sum(len(report["errors"]) for report in reports)
    return {
        "total": len(reports),
        "pass": passed,
        "warn": warned,
        "fail": failed,
        "warningCount": warning_count,
        "errorCount": error_count,
        "ok": failed == 0,
    }


def print_report(reports: list[dict], errors: list[dict] | None = None) -> None:
    output = {
        "schemaVersion": 1,
        "tool": "finhot-feed-health-check",
        "feeds": reports,
        "summary": summarize(reports),
    }
    if errors:
        output["errors"] = errors
        output["summary"]["errorCount"] += len(errors)
        output["summary"]["ok"] = False
    print(json.dumps(output, ensure_ascii=False, sort_keys=True, separators=(",", ":")))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check RSS feed health and print a compact JSON report.")
    parser.add_argument(
        "--opml",
        help="OPML file to read (default: finhot.opml next to this repository's examples directory)",
    )
    parser.add_argument(
        "--feed-url",
        action="append",
        default=[],
        help="additional feed URL to check; repeat for multiple feeds",
    )
    parser.add_argument(
        "--timeout",
        type=positive_timeout,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"per-feed HTTP timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS:g})",
    )
    parser.add_argument(
        "--no-fail",
        action="store_true",
        help="print the report but exit zero even when feeds fail",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        feeds = selected_feeds(args)
    except FeedSelectionError as exc:
        print_report([], [issue("selection-error", str(exc))])
        return 0 if args.no_fail else 2

    reports = [check_feed(feed, args.timeout) for feed in feeds]
    print_report(reports)
    failed = sum(1 for report in reports if report["status"] == "fail")
    if failed and not args.no_fail:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

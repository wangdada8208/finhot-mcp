#!/usr/bin/env python3
"""Verify FinHot's OPML bilingual feeds, llms.txt, and RFC 9727 api-catalog.

Zero dependencies (Python 3.8+ standard library). Reads finhot.opml, fetches
every listed RSS/Atom feed plus /llms.txt, /en/llms.txt, and
/.well-known/api-catalog, then prints a concise Markdown or JSON readiness
report with direct links to FinHot's HTML landing pages (/en/daily, /en/weekly,
/en/monthly, /en/topics, /en/agent).

Empty feeds and stale timestamps are reported gracefully as warnings rather
than crashing; pass --strict to exit nonzero on empty or stale feeds, or
--no-fail for exploratory runs.
"""

import argparse
import datetime as dt
import email.utils
import http.client
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Sequence, Tuple

DEFAULT_BASE = "https://finhot.wangdada8208.xyz"
USER_AGENT = "finhot-mcp-verify-feeds/1.0 (+https://github.com/wangdada8208/finhot-mcp)"
DEFAULT_TIMEOUT = 15.0
MAX_BYTES = 2 * 1024 * 1024
MAX_FEEDS = 32
DEFAULT_OPML = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "finhot.opml",
)
DTD_RE = re.compile(rb"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)


class VerificationError(Exception):
    """Raised for invalid CLI inputs or rejected URLs/documents."""


def validate_url(raw: str, *, allow_http: bool = False, label: str = "URL") -> str:
    text = (raw or "").strip()
    if not text:
        raise VerificationError(f"Empty {label}")
    parsed = urllib.parse.urlparse(text)
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if parsed.scheme not in allowed_schemes:
        expected = "https:// or http://" if allow_http else "https://"
        raise VerificationError(f"{label} must use {expected}, got: {raw!r}")
    if not parsed.netloc or any(ch.isspace() for ch in text):
        raise VerificationError(f"Invalid {label}: {raw!r}")
    return text


def validate_base_url(raw: str, *, allow_http: bool = False) -> str:
    url = validate_url(raw.rstrip("/"), allow_http=allow_http, label="--base-url")
    return url.rstrip("/")


def local_name(tag: Any) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def safe_xml_root(body: bytes, source: str) -> ET.Element:
    if DTD_RE.search(body[:8192]):
        raise VerificationError(f"Rejected XML with DOCTYPE/ENTITY declaration from {source}")
    try:
        return ET.fromstring(body)
    except ET.ParseError as exc:
        raise VerificationError(f"Malformed XML from {source}: {exc}") from exc


def parse_opml(path: str, *, allow_http: bool = False) -> List[Dict[str, str]]:
    if not os.path.isfile(path):
        raise VerificationError(f"OPML file not found: {path}")
    size = os.path.getsize(path)
    if size > MAX_BYTES:
        raise VerificationError(f"OPML file exceeds {MAX_BYTES} bytes: {path}")
    with open(path, "rb") as fh:
        raw = fh.read()
    root = safe_xml_root(raw, path)
    if local_name(root.tag).lower() != "opml":
        raise VerificationError(f"Expected <opml> root element in {path}, got <{local_name(root.tag)}>")

    feeds: List[Dict[str, str]] = []
    seen = set()
    for elem in root.iter():
        if local_name(elem.tag).lower() != "outline":
            continue
        xml_url = (elem.attrib.get("xmlUrl") or elem.attrib.get("xmlurl") or "").strip()
        if not xml_url:
            continue
        validated = validate_url(xml_url, allow_http=allow_http, label="OPML xmlUrl")
        if validated in seen:
            continue
        seen.add(validated)
        html_url = (elem.attrib.get("htmlUrl") or elem.attrib.get("htmlurl") or "").strip()
        title = (elem.attrib.get("title") or elem.attrib.get("text") or validated).strip()
        feeds.append({"title": title, "xmlUrl": validated, "htmlUrl": html_url})
        if len(feeds) > MAX_FEEDS:
            raise VerificationError(f"OPML lists more than {MAX_FEEDS} feeds")
    if not feeds:
        raise VerificationError(f"No feed outlines with xmlUrl found in {path}")
    return feeds


def rewrite_url_base(url: str, base_url: Optional[str]) -> str:
    if not base_url:
        return url
    orig = urllib.parse.urlparse(url)
    target = urllib.parse.urlparse(base_url)
    base_path = target.path.rstrip("/")
    path = orig.path if orig.path.startswith("/") else f"/{orig.path}"
    rebuilt = (target.scheme, target.netloc, f"{base_path}{path}", "", orig.query, "")
    return urllib.parse.urlunparse(rebuilt)


def fetch_url(url: str, *, accept: str, timeout: float) -> Tuple[int, Dict[str, str], bytes]:
    req = urllib.request.Request(
        url,
        headers={
            "Accept": accept,
            "User-Agent": USER_AGENT,
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"HTTP {exc.code} {exc.reason}") from exc
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
        reason = getattr(exc, "reason", exc)
        raise RuntimeError(f"Network error: {reason}") from exc
    if len(body) > MAX_BYTES:
        raise RuntimeError(f"Response exceeded {MAX_BYTES} bytes")
    return status, headers, body


def parse_timestamp(value: str) -> Optional[dt.datetime]:
    text = (value or "").strip()
    if not text:
        return None
    try:
        parsed = email.utils.parsedate_to_datetime(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except (TypeError, ValueError, IndexError):
        pass
    iso = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = dt.datetime.fromisoformat(iso)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def max_age_for_feed(url: str, override_hours: Optional[float]) -> float:
    if override_hours is not None:
        return override_hours
    lower = url.lower()
    if "monthly" in lower:
        return 45 * 24.0
    if "weekly" in lower:
        return 14 * 24.0
    return 72.0


def parse_feed_xml(body: bytes, source: str) -> Dict[str, Any]:
    root = safe_xml_root(body, source)
    root_name = local_name(root.tag).lower()
    timestamps: List[dt.datetime] = []
    title = ""

    if root_name == "rss":
        fmt = "rss"
        channels = [c for c in root if local_name(c.tag).lower() == "channel"]
        if not channels:
            raise VerificationError(f"RSS document missing <channel> in {source}")
        channel = channels[0]
        items = [c for c in channel if local_name(c.tag).lower() == "item"]
        for c in channel:
            if local_name(c.tag).lower() == "title" and (c.text or "").strip():
                title = (c.text or "").strip()
                break
        for item in items:
            raw_date = ""
            for child in item:
                lname = local_name(child.tag).lower()
                if lname in ("pubdate", "date", "updated") and (child.text or "").strip():
                    raw_date = (child.text or "").strip()
                    break
            ts = parse_timestamp(raw_date)
            if ts:
                timestamps.append(ts)
        count = len(items)
    elif root_name == "feed":
        fmt = "atom"
        entries = [c for c in root if local_name(c.tag).lower() == "entry"]
        for c in root:
            if local_name(c.tag).lower() == "title" and (c.text or "").strip():
                title = (c.text or "").strip()
                break
        for entry in entries:
            raw_date = ""
            for child in entry:
                lname = local_name(child.tag).lower()
                if lname in ("updated", "published") and (child.text or "").strip():
                    raw_date = (child.text or "").strip()
                    if lname == "updated":
                        break
            ts = parse_timestamp(raw_date)
            if ts:
                timestamps.append(ts)
        count = len(entries)
    else:
        raise VerificationError(f"Unsupported feed root <{local_name(root.tag)}> in {source} (expected <rss> or <feed>)")

    latest = max(timestamps) if timestamps else None
    return {
        "format": fmt,
        "feedTitle": title,
        "itemCount": count,
        "datedCount": len(timestamps),
        "latestDate": latest.isoformat().replace("+00:00", "Z") if latest else None,
        "_latestDt": latest,
    }


def check_feed(
    spec: Dict[str, str],
    *,
    now: dt.datetime,
    timeout: float,
    override_max_age: Optional[float],
) -> Dict[str, Any]:
    url = spec["xmlUrl"]
    threshold_hours = max_age_for_feed(url, override_max_age)
    result: Dict[str, Any] = {
        "label": spec["title"],
        "url": url,
        "htmlUrl": spec.get("htmlUrl") or None,
        "httpStatus": None,
        "contentType": None,
        "format": None,
        "itemCount": 0,
        "latestDate": None,
        "ageHours": None,
        "maxAgeHours": threshold_hours,
        "status": "error",
        "note": None,
    }
    try:
        http_status, headers, body = fetch_url(
            url,
            accept="application/rss+xml, application/atom+xml, application/xml;q=0.9, */*;q=0.5",
            timeout=timeout,
        )
        result["httpStatus"] = http_status
        result["contentType"] = headers.get("content-type", "").split(";", 1)[0].strip()
        if http_status != 200:
            result["note"] = f"Unexpected HTTP status {http_status}"
            return result
        parsed = parse_feed_xml(body, url)
        result["format"] = parsed["format"]
        result["itemCount"] = parsed["itemCount"]
        result["latestDate"] = parsed["latestDate"]
        if parsed["feedTitle"]:
            result["label"] = parsed["feedTitle"]
        if parsed["itemCount"] == 0:
            result["status"] = "empty"
            result["note"] = "Feed returned 0 items (no recent entries published yet or empty window)."
            return result
        latest_dt = parsed["_latestDt"]
        if latest_dt is not None:
            age_hours = round(max(0.0, (now - latest_dt).total_seconds() / 3600.0), 1)
            result["ageHours"] = age_hours
            if age_hours > threshold_hours:
                result["status"] = "stale"
                result["note"] = f"Latest item is {age_hours}h old (threshold {threshold_hours:.0f}h)."
                return result
        else:
            result["note"] = "Feed has items but no parseable publication timestamps."
        result["status"] = "ok"
        return result
    except Exception as exc:
        result["status"] = "error"
        result["note"] = str(exc)
        return result


def check_llms(base: str, path: str, *, timeout: float) -> Dict[str, Any]:
    url = f"{base}{path}"
    entry: Dict[str, Any] = {
        "name": path,
        "url": url,
        "httpStatus": None,
        "bytes": 0,
        "linkCount": 0,
        "status": "error",
        "note": None,
    }
    try:
        http_status, headers, body = fetch_url(url, accept="text/plain, text/markdown;q=0.9, */*;q=0.5", timeout=timeout)
        entry["httpStatus"] = http_status
        entry["bytes"] = len(body)
        if http_status != 200:
            entry["note"] = f"Unexpected HTTP status {http_status}"
            return entry
        text = body.decode("utf-8", errors="replace").strip()
        if not text:
            entry["status"] = "empty"
            entry["note"] = "Document is empty."
            return entry
        links = re.findall(r"https?://[^\s)\]>]+", text)
        entry["linkCount"] = len(links)
        if not text.startswith("#") or not links:
            entry["status"] = "error"
            entry["note"] = "Missing Markdown heading or discovery URLs."
            return entry
        entry["status"] = "ok"
        return entry
    except Exception as exc:
        entry["note"] = str(exc)
        return entry


def check_api_catalog(base: str, *, timeout: float) -> Dict[str, Any]:
    url = f"{base}/.well-known/api-catalog"
    entry: Dict[str, Any] = {
        "name": "/.well-known/api-catalog",
        "url": url,
        "httpStatus": None,
        "contentType": None,
        "linksetCount": 0,
        "anchors": [],
        "totalLinks": 0,
        "hasEnglishLinks": False,
        "status": "error",
        "note": None,
    }
    try:
        http_status, headers, body = fetch_url(
            url,
            accept="application/linkset+json, application/json;q=0.9, */*;q=0.5",
            timeout=timeout,
        )
        entry["httpStatus"] = http_status
        entry["contentType"] = headers.get("content-type", "").split(";", 1)[0].strip()
        if http_status != 200:
            entry["note"] = f"Unexpected HTTP status {http_status}"
            return entry
        payload = json.loads(body.decode("utf-8"))
        if not isinstance(payload, dict) or not isinstance(payload.get("linkset"), list):
            entry["note"] = "Invalid RFC 9727 linkset JSON: expected object with 'linkset' array."
            return entry
        linkset = payload["linkset"]
        if not linkset:
            entry["status"] = "empty"
            entry["note"] = "RFC 9727 linkset array is empty."
            return entry
        anchors: List[str] = []
        total_links = 0
        has_en = False
        for block in linkset:
            if not isinstance(block, dict):
                continue
            anchor = block.get("anchor")
            if isinstance(anchor, str):
                anchors.append(anchor)
            for rel, targets in block.items():
                if rel == "anchor" or not isinstance(targets, list):
                    continue
                for target in targets:
                    if isinstance(target, dict) and isinstance(target.get("href"), str):
                        total_links += 1
                        href = target["href"]
                        hreflang = target.get("hreflang")
                        if "/en/" in href or (isinstance(hreflang, list) and "en" in hreflang):
                            has_en = True
        entry["linksetCount"] = len(linkset)
        entry["anchors"] = anchors
        entry["totalLinks"] = total_links
        entry["hasEnglishLinks"] = has_en
        if total_links == 0:
            entry["status"] = "empty"
            entry["note"] = "Linkset contains no relation target links."
            return entry
        entry["status"] = "ok"
        return entry
    except json.JSONDecodeError as exc:
        entry["note"] = f"Invalid JSON: {exc}"
        return entry
    except Exception as exc:
        entry["note"] = str(exc)
        return entry


def landing_links(base: str) -> Dict[str, str]:
    return {
        "Daily Briefing": f"{base}/en/daily",
        "Weekly Review": f"{base}/en/weekly",
        "Monthly Review": f"{base}/en/monthly",
        "Topics": f"{base}/en/topics",
        "Agent & API Guide": f"{base}/en/agent",
    }


def summarize_counts(feeds: Sequence[Dict[str, Any]], discovery: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"ok": 0, "empty": 0, "stale": 0, "error": 0}
    for row in list(feeds) + list(discovery):
        status = row.get("status", "error")
        counts[status] = counts.get(status, 0) + 1
    return counts


def render_markdown(report: Dict[str, Any]) -> str:
    counts = report["summary"]
    lines: List[str] = [
        "# FinHot Feeds & Discovery Verification",
        "",
        f"- Generated: `{report['generatedAt']}`",
        f"- Base URL: `{report['baseUrl']}`",
        f"- Status summary: **{counts['ok']} ok**, {counts['empty']} empty, {counts['stale']} stale, {counts['error']} error",
        "",
        "## Bilingual RSS / Atom Feeds",
        "",
        "| Feed | Format | HTTP | Items | Latest Item (UTC) | Age (h) | Status |",
        "| --- | --- | ---: | ---: | --- | ---: | --- |",
    ]
    for f in report["feeds"]:
        label = str(f["label"]).replace("|", "\\|")
        fmt = f["format"] or "-"
        http_code = str(f["httpStatus"]) if f["httpStatus"] is not None else "-"
        latest = f["latestDate"] or "-"
        age = f"{f['ageHours']:.1f}" if isinstance(f["ageHours"], (int, float)) else "-"
        lines.append(f"| [{label}]({f['url']}) | {fmt} | {http_code} | {f['itemCount']} | {latest} | {age} | `{f['status']}` |")

    notes = [f for f in report["feeds"] if f.get("note")]
    if notes:
        lines.append("")
        for f in notes:
            lines.append(f"- Note ({f['url']}): {f['note']}")

    lines.extend([
        "",
        "## Discovery Documents",
        "",
        "| Resource | HTTP | Details | Status |",
        "| --- | ---: | --- | --- |",
    ])
    for d in report["discovery"]:
        http_code = str(d["httpStatus"]) if d["httpStatus"] is not None else "-"
        if "linksetCount" in d:
            detail = f"{d['linksetCount']} linkset blocks, {d['totalLinks']} links, en={d['hasEnglishLinks']}"
        else:
            detail = f"{d['bytes']} bytes, {d['linkCount']} URLs"
        if d.get("note"):
            detail = f"{detail} ({d['note']})"
        lines.append(f"| [{d['name']}]({d['url']}) | {http_code} | {detail} | `{d['status']}` |")

    lines.extend([
        "",
        "## Explore on FinHot",
        "",
    ])
    for label, url in report["landingPages"].items():
        lines.append(f"- [{label}]({url})")
    lines.append("")
    return "\n".join(lines)


def write_atomic(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".finhot-verify-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify FinHot OPML RSS/Atom feeds, llms.txt, and RFC 9727 api-catalog.",
    )
    parser.add_argument("--opml", default=DEFAULT_OPML, help="Path to OPML file (default: repo finhot.opml)")
    parser.add_argument("--feed-url", action="append", default=[], help="Extra feed URL to verify (repeatable)")
    parser.add_argument("--base-url", default=DEFAULT_BASE, help=f"FinHot base URL (default: {DEFAULT_BASE})")
    parser.add_argument("--skip-discovery", action="store_true", help="Skip /llms.txt and /.well-known/api-catalog checks")
    parser.add_argument("--max-age-hours", type=float, default=None, help="Override staleness threshold in hours for all feeds")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="HTTP timeout per request in seconds")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of Markdown")
    parser.add_argument("--out", default=None, help="Write report atomically to this file path")
    parser.add_argument("--strict", action="store_true", help="Exit nonzero on empty or stale feeds in addition to errors")
    parser.add_argument("--no-fail", action="store_true", help="Always exit 0 after printing the report")
    parser.add_argument("--allow-http", action="store_true", help="Allow http:// URLs (for local mock testing only)")
    parser.add_argument("--rewrite-base", action="store_true", help="Rewrite OPML feed hosts to --base-url (for testing)")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.timeout <= 0:
            raise VerificationError("--timeout must be > 0")
        if args.max_age_hours is not None and args.max_age_hours <= 0:
            raise VerificationError("--max-age-hours must be > 0")
        base = validate_base_url(args.base_url, allow_http=args.allow_http)
        specs: List[Dict[str, str]] = []
        if args.feed_url and not os.path.exists(args.opml):
            specs = []
        else:
            specs = parse_opml(args.opml, allow_http=args.allow_http)
        seen = {s["xmlUrl"] for s in specs}
        for raw in args.feed_url:
            validated = validate_url(raw, allow_http=args.allow_http, label="--feed-url")
            if validated not in seen:
                seen.add(validated)
                specs.append({"title": validated, "xmlUrl": validated, "htmlUrl": ""})
        if args.rewrite_base:
            specs = [{**s, "xmlUrl": rewrite_url_base(s["xmlUrl"], base)} for s in specs]
        if len(specs) > MAX_FEEDS:
            raise VerificationError(f"More than {MAX_FEEDS} feeds requested")
    except VerificationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    now = dt.datetime.now(dt.timezone.utc)
    feeds = [
        check_feed(spec, now=now, timeout=args.timeout, override_max_age=args.max_age_hours)
        for spec in specs
    ]
    discovery: List[Dict[str, Any]] = []
    if not args.skip_discovery:
        discovery.append(check_llms(base, "/llms.txt", timeout=args.timeout))
        discovery.append(check_llms(base, "/en/llms.txt", timeout=args.timeout))
        discovery.append(check_api_catalog(base, timeout=args.timeout))

    summary = summarize_counts(feeds, discovery)
    report: Dict[str, Any] = {
        "generatedAt": now.isoformat().replace("+00:00", "Z"),
        "baseUrl": base,
        "summary": summary,
        "feeds": feeds,
        "discovery": discovery,
        "landingPages": landing_links(base),
    }

    output = json.dumps(report, ensure_ascii=False, indent=2) + "\n" if args.json else render_markdown(report)
    if args.out:
        write_atomic(args.out, output)
    else:
        sys.stdout.write(output)

    if args.no_fail:
        return 0
    if summary["error"] > 0:
        return 1
    if args.strict and (summary["empty"] > 0 or summary["stale"] > 0):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Render the latest FinHot daily, weekly, or monthly report as clean Markdown.

Zero dependencies (Python 3.8+ standard library). Calls FinHot's anonymous,
read-only REST API v1 and preserves canonical HTML landing-page links for
attribution and deep linking.
"""

import argparse
import datetime as dt
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_BASE = "https://finhot.wangdada8208.xyz"
USER_AGENT = "finhot-mcp-daily-briefing-example/1.0"

REPORT_ENDPOINTS = {
    "daily": ("/api/v1/dailies/latest", "/api/v1/dailies/{value}"),
    "weekly": ("/api/v1/weeklies/latest", "/api/v1/weeklies/{value}"),
    "monthly": ("/api/v1/monthlies/latest", "/api/v1/monthlies/{value}"),
}

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
WEEK_RE = re.compile(r"^\d{4}-W(?:0[1-9]|[1-4]\d|5[0-3])$")
MONTH_RE = re.compile(r"^\d{4}-(?:0[1-9]|1[0-2])$")


def validate_base_url(base_url: str) -> str:
    parsed = urllib.parse.urlparse(base_url.rstrip("/"))
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"--base-url must be an https:// URL, got: {base_url!r}")
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")


def safe_url(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    text = value.strip()
    parsed = urllib.parse.urlparse(text)
    if parsed.scheme in ("https", "http") and parsed.netloc:
        return text
    return None


def clean_inline(text: Any) -> str:
    if not isinstance(text, str):
        return ""
    return " ".join(text.split())


def md_escape_label(text: Any) -> str:
    return clean_inline(text).replace("[", "\\[").replace("]", "\\]")


def canonical_hub_links(base: str, lang: str) -> Dict[str, str]:
    prefix = "/en" if lang == "en" else ""
    return {
        "home": f"{base}{prefix or '/zh'}",
        "daily": f"{base}{prefix}/daily",
        "weekly": f"{base}{prefix}/weekly",
        "monthly": f"{base}{prefix}/monthly",
        "topics": f"{base}{prefix}/topics",
        "hot": f"{base}{prefix}/hot",
        "agent": f"{base}{prefix}/agent",
    }


def fetch_json(url: str, timeout: int = 20) -> Dict[str, Any]:
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"HTTP {exc.code} from {url}: {body[:200]}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Network error fetching {url}: {exc.reason}") from exc
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object from {url}")
    return data


def build_report_path(kind: str, period: Optional[str]) -> str:
    latest_path, period_template = REPORT_ENDPOINTS[kind]
    if not period:
        return latest_path
    validators = {
        "daily": (DATE_RE, "YYYY-MM-DD"),
        "weekly": (WEEK_RE, "YYYY-WNN"),
        "monthly": (MONTH_RE, "YYYY-MM"),
    }
    pattern, fmt = validators[kind]
    if not pattern.fullmatch(period):
        raise ValueError(f"Invalid --period for {kind}: {period!r} (expected {fmt})")
    return period_template.format(value=urllib.parse.quote(period, safe=""))


def parse_age_hours(generated_at: Optional[str]) -> Optional[float]:
    if not generated_at or not isinstance(generated_at, str):
        return None
    try:
        ts = dt.datetime.fromisoformat(generated_at.replace("Z", "+00:00"))
    except ValueError:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=dt.timezone.utc)
    delta = dt.datetime.now(dt.timezone.utc) - ts.astimezone(dt.timezone.utc)
    return round(delta.total_seconds() / 3600.0, 1)


def extract_report_meta(
    payload: Dict[str, Any], kind: str, lang: str, base: str
) -> Tuple[Dict[str, Any], str, str]:
    report = payload.get("report")
    if not isinstance(report, dict) or not report:
        raise ValueError("Response JSON does not contain a non-empty 'report' object")
    hubs = canonical_hub_links(base, lang)
    period = (
        report.get("date")
        or report.get("week")
        or report.get("month")
        or "latest"
    )
    links = report.get("links") if isinstance(report.get("links"), dict) else {}
    canonical = safe_url(links.get("aihot")) or hubs[kind]
    return report, str(period), canonical


def render_markdown(
    report: Dict[str, Any],
    kind: str,
    period: str,
    canonical: str,
    lang: str,
    base: str,
    max_items: int,
    hot_items: Optional[List[Dict[str, Any]]] = None,
) -> str:
    hubs = canonical_hub_links(base, lang)
    is_zh = lang == "zh"
    kind_labels = {
        "daily": ("每日金融简报", "Daily Brief"),
        "weekly": ("每周金融复盘", "Weekly Review"),
        "monthly": ("月度金融综述", "Monthly Synthesis"),
    }
    kind_label = kind_labels[kind][0 if is_zh else 1]
    generated_at = clean_inline(report.get("generatedAt")) or "unknown"
    age_hours = parse_age_hours(generated_at)

    lines: List[str] = [f"# FinHot {kind_label} ({period})", ""]
    meta_parts = [f"Canonical page: [{canonical}]({canonical})"]
    if generated_at != "unknown":
        age_suffix = f" (~{age_hours}h ago)" if age_hours is not None else ""
        meta_parts.append(f"Generated: `{generated_at}`{age_suffix}")
    lines.append("- " + " · ".join(meta_parts))
    lines.append("")

    lead = report.get("lead")
    if isinstance(lead, dict) and clean_inline(lead.get("title")):
        lines.append("## 导读" if is_zh else "## Lead")
        lines.append(f"**{clean_inline(lead.get('title'))}**")
        para = clean_inline(lead.get("leadParagraph"))
        if para:
            lines.extend(["", para])
        lines.append("")
    elif clean_inline(report.get("headline")):
        lines.append("## 导读" if is_zh else "## Overview")
        lines.append(f"**{clean_inline(report.get('headline'))}**")
        overview = clean_inline(report.get("overview"))
        if overview:
            lines.extend(["", overview])
        lines.append("")

    sections = report.get("sections")
    if isinstance(sections, list):
        for section in sections:
            if not isinstance(section, dict):
                continue
            label = clean_inline(section.get("label")) or (
                "重点" if is_zh else "Highlights"
            )
            items = section.get("items")
            if not isinstance(items, list) or not items:
                continue
            lines.append(f"## {label}")
            sec_summary = clean_inline(section.get("summary"))
            if sec_summary:
                lines.extend([sec_summary, ""])
            shown = items[:max_items] if max_items > 0 else items
            for item in shown:
                if not isinstance(item, dict):
                    continue
                title = clean_inline(item.get("title")) or "(untitled)"
                item_links = (
                    item.get("links") if isinstance(item.get("links"), dict) else {}
                )
                finhot_url = safe_url(item_links.get("aihot"))
                orig_url = safe_url(item_links.get("original"))
                src = item.get("source")
                src_name = (
                    clean_inline(src.get("name")) if isinstance(src, dict) else ""
                )
                title_part = (
                    f"[{md_escape_label(title)}]({finhot_url})"
                    if finhot_url
                    else title
                )
                refs: List[str] = []
                if src_name and orig_url:
                    refs.append(f"[{md_escape_label(src_name)}]({orig_url})")
                elif src_name:
                    refs.append(src_name)
                elif orig_url:
                    refs.append(f"[source]({orig_url})")
                ref_suffix = f" ({', '.join(refs)})" if refs else ""
                lines.append(f"- **{title_part}**{ref_suffix}")
                summary = clean_inline(item.get("summary"))
                if summary:
                    lines.append(f"  {summary}")
            remaining = len(items) - len(shown)
            if remaining > 0:
                more_label = (
                    f"其余 {remaining} 条见完整网页版"
                    if is_zh
                    else f"{remaining} more item(s) on the full web page"
                )
                lines.append(f"- _{more_label}: [{canonical}]({canonical})_")
            lines.append("")

    flashes = report.get("flashes")
    if isinstance(flashes, list) and flashes:
        lines.append("## 快讯速览" if is_zh else "## Flashes")
        shown_flashes = flashes[:max_items] if max_items > 0 else flashes
        for flash in shown_flashes:
            if not isinstance(flash, dict):
                continue
            title = clean_inline(flash.get("title"))
            if not title:
                continue
            f_links = (
                flash.get("links") if isinstance(flash.get("links"), dict) else {}
            )
            finhot_url = safe_url(f_links.get("aihot"))
            orig_url = safe_url(f_links.get("original"))
            src = flash.get("source")
            src_name = clean_inline(src.get("name")) if isinstance(src, dict) else ""
            link_target = finhot_url or orig_url
            head = (
                f"[{md_escape_label(title)}]({link_target})" if link_target else title
            )
            src_suffix = f" — {src_name}" if src_name else ""
            lines.append(f"- {head}{src_suffix}")
        lines.append("")

    if hot_items is not None:
        lines.append("## 当前热门事件" if is_zh else "## Current Hot Topics")
        if not hot_items:
            empty_msg = (
                f"当前窗口暂无热门事件，可访问 [{hubs['hot']}]({hubs['hot']}) 查看最新动态。"
                if is_zh
                else f"No hot topics returned for the current window. Visit [{hubs['hot']}]({hubs['hot']}) for live updates."
            )
            lines.append(empty_msg)
        else:
            for item in hot_items:
                if not isinstance(item, dict):
                    continue
                rank = item.get("rank", "?")
                title = clean_inline(item.get("title")) or "(untitled)"
                story_url = safe_url((item.get("links") or {}).get("story"))
                head = (
                    f"[{md_escape_label(title)}]({story_url})" if story_url else title
                )
                lines.append(f"{rank}. {head}")
        lines.append("")

    lines.append("---")
    if is_zh:
        footer_links = [f"[FinHot {kind_label}]({canonical})"]
        if canonical != hubs["daily"]:
            footer_links.append(f"[每日简报]({hubs['daily']})")
        footer_links.extend([
            f"[金融专题]({hubs['topics']})",
            f"[Agent/MCP 接入]({hubs['agent']})",
        ])
        lines.append("来源：" + " · ".join(footer_links))
        lines.append(
            "> 说明：摘要由 AI 自动生成，可能存在偏差；依赖关键信息前请点击原始来源链接核对。"
        )
    else:
        footer_links = [f"[FinHot {kind_label}]({canonical})"]
        if canonical != hubs["daily"]:
            footer_links.append(f"[Daily Brief]({hubs['daily']})")
        footer_links.extend([
            f"[Topic Hubs]({hubs['topics']})",
            f"[Agent/MCP Guide]({hubs['agent']})",
        ])
        lines.append("Source: " + " · ".join(footer_links))
        lines.append(
            "> Note: Digests are AI-generated and may contain errors. Verify original-source links before relying on any item."
        )
    return "\n".join(lines).rstrip() + "\n"


def atomic_write(path: str, content: str) -> None:
    target = os.path.abspath(path)
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".finhot-briefing-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, target)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Render a FinHot daily, weekly, or monthly report as Markdown with canonical HTML links."
    )
    parser.add_argument(
        "--kind", choices=("daily", "weekly", "monthly"), default="daily"
    )
    parser.add_argument("--lang", choices=("en", "zh"), default="en")
    parser.add_argument(
        "--period",
        help="Optional specific period: YYYY-MM-DD (daily), YYYY-WNN (weekly), or YYYY-MM (monthly).",
    )
    parser.add_argument(
        "--max-items",
        type=int,
        default=5,
        help="Maximum items shown per section and flashes list (0 means all; default 5).",
    )
    parser.add_argument(
        "--with-hot",
        type=int,
        default=0,
        choices=range(0, 11),
        metavar="0-10",
        help="Also append up to N live hot topics from /api/v1/hot-topics.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit compact structured JSON (metadata + canonical URLs + markdown) instead of raw Markdown.",
    )
    parser.add_argument(
        "--out",
        help="Atomically write output to this file path instead of stdout.",
    )
    parser.add_argument(
        "--input-file",
        help="Read report JSON from a local file instead of calling the live API (offline test mode).",
    )
    parser.add_argument(
        "--base-url",
        default=DEFAULT_BASE,
        help=f"Override HTTPS API origin (default: {DEFAULT_BASE}).",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if args.max_items < 0:
        print("Error: --max-items must be >= 0", file=sys.stderr)
        return 2
    try:
        base = validate_base_url(args.base_url)
        if args.input_file:
            with open(args.input_file, "r", encoding="utf-8") as fh:
                payload = json.load(fh)
            if not isinstance(payload, dict):
                raise ValueError("Input JSON must be an object")
        else:
            path = build_report_path(args.kind, args.period)
            url = f"{base}{path}?lang={args.lang}"
            payload = fetch_json(url)

        report, period, canonical = extract_report_meta(payload, args.kind, args.lang, base)

        hot_items: Optional[List[Dict[str, Any]]] = None
        if args.with_hot > 0 and not args.input_file:
            hot_url = f"{base}/api/v1/hot-topics?lang={args.lang}&limit={args.with_hot}&fields=minimal"
            hot_payload = fetch_json(hot_url)
            raw_hot = hot_payload.get("items")
            hot_items = raw_hot if isinstance(raw_hot, list) else []

        md = render_markdown(
            report=report,
            kind=args.kind,
            period=period,
            canonical=canonical,
            lang=args.lang,
            base=base,
            max_items=args.max_items,
            hot_items=hot_items,
        )
        if args.json:
            hubs = canonical_hub_links(base, args.lang)
            out_text = json.dumps(
                {
                    "kind": args.kind,
                    "lang": args.lang,
                    "period": period,
                    "generatedAt": report.get("generatedAt"),
                    "canonicalUrl": canonical,
                    "hubs": hubs,
                    "hotTopicsCount": len(hot_items) if hot_items is not None else None,
                    "markdown": md,
                },
                ensure_ascii=False,
                indent=2,
            ) + "\n"
        else:
            out_text = md

        if args.out:
            atomic_write(args.out, out_text)
        else:
            sys.stdout.write(out_text)
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

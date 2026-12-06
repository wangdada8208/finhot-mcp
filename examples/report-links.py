#!/usr/bin/env python3
"""Print canonical FinHot report links for attribution and deep linking.

Zero dependencies. The public API already returns the human-readable canonical
link for each report in `report.links.aihot`; clients should keep that link with
any copied summary instead of reconstructing URLs themselves.
"""

import json
import urllib.request

BASE = "https://finhot.wangdada8208.xyz"
REPORTS = (
    ("daily", "/api/v1/dailies/latest"),
    ("weekly", "/api/v1/weeklies/latest"),
    ("monthly", "/api/v1/monthlies/latest"),
)


def fetch_json(path: str, lang: str) -> dict:
    req = urllib.request.Request(
        f"{BASE}{path}?lang={lang}",
        headers={"User-Agent": "finhot-mcp-report-links-example/1.0"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    for kind, path in REPORTS:
        row = {"type": kind}
        for lang in ("en", "zh"):
            report = fetch_json(path, lang).get("report") or {}
            row[lang] = {
                "period": report.get("date") or report.get("week") or report.get("month"),
                "title": report.get("headline") or (report.get("lead") or {}).get("title"),
                "canonical": ((report.get("links") or {}).get("aihot")),
            }
        print(json.dumps(row, ensure_ascii=False))


if __name__ == "__main__":
    main()

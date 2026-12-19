#!/usr/bin/env python3
"""Print reciprocal English and Chinese FinHot topic URLs as JSON lines."""
import json
import re
import urllib.request
import xml.etree.ElementTree as ET

BASE = "https://finhot.wangdada8208.xyz"
NS = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9",
      "x": "http://www.w3.org/1999/xhtml"}


def pairs(data):
    root = ET.fromstring(data)
    rows = {}
    for node in root.findall("s:url", NS):
        url = node.findtext("s:loc", namespaces=NS)
        links = node.findall("x:link[@rel='alternate']", NS)
        targets = {a.get("hreflang"): a.get("href") for a in links}
        if url in rows or len(targets) != len(links):
            raise ValueError(f"Duplicate URL or language at {url}")
        rows[url] = targets
    if not rows:
        raise ValueError("Empty or unrecognized topic sitemap")
    result = []
    for url, targets in sorted(rows.items()):
        match = re.fullmatch(re.escape(BASE) + r"/(?:en/)?topics/([a-z0-9-]+)", url or "")
        if not match:
            raise ValueError(f"Unexpected topic URL {url}")
        slug = match.group(1)
        expected = {"en": f"{BASE}/en/topics/{slug}", "zh-CN": f"{BASE}/topics/{slug}"}
        for lang, target in expected.items():
            if targets.get(lang) != target or target not in rows:
                raise ValueError(f"Missing or mismatched {lang} alternate at {url}")
        if url == expected["en"]:
            result.append({"slug": slug, **expected})
    return result


if __name__ == "__main__":
    with urllib.request.urlopen(BASE + "/sitemap-topics.xml", timeout=20) as response:
        topics = pairs(response.read())
    for topic in topics:
        print(json.dumps(topic))

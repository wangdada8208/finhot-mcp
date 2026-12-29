#!/usr/bin/env python3
"""Zero-dependency text encoding, charset, Unicode normalization & typography auditor.

Uses only the Python 3.8+ standard library. Performs a strictly read-only,
bounded, seven-layer audit across HTML, XML (RSS/Atom/Sitemap), REST JSON,
OpenAPI/api-catalog, plain-text discovery files, Agent Markdown, and MCP
(Streamable HTTP) responses:

  1. HTTP charset, in-document declaration & BOM alignment:
     Detects UTF-8/16/32 BOMs, validates HTTP Content-Type charset labels
     against HTML <meta charset> (within first 1024 bytes), XML <?xml encoding>,
     RFC 8259 UTF-8 JSON requirements, and text/markdown charset declarations.
  2. Strict UTF-8 decoding, surrogates, U+FFFD & Mojibake detection:
     Decodes wire bytes strictly (reporting exact byte offsets on failure),
     scans raw JSON for unpaired UTF-16 surrogate escapes, flags U+FFFD
     replacement chars, literal \\uXXXX leaks, and UTF-8-as-Latin-1 / CJK
     mojibake signatures.
  3. Unicode normalization (NFC/NFD/NFKC) & CJK compatibility drift:
     Detects non-NFC combining sequences, Kangxi Radicals (U+2F00..U+2FDF),
     CJK Radicals Supplement (U+2E80..U+2EFF), CJK Compatibility Ideographs
     (U+F900..U+FAFF), fullwidth ASCII alphanumerics, and halfwidth Katakana
     that silently break keyword search and RAG tokenization.
  4. Invisible characters, control chars & Trojan Source Bidi controls:
     Flags C0/C1/DEL control chars, U+2028/U+2029 line/paragraph separators,
     zero-width format chars (U+200B/200C/200D/2060/mid-doc FEFF/00AD/034F/
     180E/2800/3164, allowing valid emoji ZWJ sequences), and Bidi overrides/
     isolates (CVE-2021-42574 / UTS #39) with nesting balance checks.
  5. Line endings, whitespace hygiene & XML 1.0 legal char range:
     Audits CRLF/CR/LF consistency, trailing newlines on plain-text discovery
     files, non-ASCII spaces (NBSP, thin/em/en, ideographic U+3000), trailing
     whitespace lines, strict XML 1.0 parsing (DTD/ENTITY rejected), and
     illegal XML 1.0 character codepoints.
  6. Cross-surface escaping, homoglyph/confusable & bilingual typography:
     Catches leftover HTML entities (&amp;, &nbsp;, &#39;, &amp;amp;) inside
     decoded JSON/Markdown/XML/HTML text, mixed-script Cyrillic/Greek
     homoglyphs inside Latin words/tickers, EN vs ZH punctuation drift,
     CJK-Latin boundary spacing ratios, and URL percent-encoding hygiene
     (lowercase hex, double-encoded %25XX, raw non-ASCII URLs, %60 leaks).
  7. AI Agent / RAG encoding efficiency & cross-surface parity profile:
     Measures bytes-per-codepoint, multibyte/CJK density, JSON ensure_ascii
     (\\uXXXX) wire bloat, NFC/NFKC drift rates, and cross-surface parity for
     the same top hot-topic title across JSON, Agent Markdown, RSS, MCP & HTML.

All network requests are read-only (GET, plus read-only MCP initialize and
tools/call unless --skip-mcp is set). No credentials, cookies, or writes.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from html.parser import HTMLParser
import http.client
import json
import os
import re
import ssl
import sys
import tempfile
import time
import unicodedata
import unittest
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

DEFAULT_BASE_URL = "https://finhot.wangdada8208.xyz"
DEFAULT_DELAY = 0.15
DEFAULT_TIMEOUT = 15.0
USER_AGENT = "finhot-unicode-encoding-hygiene-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

SEVERITY_RANK = {"ERROR": 3, "WARN": 2, "INFO": 1}

# Byte-order marks, ordered longest-first so UTF-32 LE is not shadowed by UTF-16 LE.
BOMS: Tuple[Tuple[bytes, str], ...] = (
    (b"\x00\x00\xfe\xff", "UTF-32 BE BOM"),
    (b"\xff\xfe\x00\x00", "UTF-32 LE BOM"),
    (b"\xef\xbb\xbf", "UTF-8 BOM"),
    (b"\xfe\xff", "UTF-16 BE BOM"),
    (b"\xff\xfe", "UTF-16 LE BOM"),
)

# Canonical charset aliases mapping to lowercase IANA preferred names.
CHARSET_ALIASES: Dict[str, str] = {
    "utf-8": "utf-8",
    "utf8": "utf-8",
    "unicode-1-1-utf-8": "utf-8",
    "iso-8859-1": "iso-8859-1",
    "latin1": "iso-8859-1",
    "latin-1": "iso-8859-1",
    "us-ascii": "us-ascii",
    "ascii": "us-ascii",
    "windows-1252": "windows-1252",
    "cp1252": "windows-1252",
    "gbk": "gbk",
    "gb2312": "gb2312",
    "gb18030": "gb18030",
    "utf-16": "utf-16",
    "utf-16le": "utf-16le",
    "utf-16be": "utf-16be",
}

# Invisible / zero-width / format characters (excluding CR/LF/TAB/ASCII space).
INVISIBLE_CHARS: Dict[int, str] = {
    0x00AD: "SOFT HYPHEN",
    0x034F: "COMBINING GRAPHEME JOINER",
    0x061C: "ARABIC LETTER MARK",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x2060: "WORD JOINER",
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
    0x2800: "BRAILLE PATTERN BLANK",
    0x3164: "HANGUL FILLER",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE / MID-DOC BOM",
}

BIDI_EMBED_PUSH: Dict[int, str] = {
    0x202A: "LRE",
    0x202B: "RLE",
    0x202D: "LRO",
    0x202E: "RLO",
}
BIDI_EMBED_POP = 0x202C  # PDF
BIDI_ISOLATE_PUSH: Dict[int, str] = {
    0x2066: "LRI",
    0x2067: "RLI",
    0x2068: "FSI",
}
BIDI_ISOLATE_POP = 0x2069  # PDI
BIDI_MARKS: Dict[int, str] = {
    0x200E: "LRM",
    0x200F: "RLM",
    0x061C: "ALM",
}

NON_ASCII_SPACES: Dict[int, str] = {
    0x00A0: "NBSP",
    0x1680: "OGHAM SPACE MARK",
    0x2000: "EN QUAD",
    0x2001: "EM QUAD",
    0x2002: "EN SPACE",
    0x2003: "EM SPACE",
    0x2004: "THREE-PER-EM SPACE",
    0x2005: "FOUR-PER-EM SPACE",
    0x2006: "SIX-PER-EM SPACE",
    0x2007: "FIGURE SPACE",
    0x2008: "PUNCTUATION SPACE",
    0x2009: "THIN SPACE",
    0x200A: "HAIR SPACE",
    0x202F: "NARROW NBSP",
    0x205F: "MEDIUM MATH SPACE",
    0x3000: "IDEOGRAPHIC SPACE",
}

# Classic UTF-8-decoded-as-Latin-1/CP1252 and CJK mojibake signatures.
MOJIBAKE_LITERALS: Tuple[str, ...] = (
    "\u951f\u65a4\u62f7",  # 锟斤拷 (UTF-8 replacement decoded as GBK)
    "\u70eb\u70eb\u70eb",  # 烫烫烫
    "\u5c6f\u5c6f\u5c6f",  # 屯屯屯
    "\u00ef\u00bb\u00bf",  # ï»¿ (UTF-8 BOM decoded as Latin-1)
    "\u00e2\u20ac\u2122",  # â€™
    "\u00e2\u20ac\u0153",  # â€œ
    "\u00e2\u20ac\u009d",  # â€\x9d
    "\u00e2\u20ac\u201d",  # â€”
    "\u00e2\u20ac\u201c",  # â€“
    "\u00e2\u20ac\u00a6",  # â€¦
    "\u00c2\u00a0",        # Â\xa0
    "\u00c2\u00b0",        # Â°
    "\u00c2\u00a9",        # Â©
    "\u00c2\u00ae",        # Â®
)

MOJIBAKE_PAIR_RE = re.compile(r"[\u00c2\u00c3][\u0080-\u00bf]")
UNPAIRED_SURROGATE_JSON_RE = re.compile(
    r'(?<!\\)(?:\\\\)*(\\u[dD][89aAbB][0-9a-fA-F]{2})(?!\\u[dD][c-fC-F][0-9a-fA-F]{2})'
    r'|(?<!\\)(?:\\\\)*(?<!\\u[dD][89aAbB][0-9a-fA-F]{2})(\\u[dD][c-fC-F][0-9a-fA-F]{2})'
)
LITERAL_UNICODE_ESCAPE_RE = re.compile(r"\\u[0-9a-fA-F]{4}")
JSON_UNICODE_ESCAPE_RE = re.compile(r'(?<!\\)(?:\\\\)*\\u([0-9a-fA-F]{4})')
XML_DECL_RE = re.compile(rb'^\s*<\?xml\s+([^?>]+)\?>')
XML_ENCODING_RE = re.compile(rb'\bencoding\s*=\s*["\']([^"\']+)["\']', re.I)
XML_DOCTYPE_RE = re.compile(rb'<!\s*(?:DOCTYPE|ENTITY)\b', re.I)
CHARSET_PARAM_RE = re.compile(r';\s*charset\s*=\s*("?)([^";,\s]+)\1', re.I)

ENTITY_LEAK_RE = re.compile(
    r"&(?:amp|lt|gt|quot|apos|nbsp|mdash|ndash|hellip|rsquo|lsquo|rdquo|ldquo|#\d{2,6}|#x[0-9a-fA-F]{2,5});",
    re.I,
)
DOUBLE_ENTITY_RE = re.compile(r"&amp;(?:amp|lt|gt|quot|apos|nbsp|#\d{2,6}|#x[0-9a-fA-F]{2,5});", re.I)
RAW_HTML_TAG_RE = re.compile(r"</?(?:p|br|div|span|a|strong|em|b|i|ul|ol|li|h[1-6]|script|style|table|tr|td)\b[^>]*>", re.I)

# Fullwidth CJK punctuation that normally does not belong in English prose.
CJK_FULLWIDTH_PUNCT_RE = re.compile(r"[\uff0c\u3002\uff1b\uff1a\uff01\uff1f\uff08\uff09\u3010\u3011\u300c\u300d\u300e\u300f\u300a\u300b\u3001]")
# ASCII comma/semicolon/colon/parens directly flanked by Han characters (rough ZH punctuation check).
ZH_ASCII_COMMA_RE = re.compile(r"[\u4e00-\u9fff],[\u4e00-\u9fff]")
ZH_ASCII_SEMI_RE = re.compile(r"[\u4e00-\u9fff];[\u4e00-\u9fff]")
ZH_ASCII_PAREN_RE = re.compile(r"[\u4e00-\u9fff]\([^)]*[\u4e00-\u9fff][^)]*\)")
CJK_LATIN_TIGHT_RE = re.compile(r"[\u4e00-\u9fff][A-Za-z0-9]|[A-Za-z0-9][\u4e00-\u9fff]")
CJK_LATIN_SPACED_RE = re.compile(r"[\u4e00-\u9fff] [A-Za-z0-9]|[A-Za-z0-9] [\u4e00-\u9fff]")
DOUBLE_DASH_RE = re.compile(r"(?<![-!])--(?![->])")
THREE_DOT_RE = re.compile(r"(?<!\.)\.{3}(?!\.)")

URL_EXTRACT_RE = re.compile(r'https?://[^\s<>"\')\]`\u3000-\u303f\uff00-\uffef]+')
PERCENT_ESC_RE = re.compile(r"%([0-9a-fA-F]{2})")
DOUBLE_PERCENT_RE = re.compile(r"%25[0-9a-fA-F]{2}")
MIXED_WORD_RE = re.compile(r"[A-Za-z\u0370-\u03ff\u0400-\u04ff]{2,}")

# Cyrillic/Greek letters visually confusable with ASCII Latin letters.
CONFUSABLE_CHAR_NAMES: Dict[int, str] = {
    0x0410: "CYRILLIC A", 0x0430: "CYRILLIC a",
    0x0412: "CYRILLIC B", 0x0415: "CYRILLIC E", 0x0435: "CYRILLIC e",
    0x041A: "CYRILLIC K", 0x043A: "CYRILLIC k",
    0x041C: "CYRILLIC M", 0x041D: "CYRILLIC H",
    0x041E: "CYRILLIC O", 0x043E: "CYRILLIC o",
    0x0420: "CYRILLIC P", 0x0440: "CYRILLIC p",
    0x0421: "CYRILLIC C", 0x0441: "CYRILLIC c",
    0x0422: "CYRILLIC T", 0x0445: "CYRILLIC x", 0x0425: "CYRILLIC X",
    0x0443: "CYRILLIC y", 0x0456: "CYRILLIC i", 0x0406: "CYRILLIC I",
    0x0455: "CYRILLIC s", 0x0405: "CYRILLIC S",
    0x0458: "CYRILLIC j", 0x0408: "CYRILLIC J",
    0x0391: "GREEK ALPHA", 0x0392: "GREEK BETA", 0x0395: "GREEK EPSILON",
    0x0396: "GREEK ZETA", 0x0397: "GREEK ETA", 0x0399: "GREEK IOTA",
    0x039A: "GREEK KAPPA", 0x039C: "GREEK MU", 0x039D: "GREEK NU",
    0x039F: "GREEK OMICRON", 0x03A1: "GREEK RHO", 0x03A4: "GREEK TAU",
    0x03A5: "GREEK UPSILON", 0x03A7: "GREEK CHI",
    0x03BF: "GREEK omicron", 0x03B1: "GREEK alpha",
}


@dataclass
class Finding:
    layer: str
    severity: str
    code: str
    surface: str
    message: str
    evidence: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "layer": self.layer,
            "severity": self.severity,
            "code": self.code,
            "surface": self.surface,
            "message": self.message,
            "evidence": self.evidence,
        }


@dataclass
class SurfaceSpec:
    name: str
    path: str
    kind: str  # "html" | "xml" | "json" | "markdown" | "text" | "mcp"
    lang: str  # "en" | "zh" | "neutral"
    optional: bool = False
    mcp_payload: Optional[Dict[str, Any]] = None


@dataclass
class HttpResponse:
    url: str
    status: int
    headers: Dict[str, str]
    body: bytes
    error: str = ""

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "")


@dataclass
class SurfaceMetrics:
    name: str
    path: str
    kind: str
    lang: str
    status: int
    wire_bytes: int = 0
    bom: str = ""
    http_charset: str = ""
    doc_charset: str = ""
    strict_utf8: bool = True
    codepoints: int = 0
    utf8_bytes_per_cp: float = 0.0
    multibyte_ratio: float = 0.0
    cjk_ratio: float = 0.0
    nfc_delta_chars: int = 0
    nfkc_suspicious_delta: int = 0
    kangxi_or_compat_chars: int = 0
    fullwidth_alnum_chars: int = 0
    invisible_chars: int = 0
    control_chars: int = 0
    bidi_chars: int = 0
    replacement_chars: int = 0
    mojibake_hits: int = 0
    json_unicode_escapes: int = 0
    json_escape_overhead_bytes: int = 0
    entity_leaks: int = 0
    raw_html_leaks: int = 0
    homoglyph_words: int = 0
    line_endings: str = ""
    non_ascii_spaces: int = 0
    url_count: int = 0
    percent_encoded_urls: int = 0
    raw_non_ascii_urls: int = 0
    cjk_latin_tight: int = 0
    cjk_latin_spaced: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "path": self.path,
            "kind": self.kind,
            "lang": self.lang,
            "status": self.status,
            "wire_bytes": self.wire_bytes,
            "bom": self.bom,
            "http_charset": self.http_charset,
            "doc_charset": self.doc_charset,
            "strict_utf8": self.strict_utf8,
            "codepoints": self.codepoints,
            "utf8_bytes_per_cp": round(self.utf8_bytes_per_cp, 3),
            "multibyte_ratio": round(self.multibyte_ratio, 4),
            "cjk_ratio": round(self.cjk_ratio, 4),
            "nfc_delta_chars": self.nfc_delta_chars,
            "nfkc_suspicious_delta": self.nfkc_suspicious_delta,
            "kangxi_or_compat_chars": self.kangxi_or_compat_chars,
            "fullwidth_alnum_chars": self.fullwidth_alnum_chars,
            "invisible_chars": self.invisible_chars,
            "control_chars": self.control_chars,
            "bidi_chars": self.bidi_chars,
            "replacement_chars": self.replacement_chars,
            "mojibake_hits": self.mojibake_hits,
            "json_unicode_escapes": self.json_unicode_escapes,
            "json_escape_overhead_bytes": self.json_escape_overhead_bytes,
            "entity_leaks": self.entity_leaks,
            "raw_html_leaks": self.raw_html_leaks,
            "homoglyph_words": self.homoglyph_words,
            "line_endings": self.line_endings,
            "non_ascii_spaces": self.non_ascii_spaces,
            "url_count": self.url_count,
            "percent_encoded_urls": self.percent_encoded_urls,
            "raw_non_ascii_urls": self.raw_non_ascii_urls,
            "cjk_latin_tight": self.cjk_latin_tight,
            "cjk_latin_spaced": self.cjk_latin_spaced,
        }


# ---------------------------------------------------------------------------
# Helpers: charset, BOM, HTML parsing, XML validation, text classification
# ---------------------------------------------------------------------------

def detect_bom(raw: bytes) -> Tuple[str, int]:
    for sig, label in BOMS:
        if raw.startswith(sig):
            return label, len(sig)
    return "", 0


def normalize_charset(label: str) -> str:
    low = label.strip().strip('"').strip("'").lower()
    return CHARSET_ALIASES.get(low, low)


def parse_http_charset(content_type: str) -> str:
    if not content_type:
        return ""
    m = CHARSET_PARAM_RE.search(content_type)
    return m.group(2).strip() if m else ""


def parse_xml_encoding(raw: bytes) -> Tuple[bool, str]:
    m = XML_DECL_RE.match(raw)
    if not m:
        return False, ""
    attrs = m.group(1)
    em = XML_ENCODING_RE.search(attrs)
    if not em:
        return True, ""
    return True, em.group(1).decode("ascii", errors="replace").strip()


class HtmlMetaAndTextParser(HTMLParser):
    """Extracts meta charset declarations, visible text, and href/src URLs."""

    def __init__(self, raw_bytes: bytes) -> None:
        super().__init__(convert_charrefs=False)
        self.raw_bytes = raw_bytes
        self.meta_charsets: List[Tuple[str, int]] = []  # (charset, approx_byte_offset)
        self.text_chunks: List[str] = []
        self.urls: List[str] = []
        self.skip_depth = 0
        self.raw_entity_texts: List[str] = []
        self._line_offsets: List[int] = [0]
        idx = 0
        while True:
            nxt = raw_bytes.find(b"\n", idx)
            if nxt == -1:
                break
            self._line_offsets.append(nxt + 1)
            idx = nxt + 1

    def _approx_byte_offset(self) -> int:
        lineno, col = self.getpos()
        if 1 <= lineno <= len(self._line_offsets):
            return self._line_offsets[lineno - 1] + col
        return -1

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t in ("script", "style", "noscript", "template"):
            self.skip_depth += 1
        if t == "meta":
            offset = self._approx_byte_offset()
            if "charset" in attr_map and attr_map["charset"].strip():
                self.meta_charsets.append((attr_map["charset"].strip(), offset))
            if attr_map.get("http-equiv", "").strip().lower() == "content-type":
                cs = parse_http_charset(attr_map.get("content", ""))
                if cs:
                    self.meta_charsets.append((cs, offset))
        for key in ("href", "src"):
            val = attr_map.get(key, "").strip()
            if val and (val.startswith("http://") or val.startswith("https://") or val.startswith("/")):
                self.urls.append(val)

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t == "meta":
            offset = self._approx_byte_offset()
            if "charset" in attr_map and attr_map["charset"].strip():
                self.meta_charsets.append((attr_map["charset"].strip(), offset))
            if attr_map.get("http-equiv", "").strip().lower() == "content-type":
                cs = parse_http_charset(attr_map.get("content", ""))
                if cs:
                    self.meta_charsets.append((cs, offset))
        for key in ("href", "src"):
            val = attr_map.get(key, "").strip()
            if val and (val.startswith("http://") or val.startswith("https://") or val.startswith("/")):
                self.urls.append(val)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in ("script", "style", "noscript", "template") and self.skip_depth > 0:
            self.skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self.skip_depth == 0:
            self.text_chunks.append(data)
            if DOUBLE_ENTITY_RE.search(data):
                self.raw_entity_texts.append(data)

    def handle_entityref(self, name: str) -> None:
        if self.skip_depth == 0:
            import html as _html
            self.text_chunks.append(_html.unescape(f"&{name};"))

    def handle_charref(self, name: str) -> None:
        if self.skip_depth == 0:
            import html as _html
            self.text_chunks.append(_html.unescape(f"&#{name};"))


def extract_html_double_entities(raw_text: str) -> List[str]:
    """Detect double-escaped HTML entities inside visible HTML body (outside scripts/styles)."""
    stripped = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", " ", raw_text, flags=re.I | re.S)
    stripped = re.sub(r"<[^>]+>", " ", stripped)
    return DOUBLE_ENTITY_RE.findall(stripped)


def is_cjk_char(cp: int) -> bool:
    return (
        0x4E00 <= cp <= 0x9FFF
        or 0x3400 <= cp <= 0x4DBF
        or 0x20000 <= cp <= 0x2A6DF
        or 0x3040 <= cp <= 0x30FF
        or 0xAC00 <= cp <= 0xD7AF
    )


def is_kangxi_or_compat(cp: int) -> bool:
    return (
        0x2E80 <= cp <= 0x2FDF
        or 0xF900 <= cp <= 0xFAFF
        or 0x2F800 <= cp <= 0x2FA1F
    )


def is_fullwidth_alnum(cp: int) -> bool:
    return (
        0xFF10 <= cp <= 0xFF19
        or 0xFF21 <= cp <= 0xFF3A
        or 0xFF41 <= cp <= 0xFF5A
    )


def is_halfwidth_katakana(cp: int) -> bool:
    return 0xFF65 <= cp <= 0xFF9F


def is_xml10_legal(cp: int) -> bool:
    return (
        cp in (0x09, 0x0A, 0x0D)
        or 0x20 <= cp <= 0xD7FF
        or 0xE000 <= cp <= 0xFFFD
        or 0x10000 <= cp <= 0x10FFFF
    )


def snippet(text: str, idx: int, radius: int = 24) -> str:
    start = max(0, idx - radius)
    end = min(len(text), idx + radius)
    s = text[start:end].replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    return repr(s)


def _is_valid_emoji_zwj(text: str, idx: int) -> bool:
    """Heuristic: treat U+200D as benign when flanked by emoji/presentation/skin-tone codepoints."""
    if idx == 0 or idx + 1 >= len(text):
        return False
    prev_cp = ord(text[idx - 1])
    next_cp = ord(text[idx + 1])

    def _emojiish(cp: int) -> bool:
        return (
            cp in (0xFE0F, 0x20E3)
            or 0x1F1E6 <= cp <= 0x1FAFF
            or 0x2600 <= cp <= 0x27BF
            or 0x2B00 <= cp <= 0x2BFF
        )

    return _emojiish(prev_cp) and _emojiish(next_cp)


def collect_json_strings(obj: Any, path: str = "$") -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((path, obj))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            out.extend(collect_json_strings(item, f"{path}[{i}]"))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.append((f"{path}.<key:{k}>", str(k)))
            out.extend(collect_json_strings(v, f"{path}.{k}"))
    return out


def analyze_line_endings(text: str) -> Tuple[str, int, int, int]:
    crlf = text.count("\r\n")
    no_crlf = text.replace("\r\n", "")
    lone_cr = no_crlf.count("\r")
    lone_lf = no_crlf.count("\n")
    parts: List[str] = []
    if lone_lf:
        parts.append(f"LF={lone_lf}")
    if crlf:
        parts.append(f"CRLF={crlf}")
    if lone_cr:
        parts.append(f"CR={lone_cr}")
    return (", ".join(parts) if parts else "none"), lone_lf, crlf, lone_cr


# ---------------------------------------------------------------------------
# Seven-Layer Audit Engine
# ---------------------------------------------------------------------------

def audit_surface(spec: SurfaceSpec, resp: HttpResponse) -> Tuple[SurfaceMetrics, List[Finding], Dict[str, Any]]:
    """Run layers 1-7 on a single fetched surface response."""
    metrics = SurfaceMetrics(
        name=spec.name,
        path=spec.path,
        kind=spec.kind,
        lang=spec.lang,
        status=resp.status,
        wire_bytes=len(resp.body),
    )
    findings: List[Finding] = []
    extracted: Dict[str, Any] = {"titles": [], "parsed_json": None}

    if resp.error:
        sev = "INFO" if spec.optional else "ERROR"
        findings.append(Finding("L1-transport", sev, "FETCH_ERROR", spec.name, f"Request failed: {resp.error}"))
        return metrics, findings, extracted

    if resp.status != 200:
        sev = "INFO" if (spec.optional and resp.status in (404, 405)) else "WARN"
        findings.append(Finding("L1-transport", sev, "NON_200_STATUS", spec.name, f"Expected HTTP 200, got {resp.status}"))
        return metrics, findings, extracted

    raw = resp.body
    bom_label, bom_len = detect_bom(raw)
    metrics.bom = bom_label
    http_cs_raw = parse_http_charset(resp.content_type)
    metrics.http_charset = http_cs_raw
    http_cs_norm = normalize_charset(http_cs_raw) if http_cs_raw else ""

    # --- Layer 1: Charset, BOM & in-document declarations ---
    if bom_label:
        if spec.kind == "json":
            findings.append(Finding("L1-charset", "ERROR", "JSON_BOM_FORBIDDEN", spec.name, f"RFC 8259 §8.1 forbids {bom_label} in JSON", bom_label))
        else:
            findings.append(Finding("L1-charset", "WARN", "BOM_PRESENT", spec.name, f"Unexpected {bom_label} at byte 0", bom_label))

    if http_cs_raw and http_cs_norm != "utf-8":
        findings.append(Finding("L1-charset", "ERROR", "NON_UTF8_HTTP_CHARSET", spec.name, f"HTTP Content-Type advertises non-UTF-8 charset '{http_cs_raw}'", resp.content_type))
    elif not http_cs_raw:
        if spec.kind in ("html", "markdown", "text"):
            findings.append(Finding("L1-charset", "WARN", "MISSING_HTTP_CHARSET", spec.name, f"HTTP Content-Type omits charset=utf-8 ({resp.content_type or 'missing'})", resp.content_type))
        elif spec.kind == "xml":
            findings.append(Finding("L1-charset", "INFO", "XML_HTTP_CHARSET_OMITTED", spec.name, f"HTTP Content-Type omits charset parameter ({resp.content_type})", resp.content_type))
    elif http_cs_raw.lower() != "utf-8":
        findings.append(Finding("L1-charset", "INFO", "NON_CANONICAL_CHARSET_LABEL", spec.name, f"Non-canonical charset alias '{http_cs_raw}' (prefer 'utf-8')", resp.content_type))

    if spec.kind == "xml":
        has_decl, xml_enc = parse_xml_encoding(raw[bom_len:])
        metrics.doc_charset = xml_enc
        if xml_enc:
            xml_norm = normalize_charset(xml_enc)
            if xml_norm != "utf-8":
                findings.append(Finding("L1-charset", "ERROR", "NON_UTF8_XML_ENCODING", spec.name, f"XML declaration specifies '{xml_enc}'", f"encoding={xml_enc}"))
            if http_cs_norm and xml_norm != http_cs_norm:
                findings.append(Finding("L1-charset", "ERROR", "CHARSET_HEADER_DOC_MISMATCH", spec.name, f"HTTP charset '{http_cs_raw}' conflicts with XML encoding '{xml_enc}'"))
        elif not has_decl:
            findings.append(Finding("L1-charset", "INFO", "XML_DECL_OMITTED", spec.name, "XML declaration omitted (defaults to UTF-8 per XML 1.0)"))

    # --- Layer 2: Strict UTF-8 decoding, surrogates, U+FFFD & Mojibake ---
    payload = raw[bom_len:]
    try:
        decoded = payload.decode("utf-8", errors="strict")
        metrics.strict_utf8 = True
    except UnicodeDecodeError as exc:
        metrics.strict_utf8 = False
        ctx = payload[max(0, exc.start - 12):min(len(payload), exc.end + 12)].hex(" ")
        findings.append(Finding("L2-encoding", "ERROR", "INVALID_UTF8_SEQUENCE", spec.name, f"Invalid UTF-8 at byte {exc.start}: {exc.reason}", ctx))
        decoded = payload.decode("utf-8", errors="replace")

    visible_text = decoded
    urls: List[str] = []
    json_strings: List[Tuple[str, str]] = []

    if spec.kind == "html":
        hp = HtmlMetaAndTextParser(payload)
        try:
            hp.feed(decoded)
        except Exception as exc:
            findings.append(Finding("L2-encoding", "WARN", "HTML_PARSE_WARN", spec.name, f"HTMLParser error: {exc}"))
        if hp.meta_charsets:
            metrics.doc_charset = ", ".join(cs for cs, _ in hp.meta_charsets)
            norms = {normalize_charset(cs) for cs, _ in hp.meta_charsets}
            if len(norms) > 1:
                findings.append(Finding("L1-charset", "ERROR", "HTML_CONFLICTING_META_CHARSET", spec.name, f"Conflicting <meta charset> declarations: {metrics.doc_charset}"))
            for cs, off in hp.meta_charsets:
                if normalize_charset(cs) != "utf-8":
                    findings.append(Finding("L1-charset", "ERROR", "NON_UTF8_META_CHARSET", spec.name, f"HTML <meta charset> is '{cs}'"))
                if http_cs_norm and normalize_charset(cs) != http_cs_norm:
                    findings.append(Finding("L1-charset", "ERROR", "CHARSET_HEADER_DOC_MISMATCH", spec.name, f"HTTP charset '{http_cs_raw}' conflicts with HTML meta charset '{cs}'"))
                if off > 1024:
                    findings.append(Finding("L1-charset", "WARN", "HTML_META_CHARSET_LATE", spec.name, f"<meta charset='{cs}'> appears at byte ~{off} (> 1024-byte prescan window)"))
        else:
            findings.append(Finding("L1-charset", "WARN", "HTML_MISSING_META_CHARSET", spec.name, "HTML lacks <meta charset=\"utf-8\"> in document head"))
        visible_text = " ".join(hp.text_chunks)
        urls = hp.urls
        dbl = extract_html_double_entities(decoded)
        if dbl:
            metrics.entity_leaks += len(dbl)
            findings.append(Finding("L6-hygiene", "WARN", "HTML_DOUBLE_ESCAPED_ENTITY", spec.name, f"Found {len(dbl)} double-escaped HTML entit(y/ies)", ", ".join(sorted(set(dbl))[:6])))

    elif spec.kind == "xml":
        if XML_DOCTYPE_RE.search(payload):
            findings.append(Finding("L5-xml", "ERROR", "XML_DOCTYPE_OR_ENTITY", spec.name, "XML contains DOCTYPE or ENTITY declaration (XXE/parser risk)"))
        illegal_xml: List[str] = []
        for idx, ch in enumerate(decoded):
            cp = ord(ch)
            if not is_xml10_legal(cp):
                illegal_xml.append(f"U+{cp:04X}@{idx}")
                if len(illegal_xml) >= 5:
                    break
        if illegal_xml:
            findings.append(Finding("L5-xml", "ERROR", "XML10_ILLEGAL_CHAR", spec.name, f"Found illegal XML 1.0 character(s): {', '.join(illegal_xml)}", illegal_xml[0]))
        try:
            root = ET.fromstring(payload)
            chunks: List[str] = []
            for elem in root.iter():
                tag_local = elem.tag.split("}")[-1].lower()
                if elem.text:
                    chunks.append(elem.text)
                    if tag_local == "title" and elem.text.strip():
                        extracted["titles"].append(elem.text.strip())
                    if tag_local in ("loc", "link") and elem.text.strip().startswith(("http://", "https://")):
                        urls.append(elem.text.strip())
                for k, v in elem.attrib.items():
                    if k.lower() in ("href", "url") and v.startswith(("http://", "https://")):
                        urls.append(v)
            visible_text = "\n".join(chunks)
            # Distinguish RSS HTML-fragment elements (<description>/<encoded>) from plain-text tags.
            xml_entity_examples: List[str] = []
            xml_double_entities: List[str] = []
            for elem in root.iter():
                tag_local = elem.tag.split("}")[-1].lower()
                txt = elem.text or ""
                if not txt:
                    continue
                dbl_hits = DOUBLE_ENTITY_RE.findall(txt)
                if dbl_hits:
                    metrics.entity_leaks += len(dbl_hits)
                    xml_double_entities.extend(dbl_hits[:4])
                elif tag_local not in ("description", "encoded", "content", "summary"):
                    ent_hits = ENTITY_LEAK_RE.findall(txt)
                    if ent_hits:
                        metrics.entity_leaks += len(ent_hits)
                        if len(xml_entity_examples) < 4:
                            xml_entity_examples.append(f"<{tag_local}>={ent_hits[0]}")
                if tag_local not in ("description", "encoded", "content", "summary") and RAW_HTML_TAG_RE.search(txt):
                    metrics.raw_html_leaks += 1
            if xml_double_entities:
                findings.append(Finding("L6-hygiene", "WARN", "XML_DOUBLE_ESCAPED_ENTITY", spec.name, f"Found {len(xml_double_entities)} double-escaped XML entit(y/ies)", ", ".join(sorted(set(xml_double_entities))[:6])))
            if xml_entity_examples:
                findings.append(Finding("L6-hygiene", "WARN", "XML_ENTITY_LEFTOVER", spec.name, f"Found leftover HTML entity in plain-text XML element(s)", "; ".join(xml_entity_examples)))
            root_local = root.tag.split("}")[-1].lower()
            if "atom" in spec.name and root_local != "feed":
                findings.append(Finding("L5-xml", "WARN", "XML_ROOT_MISMATCH", spec.name, f"Atom route returned <{root_local}> instead of <feed>", f"root=<{root_local}>"))
        except ET.ParseError as exc:
            findings.append(Finding("L5-xml", "ERROR", "XML_PARSE_ERROR", spec.name, f"XML well-formedness error: {exc}"))

    elif spec.kind in ("json", "mcp"):
        # Scan raw JSON for unpaired UTF-16 surrogates and ensure_ascii \uXXXX bloat.
        surr = [m.group(1) or m.group(2) for m in UNPAIRED_SURROGATE_JSON_RE.finditer(decoded)]
        if surr:
            findings.append(Finding("L2-encoding", "ERROR", "JSON_UNPAIRED_SURROGATE", spec.name, f"Found {len(surr)} unpaired UTF-16 surrogate escape(s)", ", ".join(surr[:5])))
        esc_matches = JSON_UNICODE_ESCAPE_RE.findall(decoded)
        metrics.json_unicode_escapes = len(esc_matches)
        overhead = 0
        for hx in esc_matches:
            cp = int(hx, 16)
            if 0x0080 <= cp <= 0x07FF:
                overhead += 6 - 2
            elif 0x0800 <= cp <= 0xFFFF:
                overhead += 6 - 3
            elif cp >= 0x20:
                overhead += 6 - 1
        metrics.json_escape_overhead_bytes = overhead
        if len(esc_matches) >= 20:
            findings.append(Finding("L7-efficiency", "WARN", "JSON_ENSURE_ASCII_BLOAT", spec.name, f"JSON escapes {len(esc_matches)} codepoints as \\uXXXX (+{overhead} extra wire bytes vs raw UTF-8)", f"escapes={len(esc_matches)}, overhead={overhead}B"))
        elif len(esc_matches) > 0:
            findings.append(Finding("L7-efficiency", "INFO", "JSON_UNICODE_ESCAPES", spec.name, f"JSON contains {len(esc_matches)} \\uXXXX escape(s) (+{overhead} B vs raw UTF-8)", f"escapes={len(esc_matches)}"))

        # Parse JSON (or SSE-framed MCP response).
        json_body = decoded
        if spec.kind == "mcp" and "data:" in decoded and not decoded.lstrip().startswith("{"):
            data_lines = [ln[5:].strip() for ln in decoded.splitlines() if ln.startswith("data:") and ln[5:].strip()]
            if data_lines:
                json_body = data_lines[-1]
        try:
            parsed = json.loads(json_body)
            extracted["parsed_json"] = parsed
            json_strings = collect_json_strings(parsed)
            visible_text = "\n".join(val for _, val in json_strings)
            urls = [val for _, val in json_strings if val.startswith(("http://", "https://"))]
            # Check leftover entities & raw HTML inside JSON string fields.
            entity_examples: List[str] = []
            html_examples: List[str] = []
            lit_u_examples: List[str] = []
            for jpath, jval in json_strings:
                ents = ENTITY_LEAK_RE.findall(jval)
                if ents:
                    metrics.entity_leaks += len(ents)
                    if len(entity_examples) < 4:
                        entity_examples.append(f"{jpath}={ents[0]}")
                if RAW_HTML_TAG_RE.search(jval):
                    metrics.raw_html_leaks += 1
                    if len(html_examples) < 4:
                        html_examples.append(jpath)
                if LITERAL_UNICODE_ESCAPE_RE.search(jval):
                    if len(lit_u_examples) < 4:
                        lit_u_examples.append(f"{jpath}:{LITERAL_UNICODE_ESCAPE_RE.search(jval).group(0)}")
            if entity_examples:
                findings.append(Finding("L6-hygiene", "WARN", "JSON_ENTITY_LEFTOVER", spec.name, f"Found {metrics.entity_leaks} HTML entity leftover(s) inside JSON strings", "; ".join(entity_examples)))
            if html_examples:
                findings.append(Finding("L6-hygiene", "INFO", "JSON_RAW_HTML_TAG", spec.name, f"Found {metrics.raw_html_leaks} JSON string field(s) containing raw HTML tags", "; ".join(html_examples)))
            if lit_u_examples:
                findings.append(Finding("L2-encoding", "WARN", "LITERAL_UNICODE_ESCAPE", spec.name, f"Decoded JSON string contains literal \\uXXXX text", "; ".join(lit_u_examples)))
        except json.JSONDecodeError as exc:
            findings.append(Finding("L2-encoding", "ERROR", "JSON_PARSE_ERROR", spec.name, f"Invalid JSON: {exc}"))

    else:  # markdown | text
        urls = URL_EXTRACT_RE.findall(decoded)
        ents = ENTITY_LEAK_RE.findall(decoded)
        if ents:
            metrics.entity_leaks += len(ents)
            findings.append(Finding("L6-hygiene", "WARN", "TEXT_ENTITY_LEFTOVER", spec.name, f"Found {len(ents)} HTML entity leftover(s) in {spec.kind}", ", ".join(sorted(set(ents))[:6])))
        lits = LITERAL_UNICODE_ESCAPE_RE.findall(decoded)
        if lits:
            findings.append(Finding("L2-encoding", "WARN", "LITERAL_UNICODE_ESCAPE", spec.name, f"Found {len(lits)} literal \\uXXXX escape(s) in {spec.kind}", ", ".join(sorted(set(lits))[:6])))

    # Replacement char & Mojibake scan on visible text.
    repl_idxs = [i for i, ch in enumerate(visible_text) if ch == "\ufffd"]
    metrics.replacement_chars = len(repl_idxs)
    if repl_idxs:
        findings.append(Finding("L2-encoding", "ERROR", "REPLACEMENT_CHAR_UFFFD", spec.name, f"Found {len(repl_idxs)} U+FFFD replacement character(s)", snippet(visible_text, repl_idxs[0])))

    moji_hits: List[str] = []
    for lit in MOJIBAKE_LITERALS:
        if lit in visible_text:
            moji_hits.append(repr(lit))
    pair_matches = MOJIBAKE_PAIR_RE.findall(visible_text)
    if pair_matches:
        moji_hits.extend(sorted(set(pair_matches))[:5])
    metrics.mojibake_hits = len(moji_hits)
    if moji_hits:
        findings.append(Finding("L2-encoding", "ERROR", "MOJIBAKE_SIGNATURE", spec.name, f"Detected {len(moji_hits)} potential mojibake pattern(s)", ", ".join(moji_hits[:6])))

    # --- Layer 3: Unicode normalization & CJK compatibility drift ---
    nfc_text = unicodedata.normalize("NFC", visible_text)
    if nfc_text != visible_text:
        # Approximate delta at character granularity via diffing codepoints.
        delta = abs(len(visible_text) - len(nfc_text))
        if delta == 0:
            delta = sum(1 for a, b in zip(visible_text, nfc_text) if a != b)
        metrics.nfc_delta_chars = delta
        first_diff = next((i for i, (a, b) in enumerate(zip(visible_text, nfc_text)) if a != b), 0)
        findings.append(Finding("L3-normalization", "WARN", "NON_NFC_TEXT", spec.name, f"Visible text is not in Unicode NFC form (delta={delta} chars)", snippet(visible_text, first_diff)))

    kangxi_hits: List[str] = []
    fullwidth_hits: List[str] = []
    halfwidth_kana_hits: List[str] = []
    kangxi_count = 0
    fullwidth_count = 0
    nfkc_suspicious = 0
    for i, ch in enumerate(visible_text):
        cp = ord(ch)
        if is_kangxi_or_compat(cp):
            nfkc_suspicious += 1
            kangxi_count += 1
            if len(kangxi_hits) < 6:
                kangxi_hits.append(f"U+{cp:04X}({ch}->{unicodedata.normalize('NFKC', ch)})")
        elif is_fullwidth_alnum(cp):
            nfkc_suspicious += 1
            fullwidth_count += 1
            if len(fullwidth_hits) < 6:
                fullwidth_hits.append(f"U+{cp:04X}({ch})")
        elif is_halfwidth_katakana(cp):
            nfkc_suspicious += 1
            if len(halfwidth_kana_hits) < 6:
                halfwidth_kana_hits.append(f"U+{cp:04X}({ch})")
    metrics.kangxi_or_compat_chars = kangxi_count
    metrics.fullwidth_alnum_chars = fullwidth_count
    metrics.nfkc_suspicious_delta = nfkc_suspicious
    if kangxi_hits:
        findings.append(Finding("L3-normalization", "WARN", "KANGXI_OR_COMPAT_IDEOGRAPH", spec.name, f"Found Kangxi radical / CJK compatibility ideograph(s) (breaks exact search/RAG)", ", ".join(kangxi_hits)))
    if fullwidth_hits:
        findings.append(Finding("L3-normalization", "INFO", "FULLWIDTH_ALNUM_CHARS", spec.name, f"Found fullwidth ASCII alphanumeric char(s)", ", ".join(fullwidth_hits)))
    if halfwidth_kana_hits:
        findings.append(Finding("L3-normalization", "INFO", "HALFWIDTH_KATAKANA", spec.name, f"Found halfwidth Katakana char(s)", ", ".join(halfwidth_kana_hits)))

    # --- Layer 4: Invisible, control & Trojan Source Bidi controls ---
    ctrl_hits: List[str] = []
    invis_hits: List[str] = []
    ls_ps_hits: List[str] = []
    bidi_hits: List[str] = []
    embed_depth = 0
    iso_depth = 0
    bidi_unbalanced = False

    for i, ch in enumerate(visible_text):
        cp = ord(ch)
        if cp <= 0x1F and cp not in (0x09, 0x0A, 0x0D) or 0x7F <= cp <= 0x9F:
            ctrl_hits.append(f"U+{cp:04X}")
        elif cp in (0x2028, 0x2029):
            ls_ps_hits.append(f"U+{cp:04X}")
        elif cp in INVISIBLE_CHARS:
            if cp == 0x200D and _is_valid_emoji_zwj(visible_text, i):
                continue
            invis_hits.append(f"U+{cp:04X}({INVISIBLE_CHARS[cp]})")
        if cp in BIDI_EMBED_PUSH:
            embed_depth += 1
            bidi_hits.append(f"U+{cp:04X}({BIDI_EMBED_PUSH[cp]})")
        elif cp == BIDI_EMBED_POP:
            if embed_depth == 0:
                bidi_unbalanced = True
            else:
                embed_depth -= 1
            bidi_hits.append("U+202C(PDF)")
        elif cp in BIDI_ISOLATE_PUSH:
            iso_depth += 1
            bidi_hits.append(f"U+{cp:04X}({BIDI_ISOLATE_PUSH[cp]})")
        elif cp == BIDI_ISOLATE_POP:
            if iso_depth == 0:
                bidi_unbalanced = True
            else:
                iso_depth -= 1
            bidi_hits.append("U+2069(PDI)")
        elif cp in BIDI_MARKS:
            bidi_hits.append(f"U+{cp:04X}({BIDI_MARKS[cp]})")

    if embed_depth != 0 or iso_depth != 0:
        bidi_unbalanced = True

    metrics.control_chars = len(ctrl_hits)
    metrics.invisible_chars = len(invis_hits)
    metrics.bidi_chars = len(bidi_hits)

    if ctrl_hits:
        findings.append(Finding("L4-controls", "ERROR", "CONTROL_CHARS_PRESENT", spec.name, f"Found {len(ctrl_hits)} non-whitespace C0/C1 control char(s)", ", ".join(sorted(set(ctrl_hits))[:6])))
    if ls_ps_hits:
        findings.append(Finding("L4-controls", "WARN", "LINE_PARAGRAPH_SEPARATOR", spec.name, f"Found {len(ls_ps_hits)} U+2028/U+2029 separator(s)", ", ".join(sorted(set(ls_ps_hits)))))
    if invis_hits:
        findings.append(Finding("L4-controls", "WARN", "INVISIBLE_FORMAT_CHARS", spec.name, f"Found {len(invis_hits)} invisible/zero-width format char(s)", ", ".join(sorted(set(invis_hits))[:6])))
    if bidi_hits:
        sev = "ERROR" if bidi_unbalanced else "WARN"
        findings.append(Finding("L4-controls", sev, "BIDI_CONTROLS_PRESENT", spec.name, f"Found {len(bidi_hits)} Bidi control char(s) (unbalanced={bidi_unbalanced})", ", ".join(sorted(set(bidi_hits))[:6])))

    # --- Layer 5: Line endings & whitespace hygiene ---
    le_summary, lone_lf, crlf, lone_cr = analyze_line_endings(decoded)
    metrics.line_endings = le_summary
    if lone_cr > 0:
        findings.append(Finding("L5-whitespace", "WARN", "BARE_CR_LINE_ENDING", spec.name, f"Found {lone_cr} bare CR (\\r) line ending(s)", le_summary))
    if crlf > 0 and lone_lf > 0:
        findings.append(Finding("L5-whitespace", "WARN", "MIXED_LINE_ENDINGS", spec.name, f"Mixed CRLF and LF line endings ({le_summary})", le_summary))
    if spec.kind == "text" and decoded and not decoded.endswith("\n"):
        findings.append(Finding("L5-whitespace", "INFO", "MISSING_TRAILING_NEWLINE", spec.name, "Plain-text discovery file omits trailing LF newline"))

    non_ascii_sp: Dict[str, int] = {}
    for ch in visible_text:
        cp = ord(ch)
        if cp in NON_ASCII_SPACES:
            lbl = NON_ASCII_SPACES[cp]
            non_ascii_sp[lbl] = non_ascii_sp.get(lbl, 0) + 1
    metrics.non_ascii_spaces = sum(non_ascii_sp.values())
    if non_ascii_sp:
        ev = ", ".join(f"{k}={v}" for k, v in sorted(non_ascii_sp.items()))
        findings.append(Finding("L5-whitespace", "INFO", "NON_ASCII_SPACES", spec.name, f"Found {metrics.non_ascii_spaces} non-ASCII space character(s)", ev))

    if spec.kind in ("text", "markdown"):
        trailing_ws = sum(1 for ln in decoded.splitlines() if ln.endswith((" ", "\t")) and not (spec.kind == "markdown" and ln.endswith("  ") and not ln.endswith("   ")))
        if trailing_ws > 0:
            findings.append(Finding("L5-whitespace", "INFO", "TRAILING_WHITESPACE_LINES", spec.name, f"{trailing_ws} line(s) carry trailing whitespace"))

    # --- Layer 6: Homoglyphs, bilingual typography & URL percent-encoding ---
    homoglyphs: List[str] = []
    for m in MIXED_WORD_RE.finditer(visible_text):
        word = m.group(0)
        has_latin = any("a" <= c.lower() <= "z" for c in word)
        conf_chars = [CONFUSABLE_CHAR_NAMES[ord(c)] for c in word if ord(c) in CONFUSABLE_CHAR_NAMES]
        if has_latin and conf_chars:
            homoglyphs.append(f"{word!r} ({conf_chars[0]})")
    metrics.homoglyph_words = len(homoglyphs)
    if homoglyphs:
        findings.append(Finding("L6-hygiene", "ERROR", "MIXED_SCRIPT_HOMOGLYPH", spec.name, f"Found {len(homoglyphs)} mixed-script Latin+Cyrillic/Greek word(s)", ", ".join(sorted(set(homoglyphs))[:5])))

    if spec.lang == "en":
        fw_punct = CJK_FULLWIDTH_PUNCT_RE.findall(visible_text)
        if fw_punct:
            findings.append(Finding("L6-hygiene", "INFO", "EN_FULLWIDTH_PUNCTUATION", spec.name, f"English surface contains {len(fw_punct)} CJK fullwidth punctuation char(s)", "".join(sorted(set(fw_punct))[:10])))
    elif spec.lang == "zh":
        zh_ascii_c = len(ZH_ASCII_COMMA_RE.findall(visible_text))
        zh_ascii_s = len(ZH_ASCII_SEMI_RE.findall(visible_text))
        zh_ascii_p = len(ZH_ASCII_PAREN_RE.findall(visible_text))
        if zh_ascii_c or zh_ascii_s or zh_ascii_p:
            findings.append(Finding("L6-hygiene", "INFO", "ZH_ASCII_PUNCTUATION_IN_HAN", spec.name, f"Chinese prose contains ASCII punctuation flanked by Han chars (comma={zh_ascii_c}, semi={zh_ascii_s}, paren={zh_ascii_p})"))

    dd = len(DOUBLE_DASH_RE.findall(visible_text))
    td = len(THREE_DOT_RE.findall(visible_text))
    if (dd >= 5 or td >= 5) and spec.kind in ("html", "markdown", "json"):
        findings.append(Finding("L6-hygiene", "INFO", "ASCII_TYPOGRAPHY_FALLBACKS", spec.name, f"ASCII typography markers detected (double-dash={dd}, three-dot={td})"))

    tight = len(CJK_LATIN_TIGHT_RE.findall(visible_text))
    spaced = len(CJK_LATIN_SPACED_RE.findall(visible_text))
    metrics.cjk_latin_tight = tight
    metrics.cjk_latin_spaced = spaced

    # URL percent-encoding hygiene.
    unique_urls = list(dict.fromkeys(urls))
    metrics.url_count = len(unique_urls)
    raw_non_ascii_urls: List[str] = []
    lower_hex_urls: List[str] = []
    double_pct_urls: List[str] = []
    bad_pct_urls: List[str] = []
    pct_count = 0
    for u in unique_urls:
        if "%" in u:
            pct_count += 1
        if any(ord(c) > 0x7F for c in u):
            raw_non_ascii_urls.append(u[:80])
        hexes = PERCENT_ESC_RE.findall(u)
        if any(hx != hx.upper() for hx in hexes):
            lower_hex_urls.append(u[:80])
        if DOUBLE_PERCENT_RE.search(u):
            double_pct_urls.append(u[:80])
        if "%60" in u.lower() or u.endswith("%20"):
            bad_pct_urls.append(u[:80])
    metrics.percent_encoded_urls = pct_count
    metrics.raw_non_ascii_urls = len(raw_non_ascii_urls)
    if raw_non_ascii_urls:
        findings.append(Finding("L6-urls", "WARN", "RAW_NON_ASCII_URL", spec.name, f"{len(raw_non_ascii_urls)} URL(s) contain raw unencoded non-ASCII characters", raw_non_ascii_urls[0]))
    if lower_hex_urls:
        findings.append(Finding("L6-urls", "INFO", "LOWERCASE_PERCENT_ENCODING", spec.name, f"{len(lower_hex_urls)} URL(s) use lowercase percent-encoding (RFC 3986 prefers uppercase)", lower_hex_urls[0]))
    if double_pct_urls:
        findings.append(Finding("L6-urls", "WARN", "DOUBLE_PERCENT_ENCODING", spec.name, f"{len(double_pct_urls)} URL(s) appear double percent-encoded (%25XX)", double_pct_urls[0]))
    if bad_pct_urls:
        findings.append(Finding("L6-urls", "WARN", "MALFORMED_PERCENT_TOKEN", spec.name, f"{len(bad_pct_urls)} URL(s) contain stray %60 backtick or trailing %20", bad_pct_urls[0]))

    # --- Layer 7: AI Agent / RAG Encoding Efficiency Profile ---
    cp_count = len(visible_text)
    metrics.codepoints = cp_count
    if cp_count > 0:
        vis_bytes = len(visible_text.encode("utf-8", errors="replace"))
        metrics.utf8_bytes_per_cp = vis_bytes / cp_count
        multibyte = sum(1 for ch in visible_text if ord(ch) >= 0x80)
        cjk = sum(1 for ch in visible_text if is_cjk_char(ord(ch)))
        metrics.multibyte_ratio = multibyte / cp_count
        metrics.cjk_ratio = cjk / cp_count

    return metrics, findings, extracted


# ---------------------------------------------------------------------------
# HTTP Client (Read-Only, Stdlib Only)
# ---------------------------------------------------------------------------

def fetch_http(
    base_url: str,
    spec: SurfaceSpec,
    timeout: float,
    delay: float,
) -> HttpResponse:
    if delay > 0:
        time.sleep(delay)
    url = urllib.parse.urljoin(base_url.rstrip("/") + "/", spec.path.lstrip("/"))
    headers = {
        "User-Agent": USER_AGENT,
        "Accept-Encoding": "identity",
    }
    data: Optional[bytes] = None
    method = "GET"
    if spec.mcp_payload is not None:
        method = "POST"
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json, text/event-stream"
        data = json.dumps(spec.mcp_payload, ensure_ascii=False).encode("utf-8")
    elif spec.kind == "json":
        headers["Accept"] = "application/json"
    elif spec.kind == "markdown":
        headers["Accept"] = "text/markdown, text/plain;q=0.9, */*;q=0.1"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read()
            return HttpResponse(url=url, status=resp.status, headers=hdrs, body=body)
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        body = exc.read() if exc.fp else b""
        return HttpResponse(url=url, status=exc.code, headers=hdrs, body=body)
    except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError) as exc:
        return HttpResponse(url=url, status=0, headers={}, body=b"", error=str(exc))


# ---------------------------------------------------------------------------
# Cross-Surface Parity Checks
# ---------------------------------------------------------------------------

def build_default_surfaces() -> List[SurfaceSpec]:
    return [
        # Plain-text discovery
        SurfaceSpec("robots_txt", "/robots.txt", "text", "neutral"),
        SurfaceSpec("llms_txt_zh", "/llms.txt", "markdown", "zh"),
        SurfaceSpec("llms_txt_en", "/en/llms.txt", "markdown", "en"),
        SurfaceSpec("llms_full_en", "/en/llms-full.txt", "markdown", "en"),
        SurfaceSpec("security_txt", "/.well-known/security.txt", "text", "en"),
        # XML feeds & sitemap
        SurfaceSpec("sitemap_xml", "/sitemap.xml", "xml", "neutral"),
        SurfaceSpec("rss_zh", "/rss.xml", "xml", "zh"),
        SurfaceSpec("rss_en", "/en/rss.xml", "xml", "en"),
        SurfaceSpec("atom_en", "/en/atom.xml", "xml", "en", optional=True),
        SurfaceSpec("opml_en", "/en/opml.xml", "xml", "en", optional=True),
        # REST JSON API v1 & well-known JSON
        SurfaceSpec("openapi_json", "/openapi-v1.json", "json", "en"),
        SurfaceSpec("api_catalog", "/.well-known/api-catalog", "json", "en"),
        SurfaceSpec("api_hot_en", "/api/v1/hot-topics?lang=en", "json", "en"),
        SurfaceSpec("api_hot_zh", "/api/v1/hot-topics?lang=zh", "json", "zh"),
        SurfaceSpec("api_items_en", "/api/v1/items?lang=en&limit=20", "json", "en"),
        SurfaceSpec("api_items_zh", "/api/v1/items?lang=zh&limit=20", "json", "zh"),
        SurfaceSpec("api_daily_en", "/api/v1/dailies/latest?lang=en", "json", "en"),
        SurfaceSpec("api_daily_zh", "/api/v1/dailies/latest?lang=zh", "json", "zh"),
        # Agent Markdown
        SurfaceSpec("agent_index_en", "/api/v1/agent?lang=en", "markdown", "en"),
        SurfaceSpec("agent_index_zh", "/api/v1/agent?lang=zh", "markdown", "zh"),
        SurfaceSpec("agent_hot_en", "/api/v1/agent/hot?lang=en", "markdown", "en"),
        SurfaceSpec("agent_hot_zh", "/api/v1/agent/hot?lang=zh", "markdown", "zh"),
        SurfaceSpec("agent_daily_en", "/api/v1/agent/daily?lang=en", "markdown", "en"),
        SurfaceSpec("agent_daily_zh", "/api/v1/agent/daily?lang=zh", "markdown", "zh"),
        # Bilingual HTML SSR
        SurfaceSpec("html_home_en", "/en", "html", "en"),
        SurfaceSpec("html_home_zh", "/zh", "html", "zh"),
        SurfaceSpec("html_hot_en", "/en/hot", "html", "en"),
        SurfaceSpec("html_hot_zh", "/hot", "html", "zh"),
        SurfaceSpec("html_daily_en", "/en/daily", "html", "en"),
        SurfaceSpec("html_daily_zh", "/daily", "html", "zh"),
        SurfaceSpec("html_agent_en", "/en/agent", "html", "en"),
        SurfaceSpec("html_agent_zh", "/agent", "html", "zh"),
        # Streamable HTTP MCP (read-only JSON-RPC calls)
        SurfaceSpec(
            "mcp_init",
            "/api/mcp",
            "mcp",
            "neutral",
            mcp_payload={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "unicode-hygiene-audit", "version": "1.0"},
                },
            },
        ),
        SurfaceSpec(
            "mcp_hot_en",
            "/api/mcp",
            "mcp",
            "en",
            mcp_payload={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "finhot_get_hot_topics", "arguments": {"limit": 5, "lang": "en"}},
            },
        ),
        SurfaceSpec(
            "mcp_hot_zh",
            "/api/mcp",
            "mcp",
            "zh",
            mcp_payload={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "finhot_get_hot_topics", "arguments": {"limit": 5, "lang": "zh"}},
            },
        ),
    ]


def check_cross_surface_parity(
    extracted_by_name: Dict[str, Dict[str, Any]],
    responses_by_name: Dict[str, HttpResponse],
) -> Tuple[List[Finding], Dict[str, Any]]:
    """Compare the top hot-topic title across REST JSON, Agent Markdown, MCP, and HTML."""
    findings: List[Finding] = []
    parity_summary: Dict[str, Any] = {}

    for lang in ("en", "zh"):
        api_data = extracted_by_name.get(f"api_hot_{lang}", {}).get("parsed_json")
        if not isinstance(api_data, dict):
            continue
        topics = api_data.get("topics") or api_data.get("items") or api_data.get("data") or []
        if not isinstance(topics, list) or not topics:
            continue
        top = topics[0] if isinstance(topics[0], dict) else {}
        top_title = str(top.get("title") or "").strip()
        if not top_title:
            continue
        nfc_title = unicodedata.normalize("NFC", top_title)
        checks: Dict[str, bool] = {}

        for surf_name in (f"agent_hot_{lang}", f"mcp_hot_{lang}", f"html_hot_{lang}"):
            resp = responses_by_name.get(surf_name)
            if not resp or resp.status != 200:
                continue
            body_text = resp.body.decode("utf-8", errors="replace")
            if surf_name.startswith("mcp_"):
                try:
                    data_str = body_text
                    if "data:" in body_text and not body_text.lstrip().startswith("{"):
                        lines = [ln[5:].strip() for ln in body_text.splitlines() if ln.startswith("data:") and ln[5:].strip()]
                        if lines:
                            data_str = lines[-1]
                    parsed = json.loads(data_str)
                    body_text = json.dumps(parsed, ensure_ascii=False)
                except Exception:
                    pass
            # Direct substring or NFC substring match.
            matched = (top_title in body_text) or (nfc_title in unicodedata.normalize("NFC", body_text))
            checks[surf_name] = matched
            if not matched:
                # Check if HTML-entity-escaped title matches instead (encoding drift signal).
                import html as _html
                if _html.escape(top_title, quote=True) in body_text or _html.escape(top_title, quote=False) in body_text:
                    checks[surf_name] = True
                else:
                    findings.append(
                        Finding(
                            "L7-parity",
                            "INFO",
                            "CROSS_SURFACE_TITLE_DRIFT",
                            surf_name,
                            f"Top {lang.upper()} hot-topic title from API not matched verbatim on {surf_name}",
                            top_title[:60],
                        )
                    )
        parity_summary[lang] = {"top_title": top_title, "matched_surfaces": checks}
    return findings, parity_summary


def pick_sample_story_id(extracted_by_name: Dict[str, Dict[str, Any]]) -> str:
    for key in ("api_hot_en", "api_hot_zh"):
        data = extracted_by_name.get(key, {}).get("parsed_json")
        if not isinstance(data, dict):
            continue
        topics = data.get("topics") or data.get("items") or data.get("data") or []
        if isinstance(topics, list):
            for t in topics:
                if isinstance(t, dict):
                    sid = str(t.get("storyId") or t.get("publicId") or t.get("public_id") or "").strip()
                    if sid:
                        return sid
                    links = t.get("links")
                    if isinstance(links, dict):
                        story_url = str(links.get("story") or "")
                        m = re.search(r"/story/([A-Za-z0-9-]+)", story_url)
                        if m:
                            return m.group(1)
    return ""


# ---------------------------------------------------------------------------
# Report Rendering (JSON & Markdown)
# ---------------------------------------------------------------------------

def summarize_findings(findings: Sequence[Finding]) -> Dict[str, int]:
    counts = {"ERROR": 0, "WARN": 0, "INFO": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def render_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# Unicode, Charset, Normalization & Bilingual Typography Audit",
        "",
        f"- **Base URL:** `{report['base_url']}`",
        f"- **Surfaces audited:** {s['surfaces_ok']} OK / {s['surfaces_total']} total ({s['wire_bytes']:,} B wire)",
        f"- **Elapsed:** {s['elapsed_seconds']:.2f}s",
        f"- **Findings:** `{s['counts']['ERROR']}` ERROR · `{s['counts']['WARN']}` WARN · `{s['counts']['INFO']}` INFO",
        "",
        "## Surface Scorecard",
        "",
        "| Surface | Kind | Lang | HTTP | Wire B | BOM | HTTP/Doc Charset | B/CP | Multibyte | NFCΔ | Invis/Ctrl/Bidi | Entities | \\uXXXX | Line Endings |",
        "|---|---|---|---:|---:|---|---|---:|---:|---:|---|---:|---:|---|",
    ]
    for m in report["metrics"]:
        cs = f"{m['http_charset'] or '-'}/{m['doc_charset'] or '-'}"
        icb = f"{m['invisible_chars']}/{m['control_chars']}/{m['bidi_chars']}"
        lines.append(
            f"| `{m['name']}` | {m['kind']} | {m['lang']} | {m['status']} | {m['wire_bytes']:,} "
            f"| {m['bom'] or '-'} | `{cs}` | {m['utf8_bytes_per_cp']:.2f} "
            f"| {m['multibyte_ratio']*100:.1f}% | {m['nfc_delta_chars']} | {icb} "
            f"| {m['entity_leaks']} | {m['json_unicode_escapes']} | {m['line_endings']} |"
        )
    lines.extend(["", "## Findings", ""])
    if not report["findings"]:
        lines.append("No findings recorded.")
    else:
        lines.append("| Severity | Layer | Code | Surface | Message | Evidence |")
        lines.append("|---|---|---|---|---|---|")
        for f in report["findings"]:
            ev = str(f["evidence"]).replace("|", "\\|")[:80]
            msg = str(f["message"]).replace("|", "\\|")
            lines.append(f"| **{f['severity']}** | `{f['layer']}` | `{f['code']}` | `{f['surface']}` | {msg} | `{ev}` |")
    return "\n".join(lines) + "\n"


def atomic_write(path: str, content: str) -> None:
    if path == "-":
        sys.stdout.write(content)
        return
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".ueha_", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Offline Unit Tests (--self-test, zero network calls)
# ---------------------------------------------------------------------------

class SelfTests(unittest.TestCase):
    def _resp(self, body: bytes, ct: str = "text/plain; charset=utf-8", status: int = 200) -> HttpResponse:
        return HttpResponse(url="https://example.test/x", status=status, headers={"content-type": ct}, body=body)

    def test_01_bom_detection_longest_first(self) -> None:
        self.assertEqual(detect_bom(b"\xff\xfe\x00\x00abc"), ("UTF-32 LE BOM", 4))
        self.assertEqual(detect_bom(b"\x00\x00\xfe\xffabc"), ("UTF-32 BE BOM", 4))
        self.assertEqual(detect_bom(b"\xef\xbb\xbfabc"), ("UTF-8 BOM", 3))
        self.assertEqual(detect_bom(b"\xff\xfeabc"), ("UTF-16 LE BOM", 2))
        self.assertEqual(detect_bom(b"abc"), ("", 0))

    def test_02_json_bom_forbidden(self) -> None:
        spec = SurfaceSpec("j", "/x.json", "json", "en")
        _, findings, _ = audit_surface(spec, self._resp(b'\xef\xbb\xbf{"ok":true}', "application/json; charset=utf-8"))
        self.assertTrue(any(f.code == "JSON_BOM_FORBIDDEN" and f.severity == "ERROR" for f in findings))

    def test_03_html_meta_charset_mismatch_and_late(self) -> None:
        spec = SurfaceSpec("h", "/en", "html", "en")
        pad = " " * 1100
        html = f"<!doctype html><html><head>{pad}<meta charset=\"iso-8859-1\"></head><body>Hi</body></html>".encode("utf-8")
        _, findings, _ = audit_surface(spec, self._resp(html, "text/html; charset=utf-8"))
        codes = {f.code for f in findings}
        self.assertIn("NON_UTF8_META_CHARSET", codes)
        self.assertIn("CHARSET_HEADER_DOC_MISMATCH", codes)
        self.assertIn("HTML_META_CHARSET_LATE", codes)

    def test_04_xml_encoding_mismatch_and_dtd_rejection(self) -> None:
        spec = SurfaceSpec("x", "/rss.xml", "xml", "en")
        xml = b'<?xml version="1.0" encoding="ISO-8859-1"?><!DOCTYPE rss><rss><channel><title>A</title></channel></rss>'
        _, findings, _ = audit_surface(spec, self._resp(xml, "application/rss+xml; charset=utf-8"))
        codes = {f.code for f in findings}
        self.assertIn("NON_UTF8_XML_ENCODING", codes)
        self.assertIn("CHARSET_HEADER_DOC_MISMATCH", codes)
        self.assertIn("XML_DOCTYPE_OR_ENTITY", codes)

    def test_05_invalid_utf8_bytes_strict_offset(self) -> None:
        spec = SurfaceSpec("t", "/a.txt", "text", "en")
        _, findings, _ = audit_surface(spec, self._resp(b"hello \xff\xfe world\n"))
        self.assertTrue(any(f.code == "INVALID_UTF8_SEQUENCE" and "byte 6" in f.message for f in findings))

    def test_06_mojibake_and_replacement_char(self) -> None:
        spec = SurfaceSpec("m", "/m.md", "markdown", "en")
        text = "Caf\u00c3\u00a9 price \u00e2\u20ac\u201d bad \ufffd char"
        _, findings, _ = audit_surface(spec, self._resp(text.encode("utf-8"), "text/markdown; charset=utf-8"))
        codes = {f.code for f in findings}
        self.assertIn("MOJIBAKE_SIGNATURE", codes)
        self.assertIn("REPLACEMENT_CHAR_UFFFD", codes)

    def test_07_nfc_nfd_and_kangxi_radicals(self) -> None:
        spec = SurfaceSpec("m", "/m.md", "markdown", "zh")
        # Decomposed e + combining acute + Kangxi radical U+2F00 (一) + fullwidth A (U+FF21)
        text = "cafe\u0301 \u2f00 \uff21"
        metrics, findings, _ = audit_surface(spec, self._resp(text.encode("utf-8"), "text/markdown; charset=utf-8"))
        codes = {f.code for f in findings}
        self.assertIn("NON_NFC_TEXT", codes)
        self.assertIn("KANGXI_OR_COMPAT_IDEOGRAPH", codes)
        self.assertIn("FULLWIDTH_ALNUM_CHARS", codes)
        self.assertGreater(metrics.nfc_delta_chars, 0)

    def test_08_invisible_and_control_chars(self) -> None:
        spec = SurfaceSpec("t", "/t.txt", "text", "en")
        text = "ok\u200bword\x07bell\u2028sep\n"
        _, findings, _ = audit_surface(spec, self._resp(text.encode("utf-8")))
        codes = {f.code for f in findings}
        self.assertIn("INVISIBLE_FORMAT_CHARS", codes)
        self.assertIn("CONTROL_CHARS_PRESENT", codes)
        self.assertIn("LINE_PARAGRAPH_SEPARATOR", codes)

    def test_09_emoji_zwj_allowed(self) -> None:
        spec = SurfaceSpec("t", "/emoji.txt", "text", "en")
        # Family / tech emoji ZWJ sequence: U+1F469 U+200D U+1F4BB
        text = "Dev \U0001f469\u200d\U0001f4bb live\n"
        metrics, findings, _ = audit_surface(spec, self._resp(text.encode("utf-8")))
        self.assertEqual(metrics.invisible_chars, 0)
        self.assertFalse(any(f.code == "INVISIBLE_FORMAT_CHARS" for f in findings))

    def test_10_trojan_source_bidi_unbalanced_is_error(self) -> None:
        spec = SurfaceSpec("m", "/b.md", "markdown", "en")
        text = "if admin \u202e\u2066check\u2069"  # unclosed RLO
        _, findings, _ = audit_surface(spec, self._resp(text.encode("utf-8"), "text/markdown; charset=utf-8"))
        bidi = [f for f in findings if f.code == "BIDI_CONTROLS_PRESENT"]
        self.assertEqual(len(bidi), 1)
        self.assertEqual(bidi[0].severity, "ERROR")
        self.assertIn("unbalanced=True", bidi[0].message)

    def test_11_mixed_line_endings_and_trailing_newline(self) -> None:
        spec = SurfaceSpec("t", "/robots.txt", "text", "neutral")
        _, findings, _ = audit_surface(spec, self._resp(b"User-agent: *\r\nAllow: /\nNoEnd"))
        codes = {f.code for f in findings}
        self.assertIn("MIXED_LINE_ENDINGS", codes)
        self.assertIn("MISSING_TRAILING_NEWLINE", codes)

    def test_12_json_ensure_ascii_bloat_and_unpaired_surrogate(self) -> None:
        spec = SurfaceSpec("j", "/j.json", "json", "zh")
        payload = '{"items":[' + ",".join(f'"\\u91d1\\u878d\\u70ed\\u699c{i}"' for i in range(6)) + '],"bad":"\\uD800"}'
        metrics, findings, _ = audit_surface(spec, self._resp(payload.encode("ascii"), "application/json; charset=utf-8"))
        codes = {f.code for f in findings}
        self.assertIn("JSON_ENSURE_ASCII_BLOAT", codes)
        self.assertIn("JSON_UNPAIRED_SURROGATE", codes)
        self.assertEqual(metrics.json_unicode_escapes, 25)
        self.assertGreater(metrics.json_escape_overhead_bytes, 0)

    def test_13_json_entity_leftover_and_raw_html(self) -> None:
        spec = SurfaceSpec("j", "/j.json", "json", "en")
        raw = json.dumps({"title": "S&amp;P 500 &mdash; rally", "summary": "<p>Breaking news</p>"}).encode("utf-8")
        metrics, findings, _ = audit_surface(spec, self._resp(raw, "application/json; charset=utf-8"))
        codes = {f.code for f in findings}
        self.assertIn("JSON_ENTITY_LEFTOVER", codes)
        self.assertIn("JSON_RAW_HTML_TAG", codes)
        self.assertEqual(metrics.entity_leaks, 2)
        self.assertEqual(metrics.raw_html_leaks, 1)

    def test_14_homoglyph_detection_cyrillic_in_latin(self) -> None:
        spec = SurfaceSpec("m", "/h.md", "markdown", "en")
        # Cyrillic 'А' (U+0410) inside AAPL
        text = "Ticker \u0410APL rose 3% today."
        metrics, findings, _ = audit_surface(spec, self._resp(text.encode("utf-8"), "text/markdown; charset=utf-8"))
        self.assertEqual(metrics.homoglyph_words, 1)
        self.assertTrue(any(f.code == "MIXED_SCRIPT_HOMOGLYPH" and f.severity == "ERROR" for f in findings))

    def test_15_url_percent_encoding_hygiene(self) -> None:
        spec = SurfaceSpec("m", "/u.md", "markdown", "en")
        text = (
            "Links: https://example.test/a%2fb "
            "https://example.test/c%2520d "
            "https://example.test/\u91d1\u878d "
            "https://example.test/bad%60"
        )
        _, findings, _ = audit_surface(spec, self._resp(text.encode("utf-8"), "text/markdown; charset=utf-8"))
        codes = {f.code for f in findings}
        self.assertIn("LOWERCASE_PERCENT_ENCODING", codes)
        self.assertIn("DOUBLE_PERCENT_ENCODING", codes)
        self.assertIn("RAW_NON_ASCII_URL", codes)
        self.assertIn("MALFORMED_PERCENT_TOKEN", codes)

    def test_16_bilingual_punctuation_and_clean_html_baseline(self) -> None:
        spec_en = SurfaceSpec("en", "/en", "html", "en")
        html_en = b'<!doctype html><html><head><meta charset="utf-8"></head><body>Hello\xef\xbc\x8cworld!</body></html>'
        _, f_en, _ = audit_surface(spec_en, self._resp(html_en, "text/html; charset=utf-8"))
        self.assertTrue(any(f.code == "EN_FULLWIDTH_PUNCTUATION" for f in f_en))
        self.assertFalse(any(f.severity == "ERROR" for f in f_en))

        spec_zh = SurfaceSpec("zh", "/zh", "html", "zh")
        html_zh = '<!doctype html><html><head><meta charset="utf-8"></head><body>央行降息,市场上涨</body></html>'.encode("utf-8")
        _, f_zh, _ = audit_surface(spec_zh, self._resp(html_zh, "text/html; charset=utf-8"))
        self.assertTrue(any(f.code == "ZH_ASCII_PUNCTUATION_IN_HAN" for f in f_zh))

    def test_17_cjk_punctuation_stops_url_extraction(self) -> None:
        spec = SurfaceSpec("m", "/agent", "markdown", "zh")
        text = "参考金融热榜（https://finhot.wangdada8208.xyz）以及 https://finhot.wangdada8208.xyz/api/v1/agent/daily，不要换一天"
        metrics, findings, _ = audit_surface(spec, self._resp(text.encode("utf-8"), "text/markdown; charset=utf-8"))
        self.assertEqual(metrics.raw_non_ascii_urls, 0)
        self.assertFalse(any(f.code == "RAW_NON_ASCII_URL" for f in findings))

    def test_18_rss_html_fragment_vs_double_escape_and_story_id(self) -> None:
        spec_ok = SurfaceSpec("rss_en", "/en/rss.xml", "xml", "en")
        xml_ok = b'<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>S&amp;P 500</title><description>&lt;p&gt;S&amp;amp;P &amp;apos;s&lt;/p&gt;</description></item></channel></rss>'
        m_ok, f_ok, _ = audit_surface(spec_ok, self._resp(xml_ok, "application/rss+xml; charset=utf-8"))
        self.assertEqual(m_ok.entity_leaks, 0)
        self.assertFalse(any(f.code in ("XML_DOUBLE_ESCAPED_ENTITY", "XML_ENTITY_LEFTOVER") for f in f_ok))

        spec_atom = SurfaceSpec("atom_en", "/en/atom.xml", "xml", "en")
        m_atom, f_atom, _ = audit_surface(spec_atom, self._resp(xml_ok, "application/rss+xml; charset=utf-8"))
        self.assertTrue(any(f.code == "XML_ROOT_MISMATCH" for f in f_atom))

        sid = pick_sample_story_id({"api_hot_en": {"parsed_json": {"items": [{"id": "item1", "storyId": "uuid-1234"}]}}})
        self.assertEqual(sid, "uuid-1234")


def run_self_tests() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTests)
    runner = unittest.TextTestRunner(verbosity=2)
    res = runner.run(suite)
    return 0 if res.wasSuccessful() else 1


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Zero-dependency seven-layer text encoding, charset, Unicode normalization & typography auditor."
    )
    ap.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"Base URL to audit (default: {DEFAULT_BASE_URL})")
    ap.add_argument("--delay", type=float, default=DEFAULT_DELAY, help=f"Polite delay in seconds between requests (default: {DEFAULT_DELAY})")
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"HTTP timeout in seconds (default: {DEFAULT_TIMEOUT})")
    ap.add_argument("--skip-mcp", action="store_true", help="Skip read-only Streamable HTTP MCP probes")
    ap.add_argument("--skip-story-sample", action="store_true", help="Skip dynamically sampled story EN/ZH routes")
    ap.add_argument("--json", dest="json_out", default="", help="Write JSON report to file path, or '-' for stdout")
    ap.add_argument("--md", dest="md_out", default="", help="Write Markdown report to file path, or '-' for stdout")
    ap.add_argument("--fail-on", choices=("error", "warn", "none"), default="error", help="Exit non-zero threshold (default: error)")
    ap.add_argument("--self-test", action="store_true", help="Run offline unit tests (zero network calls)")
    args = ap.parse_args(argv)

    if args.self_test:
        return run_self_tests()

    started = time.monotonic()
    surfaces = build_default_surfaces()
    if args.skip_mcp:
        surfaces = [s for s in surfaces if s.kind != "mcp"]

    all_metrics: List[SurfaceMetrics] = []
    all_findings: List[Finding] = []
    extracted_by_name: Dict[str, Dict[str, Any]] = {}
    responses_by_name: Dict[str, HttpResponse] = {}
    wire_bytes = 0
    surfaces_ok = 0

    for spec in surfaces:
        resp = fetch_http(args.base_url, spec, timeout=args.timeout, delay=args.delay)
        responses_by_name[spec.name] = resp
        wire_bytes += len(resp.body)
        if resp.status == 200 and not resp.error:
            surfaces_ok += 1
        metrics, findings, extracted = audit_surface(spec, resp)
        all_metrics.append(metrics)
        all_findings.extend(findings)
        extracted_by_name[spec.name] = extracted

    # Optionally sample top live story across API + HTML (EN & ZH).
    sampled_story_id = ""
    if not args.skip_story_sample:
        sampled_story_id = pick_sample_story_id(extracted_by_name)
        if sampled_story_id:
            story_specs = [
                SurfaceSpec("api_story_en", f"/api/v1/stories/{sampled_story_id}?lang=en", "json", "en", optional=True),
                SurfaceSpec("api_story_zh", f"/api/v1/stories/{sampled_story_id}?lang=zh", "json", "zh", optional=True),
                SurfaceSpec("html_story_en", f"/en/story/{sampled_story_id}", "html", "en", optional=True),
                SurfaceSpec("html_story_zh", f"/story/{sampled_story_id}", "html", "zh", optional=True),
            ]
            for spec in story_specs:
                resp = fetch_http(args.base_url, spec, timeout=args.timeout, delay=args.delay)
                responses_by_name[spec.name] = resp
                wire_bytes += len(resp.body)
                if resp.status == 200 and not resp.error:
                    surfaces_ok += 1
                metrics, findings, extracted = audit_surface(spec, resp)
                all_metrics.append(metrics)
                all_findings.extend(findings)
                extracted_by_name[spec.name] = extracted

    parity_findings, parity_summary = check_cross_surface_parity(extracted_by_name, responses_by_name)
    all_findings.extend(parity_findings)

    all_findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.layer, f.code, f.surface))
    counts = summarize_findings(all_findings)
    elapsed = time.monotonic() - started

    report: Dict[str, Any] = {
        "tool": "unicode-encoding-hygiene-audit",
        "base_url": args.base_url,
        "sampled_story_id": sampled_story_id,
        "summary": {
            "surfaces_total": len(all_metrics),
            "surfaces_ok": surfaces_ok,
            "wire_bytes": wire_bytes,
            "elapsed_seconds": round(elapsed, 3),
            "counts": counts,
        },
        "parity": parity_summary,
        "metrics": [m.to_dict() for m in all_metrics],
        "findings": [f.to_dict() for f in all_findings],
    }

    if args.json_out:
        atomic_write(args.json_out, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    if args.md_out:
        atomic_write(args.md_out, render_markdown(report))
    if not args.json_out and not args.md_out:
        sys.stdout.write(render_markdown(report))

    if args.fail_on == "error" and counts["ERROR"] > 0:
        return 1
    if args.fail_on == "warn" and (counts["ERROR"] > 0 or counts["WARN"] > 0):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Zero-dependency WCAG 2.2 accessibility, ARIA graph, keyboard, SVG & CSS contrast auditor.

Uses only the Python 3.8+ standard library. Performs a strictly read-only,
bounded, seven-layer audit across paired bilingual HTML routes and their
shipped first-party stylesheets:

  1. ARIA role, attribute & ID-reference graph integrity: builds a full DOM
     tree with parent/child pointers, validates WAI-ARIA 1.2 role names
     (concrete, abstract, deprecated, redundant native roles), checks required
     state/property attributes per role, catches prohibited aria-label(ledby)
     on none/presentation or non-labelable generics, detects unknown aria-*
     typos, validates IDREFs (aria-labelledby, aria-describedby, aria-controls,
     aria-owns, aria-activedescendant, aria-errormessage, aria-flowto, and
     <label for>), and flags focusable descendants inside aria-hidden="true".
  2. Keyboard focus order, skip links, interactive nesting & landmarks: flags
     tabindex > 0, resolves skip-link fragment targets (ensuring target exists
     and is not hidden), detects nested interactive elements (<a> inside
     <button>, <button> inside <a>, nested <a>, inputs inside links/buttons),
     verifies keyboard focusability of non-native interactive roles and inline
     onclick handlers, checks duplicate <nav> labels, aria-current="page",
     <main> uniqueness, <h1> presence, and duplicate DOM IDs.
  3. Form controls, tabs, disclosures, dialogs & live regions: checks every
     labelable control (<input>, <select>, <textarea>) for an accessible name
     (catching placeholder-only controls), missing input types, image-input
     alt text, form submit buttons, radio/checkbox <fieldset>+<legend>
     grouping, tablist/tab/tabpanel aria-controls wiring, <dialog>/role=dialog
     labeling, and aria-live/aria-expanded telemetry.
  4. SVG, icon, image & iframe non-text content hygiene: classifies every <svg>
     as decorative (aria-hidden/role=presentation/none), informative labeled
     (role=img + aria-label/labelledby/<title>), or exposed-unlabeled; catches
     focusable="true" SVGs inside aria-hidden, duplicate SVG <title>/<desc> IDs,
     missing or filename-like <img alt>, and <iframe> missing title.
  5. CSS color-token & inline WCAG 2.1/2.2 contrast audit (pure stdlib):
     fetches first-party CSS stylesheets read-only, extracts :root / light /
     dark / [data-theme=dark] / @media (prefers-color-scheme: dark) custom
     properties, resolves var() chains with cycle detection, parses #hex (3/4/
     6/8), rgb()/rgba(), hsl()/hsla(), oklch() (exact OKLCH->OKLab->sRGB),
     color-mix(), and CSS named colors, composites alpha-blended badge surfaces,
     computes WCAG 2.1 relative luminance contrast ratios (AA 4.5:1 normal,
     3.0:1 large/UI, AAA 7.0:1), checks inline style color/background pairs,
     theme token parity, color-scheme, prefers-contrast, forced-colors,
     prefers-reduced-motion, :focus-visible, and outline:none suppression.
  6. Bilingual screen-reader, lang/dir, <time>, <table> & link-window hygiene:
     validates <html lang> BCP 47 syntax and route locale parity, detects
     cross-locale leakage in aria-label/title/button/skip-link text (Han in EN
     aria-labels, generic English UI labels in ZH aria-labels), checks inline
     lang= subtags, <time datetime> ISO 8601 validity, <table> headers/scope/
     caption, and <a target="_blank"> rel="noopener" + new-tab cues.
  7. Ambiguous link names, route scorecards & remediation summary: detects
     identical accessible names on links pointing to different hrefs within a
     page (WCAG 2.4.4), summarizes per-route accessibility budgets, and emits
     severity-ranked JSON and optional Markdown reports.

MIT License. Safe for CI gates and scheduled read-only audits.
"""

from __future__ import annotations

import argparse
import dataclasses
import gzip
import html as html_mod
import html.parser
import json
import math
import os
import re
import sys
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

VERSION = "1.0.0"
DEFAULT_BASE_URL = "https://finhot.wangdada8208.xyz"
USER_AGENT = (
    "finhot-mcp-wcag-aria-contrast-audit/1.0 "
    "(+https://github.com/wangdada8208/finhot-mcp)"
)
DEFAULT_ROUTES = [
    "/",
    "/zh",
    "/en/daily",
    "/daily",
    "/en/weekly",
    "/en/topics",
    "/en/agent",
    "/en/feedback",
]
DEFAULT_TIMEOUT = 15.0
DEFAULT_DELAY = 0.25
DEFAULT_MAX_HTML_BYTES = 1_500_000
DEFAULT_MAX_CSS_BYTES = 1_000_000

VOID_ELEMENTS: Set[str] = {
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
}
RAW_TEXT_ELEMENTS: Set[str] = {"script", "style", "textarea", "title"}
# HTML5 elements whose tags optionally close when a sibling starts.
OPTIONAL_CLOSE_SIBLINGS: Dict[str, Set[str]] = {
    "li": {"li"},
    "dt": {"dt", "dd"},
    "dd": {"dt", "dd"},
    "option": {"option", "optgroup"},
    "optgroup": {"optgroup"},
    "tr": {"tr"},
    "td": {"td", "th"},
    "th": {"td", "th"},
    "p": {
        "address", "article", "aside", "blockquote", "details", "div", "dl",
        "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2", "h3",
        "h4", "h5", "h6", "header", "hr", "main", "nav", "ol", "p", "pre",
        "section", "table", "ul",
    },
}

INTERACTIVE_TAGS: Set[str] = {"a", "button", "input", "select", "textarea", "summary"}
SECTIONING_ANCESTORS: Set[str] = {"article", "aside", "main", "nav", "section"}
LABELABLE_INPUT_EXCLUDED_TYPES: Set[str] = {"hidden", "submit", "reset", "button"}

CONCRETE_ARIA_ROLES: Set[str] = {
    "alert", "alertdialog", "application", "article", "banner", "blockquote",
    "button", "caption", "cell", "checkbox", "code", "columnheader", "combobox",
    "complementary", "contentinfo", "definition", "deletion", "dialog",
    "directory", "document", "emphasis", "feed", "figure", "form", "generic",
    "grid", "gridcell", "group", "heading", "img", "insertion", "link", "list",
    "listbox", "listitem", "log", "main", "mark", "marquee", "math", "menu",
    "menubar", "menuitem", "menuitemcheckbox", "menuitemradio", "meter",
    "navigation", "none", "note", "option", "paragraph", "presentation",
    "progressbar", "radio", "radiogroup", "region", "row", "rowgroup",
    "rowheader", "scrollbar", "search", "searchbox", "separator", "slider",
    "spinbutton", "status", "strong", "subscript", "superscript", "switch",
    "tab", "table", "tablist", "tabpanel", "term", "textbox", "time", "timer",
    "toolbar", "tooltip", "tree", "treegrid", "treeitem",
}
ABSTRACT_ARIA_ROLES: Set[str] = {
    "command", "composite", "input", "landmark", "range", "roletype",
    "section", "sectionhead", "select", "structure", "widget", "window",
}
DEPRECATED_ARIA_ROLES: Set[str] = {"directory"}

# Native HTML elements whose implicit ARIA role makes the explicit role redundant.
REDUNDANT_NATIVE_ROLES: Dict[str, Set[str]] = {
    "button": {"button"},
    "nav": {"navigation"},
    "main": {"main"},
    "article": {"article"},
    "aside": {"complementary"},
    "form": {"form"},
    "table": {"table"},
    "ul": {"list"},
    "ol": {"list"},
    "li": {"listitem"},
    "img": {"img"},
    "hr": {"separator"},
    "progress": {"progressbar"},
    "dialog": {"dialog"},
}

REQUIRED_ARIA_ATTRS_BY_ROLE: Dict[str, Tuple[str, ...]] = {
    "checkbox": ("aria-checked",),
    "switch": ("aria-checked",),
    "radio": ("aria-checked",),
    "menuitemcheckbox": ("aria-checked",),
    "menuitemradio": ("aria-checked",),
    "combobox": ("aria-expanded",),
    "heading": ("aria-level",),
    "option": ("aria-selected",),
    "tab": ("aria-selected",),
    "slider": ("aria-valuenow",),
    "spinbutton": ("aria-valuenow",),
    "scrollbar": ("aria-controls", "aria-valuenow"),
}

INTERACTIVE_NON_NATIVE_ROLES: Set[str] = {
    "button", "link", "checkbox", "switch", "radio", "tab", "menuitem",
    "menuitemcheckbox", "menuitemradio", "option", "slider", "spinbutton",
    "combobox", "textbox", "searchbox", "treeitem",
}

KNOWN_ARIA_ATTRS: Set[str] = {
    "aria-activedescendant", "aria-atomic", "aria-autocomplete",
    "aria-braillelabel", "aria-brailleroledescription", "aria-busy",
    "aria-checked", "aria-colcount", "aria-colindex", "aria-colindextext",
    "aria-colspan", "aria-controls", "aria-current", "aria-describedby",
    "aria-description", "aria-details", "aria-disabled", "aria-dropeffect",
    "aria-errormessage", "aria-expanded", "aria-flowto", "aria-grabbed",
    "aria-haspopup", "aria-hidden", "aria-invalid", "aria-keyshortcuts",
    "aria-label", "aria-labelledby", "aria-level", "aria-live", "aria-modal",
    "aria-multiline", "aria-multiselectable", "aria-orientation", "aria-owns",
    "aria-placeholder", "aria-posinset", "aria-pressed", "aria-readonly",
    "aria-relevant", "aria-required", "aria-roledescription", "aria-rowcount",
    "aria-rowindex", "aria-rowindextext", "aria-rowspan", "aria-selected",
    "aria-setsize", "aria-sort", "aria-valuemax", "aria-valuemin",
    "aria-valuenow", "aria-valuetext",
}

IDREF_ARIA_ATTRS: Set[str] = {
    "aria-labelledby", "aria-describedby", "aria-controls", "aria-owns",
    "aria-activedescendant", "aria-errormessage", "aria-flowto", "aria-details",
}

GENERIC_NON_LABELABLE_TAGS: Set[str] = {"div", "span", "p", "code", "pre", "b", "i", "em", "strong", "small"}
HAN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
BCP47_RE = re.compile(r"^[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8})*$")
ISO_DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$"
)
FILENAME_ALT_RE = re.compile(
    r"^(?:img[_-]?\d+|dsc[_-]?\d+|photo[_-]?\d+|screenshot|\S+\.(?:png|jpe?g|webp|gif|svg|avif)|image|picture|photo|icon|logo|banner)$",
    re.IGNORECASE,
)
COMMON_EN_UI_LABELS: Set[str] = {
    "close", "menu", "open menu", "close menu", "search", "clear search",
    "copy", "copy link", "home", "next", "previous", "prev", "back",
    "toggle theme", "dark mode", "light mode", "switch language",
    "skip to content", "skip to main content", "loading", "submit",
    "more", "read more", "open", "dismiss", "filter", "filters",
    "theme", "language", "navigation", "main navigation", "breadcrumb",
    "breadcrumbs", "primary navigation", "footer navigation",
}
NEW_TAB_CUE_RE = re.compile(
    r"(?:new\s+tab|new\s+window|opens?\s+in\s+a?\s*new|新标签|新窗口|外部链接)",
    re.IGNORECASE,
)
GENERIC_LINK_NAMES: Set[str] = {
    "read more", "more", "view", "view more", "click here", "here", "details",
    "link", "learn more", "more info", "详情", "查看更多", "更多", "点击这里", "阅读更多",
}

CSS_NAMED_COLORS: Dict[str, Tuple[int, int, int, float]] = {
    "black": (0, 0, 0, 1.0),
    "white": (255, 255, 255, 1.0),
    "transparent": (0, 0, 0, 0.0),
    "red": (255, 0, 0, 1.0),
    "green": (0, 128, 0, 1.0),
    "blue": (0, 0, 255, 1.0),
    "gray": (128, 128, 128, 1.0),
    "grey": (128, 128, 128, 1.0),
    "silver": (192, 192, 192, 1.0),
    "navy": (0, 0, 128, 1.0),
    "teal": (0, 128, 128, 1.0),
    "orange": (255, 165, 0, 1.0),
    "yellow": (255, 255, 0, 1.0),
    "purple": (128, 0, 128, 1.0),
    "maroon": (128, 0, 0, 1.0),
    "olive": (128, 128, 0, 1.0),
    "lime": (0, 255, 0, 1.0),
    "aqua": (0, 255, 255, 1.0),
    "cyan": (0, 255, 255, 1.0),
    "fuchsia": (255, 0, 255, 1.0),
    "magenta": (255, 0, 255, 1.0),
    "slategray": (112, 128, 144, 1.0),
    "slategrey": (112, 128, 144, 1.0),
    "darkgray": (169, 169, 169, 1.0),
    "lightgray": (211, 211, 211, 1.0),
}

# Candidate design-system token pairs: (bg_token, fg_token, kind, label)
# kind: "text" (4.5 AA / 7.0 AAA) or "ui" (3.0 AA non-text / large text)
STANDARD_TOKEN_PAIRS: List[Tuple[str, str, str, str]] = [
    ("--bg", "--ink", "text", "primary text on page background"),
    ("--bg", "--ink-2", "text", "secondary text on page background"),
    ("--bg", "--ink-3", "text", "tertiary text on page background"),
    ("--bg", "--ink-4", "text", "muted/meta text on page background"),
    ("--bg", "--prose-ink", "text", "prose text on page background"),
    ("--bg", "--accent", "text", "accent text/link on page background"),
    ("--bg", "--accent-ink", "text", "accent-ink text on page background"),
    ("--bg", "--note", "text", "note text on page background"),
    ("--bg", "--hot", "text", "hot/alert text on page background"),
    ("--bg", "--amber", "text", "amber token on page background"),
    ("--bg", "--amber-ink", "text", "amber-ink text on page background"),
    ("--bg", "--ok", "text", "ok/success token on page background"),
    ("--bg", "--ok-ink", "text", "ok-ink text on page background"),
    ("--bg", "--rank-1", "text", "rank-1 badge text on page background"),
    ("--bg", "--rank-2", "text", "rank-2 badge text on page background"),
    ("--bg", "--rank-3", "text", "rank-3 badge text on page background"),
    ("--bg", "--rank-rest", "text", "rank-rest badge text on page background"),
    ("--bg-sunk", "--ink", "text", "primary text on sunk background"),
    ("--bg-sunk", "--ink-3", "text", "tertiary text on sunk background"),
    ("--bg-sunk", "--ink-4", "text", "muted/meta text on sunk background"),
    ("--bg-muted", "--ink", "text", "primary text on muted background"),
    ("--bg-muted", "--ink-3", "text", "tertiary text on muted background"),
    ("--bg-muted", "--ink-4", "text", "muted/meta text on muted background"),
    ("--surface", "--ink", "text", "primary text on surface card"),
    ("--surface", "--ink-2", "text", "secondary text on surface card"),
    ("--surface", "--ink-3", "text", "tertiary text on surface card"),
    ("--surface", "--ink-4", "text", "muted/meta text on surface card"),
    ("--surface", "--accent", "text", "accent text on surface card"),
    ("--surface", "--accent-ink", "text", "accent-ink on surface card"),
    ("--surface", "--note", "text", "note text on surface card"),
    ("--surface", "--hot", "text", "hot text on surface card"),
    ("--surface", "--amber-ink", "text", "amber-ink on surface card"),
    ("--surface", "--ok-ink", "text", "ok-ink on surface card"),
    ("--surface", "--rank-rest", "text", "rank-rest on surface card"),
    ("--daybar", "--ink-3", "text", "tertiary text on daybar"),
    ("--daybar", "--ink-4", "text", "muted/meta text on daybar"),
    ("--accent", "--accent-contrast", "text", "accent button foreground"),
    ("--accent-soft", "--accent-ink", "text", "accent-ink on accent-soft badge"),
    ("--hot-soft", "--hot", "text", "hot text on hot-soft badge"),
    ("--amber-soft", "--amber-ink", "text", "amber-ink on amber-soft badge"),
    ("--ok-soft", "--ok-ink", "text", "ok-ink on ok-soft badge"),
    ("--code-bg", "--ink", "text", "code text on code-bg"),
    ("--code-bg", "--code-keyword", "text", "code keyword on code-bg"),
    ("--code-bg", "--code-string", "text", "code string on code-bg"),
    ("--code-bg", "--code-number", "text", "code number on code-bg"),
    ("--code-bg", "--code-title", "text", "code title on code-bg"),
    ("--code-bg", "--code-variable", "text", "code variable on code-bg"),
    ("--code-bg", "--code-meta", "text", "code meta on code-bg"),
    # Common shadcn/Tailwind semantic token fallback pairs
    ("--background", "--foreground", "text", "foreground on background"),
    ("--background", "--muted-foreground", "text", "muted-foreground on background"),
    ("--card", "--card-foreground", "text", "card-foreground on card"),
    ("--popover", "--popover-foreground", "text", "popover-foreground on popover"),
    ("--primary", "--primary-foreground", "text", "primary-foreground on primary"),
    ("--secondary", "--secondary-foreground", "text", "secondary-foreground on secondary"),
    ("--muted", "--muted-foreground", "text", "muted-foreground on muted"),
    ("--destructive", "--destructive-foreground", "text", "destructive-foreground on destructive"),
    # Non-text border / focus ring checks (informational UI threshold 3:1)
    ("--bg", "--line-strong", "ui", "strong border vs page background"),
]


@dataclass
class Finding:
    severity: str  # ERROR, WARN, INFO
    layer: str
    code: str
    route: str
    message: str
    selector: str = ""
    detail: str = ""
    remediation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class Node:
    tag: str
    attrs: Dict[str, str]
    parent: Optional["Node"] = None
    children: List["Node"] = field(default_factory=list)
    text_parts: List[str] = field(default_factory=list)
    line: int = 0
    col: int = 0
    inside_svg: bool = False
    inside_noscript: bool = False
    node_id: int = 0

    def attr(self, name: str, default: str = "") -> str:
        return self.attrs.get(name, default)

    def has_attr(self, name: str) -> bool:
        return name in self.attrs

    def short_selector(self) -> str:
        parts = [self.tag]
        el_id = self.attr("id")
        if el_id:
            parts.append(f"#{el_id[:32]}")
        elif self.attr("role"):
            parts.append(f"[role={self.attr('role')[:20]}]")
        elif self.attr("class"):
            first_cls = self.attr("class").split()[0][:28]
            if first_cls:
                parts.append(f".{first_cls}")
        return "".join(parts)

    def iter_descendants(self) -> Iterable["Node"]:
        stack = list(reversed(self.children))
        while stack:
            cur = stack.pop()
            yield cur
            if cur.children:
                stack.extend(reversed(cur.children))

    def iter_ancestors(self) -> Iterable["Node"]:
        cur = self.parent
        while cur is not None:
            yield cur
            cur = cur.parent

    def raw_text(self, skip_hidden: bool = False) -> str:
        chunks: List[str] = []

        def walk(n: "Node") -> None:
            if n.tag in ("script", "style", "template"):
                return
            if skip_hidden and (
                n.attr("aria-hidden").lower() == "true" or n.has_attr("hidden")
            ):
                return
            if n.text_parts:
                chunks.extend(n.text_parts)
            for c in n.children:
                walk(c)

        walk(self)
        return re.sub(r"\s+", " ", "".join(chunks)).strip()

    def immediate_lang(self) -> str:
        if self.attr("lang"):
            return self.attr("lang").strip()
        for anc in self.iter_ancestors():
            if anc.attr("lang"):
                return anc.attr("lang").strip()
        return ""

    def is_inside_aria_hidden(self) -> bool:
        for anc in self.iter_ancestors():
            if anc.attr("aria-hidden").lower() == "true":
                return True
        return False

    def is_inside_hidden(self) -> bool:
        if self.has_attr("hidden"):
            return True
        for anc in self.iter_ancestors():
            if anc.has_attr("hidden"):
                return True
        return False


class DOMTreeBuilder(html.parser.HTMLParser):
    """Lightweight HTML5-aware DOM builder using Python stdlib HTMLParser."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = Node(tag="#document", attrs={}, node_id=0)
        self._stack: List[Node] = [self.root]
        self._counter = 0
        self.id_map: Dict[str, List[Node]] = defaultdict(list)
        self.svg_depth = 0
        self.noscript_depth = 0
        self.all_nodes: List[Node] = []

    def _current(self) -> Node:
        return self._stack[-1]

    def _maybe_close_optional(self, incoming_tag: str) -> None:
        while len(self._stack) > 1:
            top = self._stack[-1]
            triggers = OPTIONAL_CLOSE_SIBLINGS.get(top.tag)
            if triggers and incoming_tag in triggers:
                self._stack.pop()
            else:
                break

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if self.svg_depth == 0:
            self._maybe_close_optional(t)
        attr_dict: Dict[str, str] = {}
        for k, v in attrs:
            kl = k.lower()
            if kl not in attr_dict:
                attr_dict[kl] = "" if v is None else v
        line, col = self.getpos()
        self._counter += 1
        node = Node(
            tag=t,
            attrs=attr_dict,
            parent=self._current(),
            line=line,
            col=col,
            inside_svg=(self.svg_depth > 0 or t == "svg"),
            inside_noscript=(self.noscript_depth > 0 or t == "noscript"),
            node_id=self._counter,
        )
        self._current().children.append(node)
        self.all_nodes.append(node)
        if "id" in attr_dict and attr_dict["id"].strip():
            self.id_map[attr_dict["id"].strip()].append(node)
        if t in VOID_ELEMENTS and self.svg_depth == 0:
            return
        self._stack.append(node)
        if t == "svg":
            self.svg_depth += 1
        elif t == "noscript":
            self.noscript_depth += 1

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        attr_dict: Dict[str, str] = {}
        for k, v in attrs:
            kl = k.lower()
            if kl not in attr_dict:
                attr_dict[kl] = "" if v is None else v
        line, col = self.getpos()
        self._counter += 1
        node = Node(
            tag=t,
            attrs=attr_dict,
            parent=self._current(),
            line=line,
            col=col,
            inside_svg=(self.svg_depth > 0 or t == "svg"),
            inside_noscript=(self.noscript_depth > 0 or t == "noscript"),
            node_id=self._counter,
        )
        self._current().children.append(node)
        self.all_nodes.append(node)
        if "id" in attr_dict and attr_dict["id"].strip():
            self.id_map[attr_dict["id"].strip()].append(node)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in VOID_ELEMENTS and self.svg_depth == 0:
            return
        for idx in range(len(self._stack) - 1, 0, -1):
            if self._stack[idx].tag == t:
                popped = self._stack[idx:]
                del self._stack[idx:]
                for p in popped:
                    if p.tag == "svg" and self.svg_depth > 0:
                        self.svg_depth -= 1
                    elif p.tag == "noscript" and self.noscript_depth > 0:
                        self.noscript_depth -= 1
                return

    def handle_data(self, data: str) -> None:
        if data:
            self._current().text_parts.append(data)


def parse_html(source: str) -> DOMTreeBuilder:
    builder = DOMTreeBuilder()
    builder.feed(source)
    builder.close()
    return builder


def infer_route_locale(route: str) -> str:
    path = urllib.parse.urlsplit(route).path or "/"
    if path == "/" or path == "/en" or path.startswith("/en/"):
        return "en"
    if path == "/zh" or path.startswith("/zh/"):
        return "zh"
    return "zh"


def is_focusable(node: Node) -> bool:
    if node.has_attr("disabled") or node.has_attr("hidden"):
        return False
    tabindex_raw = node.attr("tabindex").strip()
    if tabindex_raw:
        try:
            ti = int(tabindex_raw)
        except ValueError:
            ti = None
        if ti is not None and ti >= 0:
            return True
        if ti is not None and ti < 0:
            return False
    t = node.tag
    if t == "a" and node.has_attr("href"):
        return True
    if t == "area" and node.has_attr("href"):
        return True
    if t in ("button", "select", "textarea", "summary"):
        return True
    if t == "input" and node.attr("type").lower() != "hidden":
        return True
    if t == "iframe":
        return True
    if node.attr("contenteditable").lower() in ("", "true"):
        if node.has_attr("contenteditable"):
            return True
    if node.inside_svg and node.attr("focusable").lower() == "true":
        return True
    return False


def compute_accessible_name(
    node: Node,
    id_map: Dict[str, List[Node]],
    labels_by_for: Dict[str, List[Node]],
    allow_content: bool = True,
) -> Tuple[str, str]:
    """Return (accessible_name, source_kind) using a simplified WAI-ARIA AccName."""
    # 1. aria-labelledby
    lb = node.attr("aria-labelledby").strip()
    if lb:
        parts: List[str] = []
        for ref in lb.split():
            targets = id_map.get(ref, [])
            if targets:
                txt = targets[0].raw_text(skip_hidden=False)
                if txt:
                    parts.append(txt)
        if parts:
            return (" ".join(parts).strip(), "aria-labelledby")
    # 2. aria-label
    al = node.attr("aria-label").strip()
    if al:
        return (al, "aria-label")
    # 3. <label for=id> or wrapping <label>
    el_id = node.attr("id").strip()
    if el_id and el_id in labels_by_for:
        txt = " ".join(lbl.raw_text(skip_hidden=True) for lbl in labels_by_for[el_id]).strip()
        if txt:
            return (txt, "label-for")
    if node.tag in ("input", "select", "textarea"):
        for anc in node.iter_ancestors():
            if anc.tag == "label":
                txt = anc.raw_text(skip_hidden=True)
                if txt:
                    return (txt, "label-wrap")
                break
    # 4. img / input[type=image] alt
    if node.tag == "img" or (node.tag == "input" and node.attr("type").lower() == "image"):
        if node.has_attr("alt"):
            return (node.attr("alt").strip(), "alt")
    # 5. input submit/reset/button value
    if node.tag == "input" and node.attr("type").lower() in ("submit", "reset", "button"):
        val = node.attr("value").strip()
        if val:
            return (val, "value")
    # 6. Descendant text + img alt + svg title (disallowed for landmarks/dialogs per WAI-ARIA AccName)
    if allow_content and node.tag not in ("input", "select", "textarea"):
        pieces: List[str] = []

        def collect(n: Node) -> None:
            if n.tag in ("script", "style", "template"):
                return
            if n is not node and (n.attr("aria-hidden").lower() == "true" or n.has_attr("hidden")):
                return
            if n.tag == "img":
                alt = n.attr("alt").strip()
                if alt:
                    pieces.append(alt)
                return
            if n.tag == "svg":
                if n.attr("aria-hidden").lower() == "true":
                    return
                sal = n.attr("aria-label").strip()
                if sal:
                    pieces.append(sal)
                    return
                for c in n.children:
                    if c.tag == "title":
                        tt = c.raw_text(skip_hidden=False)
                        if tt:
                            pieces.append(tt)
                            return
                return
            if n.text_parts:
                pieces.extend(n.text_parts)
            for c in n.children:
                collect(c)

        collect(node)
        txt = re.sub(r"\s+", " ", "".join(pieces)).strip()
        if txt:
            return (txt, "content")
    # 7. title fallback
    ti = node.attr("title").strip()
    if ti:
        return (ti, "title")
    return ("", "none")


# ---------------------------------------------------------------------------
# Pure-stdlib CSS color parser, OKLCH converter & WCAG 2.1 luminance engine
# ---------------------------------------------------------------------------

def _clamp01(x: float) -> float:
    return 0.0 if x < 0.0 else (1.0 if x > 1.0 else x)


def _linear_to_srgb(c: float) -> float:
    c = _clamp01(c)
    return 12.92 * c if c <= 0.0031308 else 1.055 * (c ** (1.0 / 2.4)) - 0.055


def _srgb_to_linear(c: float) -> float:
    c = _clamp01(c)
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def _parse_alpha(tok: str) -> float:
    t = tok.strip()
    if t.endswith("%"):
        return _clamp01(float(t[:-1]) / 100.0)
    return _clamp01(float(t))


def _hsl_to_rgb(h_deg: float, s: float, l: float) -> Tuple[int, int, int]:
    h = (h_deg % 360.0) / 360.0
    s = _clamp01(s)
    l = _clamp01(l)
    if s == 0.0:
        v = int(round(l * 255))
        return (v, v, v)
    q = l * (1.0 + s) if l < 0.5 else l + s - l * s
    p = 2.0 * l - q

    def hue2rgb(t: float) -> float:
        if t < 0.0:
            t += 1.0
        if t > 1.0:
            t -= 1.0
        if t < 1.0 / 6.0:
            return p + (q - p) * 6.0 * t
        if t < 1.0 / 2.0:
            return q
        if t < 2.0 / 3.0:
            return p + (q - p) * (2.0 / 3.0 - t) * 6.0
        return p

    return (
        int(round(hue2rgb(h + 1.0 / 3.0) * 255)),
        int(round(hue2rgb(h) * 255)),
        int(round(hue2rgb(h - 1.0 / 3.0) * 255)),
    )


def _oklch_to_rgb(l: float, c: float, h_deg: float) -> Tuple[int, int, int]:
    """Convert OKLCH (L in 0..1, C >= 0, H in degrees) to sRGB 0..255."""
    h_rad = math.radians(h_deg)
    a = c * math.cos(h_rad)
    b = c * math.sin(h_rad)
    # OKLab -> LMS' -> LMS
    l_ = l + 0.3963377774 * a + 0.2158037573 * b
    m_ = l - 0.1055613458 * a - 0.0638541728 * b
    s_ = l - 0.0894841775 * a - 1.2914855480 * b
    ll = l_ ** 3
    mm = m_ ** 3
    ss = s_ ** 3
    r_lin = +4.0767416621 * ll - 3.3077115913 * mm + 0.2309699292 * ss
    g_lin = -1.2684380046 * ll + 2.6097574011 * mm - 0.3413193965 * ss
    b_lin = -0.0041960863 * ll - 0.7034186147 * mm + 1.7076147010 * ss
    return (
        int(round(_linear_to_srgb(r_lin) * 255)),
        int(round(_linear_to_srgb(g_lin) * 255)),
        int(round(_linear_to_srgb(b_lin) * 255)),
    )


def parse_css_color(raw: str) -> Optional[Tuple[int, int, int, float]]:
    """Parse common CSS color literals to (r, g, b, alpha) in sRGB."""
    if not raw:
        return None
    s = raw.strip().lower()
    if s in CSS_NAMED_COLORS:
        return CSS_NAMED_COLORS[s]
    # Hex colors: #rgb, #rgba, #rrggbb, #rrggbbaa
    if s.startswith("#"):
        h = s[1:]
        if not re.fullmatch(r"[0-9a-f]+", h):
            return None
        if len(h) == 3:
            return (int(h[0] * 2, 16), int(h[1] * 2, 16), int(h[2] * 2, 16), 1.0)
        if len(h) == 4:
            return (
                int(h[0] * 2, 16), int(h[1] * 2, 16),
                int(h[2] * 2, 16), int(h[3] * 2, 16) / 255.0,
            )
        if len(h) == 6:
            return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), 1.0)
        if len(h) == 8:
            return (
                int(h[0:2], 16), int(h[2:4], 16),
                int(h[4:6], 16), int(h[6:8], 16) / 255.0,
            )
        return None
    # rgb() / rgba()
    m = re.fullmatch(r"rgba?\(\s*([^)]+)\s*\)", s)
    if m:
        body = m.group(1)
        alpha = 1.0
        if "/" in body:
            body, a_str = body.split("/", 1)
            try:
                alpha = _parse_alpha(a_str)
            except ValueError:
                return None
        parts = [p for p in re.split(r"[\s,]+", body.strip()) if p]
        if len(parts) == 4 and "/" not in m.group(1):
            try:
                alpha = _parse_alpha(parts[3])
            except ValueError:
                return None
            parts = parts[:3]
        if len(parts) != 3:
            return None
        rgb: List[int] = []
        for p in parts:
            try:
                if p.endswith("%"):
                    val = _clamp01(float(p[:-1]) / 100.0) * 255.0
                else:
                    val = max(0.0, min(255.0, float(p)))
                rgb.append(int(round(val)))
            except ValueError:
                return None
        return (rgb[0], rgb[1], rgb[2], alpha)
    # hsl() / hsla()
    m = re.fullmatch(r"hsla?\(\s*([^)]+)\s*\)", s)
    if m:
        body = m.group(1)
        alpha = 1.0
        if "/" in body:
            body, a_str = body.split("/", 1)
            try:
                alpha = _parse_alpha(a_str)
            except ValueError:
                return None
        parts = [p for p in re.split(r"[\s,]+", body.strip()) if p]
        if len(parts) == 4 and "/" not in m.group(1):
            try:
                alpha = _parse_alpha(parts[3])
            except ValueError:
                return None
            parts = parts[:3]
        if len(parts) != 3:
            return None
        try:
            h_s = parts[0]
            if h_s.endswith("deg"):
                h_deg = float(h_s[:-3])
            elif h_s.endswith("rad"):
                h_deg = math.degrees(float(h_s[:-3]))
            elif h_s.endswith("turn"):
                h_deg = float(h_s[:-4]) * 360.0
            else:
                h_deg = float(h_s)
            sat = float(parts[1].rstrip("%")) / 100.0
            lig = float(parts[2].rstrip("%")) / 100.0
        except ValueError:
            return None
        r, g, b = _hsl_to_rgb(h_deg, sat, lig)
        return (r, g, b, alpha)
    # oklch()
    m = re.fullmatch(r"oklch\(\s*([^)]+)\s*\)", s)
    if m:
        body = m.group(1)
        alpha = 1.0
        if "/" in body:
            body, a_str = body.split("/", 1)
            try:
                alpha = _parse_alpha(a_str)
            except ValueError:
                return None
        parts = [p for p in re.split(r"[\s,]+", body.strip()) if p]
        if len(parts) != 3:
            return None
        try:
            l_s = parts[0]
            l_val = float(l_s[:-1]) / 100.0 if l_s.endswith("%") else float(l_s)
            c_val = float(parts[1])
            h_s = parts[2]
            if h_s == "none":
                h_deg = 0.0
            elif h_s.endswith("deg"):
                h_deg = float(h_s[:-3])
            elif h_s.endswith("rad"):
                h_deg = math.degrees(float(h_s[:-3]))
            elif h_s.endswith("turn"):
                h_deg = float(h_s[:-4]) * 360.0
            else:
                h_deg = float(h_s)
        except ValueError:
            return None
        r, g, b = _oklch_to_rgb(_clamp01(l_val), max(0.0, c_val), h_deg)
        return (r, g, b, alpha)
    # Simple color-mix(in srgb, c1 p%, c2)
    m = re.fullmatch(r"color-mix\(\s*in\s+[a-z0-9-]+\s*,\s*(.+)\s*\)", s)
    if m:
        inner = m.group(1)
        # Split top-level comma (outside parens)
        parts_mix: List[str] = []
        depth = 0
        start = 0
        for i, ch in enumerate(inner):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif ch == "," and depth == 0:
                parts_mix.append(inner[start:i].strip())
                start = i + 1
        parts_mix.append(inner[start:].strip())
        if len(parts_mix) == 2:
            def split_cp(seg: str) -> Tuple[Optional[Tuple[int, int, int, float]], Optional[float]]:
                mp = re.match(r"(.+?)\s+([0-9.]+)%$", seg)
                if mp:
                    return (parse_css_color(mp.group(1)), float(mp.group(2)) / 100.0)
                return (parse_css_color(seg), None)

            c1, p1 = split_cp(parts_mix[0])
            c2, p2 = split_cp(parts_mix[1])
            if c1 and c2:
                if p1 is None and p2 is None:
                    p1 = p2 = 0.5
                elif p1 is None and p2 is not None:
                    p1 = max(0.0, min(1.0, 1.0 - p2))
                elif p2 is None and p1 is not None:
                    p2 = max(0.0, min(1.0, 1.0 - p1))
                total = (p1 or 0.0) + (p2 or 0.0)
                if total > 0:
                    w1 = (p1 or 0.0) / total
                    w2 = (p2 or 0.0) / total
                    return (
                        int(round(c1[0] * w1 + c2[0] * w2)),
                        int(round(c1[1] * w1 + c2[1] * w2)),
                        int(round(c1[2] * w1 + c2[2] * w2)),
                        _clamp01(c1[3] * w1 + c2[3] * w2),
                    )
    return None


def composite_rgba(
    fg: Tuple[int, int, int, float],
    bg: Tuple[int, int, int, float],
) -> Tuple[int, int, int, float]:
    """Porter-Duff source-over composite fg on top of opaque/semi-opaque bg."""
    af = fg[3]
    ab = bg[3]
    out_a = af + ab * (1.0 - af)
    if out_a <= 0.0:
        return (0, 0, 0, 0.0)
    r = (fg[0] * af + bg[0] * ab * (1.0 - af)) / out_a
    g = (fg[1] * af + bg[1] * ab * (1.0 - af)) / out_a
    b = (fg[2] * af + bg[2] * ab * (1.0 - af)) / out_a
    return (int(round(r)), int(round(g)), int(round(b)), _clamp01(out_a))


def relative_luminance(rgba: Tuple[int, int, int, float]) -> float:
    r = _srgb_to_linear(rgba[0] / 255.0)
    g = _srgb_to_linear(rgba[1] / 255.0)
    b = _srgb_to_linear(rgba[2] / 255.0)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast_ratio(
    fg: Tuple[int, int, int, float],
    bg: Tuple[int, int, int, float],
) -> float:
    base = bg if bg[3] >= 0.999 else composite_rgba(bg, (255, 255, 255, 1.0))
    eff_fg = fg if fg[3] >= 0.999 else composite_rgba(fg, base)
    l1 = relative_luminance(eff_fg)
    l2 = relative_luminance(base)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def rgba_to_hex(rgba: Tuple[int, int, int, float]) -> str:
    if rgba[3] >= 0.999:
        return f"#{rgba[0]:02x}{rgba[1]:02x}{rgba[2]:02x}"
    return f"#{rgba[0]:02x}{rgba[1]:02x}{rgba[2]:02x}{int(round(rgba[3] * 255)):02x}"


def _extract_css_custom_props(block: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for m in re.finditer(r"(--[a-zA-Z0-9_-]+)\s*:\s*([^;}]+)", block):
        k = m.group(1).strip()
        if k.startswith("--tw-"):
            continue
        out[k] = m.group(2).strip()
    return out


def _resolve_var(val: str, tokens: Dict[str, str], depth: int = 0) -> str:
    if depth > 6 or "var(" not in val:
        return val

    def repl(m: re.Match) -> str:
        name = m.group(1).strip()
        fallback = m.group(2).strip() if m.group(2) is not None else ""
        if name in tokens and tokens[name] != val:
            return _resolve_var(tokens[name], tokens, depth + 1)
        return fallback

    return re.sub(r"var\(\s*(--[a-zA-Z0-9_-]+)(?:\s*,\s*([^)]+))?\s*\)", repl, val)


def parse_css_themes(css_text: str) -> Dict[str, Any]:
    """Extract light and dark design-system custom properties and a11y flags."""
    cleaned = re.sub(r"/\*.*?\*/", "", css_text, flags=re.S)
    light_tokens: Dict[str, str] = {}
    dark_tokens: Dict[str, str] = {}

    light_sel_re = re.compile(
        r"^(?::root|html|\[data-theme=['\"]?light['\"]?\]|\.light|:root\.light)$",
        re.IGNORECASE,
    )
    dark_sel_re = re.compile(
        r"^(?:\[data-theme=['\"]?dark['\"]?\]|\.dark|:root\.dark|html\.dark|html\[data-theme=['\"]?dark['\"]?\])$",
        re.IGNORECASE,
    )

    for m in re.finditer(r"([^{}@]+)\{([^{}]+)\}", cleaned):
        sel_raw = m.group(1).strip()
        body = m.group(2)
        if "--" not in body:
            continue
        selectors = [s.strip() for s in sel_raw.split(",")]
        props = _extract_css_custom_props(body)
        if not props:
            continue
        for s in selectors:
            if light_sel_re.match(s):
                light_tokens.update(props)
            elif dark_sel_re.match(s):
                dark_tokens.update(props)

    # Also capture @media (prefers-color-scheme: dark) { :root { ... } }
    for m in re.finditer(r"@media[^{]*prefers-color-scheme\s*:\s*dark[^{]*\{(.*?)\}\s*\}", cleaned, flags=re.S | re.I):
        inner = m.group(1)
        for bm in re.finditer(r"([^{}@]+)\{([^{}]+)\}", inner):
            s = bm.group(1).strip()
            if light_sel_re.match(s):
                dark_tokens.update(_extract_css_custom_props(bm.group(2)))

    # Merge dark overrides on top of light base tokens for full resolution.
    dark_effective = dict(light_tokens)
    dark_effective.update(dark_tokens)

    # Scan CSS a11y / focus-ring signals
    outline_none_matches = re.findall(r"([^{}@]+)\{[^{}]*outline\s*:\s*(?:none|0)\b[^{}]*\}", cleaned, flags=re.I)
    focus_visible_count = len(re.findall(r":focus-visible\b", cleaned, flags=re.I))
    prefers_contrast_count = len(re.findall(r"prefers-contrast", cleaned, flags=re.I))
    forced_colors_count = len(re.findall(r"forced-colors", cleaned, flags=re.I))
    prefers_reduced_motion_count = len(re.findall(r"prefers-reduced-motion", cleaned, flags=re.I))
    color_schemes = sorted(set(re.findall(r"color-scheme\s*:\s*([a-z\s]+)", cleaned, flags=re.I)))

    return {
        "light_tokens": light_tokens,
        "dark_overrides": dark_tokens,
        "dark_effective": dark_effective,
        "outline_none_selectors": [s.strip()[:120] for s in outline_none_matches],
        "focus_visible_count": focus_visible_count,
        "prefers_contrast_count": prefers_contrast_count,
        "forced_colors_count": forced_colors_count,
        "prefers_reduced_motion_count": prefers_reduced_motion_count,
        "color_schemes": [c.strip() for c in color_schemes],
    }


def audit_css_themes(css_themes: Dict[str, Any], css_source: str) -> Tuple[List[Dict[str, Any]], List[Finding]]:
    findings: List[Finding] = []
    results: List[Dict[str, Any]] = []

    themes_to_check: List[Tuple[str, Dict[str, str]]] = []
    if css_themes["light_tokens"]:
        themes_to_check.append(("light", css_themes["light_tokens"]))
    if css_themes["dark_overrides"]:
        themes_to_check.append(("dark", css_themes["dark_effective"]))

    for theme_name, tokens in themes_to_check:
        base_bg_raw = _resolve_var(tokens.get("--bg", tokens.get("--background", "#ffffff")), tokens)
        base_bg = parse_css_color(base_bg_raw) or (255, 255, 255, 1.0)
        for bg_tok, fg_tok, kind, label in STANDARD_TOKEN_PAIRS:
            if bg_tok not in tokens or fg_tok not in tokens:
                continue
            bg_res = _resolve_var(tokens[bg_tok], tokens)
            fg_res = _resolve_var(tokens[fg_tok], tokens)
            bg_rgba = parse_css_color(bg_res)
            fg_rgba = parse_css_color(fg_res)
            if not bg_rgba or not fg_rgba:
                continue
            eff_bg = bg_rgba if bg_rgba[3] >= 0.999 else composite_rgba(bg_rgba, base_bg)
            eff_fg = fg_rgba if fg_rgba[3] >= 0.999 else composite_rgba(fg_rgba, eff_bg)
            ratio = contrast_ratio(eff_fg, eff_bg)
            threshold_aa = 3.0 if kind == "ui" else 4.5
            status = "PASS_AAA" if ratio >= 7.0 else ("PASS_AA" if ratio >= threshold_aa else ("WARN_LARGE_ONLY" if ratio >= 3.0 else "FAIL"))
            row = {
                "theme": theme_name,
                "bgToken": bg_tok,
                "fgToken": fg_tok,
                "bgHex": rgba_to_hex(eff_bg),
                "fgHex": rgba_to_hex(eff_fg),
                "ratio": round(ratio, 2),
                "kind": kind,
                "status": status,
                "label": label,
            }
            results.append(row)
            if status == "FAIL":
                findings.append(Finding(
                    severity="ERROR",
                    layer="css_contrast",
                    code="contrast_below_3_0",
                    route=css_source,
                    selector=f"[{theme_name}] {fg_tok} on {bg_tok}",
                    message=f"{theme_name} theme {fg_tok} ({row['fgHex']}) on {bg_tok} ({row['bgHex']}) has contrast {ratio:.2f}:1 (< 3.0:1).",
                    detail=f"kind={kind} ({label})",
                    remediation=f"Adjust {fg_tok} or {bg_tok} to reach >= 4.5:1 for normal text (or >= 3.0:1 for large text/UI boundaries).",
                ))
            elif status == "WARN_LARGE_ONLY":
                findings.append(Finding(
                    severity="WARN",
                    layer="css_contrast",
                    code="contrast_below_4_5_aa",
                    route=css_source,
                    selector=f"[{theme_name}] {fg_tok} on {bg_tok}",
                    message=f"{theme_name} theme {fg_tok} ({row['fgHex']}) on {bg_tok} ({row['bgHex']}) has contrast {ratio:.2f}:1 (passes 3.0:1 large/UI only, fails 4.5:1 normal text AA).",
                    detail=f"kind={kind} ({label})",
                    remediation=f"Darken (light theme) or lighten (dark theme) {fg_tok} slightly so ratio >= 4.5:1 if used for <=18px body/meta text.",
                ))

    # Theme completeness parity check
    if css_themes["light_tokens"] and css_themes["dark_overrides"]:
        light_color_keys = {
            k for k, v in css_themes["light_tokens"].items()
            if parse_css_color(_resolve_var(v, css_themes["light_tokens"])) is not None
        }
        dark_color_keys = {
            k for k, v in css_themes["dark_overrides"].items()
            if parse_css_color(_resolve_var(v, css_themes["dark_effective"])) is not None
        }
        missing_in_dark = sorted(
            k for k in light_color_keys - dark_color_keys
            if k not in ("--accent-contrast", "--surface-2")
        )
        if missing_in_dark:
            findings.append(Finding(
                severity="INFO",
                layer="css_contrast",
                code="dark_theme_inherited_color_tokens",
                route=css_source,
                selector="[data-theme=dark]",
                message=f"{len(missing_in_dark)} light-mode color token(s) are not overridden in dark theme (inherited directly).",
                detail=", ".join(missing_in_dark[:15]) + ("..." if len(missing_in_dark) > 15 else ""),
                remediation="Verify inherited color tokens remain legible against dark surfaces.",
            ))

    # Focus-visible & high-contrast media signals
    if css_themes["outline_none_selectors"] and css_themes["focus_visible_count"] == 0:
        findings.append(Finding(
            severity="ERROR",
            layer="css_contrast",
            code="outline_none_without_focus_visible",
            route=css_source,
            selector=css_themes["outline_none_selectors"][0],
            message=f"Found {len(css_themes['outline_none_selectors'])} outline:none/0 rule(s) with zero :focus-visible rules in stylesheet.",
            remediation="Replace blanket outline:none with :focus-visible outline or ring styling for keyboard users.",
        ))
    elif css_themes["outline_none_selectors"]:
        findings.append(Finding(
            severity="INFO",
            layer="css_contrast",
            code="outline_none_with_focus_visible",
            route=css_source,
            selector="stylesheet",
            message=f"Found {len(css_themes['outline_none_selectors'])} outline:none/0 rule(s), paired with {css_themes['focus_visible_count']} :focus-visible rule(s).",
            remediation="Spot-check that no interactive element loses visible keyboard focus.",
        ))

    if css_themes["prefers_contrast_count"] == 0:
        findings.append(Finding(
            severity="INFO",
            layer="css_contrast",
            code="no_prefers_contrast_media",
            route=css_source,
            selector="stylesheet",
            message="Stylesheet has no @media (prefers-contrast: more) enhancements.",
            remediation="Optional: add stronger border/muted-text overrides for users requesting increased contrast.",
        ))
    if css_themes["forced_colors_count"] == 0:
        findings.append(Finding(
            severity="INFO",
            layer="css_contrast",
            code="no_forced_colors_media",
            route=css_source,
            selector="stylesheet",
            message="Stylesheet has no @media (forced-colors: active) rules.",
            remediation="Optional: verify key active/selected states remain distinguishable under Windows High Contrast mode.",
        ))
    if not css_themes["color_schemes"]:
        findings.append(Finding(
            severity="WARN",
            layer="css_contrast",
            code="missing_color_scheme_css",
            route=css_source,
            selector=":root",
            message="Stylesheet does not declare color-scheme (light/dark) for native form controls and scrollbars.",
            remediation="Add color-scheme: light / dark to :root and dark theme selectors.",
        ))

    return results, findings


# ---------------------------------------------------------------------------
# Per-route HTML accessibility auditor (Layers 1–4, 6–7)
# ---------------------------------------------------------------------------

def _parse_inline_style(style: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for decl in style.split(";"):
        if ":" not in decl:
            continue
        k, v = decl.split(":", 1)
        out[k.strip().lower()] = v.strip()
    return out


def audit_html_route(route: str, html_text: str) -> Tuple[Dict[str, Any], List[Finding], List[str]]:
    doc = parse_html(html_text)
    id_map = doc.id_map
    findings: List[Finding] = []
    css_hrefs: List[str] = []

    labels_by_for: Dict[str, List[Node]] = defaultdict(list)
    for n in doc.all_nodes:
        if n.tag == "label" and n.attr("for").strip():
            labels_by_for[n.attr("for").strip()].append(n)

    locale = infer_route_locale(route)
    stats: Dict[str, Any] = {
        "route": route,
        "inferredLocale": locale,
        "htmlLang": "",
        "htmlDir": "",
        "htmlBytes": len(html_text.encode("utf-8")),
        "totalNodes": len(doc.all_nodes),
        "duplicateIds": 0,
        "h1Count": 0,
        "mainCount": 0,
        "navCount": 0,
        "navUnnamed": 0,
        "hasAriaCurrentPage": False,
        "hasSkipLink": False,
        "skipLinkResolved": False,
        "focusableCount": 0,
        "positiveTabindexCount": 0,
        "ariaAttrCount": 0,
        "ariaHiddenFocusableCount": 0,
        "danglingIdrefCount": 0,
        "nestedInteractiveCount": 0,
        "formControlCount": 0,
        "unlabeledFormControlCount": 0,
        "svgCount": 0,
        "svgDecorative": 0,
        "svgLabeled": 0,
        "svgUnlabeledExposed": 0,
        "imgCount": 0,
        "imgMissingAlt": 0,
        "iframeCount": 0,
        "timeCount": 0,
        "tableCount": 0,
        "blankLinksCount": 0,
        "blankLinksNoNewTabCue": 0,
        "ambiguousLinkNames": 0,
        "inlineContrastPairs": 0,
        "cssLinks": [],
    }

    # Layer 6a: <html> lang / dir
    html_node = next((n for n in doc.all_nodes if n.tag == "html"), None)
    if html_node:
        lang = html_node.attr("lang").strip()
        hdir = html_node.attr("dir").strip()
        stats["htmlLang"] = lang
        stats["htmlDir"] = hdir
        if not lang:
            findings.append(Finding(
                severity="ERROR",
                layer="bilingual_sr",
                code="missing_html_lang",
                route=route,
                selector="html",
                message="<html> element is missing a lang attribute (WCAG 3.1.1).",
                remediation="Set lang='en' on English routes and lang='zh-CN' (or 'zh-Hans') on Chinese routes.",
            ))
        elif not BCP47_RE.match(lang):
            findings.append(Finding(
                severity="WARN",
                layer="bilingual_sr",
                code="invalid_html_lang_bcp47",
                route=route,
                selector="html",
                message=f"<html lang='{lang}'> is not valid BCP 47 syntax.",
                remediation="Use standard BCP 47 tags such as 'en', 'zh-CN', or 'zh-Hans'.",
            ))
        else:
            primary = lang.split("-")[0].lower()
            if primary != locale:
                findings.append(Finding(
                    severity="WARN",
                    layer="bilingual_sr",
                    code="html_lang_route_mismatch",
                    route=route,
                    selector="html",
                    message=f"Route {route} inferred locale '{locale}' but <html lang='{lang}'>.",
                    remediation="Ensure <html lang> matches the page's primary spoken language for screen readers.",
                ))
        if not hdir:
            findings.append(Finding(
                severity="INFO",
                layer="bilingual_sr",
                code="missing_html_dir",
                route=route,
                selector="html",
                message="<html> omits explicit dir='ltr' attribute.",
                remediation="Optional for LTR locales; explicit dir='ltr' improves consistency in mixed-direction contexts.",
            ))

    # Collect stylesheet links
    for n in doc.all_nodes:
        if n.tag == "link":
            rel = n.attr("rel").lower().split()
            href = n.attr("href").strip()
            if "stylesheet" in rel and href:
                css_hrefs.append(href)
    css_hrefs = list(dict.fromkeys(css_hrefs))
    stats["cssLinks"] = css_hrefs

    # Duplicate DOM IDs
    dup_ids: Dict[str, int] = {k: len(v) for k, v in id_map.items() if len(v) > 1}
    stats["duplicateIds"] = len(dup_ids)
    if dup_ids:
        for did, cnt in sorted(dup_ids.items())[:10]:
            findings.append(Finding(
                severity="ERROR",
                layer="aria_graph",
                code="duplicate_dom_id",
                route=route,
                selector=f"#{did}",
                message=f"Duplicate DOM id='{did}' appears {cnt} times (breaks label/ARIA IDREFs).",
                remediation="Ensure every id attribute is unique within the document.",
            ))

    # Skip-link detection (first focusable link with href=#...)
    first_focusable_link: Optional[Node] = None
    for n in doc.all_nodes:
        if n.inside_noscript or n.tag in ("head", "script", "style", "template"):
            continue
        if n.tag == "a" and n.has_attr("href"):
            first_focusable_link = n
            break
    if first_focusable_link and first_focusable_link.attr("href").startswith("#") and len(first_focusable_link.attr("href")) > 1:
        target_id = first_focusable_link.attr("href")[1:]
        stats["hasSkipLink"] = True
        if target_id in id_map:
            t_node = id_map[target_id][0]
            if t_node.is_inside_hidden() or t_node.is_inside_aria_hidden() or t_node.attr("aria-hidden").lower() == "true":
                findings.append(Finding(
                    severity="ERROR",
                    layer="keyboard_focus",
                    code="skip_link_target_hidden",
                    route=route,
                    selector=f"a[href='#{target_id}']",
                    message=f"Skip link targets '#{target_id}', which is hidden or inside aria-hidden='true'.",
                    remediation="Point skip links to a visible <main id='...'> landmark.",
                ))
            else:
                stats["skipLinkResolved"] = True
        else:
            findings.append(Finding(
                severity="ERROR",
                layer="keyboard_focus",
                code="skip_link_target_missing",
                route=route,
                selector=f"a[href='#{target_id}']",
                message=f"Skip link targets '#{target_id}', which does not exist in the document.",
                remediation=f"Add id='{target_id}' to the <main> landmark or fix the skip link href.",
            ))
    else:
        findings.append(Finding(
            severity="WARN",
            layer="keyboard_focus",
            code="missing_skip_link",
            route=route,
            selector="body",
            message="No 'skip to main content' anchor link found as the first link on the page (WCAG 2.4.1).",
            remediation="Add a visually-hidden-until-focused <a href='#main'>Skip to main content</a> at the top of <body>.",
        ))

    nav_nodes: List[Node] = []
    link_names_to_hrefs: Dict[str, Set[str]] = defaultdict(set)
    radio_checkbox_groups: Dict[str, List[Node]] = defaultdict(list)
    tab_nodes: List[Node] = []
    svg_title_ids: Dict[str, int] = defaultdict(int)
    seen_redundant_roles: Counter = Counter()
    seen_blank_no_cue = 0
    seen_unlabeled_svgs = 0
    seen_en_in_zh_labels = 0
    seen_han_in_en_labels = 0

    for n in doc.all_nodes:
        if n.tag == "#document" or n.inside_noscript:
            continue
        if n.tag in ("script", "style", "template"):
            continue

        # Count aria-* attributes & check typos
        for attr_name in n.attrs:
            if attr_name.startswith("aria-"):
                stats["ariaAttrCount"] += 1
                if attr_name not in KNOWN_ARIA_ATTRS:
                    findings.append(Finding(
                        severity="ERROR",
                        layer="aria_graph",
                        code="unknown_aria_attribute",
                        route=route,
                        selector=n.short_selector(),
                        message=f"Unknown or misspelled ARIA attribute '{attr_name}' on <{n.tag}>.",
                        remediation="Check WAI-ARIA 1.2 spelling (e.g., aria-label, aria-labelledby, aria-expanded).",
                    ))

        # Layer 1a: ARIA roles
        role_raw = n.attr("role").strip()
        primary_role = ""
        if role_raw:
            roles = [r.lower() for r in role_raw.split()]
            primary_role = roles[0]
            for r in roles:
                if r in ABSTRACT_ARIA_ROLES:
                    findings.append(Finding(
                        severity="ERROR",
                        layer="aria_graph",
                        code="abstract_aria_role",
                        route=route,
                        selector=n.short_selector(),
                        message=f"Element <{n.tag}> uses abstract ARIA role='{r}' (never allowed in author markup).",
                        remediation="Use a concrete WAI-ARIA 1.2 role instead.",
                    ))
                elif r not in CONCRETE_ARIA_ROLES:
                    findings.append(Finding(
                        severity="ERROR",
                        layer="aria_graph",
                        code="invalid_aria_role",
                        route=route,
                        selector=n.short_selector(),
                        message=f"Element <{n.tag}> uses invalid/unknown role='{r}'.",
                        remediation="Verify role name against WAI-ARIA 1.2 specification.",
                    ))
                elif r in DEPRECATED_ARIA_ROLES:
                    findings.append(Finding(
                        severity="WARN",
                        layer="aria_graph",
                        code="deprecated_aria_role",
                        route=route,
                        selector=n.short_selector(),
                        message=f"Role '{r}' is deprecated in WAI-ARIA 1.2.",
                        remediation="Replace with role='list' or semantic <ul>.",
                    ))
            if primary_role in REDUNDANT_NATIVE_ROLES.get(n.tag, set()):
                seen_redundant_roles[(n.tag, primary_role)] += 1
            # Required ARIA attributes
            req_attrs = REQUIRED_ARIA_ATTRS_BY_ROLE.get(primary_role, ())
            for ra in req_attrs:
                if not n.has_attr(ra):
                    findings.append(Finding(
                        severity="ERROR",
                        layer="aria_graph",
                        code="missing_required_aria_attr",
                        route=route,
                        selector=n.short_selector(),
                        message=f"role='{primary_role}' requires '{ra}' attribute (WCAG 4.1.2).",
                        remediation=f"Add {ra} with the current widget state/value.",
                    ))
            # Prohibited aria-label/labelledby on presentation/none
            if primary_role in ("none", "presentation") and (n.has_attr("aria-label") or n.has_attr("aria-labelledby")):
                findings.append(Finding(
                    severity="WARN",
                    layer="aria_graph",
                    code="aria_label_on_presentation",
                    route=route,
                    selector=n.short_selector(),
                    message=f"<{n.tag} role='{primary_role}'> specifies aria-label/labelledby (triggers role conflict).",
                    remediation="Remove aria-label/labelledby or change role to a meaningful landmark/img.",
                ))
            if primary_role == "tab":
                tab_nodes.append(n)
            if primary_role in ("dialog", "alertdialog"):
                aname, _ = compute_accessible_name(n, id_map, labels_by_for, allow_content=False)
                if not aname:
                    findings.append(Finding(
                        severity="ERROR",
                        layer="forms_widgets",
                        code="dialog_missing_name",
                        route=route,
                        selector=n.short_selector(),
                        message=f"role='{primary_role}' has no accessible name.",
                        remediation="Add aria-labelledby pointing to the modal heading or an aria-label.",
                    ))

        # Prohibited aria-label on bare generic elements without role
        if not role_raw and n.tag in GENERIC_NON_LABELABLE_TAGS and (n.has_attr("aria-label") or n.has_attr("aria-labelledby")):
            findings.append(Finding(
                severity="WARN",
                layer="aria_graph",
                code="aria_label_on_generic_element",
                route=route,
                selector=n.short_selector(),
                message=f"Bare <{n.tag}> has aria-label/labelledby without a role (ignored by many screen readers).",
                remediation="Add an appropriate role (e.g., region, note, img) or use a semantic element.",
            ))

        # Layer 1b: IDREF resolution
        for ref_attr in IDREF_ARIA_ATTRS:
            val = n.attr(ref_attr).strip()
            if not val:
                continue
            for ref in val.split():
                if ref not in id_map:
                    stats["danglingIdrefCount"] += 1
                    findings.append(Finding(
                        severity="ERROR",
                        layer="aria_graph",
                        code="dangling_aria_idref",
                        route=route,
                        selector=n.short_selector(),
                        message=f"{ref_attr} references missing id='{ref}'.",
                        remediation=f"Ensure an element with id='{ref}' is rendered in the DOM or remove the stale reference.",
                    ))
                elif ref in dup_ids:
                    findings.append(Finding(
                        severity="ERROR",
                        layer="aria_graph",
                        code="aria_idref_points_to_duplicate",
                        route=route,
                        selector=n.short_selector(),
                        message=f"{ref_attr} references duplicate id='{ref}'.",
                        remediation="Make referenced element IDs unique.",
                    ))

        # Layer 1c: Focusable element inside aria-hidden="true"
        if is_focusable(n):
            stats["focusableCount"] += 1
            if n.attr("aria-hidden").lower() == "true" or n.is_inside_aria_hidden():
                stats["ariaHiddenFocusableCount"] += 1
                findings.append(Finding(
                    severity="ERROR",
                    layer="aria_graph",
                    code="focusable_in_aria_hidden",
                    route=route,
                    selector=n.short_selector(),
                    message=f"Focusable <{n.tag}> is aria-hidden='true' or inside an aria-hidden='true' subtree (WCAG 4.1.2).",
                    remediation="Remove aria-hidden='true' or add tabindex='-1' / inert to non-visible focusable controls.",
                ))

        # Layer 2a: tabindex > 0
        ti_raw = n.attr("tabindex").strip()
        if ti_raw:
            try:
                ti = int(ti_raw)
                if ti > 0:
                    stats["positiveTabindexCount"] += 1
                    findings.append(Finding(
                        severity="WARN",
                        layer="keyboard_focus",
                        code="positive_tabindex",
                        route=route,
                        selector=n.short_selector(),
                        message=f"Positive tabindex='{ti}' overrides natural DOM focus order (WCAG 2.4.3).",
                        remediation="Use tabindex='0' (in DOM order) or tabindex='-1' (programmatic focus only).",
                    ))
            except ValueError:
                findings.append(Finding(
                    severity="WARN",
                    layer="keyboard_focus",
                    code="invalid_tabindex",
                    route=route,
                    selector=n.short_selector(),
                    message=f"Non-integer tabindex='{ti_raw}' on <{n.tag}>.",
                    remediation="Use integer values -1 or 0.",
                ))

        # Layer 2b: Nested interactive elements
        if n.tag in INTERACTIVE_TAGS and not (n.tag == "input" and n.attr("type").lower() == "hidden"):
            for anc in n.iter_ancestors():
                if anc.tag in ("a", "button") and not (anc.tag == "a" and not anc.has_attr("href")):
                    stats["nestedInteractiveCount"] += 1
                    findings.append(Finding(
                        severity="ERROR",
                        layer="keyboard_focus",
                        code="nested_interactive_element",
                        route=route,
                        selector=f"{anc.short_selector()} > ... > {n.short_selector()}",
                        message=f"Interactive <{n.tag}> nested inside interactive <{anc.tag}> (invalid HTML5 & broken keyboard UX).",
                        remediation="Separate the link and button as siblings instead of nesting them.",
                    ))
                    break

        # Layer 2c: Non-native interactive role focusability / onclick
        if primary_role in INTERACTIVE_NON_NATIVE_ROLES and n.tag not in INTERACTIVE_TAGS:
            if not n.has_attr("tabindex") and not n.has_attr("disabled"):
                findings.append(Finding(
                    severity="ERROR",
                    layer="keyboard_focus",
                    code="interactive_role_not_focusable",
                    route=route,
                    selector=n.short_selector(),
                    message=f"Non-native <{n.tag} role='{primary_role}'> is missing tabindex='0'.",
                    remediation="Prefer native <button>/<a> elements, or add tabindex='0' and Enter/Space key handlers.",
                ))
        if n.has_attr("onclick") and n.tag in ("div", "span", "li", "tr", "td", "img", "p"):
            if not primary_role or not n.has_attr("tabindex"):
                findings.append(Finding(
                    severity="WARN",
                    layer="keyboard_focus",
                    code="onclick_on_non_interactive",
                    route=route,
                    selector=n.short_selector(),
                    message=f"<{n.tag}> has inline onclick without interactive role/tabindex.",
                    remediation="Use <button type='button'> or <a href> instead.",
                ))

        # Landmarks & headings
        if n.tag == "h1" and n.attr("aria-hidden").lower() != "true":
            stats["h1Count"] += 1
        if n.tag == "main" or primary_role == "main":
            stats["mainCount"] += 1
        if n.tag == "nav" or primary_role == "navigation":
            nav_nodes.append(n)
        if n.attr("aria-current").lower() == "page":
            stats["hasAriaCurrentPage"] = True

        # Layer 3a: Labels and form controls
        if n.tag == "label" and n.attr("for").strip():
            fref = n.attr("for").strip()
            if fref not in id_map:
                stats["danglingIdrefCount"] += 1
                findings.append(Finding(
                    severity="ERROR",
                    layer="forms_widgets",
                    code="dangling_label_for",
                    route=route,
                    selector=f"label[for='{fref}']",
                    message=f"<label for='{fref}'> points to a missing element id.",
                    remediation="Match label[for] to the control's exact id.",
                ))
        if n.tag in ("input", "select", "textarea"):
            itype = n.attr("type").lower() if n.tag == "input" else n.tag
            if n.tag == "input" and not n.has_attr("type"):
                findings.append(Finding(
                    severity="INFO",
                    layer="forms_widgets",
                    code="input_missing_explicit_type",
                    route=route,
                    selector=n.short_selector(),
                    message="<input> omits explicit type attribute (defaults to 'text').",
                    remediation="Specify type='text', 'search', 'email', etc. explicitly.",
                ))
            if n.tag == "input" and itype == "image":
                if not n.attr("alt").strip():
                    findings.append(Finding(
                        severity="ERROR",
                        layer="forms_widgets",
                        code="input_image_missing_alt",
                        route=route,
                        selector=n.short_selector(),
                        message="<input type='image'> is missing descriptive alt text.",
                        remediation="Add a descriptive alt attribute explaining the action.",
                    ))
            elif not (n.tag == "input" and itype in LABELABLE_INPUT_EXCLUDED_TYPES):
                stats["formControlCount"] += 1
                aname, src = compute_accessible_name(n, id_map, labels_by_for)
                if not aname:
                    stats["unlabeledFormControlCount"] += 1
                    ph = n.attr("placeholder").strip()
                    msg = (
                        f"<{n.tag} type='{itype}'> relies on placeholder='{ph}' only (no accessible label, WCAG 3.3.2)."
                        if ph
                        else f"<{n.tag} type='{itype}'> has no accessible name (WCAG 1.3.1 / 4.1.2)."
                    )
                    findings.append(Finding(
                        severity="ERROR",
                        layer="forms_widgets",
                        code="placeholder_only_control" if ph else "unlabeled_form_control",
                        route=route,
                        selector=n.short_selector(),
                        message=msg,
                        remediation="Associate a visible <label for='...'> or provide aria-label/aria-labelledby.",
                    ))
                if n.tag == "input" and itype in ("radio", "checkbox") and n.attr("name").strip():
                    radio_checkbox_groups[f"{itype}:{n.attr('name').strip()}"].append(n)
        if n.tag == "button" and not n.has_attr("type"):
            if any(a.tag == "form" for a in n.iter_ancestors()):
                findings.append(Finding(
                    severity="INFO",
                    layer="forms_widgets",
                    code="button_missing_type_in_form",
                    route=route,
                    selector=n.short_selector(),
                    message="<button> inside <form> omits explicit type (defaults to 'submit').",
                    remediation="Add type='button' or type='submit' explicitly.",
                ))
        if n.tag == "dialog":
            aname, _ = compute_accessible_name(n, id_map, labels_by_for, allow_content=False)
            if not aname:
                findings.append(Finding(
                    severity="ERROR",
                    layer="forms_widgets",
                    code="dialog_missing_name",
                    route=route,
                    selector=n.short_selector(),
                    message="<dialog> element has no accessible name.",
                    remediation="Add aria-labelledby pointing to the dialog title or aria-label.",
                ))

        # Layer 4: SVG, image & iframe hygiene
        if n.tag == "svg" and not (n.parent and n.parent.inside_svg):
            stats["svgCount"] += 1
            is_hidden = n.attr("aria-hidden").lower() == "true" or n.is_inside_aria_hidden()
            is_pres = primary_role in ("none", "presentation")
            has_title = any(c.tag == "title" and c.raw_text() for c in n.children)
            has_label = bool(n.attr("aria-label").strip() or n.attr("aria-labelledby").strip())
            if is_hidden or is_pres:
                stats["svgDecorative"] += 1
            elif has_label or has_title:
                stats["svgLabeled"] += 1
                if primary_role != "img" and not n.has_attr("role"):
                    findings.append(Finding(
                        severity="INFO",
                        layer="svg_media",
                        code="svg_labeled_missing_role_img",
                        route=route,
                        selector=n.short_selector(),
                        message="Labeled <svg> omits role='img' (older VoiceOver/Safari may skip it).",
                        remediation="Add role='img' to informative SVGs.",
                    ))
            else:
                stats["svgUnlabeledExposed"] += 1
                seen_unlabeled_svgs += 1
                if seen_unlabeled_svgs <= 5:
                    findings.append(Finding(
                        severity="WARN",
                        layer="svg_media",
                        code="svg_unlabeled_exposed",
                        route=route,
                        selector=n.short_selector(),
                        message="<svg> lacks both aria-hidden='true' and an accessible name (role='img' + aria-label/<title>).",
                        remediation="Add aria-hidden='true' for decorative icons, or role='img' + aria-label/<title> for meaningful graphics.",
                    ))
            for d in n.iter_descendants():
                if d.tag in ("title", "desc") and d.attr("id").strip():
                    svg_title_ids[d.attr("id").strip()] += 1
        if n.tag == "img":
            stats["imgCount"] += 1
            if not n.has_attr("alt"):
                stats["imgMissingAlt"] += 1
                findings.append(Finding(
                    severity="ERROR",
                    layer="svg_media",
                    code="img_missing_alt",
                    route=route,
                    selector=n.short_selector(),
                    message="<img> element is missing alt attribute (WCAG 1.1.1).",
                    remediation="Add descriptive alt text or alt='' if purely decorative.",
                ))
            else:
                alt = n.attr("alt").strip()
                if alt and FILENAME_ALT_RE.match(alt):
                    findings.append(Finding(
                        severity="WARN",
                        layer="svg_media",
                        code="img_generic_or_filename_alt",
                        route=route,
                        selector=n.short_selector(),
                        message=f"<img alt='{alt[:40]}'> looks like a filename or generic placeholder.",
                        remediation="Replace with concise, meaningful alternative text.",
                    ))
        if n.tag == "iframe":
            stats["iframeCount"] += 1
            if not n.attr("title").strip() and not n.attr("aria-label").strip():
                findings.append(Finding(
                    severity="ERROR",
                    layer="svg_media",
                    code="iframe_missing_title",
                    route=route,
                    selector=n.short_selector(),
                    message="<iframe> lacks a title attribute (WCAG 4.1.2).",
                    remediation="Add a descriptive title attribute explaining the embedded frame.",
                ))

        # Layer 5b: Inline style contrast check
        style_attr = n.attr("style").strip()
        if style_attr:
            decls = _parse_inline_style(style_attr)
            c_raw = decls.get("color")
            b_raw = decls.get("background-color") or decls.get("background")
            if c_raw and b_raw:
                fg = parse_css_color(c_raw)
                bg = parse_css_color(b_raw)
                if fg and bg and bg[3] >= 0.9:
                    stats["inlineContrastPairs"] += 1
                    ratio = contrast_ratio(fg, bg)
                    if ratio < 3.0:
                        findings.append(Finding(
                            severity="ERROR",
                            layer="css_contrast",
                            code="inline_contrast_fail",
                            route=route,
                            selector=n.short_selector(),
                            message=f"Inline style color ({rgba_to_hex(fg)}) on background ({rgba_to_hex(bg)}) has contrast {ratio:.2f}:1 (< 3.0:1).",
                            remediation="Increase contrast to >= 4.5:1 (normal text).",
                        ))
                    elif ratio < 4.5:
                        findings.append(Finding(
                            severity="WARN",
                            layer="css_contrast",
                            code="inline_contrast_large_only",
                            route=route,
                            selector=n.short_selector(),
                            message=f"Inline style color ({rgba_to_hex(fg)}) on background ({rgba_to_hex(bg)}) has contrast {ratio:.2f}:1 (< 4.5:1).",
                            remediation="Ensure text is >= 18px bold / 24px regular, or increase contrast to >= 4.5:1.",
                        ))

        # Layer 6b: Bilingual aria-label/title script hygiene
        eff_lang = n.immediate_lang().split("-")[0].lower() or locale
        for check_attr in ("aria-label", "title"):
            av = n.attr(check_attr).strip()
            if not av:
                continue
            if eff_lang == "en" and HAN_RE.search(av):
                seen_han_in_en_labels += 1
                if seen_han_in_en_labels <= 5:
                    findings.append(Finding(
                        severity="WARN",
                        layer="bilingual_sr",
                        code="han_in_english_aria_label",
                        route=route,
                        selector=f"{n.short_selector()}[{check_attr}]",
                        message=f"English-context {check_attr} contains Han characters: '{av[:48]}'.",
                        remediation="Translate the accessible label to English or set lang='zh-CN' on the element.",
                    ))
            elif eff_lang == "zh" and av.lower() in COMMON_EN_UI_LABELS:
                seen_en_in_zh_labels += 1
                if seen_en_in_zh_labels <= 5:
                    findings.append(Finding(
                        severity="WARN",
                        layer="bilingual_sr",
                        code="english_ui_label_in_zh_route",
                        route=route,
                        selector=f"{n.short_selector()}[{check_attr}]",
                        message=f"Chinese-context {check_attr} uses untranslated English UI label '{av}'.",
                        remediation="Localize the aria-label/title into Chinese for screen-reader users.",
                    ))

        # Inline lang= BCP 47 validation
        if n.tag != "html" and n.has_attr("lang"):
            il = n.attr("lang").strip()
            if il and not BCP47_RE.match(il):
                findings.append(Finding(
                    severity="WARN",
                    layer="bilingual_sr",
                    code="invalid_inline_lang",
                    route=route,
                    selector=n.short_selector(),
                    message=f"Inline lang='{il}' on <{n.tag}> is not valid BCP 47 syntax.",
                    remediation="Use valid BCP 47 language subtags (e.g. 'en', 'zh-CN').",
                ))

        # <time datetime> validation
        if n.tag == "time":
            stats["timeCount"] += 1
            dt_val = n.attr("datetime").strip()
            if dt_val and not ISO_DATETIME_RE.match(dt_val):
                findings.append(Finding(
                    severity="WARN",
                    layer="bilingual_sr",
                    code="invalid_time_datetime",
                    route=route,
                    selector=n.short_selector(),
                    message=f"<time datetime='{dt_val}'> is not standard ISO 8601 format.",
                    remediation="Use YYYY-MM-DD or full ISO 8601 timestamp with timezone.",
                ))

        # <table> semantics
        if n.tag == "table":
            stats["tableCount"] += 1
            ths = [d for d in n.iter_descendants() if d.tag == "th"]
            has_caption = any(c.tag == "caption" for c in n.children)
            if not ths:
                findings.append(Finding(
                    severity="WARN",
                    layer="bilingual_sr",
                    code="table_missing_headers",
                    route=route,
                    selector=n.short_selector(),
                    message="<table> has no <th> header cells.",
                    remediation="Add <th scope='col'> / <th scope='row'> headers (or role='presentation' for layout tables).",
                ))
            elif any(not th.has_attr("scope") for th in ths):
                findings.append(Finding(
                    severity="INFO",
                    layer="bilingual_sr",
                    code="table_th_missing_scope",
                    route=route,
                    selector=n.short_selector(),
                    message="One or more <th> cells omit explicit scope='col'|'row'.",
                    remediation="Add scope attributes for unambiguous screen-reader table navigation.",
                ))
            if not has_caption and not n.attr("aria-label").strip() and not n.attr("aria-labelledby").strip():
                findings.append(Finding(
                    severity="INFO",
                    layer="bilingual_sr",
                    code="table_missing_caption",
                    route=route,
                    selector=n.short_selector(),
                    message="<table> has no <caption> or aria-label.",
                    remediation="Add a concise <caption> or aria-label summarizing the table.",
                ))

        # <a target="_blank"> & duplicate link names
        if n.tag == "a" and n.has_attr("href"):
            href = n.attr("href").strip()
            aname, _ = compute_accessible_name(n, id_map, labels_by_for)
            if n.attr("target").lower() == "_blank":
                stats["blankLinksCount"] += 1
                rel_tokens = set(n.attr("rel").lower().split())
                if "noopener" not in rel_tokens and "noreferrer" not in rel_tokens:
                    findings.append(Finding(
                        severity="WARN",
                        layer="bilingual_sr",
                        code="blank_link_missing_noopener",
                        route=route,
                        selector=n.short_selector(),
                        message=f"<a target='_blank' href='{href[:60]}'> lacks rel='noopener'.",
                        remediation="Add rel='noopener noreferrer'.",
                    ))
                combined_cue = f"{aname} {n.attr('title')}"
                if not NEW_TAB_CUE_RE.search(combined_cue):
                    stats["blankLinksNoNewTabCue"] += 1
                    seen_blank_no_cue += 1
            if aname and href and not href.startswith("#") and n.attr("aria-hidden").lower() != "true":
                norm_name = re.sub(r"\s+", " ", aname.lower()).strip()
                if len(norm_name) >= 2:
                    link_names_to_hrefs[norm_name].add(href)

    # Emit rolled-up summaries for high-cardinality checks
    if seen_redundant_roles:
        for (tag_name, role_name), cnt in seen_redundant_roles.items():
            findings.append(Finding(
                severity="INFO",
                layer="aria_graph",
                code="redundant_native_role",
                route=route,
                selector=f"{tag_name}[role={role_name}]",
                message=f"<{tag_name}> carries redundant explicit role='{role_name}' ({cnt}x).",
                remediation="Native HTML semantics already expose this role; redundant role can be omitted.",
            ))
    if seen_unlabeled_svgs > 5:
        findings.append(Finding(
            severity="WARN",
            layer="svg_media",
            code="svg_unlabeled_exposed_overflow",
            route=route,
            selector="svg",
            message=f"{seen_unlabeled_svgs - 5} additional unlabeled <svg> elements omitted from individual findings.",
            remediation="Audit decorative SVGs and mark them aria-hidden='true'.",
        ))
    if seen_blank_no_cue > 0:
        findings.append(Finding(
            severity="INFO",
            layer="bilingual_sr",
            code="blank_links_missing_new_tab_cue",
            route=route,
            selector="a[target=_blank]",
            message=f"{seen_blank_no_cue}/{stats['blankLinksCount']} target='_blank' links omit a screen-reader 'opens in new tab' cue.",
            remediation="Consider appending an sr-only '(opens in new tab)' / '(新窗口打开)' span on external links.",
        ))
    if seen_han_in_en_labels > 5:
        findings.append(Finding(
            severity="WARN",
            layer="bilingual_sr",
            code="han_in_english_aria_label_overflow",
            route=route,
            selector="[aria-label]",
            message=f"{seen_han_in_en_labels - 5} additional English-route aria-label/title attributes contain Han characters.",
            remediation="Translate all accessible UI labels into English on /en routes.",
        ))
    if seen_en_in_zh_labels > 5:
        findings.append(Finding(
            severity="WARN",
            layer="bilingual_sr",
            code="english_ui_label_in_zh_route_overflow",
            route=route,
            selector="[aria-label]",
            message=f"{seen_en_in_zh_labels - 5} additional Chinese-route aria-label/title attributes use English UI labels.",
            remediation="Localize UI aria-labels into Chinese on Chinese routes.",
        ))

    # Landmark checks
    stats["navCount"] = len(nav_nodes)
    nav_labels: Counter = Counter()
    for nv in nav_nodes:
        aname, _ = compute_accessible_name(nv, id_map, labels_by_for, allow_content=False)
        if not aname:
            stats["navUnnamed"] += 1
        else:
            nav_labels[aname.lower()] += 1
    if len(nav_nodes) > 1 and stats["navUnnamed"] > 0:
        findings.append(Finding(
            severity="WARN",
            layer="keyboard_focus",
            code="duplicate_nav_missing_label",
            route=route,
            selector="nav",
            message=f"Page has {len(nav_nodes)} <nav> landmarks, and {stats['navUnnamed']} lack aria-label/aria-labelledby.",
            remediation="Give every <nav> a distinct accessible name (e.g., 'Primary navigation', 'Categories').",
        ))
    for lbl, cnt in nav_labels.items():
        if cnt > 1:
            findings.append(Finding(
                severity="WARN",
                layer="keyboard_focus",
                code="non_unique_nav_label",
                route=route,
                selector="nav",
                message=f"Multiple <nav> landmarks share the identical label '{lbl}' ({cnt}x).",
                remediation="Differentiate navigation landmark labels so screen readers can distinguish them.",
            ))
    if stats["navCount"] > 0 and not stats["hasAriaCurrentPage"]:
        findings.append(Finding(
            severity="INFO",
            layer="keyboard_focus",
            code="nav_missing_aria_current_page",
            route=route,
            selector="nav a",
            message="No navigation link carries aria-current='page' to announce the active route.",
            remediation="Add aria-current='page' on the active link inside <nav>.",
        ))
    if stats["mainCount"] == 0:
        findings.append(Finding(
            severity="ERROR",
            layer="keyboard_focus",
            code="missing_main_landmark",
            route=route,
            selector="body",
            message="Document has no <main> landmark.",
            remediation="Wrap primary page content in a single <main> element.",
        ))
    elif stats["mainCount"] > 1:
        findings.append(Finding(
            severity="ERROR",
            layer="keyboard_focus",
            code="multiple_main_landmarks",
            route=route,
            selector="main",
            message=f"Document has {stats['mainCount']} <main> landmarks (should be 1 visible).",
            remediation="Keep only one visible <main> landmark per page.",
        ))
    if stats["h1Count"] == 0:
        findings.append(Finding(
            severity="WARN",
            layer="keyboard_focus",
            code="missing_h1",
            route=route,
            selector="body",
            message="Document has no visible <h1> heading.",
            remediation="Provide one visible <h1> describing the page topic.",
        ))

    # Radio/checkbox group fieldset check
    for gkey, controls in radio_checkbox_groups.items():
        if len(controls) > 1:
            if not any(any(a.tag == "fieldset" for a in c.iter_ancestors()) for c in controls):
                findings.append(Finding(
                    severity="INFO",
                    layer="forms_widgets",
                    code="group_missing_fieldset",
                    route=route,
                    selector=gkey,
                    message=f"Control group '{gkey}' ({len(controls)} inputs) is not wrapped in <fieldset>+<legend>.",
                    remediation="Group related radio/checkbox options inside <fieldset> with a <legend>.",
                ))

    # Tab wiring check
    for tab in tab_nodes:
        ctrl = tab.attr("aria-controls").strip()
        if not ctrl:
            findings.append(Finding(
                severity="INFO",
                layer="forms_widgets",
                code="tab_missing_aria_controls",
                route=route,
                selector=tab.short_selector(),
                message="role='tab' omits aria-controls pointing to its tabpanel.",
                remediation="Link each tab to its panel ID via aria-controls.",
            ))
        elif ctrl in id_map:
            panel_role = id_map[ctrl][0].attr("role").lower()
            if panel_role != "tabpanel":
                findings.append(Finding(
                    severity="WARN",
                    layer="forms_widgets",
                    code="tab_controls_non_tabpanel",
                    route=route,
                    selector=tab.short_selector(),
                    message=f"role='tab' aria-controls='#{ctrl}' targets role='{panel_role or '(none)'}' instead of 'tabpanel'.",
                    remediation="Set role='tabpanel' on the controlled panel.",
                ))

    # Ambiguous duplicate link names (WCAG 2.4.4)
    for lname, hrefs in sorted(link_names_to_hrefs.items()):
        if len(hrefs) > 1 and (lname in GENERIC_LINK_NAMES or len(hrefs) >= 2):
            if lname in GENERIC_LINK_NAMES:
                stats["ambiguousLinkNames"] += 1
                findings.append(Finding(
                    severity="WARN",
                    layer="link_purpose",
                    code="ambiguous_generic_link_name",
                    route=route,
                    selector=f"a ('{lname}')",
                    message=f"Generic link text '{lname}' points to {len(hrefs)} distinct URLs (WCAG 2.4.4).",
                    detail=", ".join(sorted(hrefs)[:4]),
                    remediation="Give each link unique contextual text or descriptive aria-label.",
                ))

    # Duplicate SVG <title>/<desc> IDs (already caught by duplicate_dom_id, track cleanly)
    _ = svg_title_ids

    return stats, findings, css_hrefs


# ---------------------------------------------------------------------------
# HTTP fetcher (read-only, bounded, polite)
# ---------------------------------------------------------------------------

def fetch_url(
    url: str,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_HTML_BYTES,
) -> Tuple[int, str, str, int]:
    """Fetch URL read-only. Returns (status, content_type, decoded_text, wire_bytes)."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,text/css,*/*;q=0.8",
            "Accept-Encoding": "gzip, identity",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        status = getattr(resp, "status", resp.getcode())
        ctype = resp.headers.get("Content-Type", "")
        cenc = resp.headers.get("Content-Encoding", "").lower().strip()
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError(f"Response exceeded max_bytes={max_bytes}: {url}")
        wire_len = len(raw)
        if cenc == "gzip":
            raw = gzip.decompress(raw)
        m_cs = re.search(r"charset=([a-zA-Z0-9_-]+)", ctype, re.I)
        encoding = m_cs.group(1) if m_cs else "utf-8"
        text = raw.decode(encoding, errors="replace")
        return status, ctype, text, wire_len


def resolve_css_url(base_url: str, route: str, href: str) -> Optional[str]:
    full = urllib.parse.urljoin(urllib.parse.urljoin(base_url, route), href)
    p_base = urllib.parse.urlsplit(base_url)
    p_full = urllib.parse.urlsplit(full)
    if p_full.scheme in ("http", "https") and p_full.netloc == p_base.netloc:
        return full
    return None


def build_markdown_report(report: Dict[str, Any]) -> str:
    lines: List[str] = [
        "# WCAG 2.2 ARIA, Keyboard, SVG & CSS Contrast Audit",
        "",
        f"- **Base URL**: `{report['baseUrl']}`",
        f"- **Timestamp (UTC)**: `{report['timestamp']}`",
        f"- **Routes audited**: `{len(report['routes'])}` · **Stylesheets audited**: `{len(report['stylesheets'])}`",
        f"- **Summary**: `{report['summary']['ERROR']} ERROR` · `{report['summary']['WARN']} WARN` · `{report['summary']['INFO']} INFO`",
        "",
        "## Route Accessibility Scorecard",
        "",
        "| Route | Lang | Focusable | AriaHidden+Focus | Dangling IDREF | Nested | Forms (Unlab) | SVGs (Dec/Lbl/Exp) | Nav (Unlab) | Skip |",
        "|---|---|---:|---:|---:|---:|---:|---|---:|---|",
    ]
    for r in report["routes"]:
        skip = "ok" if r["skipLinkResolved"] else ("broken" if r["hasSkipLink"] else "none")
        lines.append(
            f"| `{r['route']}` | `{r['htmlLang'] or '-'}` | {r['focusableCount']} | "
            f"{r['ariaHiddenFocusableCount']} | {r['danglingIdrefCount']} | "
            f"{r['nestedInteractiveCount']} | {r['formControlCount']} ({r['unlabeledFormControlCount']}) | "
            f"{r['svgDecorative']}/{r['svgLabeled']}/{r['svgUnlabeledExposed']} | "
            f"{r['navCount']} ({r['navUnnamed']}) | `{skip}` |"
        )
    if report["contrastMatrix"]:
        lines.extend([
            "",
            "## CSS Color-Token Contrast Matrix (Non-AAA & Selected Key Pairs)",
            "",
            "| Theme | Foreground | Background | Ratio | Status |",
            "|---|---|---|---:|---|",
        ])
        interesting = [
            c for c in report["contrastMatrix"]
            if c["status"] != "PASS_AAA" or c["fgToken"] in ("--ink", "--ink-3", "--ink-4", "--accent-ink", "--accent-contrast")
        ]
        for c in interesting[:60]:
            lines.append(
                f"| `{c['theme']}` | `{c['fgToken']}` (`{c['fgHex']}`) | "
                f"`{c['bgToken']}` (`{c['bgHex']}`) | **{c['ratio']:.2f}:1** | `{c['status']}` |"
            )
    if report["findings"]:
        lines.extend(["", "## Findings", ""])
        for f in report["findings"]:
            lines.append(
                f"- **[{f['severity']}]** `{f['code']}` on `{f['route']}` (`{f['selector']}`): {f['message']}"
            )
    return "\n".join(lines) + "\n"


def run_audit(
    base_url: str,
    routes: Sequence[str],
    timeout: float = DEFAULT_TIMEOUT,
    delay: float = DEFAULT_DELAY,
    max_html_bytes: int = DEFAULT_MAX_HTML_BYTES,
    max_css_bytes: int = DEFAULT_MAX_CSS_BYTES,
    skip_css: bool = False,
) -> Dict[str, Any]:
    started = time.monotonic()
    route_stats: List[Dict[str, Any]] = []
    all_findings: List[Finding] = []
    css_urls: Set[str] = set()
    transport_errors: List[Dict[str, str]] = []
    total_wire_bytes = 0
    requests_made = 0

    for idx, route in enumerate(routes):
        if idx > 0 and delay > 0:
            time.sleep(delay)
        url = urllib.parse.urljoin(base_url.rstrip("/") + "/", route.lstrip("/"))
        if route == "/":
            url = base_url.rstrip("/") + "/"
        requests_made += 1
        try:
            status, ctype, text, wlen = fetch_url(url, timeout=timeout, max_bytes=max_html_bytes)
            total_wire_bytes += wlen
        except Exception as exc:
            transport_errors.append({"url": url, "error": str(exc)})
            all_findings.append(Finding(
                severity="ERROR",
                layer="transport",
                code="fetch_failed",
                route=route,
                message=f"Failed to fetch {url}: {exc}",
            ))
            continue
        if status >= 400:
            all_findings.append(Finding(
                severity="ERROR",
                layer="transport",
                code="http_error_status",
                route=route,
                message=f"Route {route} returned HTTP {status}.",
            ))
            continue
        if "html" not in ctype.lower():
            all_findings.append(Finding(
                severity="WARN",
                layer="transport",
                code="non_html_content_type",
                route=route,
                message=f"Route {route} returned Content-Type '{ctype}'.",
            ))
        st, fnd, chrefs = audit_html_route(route, text)
        st["httpStatus"] = status
        st["wireBytes"] = wlen
        route_stats.append(st)
        all_findings.extend(fnd)
        for href in chrefs:
            resolved = resolve_css_url(base_url, route, href)
            if resolved:
                css_urls.add(resolved)

    contrast_matrix: List[Dict[str, Any]] = []
    stylesheets_report: List[Dict[str, Any]] = []
    if not skip_css:
        for cu in sorted(css_urls):
            if delay > 0:
                time.sleep(delay)
            requests_made += 1
            try:
                status, ctype, css_text, wlen = fetch_url(cu, timeout=timeout, max_bytes=max_css_bytes)
                total_wire_bytes += wlen
            except Exception as exc:
                transport_errors.append({"url": cu, "error": str(exc)})
                all_findings.append(Finding(
                    severity="WARN",
                    layer="css_contrast",
                    code="css_fetch_failed",
                    route=cu,
                    message=f"Failed to fetch stylesheet {cu}: {exc}",
                ))
                continue
            if status != 200:
                continue
            themes = parse_css_themes(css_text)
            c_rows, c_findings = audit_css_themes(themes, cu)
            contrast_matrix.extend(c_rows)
            all_findings.extend(c_findings)
            stylesheets_report.append({
                "url": cu,
                "wireBytes": wlen,
                "decodedBytes": len(css_text.encode("utf-8")),
                "lightTokenCount": len(themes["light_tokens"]),
                "darkOverrideCount": len(themes["dark_overrides"]),
                "outlineNoneCount": len(themes["outline_none_selectors"]),
                "focusVisibleCount": themes["focus_visible_count"],
                "prefersContrastCount": themes["prefers_contrast_count"],
                "forcedColorsCount": themes["forced_colors_count"],
                "prefersReducedMotionCount": themes["prefers_reduced_motion_count"],
                "colorSchemes": themes["color_schemes"],
            })

    sev_counts = Counter(f.severity for f in all_findings)
    code_counts = Counter(f.code for f in all_findings)
    contrast_counts = Counter(c["status"] for c in contrast_matrix)

    return {
        "tool": "wcag-aria-contrast-audit.py",
        "version": VERSION,
        "baseUrl": base_url,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "durationSeconds": round(time.monotonic() - started, 2),
        "requestsMade": requests_made,
        "totalWireBytes": total_wire_bytes,
        "transportErrors": transport_errors,
        "summary": {
            "ERROR": sev_counts.get("ERROR", 0),
            "WARN": sev_counts.get("WARN", 0),
            "INFO": sev_counts.get("INFO", 0),
            "byCode": dict(code_counts.most_common()),
            "contrastStatus": dict(contrast_counts),
        },
        "routes": route_stats,
        "stylesheets": stylesheets_report,
        "contrastMatrix": contrast_matrix,
        "findings": [f.to_dict() for f in all_findings],
    }


# ---------------------------------------------------------------------------
# Offline unit tests (--self-test)
# ---------------------------------------------------------------------------

class SelfTests(unittest.TestCase):
    def test_01_hex_rgb_hsl_oklch_color_parsing(self) -> None:
        self.assertEqual(parse_css_color("#fff"), (255, 255, 255, 1.0))
        self.assertEqual(parse_css_color("#176b75"), (23, 107, 117, 1.0))
        self.assertAlmostEqual(parse_css_color("#176b7514")[3], 20 / 255.0, places=4)
        self.assertEqual(parse_css_color("rgba(10, 20, 30, 0.5)"), (10, 20, 30, 0.5))
        self.assertEqual(parse_css_color("rgb(255 0 0 / 50%)"), (255, 0, 0, 0.5))
        self.assertEqual(parse_css_color("hsl(0, 100%, 50%)"), (255, 0, 0, 1.0))
        w = parse_css_color("oklch(1 0 0)")
        self.assertEqual(w, (255, 255, 255, 1.0))
        k = parse_css_color("oklch(0 0 0)")
        self.assertEqual(k, (0, 0, 0, 1.0))
        mix = parse_css_color("color-mix(in srgb, #000000 50%, #ffffff)")
        self.assertEqual(mix, (128, 128, 128, 1.0))

    def test_02_wcag_contrast_math_and_alpha_compositing(self) -> None:
        self.assertAlmostEqual(contrast_ratio((0, 0, 0, 1.0), (255, 255, 255, 1.0)), 21.0, places=2)
        self.assertAlmostEqual(contrast_ratio((118, 118, 118, 1.0), (255, 255, 255, 1.0)), 4.54, places=1)
        # Soft translucent badge composited over white background
        comp = composite_rgba((23, 107, 117, 0.08), (255, 255, 255, 1.0))
        ratio = contrast_ratio((20, 95, 104, 1.0), comp)
        self.assertGreater(ratio, 6.0)

    def test_03_css_theme_extraction_light_and_unquoted_dark(self) -> None:
        css = """
        :root { color-scheme: light; --bg: #faf9f6; --ink: #202a30; --ink-4: #99a0a3; --well: var(--bg); }
        [data-theme=dark] { color-scheme: dark; --bg: #13191c; --ink: #e5ecef; --ink-4: #5a646a; }
        .btn:focus-visible { outline: 2px solid #176b75; }
        """
        themes = parse_css_themes(css)
        self.assertEqual(themes["light_tokens"]["--bg"], "#faf9f6")
        self.assertEqual(themes["dark_overrides"]["--bg"], "#13191c")
        rows, fnds = audit_css_themes(themes, "test.css")
        codes = {f.code for f in fnds}
        self.assertIn("contrast_below_3_0", codes)
        self.assertTrue(any(r["theme"] == "light" and r["fgToken"] == "--ink" and r["status"] == "PASS_AAA" for r in rows))
        self.assertTrue(any(r["theme"] == "dark" and r["fgToken"] == "--ink" and r["status"] == "PASS_AAA" for r in rows))

    def test_04_focusable_inside_aria_hidden_detected(self) -> None:
        html_doc = '<html lang="en"><body><main id="m"><div aria-hidden="true"><a href="/x">Trap</a><button>Bad</button></div></main></body></html>'
        st, fnds, _ = audit_html_route("/en", html_doc)
        self.assertEqual(st["ariaHiddenFocusableCount"], 2)
        self.assertTrue(any(f.code == "focusable_in_aria_hidden" and f.severity == "ERROR" for f in fnds))

    def test_05_dangling_and_duplicate_aria_idrefs(self) -> None:
        html_doc = '<html lang="en"><body><main id="m"><div id="dup">A</div><div id="dup">B</div><button aria-labelledby="missing dup">Go</button></main></body></html>'
        st, fnds, _ = audit_html_route("/en", html_doc)
        codes = {f.code for f in fnds}
        self.assertIn("duplicate_dom_id", codes)
        self.assertIn("dangling_aria_idref", codes)
        self.assertIn("aria_idref_points_to_duplicate", codes)

    def test_06_aria_roles_required_and_unknown_attr(self) -> None:
        html_doc = (
            '<html lang="en"><body><main id="m">'
            '<div role="tab" tabindex="0">Tab1</div>'
            '<div role="command">Abs</div>'
            '<div role="bogusrole">Bad</div>'
            '<button aria-lable="typo" role="button">Click</button>'
            '<div role="presentation" aria-label="conflict">X</div>'
            '</main></body></html>'
        )
        _, fnds, _ = audit_html_route("/en", html_doc)
        codes = {f.code for f in fnds}
        self.assertIn("missing_required_aria_attr", codes)
        self.assertIn("abstract_aria_role", codes)
        self.assertIn("invalid_aria_role", codes)
        self.assertIn("unknown_aria_attribute", codes)
        self.assertIn("redundant_native_role", codes)
        self.assertIn("aria_label_on_presentation", codes)

    def test_07_skip_link_resolved_vs_missing_target(self) -> None:
        ok_html = '<html lang="en"><body><a href="#main-content">Skip</a><main id="main-content"><h1>Hi</h1></main></body></html>'
        st_ok, fnds_ok, _ = audit_html_route("/en", ok_html)
        self.assertTrue(st_ok["hasSkipLink"])
        self.assertTrue(st_ok["skipLinkResolved"])
        self.assertFalse(any(f.code.startswith("skip_link_") for f in fnds_ok))

        bad_html = '<html lang="en"><body><a href="#nowhere">Skip</a><main><h1>Hi</h1></main></body></html>'
        st_bad, fnds_bad, _ = audit_html_route("/en", bad_html)
        self.assertTrue(st_bad["hasSkipLink"])
        self.assertFalse(st_bad["skipLinkResolved"])
        self.assertTrue(any(f.code == "skip_link_target_missing" for f in fnds_bad))

    def test_08_nested_interactive_and_positive_tabindex(self) -> None:
        html_doc = '<html lang="en"><body><main><a href="/a"><button>Inner</button></a><div tabindex="3" role="button">Bad</div></main></body></html>'
        st, fnds, _ = audit_html_route("/en", html_doc)
        self.assertGreaterEqual(st["nestedInteractiveCount"], 1)
        self.assertEqual(st["positiveTabindexCount"], 1)
        codes = {f.code for f in fnds}
        self.assertIn("nested_interactive_element", codes)
        self.assertIn("positive_tabindex", codes)

    def test_09_placeholder_only_and_dangling_label_for(self) -> None:
        html_doc = (
            '<html lang="en"><body><main>'
            '<form><label for="nope">Email</label>'
            '<input id="q" type="search" placeholder="Search ticker">'
            '<input id="ok" type="text" aria-label="Symbol">'
            '<button>Go</button></form></main></body></html>'
        )
        st, fnds, _ = audit_html_route("/en", html_doc)
        self.assertEqual(st["formControlCount"], 2)
        self.assertEqual(st["unlabeledFormControlCount"], 1)
        codes = {f.code for f in fnds}
        self.assertIn("placeholder_only_control", codes)
        self.assertIn("dangling_label_for", codes)
        self.assertIn("button_missing_type_in_form", codes)

    def test_10_svg_decorative_labeled_and_exposed(self) -> None:
        html_doc = (
            '<html lang="en"><body><main>'
            '<svg aria-hidden="true"><path d="M0 0"/></svg>'
            '<svg role="img" aria-label="Trend chart"><path d="M0 0"/></svg>'
            '<svg><title>Growth</title><path d="M0 0"/></svg>'
            '<svg viewBox="0 0 24 24"><path d="M0 0"/></svg>'
            '</main></body></html>'
        )
        st, fnds, _ = audit_html_route("/en", html_doc)
        self.assertEqual(st["svgCount"], 4)
        self.assertEqual(st["svgDecorative"], 1)
        self.assertEqual(st["svgLabeled"], 2)
        self.assertEqual(st["svgUnlabeledExposed"], 1)
        self.assertTrue(any(f.code == "svg_unlabeled_exposed" for f in fnds))
        self.assertTrue(any(f.code == "svg_labeled_missing_role_img" for f in fnds))

    def test_11_bilingual_aria_label_script_leakage(self) -> None:
        en_html = '<html lang="en"><body><main><h1>Hi</h1><button aria-label="关闭弹窗">X</button></main></body></html>'
        _, fnds_en, _ = audit_html_route("/en", en_html)
        self.assertTrue(any(f.code == "han_in_english_aria_label" for f in fnds_en))

        zh_html = '<html lang="zh-CN"><body><main><h1>你好</h1><button aria-label="Close">X</button></main></body></html>'
        _, fnds_zh, _ = audit_html_route("/zh", zh_html)
        self.assertTrue(any(f.code == "english_ui_label_in_zh_route" for f in fnds_zh))

        # Explicit lang="zh-CN" on the element suppresses EN leakage warning
        en_tagged = '<html lang="en"><body><main><h1>Hi</h1><button lang="zh-CN" aria-label="中文版">中文</button></main></body></html>'
        _, fnds_ok, _ = audit_html_route("/en", en_tagged)
        self.assertFalse(any(f.code == "han_in_english_aria_label" for f in fnds_ok))

    def test_12_inline_contrast_and_table_time_checks(self) -> None:
        html_doc = (
            '<html lang="en"><body><main><h1>Data</h1>'
            '<p style="color:#aaaaaa;background-color:#ffffff">Faint</p>'
            '<time datetime="not-a-date">Yesterday</time>'
            '<table><tr><td>A</td><td>B</td></tr></table>'
            '<iframe src="https://example.com"></iframe>'
            '</main></body></html>'
        )
        st, fnds, _ = audit_html_route("/en", html_doc)
        self.assertEqual(st["inlineContrastPairs"], 1)
        codes = {f.code for f in fnds}
        self.assertIn("inline_contrast_fail", codes)
        self.assertIn("invalid_time_datetime", codes)
        self.assertIn("table_missing_headers", codes)
        self.assertIn("iframe_missing_title", codes)

    def test_13_ambiguous_generic_link_names_and_blank_rel(self) -> None:
        html_doc = (
            '<html lang="en"><body><main><h1>News</h1>'
            '<a href="/story/1">Read more</a>'
            '<a href="/story/2">Read more</a>'
            '<a href="https://example.com" target="_blank">External</a>'
            '</main></body></html>'
        )
        st, fnds, _ = audit_html_route("/en", html_doc)
        self.assertEqual(st["ambiguousLinkNames"], 1)
        self.assertEqual(st["blankLinksNoNewTabCue"], 1)
        codes = {f.code for f in fnds}
        self.assertIn("ambiguous_generic_link_name", codes)
        self.assertIn("blank_link_missing_noopener", codes)
        self.assertIn("blank_links_missing_new_tab_cue", codes)

    def test_14_img_missing_and_filename_alt(self) -> None:
        html_doc = (
            '<html lang="en"><body><main><h1>Pics</h1>'
            '<img src="/a.png">'
            '<img src="/b.png" alt="IMG_4021">'
            '<img src="/c.png" alt="Bond yield chart">'
            '<img src="/d.png" alt="">'
            '</main></body></html>'
        )
        st, fnds, _ = audit_html_route("/en", html_doc)
        self.assertEqual(st["imgCount"], 4)
        self.assertEqual(st["imgMissingAlt"], 1)
        codes = {f.code for f in fnds}
        self.assertIn("img_missing_alt", codes)
        self.assertIn("img_generic_or_filename_alt", codes)

    def test_15_outline_none_without_focus_visible_error(self) -> None:
        css = "button:focus { outline: none; } a { outline: 0; }"
        themes = parse_css_themes(css)
        _, fnds = audit_css_themes(themes, "bad.css")
        self.assertTrue(any(f.code == "outline_none_without_focus_visible" and f.severity == "ERROR" for f in fnds))

    def test_16_tab_controls_wiring_and_dialog_name(self) -> None:
        html_doc = (
            '<html lang="en"><body><main><h1>Tabs</h1>'
            '<div role="tablist">'
            '<button role="tab" aria-selected="true" aria-controls="p1">One</button>'
            '<button role="tab" aria-selected="false" aria-controls="p2">Two</button>'
            '</div>'
            '<div id="p1" role="tabpanel">Panel 1</div>'
            '<div id="p2">Not a tabpanel</div>'
            '<dialog>No name</dialog>'
            '</main></body></html>'
        )
        _, fnds, _ = audit_html_route("/en", html_doc)
        codes = {f.code for f in fnds}
        self.assertIn("tab_controls_non_tabpanel", codes)
        self.assertIn("dialog_missing_name", codes)

    def test_17_nav_landmark_cannot_name_from_content(self) -> None:
        html_doc = (
            '<html lang="en"><body>'
            '<nav><a href="/a">Home</a></nav>'
            '<nav><a href="/b">Topics</a></nav>'
            '<main><h1>Page</h1></main>'
            '</body></html>'
        )
        st, fnds, _ = audit_html_route("/en", html_doc)
        self.assertEqual(st["navCount"], 2)
        self.assertEqual(st["navUnnamed"], 2)
        self.assertTrue(any(f.code == "duplicate_nav_missing_label" for f in fnds))

    def test_18_aria_hidden_nested_button_and_missing_label_for_ok(self) -> None:
        html_doc = (
            '<html lang="en"><body><a href="#m">Skip</a>'
            '<main id="m"><h1>Form</h1>'
            '<form><label for="ticker">Ticker</label>'
            '<input id="ticker" type="text">'
            '<button type="submit">Check</button></form>'
            '</main></body></html>'
        )
        st, fnds, _ = audit_html_route("/en", html_doc)
        self.assertEqual(st["formControlCount"], 1)
        self.assertEqual(st["unlabeledFormControlCount"], 0)
        self.assertFalse(any(f.severity == "ERROR" for f in fnds))


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Zero-dependency WCAG 2.2 ARIA, keyboard, SVG & CSS contrast auditor."
    )
    p.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"Target site origin (default: {DEFAULT_BASE_URL})")
    p.add_argument("--routes", nargs="+", default=DEFAULT_ROUTES, help="Routes to audit read-only")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="HTTP timeout in seconds")
    p.add_argument("--delay", type=float, default=DEFAULT_DELAY, help="Polite delay between requests in seconds")
    p.add_argument("--max-html-bytes", type=int, default=DEFAULT_MAX_HTML_BYTES, help="Max decoded/wire HTML bytes")
    p.add_argument("--max-css-bytes", type=int, default=DEFAULT_MAX_CSS_BYTES, help="Max CSS stylesheet bytes")
    p.add_argument("--skip-css", action="store_true", help="Skip downloading linked stylesheets")
    p.add_argument("--json", action="store_true", help="Print JSON report to stdout")
    p.add_argument("--out", help="Write JSON report atomically to path")
    p.add_argument("--markdown-out", help="Write Markdown report atomically to path")
    p.add_argument("--strict", action="store_true", help="Exit nonzero on WARN as well as ERROR")
    p.add_argument("--no-fail", action="store_true", help="Always exit 0 after producing the report")
    p.add_argument("--self-test", action="store_true", help="Run built-in offline unit tests")
    return p.parse_args(argv)


def _atomic_write(path_str: str, content: str) -> None:
    dest = Path(path_str)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, dest)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTests)
        runner = unittest.TextTestRunner(verbosity=2)
        res = runner.run(suite)
        return 0 if res.wasSuccessful() else 1

    report = run_audit(
        base_url=args.base_url,
        routes=args.routes,
        timeout=args.timeout,
        delay=args.delay,
        max_html_bytes=args.max_html_bytes,
        max_css_bytes=args.max_css_bytes,
        skip_css=args.skip_css,
    )
    json_str = json.dumps(report, indent=2, ensure_ascii=False)
    md_str = build_markdown_report(report)

    if args.out:
        _atomic_write(args.out, json_str)
    if args.markdown_out:
        _atomic_write(args.markdown_out, md_str)
    if args.json:
        print(json_str)
    else:
        print(md_str)

    if args.no_fail:
        return 0
    if report["summary"]["ERROR"] > 0:
        return 1
    if args.strict and report["summary"]["WARN"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

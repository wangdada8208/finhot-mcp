#!/usr/bin/env python3
"""Zero-dependency DNS, DNSSEC, CAA, HTTPS/SVCB, TLS ALPN, HTTP/3 & email-domain auditor.

Uses only the Python 3.8+ standard library. Performs a strictly read-only,
bounded, seven-layer audit across a service hostname and its organizational apex
domain (default: finhot.wangdada8208.xyz / wangdada8208.xyz):

  1. Dual-stack DNS, apex/www/wildcard topology, SOA/NS health & DoH parity:
     queries Cloudflare DoH (JSON wire API) and cross-checks Google DoH for
     A, AAAA, CNAME, NS, and SOA records; detects missing IPv6, dangling www
     records, single-NS risk, SOA bounds drift, wildcard DNS answers, and
     resolver disagreement (treating CDN Anycast IP rotation as INFO).
  2. DNSSEC validation chain & RFC 8659 CAA tree-climbing policy: inspects DS,
     DNSKEY, AD bit, and CD=0 vs CD=1 resolution to distinguish unsigned zones
     from broken signatures; climbs from target host to apex for effective CAA
     records (issue, issuewild, iodef, critical flag) and cross-checks the live
     TLS certificate issuer CA against allowed CAA issuers.
  3. RFC 9460 HTTPS/SVCB service bindings & ECH readiness: parses ServiceMode
     records (priority, target, alpn, no-default-alpn, port, ipv4hint,
     ipv6hint, mandatory, ech), checks hint alignment against live A/AAAA sets,
     and decodes ECHConfigList outer version, cipher suite metadata, and public
     outer SNI (public_name) when advertised.
  4. Live TLS transport, ALPN negotiation & certificate hygiene: opens bounded
     read-only TLS handshakes via stdlib ssl offering ['h2', 'http/1.1'] over
     IPv4 (and IPv6 when locally routable), verifying protocol version, AEAD
     cipher, selected ALPN, SAN coverage, validity window, revocation metadata
     (OCSP / CRL / caIssuers), and optional Python 3.10+ verified chain depth.
  5. HTTP/3 Alt-Svc, HTTP->HTTPS upgrades & apex/www routing parity: performs
     no-redirect HEAD (GET fallback on 405) probes across target, apex, and
     resolving www hosts to check Alt-Svc h3 consistency with DNS HTTPS alpn,
     301/308 upgrade hygiene, HSTS preload eligibility (target + apex), and
     NEL / Report-To / Reporting-Endpoints transport telemetry.
  6. Email-domain anti-spoofing hygiene (MX, SPF, DMARC, DKIM & BIMI): audits
     both the target subdomain and organizational apex (attackers can spoof
     either); detects missing Null MX ('0 .') on non-mail hosts, parses RFC 7208
     SPF records with recursive cycle-safe 10-lookup & 2-void-lookup budgets,
     validates RFC 7489 DMARC (_dmarc) policy/sp/pct/rua/adkim/aspf tags, probes
     a bounded list of common public DKIM selectors, and checks BIMI.
  7. Mail transport security (MTA-STS, TLS-RPT, DANE/TLSA) & DNS hygiene:
     checks RFC 8461 _mta-sts (+ live /.well-known/mta-sts.txt validation if
     present), RFC 8460 _smtp._tls, optional _25._tcp.<mx> TLSA, reporting URI
     syntax, private/RFC 1918/loopback IP leaks in public records, secret-like
     TXT patterns (counts only, values never echoed), and explicit verification
     boundaries (local IPv6 routing, private DKIM selectors, Anycast churn).

Strictly read-only (DoH GET, TLS handshake, HTTP HEAD/GET without following
redirects, no cookies stored). Supports --self-test (offline unittest suite,
zero network calls), --json, --md, --fail-on {error,warn,none}, polite --delay,
and atomic file writes.
"""

from __future__ import annotations

import argparse
import base64
import collections
import dataclasses
import datetime
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

DEFAULT_BASE_URL = "https://finhot.wangdada8208.xyz"
DEFAULT_DOH_PRIMARY = "https://cloudflare-dns.com/dns-query"
DEFAULT_DOH_SECONDARY = "https://dns.google/resolve"
DEFAULT_DELAY = 0.15
DEFAULT_TIMEOUT = 12.0
USER_AGENT = "finhot-dns-transport-email-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

COMMON_MULTI_PART_SUFFIXES = frozenset({
    "co.uk", "org.uk", "gov.uk", "ac.uk", "net.uk",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.hk", "org.hk", "com.tw", "co.jp", "ne.jp", "or.jp",
    "com.au", "net.au", "org.au", "com.sg", "com.br", "co.kr",
})

COMMON_DKIM_SELECTORS = (
    "cf2024-1",
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "s1",
    "s2",
    "mail",
    "smtp",
)

# Known mapping between TLS certificate issuer organization / CN substrings and
# canonical CAA issuing domain names (RFC 8659).
CA_ISSUER_CAA_MAP: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("google trust services", ("pki.goog",)),
    ("let's encrypt", ("letsencrypt.org",)),
    ("letsencrypt", ("letsencrypt.org",)),
    ("digicert", ("digicert.com", "amazon.com")),
    ("sectigo", ("sectigo.com", "comodoca.com")),
    ("comodo", ("comodoca.com", "sectigo.com")),
    ("zerossl", ("sectigo.com", "zerossl.com")),
    ("ssl.com", ("ssl.com",)),
    ("amazon", ("amazon.com", "amazontrust.com", "awstrust.com")),
    ("globalsign", ("globalsign.com",)),
    ("cloudflare", ("pki.goog", "letsencrypt.org", "digicert.com", "ssl.com", "comodoca.com")),
)

SECRET_TXT_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("private-key-marker", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("bearer-or-password", re.compile(r"\b(?:password|passwd|secret_key|api_secret)\s*=", re.IGNORECASE)),
)

TXT_CHUNK_RE = re.compile(r'"((?:\\.|[^"\\])*)"')
IPV4_CIDR_RE = re.compile(r"^ip4:([^/\s]+)(?:/(\d+))?$", re.IGNORECASE)
IPV6_CIDR_RE = re.compile(r"^ip6:([^/\s]+)(?:/(\d+))?$", re.IGNORECASE)
RFC3597_HEX_RE = re.compile(r"^\\#\s+(\d+)\s+([0-9A-Fa-f\s]+)$")
ALT_SVC_PROTO_RE = re.compile(r'([A-Za-z0-9!#$%&\'*+\-.^_`|~]+)="([^"]*)"(?:\s*;\s*([^,]*))?')
ALT_SVC_MA_RE = re.compile(r"\bma=(\d+)\b", re.IGNORECASE)
EMAIL_URI_RE = re.compile(r"^mailto:[^\s@,;]+@[^\s@,;]+\.[^\s@,;]+", re.IGNORECASE)
HTTPS_URI_RE = re.compile(r"^https://[^\s,;]+", re.IGNORECASE)

DNS_TYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    43: "DS",
    46: "RRSIG",
    48: "DNSKEY",
    52: "TLSA",
    65: "HTTPS",
    257: "CAA",
}


@dataclasses.dataclass
class Finding:
    layer: int
    severity: str  # "ERROR" | "WARN" | "INFO"
    code: str
    target: str
    message: str
    evidence: Dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "layer": self.layer,
            "severity": self.severity,
            "code": self.code,
            "target": self.target,
            "message": self.message,
            "evidence": self.evidence,
        }


@dataclasses.dataclass
class DnsResponse:
    resolver: str
    name: str
    rtype: str
    status: int  # 0=NOERROR, 2=SERVFAIL, 3=NXDOMAIN, -1=transport error
    ad: bool
    cd: bool
    answers: List[Dict[str, Any]]
    authority: List[Dict[str, Any]]
    elapsed_ms: float
    error: str = ""

    def values(self, want_type: Optional[str] = None) -> List[str]:
        out: List[str] = []
        want = want_type.upper() if want_type else self.rtype.upper()
        for rr in self.answers:
            t_raw = rr.get("type")
            t_name = DNS_TYPE_NAMES.get(t_raw, str(t_raw)).upper() if isinstance(t_raw, int) else str(t_raw).upper()
            if t_name == want and "data" in rr:
                out.append(str(rr["data"]))
        return out

    def ttls(self, want_type: Optional[str] = None) -> List[int]:
        out: List[int] = []
        want = want_type.upper() if want_type else self.rtype.upper()
        for rr in self.answers:
            t_raw = rr.get("type")
            t_name = DNS_TYPE_NAMES.get(t_raw, str(t_raw)).upper() if isinstance(t_raw, int) else str(t_raw).upper()
            if t_name == want and isinstance(rr.get("TTL"), int):
                out.append(rr["TTL"])
        return out


@dataclasses.dataclass
class HttpProbeResult:
    url: str
    method: str
    status: int
    headers: Dict[str, str]
    multi_headers: Dict[str, List[str]]
    body: bytes
    elapsed_ms: float
    error: str = ""


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _atomic_write(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".audit-", suffix=".tmp", dir=parent)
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


def _norm_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def guess_apex_domain(host: str) -> str:
    labels = [p for p in _norm_host(host).split(".") if p]
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in COMMON_MULTI_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def host_ancestors(host: str, apex: str) -> List[str]:
    h = _norm_host(host)
    a = _norm_host(apex)
    chain: List[str] = []
    cur = h
    while cur:
        chain.append(cur)
        if cur == a or "." not in cur:
            break
        cur = cur.split(".", 1)[1]
    if a and a not in chain:
        chain.append(a)
    return chain


def unquote_txt(raw: str) -> str:
    s = raw.strip()
    if s.startswith('"'):
        parts = TXT_CHUNK_RE.findall(s)
        if parts:
            joined = []
            for p in parts:
                joined.append(p.replace('\\"', '"').replace("\\\\", "\\"))
            return "".join(joined)
    return s.strip('"')


def parse_rfc3597_hex(raw: str) -> Optional[bytes]:
    m = RFC3597_HEX_RE.match(raw.strip())
    if not m:
        return None
    declared = int(m.group(1))
    hex_str = re.sub(r"\s+", "", m.group(2))
    try:
        data = bytes.fromhex(hex_str)
    except ValueError:
        return None
    if len(data) != declared:
        return None
    return data


def parse_caa_record(raw: str) -> Optional[Dict[str, Any]]:
    s = raw.strip()
    wire = parse_rfc3597_hex(s)
    if wire is not None:
        if len(wire) < 2:
            return None
        flags = wire[0]
        tag_len = wire[1]
        if 2 + tag_len > len(wire):
            return None
        tag = wire[2 : 2 + tag_len].decode("ascii", errors="replace").lower()
        val = wire[2 + tag_len :].decode("utf-8", errors="replace")
        return {
            "flags": flags,
            "critical": bool(flags & 0x80),
            "tag": tag,
            "value": val.strip(),
            "raw": s,
        }
    m = re.match(r'^(\d+)\s+([A-Za-z0-9-]+)\s+"?([^"]*)"?$', s)
    if not m:
        return None
    flags = int(m.group(1))
    return {
        "flags": flags,
        "critical": bool(flags & 0x80),
        "tag": m.group(2).lower(),
        "value": m.group(3).strip(),
        "raw": s,
    }


def parse_soa_record(raw: str) -> Optional[Dict[str, Any]]:
    parts = raw.strip().split()
    if len(parts) < 7:
        return None
    try:
        return {
            "mname": _norm_host(parts[0]),
            "rname": _norm_host(parts[1]),
            "serial": int(parts[2]),
            "refresh": int(parts[3]),
            "retry": int(parts[4]),
            "expire": int(parts[5]),
            "minimum": int(parts[6]),
        }
    except ValueError:
        return None


def parse_mx_record(raw: str) -> Optional[Dict[str, Any]]:
    parts = raw.strip().split()
    if len(parts) != 2:
        return None
    try:
        pref = int(parts[0])
    except ValueError:
        return None
    exch_raw = parts[1].strip()
    is_null = exch_raw == "."
    return {
        "preference": pref,
        "exchange": "." if is_null else _norm_host(exch_raw),
        "is_null": is_null,
    }


def parse_https_svcb_record(raw: str) -> Optional[Dict[str, Any]]:
    """Parse RFC 9460 HTTPS/SVCB presentation syntax from DoH JSON."""
    s = raw.strip()
    if not s or s.startswith("\\#"):
        return None
    tokens = s.split()
    if len(tokens) < 2:
        return None
    try:
        priority = int(tokens[0])
    except ValueError:
        return None
    target = tokens[1]
    params: Dict[str, Any] = {}
    for tok in tokens[2:]:
        if "=" not in tok:
            params[tok.lower()] = True
            continue
        k, v = tok.split("=", 1)
        k = k.lower()
        v = v.strip('"')
        if k in ("alpn", "ipv4hint", "ipv6hint", "mandatory"):
            params[k] = [p.strip() for p in v.split(",") if p.strip()]
        elif k == "port":
            try:
                params[k] = int(v)
            except ValueError:
                params[k] = v
        elif k == "ech":
            params[k] = v
            params["ech_decoded"] = decode_ech_config_list(v)
        else:
            params[k] = v
    return {
        "priority": priority,
        "mode": "alias" if priority == 0 else "service",
        "target": target if target == "." else _norm_host(target),
        "params": params,
        "raw": s,
    }


def decode_ech_config_list(b64_value: str) -> Dict[str, Any]:
    """Decode RFC draft-ietf-tls-esni ECHConfigList outer metadata without crypto libs."""
    padded = b64_value.strip()
    if not padded:
        return {"valid": False, "error": "empty"}
    rem = len(padded) % 4
    if rem:
        padded += "=" * (4 - rem)
    try:
        data = base64.b64decode(padded, validate=True)
    except Exception as exc:
        return {"valid": False, "error": f"base64:{exc}"}
    if len(data) < 6:
        return {"valid": False, "error": "too_short", "byte_len": len(data)}
    outer_len = struct.unpack("!H", data[0:2])[0]
    if outer_len + 2 != len(data):
        return {
            "valid": False,
            "error": "outer_length_mismatch",
            "declared_len": outer_len,
            "actual_len": len(data) - 2,
        }
    configs: List[Dict[str, Any]] = []
    pos = 2
    while pos + 4 <= len(data):
        ver, cfg_len = struct.unpack("!HH", data[pos : pos + 4])
        pos += 4
        if pos + cfg_len > len(data):
            return {"valid": False, "error": "truncated_config", "version": f"0x{ver:04x}"}
        body = data[pos : pos + cfg_len]
        pos += cfg_len
        entry: Dict[str, Any] = {"version": f"0x{ver:04x}", "length": cfg_len}
        # Draft-13+ / RFC ECHConfigContents layout (0xfe0d):
        # key_config: config_id(1) + kem_id(2) + pub_len(2) + pub + cs_len(2) + cs
        # + max_name_length(1) + public_name_len(1) + public_name + extensions_len(2)
        if ver == 0xFE0D and len(body) >= 10:
            try:
                idx = 0
                cfg_id = body[idx]
                idx += 1
                kem_id = struct.unpack("!H", body[idx : idx + 2])[0]
                idx += 2
                pk_len = struct.unpack("!H", body[idx : idx + 2])[0]
                idx += 2 + pk_len
                cs_len = struct.unpack("!H", body[idx : idx + 2])[0]
                idx += 2 + cs_len
                max_name_len = body[idx]
                idx += 1
                pn_len = body[idx]
                idx += 1
                pub_name = body[idx : idx + pn_len].decode("ascii", errors="replace")
                entry.update({
                    "config_id": cfg_id,
                    "kem_id": f"0x{kem_id:04x}",
                    "cipher_suites_bytes": cs_len,
                    "max_name_length": max_name_len,
                    "public_name": pub_name,
                })
            except (IndexError, struct.error):
                entry["parse_note"] = "partial_contents"
        configs.append(entry)
    return {
        "valid": True,
        "byte_len": len(data),
        "config_count": len(configs),
        "configs": configs,
    }


def parse_alt_svc(header_value: str) -> Dict[str, Any]:
    raw = (header_value or "").strip()
    if not raw:
        return {"present": False, "clear": False, "entries": []}
    if raw.lower() == "clear":
        return {"present": True, "clear": True, "entries": []}
    entries: List[Dict[str, Any]] = []
    for m in ALT_SVC_PROTO_RE.finditer(raw):
        proto = m.group(1).lower()
        authority = m.group(2)
        params = m.group(3) or ""
        ma_m = ALT_SVC_MA_RE.search(params)
        entries.append({
            "protocol": proto,
            "authority": authority,
            "max_age": int(ma_m.group(1)) if ma_m else None,
        })
    return {"present": True, "clear": False, "entries": entries, "raw": raw}


def parse_hsts(header_value: str) -> Dict[str, Any]:
    raw = (header_value or "").strip()
    if not raw:
        return {"present": False, "max_age": None, "include_subdomains": False, "preload": False, "preload_eligible": False}
    parts = [p.strip() for p in raw.split(";") if p.strip()]
    max_age: Optional[int] = None
    inc = False
    preload = False
    for p in parts:
        pl = p.lower()
        if pl.startswith("max-age="):
            try:
                max_age = int(pl.split("=", 1)[1].strip('"'))
            except ValueError:
                max_age = None
        elif pl == "includesubdomains":
            inc = True
        elif pl == "preload":
            preload = True
    eligible = bool(max_age is not None and max_age >= 31536000 and inc and preload)
    return {
        "present": True,
        "max_age": max_age,
        "include_subdomains": inc,
        "preload": preload,
        "preload_eligible": eligible,
        "raw": raw,
    }


def parse_dmarc_record(raw: str) -> Optional[Dict[str, Any]]:
    s = unquote_txt(raw).strip()
    if not s.lower().startswith("v=dmarc1"):
        return None
    tags: Dict[str, str] = {}
    order: List[str] = []
    for part in s.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        kl = k.strip().lower()
        if kl not in tags:
            order.append(kl)
        tags[kl] = v.strip()
    return {"raw": s, "tags": tags, "first_tag": order[0] if order else ""}


def parse_spf_terms(raw: str) -> Optional[Dict[str, Any]]:
    s = unquote_txt(raw).strip()
    if not re.match(r"^v=spf1(?:\s|$)", s, re.IGNORECASE):
        return None
    tokens = s.split()[1:]
    mechanisms: List[Dict[str, str]] = []
    modifiers: Dict[str, str] = {}
    all_qualifier: Optional[str] = None
    terms_after_all: List[str] = []
    seen_all = False
    for tok in tokens:
        if "=" in tok and not re.match(r"^[+\-~?]?(?:include|ip4|ip6|a|mx|ptr|exists|all)[:/]", tok, re.IGNORECASE):
            k, v = tok.split("=", 1)
            modifiers[k.lower()] = v
            continue
        qual = "+"
        body = tok
        if tok[0] in "+-~?":
            qual = tok[0]
            body = tok[1:]
        if ":" in body:
            mech, arg = body.split(":", 1)
        elif "/" in body:
            mech, arg = body.split("/", 1)
            arg = "/" + arg
        else:
            mech, arg = body, ""
        ml = mech.lower()
        if seen_all:
            terms_after_all.append(tok)
        if ml == "all":
            all_qualifier = qual
            seen_all = True
        mechanisms.append({"qualifier": qual, "mechanism": ml, "arg": arg, "raw": tok})
    return {
        "raw": s,
        "mechanisms": mechanisms,
        "modifiers": modifiers,
        "all_qualifier": all_qualifier,
        "terms_after_all": terms_after_all,
    }


def evaluate_spf_budget(
    domain: str,
    query_fn: Callable[[str, str], DnsResponse],
    max_depth: int = 10,
) -> Dict[str, Any]:
    """Recursively evaluate RFC 7208 SPF DNS lookup budget (limit 10) and void lookups (limit 2)."""
    visited: Set[str] = set()
    lookup_count = 0
    void_lookups = 0
    records_seen: List[Dict[str, Any]] = []
    errors: List[str] = []
    has_ptr = False
    includes_chain: List[str] = []

    def _walk(cur_domain: str, depth: int) -> Optional[Dict[str, Any]]:
        nonlocal lookup_count, void_lookups, has_ptr
        key = _norm_host(cur_domain)
        if depth > max_depth:
            errors.append(f"recursion_depth_exceeded:{key}")
            return None
        if key in visited:
            errors.append(f"include_loop:{key}")
            return None
        visited.add(key)

        resp = query_fn(key, "TXT")
        spf_txts = [unquote_txt(v) for v in resp.values("TXT") if re.match(r"^v=spf1(?:\s|$)", unquote_txt(v).strip(), re.IGNORECASE)]
        if len(spf_txts) == 0:
            if depth == 0:
                return None
            void_lookups += 1
            errors.append(f"missing_included_spf:{key}")
            return None
        if len(spf_txts) > 1:
            errors.append(f"multiple_spf_records:{key}:{len(spf_txts)}")
        parsed = parse_spf_terms(spf_txts[0])
        if not parsed:
            errors.append(f"invalid_spf_syntax:{key}")
            return None
        records_seen.append({"domain": key, "record": parsed["raw"]})

        for m in parsed["mechanisms"]:
            mech = m["mechanism"]
            arg = m["arg"]
            if mech == "include":
                lookup_count += 1
                includes_chain.append(arg)
                _walk(arg, depth + 1)
            elif mech == "a":
                lookup_count += 1
                target = arg.split("/", 1)[0] if arg and not arg.startswith("/") else key
                r_a = query_fn(target, "A")
                r_aaaa = query_fn(target, "AAAA")
                if not r_a.values("A") and not r_aaaa.values("AAAA"):
                    void_lookups += 1
            elif mech == "mx":
                lookup_count += 1
                target = arg.split("/", 1)[0] if arg and not arg.startswith("/") else key
                r_mx = query_fn(target, "MX")
                mx_hosts = r_mx.values("MX")
                if not mx_hosts:
                    void_lookups += 1
            elif mech == "ptr":
                lookup_count += 1
                has_ptr = True
            elif mech == "exists":
                lookup_count += 1
            elif mech == "ip4":
                if not IPV4_CIDR_RE.match(m["raw"].lstrip("+-~?")):
                    errors.append(f"malformed_ip4:{m['raw']}")
            elif mech == "ip6":
                if not IPV6_CIDR_RE.match(m["raw"].lstrip("+-~?")):
                    errors.append(f"malformed_ip6:{m['raw']}")

        if "redirect" in parsed["modifiers"]:
            redir = parsed["modifiers"]["redirect"]
            lookup_count += 1
            includes_chain.append(f"redirect={redir}")
            _walk(redir, depth + 1)
        return parsed

    root = _walk(domain, 0)
    return {
        "present": root is not None,
        "root": root,
        "lookup_count": lookup_count,
        "void_lookups": void_lookups,
        "has_ptr": has_ptr,
        "includes": includes_chain,
        "records_seen": records_seen,
        "errors": errors,
    }


def parse_kv_policy_txt(raw: str) -> Dict[str, str]:
    s = unquote_txt(raw).strip()
    out: Dict[str, str] = {}
    for part in s.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().lower()] = v.strip()
    return out


def parse_mta_sts_policy_file(body_text: str) -> Dict[str, Any]:
    version = ""
    mode = ""
    max_age: Optional[int] = None
    mx_patterns: List[str] = []
    for line in body_text.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        k, v = line.split(":", 1)
        kl = k.strip().lower()
        vl = v.strip()
        if kl == "version":
            version = vl
        elif kl == "mode":
            mode = vl.lower()
        elif kl == "max_age":
            try:
                max_age = int(vl)
            except ValueError:
                max_age = None
        elif kl == "mx":
            mx_patterns.append(_norm_host(vl))
    return {"version": version, "mode": mode, "max_age": max_age, "mx": mx_patterns}


def mx_matches_pattern(mx_host: str, pattern: str) -> bool:
    mh = _norm_host(mx_host)
    pt = _norm_host(pattern)
    if pt.startswith("*."):
        suffix = pt[1:]  # ".example.com"
        return mh.endswith(suffix) and mh.count(".") >= pt.count(".")
    return mh == pt


def classify_ip_leak(ip_str: str) -> Optional[str]:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return "invalid_ip"
    if addr.is_loopback:
        return "loopback"
    if addr.is_private:
        return "private"
    if addr.is_link_local:
        return "link_local"
    if addr.is_unspecified:
        return "unspecified"
    if addr.is_multicast:
        return "multicast"
    if addr.is_reserved:
        return "reserved"
    return None


def expected_caa_domains_for_issuer(issuer_info: Dict[str, str]) -> Tuple[str, Tuple[str, ...]]:
    haystack = " ".join(v for v in issuer_info.values() if v).lower()
    for needle, domains in CA_ISSUER_CAA_MAP:
        if needle in haystack:
            return needle, domains
    return "", ()


def extract_cert_info(cert: Mapping[str, Any]) -> Dict[str, Any]:
    def _flatten_rdn(rdn_seq: Any) -> Dict[str, str]:
        out: Dict[str, str] = {}
        if not rdn_seq:
            return out
        for rdn in rdn_seq:
            for item in rdn:
                if len(item) == 2:
                    out[str(item[0])] = str(item[1])
        return out

    subject = _flatten_rdn(cert.get("subject"))
    issuer = _flatten_rdn(cert.get("issuer"))
    sans = [str(v) for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    not_before = str(cert.get("notBefore", ""))
    not_after = str(cert.get("notAfter", ""))
    days_remaining: Optional[float] = None
    if not_after:
        try:
            exp_ts = ssl.cert_time_to_seconds(not_after)
            days_remaining = round((exp_ts - _utc_now().timestamp()) / 86400.0, 2)
        except Exception:
            days_remaining = None
    return {
        "subject": subject,
        "issuer": issuer,
        "sans": sans,
        "not_before": not_before,
        "not_after": not_after,
        "days_remaining": days_remaining,
        "ocsp": list(cert.get("OCSP", ()) or ()),
        "ca_issuers": list(cert.get("caIssuers", ()) or ()),
        "crl_dp": list(cert.get("crlDistributionPoints", ()) or ()),
        "serial": str(cert.get("serialNumber", "")),
        "version": cert.get("version"),
    }


def _match_san(hostname: str, sans: Sequence[str]) -> bool:
    h = _norm_host(hostname)
    for pat in sans:
        p = _norm_host(pat)
        if p == h:
            return True
        if p.startswith("*.") and "." in h:
            if h.split(".", 1)[1] == p[2:]:
                return True
    return False


class AuditClient:
    """Polite, read-only DoH + TLS + no-redirect HTTP client."""

    def __init__(
        self,
        doh_primary: str = DEFAULT_DOH_PRIMARY,
        doh_secondary: str = DEFAULT_DOH_SECONDARY,
        delay: float = DEFAULT_DELAY,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self.doh_primary = doh_primary
        self.doh_secondary = doh_secondary
        self.delay = max(0.0, delay)
        self.timeout = timeout
        self.request_count = 0
        self.wire_bytes = 0
        self.transport_errors = 0
        self._last_ts = 0.0
        self._dns_cache: Dict[Tuple[str, str, str, bool], DnsResponse] = {}

    def _pace(self) -> None:
        if self.delay <= 0:
            return
        now = time.monotonic()
        wait = self.delay - (now - self._last_ts)
        if wait > 0:
            time.sleep(wait)
        self._last_ts = time.monotonic()

    def doh_query(
        self,
        name: str,
        rtype: str,
        *,
        resolver_url: Optional[str] = None,
        cd: bool = False,
    ) -> DnsResponse:
        rurl = resolver_url or self.doh_primary
        nm = _norm_host(name)
        rt = rtype.upper()
        key = (rurl, nm, rt, cd)
        if key in self._dns_cache:
            return self._dns_cache[key]

        self._pace()
        params = {"name": nm, "type": rt}
        if cd:
            params["cd"] = "1"
        sep = "&" if "?" in rurl else "?"
        full_url = f"{rurl}{sep}{urllib.parse.urlencode(params)}"
        req = urllib.request.Request(
            full_url,
            headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT},
        )
        t0 = time.monotonic()
        self.request_count += 1
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
                self.wire_bytes += len(raw)
                payload = json.loads(raw.decode("utf-8", errors="replace"))
            out = DnsResponse(
                resolver=urllib.parse.urlparse(rurl).netloc,
                name=nm,
                rtype=rt,
                status=int(payload.get("Status", -1)),
                ad=bool(payload.get("AD", False)),
                cd=bool(payload.get("CD", cd)),
                answers=list(payload.get("Answer") or []),
                authority=list(payload.get("Authority") or []),
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
        except Exception as exc:
            self.transport_errors += 1
            out = DnsResponse(
                resolver=urllib.parse.urlparse(rurl).netloc,
                name=nm,
                rtype=rt,
                status=-1,
                ad=False,
                cd=cd,
                answers=[],
                authority=[],
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                error=str(exc),
            )
        self._dns_cache[key] = out
        return out

    def probe_tls(self, host: str, ip: str, family: int, port: int = 443) -> Dict[str, Any]:
        self._pace()
        self.request_count += 1
        t0 = time.monotonic()
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        sock: Optional[socket.socket] = None
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            target_addr: Any = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
            sock.connect(target_addr)
            tcp_ms = round((time.monotonic() - t0) * 1000.0, 2)
            t1 = time.monotonic()
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                sock = None
                tls_ms = round((time.monotonic() - t1) * 1000.0, 2)
                cert = extract_cert_info(ss.getpeercert() or {})
                chain_len: Optional[int] = None
                get_chain = getattr(ss, "get_verified_chain", None)
                if callable(get_chain):
                    try:
                        chain_len = len(get_chain())
                    except Exception:
                        chain_len = None
                cipher = ss.cipher()
                return {
                    "ok": True,
                    "ip": ip,
                    "family": "IPv6" if family == socket.AF_INET6 else "IPv4",
                    "tcp_ms": tcp_ms,
                    "tls_ms": tls_ms,
                    "tls_version": ss.version(),
                    "alpn": ss.selected_alpn_protocol(),
                    "cipher": list(cipher) if cipher else None,
                    "chain_length": chain_len,
                    "cert": cert,
                    "san_match": _match_san(host, cert["sans"]),
                }
        except Exception as exc:
            return {
                "ok": False,
                "ip": ip,
                "family": "IPv6" if family == socket.AF_INET6 else "IPv4",
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "error": f"{type(exc).__name__}: {exc}",
            }
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def http_probe(self, url: str, method: str = "HEAD") -> HttpProbeResult:
        self._pace()
        parsed = urllib.parse.urlparse(url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        t0 = time.monotonic()
        self.request_count += 1
        conn: Optional[http.client.HTTPConnection] = None
        try:
            if scheme == "https":
                ctx = ssl.create_default_context()
                conn = http.client.HTTPSConnection(host, port, timeout=self.timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=self.timeout)
            conn.request(
                method,
                path,
                headers={"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"},
            )
            resp = conn.getresponse()
            body = b"" if method.upper() == "HEAD" else resp.read(262144)
            self.wire_bytes += len(body)
            multi: Dict[str, List[str]] = collections.defaultdict(list)
            single: Dict[str, str] = {}
            for k, v in resp.getheaders():
                kl = k.lower()
                multi[kl].append(v)
                single[kl] = f"{single[kl]}, {v}" if kl in single else v
            return HttpProbeResult(
                url=url,
                method=method.upper(),
                status=resp.status,
                headers=single,
                multi_headers=dict(multi),
                body=body,
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
        except Exception as exc:
            self.transport_errors += 1
            return HttpProbeResult(
                url=url,
                method=method.upper(),
                status=0,
                headers={},
                multi_headers={},
                body=b"",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                error=f"{type(exc).__name__}: {exc}",
            )
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass


def _add(
    findings: List[Finding],
    layer: int,
    severity: str,
    code: str,
    target: str,
    message: str,
    evidence: Optional[Dict[str, Any]] = None,
) -> None:
    findings.append(Finding(layer, severity, code, target, message, evidence or {}))


def _check_secret_txt(txts: Sequence[str], target: str, layer: int, findings: List[Finding]) -> int:
    hits = 0
    for raw in txts:
        val = unquote_txt(raw)
        for label, pat in SECRET_TXT_PATTERNS:
            if pat.search(val):
                hits += 1
                _add(
                    findings,
                    layer,
                    "ERROR",
                    "txt_possible_secret_pattern",
                    target,
                    f"Public TXT record matches secret-like pattern '{label}' (value redacted).",
                    {"pattern": label},
                )
    return hits


def run_layer1_dns_topology(
    client: AuditClient,
    target_host: str,
    apex_host: str,
    skip_doh_parity: bool,
    findings: List[Finding],
) -> Dict[str, Any]:
    out: Dict[str, Any] = {"target": target_host, "apex": apex_host, "records": {}, "doh_parity": {}, "wildcard": {}}
    hosts = [target_host]
    if apex_host != target_host:
        hosts.append(apex_host)
    www_target = f"www.{target_host}" if not target_host.startswith("www.") else ""
    www_apex = f"www.{apex_host}" if not apex_host.startswith("www.") and f"www.{apex_host}" != www_target else ""

    for h in hosts:
        rec: Dict[str, Any] = {}
        for rt in ("A", "AAAA", "CNAME", "NS", "SOA"):
            if h != apex_host and rt in ("NS", "SOA"):
                continue
            r = client.doh_query(h, rt)
            vals = r.values(rt)
            rec[rt] = {"status": r.status, "ad": r.ad, "values": vals, "ttls": r.ttls(rt), "ms": r.elapsed_ms, "error": r.error}
            if rt in ("A", "AAAA"):
                for ip in vals:
                    leak = classify_ip_leak(ip)
                    if leak:
                        _add(findings, 7, "ERROR", "public_dns_non_routable_ip", h, f"{rt} record exposes non-global IP ({leak}).", {"ip": ip})
        out["records"][h] = rec

    t_rec = out["records"][target_host]
    if not t_rec["A"]["values"]:
        _add(findings, 1, "ERROR", "missing_a_record", target_host, "Target hostname has no IPv4 A record.")
    if not t_rec["AAAA"]["values"]:
        _add(findings, 1, "WARN", "missing_aaaa_record", target_host, "Target hostname lacks IPv6 AAAA record (IPv4-only).")
    else:
        _add(findings, 1, "INFO", "dual_stack_dns_present", target_host, f"Dual-stack DNS present ({len(t_rec['A']['values'])} A, {len(t_rec['AAAA']['values'])} AAAA).", {"a": t_rec["A"]["values"], "aaaa": t_rec["AAAA"]["values"]})

    a_rec = out["records"].get(apex_host, {})
    ns_vals = [_norm_host(v) for v in a_rec.get("NS", {}).get("values", [])]
    if len(set(ns_vals)) < 2:
        _add(findings, 1, "WARN", "insufficient_ns_redundancy", apex_host, f"Apex has fewer than 2 distinct nameservers ({len(set(ns_vals))}).", {"ns": ns_vals})
    else:
        _add(findings, 1, "INFO", "ns_redundancy_ok", apex_host, f"Apex exposes {len(set(ns_vals))} distinct nameservers.", {"ns": sorted(set(ns_vals))})

    soa_vals = a_rec.get("SOA", {}).get("values", [])
    if soa_vals:
        soa = parse_soa_record(soa_vals[0])
        out["soa"] = soa
        if soa:
            if soa["expire"] < 604800:
                _add(findings, 1, "WARN", "soa_expire_low", apex_host, f"SOA expire ({soa['expire']}s) is below 7 days.", soa)
            if soa["refresh"] < 600:
                _add(findings, 1, "INFO", "soa_refresh_aggressive", apex_host, f"SOA refresh ({soa['refresh']}s) is aggressive (typical on managed DNS).", soa)
            if soa["minimum"] > 86400:
                _add(findings, 1, "WARN", "soa_negative_ttl_high", apex_host, f"SOA negative-cache minimum TTL ({soa['minimum']}s) exceeds 24h.", soa)
    else:
        _add(findings, 1, "WARN", "missing_soa_record", apex_host, "Apex SOA record missing or failed to resolve.")

    # Optional www hosts
    for label, wh in (("www_target", www_target), ("www_apex", www_apex)):
        if not wh:
            continue
        ra = client.doh_query(wh, "A")
        raaaa = client.doh_query(wh, "AAAA")
        rcname = client.doh_query(wh, "CNAME")
        out["records"][wh] = {
            "A": {"status": ra.status, "values": ra.values("A")},
            "AAAA": {"status": raaaa.status, "values": raaaa.values("AAAA")},
            "CNAME": {"status": rcname.status, "values": rcname.values("CNAME")},
        }
        if ra.status == 3 and not ra.values("A") and not raaaa.values("AAAA") and not rcname.values("CNAME"):
            _add(findings, 1, "INFO", f"{label}_nxdomain", wh, f"{wh} returns NXDOMAIN (no DNS alias configured).")
        elif rcname.values("CNAME") and not ra.values("A") and not raaaa.values("AAAA"):
            _add(findings, 1, "WARN", "dangling_cname_suspected", wh, f"{wh} has CNAME target(s) but no resolved A/AAAA.", {"cname": rcname.values("CNAME")})

    # Wildcard check using deterministic non-existent label
    probe_label = f"finhot-nxprobe-r141.{apex_host}"
    wc_a = client.doh_query(probe_label, "A")
    wc_aaaa = client.doh_query(probe_label, "AAAA")
    is_wc = bool(wc_a.values("A") or wc_aaaa.values("AAAA"))
    out["wildcard"] = {"probe": probe_label, "status_a": wc_a.status, "a": wc_a.values("A"), "aaaa": wc_aaaa.values("AAAA"), "wildcard_detected": is_wc}
    if is_wc:
        _add(findings, 7, "INFO", "wildcard_dns_detected", apex_host, f"Wildcard DNS answered non-existent label {probe_label}.", out["wildcard"])

    # Cross-resolver DoH parity check
    if not skip_doh_parity and client.doh_secondary:
        for rt in ("A", "AAAA"):
            p_vals = set(t_rec[rt]["values"])
            p_status = t_rec[rt]["status"]
            sec = client.doh_query(target_host, rt, resolver_url=client.doh_secondary)
            s_vals = set(sec.values(rt))
            out["doh_parity"][rt] = {
                "primary_resolver": urllib.parse.urlparse(client.doh_primary).netloc,
                "secondary_resolver": sec.resolver,
                "primary_status": p_status,
                "secondary_status": sec.status,
                "primary_ad": t_rec[rt]["ad"],
                "secondary_ad": sec.ad,
                "primary_values": sorted(p_vals),
                "secondary_values": sorted(s_vals),
                "exact_match": p_vals == s_vals,
                "overlap_count": len(p_vals & s_vals),
            }
            if sec.status == -1:
                _add(findings, 1, "INFO", "doh_secondary_unreachable", target_host, f"Secondary DoH resolver {sec.resolver} unreachable: {sec.error}")
            elif p_status != sec.status:
                _add(findings, 1, "WARN", "doh_status_mismatch", target_host, f"{rt} RCODE mismatch between {urllib.parse.urlparse(client.doh_primary).netloc} ({p_status}) and {sec.resolver} ({sec.status}).")
            elif p_vals and s_vals and p_vals != s_vals:
                if p_vals & s_vals:
                    _add(findings, 1, "INFO", "doh_anycast_partial_diff", target_host, f"{rt} sets overlap partially across DoH resolvers (typical CDN Anycast).", out["doh_parity"][rt])
                else:
                    _add(findings, 1, "INFO", "doh_anycast_disjoint_ips", target_host, f"{rt} sets differ completely across DoH resolvers (verify CDN Anycast vs split DNS).", out["doh_parity"][rt])
            if sec.status != -1 and t_rec[rt]["ad"] != sec.ad:
                _add(findings, 1, "WARN", "doh_dnssec_ad_mismatch", target_host, f"{rt} DNSSEC AD bit disagrees between resolvers ({t_rec[rt]['ad']} vs {sec.ad}).")

    # Local resolver snapshot
    local_v4: List[str] = []
    local_v6: List[str] = []
    try:
        for res in socket.getaddrinfo(target_host, 443, socket.AF_INET, socket.SOCK_STREAM):
            local_v4.append(str(res[4][0]))
    except OSError:
        pass
    try:
        for res in socket.getaddrinfo(target_host, 443, socket.AF_INET6, socket.SOCK_STREAM):
            local_v6.append(str(res[4][0]))
    except OSError:
        pass
    out["local_getaddrinfo"] = {"ipv4": sorted(set(local_v4)), "ipv6": sorted(set(local_v6))}
    return out


def run_layer2_dnssec_caa(
    client: AuditClient,
    target_host: str,
    apex_host: str,
    findings: List[Finding],
) -> Dict[str, Any]:
    ds_resp = client.doh_query(apex_host, "DS")
    dnskey_resp = client.doh_query(apex_host, "DNSKEY")
    a_resp = client.doh_query(target_host, "A", cd=False)
    a_cd_resp = client.doh_query(target_host, "A", cd=True) if (a_resp.status == 2 or (ds_resp.values("DS") and not a_resp.ad)) else None

    ds_vals = ds_resp.values("DS")
    dnskey_vals = dnskey_resp.values("DNSKEY")
    dnssec_state = "unsigned"
    if ds_vals and a_resp.ad:
        dnssec_state = "signed_valid"
        _add(findings, 2, "INFO", "dnssec_signed_valid", apex_host, f"DNSSEC chain validated (DS count={len(ds_vals)}, AD=True).", {"ds_count": len(ds_vals), "dnskey_count": len(dnskey_vals)})
    elif ds_vals and not a_resp.ad:
        if a_resp.status == 2 and a_cd_resp and a_cd_resp.status == 0:
            dnssec_state = "broken_validation_servfail"
            _add(findings, 2, "ERROR", "dnssec_validation_broken", apex_host, "DS exists and CD=0 returns SERVFAIL while CD=1 resolves (broken DNSSEC signatures/DS).")
        else:
            dnssec_state = "ds_present_unvalidated"
            _add(findings, 2, "WARN", "dnssec_ad_false_with_ds", apex_host, "DS record exists at parent but target A response lacks AD=True.", {"ds": ds_vals, "ad": a_resp.ad})
    elif not ds_vals and dnskey_vals:
        dnssec_state = "dnskey_without_ds"
        _add(findings, 2, "WARN", "dnssec_missing_parent_ds", apex_host, "Zone publishes DNSKEY but parent lacks DS delegation record (chain incomplete).", {"dnskey_count": len(dnskey_vals)})
    else:
        _add(findings, 2, "WARN", "dnssec_unsigned", apex_host, "Apex zone is unsigned (no DS, no DNSKEY, AD=False). Enabling DNSSEC hardens against DNS spoofing.")

    # RFC 8659 CAA tree climbing
    caa_chain: List[Dict[str, Any]] = []
    effective_owner = ""
    effective_records: List[Dict[str, Any]] = []
    for cand in host_ancestors(target_host, apex_host):
        resp = client.doh_query(cand, "CAA")
        parsed_list = [p for raw in resp.values("CAA") if (p := parse_caa_record(raw)) is not None]
        caa_chain.append({"host": cand, "status": resp.status, "records": parsed_list})
        if parsed_list and not effective_records:
            effective_owner = cand
            effective_records = parsed_list

    if not effective_records:
        _add(findings, 2, "WARN", "caa_missing", target_host, f"No CAA record found climbing {host_ancestors(target_host, apex_host)}; any public CA may issue certificates.")
    else:
        issues = [r for r in effective_records if r["tag"] == "issue"]
        issuewild = [r for r in effective_records if r["tag"] == "issuewild"]
        iodefs = [r for r in effective_records if r["tag"] == "iodef"]
        _add(findings, 2, "INFO", "caa_present", effective_owner, f"Effective CAA set at {effective_owner} ({len(effective_records)} records).", {"records": effective_records})
        if issues and not issuewild:
            _add(findings, 2, "INFO", "caa_no_explicit_issuewild", effective_owner, "CAA defines 'issue' without explicit 'issuewild' (browsers/CAs inherit 'issue' for wildcards).")
        for rec in effective_records:
            if rec["critical"] and rec["tag"] not in ("issue", "issuewild", "iodef"):
                _add(findings, 2, "WARN", "caa_unknown_critical_tag", effective_owner, f"Unknown critical CAA tag '{rec['tag']}' may block CA issuance.", rec)
        for rec in iodefs:
            if not (EMAIL_URI_RE.match(rec["value"]) or HTTPS_URI_RE.match(rec["value"])):
                _add(findings, 7, "WARN", "caa_iodef_invalid_uri", effective_owner, f"CAA iodef value is not a valid mailto:/https: URI.", rec)

    return {
        "dnssec": {
            "state": dnssec_state,
            "ds_count": len(ds_vals),
            "ds_records": ds_vals,
            "dnskey_count": len(dnskey_vals),
            "target_a_ad": a_resp.ad,
            "target_a_status": a_resp.status,
            "cd1_status": a_cd_resp.status if a_cd_resp else None,
        },
        "caa": {
            "effective_owner": effective_owner or None,
            "effective_records": effective_records,
            "climb": caa_chain,
        },
    }


def run_layer3_https_svcb(
    client: AuditClient,
    target_host: str,
    apex_host: str,
    l1: Dict[str, Any],
    findings: List[Finding],
) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    hosts = [target_host] + ([apex_host] if apex_host != target_host else [])
    for h in hosts:
        resp = client.doh_query(h, "HTTPS")
        raw_vals = resp.values("HTTPS")
        parsed = [p for raw in raw_vals if (p := parse_https_svcb_record(raw)) is not None]
        out[h] = {"status": resp.status, "ad": resp.ad, "raw": raw_vals, "parsed": parsed}
        if not raw_vals:
            if h == target_host:
                _add(findings, 3, "INFO", "https_svcb_missing", h, "No RFC 9460 HTTPS (type 65) SVCB record advertised.")
            continue
        if not parsed:
            _add(findings, 3, "WARN", "https_svcb_unparsed", h, "HTTPS record returned in wire-hex or unrecognized syntax.", {"raw": raw_vals})
            continue
        a_set = set(l1["records"].get(h, {}).get("A", {}).get("values", []))
        aaaa_set = set(l1["records"].get(h, {}).get("AAAA", {}).get("values", []))
        for rec in parsed:
            params = rec["params"]
            if rec["mode"] == "service":
                v4h = set(params.get("ipv4hint", []))
                v6h = set(params.get("ipv6hint", []))
                if v4h and a_set and v4h != a_set:
                    _add(findings, 3, "WARN", "https_ipv4hint_mismatch", h, "HTTPS ipv4hint differs from resolved A records.", {"ipv4hint": sorted(v4h), "a": sorted(a_set)})
                if v6h and aaaa_set and v6h != aaaa_set:
                    _add(findings, 3, "WARN", "https_ipv6hint_mismatch", h, "HTTPS ipv6hint differs from resolved AAAA records.", {"ipv6hint": sorted(v6h), "aaaa": sorted(aaaa_set)})
                if "ech" in params:
                    dec = params.get("ech_decoded", {})
                    if dec.get("valid"):
                        pub_names = [c.get("public_name") for c in dec.get("configs", []) if c.get("public_name")]
                        _add(findings, 3, "INFO", "ech_advertised", h, f"ECH config advertised ({dec.get('config_count')} config(s), public_name={pub_names}).", dec)
                    else:
                        _add(findings, 3, "WARN", "ech_config_invalid", h, f"HTTPS ECH parameter failed structural decode: {dec.get('error')}.", dec)
                if h == target_host:
                    _add(findings, 3, "INFO", "https_svcb_service_mode", h, f"RFC 9460 HTTPS binding advertises alpn={params.get('alpn', [])} (priority={rec['priority']}, target='{rec['target']}').", {"alpn": params.get("alpn", []), "has_ech": "ech" in params})
    return out


def _cross_check_issuer_vs_caa(
    issuer: Dict[str, str],
    caa_info: Dict[str, Any],
    target_host: str,
    findings: List[Finding],
) -> Dict[str, Any]:
    eff = caa_info.get("effective_records") or []
    if not eff:
        return {"checked": False, "reason": "no_caa_records"}
    matched_ca, allowed_candidates = expected_caa_domains_for_issuer(issuer)
    issue_vals = [r["value"].split(";", 1)[0].strip().lower() for r in eff if r["tag"] == "issue"]
    if not issue_vals:
        return {"checked": False, "reason": "no_issue_tag"}
    if not matched_ca:
        return {"checked": False, "reason": f"unmapped_issuer:{issuer}"}
    ok = any(val in allowed_candidates for val in issue_vals)
    if not ok:
        _add(
            findings,
            2,
            "WARN",
            "caa_issuer_mismatch",
            target_host,
            f"Live TLS issuer ({matched_ca}) does not appear in effective CAA issue list {issue_vals}.",
            {"issuer": issuer, "expected_any": list(allowed_candidates), "caa_issue": issue_vals},
        )
    else:
        _add(
            findings,
            2,
            "INFO",
            "caa_issuer_aligned",
            target_host,
            f"Live TLS issuer ({matched_ca}) aligns with effective CAA issue list {issue_vals}.",
            {"issuer": issuer, "caa_issue": issue_vals},
        )
    return {"checked": True, "aligned": ok, "matched_ca": matched_ca, "caa_issue": issue_vals}


def run_layer4_tls_alpn(
    client: AuditClient,
    target_host: str,
    l1: Dict[str, Any],
    l2: Dict[str, Any],
    l3: Dict[str, Any],
    skip_ipv6: bool,
    findings: List[Finding],
) -> Dict[str, Any]:
    t_rec = l1["records"][target_host]
    v4_ips = t_rec["A"]["values"][:2]
    v6_ips = t_rec["AAAA"]["values"][:1]
    results: List[Dict[str, Any]] = []

    for ip in v4_ips:
        res = client.probe_tls(target_host, ip, socket.AF_INET)
        results.append(res)
    if not skip_ipv6:
        for ip in v6_ips:
            res = client.probe_tls(target_host, ip, socket.AF_INET6)
            results.append(res)
            if not res["ok"]:
                _add(
                    findings,
                    4,
                    "INFO",
                    "ipv6_probe_unavailable_from_runner",
                    target_host,
                    f"IPv6 TLS probe to [{ip}] could not connect from this runner ({res['error']}). Verify from an IPv6-enabled vantage point.",
                    {"ip": ip, "error": res["error"]},
                )

    ok_v4 = [r for r in results if r["ok"] and r["family"] == "IPv4"]
    ok_v6 = [r for r in results if r["ok"] and r["family"] == "IPv6"]
    if not ok_v4:
        _add(findings, 4, "ERROR", "tls_ipv4_all_failed", target_host, "All IPv4 TLS handshakes failed.", {"probes": results})
        return {"probes": results, "caa_cross_check": {"checked": False, "reason": "no_tls"}}

    if ok_v6:
        if ok_v6[0]["alpn"] != ok_v4[0]["alpn"] or ok_v6[0]["cert"]["serial"] != ok_v4[0]["cert"]["serial"]:
            _add(findings, 4, "WARN", "dual_stack_tls_asymmetry", target_host, "IPv6 and IPv4 endpoints negotiated different ALPN or certificate serials.", {"v4_alpn": ok_v4[0]["alpn"], "v6_alpn": ok_v6[0]["alpn"], "v4_serial": ok_v4[0]["cert"]["serial"], "v6_serial": ok_v6[0]["cert"]["serial"]})
        else:
            _add(findings, 4, "INFO", "dual_stack_tls_parity", target_host, f"IPv4 and IPv6 endpoints match (ALPN={ok_v4[0]['alpn']}, TLS={ok_v4[0]['tls_version']}).")

    primary = ok_v4[0]
    ver = primary["tls_version"] or ""
    if ver in ("TLSv1", "TLSv1.1"):
        _add(findings, 4, "ERROR", "tls_deprecated_version", target_host, f"Deprecated TLS version negotiated: {ver}.")
    elif ver == "TLSv1.2":
        _add(findings, 4, "WARN", "tls_not_1_3", target_host, "Server negotiated TLSv1.2 rather than TLSv1.3.")
    else:
        _add(findings, 4, "INFO", "tls_1_3_negotiated", target_host, f"Negotiated {ver} with {primary['cipher'][0] if primary['cipher'] else 'unknown'} (ALPN={primary['alpn']}).")

    if primary["alpn"] != "h2":
        _add(findings, 4, "WARN", "alpn_not_h2", target_host, f"TLS ALPN selected '{primary['alpn']}' instead of 'h2'.")

    svcb_list = l3.get(target_host, {}).get("parsed", [])
    svcb_alpns = set()
    for s in svcb_list:
        svcb_alpns.update(p.lower() for p in s["params"].get("alpn", []))
    if svcb_alpns and primary["alpn"] and primary["alpn"].lower() not in svcb_alpns:
        _add(findings, 3, "WARN", "svcb_alpn_mismatch", target_host, f"Live ALPN '{primary['alpn']}' not listed in DNS HTTPS alpn {sorted(svcb_alpns)}.")

    cert = primary["cert"]
    days = cert.get("days_remaining")
    if days is not None:
        if days < 14:
            _add(findings, 4, "ERROR", "tls_cert_expiring_critical", target_host, f"Certificate expires in {days} days ({cert['not_after']}).")
        elif days < 30:
            _add(findings, 4, "WARN", "tls_cert_expiring_soon", target_host, f"Certificate expires in {days} days ({cert['not_after']}).")
        else:
            _add(findings, 4, "INFO", "tls_cert_validity_ok", target_host, f"Certificate valid for {days} days (until {cert['not_after']}, issuer={cert['issuer'].get('organizationName', cert['issuer'].get('commonName', ''))}).", {"days_remaining": days, "issuer": cert["issuer"], "sans": cert["sans"]})

    if not primary["san_match"]:
        _add(findings, 4, "ERROR", "tls_san_mismatch", target_host, f"Hostname {target_host} not covered by certificate SANs {cert['sans']}.")

    if not cert["ocsp"] and cert["crl_dp"]:
        _add(findings, 4, "INFO", "tls_crl_only_no_ocsp", target_host, "Certificate advertises CRL distribution point(s) without OCSP responder URL (standard on modern Google Trust Services / Let's Encrypt short-lived certs).", {"crl_dp": cert["crl_dp"], "ca_issuers": cert["ca_issuers"]})
    elif not cert["ocsp"] and not cert["crl_dp"]:
        _add(findings, 4, "WARN", "tls_no_revocation_info", target_host, "Certificate includes neither OCSP AIA URL nor CRL distribution point.")

    if len({r["cert"]["serial"] for r in ok_v4}) > 1:
        _add(findings, 4, "INFO", "tls_multi_ip_different_certs", target_host, "Different IPv4 Anycast addresses served different certificate serials (common during rotation).")

    caa_check = _cross_check_issuer_vs_caa(cert["issuer"], l2["caa"], target_host, findings)
    return {"probes": results, "primary": primary, "caa_cross_check": caa_check}


def run_layer5_http_altsvc_routing(
    client: AuditClient,
    target_host: str,
    apex_host: str,
    l1: Dict[str, Any],
    l3: Dict[str, Any],
    findings: List[Finding],
) -> Dict[str, Any]:
    results: Dict[str, Any] = {}
    probe_urls = [
        ("target_https", f"https://{target_host}/"),
        ("target_http", f"http://{target_host}/"),
    ]
    if apex_host != target_host:
        probe_urls.extend([
            ("apex_https", f"https://{apex_host}/"),
            ("apex_http", f"http://{apex_host}/"),
        ])
    www_apex = f"www.{apex_host}" if not apex_host.startswith("www.") else ""
    if www_apex and (l1["records"].get(www_apex, {}).get("A", {}).get("values") or l1["records"].get(www_apex, {}).get("AAAA", {}).get("values")):
        probe_urls.append(("www_apex_https", f"https://{www_apex}/"))

    for key, url in probe_urls:
        r = client.http_probe(url, "HEAD")
        if r.status == 405:
            r = client.http_probe(url, "GET")
        alt = parse_alt_svc(r.headers.get("alt-svc", ""))
        hsts = parse_hsts(r.headers.get("strict-transport-security", "")) if url.startswith("https://") else None
        nel_raw = r.headers.get("nel", "")
        report_to_raw = r.headers.get("report-to", "")
        reporting_ep_raw = r.headers.get("reporting-endpoints", "")
        results[key] = {
            "url": url,
            "method": r.method,
            "status": r.status,
            "location": r.headers.get("location", ""),
            "server": r.headers.get("server", ""),
            "alt_svc": alt,
            "hsts": hsts,
            "has_nel": bool(nel_raw),
            "has_report_to": bool(report_to_raw or reporting_ep_raw),
            "elapsed_ms": r.elapsed_ms,
            "error": r.error,
        }
        if r.status == 0:
            _add(findings, 5, "WARN", "routing_probe_failed", url, f"HTTP probe failed: {r.error}")
            continue
        if key.endswith("_http"):
            loc = r.headers.get("location", "")
            if r.status in (301, 308) and loc.lower().startswith("https://"):
                _add(findings, 5, "INFO", "http_https_permanent_upgrade", url, f"HTTP cleanly upgrades via {r.status} to {loc}.")
            elif r.status in (302, 307) and loc.lower().startswith("https://"):
                _add(findings, 5, "WARN", "http_https_temp_redirect", url, f"HTTP uses temporary {r.status} instead of permanent 301/308 redirect to {loc}.")
            else:
                _add(findings, 5, "ERROR", "http_missing_https_redirect", url, f"Plaintext HTTP returned status={r.status} location='{loc}' instead of permanent HTTPS redirect.")
        elif key == "target_https":
            svcb_alpns = set()
            for s in l3.get(target_host, {}).get("parsed", []):
                svcb_alpns.update(p.lower() for p in s["params"].get("alpn", []))
            alt_protos = {e["protocol"] for e in alt["entries"]}
            if "h3" in alt_protos and "h3" in svcb_alpns:
                _add(findings, 5, "INFO", "http3_altsvc_svcb_aligned", url, f"HTTP/3 advertised consistently in both DNS HTTPS (alpn=h3) and Alt-Svc ({alt.get('raw', '')}).")
            elif "h3" in alt_protos and "h3" not in svcb_alpns:
                _add(findings, 5, "INFO", "http3_altsvc_only", url, "Alt-Svc advertises HTTP/3, but DNS HTTPS record does not advertise alpn=h3.")
            elif "h3" in svcb_alpns and "h3" not in alt_protos:
                _add(findings, 5, "WARN", "http3_svcb_without_altsvc", url, "DNS HTTPS record advertises alpn=h3, yet HTTPS response omitted Alt-Svc h3 advertisement.")
            if hsts and not hsts["present"]:
                _add(findings, 5, "WARN", "hsts_missing_on_root", url, "HTTPS response omits Strict-Transport-Security.")
            elif hsts and not hsts["preload_eligible"]:
                _add(findings, 5, "INFO", "hsts_not_preload_eligible", url, f"HSTS present (max-age={hsts['max_age']}, includeSubDomains={hsts['include_subdomains']}, preload={hsts['preload']}), not yet preload-list eligible.")
            if nel_raw or report_to_raw or reporting_ep_raw:
                _add(findings, 5, "INFO", "transport_nel_configured", url, f"Transport failure telemetry present (NEL={bool(nel_raw)}, Report-To={bool(report_to_raw)}, Reporting-Endpoints={bool(reporting_ep_raw)}).")
            else:
                _add(findings, 5, "INFO", "transport_nel_absent", url, "No NEL / Report-To transport error telemetry headers advertised.")
        elif key == "apex_https":
            loc = r.headers.get("location", "")
            _add(findings, 5, "INFO", "apex_https_behavior", url, f"Apex HTTPS returns {r.status}" + (f" -> {loc}" if loc else " (direct response)."))
            if hsts and not hsts["present"]:
                _add(findings, 5, "WARN", "apex_hsts_missing", url, "Apex HTTPS response omits Strict-Transport-Security.")
            elif hsts and not hsts["preload_eligible"]:
                _add(findings, 5, "INFO", "apex_hsts_not_preload_eligible", url, f"Apex HSTS (max-age={hsts['max_age']}, includeSubDomains={hsts['include_subdomains']}, preload={hsts['preload']}) is not HSTS-preload eligible.")
    return results


def run_layer6_email_antispoofing(
    client: AuditClient,
    target_host: str,
    apex_host: str,
    skip_dkim: bool,
    findings: List[Finding],
) -> Dict[str, Any]:
    out: Dict[str, Any] = {"apex": {}, "target": {}, "dkim_selectors": {}, "bimi": {}}

    # MX records for apex and target
    for label, h in (("apex", apex_host), ("target", target_host)):
        if label == "target" and target_host == apex_host:
            continue
        mx_r = client.doh_query(h, "MX")
        mx_parsed = [m for raw in mx_r.values("MX") if (m := parse_mx_record(raw)) is not None]
        mx_parsed.sort(key=lambda x: (x["preference"], x["exchange"]))
        txt_r = client.doh_query(h, "TXT")
        txt_vals = txt_r.values("TXT")
        _check_secret_txt(txt_vals, h, 7, findings)
        spf = evaluate_spf_budget(h, lambda n, t: client.doh_query(n, t))
        dmarc_r = client.doh_query(f"_dmarc.{h}", "TXT")
        dmarc_txts = [unquote_txt(v) for v in dmarc_r.values("TXT") if unquote_txt(v).strip().lower().startswith("v=dmarc1")]
        dmarc_parsed = parse_dmarc_record(dmarc_txts[0]) if dmarc_txts else None
        out[label] = {
            "host": h,
            "mx": mx_parsed,
            "txt_count": len(txt_vals),
            "spf": spf,
            "dmarc_records_count": len(dmarc_txts),
            "dmarc": dmarc_parsed,
        }

        if label == "apex":
            if not mx_parsed:
                _add(findings, 6, "INFO", "apex_no_mx", h, "Apex domain has no MX record (publish Null MX '0 .' if it never receives mail).")
            elif len(mx_parsed) == 1 and mx_parsed[0]["is_null"]:
                _add(findings, 6, "INFO", "apex_null_mx", h, "Apex publishes RFC 7505 Null MX ('0 .'), explicitly rejecting inbound mail.")
            else:
                _add(findings, 6, "INFO", "apex_mx_present", h, f"Apex publishes {len(mx_parsed)} MX host(s).", {"mx": mx_parsed})

            if not spf["present"]:
                _add(findings, 6, "WARN", "spf_missing_apex", h, "Apex domain lacks an SPF record (v=spf1).")
            else:
                root = spf["root"]
                all_q = root["all_qualifier"] if root else None
                if any(e.startswith("multiple_spf_records") for e in spf["errors"]):
                    _add(findings, 6, "ERROR", "spf_multiple_records", h, "Multiple v=spf1 TXT records found (RFC 7208 PermError).", spf)
                if spf["lookup_count"] > 10:
                    _add(findings, 6, "ERROR", "spf_lookup_limit_exceeded", h, f"SPF requires {spf['lookup_count']} DNS lookups (RFC 7208 limit is 10).", {"lookup_count": spf["lookup_count"], "includes": spf["includes"]})
                elif spf["lookup_count"] >= 8:
                    _add(findings, 6, "WARN", "spf_lookup_budget_tight", h, f"SPF uses {spf['lookup_count']}/10 allowed DNS lookups.", {"lookup_count": spf["lookup_count"], "includes": spf["includes"]})
                if spf["void_lookups"] > 2:
                    _add(findings, 6, "WARN", "spf_void_lookups_exceeded", h, f"SPF triggered {spf['void_lookups']} void lookups (RFC 7208 limit is 2).")
                if spf["has_ptr"]:
                    _add(findings, 6, "WARN", "spf_deprecated_ptr", h, "SPF uses deprecated 'ptr' mechanism (RFC 7208 §5.5).")
                if root and root["terms_after_all"]:
                    _add(findings, 6, "WARN", "spf_terms_after_all", h, f"SPF has unreachable terms after 'all': {root['terms_after_all']}.")
                if all_q == "+":
                    _add(findings, 6, "ERROR", "spf_permits_all", h, "SPF ends with '+all', authorizing any IP to spoof the domain.")
                elif all_q == "?":
                    _add(findings, 6, "WARN", "spf_neutral_all", h, "SPF uses '?all' (neutral), offering no spoofing signal.")
                elif all_q == "~":
                    _add(findings, 6, "WARN", "spf_softfail_all", h, f"SPF uses softfail '~all' ({spf['lookup_count']}/10 lookups); consider '-all' once all legitimate senders are verified.", {"record": root["raw"], "lookup_count": spf["lookup_count"]})
                elif all_q == "-":
                    _add(findings, 6, "INFO", "spf_hardfail_ok", h, f"SPF enforces hardfail '-all' ({spf['lookup_count']}/10 lookups).", {"record": root["raw"]})
                elif all_q is None and "redirect" not in (root["modifiers"] if root else {}):
                    _add(findings, 6, "WARN", "spf_missing_all", h, "SPF record omits an explicit 'all' or 'redirect=' terminator.")

            if len(dmarc_txts) > 1:
                _add(findings, 6, "ERROR", "dmarc_multiple_records", f"_dmarc.{h}", f"Multiple v=DMARC1 records ({len(dmarc_txts)}) cause PermError.")
            elif not dmarc_parsed:
                _add(findings, 6, "WARN", "dmarc_missing_apex", f"_dmarc.{h}", "Apex domain lacks a _dmarc TXT record.")
            else:
                tags = dmarc_parsed["tags"]
                pol = tags.get("p", "").lower()
                sp = tags.get("sp", "").lower()
                rua = tags.get("rua", "")
                if dmarc_parsed["first_tag"] != "v":
                    _add(findings, 6, "WARN", "dmarc_v_not_first", f"_dmarc.{h}", "DMARC 'v=DMARC1' must be the first tag (RFC 7489 §6.3).")
                if pol == "none":
                    _add(findings, 6, "WARN", "dmarc_policy_none", f"_dmarc.{h}", f"DMARC policy is monitor-only ('p=none'); spoofed emails are not quarantined or rejected.", {"record": dmarc_parsed["raw"]})
                elif pol in ("quarantine", "reject"):
                    pct = tags.get("pct", "100")
                    if pct.isdigit() and int(pct) < 100:
                        _add(findings, 6, "WARN", "dmarc_partial_pct", f"_dmarc.{h}", f"DMARC policy '{pol}' applies to only pct={pct}% of mail.", {"record": dmarc_parsed["raw"]})
                    else:
                        _add(findings, 6, "INFO", "dmarc_enforced", f"_dmarc.{h}", f"DMARC enforces p={pol} (sp={sp or 'inherits p'}).", {"record": dmarc_parsed["raw"]})
                else:
                    _add(findings, 6, "ERROR", "dmarc_invalid_policy", f"_dmarc.{h}", f"Invalid or missing DMARC policy 'p={pol}'.", {"record": dmarc_parsed["raw"]})
                if not rua:
                    _add(findings, 6, "WARN", "dmarc_missing_rua", f"_dmarc.{h}", "DMARC omits 'rua=' aggregate reporting URI, leaving spoofing attempts invisible.")
                elif not any(EMAIL_URI_RE.match(u.strip()) for u in rua.split(",")):
                    _add(findings, 7, "WARN", "dmarc_rua_invalid_uri", f"_dmarc.{h}", "DMARC 'rua=' tag does not contain a valid mailto: URI.", {"rua": rua})
                if not sp:
                    _add(findings, 6, "INFO", "dmarc_sp_inherits_p", f"_dmarc.{h}", f"DMARC omits explicit 'sp=' subdomain policy; subdomains inherit p={pol or 'none'}.")
        else:
            # Target subdomain checks
            if not mx_parsed:
                _add(findings, 6, "INFO", "subdomain_no_null_mx", h, "Subdomain has no MX and does not publish RFC 7505 Null MX ('0 .').")
            if not spf["present"]:
                _add(findings, 6, "INFO", "subdomain_no_spf", h, "Subdomain lacks an explicit SPF record (RFC 7208 does not inherit apex SPF; add 'v=spf1 -all' if it never sends mail).")
            if not dmarc_parsed:
                apex_pol = (out.get("apex", {}).get("dmarc") or {}).get("tags", {}).get("p", "missing")
                apex_sp = (out.get("apex", {}).get("dmarc") or {}).get("tags", {}).get("sp", "")
                eff_pol = apex_sp or apex_pol
                _add(findings, 6, "INFO", "subdomain_inherits_dmarc", h, f"No _dmarc.{h} record; inherits organizational domain policy '{eff_pol}'.")

    # Common DKIM selector probes
    if not skip_dkim:
        found_selectors: List[Dict[str, Any]] = []
        for sel in COMMON_DKIM_SELECTORS:
            qname = f"{sel}._domainkey.{apex_host}"
            r = client.doh_query(qname, "TXT")
            vals = [unquote_txt(v) for v in r.values("TXT")]
            dkim_vals = [v for v in vals if "v=dkim1" in v.lower() or "p=" in v.lower()]
            if dkim_vals:
                found_selectors.append({"selector": sel, "host": qname, "has_empty_p": bool(re.search(r"\bp=\s*(?:;|$)", dkim_vals[0]))})
        out["dkim_selectors"] = {"probed": list(COMMON_DKIM_SELECTORS), "found": found_selectors}
        if found_selectors:
            _add(findings, 6, "INFO", "dkim_selectors_found", apex_host, f"Found {len(found_selectors)} public DKIM selector(s): {[s['selector'] for s in found_selectors]}.", {"found": found_selectors})
        else:
            _add(findings, 6, "INFO", "dkim_none_in_common_selectors", apex_host, f"None of {len(COMMON_DKIM_SELECTORS)} common DKIM selectors matched (private/custom selectors cannot be enumerated via DNS).")

    # BIMI
    bimi_r = client.doh_query(f"default._bimi.{apex_host}", "TXT")
    bimi_vals = [unquote_txt(v) for v in bimi_r.values("TXT") if unquote_txt(v).strip().lower().startswith("v=bimi1")]
    out["bimi"] = {"status": bimi_r.status, "records": bimi_vals}
    _add(findings, 6, "INFO", "bimi_present" if bimi_vals else "bimi_absent", f"default._bimi.{apex_host}", "BIMI record published." if bimi_vals else "No BIMI record (optional brand logo in supporting mail clients).")
    return out


def run_layer7_mail_transport_and_hygiene(
    client: AuditClient,
    apex_host: str,
    l6: Dict[str, Any],
    skip_dane: bool,
    findings: List[Finding],
) -> Dict[str, Any]:
    out: Dict[str, Any] = {"mta_sts": {}, "tls_rpt": {}, "dane_tlsa": {}}
    mx_list = [m for m in l6.get("apex", {}).get("mx", []) if not m["is_null"]]

    # MTA-STS (RFC 8461)
    sts_r = client.doh_query(f"_mta-sts.{apex_host}", "TXT")
    sts_txts = [unquote_txt(v) for v in sts_r.values("TXT") if unquote_txt(v).strip().lower().startswith("v=stsv1")]
    if sts_txts:
        kv = parse_kv_policy_txt(sts_txts[0])
        policy_url = f"https://mta-sts.{apex_host}/.well-known/mta-sts.txt"
        pr = client.http_probe(policy_url, "GET")
        policy_data = parse_mta_sts_policy_file(pr.body.decode("utf-8", errors="replace")) if pr.status == 200 else None
        out["mta_sts"] = {"dns_txt": sts_txts[0], "dns_kv": kv, "policy_url": policy_url, "policy_status": pr.status, "policy": policy_data}
        if pr.status != 200:
            _add(findings, 7, "WARN", "mta_sts_policy_unreachable", policy_url, f"_mta-sts TXT exists but policy file returned HTTP {pr.status}.")
        elif policy_data:
            if policy_data["version"] != "STSv1":
                _add(findings, 7, "WARN", "mta_sts_invalid_version", policy_url, f"MTA-STS policy version is '{policy_data['version']}' (expected STSv1).")
            if mx_list and policy_data["mx"]:
                uncovered = [m["exchange"] for m in mx_list if not any(mx_matches_pattern(m["exchange"], pat) for pat in policy_data["mx"])]
                if uncovered:
                    _add(findings, 7, "ERROR", "mta_sts_mx_uncovered", policy_url, f"MTA-STS policy omits active MX host(s): {uncovered}.")
            _add(findings, 7, "INFO", "mta_sts_configured", apex_host, f"MTA-STS configured (mode={policy_data['mode']}, max_age={policy_data['max_age']}).", policy_data)
    else:
        out["mta_sts"] = {"present": False, "dns_status": sts_r.status}
        if mx_list:
            _add(findings, 7, "WARN", "mta_sts_missing", f"_mta-sts.{apex_host}", "Apex receives mail via MX but lacks RFC 8461 MTA-STS (_mta-sts TXT) downgrade protection.")
        else:
            _add(findings, 7, "INFO", "mta_sts_not_applicable", f"_mta-sts.{apex_host}", "No active MX hosts; MTA-STS not required.")

    # TLS-RPT (RFC 8460)
    rpt_r = client.doh_query(f"_smtp._tls.{apex_host}", "TXT")
    rpt_txts = [unquote_txt(v) for v in rpt_r.values("TXT") if unquote_txt(v).strip().lower().startswith("v=tlsrptv1")]
    if rpt_txts:
        kv = parse_kv_policy_txt(rpt_txts[0])
        out["tls_rpt"] = {"present": True, "dns_txt": rpt_txts[0], "dns_kv": kv}
        rua = kv.get("rua", "")
        if not any(EMAIL_URI_RE.match(u.strip()) or HTTPS_URI_RE.match(u.strip()) for u in rua.split(",") if u.strip()):
            _add(findings, 7, "WARN", "tls_rpt_invalid_rua", f"_smtp._tls.{apex_host}", "TLS-RPT rua= URI is missing or malformed.")
        else:
            _add(findings, 7, "INFO", "tls_rpt_present", f"_smtp._tls.{apex_host}", "RFC 8460 TLS-RPT configured.", kv)
    else:
        out["tls_rpt"] = {"present": False, "dns_status": rpt_r.status}
        if mx_list:
            _add(findings, 7, "INFO", "tls_rpt_missing", f"_smtp._tls.{apex_host}", "No RFC 8460 SMTP TLS-RPT (_smtp._tls TXT) reporting record configured.")

    # Optional DANE / TLSA check on highest-priority MX host
    if not skip_dane and mx_list:
        mx0 = mx_list[0]["exchange"]
        tlsa_r = client.doh_query(f"_25._tcp.{mx0}", "TLSA")
        tlsa_vals = tlsa_r.values("TLSA")
        out["dane_tlsa"] = {"mx": mx0, "status": tlsa_r.status, "ad": tlsa_r.ad, "records": tlsa_vals}
        if tlsa_vals:
            _add(findings, 7, "INFO", "dane_tlsa_present", f"_25._tcp.{mx0}", f"DANE TLSA record(s) present ({len(tlsa_vals)}, AD={tlsa_r.ad}).")
        else:
            _add(findings, 7, "INFO", "dane_tlsa_absent", f"_25._tcp.{mx0}", f"No DANE TLSA record for primary MX {mx0} (common when zone or MX is unsigned).")

    out["verification_boundaries"] = [
        "DoH JSON probes test public resolver views (Cloudflare/Google), not origin authoritative zone-transfer records.",
        "Anycast CDN IP differences across resolvers are reported as INFO rather than errors.",
        "Private/custom DKIM selectors cannot be enumerated over DNS; only common public selectors are probed.",
        "IPv6 TLS reachability depends on runner network routing; connection failures from IPv4-only runners are downgraded to INFO.",
        "Secret-like TXT checks report pattern counts only and never print matched record values.",
    ]
    return out


def summarize_findings(findings: Sequence[Finding]) -> Dict[str, Any]:
    counts = {"ERROR": 0, "WARN": 0, "INFO": 0}
    by_layer: Dict[str, Dict[str, int]] = {str(i): {"ERROR": 0, "WARN": 0, "INFO": 0} for i in range(1, 8)}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        by_layer.setdefault(str(f.layer), {"ERROR": 0, "WARN": 0, "INFO": 0})
        by_layer[str(f.layer)][f.severity] += 1
    return {"counts": counts, "total": len(findings), "by_layer": by_layer}


def run_audit(
    base_url: str = DEFAULT_BASE_URL,
    apex_override: str = "",
    doh_primary: str = DEFAULT_DOH_PRIMARY,
    doh_secondary: str = DEFAULT_DOH_SECONDARY,
    skip_doh_parity: bool = False,
    skip_ipv6: bool = False,
    skip_dkim: bool = False,
    skip_dane: bool = False,
    delay: float = DEFAULT_DELAY,
    timeout: float = DEFAULT_TIMEOUT,
) -> Dict[str, Any]:
    parsed = urllib.parse.urlparse(base_url)
    target_host = _norm_host(parsed.hostname or base_url)
    apex_host = _norm_host(apex_override) if apex_override else guess_apex_domain(target_host)
    client = AuditClient(doh_primary=doh_primary, doh_secondary=doh_secondary, delay=delay, timeout=timeout)
    findings: List[Finding] = []
    started = _utc_now()

    l1 = run_layer1_dns_topology(client, target_host, apex_host, skip_doh_parity, findings)
    l2 = run_layer2_dnssec_caa(client, target_host, apex_host, findings)
    l3 = run_layer3_https_svcb(client, target_host, apex_host, l1, findings)
    l4 = run_layer4_tls_alpn(client, target_host, l1, l2, l3, skip_ipv6, findings)
    l5 = run_layer5_http_altsvc_routing(client, target_host, apex_host, l1, l3, findings)
    l6 = run_layer6_email_antispoofing(client, target_host, apex_host, skip_dkim, findings)
    l7 = run_layer7_mail_transport_and_hygiene(client, apex_host, l6, skip_dane, findings)

    elapsed = round((_utc_now() - started).total_seconds(), 2)
    return {
        "tool": "dns-transport-email-audit.py",
        "timestamp_utc": started.isoformat().replace("+00:00", "Z"),
        "target_host": target_host,
        "apex_host": apex_host,
        "base_url": base_url,
        "telemetry": {
            "requests": client.request_count,
            "wire_bytes": client.wire_bytes,
            "transport_errors": client.transport_errors,
            "duration_sec": elapsed,
        },
        "summary": summarize_findings(findings),
        "layers": {
            "layer1_dns_topology": l1,
            "layer2_dnssec_caa": l2,
            "layer3_https_svcb": l3,
            "layer4_tls_alpn": l4,
            "layer5_http_altsvc_routing": l5,
            "layer6_email_antispoofing": l6,
            "layer7_mail_transport_hygiene": l7,
        },
        "findings": [f.to_dict() for f in findings],
    }


def render_markdown(report: Mapping[str, Any]) -> str:
    s = report["summary"]["counts"]
    t = report["telemetry"]
    l1 = report["layers"]["layer1_dns_topology"]
    l2 = report["layers"]["layer2_dnssec_caa"]
    l3 = report["layers"]["layer3_https_svcb"]
    l4 = report["layers"]["layer4_tls_alpn"]
    l5 = report["layers"]["layer5_http_altsvc_routing"]
    l6 = report["layers"]["layer6_email_antispoofing"]
    l7 = report["layers"]["layer7_mail_transport_hygiene"]
    target = report["target_host"]
    apex = report["apex_host"]

    lines: List[str] = [
        f"# DNS, Transport & Email-Domain Audit — `{target}`",
        "",
        f"- **Timestamp (UTC)**: `{report['timestamp_utc']}`",
        f"- **Target / Apex**: `{target}` / `{apex}`",
        f"- **Telemetry**: `{t['requests']}` requests · `{t['wire_bytes']:,}` bytes · `{t['transport_errors']}` transport errors · `{t['duration_sec']}s`",
        f"- **Findings**: **{s['ERROR']} ERROR** · **{s['WARN']} WARN** · **{s['INFO']} INFO**",
        "",
        "## Summary by Layer",
        "",
        "| Layer | Scope | ERROR | WARN | INFO |",
        "|---|---|---:|---:|---:|",
    ]
    layer_names = {
        "1": "Dual-stack DNS, topology & DoH parity",
        "2": "DNSSEC chain & CAA issuance policy",
        "3": "RFC 9460 HTTPS/SVCB & ECH bindings",
        "4": "TLS transport, ALPN & certificate hygiene",
        "5": "HTTP/3 Alt-Svc, upgrades & apex routing",
        "6": "Email anti-spoofing (MX/SPF/DMARC/DKIM/BIMI)",
        "7": "Mail transport (MTA-STS/TLS-RPT/DANE) & hygiene",
    }
    for k, name in layer_names.items():
        bl = report["summary"]["by_layer"].get(k, {"ERROR": 0, "WARN": 0, "INFO": 0})
        lines.append(f"| {k} | {name} | {bl['ERROR']} | {bl['WARN']} | {bl['INFO']} |")

    lines.extend(["", "## Key Measurements", ""])
    tr = l1["records"].get(target, {})
    lines.append(f"- **Target DNS**: A={tr.get('A', {}).get('values', [])} · AAAA={tr.get('AAAA', {}).get('values', [])}")
    lines.append(f"- **DNSSEC**: `{l2['dnssec']['state']}` (`DS={l2['dnssec']['ds_count']}`, `DNSKEY={l2['dnssec']['dnskey_count']}`, `AD={l2['dnssec']['target_a_ad']}`)")
    lines.append(f"- **CAA**: effective owner=`{l2['caa']['effective_owner']}` · records=`{len(l2['caa']['effective_records'])}`")
    t_svcb = l3.get(target, {}).get("parsed", [])
    if t_svcb:
        p = t_svcb[0]["params"]
        lines.append(f"- **HTTPS SVCB**: `alpn={p.get('alpn', [])}` · `ech={'yes' if 'ech' in p else 'no'}`" + (f" (`public_name={[c.get('public_name') for c in p.get('ech_decoded', {}).get('configs', [])]}`)" if p.get("ech_decoded", {}).get("valid") else ""))
    prim = l4.get("primary")
    if prim:
        lines.append(f"- **TLS / ALPN (IPv4)**: `{prim['tls_version']}` · ALPN=`{prim['alpn']}` · cipher=`{prim['cipher'][0] if prim['cipher'] else ''}` · expires in `{prim['cert']['days_remaining']}` days · issuer=`{prim['cert']['issuer'].get('organizationName', '')} {prim['cert']['issuer'].get('commonName', '')}`")
    th = l5.get("target_https", {})
    if th:
        lines.append(f"- **HTTP/3 Alt-Svc**: `{th.get('alt_svc', {}).get('raw', '(none)')}` · HSTS preload eligible=`{(th.get('hsts') or {}).get('preload_eligible')}` · NEL=`{th.get('has_nel')}`")
    ap = l6.get("apex", {})
    if ap:
        spf_root = (ap.get("spf") or {}).get("root") or {}
        dmarc_raw = (ap.get("dmarc") or {}).get("raw", "(missing)")
        lines.append(f"- **Apex SPF**: `{spf_root.get('raw', '(missing)')}` (`{(ap.get('spf') or {}).get('lookup_count', 0)}/10` DNS lookups)")
        lines.append(f"- **Apex DMARC**: `{dmarc_raw}`")
    lines.append(f"- **MTA-STS / TLS-RPT**: MTA-STS=`{bool(l7.get('mta_sts', {}).get('dns_txt'))}` · TLS-RPT=`{bool(l7.get('tls_rpt', {}).get('present'))}`")

    lines.extend(["", "## Findings", ""])
    for sev in ("ERROR", "WARN", "INFO"):
        grp = [f for f in report["findings"] if f["severity"] == sev]
        if not grp:
            continue
        lines.append(f"### {sev} ({len(grp)})")
        lines.append("")
        for f in grp:
            lines.append(f"- **L{f['layer']} `{f['code']}`** (`{f['target']}`): {f['message']}")
        lines.append("")

    lines.extend(["## Verification Boundaries", ""])
    for b in l7.get("verification_boundaries", []):
        lines.append(f"- {b}")
    lines.append("")
    return "\n".join(lines)


def _exit_code(report: Mapping[str, Any], fail_on: str) -> int:
    counts = report["summary"]["counts"]
    if fail_on == "error" and counts["ERROR"] > 0:
        return 1
    if fail_on == "warn" and (counts["ERROR"] > 0 or counts["WARN"] > 0):
        return 1
    return 0


class _MockDnsClient(AuditClient):
    """Offline mock DoH/TLS/HTTP client for deterministic unit tests."""

    def __init__(self, dns_map: Dict[Tuple[str, str], DnsResponse], http_map: Optional[Dict[str, HttpProbeResult]] = None) -> None:
        super().__init__(delay=0.0, timeout=1.0)
        self._dns_map = dns_map
        self._http_map = http_map or {}

    def doh_query(self, name: str, rtype: str, *, resolver_url: Optional[str] = None, cd: bool = False) -> DnsResponse:
        key = (_norm_host(name), rtype.upper())
        if key in self._dns_map:
            return self._dns_map[key]
        return DnsResponse("mock-doh", _norm_host(name), rtype.upper(), 3, False, cd, [], [], 1.0)

    def http_probe(self, url: str, method: str = "HEAD") -> HttpProbeResult:
        if url in self._http_map:
            return self._http_map[url]
        return HttpProbeResult(url, method, 404, {}, {}, b"", 1.0)


def _mk_rr(rtype_int: int, data: str, ttl: int = 300) -> Dict[str, Any]:
    return {"name": "example.test", "type": rtype_int, "TTL": ttl, "data": data}


def _mk_dns(name: str, rtype: str, rtype_int: int, vals: List[str], *, status: int = 0, ad: bool = False) -> DnsResponse:
    return DnsResponse("mock-doh", _norm_host(name), rtype.upper(), status, ad, False, [_mk_rr(rtype_int, v) for v in vals], [], 1.0)


class _SelfTests(unittest.TestCase):
    def test_guess_apex_domain_standard_and_multipart_suffix(self) -> None:
        self.assertEqual(guess_apex_domain("finhot.wangdada8208.xyz"), "wangdada8208.xyz")
        self.assertEqual(guess_apex_domain("wangdada8208.xyz"), "wangdada8208.xyz")
        self.assertEqual(guess_apex_domain("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(guess_apex_domain("news.fin.com.cn"), "fin.com.cn")

    def test_host_ancestors_climbs_to_apex(self) -> None:
        self.assertEqual(
            host_ancestors("a.b.example.test", "example.test"),
            ["a.b.example.test", "b.example.test", "example.test"],
        )

    def test_unquote_txt_joins_split_chunks(self) -> None:
        self.assertEqual(unquote_txt('"v=spf1 " "include:_spf.example.test ~all"'), "v=spf1 include:_spf.example.test ~all")
        self.assertEqual(unquote_txt('"v=DMARC1; p=reject;"'), "v=DMARC1; p=reject;")

    def test_parse_caa_text_and_rfc3597_hex(self) -> None:
        rec = parse_caa_record('128 issue "letsencrypt.org"')
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertTrue(rec["critical"])
        self.assertEqual(rec["tag"], "issue")
        self.assertEqual(rec["value"], "letsencrypt.org")

        # 0x00 + len("issue")=5 + "issue" + "pki.goog"
        payload = bytes([0, 5]) + b"issue" + b"pki.goog"
        hex_raw = f"\\# {len(payload)} {payload.hex()}"
        rec_hex = parse_caa_record(hex_raw)
        self.assertIsNotNone(rec_hex)
        assert rec_hex is not None
        self.assertFalse(rec_hex["critical"])
        self.assertEqual(rec_hex["tag"], "issue")
        self.assertEqual(rec_hex["value"], "pki.goog")

    def test_parse_https_svcb_and_ech_decode(self) -> None:
        # Build synthetic valid ECHConfig (0xfe0d) with public_name="ech.example.test"
        pub_name = b"ech.example.test"
        contents = bytes([7]) + struct.pack("!HH", 0x0020, 4) + b"\x01\x02\x03\x04" + struct.pack("!H", 4) + b"\x00\x01\x00\x01" + bytes([32, len(pub_name)]) + pub_name + b"\x00\x00"
        cfg = struct.pack("!HH", 0xFE0D, len(contents)) + contents
        cfg_list = struct.pack("!H", len(cfg)) + cfg
        ech_b64 = base64.b64encode(cfg_list).decode("ascii")
        raw = f"1 . alpn=h3,h2 ipv4hint=192.0.2.1,192.0.2.2 ech={ech_b64}"
        parsed = parse_https_svcb_record(raw)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["mode"], "service")
        self.assertEqual(parsed["params"]["alpn"], ["h3", "h2"])
        self.assertTrue(parsed["params"]["ech_decoded"]["valid"])
        self.assertEqual(parsed["params"]["ech_decoded"]["configs"][0]["public_name"], "ech.example.test")

    def test_parse_alt_svc_and_hsts_preload(self) -> None:
        alt = parse_alt_svc('h3=":443"; ma=86400, h3-29=":443"; ma=3600')
        self.assertEqual(len(alt["entries"]), 2)
        self.assertEqual(alt["entries"][0]["protocol"], "h3")
        self.assertEqual(alt["entries"][0]["max_age"], 86400)
        self.assertTrue(parse_hsts("max-age=31536000; includeSubDomains; preload")["preload_eligible"])
        self.assertFalse(parse_hsts("max-age=15552000")["preload_eligible"])
        self.assertFalse(parse_hsts("")["preload_eligible"])

    def test_spf_recursive_budget_and_loop_detection(self) -> None:
        dns_map = {
            ("example.test", "TXT"): _mk_dns("example.test", "TXT", 16, ['"v=spf1 include:_a.example.test ptr ~all"']),
            ("_a.example.test", "TXT"): _mk_dns("_a.example.test", "TXT", 16, ['"v=spf1 include:_b.example.test a mx ~all"']),
            ("_b.example.test", "TXT"): _mk_dns("_b.example.test", "TXT", 16, ['"v=spf1 include:example.test ~all"']),
            ("_a.example.test", "A"): _mk_dns("_a.example.test", "A", 1, ["192.0.2.10"]),
            ("_a.example.test", "AAAA"): _mk_dns("_a.example.test", "AAAA", 28, []),
            ("_a.example.test", "MX"): _mk_dns("_a.example.test", "MX", 15, []),
        }
        res = evaluate_spf_budget("example.test", lambda n, t: _MockDnsClient(dns_map).doh_query(n, t))
        self.assertTrue(res["present"])
        self.assertTrue(res["has_ptr"])
        self.assertEqual(res["lookup_count"], 6)  # include:_a, ptr, include:_b, a, mx, include:example.test
        self.assertEqual(res["void_lookups"], 1)  # empty MX
        self.assertTrue(any(e.startswith("include_loop:") for e in res["errors"]))

    def test_spf_exceeds_10_lookup_limit_flagged_error(self) -> None:
        dns_map = {
            ("big.test", "TXT"): _mk_dns(
                "big.test",
                "TXT",
                16,
                ['"v=spf1 a mx include:a1.test include:a2.test include:a3.test include:a4.test include:a5.test include:a6.test include:a7.test include:a8.test include:a9.test -all"'],
            ),
            ("big.test", "A"): _mk_dns("big.test", "A", 1, ["192.0.2.1"]),
            ("big.test", "MX"): _mk_dns("big.test", "MX", 15, ["10 mail.big.test."]),
        }
        for i in range(1, 10):
            dns_map[(f"a{i}.test", "TXT")] = _mk_dns(f"a{i}.test", "TXT", 16, ['"v=spf1 ip4:198.51.100.0/24 -all"'])
        findings: List[Finding] = []
        run_layer6_email_antispoofing(_MockDnsClient(dns_map), "big.test", "big.test", True, findings)
        codes = {f.code for f in findings}
        self.assertIn("spf_lookup_limit_exceeded", codes)

    def test_dmarc_none_missing_rua_and_invalid_first_tag(self) -> None:
        dns_map = {
            ("example.test", "TXT"): _mk_dns("example.test", "TXT", 16, ['"v=spf1 +all"']),
            ("_dmarc.example.test", "TXT"): _mk_dns("_dmarc.example.test", "TXT", 16, ['"v=DMARC1; p=none;"']),
        }
        findings: List[Finding] = []
        run_layer6_email_antispoofing(_MockDnsClient(dns_map), "example.test", "example.test", True, findings)
        codes = {f.code for f in findings}
        self.assertIn("spf_permits_all", codes)
        self.assertIn("dmarc_policy_none", codes)
        self.assertIn("dmarc_missing_rua", codes)
        self.assertIn("dmarc_sp_inherits_p", codes)

        bad_order = {
            ("order.test", "TXT"): _mk_dns("order.test", "TXT", 16, ['"v=spf1 -all"']),
            ("_dmarc.order.test", "TXT"): _mk_dns("_dmarc.order.test", "TXT", 16, ['"v=DMARC1; p=reject;"']),
        }
        f_ok: List[Finding] = []
        run_layer6_email_antispoofing(_MockDnsClient(bad_order), "order.test", "order.test", True, f_ok)
        self.assertIn("dmarc_enforced", {f.code for f in f_ok})
        self.assertIsNone(parse_dmarc_record("p=reject; v=DMARC1"))
        parsed_q = parse_dmarc_record("v=DMARC1; p=quarantine; pct=50")
        assert parsed_q is not None
        self.assertEqual(parsed_q["tags"]["pct"], "50")

    def test_caa_tree_climbing_and_issuer_mismatch(self) -> None:
        dns_map = {
            ("example.test", "DS"): _mk_dns("example.test", "DS", 43, []),
            ("example.test", "DNSKEY"): _mk_dns("example.test", "DNSKEY", 48, []),
            ("sub.example.test", "A"): _mk_dns("sub.example.test", "A", 1, ["192.0.2.1"]),
            ("sub.example.test", "CAA"): _mk_dns("sub.example.test", "CAA", 257, []),
            ("example.test", "CAA"): _mk_dns("example.test", "CAA", 257, ['0 issue "letsencrypt.org"']),
        }
        findings: List[Finding] = []
        l2 = run_layer2_dnssec_caa(_MockDnsClient(dns_map), "sub.example.test", "example.test", findings)
        self.assertEqual(l2["caa"]["effective_owner"], "example.test")
        chk_ok = _cross_check_issuer_vs_caa({"organizationName": "Let's Encrypt"}, l2["caa"], "sub.example.test", findings)
        self.assertTrue(chk_ok["aligned"])
        chk_bad = _cross_check_issuer_vs_caa({"organizationName": "Google Trust Services"}, l2["caa"], "sub.example.test", findings)
        self.assertFalse(chk_bad["aligned"])
        self.assertIn("caa_issuer_mismatch", {f.code for f in findings})

    def test_mta_sts_policy_parsing_and_uncovered_mx(self) -> None:
        policy_txt = "version: STSv1\nmode: enforce\nmx: *.allowed.test\nmax_age: 604800\n"
        parsed = parse_mta_sts_policy_file(policy_txt)
        self.assertEqual(parsed["mode"], "enforce")
        self.assertTrue(mx_matches_pattern("mx1.allowed.test", "*.allowed.test"))
        self.assertFalse(mx_matches_pattern("mx1.other.test", "*.allowed.test"))

        dns_map = {
            ("_mta-sts.example.test", "TXT"): _mk_dns("_mta-sts.example.test", "TXT", 16, ['"v=STSv1; id=20261228"']),
            ("_smtp._tls.example.test", "TXT"): _mk_dns("_smtp._tls.example.test", "TXT", 16, ['"v=TLSRPTv1; rua=mailto:tls@example.test"']),
        }
        http_map = {
            "https://mta-sts.example.test/.well-known/mta-sts.txt": HttpProbeResult(
                "https://mta-sts.example.test/.well-known/mta-sts.txt",
                "GET",
                200,
                {},
                {},
                policy_txt.encode("utf-8"),
                5.0,
            )
        }
        l6 = {"apex": {"mx": [{"preference": 10, "exchange": "mx1.other.test", "is_null": False}]}}
        findings: List[Finding] = []
        run_layer7_mail_transport_and_hygiene(_MockDnsClient(dns_map, http_map), "example.test", l6, True, findings)
        codes = {f.code for f in findings}
        self.assertIn("mta_sts_mx_uncovered", codes)
        self.assertIn("tls_rpt_present", codes)

    def test_dnssec_broken_servfail_vs_unsigned(self) -> None:
        dns_map = {
            ("broken.test", "DS"): _mk_dns("broken.test", "DS", 43, ["12345 13 2 DEADBEEF"]),
            ("broken.test", "DNSKEY"): _mk_dns("broken.test", "DNSKEY", 48, ["257 3 13 AAA="]),
        }

        class _BrokenClient(_MockDnsClient):
            def doh_query(self, name: str, rtype: str, *, resolver_url: Optional[str] = None, cd: bool = False) -> DnsResponse:
                if _norm_host(name) == "broken.test" and rtype.upper() == "A":
                    if cd:
                        return _mk_dns("broken.test", "A", 1, ["192.0.2.5"], status=0, ad=False)
                    return DnsResponse("mock-doh", "broken.test", "A", 2, False, False, [], [], 1.0)
                return super().doh_query(name, rtype, resolver_url=resolver_url, cd=cd)

        findings: List[Finding] = []
        l2 = run_layer2_dnssec_caa(_BrokenClient(dns_map), "broken.test", "broken.test", findings)
        self.assertEqual(l2["dnssec"]["state"], "broken_validation_servfail")
        self.assertIn("dnssec_validation_broken", {f.code for f in findings})

    def test_classify_ip_leak_and_secret_txt_redaction(self) -> None:
        self.assertEqual(classify_ip_leak("10.0.0.1"), "private")
        self.assertEqual(classify_ip_leak("127.0.0.1"), "loopback")
        self.assertIsNone(classify_ip_leak("104.21.72.88"))
        findings: List[Finding] = []
        fake_key = "AKIA" + "0" * 16
        hits = _check_secret_txt([f'"{fake_key}"'], "example.test", 7, findings)
        self.assertEqual(hits, 1)
        self.assertNotIn(fake_key, json.dumps([f.to_dict() for f in findings]))

    def test_http3_svcb_without_altsvc_and_http_upgrade(self) -> None:
        http_map = {
            "https://app.example.test/": HttpProbeResult("https://app.example.test/", "HEAD", 200, {"strict-transport-security": "max-age=15552000"}, {}, b"", 2.0),
            "http://app.example.test/": HttpProbeResult("http://app.example.test/", "HEAD", 302, {"location": "https://app.example.test/"}, {}, b"", 2.0),
        }
        l1 = {"records": {}}
        l3 = {"app.example.test": {"parsed": [{"priority": 1, "mode": "service", "target": ".", "params": {"alpn": ["h3", "h2"]}}]}}
        findings: List[Finding] = []
        run_layer5_http_altsvc_routing(_MockDnsClient({}, http_map), "app.example.test", "app.example.test", l1, l3, findings)
        codes = {f.code for f in findings}
        self.assertIn("http3_svcb_without_altsvc", codes)
        self.assertIn("http_https_temp_redirect", codes)
        self.assertIn("hsts_not_preload_eligible", codes)

    def test_ech_invalid_base64_and_length_mismatch(self) -> None:
        self.assertFalse(decode_ech_config_list("not-valid-base64!!!")["valid"])
        bad_len = base64.b64encode(struct.pack("!H", 99) + b"\xfe\x0d\x00\x02\x01\x02").decode("ascii")
        res = decode_ech_config_list(bad_len)
        self.assertFalse(res["valid"])
        self.assertEqual(res["error"], "outer_length_mismatch")


def _run_self_tests() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(_SelfTests)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Zero-dependency DNS, DNSSEC, CAA, HTTPS/SVCB, TLS ALPN, HTTP/3 Alt-Svc & email-domain auditor."
    )
    ap.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"Base URL to audit (default: {DEFAULT_BASE_URL})")
    ap.add_argument("--apex", default="", help="Explicit organizational apex domain (auto-detected if omitted)")
    ap.add_argument("--doh-primary", default=DEFAULT_DOH_PRIMARY, help=f"Primary DoH JSON endpoint (default: {DEFAULT_DOH_PRIMARY})")
    ap.add_argument("--doh-secondary", default=DEFAULT_DOH_SECONDARY, help=f"Secondary DoH JSON endpoint for parity check (default: {DEFAULT_DOH_SECONDARY})")
    ap.add_argument("--skip-doh-parity", action="store_true", help="Skip secondary DoH cross-resolver comparison")
    ap.add_argument("--skip-ipv6", action="store_true", help="Skip IPv6 TLS handshake probe")
    ap.add_argument("--skip-dkim", action="store_true", help="Skip common DKIM selector probes")
    ap.add_argument("--skip-dane", action="store_true", help="Skip optional MX DANE/TLSA lookup")
    ap.add_argument("--delay", type=float, default=DEFAULT_DELAY, help=f"Polite delay in seconds between requests (default: {DEFAULT_DELAY})")
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Socket timeout in seconds (default: {DEFAULT_TIMEOUT})")
    ap.add_argument("--json", dest="json_out", default="", help="Write JSON report to file path, or '-' for stdout")
    ap.add_argument("--md", dest="md_out", default="", help="Write Markdown report to file path, or '-' for stdout")
    ap.add_argument("--fail-on", choices=("error", "warn", "none"), default="error", help="Exit non-zero threshold (default: error)")
    ap.add_argument("--self-test", action="store_true", help="Run offline unit tests (zero network calls)")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        return _run_self_tests()

    report = run_audit(
        base_url=args.base_url,
        apex_override=args.apex,
        doh_primary=args.doh_primary,
        doh_secondary=args.doh_secondary,
        skip_doh_parity=args.skip_doh_parity,
        skip_ipv6=args.skip_ipv6,
        skip_dkim=args.skip_dkim,
        skip_dane=args.skip_dane,
        delay=args.delay,
        timeout=args.timeout,
    )

    if args.json_out == "-":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif args.json_out:
        _atomic_write(args.json_out, json.dumps(report, indent=2, ensure_ascii=False) + "\n")

    md = render_markdown(report)
    if args.md_out == "-":
        print(md)
    elif args.md_out:
        _atomic_write(args.md_out, md)
    elif args.json_out != "-":
        print(md)

    return _exit_code(report, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())

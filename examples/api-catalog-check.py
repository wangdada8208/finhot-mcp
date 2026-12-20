#!/usr/bin/env python3
"""Verify FinHot's RFC 9727 api-catalog, APIs.json, OpenAPI 3.1, and llms.txt discovery chain.

Zero dependencies (Python 3.8+ standard library only). This read-only checker
validates:
  1. RFC 9727 /.well-known/api-catalog Linkset (GET/HEAD parity, Content-Type
     profile, Link header, RFC 9264 context anchors and absolute href targets).
  2. /.well-known/apis.json and /apis.json alias parity (exact SHA-256 match,
     required metadata, API entries, and properties links).
  3. /openapi-v1.json (OpenAPI 3.1.x version, info, servers, valid path items
     and HTTP methods, responses presence, unique operationIds, version parity
     with APIs.json).
  4. Bilingual /llms.txt and /en/llms.txt cross-link integrity (shared discovery
     links, localized guide/manual links, CJK leak guard on /en/llms.txt, and
     reverse registration in /.well-known/api-catalog).
  5. Optional bounded --check-links HEAD-then-GET probe of discovered URLs.

It never modifies remote state or prints credentials.
"""

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_BASE = "https://finhot.wangdada8208.xyz"
DEFAULT_TIMEOUT = 20.0
DEFAULT_MAX_LINKS = 30
MAX_ALLOWED_LINKS = 60
MAX_ALLOWED_TIMEOUT = 60.0
UA = "finhot-mcp-api-catalog-check/1.0 (+https://github.com/wangdada8208/finhot-mcp)"

RFC9727_PROFILE = "https://www.rfc-editor.org/info/rfc9727"
HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
CJK_RE = re.compile(r"[\u4e00-\u9fff]")
URL_RE = re.compile(r"https?://[^\s<>()\[\]\"'`]+")
LINK_REL_API_CATALOG_RE = re.compile(r'rel\s*=\s*"?api-catalog"?', re.IGNORECASE)

LANDING_PAGES = [
    ("Agent & MCP Guide", "https://finhot.wangdada8208.xyz/en/agent"),
    ("English Home", "https://finhot.wangdada8208.xyz/en"),
    ("Daily Brief", "https://finhot.wangdada8208.xyz/en/daily"),
    ("Weekly Review", "https://finhot.wangdada8208.xyz/en/weekly"),
    ("Monthly Synthesis", "https://finhot.wangdada8208.xyz/en/monthly"),
    ("Topic Hubs", "https://finhot.wangdada8208.xyz/en/topics"),
]


def validate_url(raw_url, allow_http=False, label="URL"):
    """Validate URL syntax and safety constraints; return normalized string."""
    if not isinstance(raw_url, str) or not raw_url:
        raise ValueError(f"{label} must be a non-empty string")
    if any(ch.isspace() for ch in raw_url):
        raise ValueError(f"{label} must not contain whitespace: {raw_url!r}")
    parsed = urllib.parse.urlsplit(raw_url)
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if parsed.scheme.lower() not in allowed_schemes:
        schemes_msg = "http/https" if allow_http else "https (or pass --allow-http)"
        raise ValueError(f"{label} scheme must be {schemes_msg}: {raw_url!r}")
    if not parsed.hostname:
        raise ValueError(f"{label} must include a hostname: {raw_url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{label} must not contain embedded credentials")
    return raw_url


def normalize_base(raw_base, allow_http=False):
    cleaned = validate_url(raw_base, allow_http=allow_http, label="base URL")
    return cleaned.rstrip("/")


def is_safe_probe_url(raw_url, allow_http=False):
    try:
        validate_url(raw_url, allow_http=allow_http, label="probe URL")
        return True
    except ValueError:
        return False


def strip_trailing_punct(url):
    return url.rstrip(".,;:!?)")


def extract_urls(text):
    seen = set()
    ordered = []
    for match in URL_RE.findall(text):
        cleaned = strip_trailing_punct(match)
        if cleaned not in seen:
            seen.add(cleaned)
            ordered.append(cleaned)
    return ordered


def default_fetch(url, method="GET", timeout=DEFAULT_TIMEOUT, accept=None):
    headers = {"User-Agent": UA}
    if accept:
        headers["Accept"] = accept
    req = urllib.request.Request(url, headers=headers, method=method)
    start = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = b"" if method == "HEAD" else resp.read()
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            elapsed_ms = int((time.monotonic() - start) * 1000)
            return resp.status, hdrs, body, resp.geturl(), elapsed_ms, ""
    except urllib.error.HTTPError as exc:
        body = b"" if method == "HEAD" else exc.read()
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        elapsed_ms = int((time.monotonic() - start) * 1000)
        return exc.code, hdrs, body, exc.geturl(), elapsed_ms, ""
    except Exception as exc:
        elapsed_ms = int((time.monotonic() - start) * 1000)
        return None, {}, b"", url, elapsed_ms, f"{type(exc).__name__}: {exc}"


def parse_json_bytes(body):
    if not body:
        return None, "empty response body"
    try:
        return json.loads(body.decode("utf-8")), ""
    except Exception as exc:
        return None, f"invalid JSON: {exc}"


def record(checks, name, ok, evidence):
    checks.append({"name": name, "ok": bool(ok), "evidence": evidence})


def same_origin(url_a, url_b):
    pa = urllib.parse.urlsplit(url_a)
    pb = urllib.parse.urlsplit(url_b)
    return (pa.scheme.lower(), pa.netloc.lower()) == (pb.scheme.lower(), pb.netloc.lower())


def check_api_catalog(base, fetch_fn, timeout, allow_http, checks, warnings):
    url = f"{base}/.well-known/api-catalog"
    status, hdrs, body, _final, ms, err = fetch_fn(
        url, method="GET", timeout=timeout, accept="application/linkset+json"
    )
    head_status, head_hdrs, _hbody, _hfinal, _hms, head_err = fetch_fn(
        url, method="HEAD", timeout=timeout, accept="application/linkset+json"
    )

    ctype = hdrs.get("content-type", "")
    link_hdr = hdrs.get("link", "")
    head_ctype = head_hdrs.get("content-type", "")
    ctype_ok = "application/linkset+json" in ctype.lower()
    profile_ok = RFC9727_PROFILE in ctype
    link_hdr_ok = bool(LINK_REL_API_CATALOG_RE.search(link_hdr))
    head_ok = head_status == 200 and "application/linkset+json" in head_ctype.lower()

    data, json_err = parse_json_bytes(body) if status == 200 else (None, err or f"HTTP {status}")
    linkset = data.get("linkset") if isinstance(data, dict) else None
    structure_errors = []
    anchors = []
    hrefs = []
    relations_seen = set()
    openapi_hrefs = []
    llms_hrefs = []

    if not isinstance(linkset, list) or not linkset:
        structure_errors.append("missing or empty top-level 'linkset' array")
    else:
        for idx, entry in enumerate(linkset):
            if not isinstance(entry, dict):
                structure_errors.append(f"linkset[{idx}] is not an object")
                continue
            anchor = entry.get("anchor")
            if not is_safe_probe_url(anchor, allow_http=allow_http):
                structure_errors.append(f"linkset[{idx}].anchor invalid: {anchor!r}")
            else:
                anchors.append(anchor)
            for rel, values in entry.items():
                if rel == "anchor":
                    continue
                if not isinstance(values, list) or not values:
                    structure_errors.append(f"linkset[{idx}].{rel} must be a non-empty list")
                    continue
                relations_seen.add(rel)
                for v_idx, item in enumerate(values):
                    if not isinstance(item, dict):
                        structure_errors.append(f"linkset[{idx}].{rel}[{v_idx}] is not an object")
                        continue
                    href = item.get("href")
                    if not is_safe_probe_url(href, allow_http=allow_http):
                        structure_errors.append(f"linkset[{idx}].{rel}[{v_idx}].href invalid: {href!r}")
                    else:
                        hrefs.append(href)
                        if rel == "service-desc":
                            openapi_hrefs.append(href)
                        if href.endswith("/llms.txt"):
                            llms_hrefs.append(href)
                    if "hreflang" in item and not (
                        isinstance(item["hreflang"], list)
                        and all(isinstance(lang, str) and lang for lang in item["hreflang"])
                    ):
                        structure_errors.append(f"linkset[{idx}].{rel}[{v_idx}].hreflang must be list of strings")

    missing_rels = [r for r in ("service-desc", "service-doc") if r not in relations_seen]
    if missing_rels:
        structure_errors.append(f"missing expected RFC 9727 relations: {', '.join(missing_rels)}")

    if not link_hdr_ok:
        warnings.append("RFC 9727 Link header with rel=\"api-catalog\" not present on /.well-known/api-catalog GET response.")
    if not profile_ok and ctype_ok:
        warnings.append(f"Content-Type omits profile=\"{RFC9727_PROFILE}\".")

    unique_hrefs = sorted(set(hrefs))
    ok = (
        status == 200
        and ctype_ok
        and profile_ok
        and head_ok
        and not json_err
        and not structure_errors
    )
    record(
        checks,
        "rfc9727_api_catalog",
        ok,
        {
            "url": url,
            "status": status,
            "headStatus": head_status,
            "headError": head_err,
            "elapsedMs": ms,
            "bytes": len(body),
            "contentType": ctype,
            "profilePresent": profile_ok,
            "linkHeaderRelApiCatalog": link_hdr_ok,
            "contexts": len(anchors),
            "uniqueHrefs": len(unique_hrefs),
            "relations": sorted(relations_seen),
            "errors": ([json_err] if json_err else []) + structure_errors,
        },
    )
    return {
        "anchors": sorted(set(anchors)),
        "hrefs": unique_hrefs,
        "openapiHrefs": sorted(set(openapi_hrefs)),
        "llmsHrefs": sorted(set(llms_hrefs)),
    }


def check_apis_json(base, fetch_fn, timeout, allow_http, checks, warnings):
    wk_url = f"{base}/.well-known/apis.json"
    alias_url = f"{base}/apis.json"
    st_a, hdr_a, body_a, _fa, ms_a, err_a = fetch_fn(wk_url, method="GET", timeout=timeout, accept="application/json")
    st_b, _hdr_b, body_b, _fb, ms_b, err_b = fetch_fn(alias_url, method="GET", timeout=timeout, accept="application/json")
    hst_a, _hhdr_a, _hb, _hf, _hms, herr_a = fetch_fn(wk_url, method="HEAD", timeout=timeout, accept="application/json")

    sha_a = hashlib.sha256(body_a).hexdigest() if body_a else ""
    sha_b = hashlib.sha256(body_b).hexdigest() if body_b else ""
    parity = bool(body_a) and sha_a == sha_b

    data, json_err = parse_json_bytes(body_a) if st_a == 200 else (None, err_a or f"HTTP {st_a}")
    errors = []
    if json_err:
        errors.append(json_err)
    if st_a != 200:
        errors.append(f"/.well-known/apis.json returned HTTP {st_a}")
    if st_b != 200:
        errors.append(f"/apis.json returned HTTP {st_b}")
    if err_b:
        errors.append(err_b)
    if st_a == 200 and st_b == 200 and not parity:
        errors.append("/.well-known/apis.json and /apis.json SHA-256 bodies differ")
    if hst_a != 200:
        errors.append(f"/.well-known/apis.json HEAD returned {hst_a}{' (' + herr_a + ')' if herr_a else ''}")

    spec_version = None
    api_versions = {}
    openapi_urls = []
    property_urls = []
    mcp_urls = []
    discovered_urls = []
    api_count = 0
    prop_count = 0

    if isinstance(data, dict):
        for field in ("name", "description", "url", "specificationVersion"):
            val = data.get(field)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"missing or empty top-level field '{field}'")
        spec_version = data.get("specificationVersion")
        top_url = data.get("url")
        if isinstance(top_url, str) and not is_safe_probe_url(top_url, allow_http=allow_http):
            errors.append(f"invalid top-level url: {top_url!r}")
        apis = data.get("apis")
        if not isinstance(apis, list) or not apis:
            errors.append("missing or empty top-level 'apis' array")
        else:
            api_count = len(apis)
            for idx, api in enumerate(apis):
                if not isinstance(api, dict):
                    errors.append(f"apis[{idx}] is not an object")
                    continue
                for field in ("name", "description"):
                    if not isinstance(api.get(field), str) or not api[field].strip():
                        errors.append(f"apis[{idx}] missing '{field}'")
                if not (api.get("baseURL") or api.get("humanURL")):
                    errors.append(f"apis[{idx}] must define baseURL or humanURL")
                for ufield in ("baseURL", "humanURL"):
                    uval = api.get(ufield)
                    if uval is not None:
                        if not is_safe_probe_url(uval, allow_http=allow_http):
                            errors.append(f"apis[{idx}].{ufield} invalid: {uval!r}")
                        elif ufield == "humanURL":
                            property_urls.append(uval)
                            discovered_urls.append(uval)
                        else:
                            discovered_urls.append(uval)
                aid = api.get("aid") or api.get("name") or f"api-{idx}"
                if isinstance(api.get("version"), str):
                    api_versions[aid] = api["version"]
                props = api.get("properties")
                if not isinstance(props, list) or not props:
                    errors.append(f"apis[{idx}].properties must be a non-empty list")
                    continue
                for p_idx, prop in enumerate(props):
                    prop_count += 1
                    if not isinstance(prop, dict):
                        errors.append(f"apis[{idx}].properties[{p_idx}] is not an object")
                        continue
                    ptype = prop.get("type")
                    purl = prop.get("url")
                    if not isinstance(ptype, str) or not ptype.strip():
                        errors.append(f"apis[{idx}].properties[{p_idx}] missing type")
                    if not is_safe_probe_url(purl, allow_http=allow_http):
                        errors.append(f"apis[{idx}].properties[{p_idx}].url invalid: {purl!r}")
                    else:
                        property_urls.append(purl)
                        discovered_urls.append(purl)
                        if isinstance(ptype, str) and ptype.lower() == "openapi":
                            openapi_urls.append(purl)
                        if isinstance(ptype, str) and ptype.lower() == "mcpserver":
                            mcp_urls.append(purl)
    elif st_a == 200 and not json_err:
        errors.append("APIs.json root must be a JSON object")

    if isinstance(spec_version, str) and not spec_version.startswith("0."):
        warnings.append(f"Unexpected APIs.json specificationVersion: {spec_version}")

    ok = len(errors) == 0
    record(
        checks,
        "apis_json_parity",
        ok,
        {
            "wellKnownUrl": wk_url,
            "aliasUrl": alias_url,
            "wellKnownStatus": st_a,
            "aliasStatus": st_b,
            "headStatus": hst_a,
            "wellKnownElapsedMs": ms_a,
            "aliasElapsedMs": ms_b,
            "bytes": len(body_a),
            "contentType": hdr_a.get("content-type", ""),
            "sha256WellKnown": sha_a,
            "sha256Alias": sha_b,
            "sha256Match": parity,
            "specificationVersion": spec_version,
            "apiCount": api_count,
            "propertyCount": prop_count,
            "apiVersions": api_versions,
            "openapiUrls": sorted(set(openapi_urls)),
            "errors": errors,
        },
    )
    return {
        "apiVersions": api_versions,
        "openapiUrls": sorted(set(openapi_urls)),
        "propertyUrls": sorted(set(property_urls)),
        "mcpUrls": sorted(set(mcp_urls)),
        "urls": sorted(set(discovered_urls)),
    }


def check_openapi(base, fetch_fn, timeout, allow_http, checks, warnings, apis_info, catalog_info):
    url = f"{base}/openapi-v1.json"
    status, hdrs, body, _final, ms, err = fetch_fn(url, method="GET", timeout=timeout, accept="application/json")
    data, json_err = parse_json_bytes(body) if status == 200 else (None, err or f"HTTP {status}")
    errors = []
    if json_err:
        errors.append(json_err)
    if status != 200:
        errors.append(f"/openapi-v1.json returned HTTP {status}")

    oas_version = None
    info_title = None
    info_version = None
    server_urls = []
    path_count = 0
    op_count = 0
    op_ids = []
    method_counts = {}

    if isinstance(data, dict):
        oas_version = data.get("openapi")
        if not isinstance(oas_version, str) or not oas_version.startswith("3.1."):
            errors.append(f"openapi version must be 3.1.x, got {oas_version!r}")
        info = data.get("info")
        if not isinstance(info, dict):
            errors.append("missing or invalid 'info' object")
        else:
            info_title = info.get("title")
            info_version = info.get("version")
            if not isinstance(info_title, str) or not info_title.strip():
                errors.append("info.title must be a non-empty string")
            if not isinstance(info_version, str) or not info_version.strip():
                errors.append("info.version must be a non-empty string")
        servers = data.get("servers")
        if not isinstance(servers, list) or not servers:
            errors.append("missing or empty 'servers' array")
        else:
            for idx, srv in enumerate(servers):
                surl = srv.get("url") if isinstance(srv, dict) else None
                if not is_safe_probe_url(surl, allow_http=allow_http):
                    errors.append(f"servers[{idx}].url invalid: {surl!r}")
                else:
                    server_urls.append(surl)
        paths = data.get("paths")
        if not isinstance(paths, dict) or not paths:
            errors.append("missing or empty 'paths' object")
        else:
            path_count = len(paths)
            seen_ops = set()
            for p_key, p_item in paths.items():
                if not isinstance(p_key, str) or not p_key.startswith("/"):
                    errors.append(f"invalid path key: {p_key!r}")
                    continue
                if not isinstance(p_item, dict):
                    errors.append(f"path item for {p_key} is not an object")
                    continue
                found_method = False
                for m_key, m_obj in p_item.items():
                    ml = m_key.lower()
                    if ml not in HTTP_METHODS:
                        continue
                    found_method = True
                    if not isinstance(m_obj, dict):
                        errors.append(f"{ml.upper()} {p_key} is not an object")
                        continue
                    op_count += 1
                    method_counts[ml.upper()] = method_counts.get(ml.upper(), 0) + 1
                    responses = m_obj.get("responses")
                    if not isinstance(responses, dict) or not responses:
                        errors.append(f"{ml.upper()} {p_key} missing non-empty 'responses'")
                    op_id = m_obj.get("operationId")
                    if isinstance(op_id, str) and op_id:
                        if op_id in seen_ops:
                            errors.append(f"duplicate operationId: {op_id!r}")
                        seen_ops.add(op_id)
                        op_ids.append(op_id)
                if not found_method:
                    errors.append(f"path {p_key} defines no HTTP operations")
    elif status == 200 and not json_err:
        errors.append("OpenAPI root must be a JSON object")

    # Cross-document reference checks
    expected_openapi = url
    if catalog_info.get("openapiHrefs") and expected_openapi not in catalog_info["openapiHrefs"]:
        warnings.append(f"api-catalog service-desc does not list {expected_openapi}.")
    if apis_info.get("openapiUrls") and expected_openapi not in apis_info["openapiUrls"]:
        warnings.append(f"apis.json OpenAPI property does not list {expected_openapi}.")
    rest_versions = [
        ver for key, ver in apis_info.get("apiVersions", {}).items() if "rest" in key.lower()
    ]
    if info_version and rest_versions and info_version not in rest_versions:
        warnings.append(
            f"OpenAPI info.version ({info_version}) differs from APIs.json REST version ({', '.join(rest_versions)})."
        )

    ok = len(errors) == 0
    record(
        checks,
        "openapi_3_1",
        ok,
        {
            "url": url,
            "status": status,
            "elapsedMs": ms,
            "bytes": len(body),
            "contentType": hdrs.get("content-type", ""),
            "openapi": oas_version,
            "title": info_title,
            "version": info_version,
            "servers": server_urls,
            "pathCount": path_count,
            "operationCount": op_count,
            "uniqueOperationIds": len(set(op_ids)),
            "methods": method_counts,
            "errors": errors,
        },
    )


def check_llms_txt(base, fetch_fn, timeout, checks, warnings, catalog_info):
    specs = [
        (
            "llms_txt_zh",
            "/llms.txt",
            [
                f"{base}/.well-known/api-catalog",
                f"{base}/.well-known/apis.json",
                f"{base}/apis.json",
                f"{base}/openapi-v1.json",
                f"{base}/api/mcp",
                f"{base}/llms-full.txt",
                f"{base}/agent",
            ],
            False,
        ),
        (
            "llms_txt_en",
            "/en/llms.txt",
            [
                f"{base}/.well-known/api-catalog",
                f"{base}/.well-known/apis.json",
                f"{base}/apis.json",
                f"{base}/openapi-v1.json",
                f"{base}/api/mcp",
                f"{base}/en/llms-full.txt",
                f"{base}/en/agent",
            ],
            True,
        ),
    ]
    discovered = []
    catalog_llms = set(catalog_info.get("llmsHrefs", []))

    for name, path, required_refs, forbid_cjk in specs:
        url = f"{base}{path}"
        status, hdrs, body, _final, ms, err = fetch_fn(url, method="GET", timeout=timeout, accept="text/plain")
        ctype = hdrs.get("content-type", "")
        errors = []
        if status != 200:
            errors.append(f"{path} returned HTTP {status}{' (' + err + ')' if err else ''}")
        if status == 200 and not body:
            errors.append(f"{path} returned empty body")
        if status == 200 and ctype and "text/" not in ctype.lower():
            errors.append(f"{path} unexpected Content-Type: {ctype}")

        text = body.decode("utf-8", "replace") if body else ""
        missing_refs = [ref for ref in required_refs if ref not in text] if status == 200 else required_refs
        if status == 200 and missing_refs:
            errors.append(f"missing cross-links: {', '.join(missing_refs)}")

        cjk_count = len(CJK_RE.findall(text)) if text else 0
        if forbid_cjk and status == 200 and cjk_count > 0:
            errors.append(f"found {cjk_count} CJK characters in English llms.txt")

        in_catalog = url in catalog_llms
        if catalog_llms and not in_catalog:
            warnings.append(f"{url} is not linked from /.well-known/api-catalog.")

        urls = extract_urls(text) if text else []
        discovered.extend(urls)

        record(
            checks,
            name,
            len(errors) == 0,
            {
                "url": url,
                "status": status,
                "elapsedMs": ms,
                "bytes": len(body),
                "contentType": ctype,
                "cjkChars": cjk_count,
                "urlCount": len(urls),
                "referencedInApiCatalog": in_catalog,
                "missingRefs": missing_refs if status == 200 else [],
                "errors": errors,
            },
        )
    return sorted(set(discovered))


def check_links(base, candidates, fetch_fn, timeout, allow_http, allow_external, max_links, checks, warnings, mcp_urls=None):
    mcp_set = set(mcp_urls or ())
    filtered = []
    skipped_external = 0
    skipped_unsafe = 0
    skipped_templates = 0
    for url in sorted(set(candidates)):
        if "{" in url or "}" in url:
            skipped_templates += 1
            continue
        if not is_safe_probe_url(url, allow_http=allow_http):
            skipped_unsafe += 1
            continue
        if not allow_external and not same_origin(base, url):
            skipped_external += 1
            continue
        filtered.append(url)

    truncated = max(0, len(filtered) - max_links)
    if truncated:
        warnings.append(f"--check-links capped at {max_links} URLs ({truncated} additional URLs skipped).")
    targets = filtered[:max_links]

    results = []
    failures = []
    for url in targets:
        status, hdrs, _body, final_url, ms, err = fetch_fn(url, method="HEAD", timeout=timeout, accept=None)
        method_used = "HEAD"
        if status in (403, 405, 501) or (status is None and err):
            status, hdrs, _body, final_url, ms2, err = fetch_fn(url, method="GET", timeout=timeout, accept=None)
            ms += ms2
            method_used = "GET"
        allow_hdr = hdrs.get("allow", "")
        note = ""
        if status == 405 and url in mcp_set and "post" in allow_hdr.lower():
            ok = True
            note = f"POST-only MCP endpoint (HTTP 405, Allow: {allow_hdr})"
        else:
            ok = status is not None and 200 <= status < 400
        entry = {
            "url": url,
            "method": method_used,
            "status": status,
            "finalUrl": final_url,
            "contentType": hdrs.get("content-type", ""),
            "elapsedMs": ms,
            "ok": ok,
            "error": err,
        }
        if note:
            entry["note"] = note
        results.append(entry)
        if not ok:
            failures.append(f"{url} -> {status or err}")

    record(
        checks,
        "discovered_links_probe",
        len(failures) == 0,
        {
            "probed": len(targets),
            "passed": len(targets) - len(failures),
            "failed": len(failures),
            "skippedExternal": skipped_external,
            "skippedUnsafe": skipped_unsafe,
            "skippedTemplates": skipped_templates,
            "cappedRemainder": truncated,
            "failures": failures,
            "links": results,
        },
    )


def run_checks(
    base=DEFAULT_BASE,
    timeout=DEFAULT_TIMEOUT,
    allow_http=False,
    do_check_links=False,
    include_llms_links=False,
    allow_external=False,
    max_links=DEFAULT_MAX_LINKS,
    fetch_fn=default_fetch,
):
    checks = []
    warnings = []
    catalog_info = check_api_catalog(base, fetch_fn, timeout, allow_http, checks, warnings)
    apis_info = check_apis_json(base, fetch_fn, timeout, allow_http, checks, warnings)
    check_openapi(base, fetch_fn, timeout, allow_http, checks, warnings, apis_info, catalog_info)
    llms_urls = check_llms_txt(base, fetch_fn, timeout, checks, warnings, catalog_info)

    if do_check_links:
        candidates = []
        candidates.extend(catalog_info.get("hrefs", []))
        candidates.extend(apis_info.get("propertyUrls", []))
        if include_llms_links:
            candidates.extend(llms_urls)
        check_links(
            base,
            candidates,
            fetch_fn,
            timeout,
            allow_http,
            allow_external,
            max_links,
            checks,
            warnings,
            mcp_urls=apis_info.get("mcpUrls", []),
        )

    passed = sum(1 for c in checks if c["ok"])
    return {
        "checkedAtUtc": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        "base": base,
        "ok": passed == len(checks),
        "passed": passed,
        "total": len(checks),
        "warnings": warnings,
        "checks": checks,
        "landingPages": [{"label": label, "url": url} for label, url in LANDING_PAGES],
    }


def render_markdown(report):
    lines = [
        "# FinHot API Catalog & Discovery Verification",
        "",
        f"- **Base**: `{report['base']}`",
        f"- **Checked (UTC)**: `{report['checkedAtUtc']}`",
        f"- **Result**: **{'PASS' if report['ok'] else 'FAIL'}** ({report['passed']}/{report['total']} checks passed)",
        "",
        "| Check | Status | Key Evidence |",
        "| --- | --- | --- |",
    ]
    for check in report["checks"]:
        name = check["name"]
        status = "PASS" if check["ok"] else "FAIL"
        ev = check["evidence"]
        if name == "rfc9727_api_catalog":
            summary = f"HTTP {ev['status']} / HEAD {ev['headStatus']}, {ev['contexts']} contexts, {ev['uniqueHrefs']} unique hrefs, profile={'yes' if ev['profilePresent'] else 'no'}"
        elif name == "apis_json_parity":
            summary = f"HTTP {ev['wellKnownStatus']}/{ev['aliasStatus']}, sha256Match={ev['sha256Match']}, spec={ev['specificationVersion']}, apis={ev['apiCount']}"
        elif name == "openapi_3_1":
            summary = f"HTTP {ev['status']}, OpenAPI {ev['openapi']}, v{ev['version']}, {ev['pathCount']} paths / {ev['operationCount']} ops ({ev['uniqueOperationIds']} unique operationIds)"
        elif name in ("llms_txt_zh", "llms_txt_en"):
            summary = f"HTTP {ev['status']}, {ev['bytes']} bytes, {ev['urlCount']} URLs, CJK={ev['cjkChars']}, inCatalog={ev['referencedInApiCatalog']}"
        elif name == "discovered_links_probe":
            summary = f"{ev['passed']}/{ev['probed']} reachable (skippedExternal={ev['skippedExternal']}, skippedTemplates={ev.get('skippedTemplates', 0)}, capped={ev['cappedRemainder']})"
        else:
            summary = json.dumps(ev, ensure_ascii=False)
        if ev.get("errors"):
            summary += f" | errors: {'; '.join(str(e) for e in ev['errors'])}"
        if ev.get("failures"):
            summary += f" | failures: {'; '.join(str(f) for f in ev['failures'])}"
        lines.append(f"| `{name}` | {status} | {summary} |")

    if report["warnings"]:
        lines.extend(["", "## Warnings", ""])
        for warning in report["warnings"]:
            lines.append(f"- {warning}")

    lines.extend(["", "## Human-Readable FinHot Pages", ""])
    for item in report["landingPages"]:
        lines.append(f"- [{item['label']}]({item['url']})")
    lines.append("")
    return "\n".join(lines)


def write_atomic(path, content):
    directory = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".api-catalog-check.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Verify FinHot RFC 9727 api-catalog, APIs.json parity, OpenAPI 3.1, and bilingual llms.txt cross-links."
    )
    parser.add_argument("--base", default=DEFAULT_BASE, help=f"Base URL (default: {DEFAULT_BASE})")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Request timeout in seconds (0 < t <= {int(MAX_ALLOWED_TIMEOUT)})")
    parser.add_argument("--allow-http", action="store_true", help="Allow http:// URLs (for local mock testing only)")
    parser.add_argument("--check-links", action="store_true", help="Probe concrete api-catalog and APIs.json links with HEAD (GET fallback) read-only")
    parser.add_argument("--include-llms-links", action="store_true", help="Also include non-templated URLs extracted from llms.txt when --check-links is set")
    parser.add_argument("--allow-external", action="store_true", help="Include off-origin URLs when --check-links is enabled")
    parser.add_argument("--max-links", type=int, default=DEFAULT_MAX_LINKS, help=f"Max URLs probed by --check-links (1..{MAX_ALLOWED_LINKS})")
    parser.add_argument("--json", action="store_true", help="Output structured JSON instead of Markdown")
    parser.add_argument("--out", help="Atomically write output to PATH in addition to stdout")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        base = normalize_base(args.base, allow_http=args.allow_http)
        if not (0 < args.timeout <= MAX_ALLOWED_TIMEOUT):
            raise ValueError(f"--timeout must be > 0 and <= {MAX_ALLOWED_TIMEOUT}")
        if not (1 <= args.max_links <= MAX_ALLOWED_LINKS):
            raise ValueError(f"--max-links must be between 1 and {MAX_ALLOWED_LINKS}")
    except ValueError as exc:
        print(f"argument error: {exc}", file=sys.stderr)
        return 2

    report = run_checks(
        base=base,
        timeout=args.timeout,
        allow_http=args.allow_http,
        do_check_links=args.check_links,
        include_llms_links=args.include_llms_links,
        allow_external=args.allow_external,
        max_links=args.max_links,
    )
    output = json.dumps(report, ensure_ascii=False, indent=2) + "\n" if args.json else render_markdown(report)
    if args.out:
        write_atomic(args.out, output)
    sys.stdout.write(output)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

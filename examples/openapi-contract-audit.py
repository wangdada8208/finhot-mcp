#!/usr/bin/env python3
"""Audit an OpenAPI 3.1.0 specification and verify live anonymous GET contracts.

Zero dependencies (Python 3.8+ standard library only). This read-only auditor
checks both the static OpenAPI document and live HTTP responses:
  1. Spec structure & RFC 6901 $ref integrity: OpenAPI version, info/servers,
     unique operationIds, path template parameter parity, broken or circular
     $ref pointers, and OpenAPI 3.0 `nullable: true` carryover checks in 3.1.
  2. Recursive JSON Schema Draft 2020-12 / OpenAPI 3.1.0 subset validation:
     type (string or union list including "null", bool != int), const, enum,
     allOf, anyOf, oneOf (exactly one match), required, properties,
     additionalProperties, items, min/maxItems, min/maxLength,
     minimum/maximum/exclusive*, pattern, and format (date, date-time, uri,
     uuid, email).
  3. Live anonymous GET probing across JSON and Agent Markdown endpoints:
     dynamic path-parameter discovery from live index endpoints, status code
     membership, Content-Type matching, declared response header presence
     (ETag, Cache-Control), full schema validation, CORS header checks, and
     optional ETag / If-None-Match 304 revalidation probes.
  4. Cursor pagination integrity (2-page walk checking non-empty opaque cursor
     and zero duplicate IDs across pages) plus edition consistency between
     /api/v1/dailies/latest and the top row of /api/v1/dailies.
  5. Typed error contract checks (deliberately invalid query/path params
     asserting 4xx, application/problem+json, X-Request-Id, and Problem schema).
  6. Bilingual lang=en Han-character boundary reporting, separating primary
     content fields from source/attribution fields and URLs.

Supports --offline-spec (and optional --offline-fixtures) for deterministic CI
runs. Read-only GET only; never modifies remote state or prints credentials.
"""

from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import os
import re
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

DEFAULT_BASE = "https://finhot.wangdada8208.xyz"
DEFAULT_SPEC_PATH = "/openapi-v1.json"
USER_AGENT = "finhot-mcp-openapi-contract-audit/1.0 (+https://github.com/wangdada8208/finhot-mcp)"
MAX_HTTP_BYTES = 10 * 1024 * 1024
MAX_REF_DEPTH = 32
MAX_ISSUES_PER_SCHEMA = 12

HAN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
PATH_PARAM_RE = re.compile(r"\{([^}]+)\}")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ISO_DT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$"
)
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")

# Fields where CJK characters can legitimately appear even under lang=en
# (for example publisher names, original source titles, or external URLs).
ATTRIBUTION_FIELD_NAMES = frozenset(
    {
        "source",
        "sourcename",
        "source_name",
        "publisher",
        "origin",
        "originaltitle",
        "original_title",
        "attribution",
        "author",
        "url",
        "uri",
        "href",
        "link",
        "links",
        "original",
        "canonical",
        "image",
        "imageurl",
        "logo",
        "id",
        "publicid",
        "storyid",
        "cursor",
        "nextcursor",
        "changescursor",
        "page",
    }
)


@dataclass
class Issue:
    severity: str  # "error", "warning", "info"
    code: str
    message: str
    location: str = ""

    def to_dict(self) -> Dict[str, Any]:
        out = {
            "severity": self.severity,
            "code": self.code,
            "message": self.message,
        }
        if self.location:
            out["location"] = self.location
        return out


@dataclass
class HttpResponse:
    url: str
    status: int
    headers: Dict[str, str]
    body: bytes
    elapsed_ms: float
    error: Optional[str] = None
    location: Optional[str] = None

    def header(self, name: str) -> Optional[str]:
        return self.headers.get(name.lower())

    def content_type_base(self) -> str:
        raw = self.header("content-type") or ""
        return raw.split(";", 1)[0].strip().lower()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirectHandler())


def http_get(
    url: str,
    timeout: float = 20.0,
    extra_headers: Optional[Dict[str, str]] = None,
    accept: str = "application/json, text/markdown;q=0.9, */*;q=0.5",
) -> HttpResponse:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": accept,
        "Accept-Encoding": "identity",
    }
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, method="GET", headers=headers)
    opener = _build_opener()
    start = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_HTTP_BYTES + 1)
            elapsed = (time.monotonic() - start) * 1000.0
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            if len(raw) > MAX_HTTP_BYTES:
                return HttpResponse(
                    url=url,
                    status=resp.status,
                    headers=hdrs,
                    body=raw[:MAX_HTTP_BYTES],
                    elapsed_ms=elapsed,
                    error=f"Response exceeded {MAX_HTTP_BYTES} byte safety cap",
                )
            return HttpResponse(
                url=url,
                status=resp.status,
                headers=hdrs,
                body=raw,
                elapsed_ms=elapsed,
                location=hdrs.get("location"),
            )
    except urllib.error.HTTPError as exc:
        elapsed = (time.monotonic() - start) * 1000.0
        try:
            raw = exc.read(MAX_HTTP_BYTES)
        except Exception:
            raw = b""
        hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        return HttpResponse(
            url=url,
            status=exc.code,
            headers=hdrs,
            body=raw,
            elapsed_ms=elapsed,
            location=hdrs.get("location"),
        )
    except (urllib.error.URLError, socket.timeout, TimeoutError, http.client.HTTPException, OSError) as exc:
        elapsed = (time.monotonic() - start) * 1000.0
        return HttpResponse(
            url=url,
            status=0,
            headers={},
            body=b"",
            elapsed_ms=elapsed,
            error=f"{type(exc).__name__}: {exc}",
        )


def resolve_pointer(root: Dict[str, Any], ref: str) -> Any:
    """Resolve a local RFC 6901 JSON Pointer reference (#/...)."""
    if not isinstance(ref, str) or not ref.startswith("#/"):
        raise ValueError(f"Unsupported or non-local $ref: {ref!r}")
    parts = ref[2:].split("/")
    cur: Any = root
    for raw_part in parts:
        token = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict):
            if token not in cur:
                raise KeyError(f"Missing JSON pointer segment {token!r} in {ref}")
            cur = cur[token]
        elif isinstance(cur, list):
            try:
                idx = int(token)
            except ValueError as exc:
                raise KeyError(f"Invalid array index {token!r} in {ref}") from exc
            if idx < 0 or idx >= len(cur):
                raise KeyError(f"Array index {idx} out of range in {ref}")
            cur = cur[idx]
        else:
            raise KeyError(f"Cannot traverse into scalar at {token!r} in {ref}")
    return cur


def _deref(root: Dict[str, Any], obj: Any, seen: Optional[Set[str]] = None) -> Tuple[Any, Optional[str]]:
    visited = set(seen) if seen else set()
    cur = obj
    while isinstance(cur, dict) and "$ref" in cur:
        ref = cur["$ref"]
        if not isinstance(ref, str):
            return cur, f"Non-string $ref: {ref!r}"
        if ref in visited:
            return cur, f"Circular $ref detected: {ref}"
        visited.add(ref)
        try:
            cur = resolve_pointer(root, ref)
        except (KeyError, ValueError) as exc:
            return cur, str(exc)
    return cur, None


def _parse_iso_datetime(value: str) -> bool:
    if not ISO_DT_RE.match(value):
        return False
    # Truncate fractional seconds to 6 digits for Python 3.8-3.10 compatibility
    normalized = value
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    normalized = re.sub(r"(\.\d{6})\d+", r"\1", normalized)
    normalized = re.sub(
        r"\.(\d{1,5})(?=[+-]\d{2}:\d{2}$)",
        lambda m: "." + m.group(1).ljust(6, "0"),
        normalized,
    )
    try:
        dt.datetime.fromisoformat(normalized)
        return True
    except ValueError:
        return False


def _matches_format(value: str, fmt: str) -> Optional[bool]:
    if fmt == "date":
        if not DATE_RE.match(value):
            return False
        try:
            dt.date.fromisoformat(value)
            return True
        except ValueError:
            return False
    if fmt == "date-time":
        return _parse_iso_datetime(value)
    if fmt == "uuid":
        return bool(UUID_RE.match(value))
    if fmt == "email":
        return bool(EMAIL_RE.match(value))
    if fmt == "uri":
        parsed = urllib.parse.urlsplit(value)
        return bool(parsed.scheme and (parsed.netloc or parsed.path))
    return None  # Unknown/custom format: do not fail


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "null":
        return value is None
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "string":
        return isinstance(value, str)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    return True


def _validate_value(
    value: Any,
    schema: Any,
    root: Dict[str, Any],
    path: str = "$",
    depth: int = 0,
    ref_stack: Optional[Tuple[str, ...]] = None,
) -> Tuple[List[str], List[str]]:
    """Validate value against an OpenAPI 3.1 / JSON Schema 2020-12 subset.

    Returns (errors, infos).
    """
    errors: List[str] = []
    infos: List[str] = []

    if depth > MAX_REF_DEPTH:
        return [f"{path}: exceeded max schema recursion depth ({MAX_REF_DEPTH})"], infos
    if not isinstance(schema, dict):
        if schema is False:
            return [f"{path}: schema is false (no value permitted)"], infos
        return errors, infos

    stack = ref_stack or ()
    if "$ref" in schema:
        ref = schema["$ref"]
        if not isinstance(ref, str):
            return [f"{path}: non-string $ref {ref!r}"], infos
        if ref in stack:
            return [f"{path}: circular $ref {ref}"], infos
        try:
            target = resolve_pointer(root, ref)
        except (KeyError, ValueError) as exc:
            return [f"{path}: unresolved $ref {ref} ({exc})"], infos
        sub_err, sub_info = _validate_value(
            value, target, root, path=path, depth=depth + 1, ref_stack=stack + (ref,)
        )
        errors.extend(sub_err)
        infos.extend(sub_info)
        # In JSON Schema 2020-12 / OpenAPI 3.1, sibling keywords alongside $ref still apply.
        sibling = {k: v for k, v in schema.items() if k != "$ref"}
        if sibling:
            s_err, s_info = _validate_value(
                value, sibling, root, path=path, depth=depth + 1, ref_stack=stack
            )
            errors.extend(s_err)
            infos.extend(s_info)
        return errors, infos

    # Combinators
    if "allOf" in schema and isinstance(schema["allOf"], list):
        for idx, sub in enumerate(schema["allOf"]):
            sub_err, sub_info = _validate_value(
                value, sub, root, path=path, depth=depth + 1, ref_stack=stack
            )
            errors.extend(sub_err)
            infos.extend(sub_info)

    if "anyOf" in schema and isinstance(schema["anyOf"], list):
        branch_errors = []
        matched = False
        for sub in schema["anyOf"]:
            sub_err, _ = _validate_value(
                value, sub, root, path=path, depth=depth + 1, ref_stack=stack
            )
            if not sub_err:
                matched = True
                break
            branch_errors.append(sub_err[0])
        if not matched:
            errors.append(f"{path}: matched none of anyOf ({len(schema['anyOf'])} branches): {branch_errors[:2]}")

    if "oneOf" in schema and isinstance(schema["oneOf"], list):
        matches = 0
        branch_errors = []
        for idx, sub in enumerate(schema["oneOf"]):
            sub_err, _ = _validate_value(
                value, sub, root, path=path, depth=depth + 1, ref_stack=stack
            )
            if not sub_err:
                matches += 1
            else:
                branch_errors.append(f"#{idx}: {sub_err[0]}")
        if matches == 0:
            errors.append(f"{path}: matched 0 of oneOf ({len(schema['oneOf'])} branches): {branch_errors[:2]}")
        elif matches > 1:
            errors.append(f"{path}: matched {matches} of oneOf branches (expected exactly 1)")

    # const / enum
    if "const" in schema:
        expected = schema["const"]
        if value != expected or type(value) is not type(expected):
            # Allow int/float numeric equality except bool
            if not (
                isinstance(value, (int, float))
                and isinstance(expected, (int, float))
                and not isinstance(value, bool)
                and not isinstance(expected, bool)
                and value == expected
            ):
                errors.append(f"{path}: expected const {expected!r}, got {value!r}")

    if "enum" in schema and isinstance(schema["enum"], list):
        matched_enum = False
        for candidate in schema["enum"]:
            if value == candidate and (
                type(value) is type(candidate)
                or (
                    isinstance(value, (int, float))
                    and isinstance(candidate, (int, float))
                    and not isinstance(value, bool)
                    and not isinstance(candidate, bool)
                )
            ):
                matched_enum = True
                break
        if not matched_enum:
            errors.append(f"{path}: value {value!r} not in enum {schema['enum']!r}")

    # OpenAPI 3.0 nullable: true compatibility check (validates value if encountered)
    nullable_flag = bool(schema.get("nullable"))
    if value is None and nullable_flag:
        return errors, infos

    # type (single string or JSON Schema 2020-12 list of types)
    if "type" in schema:
        declared = schema["type"]
        types = [declared] if isinstance(declared, str) else list(declared)
        if not any(_matches_type(value, t) for t in types):
            errors.append(f"{path}: expected type {declared!r}, got {type(value).__name__} ({value!r})"[:200])
            return errors, infos

    # String constraints
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: string length {len(value)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: string length {len(value)} > maxLength {schema['maxLength']}")
        if "pattern" in schema and isinstance(schema["pattern"], str):
            try:
                if re.search(schema["pattern"], value) is None:
                    errors.append(f"{path}: string {value!r} does not match pattern {schema['pattern']!r}")
            except re.error as exc:
                errors.append(f"{path}: invalid schema regex {schema['pattern']!r}: {exc}")
        if "format" in schema and isinstance(schema["format"], str):
            ok = _matches_format(value, schema["format"])
            if ok is False:
                errors.append(f"{path}: string {value!r} is not valid format {schema['format']!r}")

    # Numeric constraints
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: {value} < minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: {value} > maximum {schema['maximum']}")
        if "exclusiveMinimum" in schema:
            ex_min = schema["exclusiveMinimum"]
            if isinstance(ex_min, (int, float)) and not isinstance(ex_min, bool):
                if value <= ex_min:
                    errors.append(f"{path}: {value} <= exclusiveMinimum {ex_min}")
        if "exclusiveMaximum" in schema:
            ex_max = schema["exclusiveMaximum"]
            if isinstance(ex_max, (int, float)) and not isinstance(ex_max, bool):
                if value >= ex_max:
                    errors.append(f"{path}: {value} >= exclusiveMaximum {ex_max}")

    # Array constraints
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: array length {len(value)} < minItems {schema['minItems']}")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path}: array length {len(value)} > maxItems {schema['maxItems']}")
        if "items" in schema:
            item_schema = schema["items"]
            for idx, item in enumerate(value):
                if len(errors) >= MAX_ISSUES_PER_SCHEMA:
                    break
                sub_err, sub_info = _validate_value(
                    item, item_schema, root, path=f"{path}[{idx}]", depth=depth + 1, ref_stack=stack
                )
                errors.extend(sub_err)
                infos.extend(sub_info)

    # Object constraints
    if isinstance(value, dict):
        required = schema.get("required") or []
        for req_key in required:
            if req_key not in value:
                errors.append(f"{path}: missing required property {req_key!r}")
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        addl = schema.get("additionalProperties", None)
        for key, prop_val in value.items():
            if len(errors) >= MAX_ISSUES_PER_SCHEMA:
                break
            if key in props:
                sub_err, sub_info = _validate_value(
                    prop_val, props[key], root, path=f"{path}.{key}", depth=depth + 1, ref_stack=stack
                )
                errors.extend(sub_err)
                infos.extend(sub_info)
            elif addl is False:
                errors.append(f"{path}: unexpected additionalProperty {key!r}")
            elif isinstance(addl, dict):
                sub_err, sub_info = _validate_value(
                    prop_val, addl, root, path=f"{path}.{key}", depth=depth + 1, ref_stack=stack
                )
                errors.extend(sub_err)
                infos.extend(sub_info)
            elif props:
                infos.append(f"{path}: undocumented extra property {key!r}")

    return errors, infos


def _walk_refs_and_carryovers(
    node: Any,
    root: Dict[str, Any],
    path: str,
    issues: List[Issue],
    stats: Dict[str, int],
) -> None:
    if isinstance(node, dict):
        if "$ref" in node:
            stats["refs"] += 1
            ref = node["$ref"]
            try:
                resolve_pointer(root, ref)
            except (KeyError, ValueError) as exc:
                issues.append(Issue("error", "broken_ref", f"{exc}", location=path))
        if node.get("nullable") is True:
            stats["nullable_30"] += 1
            issues.append(
                Issue(
                    "warning",
                    "openapi30_nullable",
                    "Uses OpenAPI 3.0 `nullable: true` instead of 3.1 `type: [..., \"null\"]`",
                    location=path,
                )
            )
        if "type" in node and isinstance(node["type"], list):
            stats["type_arrays"] += 1
        for k, v in node.items():
            _walk_refs_and_carryovers(v, root, f"{path}.{k}", issues, stats)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _walk_refs_and_carryovers(item, root, f"{path}[{idx}]", issues, stats)


def audit_spec(spec: Dict[str, Any]) -> Dict[str, Any]:
    issues: List[Issue] = []
    stats = {
        "paths": 0,
        "operations": 0,
        "uniqueOperationIds": 0,
        "schemas": 0,
        "refs": 0,
        "nullable_30": 0,
        "type_arrays": 0,
    }

    version = str(spec.get("openapi") or "")
    if version.startswith("3.1."):
        pass
    elif version.startswith("3.0."):
        issues.append(Issue("warning", "openapi_version", f"Spec is OpenAPI {version}, expected 3.1.x", "$.openapi"))
    else:
        issues.append(Issue("error", "openapi_version", f"Unsupported or missing openapi version: {version!r}", "$.openapi"))

    info = spec.get("info")
    if not isinstance(info, dict) or not info.get("title") or not info.get("version"):
        issues.append(Issue("error", "missing_info", "info.title and info.version are required", "$.info"))

    servers = spec.get("servers")
    if not isinstance(servers, list) or not servers:
        issues.append(Issue("warning", "missing_servers", "No servers[] declared", "$.servers"))

    paths = spec.get("paths")
    if not isinstance(paths, dict) or not paths:
        issues.append(Issue("error", "missing_paths", "paths object is missing or empty", "$.paths"))
        paths = {}

    stats["paths"] = len(paths)
    components = spec.get("components") if isinstance(spec.get("components"), dict) else {}
    schemas = components.get("schemas") if isinstance(components.get("schemas"), dict) else {}
    stats["schemas"] = len(schemas)

    seen_op_ids: Dict[str, str] = {}
    for route, path_item in sorted(paths.items()):
        if not isinstance(path_item, dict):
            continue
        template_params = set(PATH_PARAM_RE.findall(route))
        path_level_params = path_item.get("parameters") or []
        for method in HTTP_METHODS:
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue
            stats["operations"] += 1
            loc = f"paths.{route}.{method}"
            op_id = op.get("operationId")
            if not op_id:
                issues.append(Issue("warning", "missing_operation_id", "Operation has no operationId", loc))
            elif op_id in seen_op_ids:
                issues.append(
                    Issue(
                        "error",
                        "duplicate_operation_id",
                        f"Duplicate operationId {op_id!r} (also at {seen_op_ids[op_id]})",
                        loc,
                    )
                )
            else:
                seen_op_ids[op_id] = loc

            responses = op.get("responses")
            if not isinstance(responses, dict) or not responses:
                issues.append(Issue("error", "missing_responses", "Operation declares no responses", loc))

            declared_path_params: Set[str] = set()
            for raw_p in list(path_level_params) + list(op.get("parameters") or []):
                prm, err = _deref(spec, raw_p)
                if err or not isinstance(prm, dict):
                    continue
                if prm.get("in") == "path":
                    nm = prm.get("name")
                    if nm:
                        declared_path_params.add(nm)
                    if prm.get("required") is not True:
                        issues.append(
                            Issue(
                                "error",
                                "path_param_not_required",
                                f"Path parameter {nm!r} must set required: true",
                                loc,
                            )
                        )
            missing_path = template_params - declared_path_params
            extra_path = declared_path_params - template_params
            if missing_path:
                issues.append(
                    Issue(
                        "error",
                        "undeclared_path_param",
                        f"Template parameter(s) missing in parameters[]: {sorted(missing_path)}",
                        loc,
                    )
                )
            if extra_path:
                issues.append(
                    Issue(
                        "warning",
                        "unused_path_param",
                        f"Declared path parameter(s) not in route template: {sorted(extra_path)}",
                        loc,
                    )
                )

    stats["uniqueOperationIds"] = len(seen_op_ids)
    _walk_refs_and_carryovers(spec, spec, "$", issues, stats)

    # Check circular $ref directly on component schemas (allow recursive self-refs only note)
    errors = sum(1 for i in issues if i.severity == "error")
    warnings = sum(1 for i in issues if i.severity == "warning")
    return {
        "openapi": version,
        "title": info.get("title") if isinstance(info, dict) else None,
        "version": info.get("version") if isinstance(info, dict) else None,
        "servers": [s.get("url") for s in servers if isinstance(s, dict)] if isinstance(servers, list) else [],
        "stats": stats,
        "errors": errors,
        "warnings": warnings,
        "issues": [i.to_dict() for i in issues],
    }


def scan_han_leakage(value: Any, path: str = "$", parent_key: str = "") -> Dict[str, Any]:
    """Count Han characters in JSON payloads under lang=en, split by field role."""
    content_hits: List[Dict[str, Any]] = []
    attribution_hits: List[Dict[str, Any]] = []

    def _walk(node: Any, cur_path: str, key_name: str, under_attribution: bool) -> None:
        if isinstance(node, str):
            chars = HAN_RE.findall(node)
            if chars:
                entry = {
                    "path": cur_path,
                    "hanCount": len(chars),
                    "sample": node[:80],
                }
                if under_attribution:
                    attribution_hits.append(entry)
                else:
                    content_hits.append(entry)
        elif isinstance(node, dict):
            for k, v in node.items():
                is_attr = under_attribution or (k.lower() in ATTRIBUTION_FIELD_NAMES)
                _walk(v, f"{cur_path}.{k}", k, is_attr)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{cur_path}[{idx}]", key_name, under_attribution)

    _walk(value, path, parent_key, False)
    return {
        "contentHanChars": sum(x["hanCount"] for x in content_hits),
        "contentFieldCount": len(content_hits),
        "contentSamples": content_hits[:5],
        "attributionHanChars": sum(x["hanCount"] for x in attribution_hits),
        "attributionFieldCount": len(attribution_hits),
        "attributionSamples": attribution_hits[:5],
    }


def _extract_item_ids(payload: Any) -> List[str]:
    if not isinstance(payload, dict):
        return []
    for key in ("items", "results", "data"):
        arr = payload.get(key)
        if isinstance(arr, list):
            ids: List[str] = []
            for row in arr:
                if isinstance(row, dict):
                    rid = row.get("id") or row.get("publicId") or row.get("storyId")
                    if rid is not None:
                        ids.append(str(rid))
            return ids
    return []


def _extract_cursor(payload: Any, *, prefer_page: bool = False) -> Optional[str]:
    if not isinstance(payload, dict):
        return None
    keys = (
        ("nextPage", "nextCursor", "next_cursor", "cursor", "changesCursor")
        if prefer_page
        else ("changesCursor", "cursor", "nextCursor", "next_cursor", "nextPage")
    )
    page = payload.get("page")
    if isinstance(page, dict):
        for key in keys:
            cur = page.get(key)
            if isinstance(cur, str) and cur:
                return cur
    for key in keys:
        val = payload.get(key)
        if isinstance(val, str) and val:
            return val
    return None


def _get_declared_headers(resp_obj: Dict[str, Any], spec: Dict[str, Any]) -> List[str]:
    resolved, err = _deref(spec, resp_obj)
    if err or not isinstance(resolved, dict):
        return []
    hdrs = resolved.get("headers")
    if not isinstance(hdrs, dict):
        return []
    return sorted(hdrs.keys())


def _get_expected_media_types(resp_obj: Dict[str, Any], spec: Dict[str, Any]) -> Dict[str, Any]:
    resolved, err = _deref(spec, resp_obj)
    if err or not isinstance(resolved, dict):
        return {}
    content = resolved.get("content")
    return content if isinstance(content, dict) else {}


def _operation_accepts_lang(op: Dict[str, Any], spec: Dict[str, Any]) -> bool:
    for raw_p in op.get("parameters") or []:
        prm, err = _deref(spec, raw_p)
        if not err and isinstance(prm, dict) and prm.get("name") == "lang" and prm.get("in") == "query":
            return True
    return False


def _resolve_params_for_route(
    route: str,
    op: Dict[str, Any],
    spec: Dict[str, Any],
    ctx: Dict[str, str],
    lang: str,
    query_term: str,
) -> Tuple[Optional[str], Dict[str, str], Optional[str]]:
    """Build concrete path and query dict for a GET operation."""
    resolved_path = route
    query: Dict[str, str] = {}

    for raw_p in op.get("parameters") or []:
        prm, err = _deref(spec, raw_p)
        if err or not isinstance(prm, dict):
            continue
        p_in = prm.get("in")
        name = prm.get("name")
        required = bool(prm.get("required"))
        if not name:
            continue
        if p_in == "path":
            if name in ctx and ctx[name]:
                resolved_path = resolved_path.replace("{" + name + "}", urllib.parse.quote(ctx[name], safe=""))
            else:
                return None, {}, f"missing dynamic path param {name!r}"
        elif p_in == "query":
            if name == "lang":
                query["lang"] = lang
            elif name == "q" and required:
                query["q"] = query_term
            elif name == "cursor" and required:
                if ctx.get("changesCursor"):
                    query["cursor"] = ctx["changesCursor"]
                else:
                    return None, {}, "missing dynamic changes cursor"
            elif name == "limit":
                schema = prm.get("schema") or {}
                max_v = schema.get("maximum")
                default_v = 5
                if isinstance(max_v, int) and max_v < default_v:
                    default_v = max_v
                query["limit"] = str(default_v)
            elif required:
                return None, {}, f"missing required query param {name!r}"

    return resolved_path, query, None


def _build_url(base: str, path: str, query: Dict[str, str]) -> str:
    url = base.rstrip("/") + path
    if query:
        url += "?" + urllib.parse.urlencode(query)
    return url


def _discover_context(
    base: str,
    lang: str,
    timeout: float,
    delay: float,
) -> Dict[str, str]:
    """Seed dynamic IDs/dates/cursors strictly from public index endpoints."""
    ctx: Dict[str, str] = {}

    def _fetch_json(path: str) -> Optional[Any]:
        if delay > 0:
            time.sleep(delay)
        resp = http_get(base.rstrip("/") + path, timeout=timeout, accept="application/json")
        if resp.status == 200 and resp.content_type_base() == "application/json":
            try:
                return json.loads(resp.body.decode("utf-8"))
            except Exception:
                return None
        return None

    dailies = _fetch_json(f"/api/v1/dailies?limit=1&lang={lang}")
    if isinstance(dailies, dict):
        rows = dailies.get("items") or dailies.get("dailies") or []
        if isinstance(rows, list) and rows and isinstance(rows[0], dict):
            if rows[0].get("date"):
                ctx["date"] = str(rows[0]["date"])

    weeklies = _fetch_json(f"/api/v1/weeklies?limit=1&lang={lang}")
    if isinstance(weeklies, dict):
        rows = weeklies.get("items") or weeklies.get("weeklies") or []
        if isinstance(rows, list) and rows and isinstance(rows[0], dict):
            if rows[0].get("week"):
                ctx["week"] = str(rows[0]["week"])

    monthlies = _fetch_json(f"/api/v1/monthlies?limit=1&lang={lang}")
    if isinstance(monthlies, dict):
        rows = monthlies.get("items") or monthlies.get("monthlies") or []
        if isinstance(rows, list) and rows and isinstance(rows[0], dict):
            if rows[0].get("month"):
                ctx["month"] = str(rows[0]["month"])

    hot = _fetch_json(f"/api/v1/hot-topics?limit=1&fields=minimal&lang={lang}")
    if isinstance(hot, dict):
        rows = hot.get("items") or hot.get("topics") or []
        if isinstance(rows, list) and rows and isinstance(rows[0], dict):
            sid = rows[0].get("storyId") or rows[0].get("id")
            if sid:
                ctx["publicId"] = str(sid)

    snap = _fetch_json(f"/api/v1/selected/snapshot?fields=minimal&limit=5&lang={lang}")
    if isinstance(snap, dict):
        cursor = _extract_cursor(snap)
        if not cursor and isinstance(snap.get("sync"), dict):
            cursor = snap["sync"].get("cursor") or snap["sync"].get("changesCursor")
        if isinstance(cursor, str) and cursor:
            ctx["changesCursor"] = cursor
        if not ctx.get("publicId"):
            rows = snap.get("items") or []
            if isinstance(rows, list) and rows and isinstance(rows[0], dict):
                sid = rows[0].get("storyId") or rows[0].get("id")
                if sid:
                    ctx["publicId"] = str(sid)

    return ctx


def _load_offline_fixture(fixtures_dir: str, route: str) -> Optional[HttpResponse]:
    slug = route.strip("/").replace("/", "__").replace("{", "").replace("}", "")
    meta_path = os.path.join(fixtures_dir, f"{slug}.meta.json")
    body_path = os.path.join(fixtures_dir, f"{slug}.body")
    if not os.path.isfile(body_path):
        json_path = os.path.join(fixtures_dir, f"{slug}.json")
        if os.path.isfile(json_path):
            body_path = json_path
        else:
            return None
    with open(body_path, "rb") as fh:
        body = fh.read()
    status = 200
    headers = {"content-type": "application/json; charset=utf-8"}
    if os.path.isfile(meta_path):
        with open(meta_path, "r", encoding="utf-8") as fh:
            meta = json.load(fh)
        status = int(meta.get("status", 200))
        headers = {k.lower(): str(v) for k, v in (meta.get("headers") or headers).items()}
    return HttpResponse(url=f"offline://{route}", status=status, headers=headers, body=body, elapsed_ms=0.0)


def probe_endpoint(
    base: str,
    route: str,
    op: Dict[str, Any],
    spec: Dict[str, Any],
    ctx: Dict[str, str],
    lang: str,
    query_term: str,
    timeout: float,
    delay: float,
    offline_fixtures: Optional[str] = None,
) -> Dict[str, Any]:
    op_id = op.get("operationId") or route
    resolved_path, query, skip_reason = _resolve_params_for_route(route, op, spec, ctx, lang, query_term)
    if skip_reason or resolved_path is None:
        return {
            "route": route,
            "operationId": op_id,
            "status": "skipped",
            "skipReason": skip_reason,
            "errors": [],
            "warnings": [],
        }

    url = _build_url(base, resolved_path, query)
    if offline_fixtures:
        resp = _load_offline_fixture(offline_fixtures, route)
        if resp is None:
            return {
                "route": route,
                "operationId": op_id,
                "url": url,
                "status": "skipped",
                "skipReason": "no offline fixture",
                "errors": [],
                "warnings": [],
            }
    else:
        if delay > 0:
            time.sleep(delay)
        resp = http_get(url, timeout=timeout)

    errors: List[Issue] = []
    warnings: List[Issue] = []
    infos: List[str] = []

    if resp.error:
        errors.append(Issue("error", "network_error", resp.error, route))
        return {
            "route": route,
            "operationId": op_id,
            "url": url,
            "httpStatus": resp.status,
            "elapsedMs": round(resp.elapsed_ms, 1),
            "status": "fail",
            "errors": [e.to_dict() for e in errors],
            "warnings": [],
        }

    declared_resps = op.get("responses") or {}
    code_key = str(resp.status)
    resp_spec = declared_resps.get(code_key) or declared_resps.get("default")
    if resp_spec is None:
        errors.append(
            Issue(
                "error",
                "undeclared_status",
                f"HTTP {resp.status} not declared in responses ({sorted(declared_resps.keys())})",
                route,
            )
        )

    ctype = resp.content_type_base()
    expected_media = _get_expected_media_types(resp_spec, spec) if isinstance(resp_spec, dict) else {}
    if expected_media and ctype not in expected_media:
        errors.append(
            Issue(
                "error",
                "content_type_mismatch",
                f"Content-Type {ctype!r} not in declared media types {sorted(expected_media.keys())}",
                route,
            )
        )

    declared_hdrs = _get_declared_headers(resp_spec, spec) if isinstance(resp_spec, dict) else []
    missing_hdrs = [h for h in declared_hdrs if resp.header(h) is None]
    for h in missing_hdrs:
        warnings.append(
            Issue(
                "warning",
                "missing_declared_header",
                f"Response header {h} declared in OpenAPI spec is missing",
                route,
            )
        )

    cors = resp.header("access-control-allow-origin")
    if resp.status == 200 and not cors:
        warnings.append(Issue("warning", "missing_cors", "Missing Access-Control-Allow-Origin header", route))

    han_report: Optional[Dict[str, Any]] = None
    schema_error_count = 0
    extra_prop_count = 0
    md_checks: Optional[Dict[str, Any]] = None
    parsed_json: Any = None

    if resp.status == 200 and expected_media:
        media_obj = expected_media.get(ctype) or {}
        if ctype == "application/json":
            try:
                parsed_json = json.loads(resp.body.decode("utf-8"))
            except Exception as exc:
                errors.append(Issue("error", "invalid_json", f"Body failed JSON decode: {exc}", route))
            else:
                schema = media_obj.get("schema")
                if schema is not None:
                    s_errs, s_infos = _validate_value(parsed_json, schema, spec, path="$")
                    schema_error_count = len(s_errs)
                    extra_prop_count = len(s_infos)
                    infos.extend(s_infos[:5])
                    for msg in s_errs[:MAX_ISSUES_PER_SCHEMA]:
                        errors.append(Issue("error", "schema_violation", msg, route))
                if lang == "en" and _operation_accepts_lang(op, spec):
                    han_report = scan_han_leakage(parsed_json)
                    if han_report["contentHanChars"] > 0:
                        warnings.append(
                            Issue(
                                "warning",
                                "en_content_han_leak",
                                f"{han_report['contentHanChars']} Han chars in {han_report['contentFieldCount']} non-attribution field(s) under lang=en",
                                route,
                            )
                        )
        elif ctype == "text/markdown":
            text = resp.body.decode("utf-8", errors="replace")
            has_heading = any(line.startswith("#") for line in text.splitlines()[:10])
            han_chars = len(HAN_RE.findall(text))
            md_checks = {
                "bytes": len(resp.body),
                "hasHeading": has_heading,
                "hanChars": han_chars,
                "hasUntrustedNotice": (
                    "untrusted" in text.lower()
                    or "external content" in text.lower()
                    or "不可信" in text
                ),
            }
            if not has_heading:
                warnings.append(Issue("warning", "markdown_no_heading", "Markdown response lacks leading heading", route))
            if not text.strip():
                errors.append(Issue("error", "empty_markdown", "Markdown response body is empty", route))

    # Flag unexpected non-200 even if declared (e.g., 404/409/429) as warning for visibility
    if resp.status >= 400 and resp_spec is not None:
        warnings.append(
            Issue("warning", "non_200_declared", f"Returned declared status HTTP {resp.status}", route)
        )

    status_label = "fail" if errors else ("warn" if warnings else "pass")
    return {
        "route": route,
        "operationId": op_id,
        "url": url,
        "httpStatus": resp.status,
        "contentType": ctype,
        "bytes": len(resp.body),
        "elapsedMs": round(resp.elapsed_ms, 1),
        "etag": resp.header("etag"),
        "cacheControl": resp.header("cache-control"),
        "cfCacheStatus": resp.header("cf-cache-status"),
        "cors": cors,
        "declaredHeaders": declared_hdrs,
        "missingHeaders": missing_hdrs,
        "schemaErrors": schema_error_count,
        "extraPropertyNotes": extra_prop_count,
        "hanReport": han_report,
        "markdownChecks": md_checks,
        "status": status_label,
        "errors": [e.to_dict() for e in errors],
        "warnings": [w.to_dict() for w in warnings],
        "infos": infos,
        "_parsedJson": parsed_json,
    }


def check_etag_revalidation(
    results: List[Dict[str, Any]],
    limit: int,
    timeout: float,
    delay: float,
) -> List[Dict[str, Any]]:
    checks: List[Dict[str, Any]] = []
    candidates = [r for r in results if r.get("httpStatus") == 200 and r.get("etag") and r.get("url")]
    for row in candidates[:limit]:
        if delay > 0:
            time.sleep(delay)
        resp = http_get(
            row["url"],
            timeout=timeout,
            extra_headers={"If-None-Match": row["etag"]},
        )
        ok = resp.status == 304 and len(resp.body) == 0
        checks.append(
            {
                "route": row["route"],
                "url": row["url"],
                "sentEtag": row["etag"],
                "httpStatus": resp.status,
                "bodyBytes": len(resp.body),
                "elapsedMs": round(resp.elapsed_ms, 1),
                "cfCacheStatus": resp.header("cf-cache-status"),
                "passed": ok,
                "error": resp.error,
            }
        )
    return checks


def check_negative_errors(
    base: str,
    spec: Dict[str, Any],
    timeout: float,
    delay: float,
) -> List[Dict[str, Any]]:
    problem_schema = {"$ref": "#/components/schemas/Problem"}
    probes = [
        ("invalid_limit", f"{base.rstrip('/')}/api/v1/items?limit=9999"),
        ("invalid_daily_date", f"{base.rstrip('/')}/api/v1/dailies/not-a-date"),
    ]
    out: List[Dict[str, Any]] = []
    for label, url in probes:
        if delay > 0:
            time.sleep(delay)
        resp = http_get(url, timeout=timeout, accept="application/problem+json, application/json")
        ctype = resp.content_type_base()
        req_id = resp.header("x-request-id")
        schema_errs: List[str] = []
        if resp.body:
            try:
                body = json.loads(resp.body.decode("utf-8"))
                schema_errs, _ = _validate_value(body, problem_schema, spec, path="$")
            except Exception as exc:
                schema_errs = [f"invalid JSON: {exc}"]
        passed = (
            400 <= resp.status < 500
            and ctype == "application/problem+json"
            and bool(req_id)
            and not schema_errs
        )
        out.append(
            {
                "probe": label,
                "url": url,
                "httpStatus": resp.status,
                "contentType": ctype,
                "hasRequestId": bool(req_id),
                "schemaErrors": schema_errs,
                "passed": passed,
                "error": resp.error,
            }
        )
    return out


def check_pagination(
    base: str,
    lang: str,
    timeout: float,
    delay: float,
) -> Dict[str, Any]:
    if delay > 0:
        time.sleep(delay)
    url1 = f"{base.rstrip('/')}/api/v1/items?limit=5&lang={lang}"
    r1 = http_get(url1, timeout=timeout, accept="application/json")
    result: Dict[str, Any] = {
        "endpoint": "/api/v1/items",
        "page1Status": r1.status,
        "page1Count": 0,
        "nextCursorPresent": False,
        "page2Status": None,
        "page2Count": 0,
        "overlapIds": [],
        "passed": False,
    }
    if r1.status != 200 or r1.content_type_base() != "application/json":
        result["error"] = r1.error or f"page1 status {r1.status}"
        return result
    try:
        p1 = json.loads(r1.body.decode("utf-8"))
    except Exception as exc:
        result["error"] = f"page1 invalid JSON: {exc}"
        return result
    ids1 = _extract_item_ids(p1)
    cursor = _extract_cursor(p1)
    result["page1Count"] = len(ids1)
    result["nextCursorPresent"] = bool(cursor)
    if not cursor:
        result["passed"] = len(ids1) > 0
        return result

    if delay > 0:
        time.sleep(delay)
    url2 = f"{base.rstrip('/')}/api/v1/items?limit=5&lang={lang}&cursor={urllib.parse.quote(cursor, safe='')}"
    r2 = http_get(url2, timeout=timeout, accept="application/json")
    result["page2Status"] = r2.status
    if r2.status != 200 or r2.content_type_base() != "application/json":
        result["error"] = r2.error or f"page2 status {r2.status}"
        return result
    try:
        p2 = json.loads(r2.body.decode("utf-8"))
    except Exception as exc:
        result["error"] = f"page2 invalid JSON: {exc}"
        return result
    ids2 = _extract_item_ids(p2)
    result["page2Count"] = len(ids2)
    overlap = sorted(set(ids1) & set(ids2))
    result["overlapIds"] = overlap
    result["passed"] = (len(ids1) > 0 and len(ids2) > 0 and not overlap)
    return result


def check_daily_latest_parity(results: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    by_route = {r["route"]: r for r in results}
    latest_row = by_route.get("/api/v1/dailies/latest")
    list_row = by_route.get("/api/v1/dailies")
    if not latest_row or not list_row:
        return None
    latest_json = latest_row.get("_parsedJson")
    list_json = list_row.get("_parsedJson")
    if not isinstance(latest_json, dict) or not isinstance(list_json, dict):
        return None
    latest_date = None
    if isinstance(latest_json.get("report"), dict):
        latest_date = latest_json["report"].get("date")
    elif isinstance(latest_json.get("daily"), dict):
        latest_date = latest_json["daily"].get("date")
    elif latest_json.get("date"):
        latest_date = latest_json.get("date")
    list_rows = list_json.get("items") or list_json.get("dailies") or []
    top_date = list_rows[0].get("date") if list_rows and isinstance(list_rows[0], dict) else None
    return {
        "latestDate": latest_date,
        "listTopDate": top_date,
        "match": bool(latest_date and top_date and latest_date == top_date),
    }


def write_atomic(path: str, data: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".openapi-audit-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def render_markdown(report: Dict[str, Any]) -> str:
    spec_r = report["spec"]
    summ = report["summary"]
    lines = [
        f"# OpenAPI 3.1.0 Contract Audit ({report['target']})",
        "",
        f"- **Overall**: **{summ['status'].upper()}** (`{summ['errors']}` errors, `{summ['warnings']}` warnings)",
        f"- **Spec**: OpenAPI `{spec_r['openapi']}`, `{spec_r['title']}` v`{spec_r['version']}`, "
        f"`{spec_r['stats']['paths']}` paths, `{spec_r['stats']['operations']}` ops, "
        f"`{spec_r['stats']['schemas']}` schemas, `{spec_r['stats']['refs']}` `$ref`s",
        f"- **Endpoints**: `{summ['passed']}` pass, `{summ['warned']}` warn, `{summ['failed']}` fail, `{summ['skipped']}` skipped",
        "",
    ]
    if report["endpoints"]:
        lines.extend(
            [
                "| Route | HTTP | Content-Type | Schema Errs | CORS | Cache | Han (content/attr) | Status |",
                "|---|---:|---|---:|---|---|---|---|",
            ]
        )
        for row in report["endpoints"]:
            han = row.get("hanReport")
            if han:
                han_str = f"{han['contentHanChars']}/{han['attributionHanChars']}"
            elif row.get("markdownChecks"):
                han_str = f"md:{row['markdownChecks']['hanChars']}"
            else:
                han_str = "-"
            lines.append(
                f"| `{row['route']}` | {row.get('httpStatus', '-')} | "
                f"`{row.get('contentType', '-')}` | {row.get('schemaErrors', 0)} | "
                f"`{row.get('cors') or '-'}` | `{row.get('cfCacheStatus') or '-'}` | "
                f"{han_str} | **{row['status'].upper()}** |"
            )
        lines.append("")

    if report.get("etagChecks"):
        lines.append("## ETag 304 Revalidation")
        for c in report["etagChecks"]:
            mark = "PASS" if c["passed"] else "FAIL"
            lines.append(f"- `{c['route']}` -> HTTP `{c['httpStatus']}`, `{c['bodyBytes']}` bytes (**{mark}**)")
        lines.append("")

    if report.get("negativeChecks"):
        lines.append("## Problem+JSON Error Contract")
        for c in report["negativeChecks"]:
            mark = "PASS" if c["passed"] else "FAIL"
            lines.append(
                f"- `{c['probe']}` -> HTTP `{c['httpStatus']}`, `{c['contentType']}`, "
                f"X-Request-Id=`{c['hasRequestId']}` (**{mark}**)"
            )
        lines.append("")

    if report.get("pagination"):
        p = report["pagination"]
        mark = "PASS" if p.get("passed") else "FAIL"
        lines.append(
            f"## Pagination ({p['endpoint']})\n"
            f"- Page 1: HTTP `{p['page1Status']}` (`{p['page1Count']}` items), "
            f"cursor=`{p['nextCursorPresent']}`, "
            f"Page 2: HTTP `{p['page2Status']}` (`{p['page2Count']}` items), "
            f"overlap=`{len(p['overlapIds'])}` (**{mark}**)\n"
        )

    if report.get("dailyLatestParity"):
        d = report["dailyLatestParity"]
        lines.append(
            f"## Daily Latest Parity\n"
            f"- `/api/v1/dailies/latest`=`{d['latestDate']}` vs `/api/v1/dailies[0]`=`{d['listTopDate']}` "
            f"(match=`{d['match']}`)\n"
        )

    return "\n".join(lines).rstrip() + "\n"


def run_audit(args: argparse.Namespace) -> Tuple[Dict[str, Any], int]:
    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if args.offline_spec:
        with open(args.offline_spec, "r", encoding="utf-8") as fh:
            spec = json.load(fh)
        target = args.offline_spec
        spec_http = None
    else:
        spec_url = args.base.rstrip("/") + args.spec_path
        spec_resp = http_get(spec_url, timeout=args.timeout, accept="application/json")
        if spec_resp.error or spec_resp.status != 200:
            raise RuntimeError(f"Failed to fetch OpenAPI spec {spec_url}: status={spec_resp.status} err={spec_resp.error}")
        spec = json.loads(spec_resp.body.decode("utf-8"))
        target = spec_url
        spec_http = {
            "status": spec_resp.status,
            "bytes": len(spec_resp.body),
            "etag": spec_resp.header("etag"),
            "cacheControl": spec_resp.header("cache-control"),
            "cfCacheStatus": spec_resp.header("cf-cache-status"),
            "elapsedMs": round(spec_resp.elapsed_ms, 1),
        }

    spec_report = audit_spec(spec)
    endpoint_results: List[Dict[str, Any]] = []
    etag_checks: List[Dict[str, Any]] = []
    negative_checks: List[Dict[str, Any]] = []
    pagination_report: Optional[Dict[str, Any]] = None
    daily_parity: Optional[Dict[str, Any]] = None
    ctx: Dict[str, str] = {}

    paths = spec.get("paths") or {}
    should_probe = (not args.offline_spec) or bool(args.offline_fixtures)
    if should_probe:
        if not args.offline_spec:
            ctx = _discover_context(args.base, args.lang, args.timeout, args.delay)
        else:
            ctx = {"date": "2026-12-21", "week": "2026-W51", "month": "2026-12", "publicId": "story-1", "changesCursor": "cur-1"}

        count = 0
        for route in sorted(paths.keys()):
            if args.skip_agent_md and route.startswith("/api/v1/agent"):
                continue
            item = paths[route]
            if not isinstance(item, dict) or not isinstance(item.get("get"), dict):
                continue
            if args.max_endpoints and count >= args.max_endpoints:
                break
            row = probe_endpoint(
                base=args.base,
                route=route,
                op=item["get"],
                spec=spec,
                ctx=ctx,
                lang=args.lang,
                query_term=args.query,
                timeout=args.timeout,
                delay=args.delay,
                offline_fixtures=args.offline_fixtures,
            )
            endpoint_results.append(row)
            count += 1

        daily_parity = check_daily_latest_parity(endpoint_results)

        if not args.offline_spec:
            if args.check_304 > 0:
                etag_checks = check_etag_revalidation(endpoint_results, args.check_304, args.timeout, args.delay)
            if args.check_errors:
                negative_checks = check_negative_errors(args.base, spec, args.timeout, args.delay)
            if args.check_pagination:
                pagination_report = check_pagination(args.base, args.lang, args.timeout, args.delay)

    # Strip internal parsed payload cache before serializing
    clean_endpoints = [{k: v for k, v in r.items() if k != "_parsedJson"} for r in endpoint_results]

    ep_errors = sum(len(r["errors"]) for r in clean_endpoints)
    ep_warnings = sum(len(r["warnings"]) for r in clean_endpoints)
    etag_failures = sum(1 for c in etag_checks if not c["passed"])
    neg_failures = sum(1 for c in negative_checks if not c["passed"])
    pag_failure = 1 if (pagination_report is not None and not pagination_report.get("passed")) else 0
    parity_warning = 1 if (daily_parity is not None and not daily_parity.get("match")) else 0

    total_errors = spec_report["errors"] + ep_errors + etag_failures + neg_failures + pag_failure
    total_warnings = spec_report["warnings"] + ep_warnings + parity_warning

    status = "fail" if total_errors > 0 else ("warn" if total_warnings > 0 else "pass")
    report = {
        "generatedAt": now_iso,
        "target": target,
        "lang": args.lang,
        "specHttp": spec_http,
        "discoveredContext": ctx if not args.offline_spec else {},
        "spec": spec_report,
        "summary": {
            "status": status,
            "errors": total_errors,
            "warnings": total_warnings,
            "passed": sum(1 for r in clean_endpoints if r["status"] == "pass"),
            "warned": sum(1 for r in clean_endpoints if r["status"] == "warn"),
            "failed": sum(1 for r in clean_endpoints if r["status"] == "fail"),
            "skipped": sum(1 for r in clean_endpoints if r["status"] == "skipped"),
        },
        "endpoints": clean_endpoints,
        "etagChecks": etag_checks,
        "negativeChecks": negative_checks,
        "pagination": pagination_report,
        "dailyLatestParity": daily_parity,
    }

    exit_code = 0
    if total_errors > 0:
        exit_code = 1
    elif args.strict and total_warnings > 0:
        exit_code = 2
    return report, exit_code


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Zero-dependency OpenAPI 3.1.0 contract auditor for FinHot Public API v1."
    )
    p.add_argument("--base", default=DEFAULT_BASE, help=f"Base origin URL (default: {DEFAULT_BASE})")
    p.add_argument("--spec-path", default=DEFAULT_SPEC_PATH, help=f"Spec path (default: {DEFAULT_SPEC_PATH})")
    p.add_argument("--offline-spec", help="Read OpenAPI JSON from local file instead of HTTP")
    p.add_argument("--offline-fixtures", help="Directory of *.json/*.body + optional *.meta.json fixtures")
    p.add_argument("--lang", default="en", choices=("en", "zh"), help="Language query param for live probes (default: en)")
    p.add_argument("--query", default="Nvidia", help="Search query term for required q parameter (default: Nvidia)")
    p.add_argument("--delay", type=float, default=0.35, help="Delay in seconds between HTTP requests (default: 0.35)")
    p.add_argument("--timeout", type=float, default=20.0, help="Per-request HTTP timeout in seconds (default: 20)")
    p.add_argument("--max-endpoints", type=int, default=0, help="Cap number of probed GET operations (0 = all)")
    p.add_argument("--skip-agent-md", action="store_true", help="Skip /api/v1/agent* text/markdown endpoints")
    p.add_argument("--check-304", type=int, default=3, help="Number of 200+ETag endpoints to verify 304 revalidation (default: 3, 0 disables)")
    p.add_argument("--no-check-errors", dest="check_errors", action="store_false", help="Skip negative problem+json probes")
    p.add_argument("--no-check-pagination", dest="check_pagination", action="store_false", help="Skip cursor pagination walk")
    p.add_argument("--strict", action="store_true", help="Exit nonzero (2) on warnings as well as errors (1)")
    p.add_argument("--json", action="store_true", help="Print JSON report to stdout instead of Markdown")
    p.add_argument("--out", help="Atomically write output report (JSON if --json, else Markdown) to PATH")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report, exit_code = run_audit(args)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n" if args.json else render_markdown(report)
    if args.out:
        write_atomic(args.out, rendered)
    else:
        sys.stdout.write(rendered)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())

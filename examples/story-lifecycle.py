#!/usr/bin/env python3
"""Track one FinHot story's live revisions with conditional requests.

Zero dependencies. The first run seeds the current story as a baseline. Later
runs report only whether meaningful fields changed. Merged story ids are
followed through their canonical 308 redirect and the replacement is stored.
"""

import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import Message
from pathlib import Path

BASE = "https://finhot.wangdada8208.xyz"
USER_AGENT = "finhot-mcp-story-lifecycle-example/1.0 (+https://github.com/wangdada8208/finhot-mcp)"
TIMEOUT_SECONDS = 30
MAX_REDIRECTS = 5


class ApiError(Exception):
    def __init__(self, status: int, problem: dict):
        detail = problem.get("detail") or problem.get("title") or "HTTP error"
        code = problem.get("code") or "unknown_error"
        request_id = problem.get("requestId")
        retry_after = problem.get("retryAfter")
        message = f"HTTP {status} {code}: {detail}"
        if request_id:
            message += f" (request {request_id})"
        if retry_after:
            message += f" retry after {retry_after}s"
        super().__init__(message)


class MalformedResponseError(Exception):
    pass


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(NoRedirectHandler())


@dataclass(frozen=True)
class HttpResponse:
    status: int
    url: str
    headers: Message
    body: bytes


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def read_problem(body: bytes, fallback: str) -> dict:
    text = body.decode("utf-8", "replace")
    try:
        problem = json.loads(text)
    except json.JSONDecodeError:
        problem = {"title": text[:200] or fallback}
    return problem if isinstance(problem, dict) else {"title": str(problem)[:200]}


def request_bytes(url: str, etag: str | None = None) -> HttpResponse:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if etag:
        headers["If-None-Match"] = etag
    req = urllib.request.Request(url, headers=headers)
    try:
        with OPENER.open(req, timeout=TIMEOUT_SECONDS) as resp:
            return HttpResponse(resp.status, resp.geturl(), resp.headers, resp.read())
    except urllib.error.HTTPError as exc:
        body = exc.read()
        if exc.code in (304, 308):
            return HttpResponse(exc.code, url, exc.headers, body)
        raise ApiError(exc.code, read_problem(body, str(exc.reason or "HTTP error"))) from exc


def parse_json_object(body: bytes, label: str) -> dict:
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MalformedResponseError(f"{label} is not valid UTF-8") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise MalformedResponseError(f"{label} is malformed JSON: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise MalformedResponseError(f"{label} is not a JSON object")
    return data


def fetch_story(start_url: str, etag: str | None) -> tuple[HttpResponse, str, tuple[tuple[str, str], ...]]:
    url = start_url
    redirects = []
    for _ in range(MAX_REDIRECTS + 1):
        response = request_bytes(url, etag if not redirects else None)
        if response.status != 308:
            return response, response.url, tuple(redirects)
        location = response.headers.get("Location")
        if not location:
            raise MalformedResponseError("story redirect returned HTTP 308 without Location")
        next_url = urllib.parse.urljoin(url, location)
        if urllib.parse.urlsplit(next_url).scheme not in ("http", "https"):
            raise MalformedResponseError(f"story redirect target is not HTTP(S): {next_url}")
        redirects.append((url, next_url))
        url = next_url
    raise RuntimeError(f"story redirect chain exceeded {MAX_REDIRECTS} redirects")


def explicit_story_url(value: str, lang: str) -> str:
    value = value.strip()
    if value.startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(value)
        if not parsed.netloc:
            raise ValueError("story URL must include a host")
        if not parsed.path.startswith("/api/v1/stories/"):
            raise ValueError("story URL must be a story API URL, not the human-facing story page")
        return value
    if not value or len(value) > 128 or any(ch.isspace() for ch in value):
        raise ValueError("story id must be 1 to 128 characters without whitespace")
    return f"{BASE}/api/v1/stories/{urllib.parse.quote(value, safe='')}?lang={lang}"


def top_story_api(etag: str | None) -> tuple[str | None, str | None, bool]:
    url = f"{BASE}/api/v1/hot-topics?lang=en&limit=1"
    response = request_bytes(url, etag)
    if response.status == 304:
        return None, response.headers.get("ETag") or etag, True
    if response.status != 200:
        raise MalformedResponseError(f"hot-topics response returned unexpected HTTP {response.status}")
    data = parse_json_object(response.body, "hot-topics response")
    if data.get("schemaVersion") != 1 or not isinstance(data.get("items"), list):
        raise MalformedResponseError("hot-topics response has an unsupported shape")
    if not data["items"]:
        raise MalformedResponseError("hot-topics response did not contain a top story")
    links = data["items"][0].get("links") if isinstance(data["items"][0], dict) else None
    story_api = links.get("storyApi") if isinstance(links, dict) else None
    if not isinstance(story_api, str) or not story_api:
        raise MalformedResponseError("top hot topic omitted links.storyApi")
    return urllib.parse.urljoin(BASE, story_api), response.headers.get("ETag"), False


def value_hash(value) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def snapshot_from_story(story) -> dict:
    if not isinstance(story, dict):
        raise MalformedResponseError("story response omitted the story object")
    for field in ("publicId", "title", "status", "firstReportAt", "latestAt", "latest"):
        if not isinstance(story.get(field), str):
            raise MalformedResponseError(f"story field {field} is missing or is not a string")
    if story["status"] not in ("active", "settled"):
        raise MalformedResponseError(f"story status is unsupported: {story['status']}")
    if type(story.get("reportCount")) is not int or story["reportCount"] < 0:
        raise MalformedResponseError("story field reportCount is missing or is not a non-negative integer")
    digest = story.get("digest")
    if digest is not None and not isinstance(digest, str):
        raise MalformedResponseError("story field digest is not a string or null")
    digest_updated_at = story.get("digestUpdatedAt")
    if digest_updated_at is not None and not isinstance(digest_updated_at, str):
        raise MalformedResponseError("story field digestUpdatedAt is not a string or null")
    links = story.get("links")
    if not isinstance(links, dict) or not isinstance(links.get("aihot"), str):
        raise MalformedResponseError("story omitted links.aihot")
    reports = story.get("reports")
    if not isinstance(reports, list):
        raise MalformedResponseError("story field reports is missing or is not an array")
    return {
        "publicId": story["publicId"],
        "title": story["title"],
        "status": story["status"],
        "reportCount": story["reportCount"],
        "firstReportAt": story["firstReportAt"],
        "latestAt": story["latestAt"],
        "latest": story["latest"],
        "digestPresent": digest is not None,
        "digestSha256": value_hash(digest),
        "digestUpdatedAt": digest_updated_at,
        "timelineReportCount": len(reports),
        "humanUrl": links["aihot"],
    }


def valid_snapshot(snapshot) -> bool:
    if not isinstance(snapshot, dict):
        return False
    string_fields = (
        "publicId",
        "title",
        "status",
        "firstReportAt",
        "latestAt",
        "latest",
        "digestSha256",
        "humanUrl",
    )
    int_fields = ("reportCount", "timelineReportCount")
    return (
        all(isinstance(snapshot.get(field), str) for field in string_fields)
        and all(type(snapshot.get(field)) is int for field in int_fields)
        and type(snapshot.get("digestPresent")) is bool
        and (snapshot.get("digestUpdatedAt") is None or isinstance(snapshot.get("digestUpdatedAt"), str))
    )


def load_state(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"cannot read state file {path}: {exc}") from exc
    if (
        not isinstance(state, dict)
        or state.get("schemaVersion") != 1
        or state.get("selection") not in ("explicit", "top-en")
        or not isinstance(state.get("requestedStoryApi"), str)
        or not isinstance(state.get("storyApi"), str)
        or not isinstance(state.get("canonicalPublicId"), str)
        or (state.get("etag") is not None and not isinstance(state.get("etag"), str))
        or (state.get("hotTopicsEtag") is not None and not isinstance(state.get("hotTopicsEtag"), str))
        or not isinstance(state.get("contentSha256"), str)
        or not valid_snapshot(state.get("snapshot"))
    ):
        raise SystemExit(f"unsupported or corrupt state file: {path}")
    return state


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def print_snapshot(snapshot: dict) -> None:
    print(f"publicId: {snapshot['publicId']}")
    print(f"title: {snapshot['title']}")
    print(f"status: {snapshot['status']}")
    print(f"reportCount: {snapshot['reportCount']}")
    print(f"firstReportAt: {snapshot['firstReportAt']}")
    print(f"latestAt: {snapshot['latestAt']}")
    print(f"latest: {snapshot['latest']}")
    print(f"digest: {'present' if snapshot['digestPresent'] else 'null'}")
    print(f"digestUpdatedAt: {snapshot['digestUpdatedAt'] if snapshot['digestUpdatedAt'] is not None else 'null'}")
    print(f"timelineReports: {snapshot['timelineReportCount']}")
    print(f"human: {snapshot['humanUrl']}")


def compare_snapshots(previous: dict, current: dict) -> tuple[dict, list]:
    changes = {
        "title": previous["title"] != current["title"],
        "digest": (
            previous["digestSha256"] != current["digestSha256"]
            or previous["digestUpdatedAt"] != current["digestUpdatedAt"]
        ),
        "latest": previous["latest"] != current["latest"],
        "reportCount": previous["reportCount"] != current["reportCount"],
    }
    other = [
        field
        for field in ("status", "firstReportAt", "latestAt", "timelineReportCount")
        if previous[field] != current[field]
    ]
    return changes, other


def print_changes(changes: dict) -> None:
    print(
        "changes: "
        f"title={'yes' if changes['title'] else 'no'} "
        f"digest={'yes' if changes['digest'] else 'no'} "
        f"latest={'yes' if changes['latest'] else 'no'} "
        f"reportCount={'yes' if changes['reportCount'] else 'no'}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Track one FinHot story's live revisions safely.")
    parser.add_argument("story", nargs="?", help="story API URL or public id; omit for the current top English hot topic")
    parser.add_argument("--lang", choices=("en", "zh"), default="en", help="language used when STORY is a public id")
    parser.add_argument("--state", required=True, type=Path, help="small JSON state file written atomically")
    args = parser.parse_args()

    state = load_state(args.state)
    selection = "explicit" if args.story is not None else "top-en"
    requested_url = None
    if args.story is not None:
        try:
            requested_url = explicit_story_url(args.story, args.lang)
        except ValueError as exc:
            parser.error(str(exc))

    try:
        hot_topics_etag = None
        if requested_url is None:
            if state and state["selection"] == "top-en":
                hot_topics_etag = state.get("hotTopicsEtag")
            top_url, hot_topics_etag, hot_not_modified = top_story_api(hot_topics_etag)
            if hot_not_modified:
                if state is None or state["selection"] != "top-en":
                    raise RuntimeError("hot-topics returned 304 before any state was stored")
                requested_url = state["requestedStoryApi"]
            else:
                requested_url = top_url
        start_url = requested_url
        etag = None
        if state and state["selection"] == selection:
            if args.story is not None and state["requestedStoryApi"] == requested_url:
                start_url = state["storyApi"]
            if start_url == state["storyApi"]:
                etag = state.get("etag")
        response, final_url, redirects = fetch_story(start_url, etag)
        if response.status == 304:
            if state is None:
                raise RuntimeError("server returned 304 before any state was stored")
            updated_state = dict(state)
            if response.headers.get("ETag") and response.headers.get("ETag") != state.get("etag"):
                updated_state["etag"] = response.headers.get("ETag")
            if selection == "top-en" and hot_topics_etag != state.get("hotTopicsEtag"):
                updated_state["hotTopicsEtag"] = hot_topics_etag
            if updated_state != state:
                updated_state["updatedAt"] = utc_now()
                try:
                    save_state(args.state, updated_state)
                except OSError as exc:
                    print(f"cannot write state file {args.state}: {exc}", file=sys.stderr)
                    return 1
            print("=== FinHot story lifecycle ===")
            print_snapshot(state["snapshot"])
            print("state: unchanged (304 Not Modified)")
            print_changes({"title": False, "digest": False, "latest": False, "reportCount": False})
            return 0
        if response.status != 200:
            raise MalformedResponseError(f"story response returned unexpected HTTP {response.status}")
        data = parse_json_object(response.body, "story response")
        if data.get("schemaVersion") != 1:
            raise MalformedResponseError("story response has an unsupported schemaVersion")
        snapshot = snapshot_from_story(data.get("story"))
    except ApiError as exc:
        print(f"FinHot API error: {exc}", file=sys.stderr)
        return 1
    except (urllib.error.URLError, TimeoutError) as exc:
        print(f"FinHot request failed: {exc}", file=sys.stderr)
        return 1
    except (MalformedResponseError, RuntimeError) as exc:
        print(f"invalid FinHot response: {exc}", file=sys.stderr)
        return 1

    previous = state["snapshot"] if state else None
    same_story = previous is not None and previous["publicId"] == snapshot["publicId"]
    now = utc_now()
    new_state = {
        "schemaVersion": 1,
        "selection": selection,
        "requestedStoryApi": requested_url,
        "storyApi": final_url,
        "canonicalPublicId": snapshot["publicId"],
        "etag": response.headers.get("ETag"),
        "hotTopicsEtag": hot_topics_etag,
        "contentSha256": hashlib.sha256(response.body).hexdigest(),
        "snapshot": snapshot,
        "createdAt": state.get("createdAt") if state else now,
        "updatedAt": now,
    }

    print("=== FinHot story lifecycle ===")
    print_snapshot(snapshot)
    for old_url, new_url in redirects:
        print(f"redirect: {old_url} -> {new_url}")
    if redirects:
        print("story: merged/canonicalized; state now uses the final canonical API URL")

    if previous is None:
        print("state: seeded; existing reports are baseline, not new")
    elif not same_story:
        print("state: canonical story changed; seeded replacement baseline, not treated as new reports")
    else:
        changes, other_changes = compare_snapshots(previous, snapshot)
        if response.headers.get("ETag") is None:
            if new_state["contentSha256"] == state["contentSha256"]:
                print("state: unchanged (response content matched; no ETag was provided)")
            else:
                print("state: content changed (no ETag was provided)")
        elif any(changes.values()) or other_changes:
            print("state: changed")
        else:
            print("state: unchanged (stored fields match)")
        print_changes(changes)
        if other_changes:
            print("other changes: " + ", ".join(other_changes))

    try:
        save_state(args.state, new_state)
    except OSError as exc:
        print(f"cannot write state file {args.state}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

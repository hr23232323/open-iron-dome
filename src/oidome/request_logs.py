"""Review a bounded, local Cloud Run request-log exports."""

import calendar
import hashlib
import ipaddress
import json
import os
import re
import stat
import sys
from collections import Counter, defaultdict
from datetime import datetime
from urllib.parse import urlsplit

MAX_BYTES = 2 * 1024 * 1024
MAX_ROWS = 2000
DISTINCT_PATHS = 8
WINDOW_SECONDS = 60
NANOSECONDS = 10**9
REQUEST_LOG = "run.googleapis.com%2Frequests"
# The stdlib's LRU can retain entire URLs across reviews in an embedded agent.
_split_request_url = getattr(urlsplit, "__wrapped__", urlsplit)
JSON_SPACE = re.compile(r"[ \t\r\n]*")
PATH_ESCAPE = re.compile(r"%([0-9A-Fa-f]{2})?")
UNRESERVED = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
MAX_SENSITIVE_GROUPS = 12
SENSITIVE_PATTERNS = {
    name: re.compile(rf"/(?:{pattern})(?=/|$)", re.ASCII | re.IGNORECASE)
    for name, pattern in {
        "dotenv": r"\.env(?:\.[a-z0-9_-]+)*",
        "git-metadata": r"\.git",
        "cloud-credentials": r"\.aws/credentials|application_default_credentials\.json",
        "wordpress-admin": r"wp-login\.php|wp-admin",
        "php-info": r"phpinfo\.php",
        "server-status": r"server-status",
        "spring-actuator": r"actuator/(?:env|heapdump|configprops|threaddump)",
        "backup-archive": r"backup\.(?:zip|tar\.gz|sql(?:\.gz)?)",
    }.items()
}
SENSITIVE_OUTCOMES = {
    1: ("info", "informational response"),
    2: ("high", "possible exposure: verify what was served"),
    3: ("info", "redirect"),
    4: ("info", "probe"),
    5: ("info", "probe"),
}


def _instant(value):
    # Google emits UTC RFC 3339 with up to nine fractional digits.
    match = re.fullmatch(
        r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
        r"(?:\.([0-9]{1,9}))?Z",
        value,
    )
    if not match:
        raise ValueError
    seconds = calendar.timegm(datetime.fromisoformat(match[1]).timetuple())
    return seconds * NANOSECONDS + int((match[2] or "").ljust(9, "0"))


def _source(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError
    endpoint = re.fullmatch(r"(?:\[([0-9A-Fa-f:.]+)\]|([0-9.]+)):([0-9]{1,5})", value)
    if endpoint:
        if int(endpoint[3]) > 65535:
            raise ValueError
        value = endpoint[1] or endpoint[2]
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_unspecified:
        raise ValueError
    return address.packed


def _in_scope(row, project, region, service):
    name = row["logName"]
    if not isinstance(name, str) or not re.fullmatch(
        r"(?:projects|organizations|folders|billingAccounts)/[^/\s]+/logs/[^/\s]+",
        name,
    ):
        raise ValueError
    if name != f"projects/{project}/logs/{REQUEST_LOG}":
        return False
    resource = row["resource"]
    if resource["type"] != "cloud_run_revision":
        raise ValueError
    labels = resource["labels"]
    scope = (labels["project_id"], labels["location"], labels["service_name"])
    if not all(isinstance(label, str) and label.split() == [label] for label in scope):
        raise ValueError
    return scope == (project, region, service)


def _normalize_escape(match):
    digits = match[1]
    if digits is None:
        # Keep a literal percent distinct from the start of a valid escape.
        return "%%"
    char = chr(int(digits, 16))
    return char if char in UNRESERVED else match[0].upper()


def _event(row):
    request = row["httpRequest"]
    status = request["status"]
    if type(status) is not int or not 100 <= status <= 599:
        raise ValueError
    # The address is checked only where a rule needs it. Private Google Access
    # can report 0.0.0.0, which must not make every other request unusable.
    source = request["remoteIp"]
    timestamp = row["timestamp"]
    instant = _instant(timestamp)
    url = request["requestUrl"]
    if not isinstance(url, str) or not url or any(ord(c) < 32 for c in url):
        raise ValueError
    parts = _split_request_url(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError
    path = parts.path or "/"
    if "%" in path:
        path = PATH_ESCAPE.sub(_normalize_escape, path)
    return status, source, instant, timestamp, path


def _sensitive_report(groups, complete):
    findings = []
    for (name, status_class), events in groups.items():
        severity, message = SENSITIVE_OUTCOMES[status_class]
        findings.append(
            {
                "pattern": name,
                "status_class": f"{status_class}xx",
                "severity": severity,
                "message": message,
                "requests": len(events),
                "distinct_sources": len(
                    {source for _, _, source in events if source is not None}
                ),
                "first_event_at": min(events, key=lambda event: event[0])[1],
            }
        )
    findings.sort(
        key=lambda f: (f["severity"] != "high", f["status_class"], f["pattern"])
    )
    if any(f["severity"] == "high" for f in findings):
        success = "observed"
    else:
        success = "none observed in checked rows" if complete else "not verified"
    return {
        "success_responses": success,
        "groups": findings[:MAX_SENSITIVE_GROUPS],
        "omitted_groups": max(0, len(findings) - MAX_SENSITIVE_GROUPS),
    }


def _overlap_key(row):
    # Use the provider's entry identity when available. For projected exports
    # without IDs, recognize identical rows regardless of JSON field order.
    identity = row
    if isinstance(row.get("insertId"), str) and row["insertId"]:
        identity = (row["timestamp"], row["insertId"])
    encoded = json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.blake2s(encoded, digest_size=16).digest()


def _first_burst(events):
    # Until a match there are at most seven active paths. Refreshing the same
    # path extends its lifetime without increasing the distinct count.
    latest = {}
    for instant, path, timestamp in sorted(events):
        cutoff = instant - WINDOW_SECONDS * NANOSECONDS
        latest = {key: seen for key, seen in latest.items() if seen >= cutoff}
        latest[path] = instant
        if len(latest) >= DISTINCT_PATHS:
            return instant, timestamp
    return None


def _read(path, remaining_bytes):
    # Avoid blocking on an accidentally selected device or named pipe.
    if str(path) == "-":
        return sys.stdin.buffer.read(remaining_bytes + 1)

    def nonblocking(name, flags):
        return os.open(name, flags | getattr(os, "O_NONBLOCK", 0))

    with open(path, "rb", opener=nonblocking) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError
        return stream.read(remaining_bytes + 1)


def _export_rows(raw, limit):
    """Validate the entire array while retaining at most the requested prefix."""
    text = raw.decode("utf-8")
    pos = JSON_SPACE.match(text).end()
    if text[pos : pos + 1] != "[":
        raise ValueError
    pos = JSON_SPACE.match(text, pos + 1).end()
    rows = []
    limited = False
    decoder = json.JSONDecoder()
    if text[pos : pos + 1] != "]":
        while True:
            row, end = decoder.raw_decode(text, pos)
            if len(rows) < limit:
                rows.append(row)
            else:
                limited = True
            pos = JSON_SPACE.match(text, end).end()
            if text[pos : pos + 1] != ",":
                break
            pos = JSON_SPACE.match(text, pos + 1).end()
    if text[pos : pos + 1] != "]" or JSON_SPACE.match(text, pos + 1).end() != len(text):
        raise ValueError
    return rows, limited


def analyze(path, project, region, service, *, second_path=None):
    report = {
        "schema_version": 1,
        "rule": "gcp.cloud-run.distinct-404-paths",
        "project": project,
        "region": region,
        "service": service,
        "window_seconds": WINDOW_SECONDS,
        "distinct_paths_required": DISTINCT_PATHS,
        "matching_sources": 0,
        "first_match_at": None,
        "coverage": {
            "complete": False,
            "rows_checked": 0,
            "scoped_request_rows": 0,
            "outside_scope_rows": 0,
            "unclassified_rows": 0,
            "usable_404s": 0,
            "invalid_rows": 0,
            "errors": [],
        },
    }
    coverage = report["coverage"]
    errors = coverage["errors"]
    groups = defaultdict(list)
    sensitive_groups = defaultdict(list)
    first_export_hits = Counter()
    remaining_bytes = MAX_BYTES
    paths = (path,) if second_path is None else (path, second_path)
    for index, export in enumerate(paths):
        remaining_rows = MAX_ROWS - coverage["rows_checked"]
        try:
            raw = _read(export, remaining_bytes)
            if len(raw) > remaining_bytes:
                errors.append("export_byte_limit")
                break
            remaining_bytes -= len(raw)
            rows, limited = _export_rows(raw, remaining_rows)
        except OSError:
            errors.append("unreadable_export")
            continue
        except (ValueError, RecursionError):
            errors.append("invalid_export")
            continue

        if limited and "export_row_limit" not in errors:
            errors.append("export_row_limit")
        for row in rows:
            coverage["rows_checked"] += 1
            try:
                in_scope = _in_scope(row, project, region, service)
            except (ValueError, KeyError, TypeError):
                coverage["unclassified_rows"] += 1
                coverage["invalid_rows"] += 1
                continue
            if not in_scope:
                coverage["outside_scope_rows"] += 1
                continue
            coverage["scoped_request_rows"] += 1
            try:
                status, source, instant, timestamp, request_path = _event(row)
                if status == 404:
                    source = _source(source)
                    digest = hashlib.blake2s(
                        request_path.encode(), digest_size=16
                    ).digest()
                    groups[source].append((instant, digest, timestamp))
                    coverage["usable_404s"] += 1
            except (ValueError, KeyError, TypeError):
                coverage["invalid_rows"] += 1
                continue
            names = [
                name
                for name, pattern in SENSITIVE_PATTERNS.items()
                if pattern.search(request_path)
            ]
            if names and second_path is not None:
                # Match copies across exports one for one, preserving repeated
                # requests within either export.
                key = _overlap_key(row)
                if index == 0:
                    first_export_hits[key] += 1
                elif first_export_hits[key]:
                    first_export_hits[key] -= 1
                    continue
            if names and status != 404:
                try:
                    source = _source(source)
                except (ValueError, TypeError):
                    source = None
            for name in names:
                sensitive_groups[name, status // 100].append(
                    (instant, timestamp, source)
                )
    if coverage["invalid_rows"]:
        errors.append("unusable_entries")
    coverage["complete"] = not errors
    report["sensitive_paths"] = _sensitive_report(
        sensitive_groups, coverage["complete"]
    )
    matches = [match for events in groups.values() if (match := _first_burst(events))]
    report["matching_sources"] = len(matches)
    if matches:
        report["first_match_at"] = min(matches)[1]
    return report

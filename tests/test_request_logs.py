"""Made-up request exports and an independent rolling-window reference."""

import json
import random
from urllib.parse import urlsplit

import pytest

from oidome import request_logs

SCOPE = ("demo-shop", "us-central1", "web")


def row(i=0):
    return {
        "timestamp": f"2025-01-01T12:00:{i:02d}Z",
        "logName": "projects/demo-shop/logs/run.googleapis.com%2Frequests",
        "resource": {
            "type": "cloud_run_revision",
            "labels": dict(
                zip(("project_id", "location", "service_name"), SCOPE, strict=True)
            ),
        },
        "httpRequest": {
            "status": 404,
            "remoteIp": "192.0.2.14",
            "requestUrl": f"https://store.example.test/item/{i}?private-marker",
        },
    }


def analyze(tmp_path, rows):
    path = tmp_path / "export.json"
    path.write_text(json.dumps(rows))
    return request_logs.analyze(path, *SCOPE)


@pytest.mark.skipif(
    not hasattr(urlsplit, "cache_info"),
    reason="This runtime has no URL parser LRU cache",
)
def test_embedded_review_leaves_the_host_url_cache_untouched(tmp_path):
    from oidome.cli import main

    rows = [row(i) for i in range(8)]
    path = tmp_path / "export.json"
    path.write_text(json.dumps(rows))
    # Seed another caller's entry. Clearing the process-wide cache also fails.
    urlsplit("https://host.example.test/agent-settings")
    before = urlsplit.cache_info()
    assert (
        main(["logs", str(path), "--project", SCOPE[0], "--service", "us-central1/web"])
        == 0
    )
    assert urlsplit.cache_info() == before


def test_window_and_mixed_clients(tmp_path):
    rows = [row(i) for i in range(8)]
    rows[0]["timestamp"] = "2025-01-01T11:59:07.000000001Z"
    rows[-1]["timestamp"] = "2025-01-01T12:00:07.000000001Z"
    for i, entry in enumerate(rows):
        entry["httpRequest"]["remoteIp"] += f":{31000 + i}"
    other = [row(i) for i in range(8)]
    for i, entry in enumerate(other):
        entry["httpRequest"]["remoteIp"] = (
            "2001:db8:0::1" if i % 2 else "[2001:db8::1]:443"
        )
    report = analyze(tmp_path, list(reversed(rows + other)))
    assert report["matching_sources"] == 2
    assert report["first_match_at"] == "2025-01-01T12:00:07Z"
    rows[-1]["timestamp"] = "2025-01-01T12:00:07.000000002Z"
    assert analyze(tmp_path, rows)["matching_sources"] == 0


@pytest.mark.parametrize(
    "change",
    ["query", "retry", "client", "service", "region", "project", "container", "status"],
)
def test_no_false_threshold(tmp_path, change):
    rows = [row(i) for i in range(8)]
    last = rows[-1]
    if change == "query":
        last["httpRequest"]["requestUrl"] = rows[0]["httpRequest"]["requestUrl"] + "x"
    elif change == "retry":
        rows[-1] = rows[0]
    elif change == "client":
        last["httpRequest"]["remoteIp"] = "192.0.2.15"
    elif change in ("service", "region", "project"):
        label = {
            "service": "service_name",
            "region": "location",
            "project": "project_id",
        }
        last["resource"]["labels"][label[change]] = "other"
    elif change == "container":
        last["logName"] = "projects/demo-shop/logs/run.googleapis.com%2Fstdout"
        last["jsonPayload"] = {"remoteIp": "192.0.2.14", "message": "untrusted"}
    else:
        last["httpRequest"]["status"] = 200
    report = analyze(tmp_path, rows)
    assert report["coverage"]["complete"]
    assert report["matching_sources"] == 0


@pytest.mark.parametrize(
    "field,value",
    [
        ("remoteIp", "0.0.0.0"),
        ("remoteIp", "::"),
        ("remoteIp", "::ffff:0.0.0.0"),
        ("remoteIp", "not-a-client"),
        ("remoteIp", None),
        ("remoteIp", "192.0.2.2:65536"),
        ("requestUrl", "/relative"),
        ("requestUrl", "https://[bad"),
        ("requestUrl", None),
        ("status", "404"),
        ("status", True),
    ],
)
def test_unusable_rows_preserve_observed_burst(tmp_path, field, value):
    rows = [row(i) for i in range(8)]
    bad = row()
    bad["httpRequest"][field] = value
    report = analyze(tmp_path, [bad, *rows, {}, None])
    assert report["matching_sources"] == 1
    assert report["coverage"] == {
        "complete": False,
        "errors": ["unusable_entries"],
        "rows_checked": 11,
        "scoped_request_rows": 9,
        "outside_scope_rows": 0,
        "unclassified_rows": 2,
        "usable_404s": 8,
        "invalid_rows": 3,
    }


def test_unreadable_malformed_and_over_budget(tmp_path):
    path = tmp_path / "export.json"
    assert request_logs.analyze(path, *SCOPE)["coverage"]["errors"] == [
        "unreadable_export"
    ]
    for raw in (b"{", b"null", b"\xff"):
        path.write_bytes(raw)
        assert request_logs.analyze(path, *SCOPE)["coverage"]["errors"] == [
            "invalid_export"
        ]
    path.write_bytes(b"[" * 2000 + b"]" * 2000)
    assert not request_logs.analyze(path, *SCOPE)["coverage"]["complete"]
    path.write_bytes(b" " * request_logs.MAX_BYTES + b" ")
    assert request_logs.analyze(path, *SCOPE)["coverage"]["errors"] == [
        "export_byte_limit"
    ]
    entries = [row(i) for i in range(8)] + [row()] * (request_logs.MAX_ROWS - 8)
    report = analyze(tmp_path, entries)
    assert report["coverage"]["complete"]
    report = analyze(tmp_path, entries + [row()])
    assert report["matching_sources"] == 1
    assert report["coverage"]["rows_checked"] == request_logs.MAX_ROWS
    assert report["coverage"]["errors"] == ["export_row_limit"]


def test_distinct_window_matches_brute_force():
    rng = random.Random(42)
    for _ in range(100):
        events = [
            (rng.randrange(150) * 10**9, rng.randrange(10), str(i)) for i in range(35)
        ]
        crossings = [
            instant
            for instant, _, _ in events
            if len(
                {path for t, path, _ in events if instant - 60 * 10**9 <= t <= instant}
            )
            >= 8
        ]
        match = request_logs._first_burst(events)
        assert (match[0] if match else None) == min(crossings, default=None)


def test_agent_filter_scopes_the_provider_read():
    import subprocess
    import sys
    from pathlib import Path

    script = (
        Path(__file__).resolve().parents[1]
        / "skills/oidome-logs/scripts/window_query.py"
    )
    arguments = [
        sys.executable,
        str(script),
        "demo-shop",
        "us-central1/web",
        "2025-01-01T12:00:00Z",
        "2025-01-01T12:05:00Z",
    ]
    result = subprocess.run(arguments, capture_output=True, text=True, check=True)
    assert result.stdout.splitlines() == [
        'logName="projects/demo-shop/logs/run.googleapis.com%2Frequests"',
        'resource.type="cloud_run_revision"',
        'resource.labels.project_id="demo-shop"',
        'resource.labels.location="us-central1"',
        'resource.labels.service_name="web"',
        "httpRequest.status=404",
        'timestamp >= "2025-01-01T12:00:00Z"',
        'timestamp < "2025-01-01T12:05:00Z"',
    ]
    for i, value in [
        (2, 'other"'),
        (3, "web"),
        (4, "2025-13-01T12:00:00Z"),
        (5, "2025-01-01T12:00:00Z"),
    ]:
        invalid = arguments.copy()
        invalid[i] = value
        result = subprocess.run(invalid, capture_output=True, text=True)
        assert result.returncode == 2
        assert not result.stdout


@pytest.mark.parametrize(
    "document",
    [
        b"",
        b"{}",
        b"[,1]",
        b"[1,]",
        b"[1,,2]",
        b"[1 2]",
        b"[] []",
        b"[1] trailing",
        b"[1,{}",
        b"[[]}",
        b"\x0b[1]",
        b"[1]\x0c",
    ],
)
def test_invalid_array_contributes_no_prefix(document):
    with pytest.raises(ValueError):
        request_logs._export_rows(document, 1)


@pytest.mark.parametrize("limit", [0, 1, 2, 6, 7])
def test_bounded_array_matches_standard_decoder(limit):
    # The comma, brackets and quote in the first string belong to the value.
    values = ['a],b"[', {"x": [[], {}, None]}, True, False, None, 2.5]
    document = (" \n" + json.dumps(values, indent=2) + "\r\t").encode()
    assert request_logs._export_rows(document, limit) == (
        values[:limit],
        len(values) > limit,
    )
    assert request_logs._export_rows(b" \n[ \t]\r", limit) == ([], False)

"""Made-up request exports and an independent rolling-window reference."""

import json
import random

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

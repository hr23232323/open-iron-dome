"""Frozen, offline factory checks against the current candidate's CLI."""

import io
import json
import sys
import tempfile
import tracemalloc
from contextlib import redirect_stdout
from pathlib import Path


def request(index):
    return {
        "logName": "projects/demo-shop/logs/run.googleapis.com%2Frequests",
        "resource": {
            "type": "cloud_run_revision",
            "labels": {
                "project_id": "demo-shop",
                "location": "us-central1",
                "service_name": "web",
            },
        },
        "timestamp": f"2025-01-01T12:00:{index:02d}Z",
        "httpRequest": {
            "status": 404,
            "remoteIp": "192.0.2.44",
            "requestUrl": f"https://store.example.test/item/{index}?synthetic-marker",
        },
    }


def evaluate(case, path):
    # Factory fixtures are frozen outside the checkout under evaluation.
    sys.path.insert(0, str(Path.cwd() / "src"))
    from oidome.cli import main

    prefix = json.dumps([request(i) for i in range(8)])[:-1]
    other = ',{"logName":"projects/demo/logs/other"}'
    if case == "dense":
        data = prefix + other * (50_000 - 8) + "]"
    elif case == "malformed":
        # Even a syntax error beyond the row cap invalidates this file.
        data = prefix + other * 3000 + ",]"
    elif case == "exact":
        data = prefix + other * (2000 - 8) + "]"
    else:
        raise ValueError("Unknown check")
    path.write_text(data, encoding="utf-8")
    assert path.stat().st_size < 2 * 1024 * 1024
    output = io.StringIO()
    tracemalloc.start()
    try:
        with redirect_stdout(output):
            code = main(
                [
                    "logs",
                    str(path),
                    "--project",
                    "demo-shop",
                    "--service",
                    "us-central1/web",
                    "--json",
                ]
            )
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    report = json.loads(output.getvalue())
    coverage = report["coverage"]
    for private in ("192.0.2.44", "/item/", "synthetic-marker"):
        assert private not in output.getvalue()
    if case == "malformed":
        assert code == 1 and coverage["errors"] == ["invalid_export"]
        assert report["matching_sources"] == 0 and coverage["rows_checked"] == 0
        return
    assert coverage["rows_checked"] == 2000 and coverage["usable_404s"] == 8
    assert report["matching_sources"] == 1
    assert report["first_match_at"] == "2025-01-01T12:00:07Z"
    if case == "exact":
        assert code == 0 and coverage["complete"]
    else:
        assert code == 1 and coverage["errors"] == ["export_row_limit"]
        print(f"Dense export peak: {peak / 1024**2:.2f} MiB")
        assert peak < 8 * 1024**2, "dense export exceeds the 8 MiB allocation budget"


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        evaluate(sys.argv[1], Path(directory) / "requests.json")

import json
import subprocess
import sys


def test_client_reports_newly_observed_origin_without_private_request_data(tmp_path):
    earlier = tmp_path / "before.har"
    later = tmp_path / "after.har"
    earlier.write_text(json.dumps({"log": {"entries": []}}))
    request = {
        "method": "GET",
        "url": "https://metrics.example.test/customer/fixture-private?id=fixture-private",
        "headers": [{"name": "Authorization", "value": "fixture-private"}],
    }
    later.write_text(json.dumps({"log": {"entries": [{"request": request}]}}))
    command = [
        sys.executable,
        "-m",
        "oidome",
        "client",
        "--har",
        str(later),
        "--previous-har",
        str(earlier),
        "--json",
    ]
    proc = subprocess.run(command, capture_output=True, text=True, timeout=10)
    assert proc.returncode == 0, proc.stderr
    assert "fixture-private" not in proc.stdout + proc.stderr
    assert json.loads(proc.stdout)["origins_first_seen_in_current_har"] == [
        "https://metrics.example.test"
    ]


def test_client_matches_first_party_log_entries_without_echoing_requests(tmp_path):
    def event(path, status, region="us-central1"):
        return {
            "logName": "projects/demo-shop/logs/run.googleapis.com%2Frequests",
            "resource": {
                "type": "cloud_run_revision",
                "labels": {
                    "project_id": "demo-shop",
                    "location": region,
                    "service_name": "web",
                },
            },
            "httpRequest": {
                "requestMethod": "GET",
                "requestUrl": "https://api.example.test"
                + path
                + "?session=private-fixture",
                "status": status,
                "remoteIp": "192.0.2.55",
            },
        }

    entries = [
        event("/v1/items/hidden-owner", 403),
        event("/v1/items/hidden-owner", 200),
        event("/v1/old/hidden-owner", 200),
        event("/v1/old/other-owner", 404),
        event("/v1/foreign", 200, region="us-east1"),
        event("/v12/foreign", 200),
    ]
    log = tmp_path / "requests"
    log.write_text(json.dumps(entries))
    spec = tmp_path / "published"
    spec.write_text(
        json.dumps({"openapi": "3.1.0", "paths": {"/items/{id}": {"get": {}}}})
    )
    har = tmp_path / "browser"
    har.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {
                                "method": "GET",
                                "url": "https://api.example.test/v1/browser-unknown",
                            }
                        }
                    ]
                }
            }
        )
    )
    cmd = [
        sys.executable,
        "-m",
        "oidome",
        "client",
        "--openapi",
        str(spec),
        "--har",
        str(har),
        "--api-base",
        "https://api.example.test/v1",
        "--request-log",
        str(log),
        "--project",
        "demo-shop",
        "--service",
        "us-central1/web",
    ]
    for as_json in (True, False):
        result = subprocess.run(
            cmd + (["--json"] if as_json else []),
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert result.returncode == 0, result.stderr
        assert all(
            unsafe not in result.stdout + result.stderr
            for unsafe in (
                "hidden-owner",
                "other-owner",
                "private-fixture",
                "192.0.2.55",
                "browser-unknown",
            )
        )
        if as_json:
            report = json.loads(result.stdout)
            assert report["log_matched"] == [
                {"path_item": 1, "method": "GET", "requests": 1, "status": 200},
                {"path_item": 1, "method": "GET", "requests": 1, "status": 403},
            ]
            assert report["log_unmatched"] == [
                {"log_entry": 3, "method": "GET", "status": 200},
                {"log_entry": 4, "method": "GET", "status": 404},
            ]
            assert report["unmatched"] == [{"har_entry": 1, "method": "GET"}]
            assert report["coverage"]["request_log"] == {
                "gaps": [],
                "entries_checked": 6,
                "scoped_request_rows": 5,
                "outside_scope_rows": 1,
                "unclassified_rows": 0,
                "unusable_scoped_rows": 0,
                "outside_api_base_rows": 1,
                "api_base_rows": 4,
            }
        else:
            assert "Check service log entry 3 — HTTP 200" in result.stdout
            assert "Check HAR entry 1" in result.stdout

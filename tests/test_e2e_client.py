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

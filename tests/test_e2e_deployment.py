import json
import subprocess
import sys


def test_real_cli_finds_deployed_package_after_traffic_shift(tmp_path):
    service = "projects/demo/locations/east1/services/shop"
    service_file = tmp_path / "service.json"
    rev_file = tmp_path / "revisions.json"
    scan_file = tmp_path / "scan.json"
    digest = "sha256:" + "1" * 64
    revisions = [
        {
            "name": service + "/revisions/web-old",
            "serviceAccount": "old@example.test",
            "containers": [{"image": "example.test/old@" + digest}],
        },
        {
            "name": service + "/revisions/web-new",
            "serviceAccount": "new@example.test",
            "containers": [{"image": "example.test/new@sha256:" + "2" * 64}],
        },
    ]
    rev_file.write_text(json.dumps({"revisions": revisions}))
    scan_file.write_text(
        json.dumps(
            {
                "source": {"type": "image", "target": {"manifestDigest": digest}},
                "matches": [
                    {
                        "vulnerability": {"id": "CVE-2099-1234"},
                        "artifact": {"name": "toy-lib", "version": "1"},
                    }
                ],
            }
        )
    )

    def review(traffic):
        service_file.write_text(
            json.dumps({"name": service, "trafficStatuses": traffic})
        )
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "oidome",
                "deployment",
                "--service",
                str(service_file),
                "--revisions",
                str(rev_file),
                "--image-scan",
                str(scan_file),
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert result.returncode in (0, 1), result.stderr
        return json.loads(result.stdout)

    new = {"revision": "web-new", "percent": 100}
    first = review([new])
    assert first["coverage"]["image_scan"] == "incomplete"
    second = review([{**new, "percent": 90}, {"revision": "web-old", "percent": 10}])
    assert second["evidence"]["image_scan"]["image_digest"] == digest
    assert second["evidence"]["image_scan"]["rows"][0]["advisory"] == "CVE-2099-1234"
    assert (
        next(
            t["traffic_percent"]
            for t in second["traffic_targets"]
            if digest in t["image_digests"]
        )
        == 10
    )

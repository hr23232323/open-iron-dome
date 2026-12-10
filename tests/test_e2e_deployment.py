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


def test_modeled_firewall_and_load_balancing_hops_stay_in_their_trace(tmp_path):
    service = "projects/demo/locations/east1/services/shop"
    root = "projects/demo"
    neg = root + "/regions/east1/networkEndpointGroups/shop-neg"
    fw = root + "/global/firewalls/internal-shop"
    forwarding = root + "/global/forwardingRules/frontend"
    backend = root + "/regions/east1/backendServices/shop"

    def firewall(uri):
        return {"state": "APPLY_INGRESS_FIREWALL_RULE", "firewall": {"uri": uri}}

    def trace(steps):
        return {
            "endpointInfo": {
                "sourceIp": "192.0.2.2",
                "destinationIp": "198.51.100.2",
                "destinationPort": 443,
                "protocol": "TCP",
            },
            "steps": steps,
        }

    delivery = {
        "state": "DELIVER",
        "deliver": {"target": "SERVERLESS_NEG", "resourceUri": neg},
    }
    traces = [
        trace(
            [
                firewall(root + "/global/firewalls/unrelated-path"),
                {
                    "state": "DELIVER",
                    "deliver": {
                        "target": "SERVERLESS_NEG",
                        "resourceUri": neg + "-other",
                    },
                },
            ]
        ),
        trace(
            [
                firewall(fw),
                {
                    "state": "APPLY_FORWARDING_RULE",
                    "forwardingRule": {"uri": forwarding},
                },
                {
                    "state": "ANALYZE_LOAD_BALANCER_BACKEND",
                    "loadBalancerBackendInfo": {
                        "backendServiceUri": backend,
                        "networkEndpointGroupUri": neg,
                    },
                },
                delivery,
            ]
        ),
        trace([firewall(root + "/global/firewalls/another-route"), delivery]),
    ]
    inputs = {
        "service": {
            "name": service,
            "trafficStatuses": [{"revision": "shop-1", "percent": 100}],
        },
        "revisions": [
            {
                "name": service + "/revisions/shop-1",
                "serviceAccount": "run@example.test",
                "containers": [{"image": "example.test/shop@sha256:" + "1" * 64}],
            }
        ],
        "neg": {
            "name": "shop-neg",
            "selfLink": "https://www.googleapis.com/compute/v1/" + neg,
            "networkEndpointType": "SERVERLESS",
            "cloudRun": {"service": "shop"},
        },
        "connectivity": {
            "reachabilityDetails": {"result": "REACHABLE", "traces": traces}
        },
    }

    def run(expected):
        args = [sys.executable, "-m", "oidome", "deployment", "--json"]
        for key, value in inputs.items():
            path = tmp_path / (key + ".json")
            path.write_text(json.dumps(value))
            args.extend(["--" + key, str(path)])
        result = subprocess.run(args, capture_output=True, text=True, timeout=10)
        assert result.returncode == expected, result.stderr
        assert (
            "unrelated-path" not in result.stdout
            and "SECRET_FIXTURE" not in result.stdout
        )
        return json.loads(result.stdout)

    report = run(0)
    first, second = report["evidence"]["connectivity"]["rows"]
    assert first["trace_index"] == 1 and second["trace_index"] == 2
    assert first["test_overall_configuration_result"] == "REACHABLE"
    assert first["serverless_neg"] == neg
    assert [
        (h["state"], h.get("uri", h.get("backendServiceUri")))
        for h in first["modeled_hops"]
    ] == [
        ("APPLY_INGRESS_FIREWALL_RULE", fw),
        ("APPLY_FORWARDING_RULE", forwarding),
        ("ANALYZE_LOAD_BALANCER_BACKEND", backend),
    ]
    assert second["modeled_hops"] == [
        dict(
            state="APPLY_INGRESS_FIREWALL_RULE",
            uri=root + "/global/firewalls/another-route",
        )
    ]

    traces[1]["steps"][:0] = [firewall(fw)] * 20 + [firewall(fw + "?SECRET_FIXTURE")]
    report = run(1)
    first, second = report["evidence"]["connectivity"]["rows"]
    assert len(first["modeled_hops"]) == 20 and first["hops_omitted"] == 3
    assert first["hops_unverified"] == 1 and second["hops_unverified"] == 0
    assert report["coverage"]["connectivity"] == "incomplete"

    inputs["neg"]["cloudRun"]["urlMask"] = "<service>.example.test"
    report = run(1)
    assert "connectivity" not in report["evidence"]
    assert (
        report["coverage"]["neg"] == report["coverage"]["connectivity"] == "incomplete"
    )

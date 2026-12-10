import argparse
import json

import pytest

from oidome import deployment

SVC = "projects/toy/locations/east1/services/shop"
REV = SVC + "/revisions/shop-1"
DIGEST = "sha256:" + "1" * 64
OTHER = "sha256:" + "2" * 64
ACTOR = "deploy@example.test"
ACCOUNT = "runtime@toy.iam.gserviceaccount.com"


def run_review(tmp_path, **exports):
    parser = argparse.ArgumentParser()
    deployment.add_parser(parser.add_subparsers())
    args = ["deployment"]
    for key, value in exports.items():
        path = tmp_path / (key + ".json")
        path.write_text(json.dumps(value))
        args.extend(["--" + key.replace("_", "-"), str(path)])
    return deployment.analyze(parser.parse_args(args))


@pytest.fixture
def inputs():
    service = {
        "name": SVC,
        "generation": "18",
        "uid": "c258ac26-8924-43bc-a37f-741a0702b980",
        "latestReadyRevision": "shop-2",
        "template": {"serviceAccount": "next@example.test"},
        "trafficStatuses": [
            {"revision": "shop-1", "percent": 20},
            {"revision": "shop-2", "percent": 80},
            {"revision": "shop-old", "tag": "preview"},
        ],
    }
    revisions = []
    for name, digest in (("shop-1", DIGEST), ("shop-2", OTHER), ("shop-old", OTHER)):
        revisions.append(
            {
                "name": SVC + "/revisions/" + name,
                "serviceAccount": ACCOUNT,
                "containers": [{"image": "images.example.test/cart@" + digest}],
            }
        )
    return {"service": service, "revisions": {"revisions": revisions}}


def test_deployment_keeps_split_and_tagged_revision(tmp_path, inputs):
    report = run_review(tmp_path, **inputs)
    assert not report["errors"]
    assert report["coverage"]["sbom"] == "not_supplied"
    assert [v["traffic_percent"] for v in report["traffic_targets"]] == [20, 80, 0]
    assert report["traffic_targets"][-1]["tagged"]
    assert report["traffic_targets"][0]["identity"] == ACCOUNT
    assert "next@example.test" not in json.dumps(report)


def test_no_guess_for_unresolved_revision_identity_or_image(tmp_path, inputs):
    revisions = inputs["revisions"]["revisions"]
    revisions[1]["containers"][0]["image"] = "images.example.test/cart:fixed"
    del revisions[0]
    report = run_review(
        tmp_path,
        **inputs,
        image_scan={
            "source": {"type": "image", "target": {"imageID": DIGEST}},
            "matches": [],
        },
    )
    assert report["coverage"]["revisions"] == "incomplete"
    assert report["coverage"]["image_scan"] == "incomplete"
    assert report["traffic_targets"][0]["identity"] is None
    assert report["traffic_targets"][1]["image_digests"] == []


def test_serving_image_only_and_bounded_values(tmp_path, inputs):
    artifact = {"name": "lib-toy", "version": "1.4", "secret": "MUST_STAY_LOCAL"}
    sbom = {
        "source": {"type": "image", "metadata": {"manifestDigest": DIGEST}},
        "artifacts": [artifact],
    }
    scan = {
        "source": {"type": "image", "target": {"manifestDigest": DIGEST}},
        "matches": [{"artifact": artifact, "vulnerability": {"id": "CVE-2099-1234"}}],
    }
    stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://slsa.dev/provenance/v1",
        "subject": [{"digest": {"sha256": DIGEST[7:]}}],
        "predicate": {
            "buildDefinition": {
                "resolvedDependencies": [
                    {
                        "uri": "git+https://private.example.test/repo",
                        "digest": {"gitCommit": "f" * 40},
                    }
                ]
            }
        },
    }
    report = run_review(tmp_path, **inputs, sbom=sbom, image_scan=scan, provenance=stmt)
    assert report["evidence"]["sbom"]["rows"] == [
        {"package": "lib-toy", "version": "1.4"}
    ]
    assert report["evidence"]["image_scan"]["rows"][0]["advisory"] == "CVE-2099-1234"
    assert report["evidence"]["provenance"]["rows"][0]["material_git_commits"] == [
        "f" * 40
    ]
    assert "MUST_STAY_LOCAL" not in json.dumps(report)
    assert "private.example.test" not in json.dumps(report)
    sbom["source"]["metadata"]["manifestDigest"] = "sha256:" + "3" * 64
    assert run_review(tmp_path, **inputs, sbom=sbom)["coverage"]["sbom"] == "incomplete"


def test_service_scoped_grant_modelled_connection_and_audit(tmp_path, inputs):
    iam = {
        "results": [
            {
                "resource": "//storage.googleapis.com/cart-invoices",
                "policy": {
                    "bindings": [
                        {
                            "role": "roles/storage.objectViewer",
                            "members": ["serviceAccount:" + ACCOUNT],
                            "condition": {"expression": "MUST_STAY_LOCAL"},
                        },
                        {"role": "roles/owner", "members": ["user:other@example.test"]},
                    ]
                },
            }
        ]
    }
    network = {
        "reachabilityDetails": {
            "result": "REACHABLE",
            "traces": [
                {
                    "endpointInfo": {
                        "sourceIp": "192.0.2.1",
                        "destinationIp": "203.0.113.1",
                        "destinationPort": 443,
                        "protocol": "TCP",
                    },
                    "steps": [
                        {
                            "state": "ARRIVE_AT_CLOUD_RUN_REVISION",
                            "cloudRunRevision": {"serviceUri": SVC},
                        }
                    ],
                }
            ],
        }
    }
    audit = [
        {
            "timestamp": "2026-01-01T01:00:00Z",
            "logName": "projects/toy/logs/cloudaudit.googleapis.com%2Factivity",
            "operation": {"last": True},
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "resourceName": SVC,
                "serviceName": "run.googleapis.com",
                "methodName": "google.cloud.run.v2.Services.UpdateService",
                "authenticationInfo": {"principalEmail": ACTOR},
                "response": {
                    k: inputs["service"][k] for k in ("uid", "name", "generation")
                },
            },
        }
    ]
    report = run_review(tmp_path, **inputs, iam=iam, connectivity=network, audit=audit)
    assert not report["errors"]
    [grant] = report["evidence"]["iam"]["rows"]
    assert grant["conditional"]
    assert grant["example_permission"] == "storage.objects.get"
    [path] = report["evidence"]["connectivity"]["rows"]
    assert path["destination_ip"] == "203.0.113.1" and path["port"] == 443
    [change] = report["evidence"]["audit"]["rows"]
    assert change["principal"] == ACTOR and change["generation_match"]
    assert "MUST_STAY_LOCAL" not in json.dumps(report)
    audit[0]["protoPayload"]["response"]["generation"] = "17"
    network["reachabilityDetails"]["traces"][0]["steps"][0]["cloudRunRevision"][
        "serviceUri"
    ] += "-other"
    report = run_review(tmp_path, **inputs, connectivity=network, audit=audit)
    assert report["coverage"]["connectivity"] == "incomplete"
    assert not report["evidence"]["audit"]["rows"][0]["generation_match"]


@pytest.mark.parametrize(
    "change", ["partial", "duplicate", "cross-scope", "reconciling", "allocation"]
)
def test_untrusted_exports_fail_closed(tmp_path, inputs, change):
    if change == "partial":
        inputs["revisions"]["nextPageToken"] = "MUST_STAY_LOCAL"
    elif change == "duplicate":
        inputs["revisions"]["revisions"].append(inputs["revisions"]["revisions"][0])
    elif change == "cross-scope":
        inputs["revisions"]["revisions"][0]["name"] = REV.replace("/toy/", "/other/")
    elif change == "reconciling":
        inputs["service"]["reconciling"] = True
    else:
        inputs["service"]["trafficStatuses"][0]["percent"] = True
    report = run_review(tmp_path, **inputs)
    assert report["errors"] and report["coverage"]["revisions"] == "incomplete"
    assert "MUST_STAY_LOCAL" not in json.dumps(report)


def test_reader_rejects_symlink_and_repeated_keys(tmp_path):
    path = tmp_path / "private.json"
    path.write_text('{"name":"a","name":"b"}')
    link = tmp_path / "link"
    link.symlink_to(path)
    with pytest.raises(deployment.Gap):
        deployment.load(link)
    with pytest.raises(deployment.Gap):
        deployment.load(path)


def test_dns_requires_scoped_address_and_audience_requires_confirmed_finding(
    tmp_path, inputs
):
    network = {
        "reachabilityDetails": {
            "result": "REACHABLE",
            "traces": [
                {
                    "endpointInfo": {
                        "sourceIp": "192.0.2.1",
                        "destinationIp": "203.0.113.1",
                        "destinationPort": 443,
                        "protocol": "TCP",
                    },
                    "steps": [
                        {
                            "state": "ARRIVE_AT_CLOUD_RUN_REVISION",
                            "cloudRunRevision": {"serviceUri": SVC},
                        }
                    ],
                }
            ],
        }
    }
    dns = {
        "rrsets": [
            {"type": "A", "name": "cart.example.test.", "rrdatas": ["203.0.113.1"]},
            {
                "type": "TXT",
                "name": "cart.example.test.",
                "rrdatas": ["NEVER_PRINT_THIS"],
            },
        ]
    }
    rule = "gcp.cloud-run.unrestricted-invoker"
    snapshot = {
        "schema_version": 2,
        "project": "toy",
        "coverage": {"status": "complete"},
        "checks": [rule],
        "findings_omitted": 0,
        "findings": [
            {
                "rule": rule,
                "id": f"{rule}:{SVC}",
                "resource": SVC,
                "provider": "gcp",
                "intentional": True,
                "severity": "info",
                "evidence": {"ingress": "all", "audience": "anonymous"},
            }
        ],
    }
    report = run_review(
        tmp_path, **inputs, dns=dns, connectivity=network, exposure=snapshot
    )
    assert not report["errors"]
    assert report["evidence"]["dns"]["rows"] == [
        {"dns_name": "cart.example.test.", "same_destination_ip": "203.0.113.1"}
    ]
    assert report["evidence"]["exposure"]["rows"] == [
        {"configured_audience_at_scan": "anonymous"}
    ]
    assert "NEVER_PRINT_THIS" not in json.dumps(report)
    snapshot["findings"] = []
    report = run_review(tmp_path, **inputs, dns=dns, exposure=snapshot)
    assert report["coverage"]["dns"] == report["coverage"]["exposure"] == "incomplete"

"""Only synthetic lockfiles, image digests and deployment artifacts."""

import json
import subprocess
import sys

import pytest

from oidome import artifact_repo

OLD = "sha256:" + "a" * 64
NEW = "sha256:" + "b" * 64


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


def test_origin_and_ecosystem_controls(tmp_path):
    (tmp_path / "uv.lock").write_text(
        '[[package]]\nname = "billing_core"\nversion = "2.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        '[[package]]\nname = "private"\nversion = "1.0"\n'
        'source = { registry = "https://private.example.test/simple" }\n'
    )

    def pkg(kind, name, version, purl=None):
        return {"type": kind, "name": name, "version": version, "purl": purl}

    report = {
        "artifacts": [
            pkg("python", "Billing.Core", "1.0", "pkg:pypi/billing-core@1.0"),
            pkg("deb", "billing-core", "1.0", "pkg:deb/debian/billing-core@1.0"),
            pkg("npm", "billing-core", "1.0", "pkg:pypi/billing-core@1.0"),
            pkg("python", "billing-core", "2.0", "pkg:pypi/typo@2.0"),
            pkg("python", "billing-core", "2.0", "pkg:pypi/billing-core@3.0"),
            pkg(
                "python",
                "billing-core",
                "2.0",
                "pkg:pypi/billing-core@2.0?repository_url=hidden",
            ),
            pkg(None, "billing-core", "1.0"),
            pkg("python", "private", "2.0"),
        ]
    }
    packages, skipped = artifact_repo.image_packages(report, "sbom")
    result, gaps = artifact_repo.compare(
        tmp_path, {"sbom": (OLD, packages, skipped)}, {}, 200
    )
    assert skipped == {
        "invalid_identity": 4,
        "outside_ecosystems": 1,
        "qualified_source": 1,
    }
    assert result["rows"][0]["package"] == "billing-core"
    assert result["rows"][0]["candidate_pins"] == [
        {"lockfile": "uv.lock", "version": "2.0", "registry_origin": "public_pypi"}
    ]
    assert result["rows"][0]["origin_match"] == "unverified"
    assert result["rows"][1]["comparison"] == "no_pin_observed"
    assert result["rows"][1]["candidate_pins"] == []
    assert len(result["lockfile_errors"]) == 1
    assert "private.example.test" not in str(result)
    assert "hidden" not in str(result)
    assert gaps


def test_npm_alias_and_independent_candidates(tmp_path):
    write(
        tmp_path / "app" / "package-lock.json",
        {
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/alias": {
                    "name": "@toy/billing",
                    "version": "1.2.3",
                    "resolved": "https://private.example.test/mirror.tgz",
                },
                "node_modules/trans/node_modules/@toy/billing": {"version": "1.2.4"},
            },
        },
    )
    (tmp_path / "future").mkdir()
    (tmp_path / "future" / "yarn.lock").write_text("")
    data = {
        "artifacts": [
            {
                "name": "@toy/billing",
                "version": "1.2.3",
                "purl": "pkg:npm/%40toy/billing@1.2.3",
            }
        ]
    }
    coordinates, skipped = artifact_repo.image_packages(data, "sbom")
    report, gaps = artifact_repo.compare(
        tmp_path, {"sbom": (OLD, coordinates, skipped)}, {}, 10
    )
    [row] = report["rows"]
    assert row["comparison"] == "multiple_locked_versions"
    assert {p["version"] for p in row["candidate_pins"]} == {"1.2.3", "1.2.4"}
    assert {p["registry_origin"] for p in row["candidate_pins"]} == {"unverified"}
    assert "private.example.test" not in str(report)
    assert report["lockfile_errors"][0]["resource"] == "future/yarn.lock"
    assert gaps


@pytest.mark.parametrize("reports", [[], ["other"]])
def test_cli_missing_or_unrelated_image_report(tmp_path, reports):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "requirements.txt").write_text("invoice==2.0\n")
    resource = "projects/demo/locations/east1/services/shop"
    svc = tmp_path / "service.json"
    rev = tmp_path / "revisions.json"
    write(
        svc,
        {"name": resource, "trafficStatuses": [{"revision": "old", "percent": 100}]},
    )
    write(
        rev,
        [
            {
                "name": resource + "/revisions/old",
                "serviceAccount": "old@example.test",
                "containers": [{"image": "example.test/shop@" + OLD}],
            }
        ],
    )
    args = ["--service", svc, "--revisions", rev, "--repo", root, "--json"]
    if reports:
        sbom = tmp_path / "sbom.json"
        write(
            sbom,
            {
                "source": {"type": "image", "metadata": {"manifestDigest": NEW}},
                "artifacts": [],
            },
        )
        args.extend(["--sbom", sbom])
    result, report = run_cli(args)
    assert result.returncode == 1
    assert report["coverage"]["repo"] == "incomplete"
    assert report["evidence"]["repo"]["rows"] == []
    assert report["evidence"]["repo"]["unchecked_image_digests"] == [OLD]


def run_cli(args):
    result = subprocess.run(
        [sys.executable, "-m", "oidome", "deployment", *map(str, args)],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode in (0, 1), result.stderr
    return result, json.loads(result.stdout)


def test_actual_rollout_and_checkout_through_cli(tmp_path):
    resource = "projects/demo/locations/east1/services/shop"
    root = tmp_path / "repo"
    root.mkdir()
    lock = root / "requirements.txt"
    lock.write_text("invoice-lib==1.0\n")
    svc, rev, scan, sbom = (
        tmp_path / (n + ".json") for n in ("service", "revisions", "scan", "sbom")
    )
    write(
        svc,
        {
            "name": resource,
            "trafficStatuses": [
                {"revision": "old", "tag": "preview", "percent": 0},
                {"revision": "new", "percent": 100},
            ],
        },
    )
    write(
        rev,
        [
            {
                "name": resource + "/revisions/" + name,
                "serviceAccount": "app@example.test",
                "containers": [{"image": "example.test/web@" + digest}],
            }
            for name, digest in (("old", OLD), ("new", NEW))
        ],
    )
    pkg = {"name": "invoice-lib", "version": "1.0", "type": "python"}
    write(
        scan,
        {
            "source": {"type": "image", "target": {"manifestDigest": OLD}},
            "matches": [{"artifact": pkg, "vulnerability": {"id": "CVE-2099-1111"}}],
        },
    )
    write(
        sbom,
        {
            "source": {"type": "image", "metadata": {"manifestDigest": NEW}},
            "artifacts": [
                {**pkg, "version": "2.0", "type": "python"},
                {**pkg, "type": "rpm"},
            ],
        },
    )
    args = [
        "--service",
        svc,
        "--revisions",
        rev,
        "--image-scan",
        scan,
        "--sbom",
        sbom,
        "--repo",
        root,
        "--json",
    ]
    result, report = run_cli(args)
    assert result.returncode == 0, report["errors"]
    joined = report["evidence"]["repo"]
    old, new = joined["rows"]
    assert old["comparison"] == "same_version_string"
    assert new["comparison"] == "different_version_string"
    assert old["advisory"] == "CVE-2099-1111"
    assert joined["images"][0]["traffic_targets"] == [
        {"revision": resource + "/revisions/old", "traffic_percent": 0, "tagged": True}
    ]
    assert joined["images"][1]["traffic_targets"][0]["traffic_percent"] == 100
    assert joined["images"][1]["package_rows_skipped"]["outside_ecosystems"] == 1
    lock.write_text("invoice-lib==2.0\n")
    _, changed = run_cli(args)
    old, new = changed["evidence"]["repo"]["rows"]
    assert old["advisory"] == "CVE-2099-1111" and old["image_digest"] == OLD
    assert old["comparison"] == "different_version_string"
    assert new["comparison"] == "same_version_string"
    # Losing the report for even the 0% tagged revision must remain visible.
    _, missing = run_cli(args[:4] + args[6:])
    assert missing["coverage"]["repo"] == "incomplete"
    assert missing["evidence"]["repo"]["unchecked_image_digests"] == [OLD]

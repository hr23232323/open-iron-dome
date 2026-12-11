"""End-to-end tests: the real CLI in a subprocess, against a fake gcloud.

Each test builds a made-up cloud with tests/fake_cloud.py, scans it, and often
changes the cloud and scans again. tests/test_cli.py covers the rules one by
one in-process. These tests cover the whole path: arguments, processes, exit
codes and what a change in the cloud does to the report.
"""

import fcntl
import itertools
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fake_cloud import FakeCloud
from test_repo import ADVISORIES, advisory, copy_repo, edit_lock, git, init_repo

from oidome import gcloud, scanner

SCAN_SHOP = ("--project", "demo-shop", "--json")
ADA = "user:ada@example.test"
MUTATING = {
    "create",
    "delete",
    "update",
    "set-iam-policy",
    "add-iam-policy-binding",
    "remove-iam-policy-binding",
    "deploy",
    "enable",
    "disable",
}


def small_app(tmp_path):
    """A small app the way an indie developer might run it. It has 7 findings.

    Two public services run as the default compute account, which has Editor.
    A private worker runs as its own account. A deployer account has a key.
    """
    cloud = FakeCloud(tmp_path)
    shop = cloud.project("demo-shop")
    shop.service("web", public=True, account=shop.default_compute_account)
    shop.service("api", public=True, account=shop.default_compute_account)
    shop.service("worker", account=shop.account("worker"))
    shop.grant("roles/editor", f"serviceAccount:{shop.default_compute_account}")
    shop.grant("roles/owner", ADA)
    # Google's own agent has Editor on every project. The scanner skips it.
    agent = f"serviceAccount:{shop.number}@cloudservices.gserviceaccount.com"
    shop.grant("roles/editor", agent)
    key = shop.key("deployer", created="2024-11-16T05:00:00Z")
    return cloud, shop, key


def changed(before, after):
    """The finding IDs that appeared between two scans, and those that went."""
    return (
        after.finding_ids - before.finding_ids,
        before.finding_ids - after.finding_ids,
    )


def test_small_app_reports_exactly_its_findings(tmp_path):
    cloud, shop, key = small_app(tmp_path)
    result = cloud.scan("--project", "demo-shop", "--json")
    assert result.exit_code == 0
    # Spelled out in full once, because other tools compare scans by these IDs.
    web = "projects/demo-shop/locations/us-central1/services/web"
    api = "projects/demo-shop/locations/us-central1/services/api"
    deployer = "deployer@demo-shop.iam.gserviceaccount.com"
    compute = "serviceAccount:100000000001-compute@developer.gserviceaccount.com"
    members = "gcp.iam.broad-project-role:projects/demo-shop/members"
    assert result.severities == {
        f"gcp.cloud-run.unrestricted-invoker:{web}": "info",
        f"gcp.cloud-run.unrestricted-invoker:{api}": "info",
        f"gcp.cloud-run.public-broad-identity:{web}": "high",
        f"gcp.cloud-run.public-broad-identity:{api}": "high",
        "gcp.iam.user-managed-key:projects/demo-shop/serviceAccounts/"
        f"{deployer}/keys/{key['id']}": "info",
        f"{members}/user:ada@example.test/roles/owner": "info",
        f"{members}/{compute}/roles/editor": "info",
    }
    assert result.report["coverage"] == {
        "status": "complete",
        "listed": 3,
        "checked": 3,
        "errors": [],
        "errors_omitted": 0,
        "api_enabled": True,
        "service_accounts": {"listed": 3, "checked": 3},
        "project_policy_read": True,
    }


# Read-only proof


def test_a_scan_of_every_project_only_reads(tmp_path):
    cloud, _, _ = small_app(tmp_path)
    cloud.project("demo-blog").service("site", public=True)
    result = cloud.scan("--all-projects", "--json")
    assert result.exit_code == 0
    used = set()
    for argv in result.log:
        words = [arg for arg in argv if not arg.startswith("--")]
        command = [
            allowed
            for allowed in gcloud.ALLOWED
            if tuple(words[: len(allowed)]) == allowed
        ]
        assert command, argv
        used.update(command)
        assert "--quiet" in argv
        for arg in argv:
            # Whole words only: "disabled" in a --format list is not "disable".
            assert not MUTATING & set(re.split(r"[^a-z-]+", arg.lstrip("-"))), argv
    # The scan was wide enough to use every command OIDome is allowed to run.
    assert used == gcloud.ALLOWED


def test_all_projects_leaves_out_projects_that_are_not_active(tmp_path):
    cloud, _, _ = small_app(tmp_path)
    cloud.project("demo-old", active=False).service("site", public=True)
    result = cloud.scan("--all-projects", "--json")
    assert result.exit_code == 0
    assert [report["project"] for report in result.report["projects"]] == ["demo-shop"]
    assert not any("demo-old" in arg for argv in result.log for arg in argv)


def test_an_app_scan_reads_only_the_services_it_was_asked_about(tmp_path):
    cloud, shop, _ = small_app(tmp_path)
    result = cloud.scan(*SCAN_SHOP, "--service", "web", "--service", "worker")
    assert result.exit_code == 0
    assert result.finding_ids == {shop.exposure_id("web"), shop.identity_id("web")}
    coverage = result.report["coverage"]
    assert (coverage["listed"], coverage["checked"]) == (2, 2)
    assert coverage["service_accounts"] is None
    # The filter has spaces in it, and still reaches gcloud as one argument.
    [listing] = [argv for argv in result.log if argv[:3] == ["run", "services", "list"]]
    assert "--filter=metadata.name=web OR metadata.name=worker" in listing
    policy_reads = [
        argv[3]
        for argv in result.log
        if argv[:3] == ["run", "services", "get-iam-policy"]
    ]
    assert sorted(policy_reads) == ["web", "worker"]
    assert not any(argv[0] == "iam" for argv in result.log)


# Change detection: each change moves exactly the finding IDs it should


def test_a_service_made_public_adds_its_exposure_finding(tmp_path):
    cloud, shop, _ = small_app(tmp_path)
    before = cloud.scan(*SCAN_SHOP)
    shop.make_public("worker")
    after = cloud.scan(*SCAN_SHOP)
    assert changed(before, after) == ({shop.exposure_id("worker")}, set())


def test_a_service_made_private_still_has_a_broad_identity(tmp_path):
    cloud, shop, _ = small_app(tmp_path)
    before = cloud.scan(*SCAN_SHOP)
    shop.make_private("web")
    after = cloud.scan(*SCAN_SHOP)
    gone = {shop.exposure_id("web"), shop.identity_id("web")}
    assert changed(before, after) == ({shop.private_identity_id("web")}, gone)


@pytest.mark.parametrize("app_scan", [False, True])
def test_worker_env_and_identity_survive_independent_policy_failures(
    tmp_path, app_scan
):
    cloud = FakeCloud(tmp_path)
    shop = cloud.project("demo-shop")
    planted = "synthetic-value-must-never-appear"
    reference = {"secretKeyRef": {"name": "fixture", "key": "latest"}}
    shop.service(
        "worker",
        env=[
            {"name": "STRIPE_SECRET_KEY", "value": planted},
            {"name": "NEXT_PUBLIC_API_KEY", "value": planted},
            {"name": "PORT", "value": "8080"},
            {"name": "DB_PASSWORD", "valueFrom": reference},
        ],
    )
    shop.service(
        "web", public=True, env=[{"name": "STRIPE_SECRET_KEY", "valueFrom": reference}]
    )
    shop.grant("roles/editor", f"serviceAccount:{shop.default_compute_account}")
    args = ["--project", shop.id]
    if app_scan:
        args.extend(["--service", "worker"])
    resource = "projects/demo-shop/locations/us-central1/services/worker"
    plain = f"gcp.cloud-run.plain-secret-env:{resource}/env/STRIPE_SECRET_KEY"
    identity = shop.private_identity_id("worker")
    cloud.record_intent(plain)
    cloud.record_intent(identity)
    scan = cloud.scan(*args, "--json")
    assert scan.exit_code == 0 and scan.report["coverage"]["project_policy_read"]
    findings = {f["id"]: f for f in scan.findings}
    assert {f["id"] for f in scan.findings if f["intentional"]} == {identity, plain}
    assert "intent_review" not in scan.report
    assert scan.severities[plain] == scan.severities[identity] == "medium"
    assert findings[plain]["evidence"] == {"variable_name": "STRIPE_SECRET_KEY"}
    assert findings[identity]["evidence"]["uses_default_compute_account"]
    if app_scan:
        assert scan.finding_ids == {plain, identity}
    else:
        assert scan.severities[shop.identity_id("web")] == "high"
        assert shop.private_identity_id("web") not in findings
        assert [
            f["id"]
            for f in scan.findings
            if f["rule"] == "gcp.cloud-run.plain-secret-env"
        ] == [plain]

    saved = cloud.scan(*args, "--json-file", "scan.json")
    assert saved.exit_code == 0
    assert "worker" in saved.stdout and "STRIPE_SECRET_KEY" in saved.stdout
    assert planted not in scan.stdout + scan.stderr + saved.stdout + saved.stderr
    assert planted not in (cloud.workdir / "scan.json").read_text()

    shop.deny("projects get-iam-policy")
    partial = cloud.scan(*args, "--json")
    assert partial.exit_code == 1
    assert partial.report["coverage"]["project_policy_read"] is False
    assert partial.report["coverage"]["status"] == "incomplete"
    assert plain in partial.finding_ids and identity not in partial.finding_ids
    if not app_scan:
        assert shop.exposure_id("web") in partial.finding_ids
    cloud.faults.clear()
    shop.deny("run services get-iam-policy", "worker")
    partial = cloud.scan(*args, "--json")
    assert partial.exit_code == 1 and partial.report["coverage"]["project_policy_read"]
    assert plain in partial.finding_ids and identity not in partial.finding_ids


def test_each_plain_secret_name_is_its_own_finding(tmp_path):
    cloud = FakeCloud(tmp_path)
    shop = cloud.project("demo-shop")
    names = [
        "AWS_CREDENTIAL",
        "APP_CREDENTIALS",
        "DB_PASSWD",
        "PRIVATE_PEM",
        "APP_DSN",
        "DATABASE_URL",
    ]
    others = ["TOKENIZER", "PUBLIC_KEY", "DSN_HOST", "IGNORE ME_KEY", "BAD-SECRET"]
    shop.service("worker", env=[{"name": n} for n in names + others])
    scan = cloud.scan(*SCAN_SHOP)
    assert [f["evidence"]["variable_name"] for f in scan.findings] == sorted(names)
    assert all(
        f["id"].endswith("/env/" + f["evidence"]["variable_name"])
        for f in scan.findings
    )
    for name in names:
        assert name in scan.stdout
    for name in others:
        assert name not in scan.stdout + scan.stderr


def test_each_secret_name_gets_its_own_decision(tmp_path):
    cloud = FakeCloud(tmp_path)
    shop = cloud.project("demo-shop")
    shop.service("web", env=[{"name": "ANALYTICS_KEY"}, {"name": "LLM_API_KEY"}])
    resource = "projects/demo-shop/locations/us-central1/services/web"
    public_token = f"gcp.cloud-run.plain-secret-env:{resource}/env/ANALYTICS_KEY"
    cloud.record_intent(public_token)
    scan = cloud.scan(*SCAN_SHOP, "--json")
    assert {f["id"]: f["intentional"] for f in scan.findings} == {
        public_token: True,
        f"gcp.cloud-run.plain-secret-env:{resource}/env/LLM_API_KEY": False,
    }


def test_moving_env_to_secret_manager_resolves_only_its_finding(tmp_path):
    cloud = FakeCloud(tmp_path)
    shop = cloud.project("demo-shop")
    variable = {"name": "STRIPE_SECRET_KEY", "value": "synthetic"}
    shop.service("worker", env=[variable])
    shop.grant("roles/editor", f"serviceAccount:{shop.default_compute_account}")
    before = cloud.scan(*SCAN_SHOP, "--json-file", "before.json")
    (secret,) = [
        f for f in before.findings if f["rule"] == "gcp.cloud-run.plain-secret-env"
    ]
    rules = {secret["rule"], "gcp.cloud-run.broad-identity"}
    new_ids = {secret["id"], shop.private_identity_id("worker")}
    legacy = before.report.copy()
    legacy["checks"] = [r for r in legacy["checks"] if r not in rules]
    legacy["findings"] = [f for f in legacy["findings"] if f["rule"] not in rules]
    (cloud.workdir / "legacy.json").write_text(json.dumps(legacy))
    _, added = cloud.diff("legacy.json", "before.json")
    assert {f["id"] for f in added["new_findings"] if f["first_observed"]} == new_ids
    _, unseen = cloud.diff("before.json", "legacy.json")
    assert {f["id"] for f in unseen["not_verified"]} == new_ids
    assert not unseen["resolved_findings"]

    variable.pop("value")
    variable["valueFrom"] = {"secretKeyRef": {"name": "fixture", "key": "latest"}}
    assert cloud.scan(*SCAN_SHOP, "--json-file", "after.json").exit_code == 0
    code, delta = cloud.diff("before.json", "after.json")
    assert code == 0 and not delta["new_findings"]
    assert [f["id"] for f in delta["resolved_findings"]] == [secret["id"]]


def test_a_new_key_adds_its_finding(tmp_path):
    cloud, shop, _ = small_app(tmp_path)
    before = cloud.scan(*SCAN_SHOP)
    new_key = shop.key("ci")
    after = cloud.scan(*SCAN_SHOP)
    assert changed(before, after) == ({shop.key_id(new_key)}, set())


@pytest.mark.parametrize(
    ("role", "severity", "label"),
    [
        ("roles/run.admin", "high", "run.admin"),
        ("roles/artifactregistry.admin", "high", "artifactregistry.admin"),
        ("roles/iam.serviceAccountUser", "high", "Service Account User"),
        ("roles/run.viewer", "info", "none"),
    ],
)
def test_a_key_on_an_admin_account_is_high(tmp_path, role, severity, label):
    cloud, shop, _ = small_app(tmp_path)
    key = shop.key("ci")
    shop.grant(role, f"serviceAccount:{key['account']}")
    scan = cloud.scan(*SCAN_SHOP, "--json")
    assert scan.severities[shop.key_id(key)] == severity
    table = cloud.scan("--project", "demo-shop").stdout.splitlines()
    assert any(line.lstrip().startswith("ci") and label in line for line in table)


def test_a_deleted_key_drops_its_finding(tmp_path):
    cloud, shop, key = small_app(tmp_path)
    before = cloud.scan(*SCAN_SHOP)
    shop.remove_key(key)
    after = cloud.scan(*SCAN_SHOP)
    assert changed(before, after) == (set(), {shop.key_id(key)})


def test_a_disabled_key_drops_its_finding(tmp_path):
    cloud, shop, key = small_app(tmp_path)
    before = cloud.scan(*SCAN_SHOP)
    shop.disable_key(key)
    after = cloud.scan(*SCAN_SHOP)
    assert changed(before, after) == (set(), {shop.key_id(key)})


def test_a_member_granted_owner_adds_an_access_finding(tmp_path):
    cloud, shop, _ = small_app(tmp_path)
    before = cloud.scan(*SCAN_SHOP)
    shop.grant("roles/owner", "user:grace@example.test")
    after = cloud.scan(*SCAN_SHOP)
    added = {shop.access_id("roles/owner", "user:grace@example.test")}
    assert changed(before, after) == (added, set())


def test_removing_editor_from_the_default_account_keeps_only_the_exposure(tmp_path):
    cloud, shop, _ = small_app(tmp_path)
    compute = f"serviceAccount:{shop.default_compute_account}"
    before = cloud.scan(*SCAN_SHOP)
    shop.revoke("roles/editor", compute)
    after = cloud.scan(*SCAN_SHOP)
    gone = {
        shop.identity_id("web"),
        shop.identity_id("api"),
        shop.access_id("roles/editor", compute),
    }
    assert changed(before, after) == (set(), gone)
    assert {shop.exposure_id("web"), shop.exposure_id("api")} <= after.finding_ids


# Failure honesty: a read that fails is reported, never passed off as "nothing"


def test_a_denied_policy_read_keeps_the_rest_and_names_what_was_missed(tmp_path):
    cloud, shop, _ = small_app(tmp_path)
    complete = cloud.scan(*SCAN_SHOP)
    shop.deny("run services get-iam-policy", "api")
    result = cloud.scan(*SCAN_SHOP)
    assert result.exit_code == 1
    unknown = {shop.exposure_id("api"), shop.identity_id("api")}
    assert changed(complete, result) == (set(), unknown)
    coverage = result.report["coverage"]
    assert (coverage["status"], coverage["listed"], coverage["checked"]) == (
        "incomplete",
        3,
        2,
    )
    [error] = coverage["errors"]
    assert error["resource"] == "projects/demo-shop/locations/us-central1/services/api"
    assert "Permission 'run.services.getIamPolicy' denied" in error["reason"]


def test_one_unreadable_project_leaves_the_others_complete(tmp_path):
    cloud, _, _ = small_app(tmp_path)
    blog = cloud.project("demo-blog")
    blog.service("site", public=True)
    cloud.project("demo-locked").deny()
    result = cloud.scan("--all-projects", "--json")
    assert result.exit_code == 1
    coverage = result.report["coverage"]
    assert (coverage["status"], coverage["listed"], coverage["checked"]) == (
        "incomplete",
        3,
        2,
    )
    assert result.project("demo-shop")["coverage"]["status"] == "complete"
    assert len(result.project("demo-shop")["findings"]) == 7
    assert result.project("demo-blog")["coverage"]["status"] == "complete"
    assert [item["id"] for item in result.project("demo-blog")["findings"]] == [
        blog.exposure_id("site")
    ]
    locked = result.project("demo-locked")
    assert locked["findings"] == []
    assert locked["coverage"]["status"] == "incomplete"
    assert locked["coverage"]["listed"] is None
    assert {error["resource"] for error in locked["coverage"]["errors"]} == {
        "demo-locked",
        "projects/demo-locked service accounts",
        "projects/demo-locked IAM policy",
    }


def test_a_project_with_cloud_run_off_is_a_complete_result(tmp_path):
    cloud = FakeCloud(tmp_path)
    cloud.project("demo-notes").turn_off_cloud_run()
    result = cloud.scan("--project", "demo-notes", "--json")
    assert result.exit_code == 0
    assert result.findings == []
    coverage = result.report["coverage"]
    assert coverage["status"] == "complete"
    assert coverage["api_enabled"] is False
    assert (coverage["listed"], coverage["checked"]) == (0, 0)


def test_a_gcloud_warning_makes_coverage_incomplete(tmp_path):
    cloud, shop, _ = small_app(tmp_path)
    complete = cloud.scan(*SCAN_SHOP)
    shop.warn("run services list")
    result = cloud.scan(*SCAN_SHOP)
    assert result.exit_code == 1
    assert result.finding_ids == complete.finding_ids
    assert result.report["coverage"]["status"] == "incomplete"
    [error] = result.report["coverage"]["errors"]
    assert error["resource"] == "demo-shop"
    assert "warned" in error["reason"]


# The intent file


def test_a_recorded_decision_marks_its_finding_intentional_next_time(tmp_path):
    cloud, shop, _ = small_app(tmp_path)
    first = cloud.scan(*SCAN_SHOP)
    assert not any(finding["intentional"] for finding in first.findings)
    cloud.record_intent(shop.exposure_id("web"), "the storefront is public")
    second = cloud.scan(*SCAN_SHOP)
    assert second.finding_ids == first.finding_ids
    decided = {
        finding["id"]: finding["intent_reason"]
        for finding in second.findings
        if finding["intentional"]
    }
    assert decided == {shop.exposure_id("web"): "the storefront is public"}
    assert "intent_review" not in second.report


def test_a_decision_about_a_deleted_key_is_listed_as_unmatched(tmp_path):
    cloud, shop, key = small_app(tmp_path)
    cloud.record_intent(shop.exposure_id("web"))
    cloud.record_intent(shop.key_id(key), "the deploy script uses it")
    assert "intent_review" not in cloud.scan(*SCAN_SHOP).report
    shop.remove_key(key)
    result = cloud.scan(*SCAN_SHOP)
    assert result.exit_code == 0
    assert result.report["intent_review"] == {
        "unmatched_lines": [2],
        "lines_omitted": 0,
    }


# Saving the report


def test_json_file_is_owner_only_and_the_text_report_still_prints(tmp_path):
    cloud, _, _ = small_app(tmp_path)
    result = cloud.scan("--project", "demo-shop", "--json-file", "out/report.json")
    assert result.exit_code == 0
    assert "Exposure and access · demo-shop" in result.stdout
    assert "7 findings: 7 need review, 0 intentional" in result.stdout
    saved = cloud.workdir / "out" / "report.json"
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600
    assert len(json.loads(saved.read_text())["findings"]) == 7


def test_overwriting_a_report_installs_a_private_copy(tmp_path):
    cloud, _, _ = small_app(tmp_path)
    saved = cloud.workdir / "scan.json"
    saved.write_text("old report")
    saved.chmod(0o644)
    previous = cloud.workdir / "previous.json"
    os.link(saved, previous)

    assert cloud.scan(*SCAN_SHOP, "--json-file", "scan.json").exit_code == 0
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600
    assert len(json.loads(saved.read_text())["findings"]) == 7
    assert previous.read_text() == "old report"


def test_report_output_rejects_a_symbolic_link(tmp_path):
    cloud, _, _ = small_app(tmp_path)
    target = cloud.workdir / "notes"
    target.write_text("keep this")
    link = cloud.workdir / "scan.json"
    link.symlink_to(target)

    result = cloud.scan("--project", "demo-shop", "--json-file", "scan.json")
    assert result.exit_code == 2
    assert link.is_symlink() and target.read_text() == "keep this"


# The fake itself

READS = {
    ("projects", "list"): [],
    ("projects", "get-iam-policy"): ["demo-shop"],
    ("run", "services", "list"): ["--project=demo-shop"],
    ("run", "services", "get-iam-policy"): [
        "web",
        "--region=us-central1",
        "--project=demo-shop",
    ],
    ("iam", "service-accounts", "list"): ["--project=demo-shop"],
    ("iam", "service-accounts", "keys", "list"): [
        "--iam-account=deployer@demo-shop.iam.gserviceaccount.com",
        "--project=demo-shop",
    ],
}


def test_two_scans_a_week_apart_say_exactly_what_changed(tmp_path):
    cloud, shop, key = small_app(tmp_path)
    scan = ("--project", "demo-shop", "--json-file")
    assert cloud.scan(*scan, "monday.json").exit_code == 0

    shop.make_private("api")
    shop.remove_key(key)
    new_key = shop.key("deployer", created="2025-03-02T10:00:00Z")
    shop.grant("roles/owner", "user:grace@example.test")
    assert cloud.scan(*scan, "friday.json").exit_code == 0

    exit_code, result = cloud.diff("monday.json", "friday.json")
    assert exit_code == 0 and result["conclusive"]
    assert {item["id"] for item in result["new_findings"]} == {
        shop.private_identity_id("api"),
        shop.key_id(new_key),
        shop.access_id("roles/owner", "user:grace@example.test"),
    }
    assert {item["id"] for item in result["resolved_findings"]} == {
        shop.exposure_id("api"),
        shop.identity_id("api"),
        shop.key_id(key),
    }
    assert result["not_verified"] == [] and result["unchanged"] == 4


def test_a_scan_that_could_not_see_does_not_call_anything_resolved(tmp_path):
    cloud, shop, key = small_app(tmp_path)
    scan = ("--project", "demo-shop", "--json-file")
    assert cloud.scan(*scan, "monday.json").exit_code == 0

    # On Friday the keys cannot be listed. The key may well still be there.
    shop.deny("iam service-accounts keys list")
    assert cloud.scan(*scan, "friday.json").exit_code == 1

    exit_code, result = cloud.diff("monday.json", "friday.json")
    assert exit_code == 1 and not result["conclusive"]
    assert result["resolved_findings"] == []
    missing = {item["id"]: item["reason"] for item in result["not_verified"]}
    assert missing == {shop.key_id(key): "coverage_incomplete"}


def test_the_fake_answers_every_allowed_read(tmp_path):
    # A command added to ALLOWED has to be taught to the fake as well.
    assert set(READS) == gcloud.ALLOWED
    cloud, _, _ = small_app(tmp_path)
    for command, rest in READS.items():
        result = cloud.gcloud(*command, *rest, "--format=json", "--quiet")
        assert result.exit_code == 0, result.stderr
        assert json.loads(result.stdout)


@pytest.mark.parametrize(
    "command",
    [
        ["run", "services", "delete", "web", "--project=demo-shop"],
        ["run", "deploy", "web", "--project=demo-shop"],
        ["projects", "add-iam-policy-binding", "demo-shop", "--role=roles/owner"],
        ["iam", "service-accounts", "keys", "create", "key.json"],
        ["auth", "print-access-token"],
    ],
)
def test_the_fake_refuses_and_logs_everything_else(tmp_path, command):
    cloud, _, _ = small_app(tmp_path)
    result = cloud.gcloud(*command, "--format=json", "--quiet")
    assert result.exit_code != 0
    assert result.stdout == ""
    assert "unsupported command" in result.stderr
    assert result.log == [[*command, "--format=json", "--quiet"]]


def test_the_fake_hides_google_managed_keys_only_when_asked_for_user_keys(tmp_path):
    # So a scanner that forgot --managed-by=user would report keys nobody made.
    cloud, _, _ = small_app(tmp_path)
    read = READS["iam", "service-accounts", "keys", "list"]
    every = cloud.gcloud(
        "iam", "service-accounts", "keys", "list", *read, "--format=json"
    )
    mine = cloud.gcloud(
        "iam",
        "service-accounts",
        "keys",
        "list",
        *read,
        "--managed-by=user",
        "--format=json",
    )
    assert [key["keyType"] for key in json.loads(every.stdout)] == [
        "SYSTEM_MANAGED",
        "USER_MANAGED",
    ]
    assert [key["keyType"] for key in json.loads(mine.stdout)] == ["USER_MANAGED"]


def repo_review(repo, state, *options, advisories=ADVISORIES):
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "oidome",
            "review",
            "--repo",
            str(repo),
            "--advisories",
            str(advisories.resolve()),
            "--state-dir",
            str(state),
            *options,
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        timeout=30,
    )


def fake_key(private_key="SYNTHETIC"):
    """A made-up service account key file, sized like a real one (about 2.3 KB)."""
    return json.dumps(
        {
            "type": "service_account",
            "project_id": "demo-shop",
            "private_key_id": "0" * 40,
            "private_key": private_key,
            "client_email": "deployer@demo-shop.iam.gserviceaccount.test",
            "padding": "x" * 2000,
        }
    )


@pytest.mark.parametrize("version", [2, 3, 4])
def test_tracked_secret_files(tmp_path, monkeypatch, version):
    repo = tmp_path / "service"
    config = repo / "config"
    config.mkdir(parents=True)
    marker = "SYNTHETIC-KEY-VALUE-NEVER-REPORT"
    for name in (
        ".env",
        ".env.example",
        ".env.sample",
        ".env.local.template",
        ".env.dist",
        "id_ed25519",
        "id_rsa",
        "id_ecdsa",
        "id_rsa.pub",
    ):
        (repo / name).write_text(marker)
    (config / ".env.production").write_text(marker)
    key = config / "deploy.json"
    key.write_text(fake_key(marker))
    (repo / "unrelated.json").write_text('{"private_key":"synthetic"}')
    (repo / "no-key.json").write_text('{"type":"service_account"}')
    # Cross the v4 one-byte prefix-removal boundary.
    (repo / ("a" * 140)).touch()
    init_repo(repo)
    if version == 3:
        git(repo, "update-index", "--skip-worktree", "no-key.json")
    git(repo, "update-index", "--index-version", str(version))
    assert int.from_bytes((repo / ".git/index").read_bytes()[4:8], "big") == version
    (config / ".env").write_text(marker)  # present but untracked

    fake_git = tmp_path / "git"
    fake_git.write_text('#!/bin/sh\ntouch "$GIT_CALLED"\nexit 97\n')
    fake_git.chmod(0o700)
    called = tmp_path / "called"
    monkeypatch.setenv("GIT_CALLED", str(called))
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    state = tmp_path / "state"
    review = repo_review(repo, state, "--json")
    assert marker not in review.stdout + review.stderr
    assert review.returncode == 0
    payload = json.loads(review.stdout)
    assert payload["status"] == "baseline"
    (saved,) = state.glob("repo-*.json")
    assert marker not in saved.read_text()
    report = payload["report"]
    assert {f["id"]: f["evidence"] for f in report["findings"]} == {
        "repo.secret-file:" + name: {"kind": kind}
        for name, kind in (
            (".env", "dotenv"),
            ("config/.env.production", "dotenv"),
            ("config/deploy.json", "gcp-service-account-key"),
            ("id_ecdsa", "ssh-private-key"),
            ("id_ed25519", "ssh-private-key"),
            ("id_rsa", "ssh-private-key"),
        )
    }
    assert all(f["severity"] == "high" for f in report["findings"])
    saved_scan = tmp_path / "scan.json"
    scan = subprocess.run(
        [
            sys.executable,
            "-m",
            "oidome",
            "scan",
            "--repo",
            str(repo),
            "--advisories",
            str(ADVISORIES),
            "--json-file",
            str(saved_scan),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert marker not in scan.stdout + scan.stderr + saved_scan.read_text()
    assert scan.returncode == 0 and "config/deploy.json" in scan.stdout

    # An unstaged deletion leaves the key in the index. Its contents are now
    # unknown, so review must not call the finding resolved.
    key.unlink()
    later = repo_review(repo, state, "--json")
    assert later.returncode == 1
    comparison = json.loads(later.stdout)["diff"]
    assert not comparison["resolved_findings"]
    assert "repo.secret-file:config/deploy.json" in [
        f["id"] for f in comparison["not_verified"]
    ]
    assert not called.exists()


def test_review_verifies_secret_file_removal(tmp_path):
    repo = tmp_path / "service"
    repo.mkdir()
    key = repo / "key.json"
    key.write_text(fake_key())
    init_repo(repo)
    state = tmp_path / "state"
    assert repo_review(repo, state, "--json").returncode == 0
    # A placeholder in the working copy does not change what was committed.
    key.write_text("{}")
    edited = repo_review(repo, state, "--json")
    assert edited.returncode == 1
    assert not json.loads(edited.stdout)["diff"]["resolved_findings"]
    index = repo / ".git/index"
    good = index.read_bytes()
    index.write_bytes(good[:-5])
    partial = repo_review(repo, state, "--json")
    assert partial.returncode == 1
    comparison = json.loads(partial.stdout)["diff"]
    assert not comparison["resolved_findings"]
    assert [f["id"] for f in comparison["not_verified"]] == [
        "repo.secret-file:key.json"
    ]
    index.write_bytes(good)
    git(repo, "rm", "--cached", "-f", "--", "key.json")
    assert key.exists()
    changed = repo_review(repo, state, "--json")
    assert changed.returncode == 0
    resolved = json.loads(changed.stdout)["diff"]["resolved_findings"]
    assert [f["id"] for f in resolved] == ["repo.secret-file:key.json"]


def write_npm_lock(path, version):
    path.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {"node_modules/left-padder": {"version": version}},
            }
        )
    )


def scan_npm_repo(repo):
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "oidome",
            "scan",
            "--repo",
            str(repo),
            "--advisories",
            str(ADVISORIES.resolve()),
            "--json",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result, json.loads(result.stdout)


@pytest.mark.parametrize(
    ("major", "package_version", "shrinkwrap_version", "source", "version"),
    [
        (11, "1.0.4", "1.1.0", "npm-shrinkwrap.json", "1.1.0"),
        (12, "1.0.4", "1.1.0", "package-lock.json", "1.0.4"),
        (11, None, "1.1.0", "npm-shrinkwrap.json", "1.1.0"),
        (12, "1.0.4", None, "package-lock.json", "1.0.4"),
        (11, "1.0.4", None, None, None),
        (12, None, "1.1.0", None, None),
        (12, "", "1.1.0", None, None),
        (11, "", "1.1.0", "npm-shrinkwrap.json", "1.1.0"),
    ],
)
def test_npm_effective_lockfile(
    tmp_path, major, package_version, shrinkwrap_version, source, version
):
    repo = tmp_path / "repo"
    member = repo / "app" / "packages" / "web"
    member.mkdir(parents=True)
    project = repo / "app"
    (project / "package.json").write_text(
        json.dumps({"packageManager": f"npm@{major}.0.0", "workspaces": ["packages/*"]})
    )
    (member / "package.json").write_text('{"dependencies":{"left-padder":"1"}}')
    for filename, locked in (
        ("package-lock.json", package_version),
        ("npm-shrinkwrap.json", shrinkwrap_version),
    ):
        if locked == "":
            continue
        path = project / filename
        if locked:
            write_npm_lock(path, locked)
        else:
            path.write_text("{")
    init_repo(repo)
    result, report = scan_npm_repo(repo)
    if source is None:
        assert result.returncode == 1, result.stderr
        assert report["coverage"]["lockfiles"] == []
        assert report["findings"] == []
        (error,) = report["coverage"]["errors"]
        if major == 12 and package_version == "":
            assert error["resource"] == "app/npm-shrinkwrap.json"
            assert "package-lock.json is missing" in error["reason"]
        else:
            selected = "npm-shrinkwrap.json" if major == 11 else "package-lock.json"
            assert error["resource"] == f"app/{selected}"
            assert "could not be parsed" in error["reason"]
        return
    assert result.returncode == 0, result.stderr
    assert [lock["path"] for lock in report["coverage"]["lockfiles"]] == [
        f"app/{source}"
    ]
    (finding,) = report["findings"]
    assert finding["evidence"]["lockfile"] == f"app/{source}"
    assert finding["id"] == (
        f"repo.deps.known-vulnerability:app/{source}/npm/"
        f"left-padder@{version}/CVE-2099-0001"
    )


@pytest.mark.parametrize(
    "manifest",
    [
        None,
        {},
        [],
        "symlink",
        *(
            {"packageManager": manager}
            for manager in ("npm@^11", "npm@11", "npm@11.0.0-rc.1", 11, "pnpm@11.0.0")
        ),
    ],
)
def test_npm_selection_requires_a_local_exact_release(tmp_path, manifest):
    repo = tmp_path / "repo"
    repo.mkdir()
    path = repo / "package.json"
    if manifest == "symlink":
        outside = tmp_path / "package.json"
        outside.write_text('{"packageManager":"npm@11.0.0"}')
        path.symlink_to(outside)
    elif manifest is not None:
        path.write_text(json.dumps(manifest))
    write_npm_lock(repo / "package-lock.json", "1.0.4")
    write_npm_lock(repo / "npm-shrinkwrap.json", "1.1.0")

    init_repo(repo)
    result, report = scan_npm_repo(repo)
    assert result.returncode == 1, result.stderr
    coverage = report["coverage"]
    assert coverage["lockfiles"] == []
    assert report["findings"] == []
    (error,) = coverage["errors"]
    assert error["resource"] == "npm-shrinkwrap.json"
    assert "Cannot determine the effective npm lockfile" in error["reason"]


def test_npm_lockfile_directories_are_walked(tmp_path):
    repo = tmp_path / "repo"
    expected = {}
    for project, manager, selected, ignored, version in (
        (
            "legacy",
            "npm@11.0.0+sha512.abcd",
            "npm-shrinkwrap.json",
            "package-lock.json",
            "1.1.0",
        ),
        ("modern", "npm@12.0.0", "package-lock.json", "npm-shrinkwrap.json", "1.0.4"),
    ):
        folder = repo / project
        nested = folder / ignored / "nested"
        nested.mkdir(parents=True)
        (folder / "package.json").write_text(json.dumps({"packageManager": manager}))
        write_npm_lock(folder / selected, version)
        write_npm_lock(nested / "package-lock.json", "1.0.4")
        expected[f"{project}/{selected}"] = version
        expected[f"{project}/{ignored}/nested/package-lock.json"] = "1.0.4"

    init_repo(repo)
    result, report = scan_npm_repo(repo)
    assert result.returncode == 0, result.stderr
    assert {lock["path"] for lock in report["coverage"]["lockfiles"]} == expected.keys()
    assert {
        hit["evidence"]["lockfile"]: hit["evidence"]["version"]
        for hit in report["findings"]
    } == expected


@pytest.mark.parametrize("entry", ["directory", "symlink"])
@pytest.mark.parametrize("major", [11, 12])
def test_npm_nonregular_shrinkwrap(tmp_path, major, entry):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package.json").write_text(
        json.dumps({"packageManager": f"npm@{major}.0.0"})
    )
    write_npm_lock(repo / "package-lock.json", "1.0.4")
    shrinkwrap = repo / "npm-shrinkwrap.json"
    if entry == "directory":
        shrinkwrap.mkdir()
    else:
        outside = tmp_path / "lock.json"
        write_npm_lock(outside, "1.1.0")
        shrinkwrap.symlink_to(outside)

    init_repo(repo)
    result, report = scan_npm_repo(repo)
    coverage = report["coverage"]
    if major == 12:
        assert result.returncode == 0, result.stderr
        assert [lock["path"] for lock in coverage["lockfiles"]] == ["package-lock.json"]
    else:
        assert result.returncode == 1, result.stderr
        assert coverage["lockfiles"] == []
        assert report["findings"] == []
        (error,) = coverage["errors"]
        assert error["resource"] == "npm-shrinkwrap.json"
        assert "not a regular file" in error["reason"]


def test_uncertain_npm_selection_preserves_baseline(tmp_path):
    repo = copy_repo("web-shop", tmp_path / "repo")
    state = tmp_path / "state"
    first = repo_review(repo, state, "--json")
    assert first.returncode == 0, first.stderr
    (baseline,) = state.glob("*.json")
    saved = baseline.read_bytes()

    (repo / "package.json").write_text('{"packageManager":"npm@^11"}')
    write_npm_lock(repo / "npm-shrinkwrap.json", "1.1.0")
    partial = repo_review(repo, state, "--json")
    assert partial.returncode == 1, partial.stderr
    result = json.loads(partial.stdout)
    assert result["status"] == "incomplete"
    assert result["report"]["findings"] == []
    assert result["diff"]["not_verified"]
    assert result["diff"]["resolved_findings"] == []
    assert baseline.read_bytes() == saved
    human = repo_review(repo, state)
    assert human.returncode == 1, human.stderr
    assert "Cannot determine the effective npm lockfile" in human.stdout


@pytest.mark.parametrize("options", [("--json",), ()])
def test_repo_review_baseline_then_repeat(tmp_path, options):
    repo = copy_repo("web-shop", tmp_path)
    state = tmp_path / "state"
    intent = tmp_path / "intent.txt"
    intent.touch()
    args = ("--intent-file", str(intent), *options)

    first = repo_review(repo, state, *args)
    assert first.returncode == 0, first.stderr
    (path,) = state.glob("*.json")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    baseline = json.loads(path.read_text())
    retained = next(item for item in baseline["findings"] if "/@acme/" in item["id"])
    original = {item["id"] for item in baseline["findings"]}
    assert original
    if options:
        assert json.loads(first.stdout) == {
            "status": "baseline",
            "diff": None,
            "report": baseline,
        }
        assert baseline["coverage"]["status"] == "complete"
    else:
        assert "Baseline saved." in first.stdout
        assert "Coverage complete" in first.stdout
        assert "left-padder" in first.stdout

    second = repo_review(repo, state, *args)
    assert second.returncode == 0, second.stderr
    if options:
        result = json.loads(second.stdout)
        assert result["status"] == "unchanged"
        assert result["diff"]["kind"] == "diff"
        assert result["diff"]["unchanged"] == len(original)
    else:
        assert second.stdout == second.stderr == ""

    def upgrade(packages):
        packages["node_modules/demo-http/node_modules/left-padder"]["version"] = "1.0.5"

    edit_lock(repo, upgrade)
    intent.write_text(f"{retained['id']} # temporary acceptance\n")
    third = repo_review(repo, state, *args)
    assert third.returncode == 0, third.stderr
    if options:
        result = json.loads(third.stdout)
        assert result["status"] == "changed"
        comparison = result["diff"]
        assert len(comparison["new_findings"]) == 1
        assert "left-padder@1.0.5" in comparison["new_findings"][0]["id"]
        assert len(comparison["resolved_findings"]) == 1
        assert "left-padder@1.0.4" in comparison["resolved_findings"][0]["id"]
        (change,) = comparison["changed"]
        assert change["id"] == retained["id"]
        assert change["changes"] == {"intentional": {"old": False, "new": True}}
        first_report = tmp_path / "first.json"
        first_report.write_text(json.dumps(baseline))
        manual = subprocess.run(
            [
                sys.executable,
                "-m",
                "oidome",
                "diff",
                "--json",
                str(first_report),
                str(path),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert manual.returncode == 0, manual.stderr
        assert manual.stdout == json.dumps(comparison) + "\n"
    else:
        assert "1 new, 1 resolved, 0 not verified, 1 changed" in third.stdout
        assert "now intentional" in third.stdout


def test_repo_review_preserves_baseline_and_separates_paths(tmp_path):
    repo = copy_repo("web-shop", tmp_path / "first")
    other = copy_repo("web-shop", tmp_path / "second")
    state = tmp_path / "state"
    unsupported = repo / "pnpm-lock.yaml"
    unsupported.touch()

    partial = repo_review(repo, state, "--json")
    assert partial.returncode == 1, partial.stderr
    result = json.loads(partial.stdout)
    assert result["status"] == "incomplete"
    assert result["diff"] is None
    assert result["report"]["coverage"]["errors"]
    assert not list(state.glob("*.json"))

    unsupported.unlink()
    first = repo_review(repo, state, "--json")
    assert first.returncode == 0, first.stderr
    (path,) = state.glob("*.json")

    def upgrade(packages):
        packages["node_modules/demo-http/node_modules/left-padder"]["version"] = "1.0.5"

    edit_lock(other, upgrade)
    duplicate = repo_review(other, state, "--json")
    assert duplicate.returncode == 0, duplicate.stderr
    assert json.loads(duplicate.stdout)["status"] == "baseline"
    assert len(list(state.glob("*.json"))) == 2
    for checkout in (repo, other):
        repeated = repo_review(checkout, state, "--json")
        assert repeated.returncode == 0, repeated.stderr
        assert json.loads(repeated.stdout)["status"] == "unchanged"
    saved = path.read_bytes()

    (repo / "package-lock.json").unlink()
    partial = repo_review(repo, state, "--json")
    assert partial.returncode == 1, partial.stderr
    result = json.loads(partial.stdout)
    assert result["status"] == "incomplete"
    assert result["diff"]["not_verified"]
    assert result["diff"]["resolved_findings"] == []
    assert path.read_bytes() == saved


def test_repo_review_state_errors(tmp_path):
    repo = copy_repo("web-shop", tmp_path)
    state = tmp_path / "state"
    invalid = repo_review(repo, state, "--max-advisory-age", "-1", "--json")
    assert invalid.returncode == 2
    assert not state.exists()
    first = repo_review(repo, state, "--json")
    assert first.returncode == 0, first.stderr
    (path,) = state.glob("*.json")
    with path.with_suffix(".lock").open() as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        conflict = repo_review(repo, state, "--json")
        assert conflict.returncode == 2
        assert "Retry later" in conflict.stderr
    path.write_text("broken")
    corrupt = repo_review(repo, state, "--json")
    assert corrupt.returncode == 2
    assert "baseline" in corrupt.stderr
    assert path.read_text() == "broken"


def test_repo_review_does_not_save_truncated_observation(tmp_path):
    repo = copy_repo("web-shop", tmp_path)
    state = tmp_path / "state"
    first = repo_review(repo, state, "--json")
    assert first.returncode == 0, first.stderr
    (path,) = state.glob("*.json")
    saved = path.read_bytes()

    template = json.loads((ADVISORIES / "GHSA-aaaa-bbbb-0001.json").read_text())
    template.pop("aliases")
    advisory_data = tmp_path / "many-advisories.zip"
    with zipfile.ZipFile(advisory_data, "w") as archive:
        for number in range(scanner.REPO_REPORT_LIMIT + 1):
            record = {**template, "id": f"DEMO-{number}"}
            archive.writestr(f"DEMO-{number}.json", json.dumps(record))
    truncated = repo_review(repo, state, "--json", advisories=advisory_data)
    assert truncated.returncode == 1, truncated.stderr
    result = json.loads(truncated.stdout)
    assert result["status"] == "incomplete"
    assert result["report"]["coverage"]["status"] == "complete"
    assert result["report"]["findings_omitted"] > 0
    assert result["diff"]["resolved_findings"] == []
    assert path.read_bytes() == saved


@pytest.mark.parametrize(
    "fault", ["unreadable", "unknown-version", "interrupted-write"]
)
def test_repo_review_failed_update_preserves_state(tmp_path, fault):
    repo = copy_repo("web-shop", tmp_path)
    state = tmp_path / "state"
    assert repo_review(repo, state, "--json").returncode == 0
    (path,) = state.glob("*.json")
    assert stat.S_IMODE(state.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.with_suffix(".lock").stat().st_mode) == 0o600

    original = path.read_bytes()
    if fault == "unreadable":
        path.chmod(0)
    elif fault == "unknown-version":
        report = json.loads(path.read_bytes())
        report["schema_version"] = 999
        path.write_text(json.dumps(report))
    saved = path.read_bytes() if fault != "unreadable" else None

    if fault == "interrupted-write":

        def upgrade(packages):
            packages["node_modules/demo-http/node_modules/left-padder"]["version"] = (
                "1.0.5"
            )

        edit_lock(repo, upgrade)
        # Fail at the publication boundary after the temporary file is written.
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "import runpy; from unittest.mock import patch\n"
                "with patch('os.replace', side_effect=OSError('interrupted')):\n"
                "    runpy.run_module('oidome', run_name='__main__')",
                "review",
                "--repo",
                str(repo),
                "--advisories",
                str(ADVISORIES.resolve()),
                "--state-dir",
                str(state),
                "--json",
            ],
            cwd=repo,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert "review state" in result.stderr
        assert set(state.iterdir()) == {path, path.with_suffix(".lock")}
    else:
        result = repo_review(repo, state, "--json")
        expected = "Could not read" if fault == "unreadable" else "schema_version"
        assert expected in result.stderr
    assert result.returncode == 2, result.stderr
    if fault == "unreadable":
        assert stat.S_IMODE(path.stat().st_mode) == 0
        path.chmod(0o600)
        assert path.read_bytes() == original
        assert repo_review(repo, state, "--json").returncode == 0
    else:
        assert path.read_bytes() == saved
    if fault == "interrupted-write":
        retry = repo_review(repo, state, "--json")
        assert retry.returncode == 0
        assert json.loads(retry.stdout)["status"] == "changed"


def test_public_audience_review_and_diff(tmp_path):
    cloud = FakeCloud(tmp_path)
    shop = cloud.project("demo-shop")
    shop.service("web")
    service = shop.data["services"][0]
    signed_in = {"role": "roles/run.invoker", "members": ["allAuthenticatedUsers"]}
    anonymous = {"role": "roles/run.servicesInvoker", "members": ["allUsers"]}
    service["bindings"] = [
        signed_in,
        {**anonymous, "condition": {"expression": "true"}},
    ]
    finding_id = shop.exposure_id("web")
    cloud.record_intent(finding_id, "fixture decision")
    cli = [sys.executable, "-m", "oidome"]
    review = [
        *cli,
        "review",
        "--project",
        shop.id,
        "--service",
        "web",
        "--state-dir",
        str(tmp_path / "state"),
    ]

    def run(command, *options, code=0):
        result = cloud._run([*command, *options])
        assert result.returncode == code, result.stderr
        return result.stdout

    baseline = json.loads(run(review, "--json"))
    assert baseline["status"] == "baseline"
    old = tmp_path / "old.json"
    new = tmp_path / "new.json"
    old.write_text(json.dumps(baseline["report"]))
    assert baseline["report"]["findings"][0]["evidence"]["audience"] == "signed-in"

    service["bindings"] = [signed_in, anonymous]
    widened = json.loads(run(review, "--json"))
    [row] = widened["diff"]["changed"]
    assert widened["status"] == "changed"
    assert row["id"] == finding_id
    assert row["intentional"] and row["intent_reason"] == "fixture decision"
    assert row["changes"] == {"audience": {"old": "signed-in", "new": "anonymous"}}
    assert not widened["diff"]["new_findings"]
    assert not widened["diff"]["resolved_findings"]
    new.write_text(
        run([*cli, "scan", "--project", shop.id, "--service", "web"], "--json")
    )
    compare = [*cli, "diff", str(old), str(new)]
    assert json.loads(run(compare, "--json"))["changed"] == [row]
    assert "audience anonymous, was signed-in" in " ".join(run(compare).split())

    service["bindings"].reverse()
    assert run(review) == ""
    service["invoker_iam_disabled"] = "true"
    service["bindings"] = [signed_in]
    assert run(review) == ""
    service["invoker_iam_disabled"] = "false"
    shop.deny("run services get-iam-policy", "web")
    partial = json.loads(run(review, "--json", code=1))
    assert partial["status"] == "incomplete"
    assert partial["diff"]["not_verified"][0]["id"] == finding_id
    assert not partial["diff"]["changed"]
    cloud.faults.clear()
    assert "audience signed-in, was anonymous" in " ".join(run(review).split())
    assert run(review) == ""

    # The old format proved anonymous reach, but a first-matched signed-in
    # binding could have hidden a broader grant.
    saved = baseline["report"]
    evidence = saved["findings"][0]["evidence"]
    del evidence["audience"]
    old.write_text(json.dumps(saved))
    assert json.loads(run(compare, "--json"))["changed"] == []
    new.write_text(
        run([*cli, "scan", "--project", shop.id, "--service", "web"], "--json")
    )
    for invocation in ("allUsers has roles/run.admin", "Invoker IAM check disabled"):
        evidence["invocation"] = invocation
        old.write_text(json.dumps(saved))
        assert "audience signed-in, was anonymous" in " ".join(run(compare).split())

    evidence["invocation"] = "allUsers has roles/run.admin\x1b[31m"
    evidence["audience"] = "unchecked audience\x1b[31m"
    old.write_text(json.dumps(saved))
    output = run(compare)
    assert "Nothing changed" in output
    assert "unchecked audience" not in output and "\x1b" not in output


def test_cloud_review_keeps_project_service_and_inventory_scopes_separate(tmp_path):
    cloud, shop, _ = small_app(tmp_path)
    cloud.project("demo-blog").service("site", public=True)
    state = tmp_path / "state"

    def run(*scope, output=("--json",)):
        return cloud._run(
            [
                sys.executable,
                "-m",
                "oidome",
                "review",
                "--state-dir",
                str(state),
                *scope,
                *output,
            ]
        )

    whole = ("--project", "demo-shop")
    web = (*whole, "--service", "web")
    api = (*whole, "--service", "api")
    inventory = ("--all-projects",)
    for scope in (whole, web, api, inventory, ("--project", "demo-blog")):
        result = run(*scope)
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout)["status"] == "baseline"
    assert len(list(state.glob("*.json"))) == 5
    saved = {file: file.read_bytes() for file in state.glob("*.json")}

    shop.deny("run services get-iam-policy", "web")
    result = run(*web)
    assert result.returncode == 1, result.stderr
    partial = json.loads(result.stdout)
    assert partial["status"] == "incomplete"
    assert partial["diff"]["not_verified"]
    assert not partial["diff"]["resolved_findings"]
    assert any(
        error["resource"].endswith("/web")
        for error in partial["report"]["coverage"]["errors"]
    )
    assert {file: file.read_bytes() for file in saved} == saved

    cloud.faults.clear()
    shop.make_private("web")
    result = run(*web)
    assert result.returncode == 0, result.stderr
    changed_result = json.loads(result.stdout)
    assert changed_result["status"] == "changed"
    assert len(changed_result["diff"]["resolved_findings"]) == 2
    assert json.loads(run(*api).stdout)["status"] == "unchanged"

    del cloud.projects["demo-blog"]
    result = run(*inventory, output=())
    assert result.returncode == 1, result.stderr
    assert "Projects only in the old report (1): demo-blog" in result.stdout
    (inventory_path,) = state.glob("all-projects-*.json")
    assert inventory_path.read_bytes() == saved[inventory_path]


@pytest.mark.parametrize(
    "scope",
    [
        ("--project", "demo-shop"),
        ("--project", "demo-shop", "--service", "web"),
        ("--all-projects",),
    ],
    ids=["project", "service", "inventory"],
)
def test_cloud_review_cycle_with_listing_failure(tmp_path, scope):
    cloud, shop, _ = small_app(tmp_path)
    state = tmp_path / "state"
    intent = tmp_path / "intent.txt"
    intent.touch()
    command = [
        sys.executable,
        "-m",
        "oidome",
        "review",
        *scope,
        "--state-dir",
        str(state),
        "--intent-file",
        str(intent),
    ]

    def run(status, exit_code=0):
        result = cloud._run([*command, "--json"])
        assert result.returncode == exit_code, result.stderr
        payload = json.loads(result.stdout)
        assert payload["status"] == status
        return payload

    listing = "projects list" if scope == ("--all-projects",) else "run services list"
    cloud.fault(listing, "ERROR: synthetic inventory unavailable")
    assert run("incomplete", 1)["diff"] is None
    assert not list(state.glob("*.json"))
    cloud.faults.clear()

    baseline = run("baseline")
    assert baseline["diff"] is None
    report = baseline["report"]
    assert report["coverage"]["status"] == "complete"
    projects = report.get("projects", [report])
    assert shop.exposure_id("web") in {item["id"] for item in projects[0]["findings"]}
    assert run("unchanged")["diff"]["unchanged"] > 0
    quiet = cloud._run(command)
    assert quiet.returncode == 0, quiet.stderr
    assert quiet.stdout == ""
    (saved,) = state.glob("*.json")
    original = saved.read_bytes()

    cloud.fault(listing, "WARNING: synthetic inventory may be truncated", exit_code=0)
    assert not run("incomplete", 1)["diff"]["conclusive"]
    assert saved.read_bytes() == original
    cloud.faults.clear()

    intent.write_text(shop.exposure_id("web") + " # fixture decision\n")
    shop.make_private("api")
    shop.make_public("worker")
    comparison = run("changed")["diff"]
    assert any(
        item["id"] == shop.exposure_id("web")
        and item["changes"] == {"intentional": {"old": False, "new": True}}
        for item in comparison["changed"]
    )
    if "--service" not in scope:
        assert shop.exposure_id("worker") in {
            item["id"] for item in comparison["new_findings"]
        }
        assert shop.exposure_id("api") in {
            item["id"] for item in comparison["resolved_findings"]
        }
    run("unchanged")


def test_cloud_review_preserves_truncated_and_damaged_inventory_state(tmp_path):
    cloud, shop, _ = small_app(tmp_path)
    state = tmp_path / "state"
    command = [
        sys.executable,
        "-m",
        "oidome",
        "review",
        "--all-projects",
        "--state-dir",
        str(state),
        "--json",
    ]
    first = cloud._run(command)
    assert first.returncode == 0, first.stderr
    assert json.loads(first.stdout)["status"] == "baseline"
    (saved,) = state.glob("*.json")
    original = saved.read_bytes()

    for number in range(scanner.REPORT_LIMIT):
        shop.grant("roles/editor", f"user:fixture-{number}@example.test")
    partial = cloud._run(command)
    assert partial.returncode == 1, partial.stderr
    payload = json.loads(partial.stdout)
    assert payload["status"] == "incomplete"
    assert payload["report"]["projects"][0]["findings_omitted"] > 0
    assert saved.read_bytes() == original

    damaged = json.loads(original)
    damaged["projects"].clear()
    saved.write_text(json.dumps(damaged))
    damaged_bytes = saved.read_bytes()
    error = cloud._run(command)
    assert error.returncode == 2, error.stderr
    assert "saved baseline is invalid" in error.stderr
    assert saved.read_bytes() == damaged_bytes


def test_overlapping_review_is_retryable(tmp_path):
    repo = copy_repo("web-shop", tmp_path)
    state = tmp_path / "state"
    # Start the second CLI while the first is inside its locked observation.
    script = """
import runpy
import subprocess
import sys

from oidome import scanner

observe = scanner.scan_repo

def overlap(*args, **kwargs):
    retry = subprocess.run(
        [sys.executable, "-m", "oidome", *sys.argv[1:]],
        capture_output=True, text=True, timeout=10,
    )
    assert retry.returncode == 2, retry
    assert "Retry later" in retry.stderr, retry.stderr
    return observe(*args, **kwargs)

scanner.scan_repo = overlap
runpy.run_module("oidome", run_name="__main__")
"""
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            script,
            "review",
            "--repo",
            str(repo),
            "--advisories",
            str(ADVISORIES.resolve()),
            "--state-dir",
            str(state),
            "--json",
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["status"] == "baseline"


def test_uv_index_change_preserves_review_until_public_identity_is_verified(tmp_path):
    repo = copy_repo("api", tmp_path)
    state = tmp_path / "state"
    baseline = repo_review(repo, state, "--json")
    assert baseline.returncode == 0
    finding = next(
        f["id"]
        for f in json.loads(baseline.stdout)["report"]["findings"]
        if f["evidence"]["package"] == "demo-web"
    )
    (saved,) = state.glob("*.json")
    original = saved.read_bytes()
    lock = repo / "uv.lock"
    public = lock.read_text()
    old = 'version = "4.0.1"\nsource = { registry = "https://pypi.org/simple" }'
    custom = old.replace("pypi.org", "mirror.example.test")
    assert old in public
    lock.write_text(public.replace(old, custom))
    partial = repo_review(repo, state, "--json")
    assert partial.returncode == 1
    result = json.loads(partial.stdout)
    assert result["status"] == "incomplete"
    assert [f["evidence"]["package"] for f in result["report"]["findings"]] == [
        "urlkit"
    ]
    assert [f["id"] for f in result["diff"]["not_verified"]] == [finding]
    assert not result["diff"]["resolved_findings"]
    assert "mirror.example.test" not in partial.stdout + partial.stderr
    assert saved.read_bytes() == original

    lock.write_text(public.replace('version = "4.0.1"', 'version = "4.0.2"'))
    recovered = repo_review(repo, state, "--json")
    assert recovered.returncode == 0
    assert [
        f["id"] for f in json.loads(recovered.stdout)["diff"]["resolved_findings"]
    ] == [finding]


def test_review_recognizes_a_new_cve_alias_across_invocations(tmp_path):
    repo = copy_repo("api", tmp_path)
    state = tmp_path / "state"
    records = tmp_path / "advisories"
    records.mkdir()
    source = ADVISORIES / "GHSA-aaaa-bbbb-0003.json"
    path = records / source.name
    record = json.loads(source.read_bytes())
    record.pop("aliases", None)
    path.write_text(json.dumps(record))
    first = repo_review(repo, state, "--json", advisories=records)
    assert first.returncode == 0
    [finding] = json.loads(first.stdout)["report"]["findings"]
    assert finding["evidence"]["advisory"] == record["id"]

    record["aliases"] = ["CVE-2099-7321"]
    path.write_text(json.dumps(record))
    second = repo_review(repo, state, "--json", advisories=records)
    assert second.returncode == 0
    result = json.loads(second.stdout)
    assert result["status"] == "unchanged"
    assert result["diff"]["unchanged"] == 1
    assert result["diff"]["new_findings"] == result["diff"]["resolved_findings"] == []


def test_request_log_cli_reports_only_aggregate_evidence(tmp_path):
    from test_request_logs import row

    rows = [row(i) for i in range(8)]
    rows.append({"textPayload": "never-echo-this"})
    path = tmp_path / "export.json"
    path.write_text(json.dumps(rows))
    options = ["--project", "demo-shop", "--service", "us-central1/web"]
    command = [sys.executable, "-m", "oidome", "logs"]
    for source in (str(path), "-"):
        result = subprocess.run(
            [*command, source, *options, "--json"],
            input=path.read_text() if source == "-" else None,
            text=True,
            capture_output=True,
            timeout=10,
        )
        assert result.returncode == 1
        report = json.loads(result.stdout)
        assert report["matching_sources"] == 1
        assert report["coverage"]["errors"] == ["unusable_entries"]
        assert not result.stderr
        for private in ("private-marker", "192.0.2.14", "/item/", "never-echo-this"):
            assert private not in result.stdout
    path.write_text(json.dumps(rows[:-1]))
    result = subprocess.run(
        [*command, str(path), *options], text=True, capture_output=True, timeout=10
    )
    assert result.returncode == 0
    assert "1 source(s) reached 8 distinct 404 paths" in result.stdout
    assert "2025-01-01T12:00:07Z" in result.stdout


def run_request_log_cli(*paths, json_output=True):
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "oidome",
            "logs",
            *map(str, paths),
            "--project",
            "demo-shop",
            "--service",
            "us-central1/web",
            *(["--json"] if json_output else []),
        ],
        text=True,
        capture_output=True,
        timeout=10,
    )


def sensitive_request(second, path, status=200, source="192.0.2.14"):
    from test_request_logs import row

    entry = row(second)
    entry["httpRequest"].update(
        status=status, remoteIp=source, requestUrl="https://store.example.test" + path
    )
    return entry


def test_sensitive_paths_in_overlapping_exports(tmp_path):
    hits = [
        sensitive_request(4, "/.env"),
        sensitive_request(1, "/app/.env.production?private-marker"),
        sensitive_request(3, "/%2Eenv", source="192.0.2.15"),
        sensitive_request(2, "/.ENV"),
        sensitive_request(5, "/wp-login.php", 302),
    ]
    probes = [
        sensitive_request(i, "/.git/config", 404, f"192.0.2.{20 + i % 3}")
        for i in reversed(range(12))
    ]
    misses = [
        sensitive_request(10, path)
        for path in ("/static/foo.env.js", "/docs/phpinfo.php.txt", "/search?q=/.env")
    ]
    first, second = tmp_path / "first.json", tmp_path / "second.json"
    first.write_text(json.dumps(hits[:3] + probes))
    second.write_text(json.dumps(hits[1:] + probes + misses))
    for paths in ((first, second), (second, first)):
        result = run_request_log_cli(*paths)
        human = run_request_log_cli(*paths, json_output=False)
        assert result.returncode == human.returncode == 0
        for output in (result, human):
            assert not output.stderr
            for private in (
                "/.env",
                "/app/",
                "%2e",
                "wp-login.php",
                "/.git",
                "foo.env",
                "phpinfo.php",
                "/search",
                "private-marker",
                "192.0.2.",
                "store.example",
            ):
                assert private not in output.stdout.lower()
        report = json.loads(result.stdout)
        assert report["matching_sources"] == 0
        assert report["coverage"]["usable_404s"] == 24
        groups = report["sensitive_paths"]["groups"]
        assert [
            (
                g["pattern"],
                g["status_class"],
                g["severity"],
                g["requests"],
                g["distinct_sources"],
                g["first_event_at"],
            )
            for g in groups
        ] == [
            ("dotenv", "2xx", "high", 4, 2, "2025-01-01T12:00:01Z"),
            ("wordpress-admin", "3xx", "info", 1, 1, "2025-01-01T12:00:05Z"),
            ("git-metadata", "4xx", "info", 12, 3, "2025-01-01T12:00:00Z"),
        ]
        for phrase in (
            "possible exposure: verify what was served",
            "dotenv",
            "wordpress-admin",
            "git-metadata",
            "12 request(s) from 3 source(s)",
        ):
            assert phrase in human.stdout


def test_sensitive_paths_keep_shared_addresses_usable(tmp_path):
    # Private Google Access can report 0.0.0.0. Other requests stay usable, and a
    # sensitive hit still counts without a known source.
    rows = [
        sensitive_request(0, "/index.html", source="0.0.0.0"),
        sensitive_request(1, "/.env", source="0.0.0.0"),
        sensitive_request(2, "/actuator/health"),
    ]
    export = tmp_path / "requests.json"
    export.write_text(json.dumps(rows))
    result = run_request_log_cli(export)
    assert result.returncode == 0
    report = json.loads(result.stdout)
    assert report["coverage"]["complete"]
    assert [
        (g["pattern"], g["requests"], g["distinct_sources"])
        for g in report["sensitive_paths"]["groups"]
    ] == [("dotenv", 1, 0)]


@pytest.mark.parametrize("gap", ["row", "byte", "unusable"])
def test_missing_sensitive_success_with_partial_coverage(tmp_path, gap):
    good = sensitive_request(0, "/index.html")
    if gap == "row":
        data = json.dumps([good] * 2000 + [sensitive_request(1, "/.env")])
    elif gap == "byte":
        data = json.dumps([good]).ljust(2 * 1024 * 1024 + 1)
    else:
        bad = sensitive_request(1, "/.env")
        del bad["httpRequest"]["remoteIp"]
        data = json.dumps([good, bad])
    export = tmp_path / "requests.json"
    export.write_text(data)
    result = run_request_log_cli(export)
    human = run_request_log_cli(export, json_output=False)
    assert result.returncode == human.returncode == 1
    report = json.loads(result.stdout)
    assert not report["coverage"]["complete"]
    assert report["sensitive_paths"]["success_responses"] == "not verified"
    assert not report["sensitive_paths"]["groups"]
    assert "not verified" in human.stdout


def test_sensitive_paths_show_successes_before_truncation(tmp_path):
    paths = (
        "/.env",
        "/.git/config",
        "/.aws/credentials",
        "/wp-admin/",
        "/phpinfo.php",
        "/server-status",
        "/actuator/env",
        "/backup.tar.gz",
    )
    rows = [
        sensitive_request(0, path, status) for status in (500, 200) for path in paths
    ]
    export = tmp_path / "requests.json"
    export.write_text(json.dumps(rows))
    result = run_request_log_cli(export)
    assert result.returncode == 0
    sensitive = json.loads(result.stdout)["sensitive_paths"]
    groups = sensitive["groups"]
    assert [g["severity"] for g in groups[:8]] == ["high"] * 8
    assert groups[-1]["status_class"] == "5xx" and groups[-1]["message"] == "probe"
    assert sensitive["omitted_groups"] == 16 - len(groups) > 0
    human = run_request_log_cli(export, json_output=False)
    assert f"{sensitive['omitted_groups']} additional group(s) omitted" in human.stdout


@pytest.mark.parametrize(
    ("paths", "match_at"),
    [
        (
            [
                "/catalog/" + "".join(letters)
                for letters in itertools.product(
                    ("a", "%61"), ("b", "%62"), ("c", "%63")
                )
            ],
            None,
        ),
        (
            [
                "/a%2Fb",
                "/a%2fb",
                "/a/b",
                "/A/b",
                "/a//b",
                "/a%252Fb",
                "/a%C3%A9",
                "/aé",
                "/a%2%46b",
            ],
            "2025-01-01T12:00:08Z",
        ),
    ],
)
def test_request_log_cli_counts_equivalent_paths_once(tmp_path, paths, match_at):
    from test_request_logs import row

    rows = []
    for index, request_path in enumerate(paths):
        entry = row(index)
        entry["httpRequest"]["requestUrl"] = f"https://store.example.test{request_path}"
        rows.append(entry)
    export = tmp_path / "export.json"
    export.write_text(json.dumps(rows))

    result = run_request_log_cli(export)

    assert result.returncode == 0
    assert not result.stderr
    report = json.loads(result.stdout)
    assert report["coverage"]["complete"]
    assert report["coverage"]["usable_404s"] == len(paths)
    assert report["matching_sources"] == int(match_at is not None)
    assert report["first_match_at"] == match_at
    assert "store.example.test" not in result.stdout


@pytest.mark.parametrize("kind", ["empty", "foreign", "scoped"])
def test_request_log_cli_distinguishes_zero_404_exports(tmp_path, kind):
    from test_request_logs import row

    entry = row()
    entry["httpRequest"]["status"] = 200
    if kind == "foreign":
        entry["resource"]["labels"]["service_name"] = "other"
    path = tmp_path / "export.json"
    path.write_text(json.dumps([] if kind == "empty" else [entry]))
    result = run_request_log_cli(path)
    assert result.returncode == 0
    coverage = json.loads(result.stdout)["coverage"]
    assert coverage["complete"]
    assert coverage["usable_404s"] == coverage["unclassified_rows"] == 0
    assert coverage["scoped_request_rows"] == int(kind == "scoped")
    assert coverage["outside_scope_rows"] == int(kind == "foreign")
    result = run_request_log_cli(path, json_output=False)
    assert result.returncode == 0
    assert ("Service traffic is unknown" in result.stdout) == (kind != "scoped")


def test_request_log_cli_classifies_mixed_exports(tmp_path):
    from test_request_logs import row

    success, bad_http, foreign_project, foreign_log, bad_scope = (
        row() for _ in range(5)
    )
    success["httpRequest"]["status"] = 200
    del bad_http["httpRequest"]
    foreign_project["logName"] = "projects/other/logs/run.googleapis.com%2Frequests"
    foreign_log["logName"] = "projects/demo-shop/logs/run.googleapis.com%2Fstdout"
    del bad_scope["resource"]["labels"]["location"]
    first, second = tmp_path / "first.json", tmp_path / "second.json"
    first.write_text(json.dumps([row(), success, foreign_log]))
    invalid_log = {"logName": "not a log name"}
    second.write_text(json.dumps([bad_http, foreign_project, bad_scope, invalid_log]))
    result = run_request_log_cli(first, second)
    assert result.returncode == 1
    assert json.loads(result.stdout)["coverage"] == {
        "complete": False,
        "rows_checked": 7,
        "scoped_request_rows": 3,
        "outside_scope_rows": 2,
        "unclassified_rows": 2,
        "usable_404s": 1,
        "invalid_rows": 3,
        "errors": ["unusable_entries"],
    }


@pytest.mark.parametrize("overlap", [False, True])
def test_request_log_cli_merges_windows_in_event_time(tmp_path, overlap):
    from test_request_logs import row

    early, late, combined = (tmp_path / name for name in ("early", "late", "combined"))
    rows = [row(i) for i in range(8)]
    # A second address crosses independently and appears in both exports.
    other = [row(i) for i in range(8)]
    for entry in other:
        entry["httpRequest"]["remoteIp"] = "192.0.2.15"
        entry["timestamp"] = "2025-01-01T12:00:20Z"
    earlier = rows[:4] + other
    later = list(reversed(rows[4:])) + other
    if overlap:
        later += rows[:4]
    early.write_text(json.dumps(earlier))
    late.write_text(json.dumps(later))
    combined.write_text(json.dumps(earlier + later))
    reference = run_request_log_cli(combined)
    assert reference.returncode == 0
    report = json.loads(reference.stdout)
    assert report["matching_sources"] == 2
    assert report["first_match_at"] == "2025-01-01T12:00:07Z"
    for paths in ((early, late), (late, early)):
        result = run_request_log_cli(*paths)
        assert result.returncode == 0
        assert json.loads(result.stdout) == report

    late.write_text(json.dumps(earlier))
    result = run_request_log_cli(early, late)
    assert result.returncode == 0
    assert json.loads(result.stdout)["matching_sources"] == 1


@pytest.mark.parametrize("error", ["unreadable_export", "invalid_export"])
def test_request_log_cli_retains_burst_with_bad_sibling(tmp_path, error):
    from test_request_logs import row

    good, bad = tmp_path / "good", tmp_path / "bad"
    good.write_text(json.dumps([row(i) for i in range(8)]))
    if error == "invalid_export":
        bad.write_text("{")
    for paths in ((good, bad), (bad, good)):
        result = run_request_log_cli(*paths)
        assert result.returncode == 1
        report = json.loads(result.stdout)
        assert report["matching_sources"] == 1
        assert report["coverage"]["rows_checked"] == 8
        assert report["coverage"]["errors"] == [error]


@pytest.mark.parametrize("limit", ["byte", "row"])
def test_request_log_cli_shares_input_limits(tmp_path, limit):
    from test_request_logs import row

    first, second = tmp_path / "first", tmp_path / "second"
    rows = [row(i) for i in range(8)]
    if limit == "byte":
        first.write_text(json.dumps(rows).ljust(1024 * 1024))
        second.write_text("[]".ljust(1024 * 1024 + 1))
        checked = 8
    else:
        first.write_text(json.dumps(rows + [row()] * 992))
        second.write_text(json.dumps([row()] * 1001))
        checked = 2000
    result = run_request_log_cli(first, second)
    assert result.returncode == 1
    report = json.loads(result.stdout)
    assert report["matching_sources"] == 1
    assert report["coverage"]["rows_checked"] == checked
    assert report["coverage"]["scoped_request_rows"] == checked
    assert report["coverage"]["outside_scope_rows"] == 0
    assert report["coverage"]["unclassified_rows"] == 0
    assert report["coverage"]["errors"] == [f"export_{limit}_limit"]


@pytest.mark.parametrize("paths", [("-", "local"), ("local", "-"), ("a", "b", "c")])
def test_request_log_cli_rejects_unsupported_inputs(paths):
    assert run_request_log_cli(*paths).returncode == 2


def test_log_syntax_error_beyond_row_limit_does_not_confirm_burst(tmp_path):
    from test_request_logs import row

    path = tmp_path / "dense.json"
    prefix = json.dumps([row(i) for i in range(8)])[:-1]
    path.write_text(
        prefix + ',{"logName":"projects/demo-shop/logs/other"}' * 2500 + ",]"
    )
    run = subprocess.run(
        [
            sys.executable,
            "-m",
            "oidome",
            "logs",
            str(path),
            "--project",
            "demo-shop",
            "--service",
            "us-central1/web",
            "--json",
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert run.returncode == 1
    report = json.loads(run.stdout)
    assert report["coverage"]["errors"] == ["invalid_export"]
    assert report["coverage"]["rows_checked"] == 0
    assert report["matching_sources"] == 0


@pytest.fixture
def kev_project(tmp_path):
    repo = copy_repo("kev-shop", tmp_path)
    data = tmp_path / "advisories"
    data.mkdir()
    shutil.copy(ADVISORIES / "kev/cisa-kev.json", data)
    for name, primary, severity, fields in (
        ("demo-direct", "CVE-2099-0102", "LOW", {}),
        ("demo-alias", "GHSA-aaaa-1111-0001", "LOW", {"aliases": ["CVE-2099-0001"]}),
        ("demo-unlisted", "CVE-2099-0103", "HIGH", {"related": ["CVE-2099-0001"]}),
        ("demo-malware", "MAL-2099-0104", "HIGH", {}),
    ):
        advisory(
            data,
            primary,
            "PyPI",
            name,
            [{"introduced": "0"}, {"fixed": "2.0"}],
            modified="2099-01-15T00:00:00Z",
            database_specific={"severity": severity},
            **fields,
        )
    return repo, data


def cli_output(cwd, *args, code=0):
    cli = Path(sys.executable).with_name("oidome")
    proc = subprocess.run(
        [cli, *args], cwd=cwd, capture_output=True, text=True, timeout=30
    )
    assert proc.returncode == code, proc.stderr + proc.stdout
    return proc.stdout


def kev_scan(repo, data, *args, code=0):
    return json.loads(
        cli_output(
            repo,
            "scan",
            "--repo",
            repo,
            "--advisories",
            data,
            "--json",
            *args,
            code=code,
        )
    )


def test_advisory_with_malformed_package_keeps_its_valid_matches(kev_project):
    repo, data = kev_project
    path = data / "CVE-2099-0102.json"
    record = json.loads(path.read_text())
    record["affected"][:0] = [
        {"package": {"ecosystem": "PyPI", "name": []}},
        {"package": {"ecosystem": {}, "name": "demo-direct"}},
    ]
    path.write_text(json.dumps(record))

    report = kev_scan(repo, data, code=1)
    assert report["coverage"]["status"] == "incomplete"
    assert report["coverage"]["errors"] == [
        {"resource": "advisory data", "reason": "1 record could not be parsed."}
    ]
    assert len(report["findings"]) == 4
    assert any(f["evidence"]["advisory"] == record["id"] for f in report["findings"])


def test_known_exploitation_orders_findings_without_changing_severity(kev_project):
    repo, data = kev_project
    report = kev_scan(repo, data)
    assert report["coverage"]["kev"]["released"] == "2099-01-15"
    assert report["coverage"]["advisories"]["records"] == 4
    findings = report["findings"]
    assert [f["severity"] for f in findings] == ["low", "low", "high", "high"]
    assert {
        f["evidence"]["package"]: f["evidence"]["exploitation"] for f in findings
    } == {
        "demo-direct": {"status": "known", "kev_date_added": "2099-01-12"},
        "demo-alias": {"status": "known", "kev_date_added": "2099-01-10"},
        "demo-unlisted": {"status": "not_listed"},
        "demo-malware": {"status": "not_applicable"},
    }
    output = cli_output(repo, "scan", "--repo", repo, "--advisories", data)
    for name in ("demo-direct", "demo-alias"):
        assert output.index(name) < min(
            output.index("demo-malware"), output.index("demo-unlisted")
        )
    assert output.count("[KEV]") == 2


@pytest.mark.parametrize("problem", ["missing", "stale", "unreadable", "entries"])
def test_unusable_catalog_explains_unknown_status(kev_project, problem):
    repo, data = kev_project
    path = data / "cisa-kev.json"
    catalog = json.loads(path.read_bytes())
    if problem == "missing":
        path.unlink()
    elif problem == "unreadable":
        path.write_bytes(b"{")
    else:
        if problem == "stale":
            catalog["dateReleased"] = (
                datetime.now(UTC).date() - timedelta(days=10)
            ).isoformat()
        else:
            catalog["vulnerabilities"] += [
                {"cveID": "cve-2099-1234", "dateAdded": "2099-01-01"},
                {"cveID": "CVE-2099-1234", "dateAdded": "2099-02-30"},
            ]
        path.write_text(json.dumps(catalog))
    report = kev_scan(repo, data, code=0 if problem == "missing" else 1)
    assert all(
        f["evidence"]["exploitation"] == {"status": "unknown"}
        for f in report["findings"]
    )
    coverage = report["coverage"]
    if problem == "missing":
        assert coverage["status"] == "complete" and "KEV" in coverage["kev"]["note"]
    else:
        assert coverage["status"] == "incomplete"
        assert {e["resource"] for e in coverage["errors"]} == {"cisa-kev.json"}
    if problem == "entries":
        reasons = " ".join(e["reason"] for e in coverage["errors"])
        assert "Entry 2" in reasons and "Entry 3" in reasons
    if problem == "stale":
        report = kev_scan(repo, data, "--max-advisory-age", "10")
        assert report["findings"][0]["evidence"]["exploitation"]["status"] == "known"


def test_review_detects_kev_listing_and_removal(kev_project, tmp_path):
    repo, data = kev_project
    state = tmp_path / "state"

    def review():
        return json.loads(
            cli_output(
                repo,
                "review",
                "--repo",
                repo,
                "--advisories",
                data,
                "--state-dir",
                state,
                "--json",
            )
        )

    baseline = review()
    assert baseline["status"] == "baseline"
    [finding] = [
        f
        for f in baseline["report"]["findings"]
        if f["evidence"]["package"] == "demo-unlisted"
    ]
    path = data / "cisa-kev.json"
    catalog = json.loads(path.read_bytes())
    for old, new in (("not_listed", "known"), ("known", "not_listed")):
        if new == "known":
            catalog["vulnerabilities"].append(
                {"cveID": "CVE-2099-0103", "dateAdded": "2099-01-16"}
            )
            catalog["dateReleased"] = "2099-01-16"
        else:
            catalog["vulnerabilities"].pop()
            catalog["dateReleased"] = "2099-01-17"
        path.write_text(json.dumps(catalog))
        result = review()
        assert result["status"] == "changed"
        [change] = result["diff"]["changed"]
        assert change["id"] == finding["id"]
        assert change["changes"] == {"exploitation": {"old": old, "new": new}}
        assert review()["status"] == "unchanged"


@pytest.mark.parametrize("legacy", [False, True])
def test_diff_requires_usable_kev_on_both_sides(kev_project, tmp_path, legacy):
    repo, data = kev_project
    new = tmp_path / "new.json"
    new.write_text(json.dumps(kev_scan(repo, data)))
    (data / "cisa-kev.json").unlink()
    earlier = kev_scan(repo, data)
    earlier["scanned_at"] = "2000-01-01T00:00:00Z"
    if legacy:
        del earlier["coverage"]["kev"]
        for finding in earlier["findings"]:
            del finding["evidence"]["exploitation"]
    old = tmp_path / "old.json"
    old.write_text(json.dumps(earlier))
    result = json.loads(cli_output(repo, "diff", old, new, "--json"))
    assert result["unchanged"] == 4
    assert (
        result["changed"] == result["new_findings"] == result["resolved_findings"] == []
    )

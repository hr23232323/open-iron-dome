import json
import re
import subprocess
import sys

import pytest

from oidome import __version__, cloud_run, gcloud, iam, scanner
from oidome.cli import main


def test_version(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert capsys.readouterr().out.strip() == f"oidome {__version__}"


def test_no_command_is_an_error():
    with pytest.raises(SystemExit) as exit_info:
        main([])
    assert exit_info.value.code != 0


def test_scan_requires_project():
    with pytest.raises(SystemExit) as exit_info:
        main(["scan"])
    assert exit_info.value.code != 0


def service(name, **annotations):
    return {
        "metadata": {
            "name": name,
            "labels": {cloud_run.LOCATION: "us-central1"},
            "annotations": {
                f"run.googleapis.com/{k}": v for k, v in annotations.items()
            },
        }
    }


def stub_gcloud(
    monkeypatch,
    *responses,
    project_policy=(0, {"bindings": []}, b""),
    accounts=(0, [], b""),
    keys=None,
):
    """Answer Cloud Run reads in order, and IAM reads from the keyword arguments."""
    pending = iter(responses)
    commands = []

    def run(args, *, env, stdin, timeout, capture_output):
        assert stdin == subprocess.DEVNULL
        assert env["CLOUDSDK_CORE_DISABLE_USAGE_REPORTING"] == "true"
        assert env["CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK"] == "true"
        assert env["CLOUDSDK_CORE_DISABLE_FILE_LOGGING"] == "true"
        assert env["CLOUDSDK_CORE_LOG_HTTP"] == "false"
        assert "--quiet" in args
        if args[1:3] == ["projects", "get-iam-policy"]:
            # The runtime identity read. Not counted among the Cloud Run commands.
            assert args[3] == "example-project"
            code, data, err = project_policy
            return subprocess.CompletedProcess(
                args, code, json.dumps(data).encode(), err
            )
        assert "--project=example-project" in args
        if args[1:3] == ["iam", "service-accounts"]:
            # The keys check. Not counted among the Cloud Run commands either.
            if args[3] == "list":
                code, data, err = accounts
            else:
                assert args[3:5] == ["keys", "list"] and "--managed-by=user" in args
                email = args[5].removeprefix("--iam-account=")
                code, data, err = (keys or {}).get(email, (0, [], b""))
            return subprocess.CompletedProcess(
                args, code, json.dumps(data).encode(), err
            )
        assert args[:3] == ["gcloud", "run", "services"]
        assert args[3] in {"list", "get-iam-policy"}
        commands.append(args)
        code, data, err = next(pending)
        return subprocess.CompletedProcess(args, code, json.dumps(data).encode(), err)

    monkeypatch.setattr(subprocess, "run", run)
    return commands


SCAN = ["scan", "--project", "example-project"]


def test_service_projection_only_requests_env_names_and_references():
    fields = cloud_run.SERVICE_FORMAT.removeprefix("json(").removesuffix(")").split(",")
    assert {f for f in fields if "containers" in f} == {
        "spec.template.spec.containers[].env[].name",
        "spec.template.spec.containers[].env[].valueFrom",
    }
    assert not re.search(r"\.value\b", cloud_run.SERVICE_FORMAT)


def test_secret_names_across_containers_survive_an_unreadable_env_list(
    monkeypatch, capsys
):
    app = service("web", **{"invoker-iam-disabled": "true"})
    containers = [
        {"env": [{"name": "DB_PASSWORD"}]},
        {"env": {"unexpected": "synthetic-malformed-input"}},
        {"env": [{"name": "APP_TOKEN"}, {"name": "DB_PASSWORD"}]},
    ]
    app["spec"] = {"template": {"spec": {"containers": containers}}}
    stub_gcloud(monkeypatch, (0, [app], b""))
    assert main([*SCAN, "--json"]) == 1
    output = capsys.readouterr().out
    assert "synthetic-malformed-input" not in output
    *secrets, exposure = json.loads(output)["findings"]
    assert exposure["rule"] == cloud_run.RULE
    resource = "projects/example-project/locations/us-central1/services/web"
    assert [(s["id"], s["evidence"]) for s in secrets] == [
        (
            f"{cloud_run.PLAIN_SECRET_RULE}:{resource}/env/{name}",
            {"variable_name": name},
        )
        for name in ("APP_TOKEN", "DB_PASSWORD")
    ]


def test_scan_evaluates_service_settings(monkeypatch, capsys):
    services = [
        service("storefront", **{"invoker-iam-disabled": "true"}),
        service("worker"),
        service("private"),
        service("internal", ingress="internal"),
        service("lb", ingress="internal-and-cloud-load-balancing"),
    ]
    binding = {"role": "roles/run.invoker", "members": ["allUsers"]}
    commands = stub_gcloud(
        monkeypatch,
        (0, services, b""),
        (0, {"bindings": [binding]}, b""),
        (0, {"bindings": [dict(binding, condition={"title": "test"})]}, b""),
    )
    assert main([*SCAN, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["coverage"]["checked"] == 5
    assert len(report["findings"]) == 2
    store, worker = report["findings"]
    assert store["id"].endswith(
        "projects/example-project/locations/us-central1/services/storefront"
    )
    assert store["evidence"] == {
        "ingress": "all",
        "invocation": "Invoker IAM check disabled",
        "audience": "anonymous",
    }
    assert worker["evidence"]["invocation"] == "allUsers has roles/run.invoker"
    assert [args[4] for args in commands[1:]] == ["worker", "private"]
    assert all("--region=us-central1" in args for args in commands[1:])


@pytest.mark.parametrize(
    ("member", "role", "reason"),
    [
        (
            "allAuthenticatedUsers",
            "roles/run.invoker",
            "Any Google account has the Invoker role",
        ),
        (
            "allUsers",
            "roles/run.servicesInvoker",
            "Everyone has roles/run.servicesInvoker",
        ),
        ("allUsers", "roles/run.admin", "Everyone has roles/run.admin"),
        (
            "allAuthenticatedUsers",
            "roles/editor",
            "Any Google account has roles/editor",
        ),
    ],
)
def test_any_public_grant_that_allows_invocation_is_a_finding(
    monkeypatch, capsys, member, role, reason
):
    monkeypatch.setenv("COLUMNS", "200")
    policy = {"bindings": [{"role": role, "members": ["user:a@example.com", member]}]}
    responses = [(0, [service("worker")], b""), (0, policy, b"")]
    stub_gcloud(monkeypatch, *responses)
    assert main([*SCAN, "--json"]) == 0
    evidence = json.loads(capsys.readouterr().out)["findings"][0]["evidence"]
    assert evidence["invocation"] == f"{member} has {role}"
    stub_gcloud(monkeypatch, *responses)
    assert main(SCAN) == 0
    assert reason in capsys.readouterr().out


def test_private_and_non_invoking_grants_are_not_findings(monkeypatch, capsys):
    bindings = [
        {"role": "roles/run.invoker", "members": ["user:a@example.com"]},
        {"role": "roles/run.viewer", "members": ["allUsers"]},
    ]
    stub_gcloud(
        monkeypatch, (0, [service("worker")], b""), (0, {"bindings": bindings}, b"")
    )
    assert main([*SCAN, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["coverage"]["checked"] == 1 and not report["findings"]


def test_impersonation_notice_does_not_reduce_coverage(monkeypatch, capsys):
    notice = (
        b"WARNING: This command is using service account impersonation. All API "
        b"calls will be executed as [reader@example-project.iam.gserviceaccount.com]."
        b"\n"
    )
    policy = {"bindings": [{"role": "roles/run.invoker", "members": ["allUsers"]}]}
    stub_gcloud(monkeypatch, (0, [service("worker")], notice), (0, policy, notice))
    assert main([*SCAN, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["coverage"]["status"] == "complete"
    assert len(report["findings"]) == 1


def test_other_warnings_still_reduce_coverage(monkeypatch, capsys):
    notice = (
        b"WARNING: This command is using service account impersonation. All API "
        b"calls will be executed as [reader@example-project.iam.gserviceaccount.com]."
        b"\nWARNING: something else\n"
    )
    stub_gcloud(monkeypatch, (0, [], notice))
    assert main([*SCAN, "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["coverage"]["status"] == "incomplete"


def test_failed_policy_preserves_findings_and_redacts_errors(monkeypatch, capsys):
    services = [
        service("worker"),
        service("storefront", **{"invoker-iam-disabled": "true"}),
    ]
    stub_gcloud(monkeypatch, (0, services, b""), (1, {}, b"private fake error details"))
    assert main(SCAN) == 1
    out = capsys.readouterr().out
    assert "Coverage incomplete (1/2 listed services checked" in out
    assert "services/worker" in out and "storefront" in out
    assert "private fake" not in out


@pytest.mark.parametrize(
    ("code", "data", "err", "listed", "status"),
    [
        (1, [], b"read denied", None, 1),
        (0, [], b"some regions were unreachable", 0, 1),
        (0, {}, b"", None, 1),
        (0, [], b"", 0, 0),
    ],
)
def test_inventory_coverage(monkeypatch, capsys, code, data, err, listed, status):
    stub_gcloud(monkeypatch, (code, data, err))
    assert main([*SCAN, "--json"]) == status
    coverage = json.loads(capsys.readouterr().out)["coverage"]
    assert coverage["listed"] == listed
    assert bool(coverage["errors"]) == bool(status)


def test_malformed_resource_is_never_used_as_an_argument(monkeypatch, capsys):
    commands = stub_gcloud(monkeypatch, (0, [service("--account=fake")], b""))
    assert main(SCAN) == 1
    assert len(commands) == 1
    assert "--account" not in capsys.readouterr().out


def test_second_scan_remembers_only_exact_finding_ids(monkeypatch, tmp_path, capsys):
    storefront = service("storefront", **{"invoker-iam-disabled": "true"})
    worker = service("worker", **{"invoker-iam-disabled": "true"})
    stub_gcloud(monkeypatch, (0, [storefront], b""), (0, [storefront, worker], b""))
    assert main([*SCAN, "--json"]) == 0
    original = json.loads(capsys.readouterr().out)["findings"][0]
    assert original["intentional"] is False
    intent = tmp_path / "intentional.txt"
    intent.write_text(original["id"] + "\n*\n", encoding="utf-8")

    assert main([*SCAN, "--json", "--intent-file", str(intent)]) == 0
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert findings[0]["resource"].endswith("/worker")
    assert findings[0]["intentional"] is False
    assert findings[1] == dict(original, intentional=True)


def test_report_limit_prioritizes_findings_needing_review(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.setattr(scanner, "REPORT_LIMIT", 1)
    services = [
        service(name, **{"invoker-iam-disabled": "true"}) for name in ("aaa", "zzz")
    ]
    stub_gcloud(monkeypatch, (0, services, b""))
    intent = tmp_path / "intentional.txt"
    intent.write_text(
        f"{cloud_run.RULE}:projects/example-project/locations/us-central1/services/aaa\n",
        encoding="utf-8",
    )
    assert main([*SCAN, "--intent-file", str(intent)]) == 0
    out = capsys.readouterr().out
    assert "needs review" in out and "zzz" in out
    assert "Additional findings: 1" in out


def test_unreadable_intent_file_stops_before_discovery(monkeypatch, tmp_path):
    commands = stub_gcloud(monkeypatch)
    with pytest.raises(SystemExit) as exc:
        main([*SCAN, "--intent-file", str(tmp_path / "missing")])
    assert exc.value.code == 2
    assert not commands


def test_project_number_explains_how_to_get_id_without_any_cloud_read(
    monkeypatch, capsys
):
    commands = stub_gcloud(monkeypatch)
    assert main(["scan", "--project", "123456789012"]) == 1
    out = capsys.readouterr().out
    assert "project number" in out and "project picker" in out
    assert "Findings unavailable" in out and "Findings: 0" not in out
    assert not commands


@pytest.mark.parametrize("as_json", [False, True])
def test_permission_error_shows_safe_excerpt_and_local_command(
    monkeypatch, capsys, as_json
):
    error = (
        b"ERROR: PERMISSION_DENIED: Permission 'run.services.getIamPolicy' denied "
        b"on resource fake-private-name (or resource may not exist).\n"
        b"Authorization: Bearer fake-token\x1b[31m"
    )
    stub_gcloud(monkeypatch, (0, [service("worker")], b""), (1, {}, error))
    assert main([*SCAN, "--json"] if as_json else SCAN) == 1
    out = capsys.readouterr().out
    assert "Permission 'run.services.getIamPolicy' denied" in out
    assert "fake-private-name" not in out and "fake-token" not in out
    command = (
        "gcloud run services get-iam-policy worker --region=us-central1 "
        "--project=example-project --quiet --format=none"
    )
    if as_json:
        assert json.loads(out)["coverage"]["errors"][0]["debug_command"] == command
    else:
        assert f"Inspect locally:\n      {command}" in out


@pytest.mark.parametrize(
    ("stderr", "expected"),
    [
        (b"PERMISSION_DENIED: SERVICE_DISABLED", "API is disabled"),
        (b"You do not currently have an active account selected.", "gcloud auth list"),
        (b"something unexpected", "gcloud exited with code 1"),
    ],
)
def test_list_failure_diagnostic(monkeypatch, capsys, stderr, expected):
    stub_gcloud(monkeypatch, (1, {}, stderr))
    assert main(SCAN) == 1
    out = capsys.readouterr().out
    assert expected in out
    assert "gcloud run services list --project=example-project" in out
    assert "Findings unavailable" in out


@pytest.mark.parametrize(
    ("tty", "as_json"), [(True, False), (False, False), (True, True)]
)
def test_progress_precedes_reads_and_respects_output_mode(
    monkeypatch, capsys, tty, as_json
):
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.setattr(sys.stderr, "isatty", lambda: tty)
    public = service("storefront", **{"invoker-iam-disabled": "true"})
    pending = [service("worker"), public]
    stub_gcloud(monkeypatch, (0, pending, b""), (1, {}, b"denied"))
    run = subprocess.run
    updates = []

    def observe(*args, **kwargs):
        updates.append(capsys.readouterr().err)
        return run(*args, **kwargs)

    monkeypatch.setattr(subprocess, "run", observe)
    assert main([*SCAN, "--json"] if as_json else SCAN) == 1
    output = capsys.readouterr()
    if tty and not as_json:
        assert "Discovering Cloud Run services" in updates[0]
        assert "Checking Cloud Run service 1/2" in updates[1]
        assert "Checking Cloud Run service 2/2" in updates[2]
        assert "Listing service accounts" in updates[2]
        assert "Reading project roles" in updates[3]
    else:
        assert updates == ["", "", "", ""] and not output.err
    if as_json:
        assert json.loads(output.out)["coverage"]["checked"] == 1


def test_table_is_readable_with_long_names_and_preserves_both_reasons(
    monkeypatch, capsys
):
    monkeypatch.setenv("COLUMNS", "60")
    public = service(
        "customer-dashboard-preview-for-staging", **{"invoker-iam-disabled": "true"}
    )
    policy = {"bindings": [{"role": "roles/run.invoker", "members": ["allUsers"]}]}
    stub_gcloud(monkeypatch, (0, [public, service("shop")], b""), (0, policy, b""))
    assert main(SCAN) == 0
    out = capsys.readouterr().out
    assert "Public invocation configured on 2 services" in out
    table = out[out.index("Service ") : out.rindex("\n\n")]
    assert all(len(line) <= 60 for line in table.splitlines())
    for label in (
        "Service",
        "Region",
        "Why it matched",
        "Review",
        "Everyone",
        "Invoker",
        "needs review",
    ):
        assert label in table
    assert "projects/" not in table


@pytest.mark.parametrize(
    ("tty", "term", "no_color", "as_json", "art", "ansi"),
    [
        (True, "xterm", "", False, True, True),
        (True, "xterm", "1", False, True, False),
        (False, "xterm", "", False, False, False),
        (True, "dumb", "", False, False, False),
        (True, "xterm", "", True, False, False),
    ],
)
def test_visual_style_is_terminal_only(
    monkeypatch, capsys, tty, term, no_color, as_json, art, ansi
):
    monkeypatch.setattr(sys.stdout, "isatty", lambda: tty)
    monkeypatch.setenv("TERM", term)
    monkeypatch.setenv("NO_COLOR", no_color)
    stub_gcloud(
        monkeypatch, (0, [service("shop", **{"invoker-iam-disabled": "true"})], b"")
    )
    assert main([*SCAN, "--json"] if as_json else SCAN) == 0
    out = capsys.readouterr().out
    assert (".---." in out) == art
    assert ("\x1b[" in out) == ansi
    if as_json:
        assert json.loads(out)["findings"][0]["intentional"] is False
    else:
        assert "Coverage complete" in out and "needs review" in out
        if ansi:
            assert "\x1b[33mneeds review\x1b[0m" in out


@pytest.mark.parametrize(
    ("account", "default"),
    [
        ("123456789012-compute@developer.gserviceaccount.com", True),
        ("worker@example-project.iam.gserviceaccount.com", False),
        (None, None),
    ],
)
def test_service_context_uses_only_inventory(monkeypatch, capsys, account, default):
    app = service("worker", **{"invoker-iam-disabled": "true"})
    app["metadata"]["annotations"][cloud_run.LAST_MODIFIER] = "build@example.test"
    app["spec"] = {
        "template": {
            "spec": {
                "serviceAccountName": account,
                "containers": [{"env": ["private-fixture"]}],
            }
        }
    }
    app["metadata"]["annotations"][cloud_run.URLS] = json.dumps(
        [
            "https://worker-123456789012.us-central1.run.app",
            "https://worker-example.run.app",
            "https://not-a-run-address.example.test",
        ]
    )
    app["status"] = {
        "url": "https://worker-example.run.app",
        "conditions": [
            {"type": "RoutesReady", "lastTransitionTime": "other"},
            {"type": "Ready", "lastTransitionTime": "2024-11-29T10:00:00Z"},
        ],
    }
    commands = stub_gcloud(monkeypatch, (0, [app], b""))
    assert main([*SCAN, "--json"]) == 0
    out = capsys.readouterr().out
    assert "private-fixture" not in out
    assert f"--format={cloud_run.SERVICE_FORMAT}" in commands[0]
    assert len(commands) == 1
    context = json.loads(out)["findings"][0]["context"]
    assert context == {
        "urls": [
            "https://worker-123456789012.us-central1.run.app",
            "https://worker-example.run.app",
        ],
        "last_modifier": "build@example.test",
        "last_ready_transition_at": "2024-11-29T10:00:00Z",
        "runtime_service_account": account,
        "uses_default_compute_account": default,
        "runtime_account_project_roles": [] if account else None,
    }


def test_table_shows_deploy_date_and_runtime_identity_under_each_row(
    monkeypatch, capsys
):
    monkeypatch.setenv("COLUMNS", "50")
    old = service("old-preview", **{"invoker-iam-disabled": "true"})
    old["status"] = {
        "conditions": [{"type": "Ready", "lastTransitionTime": "2024-11-29T10:00:00Z"}]
    }
    old["spec"] = {
        "template": {
            "spec": {
                "serviceAccountName": (
                    "123456789012-compute@developer.gserviceaccount.com"
                )
            }
        }
    }
    web = service("web", **{"invoker-iam-disabled": "true"})
    web["spec"] = {
        "template": {
            "spec": {"serviceAccountName": "web-sa@example-project.iam.example"}
        }
    }
    bare = service("bare", **{"invoker-iam-disabled": "true"})
    stub_gcloud(monkeypatch, (0, [old, web, bare], b""))
    assert main(SCAN) == 0
    out = capsys.readouterr().out
    flat = " ".join(out.split())
    assert "last deployed 2024-11-29 · runs as the default compute account" in flat
    assert "  runs as web-sa\n" in out
    table = out[out.index("Service ") : out.rindex("\n\n")]
    assert all(len(line) <= 50 for line in table.splitlines())


def test_all_projects_text_lists_quiet_projects_on_one_line(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.chdir(tmp_path)
    app = service("shop", **{"invoker-iam-disabled": "true"})

    def run(args, **kwargs):
        if args[1:3] == ["projects", "list"]:
            inventory = [{"projectId": p} for p in ("app", "empty-a", "empty-b", "off")]
            return subprocess.CompletedProcess(
                args, 0, json.dumps(inventory).encode(), b""
            )
        if args[1:3] == ["iam", "service-accounts"]:
            return subprocess.CompletedProcess(args, 0, b"[]", b"")
        if args[1:3] == ["projects", "get-iam-policy"]:
            return subprocess.CompletedProcess(args, 0, b'{"bindings": []}', b"")
        if "--project=off" in args:
            return subprocess.CompletedProcess(args, 1, b"", api_off("off"))
        services = [app] if "--project=app" in args else []
        return subprocess.CompletedProcess(args, 0, json.dumps(services).encode(), b"")

    monkeypatch.setattr(subprocess, "run", run)
    assert main(["scan", "--all-projects"]) == 0
    out = capsys.readouterr().out
    assert "4/4 listed projects fully checked" in out
    assert out.count("Exposure and access · ") == 2
    assert "No Cloud Run services (2): empty-a, empty-b" in out
    assert "Cloud Run API not enabled (1): off" in out


def test_default_intent_file_handles_reasons_and_unmatched_entries(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".oidome").mkdir()
    finding_id = (
        f"{cloud_run.RULE}:projects/example-project/locations/us-central1/services/shop"
    )
    (tmp_path / ".oidome/intent.txt").write_text(
        f"# decisions\n{finding_id} # public shop\n\nmissing-id # no longer seen\n"
    )
    app = service("shop", **{"invoker-iam-disabled": "true"})
    stub_gcloud(monkeypatch, (0, [app], b""), (1, {}, b"failed"))
    assert main([*SCAN, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["findings"][0]["intentional"]
    assert report["findings"][0]["intent_reason"] == "public shop"
    assert report["intent_review"] == {"unmatched_lines": [4], "lines_omitted": 0}
    assert main(SCAN) == 1
    out = capsys.readouterr().out
    assert "Lines: 2, 4" in out and "Incomplete coverage" in out


def test_omitted_intentional_finding_still_matches(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(scanner, "REPORT_LIMIT", 1)
    intent = tmp_path / "decisions"
    intent.write_text(
        f"{cloud_run.RULE}:projects/example-project/locations/us-central1/services/shop"
    )
    inventory = [
        service(name, **{"invoker-iam-disabled": "true"}) for name in ("shop", "worker")
    ]
    stub_gcloud(monkeypatch, (0, inventory, b""))
    assert main([*SCAN, "--intent-file", str(intent), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["findings_omitted"] == 1 and "intent_review" not in report


def test_app_scope_in_non_repo_directory(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    elsewhere = service("web")
    elsewhere["metadata"]["labels"][cloud_run.LOCATION] = "us-east1"
    services = [
        elsewhere,
        service("unrelated"),
        service("web"),
        service("api", ingress="internal"),
    ]
    commands = stub_gcloud(monkeypatch, (0, services, b""), (0, {}, b""))
    assert (
        main(
            [
                *SCAN,
                "--service",
                "us-central1/web",
                "--service",
                "api",
                "--service",
                "typo",
                "--json",
            ]
        )
        == 1
    )
    report = json.loads(capsys.readouterr().out)
    assert report["coverage"]["listed"] == report["coverage"]["checked"] == 2
    assert [error["resource"] for error in report["coverage"]["errors"]] == ["typo"]
    assert [cmd[4:6] for cmd in commands[1:]] == [["web", "--region=us-central1"]]
    assert (
        "--filter=metadata.name=api OR metadata.name=typo OR metadata.name=web"
        in commands[0]
    )
    assert not list(tmp_path.iterdir())


def test_all_projects_from_non_repo_keeps_success_and_failed_coverage(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.chdir(tmp_path)
    app = service("shop", **{"invoker-iam-disabled": "true"})
    seen = []

    def run(args, **kwargs):
        assert kwargs["env"]["CLOUDSDK_CORE_DISABLE_USAGE_REPORTING"] == "true"
        seen.append(args)
        if args[1:3] == ["projects", "list"]:
            assert "--filter=lifecycleState=ACTIVE" in args
            return subprocess.CompletedProcess(
                args,
                0,
                b'[{"projectId":"good-project"},{"projectId":"denied-project"}]',
                b"",
            )
        if args[1:3] == ["iam", "service-accounts"]:
            return subprocess.CompletedProcess(args, 0, b"[]", b"")
        if args[1:3] == ["projects", "get-iam-policy"]:
            return subprocess.CompletedProcess(args, 0, b'{"bindings": []}', b"")
        assert args[1:4] == ["run", "services", "list"]
        if "--project=denied-project" in args:
            return subprocess.CompletedProcess(args, 1, b"", b"PERMISSION_DENIED")
        assert "--project=good-project" in args
        return subprocess.CompletedProcess(args, 0, json.dumps([app]).encode(), b"")

    monkeypatch.setattr(subprocess, "run", run)
    decisions = tmp_path / "decisions"
    decisions.write_text(
        f"{cloud_run.RULE}:projects/good-project/"
        "locations/us-central1/services/shop # expected"
    )
    assert (
        main(["scan", "--all-projects", "--intent-file", str(decisions), "--json"]) == 1
    )
    report = json.loads(capsys.readouterr().out)
    assert len(seen) == 7 and report["scope"] == "all-projects"
    assert report["coverage"]["status"] == "incomplete"
    assert (report["coverage"]["checked"], report["coverage"]["listed"]) == (1, 2)
    failed, good = report["projects"]
    assert failed["coverage"]["listed"] is None
    assert good["findings"][0]["intentional"] and "intent_review" not in report


@pytest.mark.parametrize(
    ("returncode", "expected", "listed"), [(0, 0, 0), (1, 1, None)]
)
def test_all_projects_distinguishes_empty_from_failed_discovery(
    monkeypatch, capsys, returncode, expected, listed
):
    def run(args, **kwargs):
        assert args[1:3] == ["projects", "list"]
        return subprocess.CompletedProcess(args, returncode, b"[]", b"")

    monkeypatch.setattr(subprocess, "run", run)
    assert main(["scan", "--all-projects", "--json"]) == expected
    assert json.loads(capsys.readouterr().out)["coverage"]["listed"] == listed


def api_off(consumer):
    # Shaped like gcloud's real error for a project without the Cloud Run API.
    return (
        "ERROR: (gcloud.run.services.list) PERMISSION_DENIED: Cloud Run Admin API "
        f"has not been used in project {consumer} before or it is disabled.\n"
        "- '@type': type.googleapis.com/google.rpc.ErrorInfo\n"
        "  domain: googleapis.com\n"
        "  metadata:\n"
        f"    consumer: projects/{consumer}\n"
        "    service: run.googleapis.com\n"
        "  reason: SERVICE_DISABLED\n"
    ).encode()


@pytest.mark.parametrize("as_json", [False, True])
def test_project_without_the_cloud_run_api_is_a_complete_empty_result(
    monkeypatch, capsys, as_json
):
    stub_gcloud(monkeypatch, (1, [], api_off("example-project")))
    assert main([*SCAN, "--json"] if as_json else SCAN) == 0
    out = capsys.readouterr().out
    if as_json:
        report = json.loads(out)
        assert report["coverage"] == {
            "status": "complete",
            "listed": 0,
            "checked": 0,
            "errors": [],
            "errors_omitted": 0,
            "api_enabled": False,
            "service_accounts": {"listed": 0, "checked": 0},
            "project_policy_read": True,
        }
        assert report["findings"] == []
    else:
        assert "Coverage complete" in out
        assert "Cloud Run API is not enabled" in out


def test_api_off_in_another_project_is_still_a_failed_read(monkeypatch, capsys):
    # A separate quota project can be the one without the API.
    stub_gcloud(monkeypatch, (1, [], api_off("quota-project")))
    assert main([*SCAN, "--json"]) == 1
    coverage = json.loads(capsys.readouterr().out)["coverage"]
    assert coverage["status"] == "incomplete" and coverage["listed"] is None
    assert coverage["api_enabled"] is True


def test_requested_service_is_still_missing_when_the_api_is_off(monkeypatch, capsys):
    stub_gcloud(monkeypatch, (1, [], api_off("example-project")))
    assert main([*SCAN, "--service", "web", "--json"]) == 1
    coverage = json.loads(capsys.readouterr().out)["coverage"]
    assert coverage["errors"][0]["resource"] == "web"


def test_all_projects_stays_complete_when_some_have_no_cloud_run_api(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.chdir(tmp_path)

    def run(args, **kwargs):
        if args[1:3] == ["projects", "list"]:
            inventory = b'[{"projectId":"app-project"},{"projectId":"empty-project"}]'
            return subprocess.CompletedProcess(args, 0, inventory, b"")
        if args[1:3] == ["iam", "service-accounts"]:
            return subprocess.CompletedProcess(args, 0, b"[]", b"")
        if args[1:3] == ["projects", "get-iam-policy"]:
            return subprocess.CompletedProcess(args, 0, b'{"bindings": []}', b"")
        if "--project=empty-project" in args:
            return subprocess.CompletedProcess(args, 1, b"", api_off("empty-project"))
        return subprocess.CompletedProcess(args, 0, b"[]", b"")

    monkeypatch.setattr(subprocess, "run", run)
    assert main(["scan", "--all-projects", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["coverage"]["status"] == "complete"
    assert (report["coverage"]["checked"], report["coverage"]["listed"]) == (2, 2)
    enabled = {p["project"]: p["coverage"]["api_enabled"] for p in report["projects"]}
    assert enabled == {"app-project": True, "empty-project": False}


def with_account(app, account):
    app["spec"] = {"template": {"spec": {"serviceAccountName": account}}}
    return app


DEFAULT_ACCOUNT = "123456789012-compute@developer.gserviceaccount.com"
OWN_ACCOUNT = "web@example-project.iam.gserviceaccount.com"


def test_public_service_with_a_broad_role_gets_a_second_high_finding(
    monkeypatch, capsys
):
    monkeypatch.setenv("COLUMNS", "200")
    public = {"invoker-iam-disabled": "true"}
    services = [
        with_account(service("api", **public), OWN_ACCOUNT),
        with_account(service("web", **public), DEFAULT_ACCOUNT),
    ]
    policy = {
        "bindings": [
            {"role": "roles/editor", "members": [f"serviceAccount:{DEFAULT_ACCOUNT}"]},
            {
                "role": "roles/datastore.user",
                "members": [
                    f"serviceAccount:{DEFAULT_ACCOUNT}",
                    f"serviceAccount:{OWN_ACCOUNT}",
                    "user:someone@example.test",
                ],
            },
            {"role": "not a role", "members": [f"serviceAccount:{OWN_ACCOUNT}"]},
        ]
    }
    stub_gcloud(monkeypatch, (0, services, b""), project_policy=(0, policy, b""))
    assert main([*SCAN, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["schema_version"] == 2
    assert report["checks"] == [
        cloud_run.RULE,
        cloud_run.IDENTITY_RULE,
        cloud_run.PRIVATE_IDENTITY_RULE,
        cloud_run.PLAIN_SECRET_RULE,
        iam.KEY_RULE,
        iam.ACCESS_RULE,
    ]
    identity, api, web, access = report["findings"]
    assert access["rule"] == iam.ACCESS_RULE
    # The broad identity is its own high finding and sorts first.
    assert identity["rule"] == cloud_run.IDENTITY_RULE
    assert identity["id"] == f"{cloud_run.IDENTITY_RULE}:{web['resource']}"
    assert identity["severity"] == "high" and not identity["intentional"]
    assert identity["evidence"] == {
        "runtime_service_account": DEFAULT_ACCOUNT,
        "broad_roles": ["roles/editor"],
    }
    assert "dedicated service account" in identity["next_step"]
    # Exposure findings stay informational and carry the roles as context.
    assert {api["rule"], web["rule"]} == {cloud_run.RULE}
    assert api["severity"] == web["severity"] == "info"
    assert web["context"]["runtime_account_project_roles"] == [
        "roles/editor",
        "roles/datastore.user",
    ]
    assert api["context"]["runtime_account_project_roles"] == ["roles/datastore.user"]

    stub_gcloud(monkeypatch, (0, services, b""), project_policy=(0, policy, b""))
    assert main(SCAN) == 0
    out = capsys.readouterr().out
    assert "Public invocation configured on 2 services" in out
    assert "Broad project access on 1 public service" in out
    row = next(line for line in out.splitlines() if "Editor" in line)
    assert row.split() == [
        "web",
        "us-central1",
        "default",
        "compute",
        "account",
        "Editor",
        "needs",
        "review",
    ]


def test_exposure_and_identity_are_confirmed_separately(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    app = with_account(
        service("web", **{"invoker-iam-disabled": "true"}), DEFAULT_ACCOUNT
    )
    policy = {
        "bindings": [
            {"role": "roles/owner", "members": [f"serviceAccount:{DEFAULT_ACCOUNT}"]}
        ]
    }
    resource = "projects/example-project/locations/us-central1/services/web"
    (tmp_path / ".oidome").mkdir()
    (tmp_path / ".oidome/intent.txt").write_text(
        f"{cloud_run.RULE}:{resource} # public website\n"
    )
    stub_gcloud(monkeypatch, (0, [app], b""), project_policy=(0, policy, b""))
    assert main([*SCAN, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    identity, access, exposure = report["findings"]
    assert access["rule"] == iam.ACCESS_RULE and not access["intentional"]
    assert exposure["intentional"] and exposure["intent_reason"] == "public website"
    assert identity["rule"] == cloud_run.IDENTITY_RULE and not identity["intentional"]
    assert identity["evidence"]["broad_roles"] == ["roles/owner"]
    assert "intent_review" not in report

    with (tmp_path / ".oidome/intent.txt").open("a") as decisions:
        decisions.write(f"{cloud_run.IDENTITY_RULE}:{resource} # accepted for now\n")
        decisions.write(f"{access['id']} # the default account, for now\n")
    stub_gcloud(monkeypatch, (0, [app], b""), project_policy=(0, policy, b""))
    assert main([*SCAN, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert all(finding["intentional"] for finding in report["findings"])
    assert "intent_review" not in report


def test_unreadable_project_policy_keeps_findings_and_marks_coverage(
    monkeypatch, capsys
):
    app = with_account(service("web", **{"invoker-iam-disabled": "true"}), OWN_ACCOUNT)
    stub_gcloud(
        monkeypatch, (0, [app], b""), project_policy=(1, {}, b"PERMISSION_DENIED")
    )
    assert main([*SCAN, "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    finding = report["findings"][0]
    assert finding["context"]["runtime_account_project_roles"] is None
    assert finding["severity"] == "info"
    error = report["coverage"]["errors"][0]
    assert error["resource"] == "projects/example-project IAM policy"
    assert error["debug_command"].startswith(
        "gcloud projects get-iam-policy example-project"
    )


def test_app_scan_reads_no_project_policy_when_service_is_missing(monkeypatch, capsys):
    # With no project policy to hand out, the stub fails if one is requested.
    stub_gcloud(
        monkeypatch,
        (0, [], b""),
        project_policy=None,
    )
    assert main([*SCAN, "--service", "private", "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["findings"] == []
    assert report["coverage"]["project_policy_read"] is None


KEYED = "deployer@example-project.iam.gserviceaccount.com"
KEY_ID = "0123456789abcdef0123456789abcdef01234567"


def key(key_id=KEY_ID, account=KEYED, **fields):
    return {
        "name": f"projects/example-project/serviceAccounts/{account}/keys/{key_id}",
        "validAfterTime": "2024-11-16T05:00:00Z",
        "validBeforeTime": "9999-12-31T23:59:59Z",
        **fields,
    }


def test_user_managed_keys_are_findings_and_broad_roles_make_them_high(
    monkeypatch, capsys
):
    monkeypatch.setenv("COLUMNS", "200")
    accounts = [{"email": KEYED}, {"email": OWN_ACCOUNT}, {"email": DEFAULT_ACCOUNT}]
    keys = {
        KEYED: (0, [key()], b""),
        OWN_ACCOUNT: (
            0,
            [
                key("a" * 40, OWN_ACCOUNT),
                key("b" * 40, OWN_ACCOUNT, disabled=True),
                key("c" * 40, OWN_ACCOUNT, validBeforeTime="2020-01-01T00:00:00Z"),
            ],
            b"",
        ),
    }
    policy = {
        "bindings": [{"role": "roles/editor", "members": [f"serviceAccount:{KEYED}"]}]
    }
    stubs = {"accounts": (0, accounts, b""), "keys": keys}
    stub_gcloud(monkeypatch, (0, [], b""), project_policy=(0, policy, b""), **stubs)
    assert main([*SCAN, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["coverage"]["service_accounts"] == {"listed": 3, "checked": 3}
    broad, access, plain = report["findings"]
    assert access["evidence"]["member"] == f"serviceAccount:{KEYED}"
    assert broad["id"] == (
        f"{iam.KEY_RULE}:projects/example-project/serviceAccounts/{KEYED}/keys/{KEY_ID}"
    )
    assert broad["rule"] == iam.KEY_RULE and broad["severity"] == "high"
    assert broad["evidence"] == {
        "service_account": KEYED,
        "account_disabled": False,
        "created_at": "2024-11-16T05:00:00Z",
        "expires_at": None,
        "project_roles": ["roles/editor"],
    }
    assert "copy of this key" in broad["next_step"]
    # Disabled and expired keys cannot be used, so only the live one is reported.
    assert plain["resource"].endswith("/keys/" + "a" * 40)
    assert plain["severity"] == "info" and plain["evidence"]["project_roles"] == []

    stub_gcloud(monkeypatch, (0, [], b""), project_policy=(0, policy, b""), **stubs)
    assert main(SCAN) == 0
    out = capsys.readouterr().out
    assert "3/3 service accounts checked" in out
    assert "User-managed keys on 2 service accounts" in out
    # In the access table an account is named with the project that holds it.
    assert "deployer@example-project Editor needs review" in " ".join(out.split())
    # The other key's account has no broad role, and the table says so.
    assert any(line.split()[3:4] == ["none"] for line in out.splitlines())
    assert "3 findings: 3 need review, 0 intentional" in out
    row = next(line for line in out.splitlines() if line.startswith("deployer"))
    assert row.split() == [
        "deployer",
        "2024-11-16",
        "never",
        "Editor",
        "needs",
        "review",
    ]
    assert KEY_ID not in out


def test_key_reads_that_fail_keep_other_findings_and_mark_coverage(monkeypatch, capsys):
    accounts = [{"email": KEYED}, {"email": OWN_ACCOUNT}, {"email": "--flag=bad"}]
    keys = {KEYED: (1, [], b"PERMISSION_DENIED"), OWN_ACCOUNT: (0, [key()], b"")}
    stub_gcloud(monkeypatch, (0, [], b""), accounts=(0, accounts, b""), keys=keys)
    assert main([*SCAN, "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["coverage"]["service_accounts"] == {"listed": 3, "checked": 1}
    assert len(report["findings"]) == 1
    resources = [error["resource"] for error in report["coverage"]["errors"]]
    assert resources == [
        "projects/example-project service accounts",
        f"projects/example-project/serviceAccounts/{KEYED}",
    ]
    assert "--flag" not in json.dumps(report)


def test_unreadable_account_inventory_leaves_the_count_unknown(monkeypatch, capsys):
    stub_gcloud(monkeypatch, (0, [], b""), accounts=(1, [], b"PERMISSION_DENIED"))
    assert main(SCAN) == 1
    out = capsys.readouterr().out
    assert "service account inventory unavailable" in out
    assert "gcloud iam service-accounts list --project=example-project" in out


def test_app_scan_leaves_keys_out(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".oidome").mkdir()
    (tmp_path / ".oidome/intent.txt").write_text(
        f"{iam.KEY_RULE}:projects/example-project/serviceAccounts/{KEYED}/keys/{KEY_ID}"
        " # used by CI\n"
    )
    # With no account inventory to hand out, the stub fails if one is requested.
    stub_gcloud(
        monkeypatch, (0, [service("web", ingress="internal")], b""), accounts=None
    )
    assert main([*SCAN, "--service", "web", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["checks"] == list(cloud_run.RULES)
    assert report["coverage"]["service_accounts"] is None
    assert "intent_review" not in report


def test_key_decisions_are_remembered_with_their_reason(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".oidome").mkdir()
    (tmp_path / ".oidome/intent.txt").write_text(
        f"{iam.KEY_RULE}:projects/example-project/serviceAccounts/{KEYED}/keys/{KEY_ID}"
        " # used by CI\n"
    )
    stub_gcloud(
        monkeypatch,
        (0, [], b""),
        accounts=(0, [{"email": KEYED}], b""),
        keys={KEYED: (0, [key()], b"")},
    )
    assert main([*SCAN, "--json"]) == 0
    finding = json.loads(capsys.readouterr().out)["findings"][0]
    assert finding["intentional"] and finding["intent_reason"] == "used by CI"


def test_only_listed_read_only_commands_can_run(monkeypatch):
    def run(*args, **kwargs):
        raise AssertionError("gcloud was started for a command that is not allowed")

    monkeypatch.setattr(subprocess, "run", run)
    for command in (
        ["run", "services", "delete", "web"],
        ["run", "services", "add-iam-policy-binding", "web"],
        ["projects", "set-iam-policy", "example-project"],
        ["iam", "service-accounts", "keys", "create", "key.json"],
        ["iam", "service-accounts", "delete", "x"],
        ["storage", "buckets", "list"],
        [],
    ):
        with pytest.raises(ValueError):
            gcloud.read(command, "json")
    # Every allowed command is a list or a policy read.
    assert {command[-1] for command in gcloud.ALLOWED} == {"list", "get-iam-policy"}


def test_members_with_owner_or_editor_are_findings(monkeypatch, capsys):
    monkeypatch.setenv("COLUMNS", "200")
    agent = "serviceAccount:123456@cloudservices.gserviceaccount.com"
    policy = {
        "bindings": [
            {"role": "roles/owner", "members": ["user:ada@example.test"]},
            {
                "role": "roles/editor",
                "members": [
                    "group:devs@example.test",
                    f"serviceAccount:{DEFAULT_ACCOUNT}",
                    agent,
                    "allAuthenticatedUsers",
                    "user:bad name\x1b[31m@example.test",
                ],
            },
            {"role": "roles/viewer", "members": ["user:reader@example.test"]},
        ]
    }
    stub_gcloud(monkeypatch, (0, [], b""), project_policy=(0, policy, b""))
    assert main([*SCAN, "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["coverage"]["project_policy_read"] is True
    # A name that is not plain text is a coverage gap, never output.
    assert [error["resource"] for error in report["coverage"]["errors"]] == [
        "projects/example-project IAM policy"
    ]
    assert "\\u001b" not in json.dumps(report)
    found = {
        item["evidence"]["member"]: (
            item["evidence"]["member_type"],
            item["evidence"]["role"],
            item["severity"],
        )
        for item in report["findings"]
    }
    # Google's own API agent is skipped, and Viewer is not a broad role.
    assert found == {
        "allAuthenticatedUsers": ("public", "roles/editor", "high"),
        "group:devs@example.test": ("group", "roles/editor", "info"),
        f"serviceAccount:{DEFAULT_ACCOUNT}": (
            "service_account",
            "roles/editor",
            "info",
        ),
        "user:ada@example.test": ("user", "roles/owner", "info"),
    }
    owner = next(item for item in report["findings"] if "ada" in item["id"])
    assert owner["id"] == (
        f"{iam.ACCESS_RULE}:projects/example-project/members/"
        "user:ada@example.test/roles/owner"
    )

    del policy["bindings"][1]["members"][-1]
    stub_gcloud(monkeypatch, (0, [], b""), project_policy=(0, policy, b""))
    assert main(SCAN) == 0
    out = capsys.readouterr().out
    assert "Broad roles held by 4 members" in out
    rows = [line.split() for line in out.splitlines() if "needs review" in line]
    assert ["ada@example.test", "Owner", "needs", "review"] in rows
    assert ["default", "compute", "account", "Editor", "needs", "review"] in rows
    assert ["group:devs@example.test", "Editor", "needs", "review"] in rows


def test_unreadable_project_policy_says_access_is_unknown(monkeypatch, capsys):
    stub_gcloud(monkeypatch, (0, [], b""), project_policy=(1, {}, b"PERMISSION_DENIED"))
    assert main(SCAN) == 1
    out = capsys.readouterr().out
    assert "Project roles unavailable" in out
    assert "No member holds a broad role" not in out


def test_all_projects_lists_each_broad_member_once(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("COLUMNS", "200")

    def run(args, **kwargs):
        if args[1:3] == ["projects", "list"]:
            inventory = [{"projectId": "one"}, {"projectId": "two"}]
            return subprocess.CompletedProcess(args, 0, json.dumps(inventory), b"")
        if args[1:3] == ["projects", "get-iam-policy"]:
            policy = {
                "bindings": [
                    {"role": "roles/owner", "members": ["user:ada@example.test"]}
                ]
            }
            return subprocess.CompletedProcess(args, 0, json.dumps(policy), b"")
        return subprocess.CompletedProcess(args, 0, b"[]", b"")

    monkeypatch.setattr(subprocess, "run", run)
    assert main(["scan", "--all-projects"]) == 0
    out = capsys.readouterr().out
    # Projects with nothing but their owner stay on the quiet line.
    assert "No Cloud Run services (2): one, two" in out
    assert "Broad roles held by" not in out
    row = next(line for line in out.splitlines() if line.startswith("ada@"))
    assert row.split() == [
        "ada@example.test",
        "Owner",
        "one,",
        "two",
        "needs",
        "review",
    ]
    assert "2 findings: 2 need review, 0 intentional" in out


def test_json_file_saves_the_report_beside_the_text(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    stub_gcloud(monkeypatch, (0, [service("web", ingress="internal")], b""))
    assert main([*SCAN, "--json-file", ".oidome/report.json"]) == 0
    assert "Exposure and access · example-project" in capsys.readouterr().out
    saved = tmp_path / ".oidome/report.json"
    assert json.loads(saved.read_text())["project"] == "example-project"
    assert saved.stat().st_mode & 0o077 == 0

    stub_gcloud(monkeypatch, (0, [], b""))
    assert main([*SCAN, "--json-file", str(tmp_path)]) == 2
    assert "Could not write" in capsys.readouterr().err


def test_failed_json_write_preserves_the_previous_report(monkeypatch, tmp_path):
    saved = tmp_path / "report.json"
    saved.write_text("prior report")
    stub_gcloud(monkeypatch, (0, [], b""))

    def interrupted_write(report, stream, **kwargs):
        stream.write("{")
        raise OSError("simulated interrupted write")

    monkeypatch.setattr(json, "dump", interrupted_write)
    assert main([*SCAN, "--json-file", str(saved)]) == 2
    assert saved.read_text() == "prior report"
    assert list(tmp_path.iterdir()) == [saved]


def test_roles_that_can_rewrite_the_project_policy_count_as_broad(monkeypatch, capsys):
    monkeypatch.setenv("COLUMNS", "200")
    app = with_account(service("web", **{"invoker-iam-disabled": "true"}), OWN_ACCOUNT)
    policy = {
        "bindings": [
            {
                "role": "roles/iam.securityAdmin",
                "members": [f"serviceAccount:{OWN_ACCOUNT}"],
            },
            {
                "role": "roles/resourcemanager.projectIamAdmin",
                "members": ["user:ada@example.test"],
            },
            # Powerful, but it cannot change the project policy on its own.
            {"role": "roles/run.admin", "members": ["user:dev@example.test"]},
        ]
    }
    stub_gcloud(monkeypatch, (0, [app], b""), project_policy=(0, policy, b""))
    assert main([*SCAN, "--json"]) == 0
    findings = json.loads(capsys.readouterr().out)["findings"]
    identity = next(f for f in findings if f["rule"] == cloud_run.IDENTITY_RULE)
    assert identity["evidence"]["broad_roles"] == ["roles/iam.securityAdmin"]
    members = {
        f["evidence"]["member"]: f["evidence"]["role"]
        for f in findings
        if f["rule"] == iam.ACCESS_RULE
    }
    assert members == {
        f"serviceAccount:{OWN_ACCOUNT}": "roles/iam.securityAdmin",
        "user:ada@example.test": "roles/resourcemanager.projectIamAdmin",
    }

    stub_gcloud(monkeypatch, (0, [app], b""), project_policy=(0, policy, b""))
    assert main(SCAN) == 0
    out = " ".join(capsys.readouterr().out.split())
    assert "ada@example.test Project IAM Admin needs review" in out
    assert "Security Admin needs review" in out

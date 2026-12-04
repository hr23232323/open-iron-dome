import json
import subprocess

import pytest

from oidome import __version__, cloud_run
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


def stub_gcloud(monkeypatch, *responses):
    pending = iter(responses)
    commands = []

    def run(args, *, env, stdin, timeout, capture_output):
        assert stdin == subprocess.DEVNULL
        assert env["CLOUDSDK_CORE_DISABLE_USAGE_REPORTING"] == "true"
        assert env["CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK"] == "true"
        assert env["CLOUDSDK_CORE_DISABLE_FILE_LOGGING"] == "true"
        assert env["CLOUDSDK_CORE_LOG_HTTP"] == "false"
        assert "--quiet" in args
        assert "--project=example-project" in args
        assert args[:3] == ["gcloud", "run", "services"]
        assert args[3] in {"list", "get-iam-policy"}
        commands.append(args)
        code, data, err = next(pending)
        return subprocess.CompletedProcess(args, code, json.dumps(data).encode(), err)

    monkeypatch.setattr(subprocess, "run", run)
    return commands


SCAN = ["scan", "--project", "example-project"]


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
    }
    assert worker["evidence"]["invocation"] == "allUsers has roles/run.invoker"
    assert [args[4] for args in commands[1:]] == ["worker", "private"]
    assert all("--region=us-central1" in args for args in commands[1:])


def test_failed_policy_preserves_findings_and_redacts_errors(monkeypatch, capsys):
    services = [
        service("worker"),
        service("storefront", **{"invoker-iam-disabled": "true"}),
    ]
    stub_gcloud(monkeypatch, (0, services, b""), (1, {}, b"private fake error details"))
    assert main(SCAN) == 1
    out = capsys.readouterr().out
    assert "Coverage incomplete (1/2 listed services checked)" in out
    assert "services/worker" in out and "services/storefront" in out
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

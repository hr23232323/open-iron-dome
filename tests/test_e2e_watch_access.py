"""Exercise the real CLI with generated, synthetic CI and scheduler artifacts."""

import json
import subprocess
import sys

from test_watch_access import matrix_file, row, time


def cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "oidome", *map(str, args)],
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_role_regression_in_actual_pytest_junit(tmp_path):
    matrix = matrix_file(tmp_path, [("foreign-read", "other-tenant", "deny")])
    test = tmp_path / "test_synthetic_permission.py"
    test.write_text(
        "def test_tenant_filter(record_property):\n"
        "    invoices = [{'tenant': 'one', 'id': 7}]\n"
        "    visible = [r for r in invoices if r['tenant'] == 'two']\n"
        "    record_property('oidome.run', 'build-12')\n"
        "    record_property('oidome.case', 'foreign-read')\n"
        "    record_property('oidome.observed', 'allow' if visible else 'deny')\n"
    )
    junit = tmp_path / "ci.xml"
    for expected in ("confirmed", "unexpected_allow"):
        subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                test,
                "--junitxml",
                junit,
                "-o",
                "junit_family=xunit1",
            ],
            cwd=tmp_path,
            capture_output=True,
            check=True,
            timeout=30,
        )
        run = cli("access", "--matrix", matrix, "--junit", junit, "--json")
        assert run.returncode == 0, run.stderr
        assert json.loads(run.stdout)["counts"] == {expected: 1}
        if expected == "confirmed":
            test.write_text(test.read_text().replace("if r['tenant'] == 'two'", ""))

    text = cli("access", "--matrix", matrix, "--junit", junit)
    assert "unexpected_allow" in text.stdout
    missing = cli(
        "access", "--matrix", matrix, "--junit", tmp_path / "missing", "--json"
    )
    assert missing.returncode == 1
    assert json.loads(missing.stdout)["counts"] == {"unverified": 1}


def test_watch_replays_missing_then_recovered_slot(tmp_path):
    path = tmp_path / "receipts.jsonl"
    args = [
        "watch",
        "--kind",
        "review",
        "--receipts",
        path,
        "--scope",
        "shop-prod",
        "--start",
        time(0),
        "--end",
        time(2),
        "--every-minutes",
        "60",
        "--json",
    ]
    path.write_text(json.dumps(row(0, review_status="changed")) + "\n")
    incomplete = cli(*args)
    assert incomplete.returncode == 1, incomplete.stderr
    assert json.loads(incomplete.stdout)["missing_slots"] == 1
    with path.open("a") as f:
        f.write(json.dumps(row(1, review_status="unchanged")) + "\n")
    complete = cli(*args)
    assert complete.returncode == 0, complete.stderr
    assert json.loads(complete.stdout)["gaps"] == []


def test_verify_fix_catches_a_regression_in_executed_app_behavior(tmp_path):
    # Two routes share an access rule. Their legitimate cross-tenant flows differ.
    app = tmp_path / "test_synthetic_app.py"
    app.write_text(
        "import json\n"
        "from pathlib import Path\n"
        "import pytest\n"
        "settings = json.loads(Path('policy.json').read_text())\n"
        "def visible(route, owns):\n"
        "    scope = settings['grants'][settings['routes'][route]]\n"
        "    return scope == 'all' or owns\n"
        "@pytest.mark.parametrize('route,owns', "
        "[('report',False),('report',True),('catalog',False)])\n"
        "def test_observe(route, owns, record_property):\n"
        "    record_property('oidome.run', settings['run'])\n"
        "    record_property('oidome.case', f'{route}-{int(owns)}')\n"
        "    observed = 'allow' if visible(route, owns) else 'deny'\n"
        "    record_property('oidome.observed', observed)\n"
    )
    for run, report_rule, catalog_rule in (
        ("original", "public", "public"),
        ("overcorrected", "tenant", "tenant"),
        ("corrected", "tenant", "public"),
    ):
        (tmp_path / "policy.json").write_text(
            json.dumps(
                {
                    "run": run,
                    "routes": {"report": report_rule, "catalog": catalog_rule},
                    "grants": {"public": "all", "tenant": "own"},
                }
            )
        )
        (tmp_path / f"{run}.json").write_text(
            json.dumps(
                {
                    "run": run,
                    "cases": [
                        {
                            "id": name,
                            "actor": "member",
                            "action": name,
                            "expected": expected,
                        }
                        for name, expected in (
                            ("report-0", "deny"),
                            ("report-1", "allow"),
                            ("catalog-0", "allow"),
                        )
                    ],
                }
            )
        )
        subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                app.name,
                "-o",
                "junit_family=xunit1",
                f"--junitxml={run}.xml",
            ],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
    for run, verdict, exit_code in (
        ("overcorrected", "needs_changes", 1),
        ("corrected", "verified_for_matrix", 0),
    ):
        result = cli(
            "verify-fix",
            "--before-matrix",
            tmp_path / "original.json",
            "--before-junit",
            tmp_path / "original.xml",
            "--after-matrix",
            tmp_path / f"{run}.json",
            "--after-junit",
            tmp_path / f"{run}.xml",
            "--json",
        )
        assert result.returncode == exit_code
        review = json.loads(result.stdout)
        assert review["verdict"] == verdict
        statuses = {row["id"]: row["status"] for row in review["cases"]}
        assert statuses["report-0"] == "corrected"
        assert (statuses.get("catalog-0") == "regression") == (run == "overcorrected")

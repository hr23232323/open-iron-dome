import json
import subprocess
import sys
from pathlib import Path

import pytest

from oidome import fix_review

BENCH = Path(__file__).resolve().parents[1] / "benchmarks/agent_review"


@pytest.mark.parametrize(
    ("kind", "verdict", "status", "code"),
    [
        ("fix-clean", "verified_for_matrix", "corrected", 0),
        ("fix-regression", "needs_changes", "regression", 1),
        ("fix-gap", "insufficient_evidence", "unverified", 1),
        ("fix-rollout", "needs_changes", "regression", 1),
    ],
)
def test_installed_cli_reviews_both_builds(
    tmp_path, monkeypatch, kind, verdict, status, code
):
    monkeypatch.syspath_prepend(str(BENCH))
    from fix_case import build_fix

    build_fix(kind, 817, tmp_path)
    args = []
    for flag, side in (("before", "old"), ("after", "new")):
        args += [
            f"--{flag}-matrix",
            str(tmp_path / side / "matrix.json"),
            f"--{flag}-junit",
            str(tmp_path / side / "checks.xml"),
        ]
    result = subprocess.run(
        [sys.executable, "-m", "oidome", "verify-fix", *args, "--json"],
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == code
    report = json.loads(result.stdout)
    assert report["verdict"] == verdict
    assert status in {row["status"] for row in report["cases"]}
    assert report["preserved"] >= 10


def test_contract_drift_and_missing_guards_block_closure():
    old = {
        "id": "read",
        "actor": "member",
        "action": "browse",
        "expected": "allow",
        "observed": "allow",
        "status": "confirmed",
    }
    assert fix_review.transition(old, None) == (
        "unverified",
        "missing_from_candidate_contract",
    )
    assert fix_review.transition(old, {**old, "actor": "admin"}) == (
        "unverified",
        "contract_changed",
    )
    denied = {**old, "observed": "deny", "status": "unexpected_deny"}
    assert fix_review.transition(None, denied) == ("candidate_failure", "new_case")
    assert fix_review.transition(denied, denied)[0] == "persistent_failure"
    data = {"cases": [old], "coverage": {"complete": True}, "run": "same"}
    result = fix_review.compare(data, data)
    assert not result["coverage"]["complete"] and not result["cases"]
    assert result["verdict"] == "insufficient_evidence"

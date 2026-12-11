"""Compare two CI observations against the owner's permission contract."""

import json
import sys
from pathlib import Path

from oidome import access

FAILURES = {"unexpected_allow", "unexpected_deny"}


def add_parser(commands):
    parser = commands.add_parser(
        "verify-fix", help="Check which permissions a candidate build fixed or broke."
    )
    for label in ("before", "after"):
        parser.add_argument(f"--{label}-matrix", required=True, type=Path)
        parser.add_argument(f"--{label}-junit", required=True, type=Path)
    parser.add_argument("--json", action="store_true")
    parser.set_defaults(handler=run)


def transition(old, new):
    if new is None:
        return "unverified", "missing_from_candidate_contract"
    if old and any(old[k] != new[k] for k in ("actor", "action", "expected")):
        return "unverified", "contract_changed"
    if new["status"] == "unverified":
        return "unverified", new["reason"]
    if old is None:
        if new["status"] in FAILURES:
            return "candidate_failure", "new_case"
        return "added_check", None
    if old["status"] == "unverified":
        if new["status"] in FAILURES:
            return "candidate_failure", "baseline_unverified"
        return "unverified", "baseline_unverified"
    if new["status"] == "confirmed":
        return ("corrected" if old["status"] in FAILURES else "preserved"), None
    return ("persistent_failure" if old["status"] in FAILURES else "regression"), None


def compare(before, after):
    old = {row["id"]: row for row in before["cases"]}
    new = {row["id"]: row for row in after["cases"]}
    changes = []
    preserved = 0
    for key in sorted(old.keys() | new.keys()):
        prior, current = old.get(key), new.get(key)
        status, reason = transition(prior, current)
        if status == "preserved":
            preserved += 1
            continue
        row = current or prior
        changes.append(
            {
                "id": key,
                "actor": row["actor"],
                "action": row["action"],
                "expected": row["expected"],
                "status": status,
                "reason": reason,
                "before": prior["observed"] if prior else None,
                "after": current["observed"] if current else None,
            }
        )
    statuses = {row["status"] for row in changes}
    distinct = before["run"] != after["run"]
    complete = (
        distinct
        and before["coverage"]["complete"]
        and after["coverage"]["complete"]
        and "unverified" not in statuses
    )
    if not distinct:
        verdict = "insufficient_evidence"
        # Same-run observations cannot establish a transition between builds.
        changes = []
        preserved = 0
    elif statuses & {"candidate_failure", "regression", "persistent_failure"}:
        verdict = "needs_changes"
    elif not complete:
        verdict = "insufficient_evidence"
    elif "corrected" in statuses:
        verdict = "verified_for_matrix"
    else:
        verdict = "no_correction_observed"
    return {
        "schema_version": 1,
        "before_run": before["run"],
        "after_run": after["run"],
        "verdict": verdict,
        "coverage": {
            "complete": complete,
            "distinct_runs": distinct,
            "before": before["coverage"],
            "after": after["coverage"],
        },
        "preserved": preserved,
        "cases": changes,
    }


def run(args):
    try:
        before = access.analyze(args.before_matrix, args.before_junit)
        after = access.analyze(args.after_matrix, args.after_junit)
    except ValueError:
        print("Expected two readable owner permission matrices.", file=sys.stderr)
        return 2
    report = compare(before, after)
    if args.json:
        print(json.dumps(report))
    else:
        print(f"{report['verdict']}  {before['run']} -> {after['run']}")
        for row in report["cases"]:
            print(
                row["id"],
                row["actor"],
                row["action"],
                row["status"],
                row["reason"] or "",
            )
        print(f"Previously working checks preserved: {report['preserved']}")
    return 0 if report["verdict"] == "verified_for_matrix" else 1

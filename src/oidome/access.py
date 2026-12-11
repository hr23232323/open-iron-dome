"""Compare an owner's permission matrix with JUnit observations from one run."""

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from xml.etree import ElementTree

from oidome.local_artifact import load_json, read_bytes

LIMIT = 2 * 1024 * 1024
LABEL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}")
DECISIONS = ("allow", "deny")


def add_parser(commands):
    parser = commands.add_parser(
        "access", help="Review local permission-test evidence."
    )
    parser.add_argument("--matrix", required=True, type=Path)
    parser.add_argument("--junit", required=True, type=Path)
    parser.add_argument("--json", action="store_true")
    parser.set_defaults(handler=run)


def _matrix(path):
    matrix = load_json(path, LIMIT)
    if (
        not isinstance(matrix, dict)
        or not isinstance(matrix.get("run"), str)
        or not LABEL.fullmatch(matrix["run"])
        or not isinstance(matrix.get("cases"), list)
        or not 1 <= len(matrix["cases"]) <= 500
    ):
        raise ValueError
    seen = set()
    for row in matrix["cases"]:
        if (
            not isinstance(row, dict)
            or any(
                not isinstance(row.get(key), str) or not LABEL.fullmatch(row[key])
                for key in ("id", "actor", "action")
            )
            or row.get("expected") not in DECISIONS
            or row["id"] in seen
        ):
            raise ValueError
        seen.add(row["id"])
    return matrix


def _observations(path, run, cases):
    # Read properties from the testcase itself so another suite/run cannot
    # supply the outcome. Failure details, messages and stdout stay local.
    xml = read_bytes(path, LIMIT).decode("utf-8")
    if "<!DOCTYPE" in xml or "\x00" in xml:
        raise ValueError
    root = ElementTree.fromstring(xml)
    if root.tag not in ("testsuites", "testsuite"):
        raise ValueError

    # Suite trees can be nested. A testcase-like element in failure details
    # or captured output is data from the test, never a sibling result.
    suites = [root]
    tests = []
    while suites:
        suite = suites.pop()
        suites.extend(suite.findall("testsuite"))
        if suite.tag == "testsuite":
            tests.extend(suite.findall("testcase"))
    observations = defaultdict(list)
    for test in tests:
        props = defaultdict(list)
        for prop in test.findall("properties/property"):
            key = prop.get("name")
            if key in ("oidome.run", "oidome.case", "oidome.observed"):
                props[key].append(prop.get("value"))

        names = set(props["oidome.case"]) & cases
        if not names or run not in props["oidome.run"]:
            continue
        if any(
            len(props[key]) != 1
            for key in ("oidome.run", "oidome.case", "oidome.observed")
        ):
            outcome = "invalid_test_properties"
        elif (
            any(
                child.tag not in ("properties", "system-out", "system-err")
                for child in test
            )
            or test.get("status") not in (None, "run", "passed", "success", "completed")
            or test.get("result") not in (None, "passed", "success", "completed")
            or test.get("disabled") not in (None, "false", "0")
        ):
            # Includes failure, error, skip and runner-specific retry markers.
            outcome = "test_did_not_complete"
        elif props["oidome.observed"][0] not in DECISIONS:
            outcome = "invalid_test_properties"
        else:
            outcome = props["oidome.observed"][0]
        for name in names:
            observations[name].append(outcome)
    return observations


def analyze(matrix_path, junit_path):
    matrix = _matrix(matrix_path)
    errors = []
    try:
        observations = _observations(
            junit_path, matrix["run"], {row["id"] for row in matrix["cases"]}
        )
    except (ValueError, ElementTree.ParseError, LookupError):
        errors.append("unreadable_or_invalid_junit")
        observations = {}
    rows = []
    counts = Counter()
    for case in matrix["cases"]:
        evidence = observations.get(case["id"], [])
        row = {key: case[key] for key in ("id", "actor", "action", "expected")}
        observed = None
        if not evidence:
            reason = "missing_test_for_run"
        elif len(evidence) > 1:
            reason = "ambiguous_test_results"
        elif evidence[0] not in DECISIONS:
            reason = evidence[0]
        else:
            observed = evidence[0]
            reason = None
        if observed is None:
            status = "unverified"
        elif observed == case["expected"]:
            status = "confirmed"
        elif observed == "allow":
            status = "unexpected_allow"
        else:
            status = "unexpected_deny"
        counts[status] += 1
        rows.append({**row, "observed": observed, "status": status, "reason": reason})
    return {
        "schema_version": 1,
        "run": matrix["run"],
        "cases": rows,
        "counts": dict(counts),
        "coverage": {
            "complete": not errors and not counts["unverified"],
            "errors": errors,
        },
    }


def run(args):
    try:
        report = analyze(args.matrix, args.junit)
    except ValueError:
        print("Expected a readable, valid owner permission matrix.", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report))
    else:
        print(f"Permission checks for {report['run']}")
        for row in report["cases"]:
            detail = row["reason"] or f"observed {row['observed']}"
            print(
                f"{row['id']}  {row['actor']}  {row['action']}  expected "
                f"{row['expected']}  {row['status']} ({detail})"
            )
        for error in report["coverage"]["errors"]:
            print(error)
    return 0 if report["coverage"]["complete"] else 1

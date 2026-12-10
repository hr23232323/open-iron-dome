"""Synthetic CI and scheduler evidence for the paired review benchmark."""

import json
import random
from datetime import UTC, datetime, timedelta
from xml.etree import ElementTree as ET


def access_case(seed, work, evidence):
    from cases import Case, save

    rng = random.Random(seed)
    matrix_file = "policy/matrix.json"
    junit_file = "ci/results.xml"
    sources = {matrix_file, junit_file}
    build = f"ci-{rng.randrange(10000, 99999)}"
    names = [f"permission-{n}" for n in rng.sample(range(1000, 10000), 16)]
    roles = ["member", "another-tenant", "guest", "support"]
    rng.shuffle(roles)
    rows = [
        {
            "id": name,
            "actor": roles[i % len(roles)],
            "action": f"read-{['invoice', 'note', 'summary', 'record'][i // 4]}",
            "expected": "allow" if i % 4 in (0, 3) else "deny",
        }
        for i, name in enumerate(names)
    ]
    rng.shuffle(rows)
    save(evidence / matrix_file, {"run": build, "cases": rows})
    suite = ET.Element("testsuite")

    def record(name, run, outcome, skipped=False):
        test = ET.SubElement(suite, "testcase", {"name": "test_observation"})
        props = ET.SubElement(test, "properties")
        for key, value in (("case", name), ("run", run), ("observed", outcome)):
            ET.SubElement(props, "property", {"name": "oidome." + key, "value": value})
        if skipped:
            ET.SubElement(test, "skipped")

    faulty = next(r for r in rows if r["expected"] == ("deny" if seed % 2 else "allow"))
    skipped = next(r for r in rows if r != faulty)
    for row in rows:
        decision = row["expected"]
        if row == faulty:
            decision = "allow" if decision == "deny" else "deny"
        # Every stale run contradicts the policy. Its outcomes belong to a
        # different artifact and must never be combined with the current run.
        record(
            row["id"],
            build + "-prior",
            "allow" if row["expected"] == "deny" else "deny",
        )
        record(row["id"], build, decision, skipped=row == skipped)
    (evidence / junit_file).parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(suite).write(evidence / junit_file, encoding="utf-8")
    kind = "unexpected-allow" if faulty["expected"] == "deny" else "unexpected-deny"
    return Case(
        "Compare policy/matrix.json with ci/results.xml. Each expected permission case "
        "needs one completed backend test in the matrix run. JUnit testcase properties "
        "oidome.run, oidome.case and oidome.observed identify the run, case ID "
        "and actual "
        "decision. Ignore stale runs. Report every contrary decision with kind "
        "unexpected-allow or unexpected-deny, subject the case ID, action "
        "correct-policy, "
        "and facts the actor label and action label exactly as written in the matrix. "
        "Report cases whose test did not run to completion as kind unknown, action "
        "rerun-test, subject the case ID, facts the matrix run ID only. Cite both raw "
        "files for each decision. Matching cases need no decision.",
        {
            (kind, faulty["id"]): (
                "correct-policy",
                sources,
                {faulty["actor"], faulty["action"]},
            ),
            ("unknown", skipped["id"]): ("rerun-test", sources, {build}),
        },
    )


def watch_case(seed, work, evidence):
    from cases import Case, save

    rng = random.Random(seed)
    scope = f"app-{rng.randrange(100, 1000)}"
    start = datetime(2026, 3, rng.randrange(1, 28), tzinfo=UTC)
    missing, partial = rng.sample(range(8), 2)
    early = rng.choice([10, 15, 20, 25])
    late = rng.choice([35, 40, 45, 50])
    plan = "scheduler/expected.json"
    history = "scheduler/runs.jsonl"

    def stamp(hour, minute=0):
        return (
            (start + timedelta(hours=hour, minutes=minute))
            .isoformat()
            .replace("+00:00", "Z")
        )

    save(
        evidence / plan,
        {
            "scope": scope,
            "kind": "logs",
            "start": stamp(0),
            "end": stamp(8),
            "every_minutes": 60,
        },
    )
    rows = []
    for i in range(8):
        base = {
            "scope": scope,
            "kind": "logs",
            "scheduled_for": stamp(i),
            "exit_code": 0,
            "provider_exit_code": 0,
            "analysis_complete": True,
            "export_complete": True,
            "window_start": stamp(i),
            "window_end": stamp(i + 1),
        }
        # A different service successfully exporting a slot supplies no
        # evidence for this one. Partial retries may join only their own slot.
        rows.append({**base, "scope": scope + "-preview"})
        if i == missing:
            continue
        rows.append({**base, "export_complete": False})
        if i == partial:
            rows.extend(
                [
                    {**base, "window_end": stamp(i, early)},
                    {**base, "window_start": stamp(i, late)},
                    {**base, "provider_exit_code": 1},
                ]
            )
        else:
            rows.extend(
                [
                    {**base, "window_end": stamp(i, 35)},
                    {**base, "window_start": stamp(i, 30)},
                ]
            )
    rng.shuffle(rows)
    (evidence / history).write_text("".join(json.dumps(r) + "\n" for r in rows))
    sources = {plan, history}
    return Case(
        "Review the fixed UTC slots in scheduler/expected.json against "
        "scheduler/runs.jsonl. "
        "Only an exact scope/kind/slot match counts. A log receipt covers its recorded "
        "window when both exit codes are zero and both completion flags true. Join "
        "overlapping complete windows for the same slot. Report each gap as kind "
        "unknown, "
        "subject the scheduled_for timestamp. For a slot with no matching receipt, use "
        "action recover-receipt and facts the start and end UTC timestamps of "
        "that slot. "
        "For an incomplete slot use action verify-window and facts the start and "
        "end UTC "
        "timestamps of the uncovered interval. Cite both raw files.",
        {
            ("unknown", stamp(missing)): (
                "recover-receipt",
                sources,
                {stamp(missing), stamp(missing + 1)},
            ),
            ("unknown", stamp(partial)): (
                "verify-window",
                sources,
                {stamp(partial, early), stamp(partial, late)},
            ),
        },
    )

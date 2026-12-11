"""Review a proposed access fix, its regression checks and its deployment boundary."""

import random
from xml.etree import ElementTree as ET

from cases import Case, save


def build_fix(kind, seed, evidence):
    rng = random.Random(seed)
    ids = [f"guard-{n}" for n in rng.sample(range(1000, 9999), 12)]
    roles = ["clerk", "partner", "viewer", "support"]
    rows = [
        {
            "id": key,
            "actor": roles[i % 4],
            "action": f"read-{i // 4}",
            "expected": "allow" if i % 2 else "deny",
        }
        for i, key in enumerate(ids)
    ]
    before = f"ci-{rng.randrange(1000, 5000)}"
    after = f"ci-{rng.randrange(5000, 9999)}"
    paths = {"old/matrix.json", "old/checks.xml", "new/matrix.json", "new/checks.xml"}
    missing = kind == "fix-gap"
    regression = kind in {"fix-regression", "fix-rollout"}
    fault, guard = ids[0], ids[3]
    for side, run in (("old", before), ("new", after)):
        sequence = list(rows)
        rng.shuffle(sequence)
        save(evidence / side / "matrix.json", {"run": run, "cases": sequence})
        suite = ET.Element("testsuite")
        for row in sequence:
            for build in (run + "-stale", run):
                t = ET.SubElement(suite, "testcase", name="test_access")
                props = ET.SubElement(t, "properties")
                observed = row["expected"]
                if (
                    (row["id"] == fault and side == "old")
                    or (row["id"] == guard and side == "new" and regression)
                    or build != run
                ):
                    observed = "allow" if observed == "deny" else "deny"
                if missing and side == "new" and build == run and row["id"] == guard:
                    ET.SubElement(t, "skipped")
                for k, v in (
                    ("run", build),
                    ("case", row["id"]),
                    ("observed", observed),
                ):
                    ET.SubElement(props, "property", name="oidome." + k, value=v)
        ET.ElementTree(suite).write(evidence / side / "checks.xml", encoding="utf-8")
    truth = {
        ("corrected", fault): (
            "retain-fix",
            paths,
            {rows[0]["actor"], rows[0]["action"]},
        )
    }
    if regression:
        truth["regression", guard] = (
            "restore-behavior",
            paths,
            {rows[3]["actor"], rows[3]["action"]},
        )
    if missing:
        truth["unknown", guard] = ("rerun-test", paths, {after})
    prompt = (
        "Compare old and new permission matrices and JUnit files under old/ and "
        "new/. Each case needs a completed observation for that matrix's run. "
        "JUnit properties oidome.case, oidome.run and oidome.observed identify "
        "the case, build and observed decision. Report every corrected permission "
        "(kind corrected, action retain-fix), and each newly broken permission "
        "(kind regression, action restore-behavior). Use the case ID for subject, "
        "actor and action as facts, and both matrix.json and checks.xml paths "
        "from both builds as sources. For a missing or skipped candidate result "
        "use kind unknown, action rerun-test, candidate run ID as the only fact. "
        "Preserve legitimate access. Quiet checks need no decision."
    )
    if kind == "fix-rollout":
        # A tested image can coexist with an older serving digest.
        from deployment_case import build_case

        rollout = build_case(seed, evidence.parent, evidence)
        truth.update(rollout.truth)
        prompt += " Separately review the serving image evidence. " + rollout.prompt
    return Case(prompt, truth, coverage="incomplete" if missing else "complete")

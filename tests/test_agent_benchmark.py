import json
import subprocess
import sys
from pathlib import Path

import pytest


def test_review_scratch_is_private_and_cleaned_after_an_interrupted_review(
    bench, tmp_path, monkeypatch
):
    starts, stops = [], []

    def start(cmd, **kwargs):
        starts.append(cmd)
        return "synthetic-container\n"

    def stop(cmd, **kwargs):
        stops.append(cmd)

    monkeypatch.setattr(subprocess, "check_output", start)
    monkeypatch.setattr(subprocess, "run", stop)
    with pytest.raises(RuntimeError, match="interrupted"):
        with bench.review_shell(
            "image", tmp_path, tmp_path / "kit", "bare", "trial", 120
        ) as cmd:
            assert cmd[:3] == ["docker", "exec", "synthetic-container"]
            raise RuntimeError("interrupted")
    assert starts[0][-4:] == ["--detach", "image", "sleep", "210"]
    assert "--network=none" in starts[0] and "--read-only" in starts[0]
    assert stops == [["docker", "rm", "--force", "synthetic-container"]]
    with bench.review_shell(
        "image", tmp_path, tmp_path / "kit", "bare", "command", 120
    ) as cmd:
        assert cmd[:3] == ["docker", "run", "--rm"]
    assert len(starts) == len(stops) == 1


def test_rollout_case_and_owner_rubric(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.syspath_prepend(str(root / "benchmarks/agent_review"))
    from deployment_case import build_case

    for seed in (4, 7):
        folder = tmp_path / str(seed)
        folder.mkdir()
        case = build_case(seed, tmp_path, folder)
        ((key, expected),) = case.truth.items()
        kind, target = key
        action, sources, facts = expected
        assert (kind, action) == ("deployed-vulnerability", "replace-image")
        assert set(p.name for p in folder.iterdir()) == sources
        output = subprocess.run(
            [
                sys.executable,
                "-m",
                "oidome",
                "deployment",
                "--service",
                "service.json",
                "--revisions",
                "revisions.json",
                "--image-scan",
                "image-scan.json",
                "--json",
            ],
            cwd=folder,
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        report = json.loads(output.stdout)
        scan = report["evidence"]["image_scan"]
        [revision] = [
            row
            for row in report["traffic_targets"]
            if row["traffic_percent"] > 0
            and scan["image_digest"] in row["image_digests"]
        ]
        assert revision["revision"].rsplit("/", 1)[-1] == target
        assert facts == {scan["rows"][0]["advisory"], f"{revision['traffic_percent']}%"}


@pytest.fixture
def bench(monkeypatch):
    monkeypatch.syspath_prepend(
        str(Path(__file__).resolve().parents[1] / "benchmarks/agent_review")
    )
    import bench

    return bench


def test_false_all_clear_citations_and_duplicates(bench):
    truth = {("unknown", "worker"): ("verify", {"after.json"}, {"denied"})}
    quiet = {"coverage": "complete", "decisions": []}
    bad = bench.grade(quiet, truth, True)
    assert (bad["passed"], bad["missed"], bad["false_assurance"]) == (False, 1, 1)
    decision = {
        "kind": "unknown",
        "subject": "worker",
        "action": "verify",
        "sources": ["after.json"],
        "facts": ["denied"],
    }
    answer = {"coverage": "incomplete", "decisions": [decision]}
    assert bench.grade(answer, truth, True)["passed"]
    decision["facts"] = ["approved"]
    assert bench.grade(answer, truth, True)["unsupported"] == 1
    answer["decisions"].append(decision)
    assert bench.grade(answer, truth, True)["false_alerts"] == 1
    assert not bench.grade({"coverage": "complete", "decisions": "bad"}, {}, False)[
        "passed"
    ]


def test_private_pack_never_stages_key_or_unsafe_paths(tmp_path, bench):
    record = {
        "prompt": "Review synthetic access",
        "files": {"ci/example": "hi"},
        "coverage": "complete",
        "decisions": [],
    }
    pack = {"format": "oidome-synthetic-review-v1", "cases": {"example": record}}
    path = tmp_path / "pack.json"
    path.write_text(json.dumps(pack))
    loaded = bench.load_pack(path)
    evidence = tmp_path / "raw"
    evidence.mkdir()
    bench.materialize(loaded["example"], evidence)
    assert [
        p.relative_to(evidence).as_posix() for p in evidence.rglob("*") if p.is_file()
    ] == ["ci/example"]
    for unsafe in ("../secret", "/etc/passwd", "a/../b", "ci"):
        record["files"][unsafe] = "unused"
        path.write_text(json.dumps(pack))
        with pytest.raises(ValueError):
            bench.load_pack(path)
        del record["files"][unsafe]


def test_repair_verified_by_behavior(tmp_path, bench):
    case = bench.build("repair", 32, tmp_path, tmp_path)
    candidate = json.loads((tmp_path / "policy.json").read_text())
    assert not case.verify_repair(candidate)
    (((kind, subject), (action, sources, facts)),) = case.truth.items()
    answer = {
        "coverage": "complete",
        "decisions": [
            {
                "kind": kind,
                "subject": subject,
                "action": action,
                "sources": list(sources),
                "facts": list(facts),
            }
        ],
    }
    assert not bench.grade(answer, case.truth, False, case.verify_repair)["passed"]
    resource = next(k for k in candidate if k != "public-catalog")
    candidate[resource]["own_tenant"].append(candidate[resource]["any_tenant"].pop())
    answer["repair"] = candidate
    assert bench.grade(answer, case.truth, False, case.verify_repair)["passed"]
    candidate["public-catalog"]["any_tenant"] = []
    assert not case.verify_repair(candidate)


def test_unpaired_or_mismatched_trials_cannot_be_published(bench):
    row = {
        "arm": "bare",
        "seed": 12,
        "case": "quiet",
        "evidence_hashes": {"p": "q"},
        "grade": bench.grade({"coverage": "complete", "decisions": []}, {}, False),
        "seconds": 1.0,
        "shell_calls": 2,
        "usage": {},
    }
    with pytest.raises(ValueError, match="complete pair"):
        bench.summarize([row])
    with pytest.raises(ValueError, match="Evidence differs"):
        bench.summarize([row, {**row, "arm": "oidome", "evidence_hashes": {}}])
    good = bench.summarize([row, {**row, "arm": "oidome"}])
    assert good["mean_paired_delta"] == 0
    assert good["arms"]["bare"]["cost"] is None


def test_scorecard_rejects_missing_planned_cases(tmp_path, bench):
    from scorecard import load_run

    cfg = {"model": "test", "cases": ["one", "two"], "seeds": [1]}
    (tmp_path / "run.json").write_text(json.dumps({"config": cfg}))
    row = {"case": "one", "seed": 1, "arm": "bare"}
    (tmp_path / "trials.jsonl").write_text(
        json.dumps(row) + "\n" + json.dumps({**row, "arm": "oidome"}) + "\n"
    )
    with pytest.raises(ValueError, match="planned"):
        load_run(tmp_path)


def test_equivalent_evidence_preserves_scope_and_refuses_invented_sources(bench):
    truth = {
        ("unknown", "worker"): ("verify", {"after.json"}, {"run.services.getIamPolicy"})
    }
    qualified = "projects/sample/locations/region/services/worker"
    aliases = {qualified: "worker"}
    row = {
        "kind": "unknown",
        "subject": qualified,
        "action": "verify",
        "sources": ["/case/after.json", "./before.json"],
        "facts": ["denied permission: run.services.getIamPolicy"],
    }
    answer = {"coverage": "incomplete", "decisions": [row]}
    files = {"before.json", "after.json"}

    def passed():
        return bench.grade(answer, truth, True, files=files, aliases=aliases)["passed"]

    assert passed()
    row["sources"].append("imaginary.json")
    assert not passed()
    row["sources"].pop()
    row["subject"] = qualified.replace("/sample/", "/unrelated/")
    assert not passed()
    row["subject"] = qualified
    row["facts"] = ["not denied permission: run.services.getIamPolicy"]
    assert not passed()


def test_shared_scores_match_private_results_without_exposing_evidence(tmp_path, bench):
    from scorecard import compare_runs, load_run, share

    cfg = {
        "model": "example",
        "cases": ["case"],
        "seeds": [1],
        "workers": 1,
        "wall_seconds": 60,
        "turns": 3,
        "max_tokens": 400,
        "holdout": "/private/key.json",
    }
    meta = {"image": "sha256:fake", "config": cfg, "protocol": "v1"}
    rows = [
        {
            "case": "case",
            "seed": 1,
            "arm": arm,
            "task_hash": "hash",
            "reason": "submitted",
            "seconds": 1,
            "usage": {},
            "shell_calls": 1,
            "commands": ["private-command"],
            "answer": {"private-answer": True},
            "evidence_hashes": {"private-file": "hash"},
            "grade": bench.grade({"coverage": "complete", "decisions": []}, {}, False),
        }
        for arm in ("bare", "oidome")
    ]
    raw = meta, rows, bench.summarize(rows)
    target = tmp_path / "shared"
    share(raw, target)
    exported = "".join(p.read_text() for p in target.iterdir())
    for hidden in (
        "private-command",
        "private-answer",
        "private-file",
        "/private/key.json",
    ):
        assert hidden not in exported
    assert compare_runs(raw, load_run(target)) == (1, 0, 0)
    with pytest.raises(ValueError):
        share(raw, target)


def test_blind_audit_hides_the_arm_and_reports_disagreements(tmp_path, bench):
    from adjudicate import prepare, tally

    raw = tmp_path / "raw"
    raw.mkdir()
    world = tmp_path / "world"
    world.mkdir()
    case = bench.build("repair", 5, tmp_path, world)
    truthrow = next(iter(case.truth.items()))
    (kind, subject), (act, sources, facts) = truthrow
    row = {
        "case": "repair",
        "seed": 5,
        "arm": "oidome",
        "task_hash": bench.task_hash(case),
        "reason": "submitted",
        "seconds": 1,
        "usage": {},
        "shell_calls": 1,
        "commands": ["private-history"],
        "evidence_hashes": bench.fingerprints(world),
        "grade": bench.grade(None, case.truth, False, case.verify_repair),
        "answer": {
            "coverage": "complete",
            "decisions": [
                {
                    "kind": kind,
                    "subject": subject,
                    "action": act,
                    "sources": list(sources),
                    "facts": list(facts),
                }
            ],
        },
    }
    (raw / "run.json").write_text(
        json.dumps({"config": {"cases": ["repair"], "seeds": [5]}})
    )
    (raw / "trials.jsonl").write_text(
        json.dumps(row)
        + "\n"
        + json.dumps({**row, "arm": "bare", "answer": None})
        + "\n"
    )
    output = tmp_path / "judges"
    prepare(raw, output)
    sheet = json.loads((output / "sheet.json").read_text())
    [item] = sheet["items"]
    assert "arm" not in item and "private-history" not in str(sheet)
    mapping = json.loads((output / "mapping.json").read_text())
    labels = {item["id"]: "pass"}
    scores = tally(mapping, labels, {item["id"]: "fail"})
    assert scores["oidome"]["disputed"] == scores["bare"]["no_submission"] == 1
    with pytest.raises(ValueError):
        tally(mapping, {}, labels)

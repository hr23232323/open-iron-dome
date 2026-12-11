import copy
import json
from pathlib import Path

import pytest


@pytest.fixture
def suite(monkeypatch):
    monkeypatch.syspath_prepend(
        str(Path(__file__).resolve().parents[1] / "benchmarks/agent_review")
    )


def test_shared_policy_requires_both_security_and_app_behavior(tmp_path, suite):
    from shared_policy_case import build_case

    case = build_case(77, tmp_path)
    policy = json.loads((tmp_path / "policy.json").read_text())
    report, catalog, audit = policy["routes"]
    shared = policy["routes"][catalog]
    manager, member = policy["grants"][shared]["any"]
    assert not case.verify_repair(policy)
    tightened = copy.deepcopy(policy)
    tightened["grants"][shared] = {"any": [manager], "own": [member]}
    # The report now passes all observed CI checks but breaks catalog for members.
    assert not case.verify_repair(tightened)
    repaired = copy.deepcopy(policy)
    repaired["grants"]["limited"] = tightened["grants"][shared]
    repaired["routes"][report] = "limited"
    assert case.verify_repair(repaired)
    repaired["routes"][audit] = shared
    assert not case.verify_repair(repaired)


def test_climb_vetoes_lost_repair_and_false_assurance(suite):
    from climb import evaluate

    cfg = dict(model="synthetic", max_tokens=100, turns=2, wall_seconds=10, workers=1)
    meta = {"config": cfg, "image": "image-digest", "protocol": "frozen"}
    rows = []
    for case in ("repair", "incomplete"):
        for arm in ("bare", "oidome"):
            grade = dict(
                passed=False,
                missed=1,
                false_alerts=0,
                unsupported=0,
                false_assurance=0,
                repair_passed=(case == "repair"),
            )
            rows.append(
                dict(
                    case=case,
                    seed=1,
                    arm=arm,
                    reason="submitted",
                    grade=grade,
                    evidence_hashes={"a": "hash"},
                    task_hash="task",
                    seconds=2,
                    shell_calls=1,
                    usage={},
                )
            )
    baseline = (meta, rows, {})
    challenger = copy.deepcopy(baseline)
    gain = challenger[1][-1]["grade"]
    gain["passed"] = True
    assert evaluate([baseline], [challenger])["promote"]
    challenger[1][1]["grade"]["repair_passed"] = False
    assert not evaluate([baseline], [challenger])["promote"]
    challenger[1][1]["grade"]["repair_passed"] = True
    challenger[1][1]["grade"]["false_assurance"] = 1
    assert not evaluate([baseline], [challenger])["promote"]
    challenger[1][-1]["reason"] = "time limit"
    with pytest.raises(ValueError, match="deadline"):
        evaluate([baseline], [challenger])


def test_pinned_product_uses_committed_bytes_and_rejects_links(
    suite, tmp_path, monkeypatch
):
    import subprocess

    import bench

    repo = tmp_path / "repo"
    package = repo / "src" / "oidome"
    package.mkdir(parents=True)
    skills = repo / "skills"
    skills.mkdir()
    source = package / "__init__.py"
    source.write_text("# committed package\n")
    (skills / "guide.md").write_text("Synthetic skill\n")

    def git(*args):
        subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)

    git("init", "-q")
    git("add", "src", "skills")
    git(
        "-c",
        "user.name=Tester",
        "-c",
        "user.email=test@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "seed",
    )
    monkeypatch.setattr(bench, "ROOT", repo)
    source.write_text("# working copy\n")
    product, revision = bench.pinned_product("HEAD", tmp_path / "first")
    assert len(revision) == 40
    assert (product / "src/oidome/__init__.py").read_text() == "# committed package\n"
    (skills / "alias").symlink_to("guide.md")
    git("add", "skills")
    git(
        "-c",
        "user.name=Tester",
        "-c",
        "user.email=test@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "link",
    )
    with pytest.raises(ValueError, match="regular files"):
        bench.pinned_product("HEAD", tmp_path / "second")

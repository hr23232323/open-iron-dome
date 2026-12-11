"""Compare a candidate and incumbent on identical tasks before raising difficulty."""

import argparse
import json
from pathlib import Path

from scorecard import compare_runs, evidence_digest, load_run


def trial_index(run):
    return {(r["case"], r["seed"], r.get("repeat", 0), r["arm"]): r for r in run[1]}


def evaluate(incumbents, candidates):
    if not incumbents or len(incumbents) != len(candidates):
        raise ValueError("Each model needs an incumbent and candidate run.")
    before_total = after_total = bare_before = bare_after = 0
    repair_losses = assurances = 0
    models = set()
    for old, new in zip(incumbents, candidates, strict=True):
        compare_runs(old, new)

        def case_sources(run):
            return {
                name: digest
                for name, digest in run[0].get("sources", {}).items()
                if name.startswith("benchmarks/agent_review/")
                and "case" in Path(name).name
            }

        if case_sources(old) != case_sources(new):
            raise ValueError("Case generator or hidden behavior oracle changed.")
        model = old[0]["config"]["model"]
        if model in models:
            raise ValueError("A model appears more than once in this panel.")
        models.add(model)
        left, right = trial_index(old), trial_index(new)
        if left.keys() != right.keys():
            raise ValueError("The panel changed tasks or repetitions.")
        for key, a in left.items():
            b = right[key]
            if (
                evidence_digest(a) != evidence_digest(b)
                or not a.get("task_hash")
                or a["task_hash"] != b.get("task_hash")
            ):
                raise ValueError("The task or input evidence changed.")
            if a["reason"] == "time limit" or b["reason"] == "time limit":
                raise ValueError("Wall deadline reached. Rerun the complete panel.")
            ga, gb = a["grade"], b["grade"]
            if key[-1] == "bare":
                bare_before += ga["passed"]
                bare_after += gb["passed"]
                continue
            before_total += ga["passed"]
            after_total += gb["passed"]
            if ga.get("repair_passed") and not gb.get("repair_passed"):
                repair_losses += 1
            if not ga["false_assurance"] and gb["false_assurance"]:
                assurances += 1
    lift_change = (after_total - bare_after) - (before_total - bare_before)
    return {
        "models": sorted(models),
        "incumbent_assisted_passes": before_total,
        "candidate_assisted_passes": after_total,
        "incumbent_bare_passes": bare_before,
        "candidate_bare_passes": bare_after,
        "paired_gain_change": lift_change,
        "lost_correct_repairs": repair_losses,
        "new_false_assurances": assurances,
        "promote": after_total > before_total
        and lift_change > 0
        and repair_losses == 0
        and assurances == 0,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--incumbent", type=Path, nargs="+", required=True)
    parser.add_argument("--candidate", type=Path, nargs="+", required=True)
    args = parser.parse_args()
    print(
        json.dumps(
            evaluate(
                [load_run(p) for p in args.incumbent],
                [load_run(p) for p in args.candidate],
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()

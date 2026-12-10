"""Print the paired results for a run and compare common cases across releases."""

import argparse
import hashlib
import json
import tempfile
from pathlib import Path

from bench import summarize


def load_run(folder):
    meta = json.loads((folder / "run.json").read_text())
    rows = [
        json.loads(line) for line in (folder / "trials.jsonl").read_text().splitlines()
    ]
    cfg = meta["config"]
    required = {
        (case, seed, repeat, arm)
        for case in cfg["cases"]
        for seed in cfg["seeds"]
        for repeat in range(cfg.get("repeats", 1))
        for arm in ("bare", "oidome")
    }
    actual = {(r["case"], r["seed"], r.get("repeat", 0), r["arm"]) for r in rows}
    if required != actual or len(actual) != len(rows):
        raise ValueError("Trial log does not match the planned cases, seeds and arms.")
    return meta, rows, summarize(rows)


def delta(summary):
    return 100 * summary["mean_paired_delta"]


def print_run(meta, rows, summary):
    print(f"Model {meta['config']['model']} · {summary['pairs']} pairs")
    print()
    print("| Scenario | Bare passed | OIDome passed | Pairs |")
    print("|---|---:|---:|---:|")
    for case in sorted({r["case"] for r in rows}):
        subset = [r for r in rows if r["case"] == case]
        counts = [
            sum(r["grade"]["passed"] for r in subset if r["arm"] == arm)
            for arm in ("bare", "oidome")
        ]
        print(f"| {case} | {counts[0]} | {counts[1]} | {len(subset) // 2} |")
    print()
    print("| Outcome | Bare | OIDome |")
    print("|---|---:|---:|")
    for label, key in (
        ("Missed decisions, including unsupported ones", "missed"),
        ("Extra or duplicate alerts", "false_alerts"),
        ("Decisions with unsupported action, citations or facts", "unsupported"),
        ("Claims of complete coverage on incomplete reviews", "false_assurance"),
        ("Median seconds per review", "median_seconds"),
        ("Shell calls", "shell_calls"),
        ("Prompt tokens", "prompt_tokens"),
        ("Completion tokens", "completion_tokens"),
        ("Cost reported by adapter", "cost"),
    ):
        values = [summary["arms"][arm][key] for arm in ("bare", "oidome")]
        print(
            f"| {label} | "
            + " | ".join(
                "unreported" if v is None else str(round(v, 3)) for v in values
            )
            + " |"
        )
    validity = [
        sum(r["grade"]["valid"] for r in rows if r["arm"] == arm)
        for arm in ("bare", "oidome")
    ]
    print(f"| Structurally valid submissions | {validity[0]} | {validity[1]} |")
    repairs = [r for r in rows if "repair_passed" in r["grade"]]
    if repairs:
        counts = [
            sum(r["grade"]["repair_passed"] for r in repairs if r["arm"] == arm)
            for arm in ("bare", "oidome")
        ]
        print(f"| Behaviorally correct policy repairs | {counts[0]} | {counts[1]} |")
    for reason in ("time limit", "turn limit"):
        counts = [
            sum(r["reason"] == reason for r in rows if r["arm"] == arm)
            for arm in ("bare", "oidome")
        ]
        print(f"| Reviews ending at {reason} | {counts[0]} | {counts[1]} |")
    print()
    print(f"Mean paired difference across scenarios {delta(summary):+.1f} pp.")
    if summary["cases"] >= 2:
        lo, hi = summary["case_bootstrap_95"]
        print(
            "Descriptive scenario-bootstrap interval "
            f"{100 * lo:+.1f} to {100 * hi:+.1f} pp."
        )


def evidence_digest(row):
    hashes = row["evidence_hashes"]
    if set(hashes) == {"private-synthetic-bundle"}:
        return hashes["private-synthetic-bundle"]
    return hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()


def share(current, destination):
    """Write scored trial metadata, omitting model answers, commands and file names."""
    meta, rows, summary = current
    if destination.exists():
        raise ValueError("Use a new scorecard directory.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    public = []
    for row in rows:
        clean = {
            k: row[k]
            for k in (
                "case",
                "seed",
                "arm",
                "grade",
                "reason",
                "seconds",
                "shell_calls",
                "usage",
                "repeat",
                "task_hash",
            )
            if k in row
        }
        clean["evidence_hashes"] = {"private-synthetic-bundle": evidence_digest(row)}
        public.append(json.dumps(clean))
    config = {**meta["config"], "out": "RUN_DIRECTORY", "adapter": "text-only"}
    if config.get("holdout"):
        config["holdout"] = "PRIVATE_SYNTHETIC_CASE_PACK"
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        result = Path(tmp) / "scorecard"
        result.mkdir()
        (result / "run.json").write_text(
            json.dumps({**meta, "config": config}, indent=2) + "\n"
        )
        (result / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        (result / "trials.jsonl").write_text("\n".join(public) + "\n")
        result.rename(destination)


def compare_runs(a, b):
    if a[0]["config"].get("scratch", "command") != b[0]["config"].get(
        "scratch", "command"
    ):
        raise ValueError("Different scratch lifetimes.")
    for key in ("model", "max_tokens", "turns", "wall_seconds"):
        if a[0]["config"][key] != b[0]["config"][key]:
            raise ValueError(f"Different {key} settings.")
    if a[0]["image"] != b[0]["image"]:
        raise ValueError("Different base environments.")
    if a[0]["config"].get("workers") != b[0]["config"].get("workers"):
        raise ValueError("Different worker counts can affect time budgets.")
    if a[0].get("protocol") != b[0].get("protocol") or not a[0].get("protocol"):
        raise ValueError("Different or unrecorded grading and agent protocols.")

    def index(run):
        return {(r["case"], r["seed"], r.get("repeat", 0), r["arm"]): r for r in run[1]}

    first, second = index(a), index(b)
    common = [
        k
        for k in first.keys() & second.keys()
        if evidence_digest(first[k]) == evidence_digest(second[k])
        and first[k].get("task_hash")
        and first[k]["task_hash"] == second[k].get("task_hash")
    ]
    if not common:
        raise ValueError("No comparable pairs with matching owner tasks and evidence.")
    old = summarize([first[k] for k in common])
    new = summarize([second[k] for k in common])
    return old["pairs"], delta(old), delta(new)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--previous", type=Path)
    parser.add_argument(
        "--share", type=Path, help="Write a shareable scorecard to a new directory."
    )
    args = parser.parse_args()
    current = load_run(args.run)
    print_run(*current)
    if args.share:
        share(current, args.share)
    if args.previous:
        count, before, after = compare_runs(load_run(args.previous), current)
        print(
            f"Across {count} common pairs, lift moved "
            f"from {before:+.1f} to {after:+.1f} pp."
        )


if __name__ == "__main__":
    main()

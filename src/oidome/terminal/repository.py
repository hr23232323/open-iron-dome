"""Display dependency advisories and tracked secret files."""

from collections import defaultdict
from itertools import product

from oidome import advisories, repo_files, scanner

from .common import (
    REVIEW_HINT,
    finding_totals,
    print_diagnostics,
    print_table,
    review_label,
    tint,
    use_color,
)


def _print_packages(groups, color, malicious, known):
    """One row per package version, however many advisories name it."""

    def urgency(group):
        """Worst first, then what ships before what is only used in development."""
        evidence = group[0]["evidence"]
        worst = min(scanner.SEVERITIES.index(item["severity"]) for item in group)
        return (worst, evidence["dev"] is True, evidence["direct"] is False)

    rows, details = [], []
    for group in sorted(groups, key=urgency):
        evidence = group[0]["evidence"]
        package = evidence["package"] + (" [KEV]" if known else "")
        row = [package, evidence["version"]]
        if not malicious:
            ecosystem = evidence["ecosystem"]
            # Each advisory names its own first fixed version. The highest clears all.
            fixes = [item["evidence"]["fixed_in"][:1] for item in group]
            target = max(
                (fix[0] for fix in fixes if fix),
                key=lambda version: advisories.sort_key(ecosystem, version),
                default="",
            )
            if not all(fixes):
                target = f"{target}, some unfixed" if target else "no fix published"
            worst = min(scanner.SEVERITIES.index(item["severity"]) for item in group)
            row += [str(len(group)), scanner.SEVERITIES[worst], target]
        open_count = sum(not item["intentional"] for item in group)
        rows.append((*row, "needs review" if open_count else "intentional"))
        names = [item["evidence"]["advisory"] for item in group]
        parents = evidence.get("required_by", [])
        pulled = "pulled in by " + (", ".join(parents) or "another package")
        asked = {True: "asked for directly", False: pulled}
        notes = [
            ", ".join(names[:4]) + (f" and {len(names) - 4} more" if names[4:] else ""),
            evidence["summary"] if len(group) == 1 else None,
            evidence["lockfile"],
            asked.get(evidence["direct"]),
            "development only" if evidence["dev"] else None,
        ]
        details.append(" · ".join(note for note in notes if note))
    headers = ["Package", "Version"]
    if not malicious:
        headers += ["Advisories", "Worst", "Upgrade to"]
    print_table((*headers, "Review"), rows, details, color)


def print_repo(report, hint=REVIEW_HINT):
    coverage = report["coverage"]
    color = use_color()
    print(tint("Dependencies", "1;36", color), "·", report["repo"])
    lockfiles = len(coverage["lockfiles"])
    count = (
        f"{lockfiles} {'lockfile' if lockfiles == 1 else 'lockfiles'}, "
        f"{coverage['packages']} package versions"
    )
    if newest := coverage["advisories"]["newest"]:
        count += f", advisories as of {newest[:10]}"
    status = coverage["status"]
    label = tint(f"Coverage {status}", "32" if status == "complete" else "33", color)
    print(f"{label} ({count})")
    kev = coverage["kev"]
    if "released" in kev:
        print(f"KEV catalog released {kev['released']}")
    if "note" in kev:
        print(kev["note"])
    findings = report["findings"]
    # Keep all advisories for a package row together when any one is in KEV.
    packages = defaultdict(list)
    for finding in findings:
        if finding["rule"] in advisories.RULES:
            packages[(finding["rule"], finding["resource"])].append(finding)
    sections = defaultdict(list)
    for (rule, _), group in packages.items():
        known = any(
            item["evidence"]["exploitation"]["status"] == "known" for item in group
        )
        sections[(known, rule)].append(group)
    for known, rule in product((True, False), advisories.RULES):
        if not (groups := sections.get((known, rule))):
            continue
        malicious = rule == advisories.MALICIOUS_RULE
        if malicious:
            print(f"\nKnown-malicious package versions: {len(groups)}")
            print("Remove these now and rotate every secret they could have read.\n")
        else:
            title = (
                "Package versions with a known-exploited vulnerability"
                if known
                else "Package versions with a published vulnerability"
            )
            print(f"\n{title}: {len(groups)}\n")
        _print_packages(groups, color, malicious, known)
    if not lockfiles:
        print("No supported lockfile was found.")
    elif (
        not packages
        and not report["findings_omitted"]
        and coverage["advisories"]["records"]
    ):
        print("No locked version matches a published advisory.")
    secrets = [item for item in findings if item["rule"] == repo_files.RULE]
    print("\nTracked secret files (Git index only, history is not checked)")
    if coverage.get("git_checkout") is False:
        print("Not inside a Git checkout, so nothing is tracked to check.")
    elif secrets:
        rows = [
            (item["resource"], item["evidence"]["kind"], review_label(item))
            for item in secrets
        ]
        print_table(("Path", "Kind", "Review"), rows, [""] * len(rows), color)
        print(repo_files.NEXT_STEP)
    elif not report["findings_omitted"] and status == "complete":
        print("No tracked secret files found.")
    else:
        print("No tracked secret files listed in this partial report.")
    if report["findings_omitted"]:
        print(f"Additional findings: {report['findings_omitted']}")
    if findings:
        print("\n" + finding_totals(findings))
    if any(not finding["intentional"] for finding in findings):
        print(hint)
    print_diagnostics(report)

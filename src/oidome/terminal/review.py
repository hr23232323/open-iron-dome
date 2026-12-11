"""Display the current scan or explain what changed since the saved baseline."""

from .cloud import print_project, print_projects
from .common import REVIEW_HINT, print_diagnostics
from .diff import print_diff
from .repository import print_repo


def print_scan(report, *, repo_hint=REVIEW_HINT):
    if "projects" in report:
        print_projects(report)
    elif "repo" in report:
        print_repo(report, hint=repo_hint)
    else:
        print_project(report)


def print_review(result):
    status = result["status"]
    if status == "unchanged":
        return
    comparison = result["diff"]
    report = result["report"]
    if status == "baseline":
        print("Baseline saved.")
        print_scan(report, repo_hint=REVIEW_HINT.replace(" or --json-file", ""))
        return
    if status == "incomplete":
        print("Review incomplete. No baseline update.")
    if comparison is not None:
        print_diff(comparison)
    if status != "incomplete":
        return

    all_projects = "projects" in report
    if comparison is None:
        print_scan(report, repo_hint=REVIEW_HINT.replace(" or --json-file", ""))
        if not all_projects:
            return
    else:
        print_diagnostics(report)
    for project in report.get("projects", [report]):
        if project["findings_omitted"]:
            label = project.get("project", project.get("repo"))
            print(f"{label}: {project['findings_omitted']} findings omitted.")
        if all_projects and comparison is not None and project["coverage"]["errors"]:
            print(f"Coverage gaps in {project['project']}:")
            print_diagnostics(project)

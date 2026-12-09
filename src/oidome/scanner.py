"""Run every check for a project, or for all projects, and review decisions."""

import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from oidome import cloud_run, iam
from oidome.gcloud import ReadError
from oidome.gcloud import read as _read

REPORT_LIMIT = 100
REASON_LIMIT = 200
# Each project is its own quota consumer, so several at a time is safe. Checking
# 27 real projects one by one took two minutes, longer than many agent timeouts.
# gcloud.py caps the total number of gcloud processes.
PROJECT_WORKERS = 8


@dataclass
class Scan:
    project: str
    listed: int | None = None
    checked: int = 0
    api_enabled: bool = True
    # None until the service account inventory has been read.
    accounts_listed: int | None = None
    accounts_checked: int = 0
    # Keys and project access belong to the project, so an app scan skips them.
    project_scope: bool = False
    # None until a read of the project IAM policy has been tried.
    policy_read: bool | None = None
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    def coverage(self):
        return {
            "status": "incomplete" if self.errors else "complete",
            "listed": self.listed,
            "checked": self.checked,
            "errors": self.errors[:REPORT_LIMIT],
            "errors_omitted": max(0, len(self.errors) - REPORT_LIMIT),
        }

    def report(self):
        findings = sorted(
            self.findings,
            key=lambda item: (
                item["intentional"],
                item["severity"] != "high",
                item["id"],
            ),
        )
        return {
            "schema_version": 2,
            "project": self.project,
            "checks": [*cloud_run.RULES, iam.KEY_RULE, iam.ACCESS_RULE]
            if self.project_scope
            else list(cloud_run.RULES),
            "coverage": {
                **self.coverage(),
                "api_enabled": self.api_enabled,
                "service_accounts": {
                    "listed": self.accounts_listed,
                    "checked": self.accounts_checked,
                }
                if self.project_scope
                else None,
                "project_policy_read": self.policy_read,
            },
            "findings": findings[:REPORT_LIMIT],
            "findings_omitted": max(0, len(findings) - REPORT_LIMIT),
        }

    def error(self, resource, reason):
        error = {"resource": resource, "reason": str(reason)}
        if isinstance(reason, ReadError) and reason.command:
            error["debug_command"] = reason.command
        self.errors.append(error)


def _add_roles(result, progress):
    """Say who holds broad roles, and what the accounts behind findings can do."""
    if not result.findings and not result.project_scope:
        return
    if progress:
        progress("Reading project roles…")
    try:
        roles = iam.project_roles(result.project)
    except ReadError as exc:
        result.error(f"projects/{result.project} IAM policy", exc)
        roles = None
    result.policy_read = roles is not None
    iam.add_key_roles(result, roles)
    cloud_run.add_identity(result, roles)
    if result.project_scope and roles is not None:
        iam.add_broad_members(result, roles)


def _collect(project, progress, services_requested=()):
    result = Scan(project)
    if project.isdecimal():
        result.error(
            project,
            "You supplied a project number. Cloud Run requires a project ID here. "
            "Copy the ID from the Google Cloud Console project picker and rerun "
            "with --project YOUR_PROJECT_ID.",
        )
        return result
    cloud_run.collect_services(result, progress, services_requested)
    if not services_requested:
        result.project_scope = True
        iam.collect_keys(result, progress)
    _add_roles(result, progress)
    return result


def _review(result, intentional_ids, reasons=None):
    for finding in result.findings:
        finding["intentional"] = finding["id"] in intentional_ids
        # The owner's recorded reason, so a later review can see why.
        reason = (reasons or {}).get(finding["id"]) if finding["intentional"] else None
        finding["intent_reason"] = reason[:REASON_LIMIT] if reason else None
    return {finding["id"] for finding in result.findings if finding["intentional"]}


def _add_unmatched(report, lines, matched):
    unmatched = [
        line for line, finding_id in lines.items() if finding_id not in matched
    ]
    if unmatched:
        report["intent_review"] = {
            "unmatched_lines": unmatched[:REPORT_LIMIT],
            "lines_omitted": max(0, len(unmatched) - REPORT_LIMIT),
        }


def scan(
    project,
    intentional_ids: frozenset[str] = frozenset(),
    *,
    progress: Callable[[str], None] | None = None,
    intent_lines: dict[int, str] | None = None,
    intent_reasons: dict[str, str] | None = None,
    services=(),
):
    result = _collect(project, progress, services)
    lines = {}
    for line, key in (intent_lines or {}).items():
        # Keep malformed entries visible, but ignore decisions outside this scope.
        owner = re.match(r"[a-z0-9.-]+:projects/([^/]+)/", key)
        if owner and owner.group(1) != project:
            continue
        if owner and services:
            service = cloud_run.SERVICE_KEY.fullmatch(key)
            if not service or not {service[2], f"{service[1]}/{service[2]}"} & set(
                services
            ):
                continue
        lines[line] = key
    matched = _review(result, intentional_ids.union(lines.values()), intent_reasons)
    report = result.report()
    if services:
        report["services_requested"] = sorted(set(services))
    _add_unmatched(report, lines, matched)
    return report


def scan_all(*, progress=None, intent_lines=None, intent_reasons=None):
    discovery = Scan("visible projects")
    if progress:
        progress("Discovering visible Google Cloud projects…")
    projects = set()
    try:
        inventory, warned = _read(
            ["projects", "list", "--filter=lifecycleState=ACTIVE"], "json(projectId)"
        )
        if not isinstance(inventory, list):
            raise ReadError("Expected a list of projects.")
        for item in inventory:
            project = item.get("projectId") if isinstance(item, dict) else None
            if isinstance(project, str) and re.fullmatch(
                r"[a-z0-9][a-z0-9.:-]*", project
            ):
                projects.add(project)
            else:
                discovery.error("project inventory", "Missing or invalid project ID.")
        discovery.listed = len(projects)
        if warned:
            discovery.error(
                "project inventory", "gcloud warned during project discovery."
            )
    except ReadError as exc:
        discovery.error("project inventory", exc)

    reports = []
    matched = set()
    lines = intent_lines or {}
    expected = frozenset(lines.values())
    ordered = sorted(projects)
    with ThreadPoolExecutor(max_workers=PROJECT_WORKERS) as pool:
        results = pool.map(lambda project: _collect(project, None), ordered)
        for index, result in enumerate(results, 1):
            if progress:
                progress(f"Checked {index}/{len(ordered)} projects…")
            matched.update(_review(result, expected, intent_reasons))
            reports.append(result.report())
            if not result.errors:
                discovery.checked += 1
    coverage = discovery.coverage()
    if discovery.checked != len(projects):
        coverage["status"] = "incomplete"
    report = {
        "schema_version": 2,
        "scope": "all-projects",
        "checks": [*cloud_run.RULES, iam.KEY_RULE, iam.ACCESS_RULE],
        "coverage": coverage,
        "projects": reports,
    }
    _add_unmatched(report, lines, matched)
    return report

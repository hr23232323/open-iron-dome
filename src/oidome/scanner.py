"""Run every check for a project, or for all projects, and review decisions."""

import re
import zipfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, date, datetime

from oidome import advisories, cloud_run, deps, iam, kev, repo_files
from oidome.gcloud import ReadError
from oidome.gcloud import read as _read

REPORT_LIMIT = 100
REASON_LIMIT = 200
# Each project is its own quota consumer, so several at a time is safe. Checking
# 27 real projects one by one took two minutes, longer than many agent timeouts.
# gcloud.py caps the total number of gcloud processes.
PROJECT_WORKERS = 8
SEVERITIES = ("high", "medium", "low", "info")
# Decisions about a repository's findings. A cloud scan leaves them alone.
REPO_PREFIX = "repo."
# One old package version can match dozens of advisories, each its own finding.
REPO_REPORT_LIMIT = 2000
ADVISORY_AGE_LIMIT = 7  # days
REPO_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")


def _now():
    """When the scan ran, so two saved reports can be put in order."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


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
        findings = sorted(self.findings, key=_priority)
        return {
            "schema_version": 2,
            "scanned_at": _now(),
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


def _add_roles(result, progress, identities):
    """Say who holds broad roles, and what the accounts behind findings can do."""
    if not result.listed and not result.project_scope:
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
    cloud_run.add_identity(result, roles, identities)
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
    identities = cloud_run.collect_services(result, progress, services_requested)
    if not services_requested:
        result.project_scope = True
        iam.collect_keys(result, progress)
    _add_roles(result, progress, identities)
    return result


def _priority(item):
    """Put what still needs a decision first, then sort by severity."""
    return item["intentional"], SEVERITIES.index(item["severity"]), item["id"]


def _review(findings, intentional_ids, reasons=None):
    for finding in findings:
        finding["intentional"] = finding["id"] in intentional_ids
        # The owner's recorded reason, so a later review can see why.
        reason = (reasons or {}).get(finding["id"]) if finding["intentional"] else None
        finding["intent_reason"] = reason[:REASON_LIMIT] if reason else None
    return {finding["id"] for finding in findings if finding["intentional"]}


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
        if key.startswith(REPO_PREFIX):
            continue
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
    matched = _review(
        result.findings, intentional_ids.union(lines.values()), intent_reasons
    )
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
    lines = {
        line: key
        for line, key in (intent_lines or {}).items()
        if not key.startswith(REPO_PREFIX)
    }
    expected = frozenset(lines.values())
    ordered = sorted(projects)
    with ThreadPoolExecutor(max_workers=PROJECT_WORKERS) as pool:
        results = pool.map(lambda project: _collect(project, None), ordered)
        for index, result in enumerate(results, 1):
            if progress:
                progress(f"Checked {index}/{len(ordered)} projects…")
            matched.update(_review(result.findings, expected, intent_reasons))
            reports.append(result.report())
            if not result.errors:
                discovery.checked += 1
    coverage = discovery.coverage()
    if discovery.checked != len(projects):
        coverage["status"] = "incomplete"
    report = {
        "schema_version": 2,
        "scanned_at": _now(),
        "scope": "all-projects",
        "checks": [*cloud_run.RULES, iam.KEY_RULE, iam.ACCESS_RULE],
        "coverage": coverage,
        "projects": reports,
    }
    _add_unmatched(report, lines, matched)
    return report


def _days_old(timestamp):
    """Days since an advisory timestamp, or None if it does not start with a date."""
    try:
        then = date.fromisoformat(timestamp[:10])
    except ValueError:
        return None
    return (datetime.now(UTC).date() - then).days


def scan_repo(
    root,
    advisory_data,
    *,
    max_advisory_age=ADVISORY_AGE_LIMIT,
    intent_lines=None,
    intent_reasons=None,
):
    """Check locked dependency versions and secret files in the Git index."""
    packages, lockfiles, errors = deps.collect(root)
    wanted = {(package["ecosystem"], package["name"]) for package in packages}
    records, total, newest = [], None, None
    try:
        records, total, unreadable, newest, covered = advisories.load(
            advisory_data, wanted
        )
        for ecosystem in sorted({ecosystem for ecosystem, _ in wanted}):
            age = _days_old(covered.get(ecosystem, ""))
            if ecosystem not in covered:
                # Without records, "nothing found" would mean nothing.
                reason = f"It holds no records for {ecosystem} packages."
            elif age is not None and age > max_advisory_age:
                # New advisories are published daily. Old data misses them.
                reason = (
                    f"Its newest {ecosystem} record is {age} days old. "
                    "Refresh it and scan again."
                )
            else:
                continue
            errors.append({"resource": "advisory data", "reason": reason})
        if unreadable:
            noun = "record" if unreadable == 1 else "records"
            errors.append(
                {
                    "resource": "advisory data",
                    "reason": f"{unreadable} {noun} could not be parsed.",
                }
            )
    except (OSError, zipfile.BadZipFile):
        errors.append({"resource": "advisory data", "reason": "It could not be read."})
    kev_index, kev_coverage = kev.load(advisory_data, max_advisory_age, errors)
    findings, unknown = advisories.match(packages, records, kev_index)
    for advisory in unknown:
        errors.append(
            {
                "resource": advisory,
                "reason": "This advisory's version range could not be evaluated.",
            }
        )
    secret_files, file_errors, in_git = repo_files.collect(root)
    findings.extend(secret_files)
    errors.extend(file_errors)
    lines = {
        line: key
        for line, key in (intent_lines or {}).items()
        if key.startswith(REPO_PREFIX)
    }
    matched = _review(findings, frozenset(lines.values()), intent_reasons)
    # Known-exploited advisories first. Secret-file findings carry no KEV status.
    findings.sort(
        key=lambda item: (
            item["evidence"].get("exploitation", {}).get("status") != "known",
            _priority(item),
        )
    )
    name = root.resolve().name
    report = {
        "schema_version": 2,
        "scanned_at": _now(),
        "repo": name if REPO_NAME.fullmatch(name) else "repository",
        # Outside Git nothing is tracked. Leaving the rule out keeps diff from
        # resolving earlier secret-file findings.
        "checks": [*advisories.RULES, *([repo_files.RULE] if in_git else [])],
        "coverage": {
            "status": "incomplete" if errors else "complete",
            "git_checkout": in_git,
            "lockfiles": lockfiles,
            "packages": len(packages),
            "advisories": {"records": total, "newest": newest},
            "kev": kev_coverage,
            "errors": errors[:REPORT_LIMIT],
            "errors_omitted": max(0, len(errors) - REPORT_LIMIT),
        },
        "findings": findings[:REPO_REPORT_LIMIT],
        "findings_omitted": max(0, len(findings) - REPO_REPORT_LIMIT),
    }
    _add_unmatched(report, lines, matched)
    return report

"""Compare two saved scan reports and say what changed.

This reads two local files and nothing else. Both are untrusted: they may be
hand-edited, and the names inside findings can be written by an attacker.
"""

import json
import re

from oidome import cloud_run

# A report holds at most 100 findings per project, so this leaves plenty of room.
MAX_BYTES = 100 * 1024 * 1024
ID_LIMIT = 500
NAME_LIMIT = 100
TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
OWN_KEYS = ("project", "first_observed", "reason", "changes")


class InvalidReport(ValueError):
    """A report that cannot be read or does not have the shape a diff relies on."""


def load(path, label):
    """Read and validate a saved report. `label` is "old" or "new", for messages."""
    try:
        with open(path, "rb") as file:
            raw = file.read(MAX_BYTES + 1)
    except OSError:
        raise InvalidReport(f"Could not read the {label} report.") from None
    if len(raw) > MAX_BYTES:
        raise InvalidReport(f"The {label} report is too large.")
    try:
        report = json.loads(raw)
    except (ValueError, RecursionError):
        raise InvalidReport(f"The {label} report is not valid JSON.") from None
    validate(report, label)
    return report


def _is_text(value, limit):
    # isprintable() is false for control characters, escape sequences, line
    # breaks and invisible direction marks, so a valid value is safe to print.
    return isinstance(value, str) and 0 < len(value) <= limit and value.isprintable()


def _has_status(report):
    coverage = report.get("coverage")
    return isinstance(coverage, dict) and coverage.get("status") in (
        "complete",
        "incomplete",
    )


def validate(report, label):
    """Raise InvalidReport unless the report has the shape compare() relies on.

    Messages never repeat a value from the file.
    """

    def need(ok, problem):
        if not ok:
            raise InvalidReport(f"The {label} report {problem}.")

    need(isinstance(report, dict), "is not a JSON object")
    version = report.get("schema_version")
    need(type(version) is int and version == 2, "does not have schema_version 2")
    if report.get("scope") == "all-projects":
        need(_has_status(report), "has a missing or invalid coverage status")
        need(isinstance(report.get("projects"), list), "has no list of projects")
    else:
        need(
            "project" in report or "repo" in report,
            "names neither a project, a repository nor all projects",
        )
    projects = set()
    ids = set()
    for project in _projects(report):
        need(isinstance(project, dict), "has a project that is not a JSON object")
        need(
            _is_text(
                project.get("repo" if "repo" in project else "project"), NAME_LIMIT
            ),
            "has a missing or invalid project name",
        )
        name = _name(project)
        need(name not in projects, "lists the same project more than once")
        projects.add(name)
        need(_has_status(project), "has a missing or invalid coverage status")
        need(isinstance(project.get("checks"), list), "has no list of checks")
        omitted = project.get("findings_omitted")
        need(
            type(omitted) is int and omitted >= 0,
            "has a missing or invalid findings_omitted",
        )
        need(
            isinstance(project.get("services_requested", []), list),
            "has an invalid services_requested",
        )
        need(isinstance(project.get("findings"), list), "has no list of findings")
        for finding in project["findings"]:
            need(isinstance(finding, dict), "has a finding that is not a JSON object")
            need(
                _is_text(finding.get("id"), ID_LIMIT),
                "has a finding with a missing or invalid id",
            )
            for key in ("rule", "severity"):
                need(
                    _is_text(finding.get(key), NAME_LIMIT),
                    f"has a finding with a missing or invalid {key}",
                )
            need(
                isinstance(finding.get("intentional"), bool),
                "has a finding with a missing or invalid intentional",
            )
            need(finding["id"] not in ids, "lists the same finding id more than once")
            ids.add(finding["id"])


def _name(report):
    """What a report is about. A repository is marked so it cannot pass as a project."""
    return f"repo:{report['repo']}" if "repo" in report else report["project"]


def _projects(report):
    """The per-project reports. A single-project report is a list of one."""
    return report["projects"] if report.get("scope") == "all-projects" else [report]


def _complete(report):
    return all(
        item["coverage"]["status"] == "complete"
        for item in (report, *_projects(report))
    )


def _summary(report):
    projects = _projects(report)
    scope = (
        {"scope": "all-projects", "projects": len(projects)}
        if report.get("scope") == "all-projects"
        else {"repo": report["repo"]}
        if "repo" in report
        else {"project": report["project"]}
    )
    return {
        **scope,
        "coverage_status": "complete" if _complete(report) else "incomplete",
        "finding_count": sum(len(project["findings"]) for project in projects),
        "findings_omitted": sum(project["findings_omitted"] for project in projects),
    }


def _findings(report):
    """Each finding ID with its finding and the name of the project it is in."""
    return {
        finding["id"]: (finding, _name(project))
        for project in _projects(report)
        for finding in project["findings"]
    }


def _entry(finding, project, **ours):
    """A finding as listed in the result, with the keys this module adds.

    A finding cannot supply those keys itself, so a reader can trust them.
    """
    kept = {key: value for key, value in finding.items() if key not in OWN_KEYS}
    return {**kept, "project": project, **ours}


def _gap(finding, project, exact_scope):
    """Why a project report cannot show that a finding was absent, or None.

    `project` is the other report's entry for the finding's project, or None
    when that report does not have the project. A finding missing from an
    incomplete, shortened or narrower scan says nothing about the problem.
    """
    if project is None:
        return "project_not_scanned"
    if "services_requested" in project and not exact_scope:
        # An app scan looks at only some services, and skips keys and access.
        return "app_scan"
    if finding["rule"] not in project["checks"]:
        return "check_not_run"
    if project["coverage"]["status"] != "complete":
        return "coverage_incomplete"
    if project["findings_omitted"]:
        return "findings_omitted"
    return None


def _public_audience(finding):
    """Return a known audience for a Cloud Run exposure finding."""
    if finding["rule"] != cloud_run.RULE:
        return None
    evidence = finding.get("evidence")
    if not isinstance(evidence, dict) or evidence.get("ingress", "all") != "all":
        return None
    if "audience" in evidence:
        for audience in cloud_run.PUBLIC_AUDIENCES.values():
            if evidence["audience"] == audience:
                return audience
        return None

    # Older scans reported the first matching binding. Only anonymous reach
    # is conclusive because a signed-in grant could have hidden an allUsers grant.
    invocation = evidence.get("invocation")
    if invocation == cloud_run.INVOKER_DISABLED_EVIDENCE or any(
        invocation == f"allUsers has {role}" for role in cloud_run.INVOKE_ROLES
    ):
        return cloud_run.PUBLIC_AUDIENCES["allUsers"]
    return None


def compare(old, new, *, exact_scope=False):
    """Compare two validated reports. Findings are matched by ID."""
    times = [report.get("scanned_at") for report in (old, new)]
    if all(TIMESTAMP.fullmatch(str(time)) for time in times) and times[0] > times[1]:
        raise InvalidReport(
            "The first report is newer than the second. Give the older one first."
        )
    old_projects = {_name(project): project for project in _projects(old)}
    new_projects = {_name(project): project for project in _projects(new)}
    old_findings = _findings(old)
    new_findings = _findings(new)

    added, resolved, not_verified, changed = [], [], [], []
    unchanged = 0
    for finding_id, (finding, project) in new_findings.items():
        if finding_id not in old_findings:
            # New only if the old scan covered it. Otherwise first observed.
            reason = _gap(finding, old_projects.get(project), exact_scope)
            if reason:
                added.append(
                    _entry(finding, project, first_observed=True, reason=reason)
                )
            else:
                added.append(_entry(finding, project, first_observed=False))
            continue
        before = old_findings[finding_id][0]
        changes = {
            key: {"old": before[key], "new": finding[key]}
            for key in ("severity", "intentional")
            if before[key] != finding[key]
        }
        old_audience = _public_audience(before)
        new_audience = _public_audience(finding)
        if old_audience and new_audience and old_audience != new_audience:
            changes["audience"] = {"old": old_audience, "new": new_audience}
        if changes:
            changed.append(_entry(finding, project, changes=changes))
        else:
            unchanged += 1
    for finding_id, (finding, project) in old_findings.items():
        if finding_id in new_findings:
            continue
        reason = _gap(finding, new_projects.get(project), exact_scope)
        if reason:
            not_verified.append(_entry(finding, project, reason=reason))
        else:
            resolved.append(_entry(finding, project))

    for group in (added, resolved, not_verified, changed):
        group.sort(
            key=lambda item: (item["severity"] != "high", item["project"], item["id"])
        )
    return {
        "schema_version": 1,
        "kind": "diff",
        "old": _summary(old),
        "new": _summary(new),
        "conclusive": _complete(old) and _complete(new) and not not_verified,
        "projects_only_in_old": sorted(set(old_projects) - set(new_projects)),
        "projects_only_in_new": sorted(set(new_projects) - set(old_projects)),
        "new_findings": added,
        "resolved_findings": resolved,
        "not_verified": not_verified,
        "changed": changed,
        "unchanged": unchanged,
    }

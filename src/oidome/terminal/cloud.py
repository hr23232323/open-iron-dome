"""Display project coverage, service exposure and IAM findings."""

import re
import textwrap

from oidome import cloud_run, iam

from .common import (
    REVIEW_HINT,
    account_label,
    finding_totals,
    member_label,
    print_diagnostics,
    print_table,
    review_label,
    styled_terminal,
    tint,
    use_color,
)


def _detail(context):
    """One line of context that helps tell otherwise identical rows apart."""
    parts = []
    ready_at = context.get("last_ready_transition_at")
    if isinstance(ready_at, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", ready_at[:10]):
        parts.append(f"last deployed {ready_at[:10]}")
    if account := account_label(context.get("runtime_service_account")):
        parts.append(f"runs as {account}")
    return " · ".join(parts)


def _place(finding):
    _, region, _, name = finding["resource"].rsplit("/", 3)
    return name, region


def _print_exposure(findings, color):
    rows = []
    for finding in findings:
        reason = finding["evidence"]["invocation"]
        for raw, friendly in (
            ("Invoker IAM check disabled", "Invoker IAM check is off"),
            ("allUsers has", "Everyone has"),
            ("allAuthenticatedUsers has", "Any Google account has"),
            ("has roles/run.invoker", "has the Invoker role"),
        ):
            reason = reason.replace(raw, friendly)
        rows.append((*_place(finding), reason, review_label(finding)))
    details = [_detail(finding.get("context", {})) for finding in findings]
    print_table(("Service", "Region", "Why it matched", "Review"), rows, details, color)


def _print_identity(findings, color):
    rows = []
    for finding in findings:
        evidence = finding["evidence"]
        account = account_label(evidence["runtime_service_account"])
        roles = " and ".join(iam.BROAD_ROLES[role] for role in evidence["broad_roles"])
        rows.append(
            (
                *_place(finding),
                account.removeprefix("the "),
                roles,
                review_label(finding),
            )
        )
    headers = ("Service", "Region", "Runs as", "Role", "Review")
    print_table(headers, rows, [""] * len(rows), color)


def _print_keys(findings, color):
    rows = []
    for finding in findings:
        evidence = finding["evidence"]
        account = account_label(evidence["service_account"]).removeprefix("the ")
        created = (evidence["created_at"] or "unknown")[:10]
        expires = (evidence["expires_at"] or "never")[:10]
        roles = evidence.get("project_roles")
        strong = [
            iam.BROAD_ROLES.get(name) or iam.ACT_AS_ROLES.get(name) or name[6:]
            for name in roles or []
            if iam.is_strong(name)
        ]
        role = " and ".join(strong[:2])
        if len(strong) > 2:
            role += f" (+{len(strong) - 2} more)"
        if not role:
            role = "unknown" if roles is None else "none"
        rows.append((account, created, expires, role, review_label(finding)))
    headers = ("Service account", "Key created", "Expires", "Admin role", "Review")
    print_table(headers, rows, [""] * len(rows), color)


def _print_plain_secrets(findings, color):
    rows = []
    for finding in findings:
        name = finding["evidence"]["variable_name"]
        rows.append((*_place(finding), name, review_label(finding)))
    print_table(
        ("Service", "Region", "Variable", "Review"), rows, [""] * len(rows), color
    )


def _role_label(finding):
    return iam.BROAD_ROLES[finding["evidence"]["role"]]


def _print_access(findings, color):
    rows = [
        (
            member_label(item["evidence"]["member"]),
            _role_label(item),
            review_label(item),
        )
        for item in findings
    ]
    print_table(("Member", "Role", "Review"), rows, [""] * len(rows), color)


def _print_access_summary(reports, color):
    """One row per member and role, so the same owner is not repeated per project."""
    projects = {}
    for report in reports:
        for item in report["findings"]:
            if item["rule"] == iam.ACCESS_RULE:
                key = (member_label(item["evidence"]["member"]), _role_label(item))
                projects.setdefault(key, []).append(
                    (report["project"], item["intentional"])
                )
    if not projects:
        return
    print("\nBroad roles across projects")
    print("Each can change almost everything there, or grant that to themselves.\n")
    rows = [
        (
            member,
            role,
            ", ".join(name for name, _ in seen)
            if len(seen) <= 3
            else f"{len(seen)} projects",
            "intentional" if all(done for _, done in seen) else "needs review",
        )
        for (member, role), seen in sorted(projects.items())
    ]
    headers = ("Member", "Role", "Projects", "Review")
    print_table(headers, rows, [""] * len(rows), color)


def print_project(report, hint=True, access=True):
    coverage = report["coverage"]
    color = use_color()
    styled = styled_terminal()
    dome_top = "  .---.   OIDome · " if styled else ""
    dome_base = " /_____\\  " if styled else ""
    print(tint(f"{dome_top}Exposure and access", "1;36", color), "·", report["project"])
    listed = coverage["listed"]
    count = (
        "service inventory unavailable"
        if listed is None
        else (f"{coverage['checked']}/{listed} listed services checked")
    )
    if accounts := coverage["service_accounts"]:
        count += ", " + (
            "service account inventory unavailable"
            if accounts["listed"] is None
            else f"{accounts['checked']}/{accounts['listed']} service accounts checked"
        )
    status = coverage["status"]
    coverage_label = tint(
        f"Coverage {status}", "32" if status == "complete" else "33", color
    )
    print(f"{tint(dome_base, '1;36', color)}{coverage_label} ({count})")
    if requested := report.get("services_requested"):
        print("Requested services: " + ", ".join(requested))
    findings = report["findings"]
    exposure = [item for item in findings if item["rule"] == cloud_run.RULE]
    secrets = [item for item in findings if item["rule"] == cloud_run.PLAIN_SECRET_RULE]
    keys = [item for item in findings if item["rule"] == iam.KEY_RULE]
    members = [item for item in findings if item["rule"] == iam.ACCESS_RULE]
    if exposure:
        noun = "service" if len(exposure) == 1 else "services"
        print(f"\nPublic invocation configured on {len(exposure)} {noun}")
        print("Ingress allows internet traffic. The app may still require sign-in.\n")
        _print_exposure(exposure, color)
    elif listed is None:
        print("Findings unavailable because service discovery failed.")
    elif not coverage["api_enabled"]:
        print("The Cloud Run API is not enabled here, so there are no services.")
    elif listed == 0 and not report.get("services_requested"):
        print("No Cloud Run services found.")
    elif coverage["checked"]:
        print(
            "No matching public invocation settings found among the checked services."
        )
    else:
        print("No services could be checked.")
    for rule, audience in (
        (cloud_run.IDENTITY_RULE, "public"),
        (cloud_run.PRIVATE_IDENTITY_RULE, "private"),
    ):
        identity = [item for item in findings if item["rule"] == rule]
        if identity:
            noun = "service" if len(identity) == 1 else "services"
            print(f"\nBroad project access on {len(identity)} {audience} {noun}")
            print("Whoever takes over one of these can change most of the project.\n")
            _print_identity(identity, color)
    if secrets:
        print("\nPossible secrets in plain environment variables")
        print(cloud_run.SECRET_NEXT_STEP + "\n")
        _print_plain_secrets(secrets, color)
    if keys:
        holders = len({item["evidence"]["service_account"] for item in keys})
        noun = "service account" if holders == 1 else "service accounts"
        print(f"\nUser-managed keys on {holders} {noun}")
        print("Anyone with a copy of a key file can act as its account.\n")
        _print_keys(keys, color)
    elif accounts and accounts["listed"] is not None:
        print(
            ("\n" if findings else "") + "No user-managed service account keys found."
        )
    if access and members:
        count = len({item["evidence"]["member"] for item in members})
        noun = "member" if count == 1 else "members"
        print(f"\nBroad roles held by {count} {noun}")
        print("Each can change almost everything here, or grant that to themselves.\n")
        _print_access(members, color)
    elif access and coverage["project_policy_read"] is False:
        print("Project roles unavailable because the project policy was not read.")
    elif access and accounts:
        print("No member holds a broad role directly.")
    if report["findings_omitted"]:
        print(f"Additional findings: {report['findings_omitted']}")
    if hint and findings:
        print("\n" + finding_totals(findings))
    if hint and any(not finding["intentional"] for finding in findings):
        print(REVIEW_HINT)

    print_diagnostics(report)


def print_projects(report):
    coverage = report["coverage"]
    total = coverage["listed"]
    print("Exposure and access · all visible projects")
    count = (
        "project inventory unavailable"
        if total is None
        else (f"{coverage['checked']}/{total} listed projects fully checked")
    )
    print(f"Coverage {coverage['status']} ({count})")
    print_diagnostics(report)
    # Show a full report only where there is something to read.
    quiet = {
        "Cloud Run API not enabled": [],
        "No Cloud Run services": [],
        "No public services": [],
    }
    for project_report in report["projects"]:
        checked = project_report["coverage"]
        # Project access is summarized once below, across all projects.
        if (
            any(item["rule"] != iam.ACCESS_RULE for item in project_report["findings"])
            or checked["errors"]
            or "intent_review" in project_report
        ):
            print()
            print_project(project_report, hint=False, access=False)
        elif not checked["api_enabled"]:
            quiet["Cloud Run API not enabled"].append(project_report["project"])
        elif checked["listed"] == 0:
            quiet["No Cloud Run services"].append(project_report["project"])
        else:
            quiet["No public services"].append(project_report["project"])
    for label, names in quiet.items():
        if names:
            print()
            print(
                textwrap.fill(
                    f"{label} ({len(names)}): " + ", ".join(names),
                    width=84,
                    subsequent_indent="  ",
                    break_long_words=False,
                    break_on_hyphens=False,
                )
            )
    _print_access_summary(report["projects"], use_color())
    findings = [
        finding
        for project_report in report["projects"]
        for finding in project_report["findings"]
    ]
    if findings:
        print("\n" + finding_totals(findings))
    if any(not finding["intentional"] for finding in findings):
        print(REVIEW_HINT)

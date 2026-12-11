import argparse
import json
import os
import re
import shutil
import sys
import textwrap
from collections import defaultdict
from itertools import product, zip_longest
from pathlib import Path

from oidome import (
    __version__,
    access,
    advisories,
    client,
    cloud_run,
    deployment,
    diff,
    fix_review,
    iam,
    repo_files,
    request_logs,
    review,
    scanner,
    watch,
)

DEFAULT_INTENT_FILE = Path(".oidome/intent.txt")
REVIEW_HINT = (
    "“Needs review” means you have not confirmed that row is intended.\n"
    "To confirm one, add its ID from --json or --json-file to your intent file."
)


def _totals(findings):
    open_count = sum(not finding["intentional"] for finding in findings)
    noun = "finding" if len(findings) == 1 else "findings"
    return (
        f"{len(findings)} {noun}: {open_count} need review, "
        f"{len(findings) - open_count} intentional"
    )


def _add_repo_options(parser, scope):
    scope.add_argument(
        "--repo",
        type=Path,
        metavar="PATH",
        help="Check locked dependency versions and tracked secret files.",
    )
    parser.add_argument(
        "--advisories",
        type=Path,
        metavar="PATH",
        help="With --repo: a folder or zip of advisory records in the OSV format.",
    )
    parser.add_argument(
        "--max-advisory-age",
        type=int,
        default=scanner.ADVISORY_AGE_LIMIT,
        metavar="DAYS",
        help="With --repo: maximum age of advisory data and the KEV catalog, in days. "
        "Default: %(default)s.",
    )


def _add_intent_option(parser):
    parser.add_argument(
        "--intent-file",
        type=Path,
        help="Local finding IDs with optional # reasons (default: .oidome/intent.txt).",
    )


def _add_scan_options(parser):
    scope = parser.add_mutually_exclusive_group(required=True)
    scope.add_argument(
        "--project",
        help="Google Cloud project ID (for example, my-app-prod).",
    )
    scope.add_argument(
        "--all-projects",
        action="store_true",
        help="Check active projects visible to the signed-in gcloud account.",
    )
    _add_repo_options(parser, scope)
    parser.add_argument(
        "--service",
        action="append",
        default=[],
        metavar="[REGION/]NAME",
        help="Select a service in --project. Repeat for a multi-service app.",
    )
    _add_intent_option(parser)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oidome",
        description="Read-only cloud security scanner.",
    )
    parser.add_argument("--version", action="version", version=f"oidome {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser(
        "scan", help="Check exposure and access in Google Cloud."
    )
    _add_scan_options(scan)
    scan.add_argument(
        "--json", action="store_true", help="Print the scan report as JSON."
    )
    scan.add_argument(
        "--json-file",
        type=Path,
        metavar="PATH",
        help="Also save the JSON report to PATH. Useful when it is long.",
    )

    compare = commands.add_parser(
        "diff", help="Compare two saved scan reports and say what changed."
    )
    compare.add_argument(
        "old", type=Path, metavar="OLD.json", help="The earlier saved JSON report."
    )
    compare.add_argument(
        "new", type=Path, metavar="NEW.json", help="The later saved JSON report."
    )
    compare.add_argument(
        "--json", action="store_true", help="Print the comparison as JSON."
    )

    repeat = commands.add_parser(
        "review", help="Review a scope against its last complete scan."
    )
    _add_scan_options(repeat)
    repeat.add_argument("--state-dir", type=Path, required=True, metavar="PATH")
    repeat.add_argument("--json", action="store_true", help="Print the review as JSON.")

    logs = commands.add_parser(
        "logs", help="Review local Cloud Run request-log exports."
    )
    logs.add_argument(
        "file",
        type=Path,
        metavar="FILE",
        help="Local JSON array, or - for stdin when used alone.",
    )
    logs.add_argument(
        "second_file",
        nargs="?",
        type=Path,
        metavar="FILE",
        help="Second local JSON array.",
    )
    logs.add_argument("--project", required=True)
    logs.add_argument("--service", required=True, metavar="REGION/NAME")
    logs.add_argument(
        "--json", action="store_true", help="Print aggregate evidence as JSON."
    )

    for module in (access, client, deployment, fix_review, watch):
        module.add_parser(commands)

    return parser


def _tint(text, code, enabled):
    return f"\033[{code}m{text}\033[0m" if enabled else text


def _detail(context):
    """One line of context that helps tell otherwise identical rows apart."""
    parts = []
    ready_at = context.get("last_ready_transition_at")
    if isinstance(ready_at, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", ready_at[:10]):
        parts.append(f"last deployed {ready_at[:10]}")
    if account := _account_label(context.get("runtime_service_account")):
        parts.append(f"runs as {account}")
    return " · ".join(parts)


def _account_label(account):
    if not isinstance(account, str):
        return ""
    if re.fullmatch(r"[0-9]+-compute@developer\.gserviceaccount\.com", account):
        return "the default compute account"
    name = account.partition("@")[0]
    return name if re.fullmatch(r"[a-z0-9-]+", name) else ""


def _place(finding):
    _, region, _, name = finding["resource"].rsplit("/", 3)
    return name, region


def _review(finding):
    return "intentional" if finding["intentional"] else "needs review"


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
        rows.append((*_place(finding), reason, _review(finding)))
    details = [_detail(finding.get("context", {})) for finding in findings]
    _print_table(
        ("Service", "Region", "Why it matched", "Review"), rows, details, color
    )


def _print_identity(findings, color):
    rows = []
    for finding in findings:
        evidence = finding["evidence"]
        account = _account_label(evidence["runtime_service_account"])
        roles = " and ".join(iam.BROAD_ROLES[role] for role in evidence["broad_roles"])
        rows.append(
            (*_place(finding), account.removeprefix("the "), roles, _review(finding))
        )
    headers = ("Service", "Region", "Runs as", "Role", "Review")
    _print_table(headers, rows, [""] * len(rows), color)


def _print_keys(findings, color):
    rows = []
    for finding in findings:
        evidence = finding["evidence"]
        account = _account_label(evidence["service_account"]).removeprefix("the ")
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
        rows.append((account, created, expires, role, _review(finding)))
    headers = ("Service account", "Key created", "Expires", "Admin role", "Review")
    _print_table(headers, rows, [""] * len(rows), color)


def _print_plain_secrets(findings, color):
    rows = []
    for finding in findings:
        name = finding["evidence"]["variable_name"]
        rows.append((*_place(finding), name, _review(finding)))
    _print_table(
        ("Service", "Region", "Variable", "Review"), rows, [""] * len(rows), color
    )


def _member_label(member):
    kind, _, name = member.partition(":")
    if kind == "serviceAccount":
        if name.endswith("-compute@developer.gserviceaccount.com"):
            return "default compute account"
        if name.endswith("@appspot.gserviceaccount.com"):
            return "App Engine default account"
        # What is left names the account and the project that holds it.
        return name.removesuffix(".iam.gserviceaccount.com")
    return name if kind == "user" else member


def _role_label(finding):
    return iam.BROAD_ROLES[finding["evidence"]["role"]]


def _print_access(findings, color):
    rows = [
        (_member_label(item["evidence"]["member"]), _role_label(item), _review(item))
        for item in findings
    ]
    _print_table(("Member", "Role", "Review"), rows, [""] * len(rows), color)


def _print_access_summary(reports, color):
    """One row per member and role, so the same owner is not repeated per project."""
    projects = {}
    for report in reports:
        for item in report["findings"]:
            if item["rule"] == iam.ACCESS_RULE:
                key = (_member_label(item["evidence"]["member"]), _role_label(item))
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
    _print_table(headers, rows, [""] * len(rows), color)


def _print_table(headers, rows, details, color):
    widths = [max(map(len, column)) for column in zip(headers, *rows, strict=True)]
    separators = 2 * (len(headers) - 1)
    available = max(24, shutil.get_terminal_size().columns - separators)
    while sum(widths) > available:
        widest = widths.index(max(widths))
        widths[widest] -= 1

    def print_row(row):
        columns = [
            # Names break at spaces only, so a wrapped one can still be searched.
            textwrap.wrap(cell, width, break_on_hyphens=False)
            for cell, width in zip(row, widths, strict=True)
        ]
        for line in zip_longest(*columns, fillvalue=""):
            cells = [
                cell.ljust(width) for cell, width in zip(line, widths, strict=True)
            ]
            if row[-1] == "needs review" and line[-1]:
                cells[-1] = _tint(line[-1], "33", color)
            print("  ".join(cells).rstrip())

    print_row(headers)
    print("  ".join("-" * width for width in widths))
    for row, detail in zip(rows, details, strict=True):
        print_row(row)
        if detail:
            lines = textwrap.wrap(
                detail,
                sum(widths) + separators,
                initial_indent="  ",
                subsequent_indent="  ",
                break_on_hyphens=False,
            )
            print("\n".join(_tint(line, "2", color) for line in lines))


def _print_report(report, hint=True, access=True):
    coverage = report["coverage"]
    styled = sys.stdout.isatty() and os.environ.get("TERM") != "dumb"
    color = styled and not os.environ.get("NO_COLOR")
    dome_top = "  .---.   OIDome · " if styled else ""
    dome_base = " /_____\\  " if styled else ""
    print(
        _tint(f"{dome_top}Exposure and access", "1;36", color), "·", report["project"]
    )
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
    coverage_label = _tint(
        f"Coverage {status}", "32" if status == "complete" else "33", color
    )
    print(f"{_tint(dome_base, '1;36', color)}{coverage_label} ({count})")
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
        print("\n" + _totals(findings))
    if hint and any(not finding["intentional"] for finding in findings):
        print(REVIEW_HINT)

    _print_diagnostics(report)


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
    _print_table((*headers, "Review"), rows, details, color)


def _print_repo(report, hint=REVIEW_HINT):
    coverage = report["coverage"]
    styled = sys.stdout.isatty() and os.environ.get("TERM") != "dumb"
    color = styled and not os.environ.get("NO_COLOR")
    print(_tint("Dependencies", "1;36", color), "·", report["repo"])
    lockfiles = len(coverage["lockfiles"])
    count = (
        f"{lockfiles} {'lockfile' if lockfiles == 1 else 'lockfiles'}, "
        f"{coverage['packages']} package versions"
    )
    if newest := coverage["advisories"]["newest"]:
        count += f", advisories as of {newest[:10]}"
    status = coverage["status"]
    label = _tint(f"Coverage {status}", "32" if status == "complete" else "33", color)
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
            (item["resource"], item["evidence"]["kind"], _review(item))
            for item in secrets
        ]
        _print_table(("Path", "Kind", "Review"), rows, [""] * len(rows), color)
        print(repo_files.NEXT_STEP)
    elif not report["findings_omitted"] and status == "complete":
        print("No tracked secret files found.")
    else:
        print("No tracked secret files listed in this partial report.")
    if report["findings_omitted"]:
        print(f"Additional findings: {report['findings_omitted']}")
    if findings:
        print("\n" + _totals(findings))
    if any(not finding["intentional"] for finding in findings):
        print(hint)
    _print_diagnostics(report)


def _print_diagnostics(report):
    coverage = report["coverage"]
    if coverage["errors"]:
        print("\nCoverage details")
    for error in coverage["errors"]:
        print(f"  Unchecked: {error['resource']}")
        print(
            textwrap.fill(
                error["reason"],
                width=84,
                initial_indent="    ",
                subsequent_indent="    ",
                break_long_words=False,
            )
        )
        if "debug_command" in error:
            print("    Inspect locally:")
            print(f"      {error['debug_command']}")
    if coverage["errors_omitted"]:
        print(f"Additional coverage errors: {coverage['errors_omitted']}")

    if review := report.get("intent_review"):
        print("\nIntent file entries without an observed finding")
        print("  Lines: " + ", ".join(map(str, review["unmatched_lines"])))
        if review["lines_omitted"]:
            print(f"  Additional lines: {review['lines_omitted']}")
        if coverage["status"] == "incomplete":
            print("  Incomplete coverage may account for missing matches.")


def _print_all(report):
    coverage = report["coverage"]
    total = coverage["listed"]
    print("Exposure and access · all visible projects")
    count = (
        "project inventory unavailable"
        if total is None
        else (f"{coverage['checked']}/{total} listed projects fully checked")
    )
    print(f"Coverage {coverage['status']} ({count})")
    _print_diagnostics(report)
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
            _print_report(project_report, hint=False, access=False)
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
    styled = sys.stdout.isatty() and os.environ.get("TERM") != "dumb"
    _print_access_summary(report["projects"], styled and not os.environ.get("NO_COLOR"))
    findings = [
        finding
        for project_report in report["projects"]
        for finding in project_report["findings"]
    ]
    if findings:
        print("\n" + _totals(findings))
    if any(not finding["intentional"] for finding in findings):
        print(REVIEW_HINT)


DIFF_ROW_LIMIT = 50
DIFF_CHECKS = {
    cloud_run.RULE: "public service",
    cloud_run.IDENTITY_RULE: "public with broad role",
    cloud_run.PRIVATE_IDENTITY_RULE: "private with broad role",
    cloud_run.PLAIN_SECRET_RULE: "plain secret variable",
    iam.KEY_RULE: "user-managed key",
    iam.ACCESS_RULE: "broad role",
}


def _diff_resource(entry):
    """A short name for what a finding is about, taken from its validated ID."""
    resource = entry["id"].removeprefix(f"{entry['rule']}:")
    if entry["rule"] == repo_files.RULE:
        return resource
    resource = resource.removeprefix(f"projects/{entry['project']}/")
    if service := re.fullmatch(
        r"locations/([^/]+)/services/([^/]+)(?:/env/([A-Za-z0-9_]+))?", resource
    ):
        name = f"{service[2]} ({service[1]})"
        return f"{name}, {service[3]}" if service[3] else name
    if key := re.fullmatch(r"serviceAccounts/([^/]+)/keys/([^/]+)", resource):
        account = _account_label(key[1]).removeprefix("the ") or key[1]
        return f"{account}, key {key[2][:8]}"
    if member := re.fullmatch(r"members/(.+)/(roles/[^/]+)", resource):
        role = iam.BROAD_ROLES.get(member[2], member[2])
        return f"{_member_label(member[1])} as {role}"
    return resource


def _diff_note(entry):
    """What changed in a finding, or why it could not be verified."""
    changes = entry.get("changes")
    if not changes:
        return entry["reason"].replace("_", " ")
    parts = []
    if "severity" in changes:
        severity = changes["severity"]
        parts.append(f"severity {severity['new']}, was {severity['old']}")
    if "audience" in changes:
        audience = changes["audience"]
        parts.append(f"audience {audience['new']}, was {audience['old']}")
    if "exploitation" in changes:
        status = changes["exploitation"]
        parts.append(f"exploitation {status['new']}, was {status['old']}")
    if "intentional" in changes:
        now = changes["intentional"]["new"]
        parts.append("now intentional" if now else "no longer intentional")
    return ", ".join(parts)


def _print_diff_group(title, note, entries, color, note_header=None):
    if not entries:
        return
    print(f"\n{title} ({len(entries)})")
    print(note + "\n")
    shown = entries[:DIFF_ROW_LIMIT]
    headers = ["Severity", "Project", "Check", "Resource"]
    # Every cell comes from text that diff.py validated as plain and printable.
    rows = [
        [
            entry["severity"],
            entry["project"],
            DIFF_CHECKS.get(entry["rule"], entry["rule"]),
            _diff_resource(entry),
        ]
        for entry in shown
    ]
    if note_header:
        headers.append(note_header)
        for row, entry in zip(rows, shown, strict=True):
            row.append(_diff_note(entry))
    details = [
        f"may not be new: the old report did not cover it ({_diff_note(entry)})"
        if entry.get("first_observed")
        else ""
        for entry in shown
    ]
    _print_table(headers, rows, details, color)
    if len(entries) > len(shown):
        print(f"Not shown: {len(entries) - len(shown)} more. Use --json for all.")


def _print_diff(result):
    styled = sys.stdout.isatty() and os.environ.get("TERM") != "dumb"
    color = styled and not os.environ.get("NO_COLOR")
    new, resolved = result["new_findings"], result["resolved_findings"]
    not_verified, changed = result["not_verified"], result["changed"]
    print(
        f"{len(new)} new, {len(resolved)} resolved, "
        f"{len(not_verified)} not verified, {len(changed)} changed, "
        f"{result['unchanged']} unchanged"
    )
    for label in ("old", "new"):
        if result[label]["coverage_status"] != "complete":
            print(
                f"Coverage of the {label} report is incomplete, "
                "so this comparison is not conclusive."
            )
    for label in ("old", "new"):
        names = result[f"projects_only_in_{label}"]
        if names:
            listed = ", ".join(names[:DIFF_ROW_LIMIT])
            if len(names) > DIFF_ROW_LIMIT:
                listed += f" and {len(names) - DIFF_ROW_LIMIT} more"
            print(
                textwrap.fill(
                    f"Projects only in the {label} report ({len(names)}): {listed}",
                    width=84,
                    subsequent_indent="  ",
                    break_long_words=False,
                    break_on_hyphens=False,
                )
            )
    if not (new or resolved or not_verified or changed):
        print("Nothing changed between the two reports.")
    _print_diff_group("New", "In the new report and not in the old one.", new, color)
    _print_diff_group(
        "Resolved",
        "The new scan checked for these and did not find them.",
        resolved,
        color,
    )
    _print_diff_group(
        "Not verified",
        "Missing from the new report, which does not show they are gone.",
        not_verified,
        color,
        "Why",
    )
    _print_diff_group(
        "Changed",
        "Severity, audience, exploitation status or review decision changed.",
        changed,
        color,
        "Change",
    )


def _run_diff(args):
    try:
        old = diff.load(args.old, "old")
        new = diff.load(args.new, "new")
        result = diff.compare(old, new)
    except diff.InvalidReport as exc:
        print(f"oidome diff: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result))
    else:
        _print_diff(result)
    return 0 if result["conclusive"] else 1


def _scan_scope(args, intent_lines, intent_reasons, progress=None):
    options = {"intent_lines": intent_lines, "intent_reasons": intent_reasons}
    if args.repo:
        return scanner.scan_repo(
            args.repo,
            args.advisories,
            max_advisory_age=args.max_advisory_age,
            **options,
        )
    if args.all_projects:
        return scanner.scan_all(progress=progress, **options)
    return scanner.scan(
        args.project, services=args.service, progress=progress, **options
    )


def _run_review(args, intent_lines, intent_reasons):
    try:
        result = review.run(
            args.state_dir,
            lambda: _scan_scope(args, intent_lines, intent_reasons),
            repo=args.repo,
            project=args.project,
            services=args.service,
        )
    except (review.StateError, diff.InvalidReport) as exc:
        print(f"oidome review: {exc}", file=sys.stderr)
        return 2
    status = result["status"]
    if args.json:
        print(json.dumps(result))
    elif status != "unchanged":
        comparison = result["diff"]
        if status == "baseline":
            print("Baseline saved.")
        elif status == "incomplete":
            print("Review incomplete. No baseline update.")
        if comparison is not None:
            _print_diff(comparison)
        report = result["report"]
        if status == "baseline" or (status == "incomplete" and comparison is None):
            if args.repo:
                _print_repo(report, hint=REVIEW_HINT.replace(" or --json-file", ""))
            elif args.all_projects:
                _print_all(report)
            else:
                _print_report(report)
        if status == "incomplete" and comparison is not None:
            _print_diagnostics(report)
        if status == "incomplete" and (args.all_projects or comparison is not None):
            projects = report["projects"] if args.all_projects else [report]
            for project in projects:
                if project["findings_omitted"]:
                    label = project.get("project", project.get("repo"))
                    print(f"{label}: {project['findings_omitted']} findings omitted.")
                if (
                    args.all_projects
                    and comparison is not None
                    and project["coverage"]["errors"]
                ):
                    print(f"Coverage gaps in {project['project']}:")
                    _print_diagnostics(project)
    return 1 if status == "incomplete" else 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    offline = {
        "access": access,
        "verify-fix": fix_review,
        "client": client,
        "deployment": deployment,
        "watch": watch,
    }
    if args.command in offline:
        return offline[args.command].run(args)
    if args.command == "diff":
        return _run_diff(args)
    if args.project is not None and not re.fullmatch(
        r"[a-z0-9][a-z0-9.:\-]*", args.project
    ):
        parser.error("Expected a Google Cloud project ID (for example, my-app-prod).")
    if args.command == "logs":
        scope = args.service.split("/")
        if len(scope) != 2 or not all(cloud_run.IDENTIFIER.fullmatch(x) for x in scope):
            parser.error("--service expects REGION/NAME.")
        if args.second_file is not None and "-" in (
            str(args.file),
            str(args.second_file),
        ):
            parser.error("Use - for stdin only when supplying one export.")
        result = request_logs.analyze(
            args.file, args.project, *scope, second_path=args.second_file
        )
        coverage = result["coverage"]
        if args.json:
            print(json.dumps(result))
        else:
            sensitive = result["sensitive_paths"]
            print(f"Sensitive-path 2xx responses: {sensitive['success_responses']}.")
            for group in sensitive["groups"]:
                print(
                    f"{group['severity']} {group['pattern']} ({group['status_class']})"
                    f" — {group['message']}. {group['requests']} request(s) from "
                    f"{group['distinct_sources']} source(s), first at "
                    f"{group['first_event_at']}."
                )
            if sensitive["omitted_groups"]:
                print(f"{sensitive['omitted_groups']} additional group(s) omitted.")
            print(
                f"{args.project} {args.service} — "
                f"{result['matching_sources']} source(s) "
                f"reached {result['distinct_paths_required']} distinct 404 paths "
                f"in {result['window_seconds']} seconds."
            )
            print(
                f"Reviewed {coverage['rows_checked']} export rows. "
                f"{coverage['scoped_request_rows']} scoped requests "
                f"({coverage['usable_404s']} usable 404 requests), "
                f"{coverage['outside_scope_rows']} outside scope, "
                f"{coverage['unclassified_rows']} unclassified."
            )
            if not coverage["scoped_request_rows"]:
                print("No scoped request rows checked. Service traffic is unknown.")
            if result["first_match_at"]:
                print(f"First threshold crossing at {result['first_match_at']}.")
            if coverage["errors"]:
                print("Incomplete export review: " + ", ".join(coverage["errors"]))
        return 0 if coverage["complete"] else 1
    if args.service and not args.project:
        parser.error("--service requires --project.")
    if bool(args.repo) != bool(args.advisories):
        parser.error("--repo and --advisories PATH go together.")
    if args.max_advisory_age < 0:
        parser.error("--max-advisory-age expects 0 or more days.")
    if args.repo and not args.repo.is_dir():
        parser.error("--repo expects a folder.")
    if args.advisories and not args.advisories.exists():
        parser.error("The --advisories path does not exist.")
    for selector in args.service:
        parts = selector.split("/")
        if len(parts) > 2 or not all(
            cloud_run.IDENTIFIER.fullmatch(part) for part in parts
        ):
            parser.error("--service expects a Cloud Run service name or REGION/NAME.")
    intent_path = args.intent_file or DEFAULT_INTENT_FILE
    try:
        lines = intent_path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        if args.intent_file:
            parser.error("The requested --intent-file does not exist.")
        lines = []
    except (OSError, UnicodeError):
        parser.error("Could not read the intent file as UTF-8 text.")
    intent_lines = {}
    intent_reasons = {}
    for number, line in enumerate(lines, start=1):
        finding_id, _, reason = line.partition("#")
        finding_id = finding_id.strip()
        if finding_id:
            intent_lines[number] = finding_id
            if reason.strip():
                intent_reasons[finding_id] = reason.strip()

    if args.command == "review":
        return _run_review(args, intent_lines, intent_reasons)

    def show_progress(message):
        print(f"\r\033[2K{message}", end="", file=sys.stderr, flush=True)

    interactive = (
        not args.json and sys.stderr.isatty() and os.environ.get("TERM") != "dumb"
    )
    try:
        progress = show_progress if interactive else None
        report = _scan_scope(args, intent_lines, intent_reasons, progress)
    finally:
        if interactive:
            print("\r\033[2K", end="", file=sys.stderr, flush=True)
    if args.json:
        print(json.dumps(report))
    elif args.all_projects:
        _print_all(report)
    elif args.repo:
        _print_repo(report)
    else:
        _print_report(report)
    if args.json_file:
        try:
            args.json_file.parent.mkdir(parents=True, exist_ok=True)
            # Scan output is sensitive, so a new file is readable by its owner only.
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
            with os.fdopen(os.open(args.json_file, flags, 0o600), "w") as saved:
                json.dump(report, saved, indent=1)
        except OSError:
            print("Could not write the --json-file.", file=sys.stderr)
            return 2
    return 0 if report["coverage"]["status"] == "complete" else 1

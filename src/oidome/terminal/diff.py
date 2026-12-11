"""Display changes between two validated scan reports."""

import re
import textwrap

from oidome import cloud_run, iam, repo_files

from .common import account_label, member_label, print_table, use_color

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
        account = account_label(key[1]).removeprefix("the ") or key[1]
        return f"{account}, key {key[2][:8]}"
    if member := re.fullmatch(r"members/(.+)/(roles/[^/]+)", resource):
        role = iam.BROAD_ROLES.get(member[2], member[2])
        return f"{member_label(member[1])} as {role}"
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
    print_table(headers, rows, details, color)
    if len(entries) > len(shown):
        print(f"Not shown: {len(entries) - len(shown)} more. Use --json for all.")


def print_diff(result):
    color = use_color()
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

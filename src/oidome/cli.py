import argparse
import json
import os
import re
import shutil
import sys
import textwrap
from itertools import zip_longest
from pathlib import Path

from oidome import __version__, cloud_run

DEFAULT_INTENT_FILE = Path(".oidome/intent.txt")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oidome",
        description="Read-only cloud security scanner.",
    )
    parser.add_argument("--version", action="version", version=f"oidome {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="Check Google Cloud Run exposure settings.")
    scope = scan.add_mutually_exclusive_group(required=True)
    scope.add_argument(
        "--project",
        help="Google Cloud project ID (for example, my-app-prod).",
    )
    scope.add_argument(
        "--all-projects",
        action="store_true",
        help="Check active projects visible to the signed-in gcloud account.",
    )
    scan.add_argument(
        "--service",
        action="append",
        default=[],
        metavar="[REGION/]NAME",
        help="Select a service in --project. Repeat for a multi-service app.",
    )
    scan.add_argument(
        "--intent-file",
        type=Path,
        help="Local finding IDs with optional # reasons (default: .oidome/intent.txt).",
    )
    scan.add_argument(
        "--json", action="store_true", help="Print the scan report as JSON."
    )

    return parser


def _tint(text, code, enabled):
    return f"\033[{code}m{text}\033[0m" if enabled else text


def _print_findings(findings, color):
    headers = ("Service", "Region", "Why it matched", "Review")
    rows = []
    for finding in findings:
        _, region, _, name = finding["resource"].rsplit("/", 3)
        review = "intentional" if finding["intentional"] else "needs review"
        reason = finding["evidence"]["invocation"]
        for raw, friendly in (
            ("Invoker IAM check disabled", "Invoker IAM check is off"),
            ("allUsers has", "Everyone has"),
            ("allAuthenticatedUsers has", "Any Google account has"),
            ("has roles/run.invoker", "has the Invoker role"),
        ):
            reason = reason.replace(raw, friendly)
        rows.append((name, region, reason, review))

    widths = [max(map(len, column)) for column in zip(headers, *rows, strict=True)]
    available = max(24, shutil.get_terminal_size().columns - 6)
    while sum(widths) > available:
        widest = widths.index(max(widths))
        widths[widest] -= 1

    def print_row(row):
        columns = [
            textwrap.wrap(cell, width) for cell, width in zip(row, widths, strict=True)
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
    for row in rows:
        print_row(row)


def _print_report(report):
    coverage = report["coverage"]
    styled = sys.stdout.isatty() and os.environ.get("TERM") != "dumb"
    color = styled and not os.environ.get("NO_COLOR")
    dome_top = "  .---.   OIDome · " if styled else ""
    dome_base = " /_____\\  " if styled else ""
    print(_tint(f"{dome_top}Cloud Run exposure", "1;36", color), "·", report["project"])
    listed = coverage["listed"]
    count = (
        "service inventory unavailable"
        if listed is None
        else (f"{coverage['checked']}/{listed} listed services checked")
    )
    status = coverage["status"]
    coverage_label = _tint(
        f"Coverage {status}", "32" if status == "complete" else "33", color
    )
    print(f"{_tint(dome_base, '1;36', color)}{coverage_label} ({count})")
    if requested := report.get("services_requested"):
        print("Requested services: " + ", ".join(requested))
    findings = report["findings"]
    if findings:
        total = len(findings) + report["findings_omitted"]
        noun = "service" if total == 1 else "services"
        print(f"\nPublic invocation configured on {total} {noun}")
        print("Ingress allows internet traffic. The app may still require sign-in.\n")
        _print_findings(findings, color)
        if report["findings_omitted"]:
            print(f"Additional findings: {report['findings_omitted']}")
        if any(not finding["intentional"] for finding in findings):
            print(
                "\nTo mark an exposure as intentional, use its ID from --json "
                "in your intent file."
            )
    elif listed is None:
        print("Findings unavailable because service discovery failed.")
    elif not coverage["api_enabled"]:
        print("The Cloud Run API is not enabled here, so there are no services.")
    elif coverage["status"] == "complete" and listed == 0:
        print("No Cloud Run services found.")
    elif coverage["checked"]:
        print(
            "No matching public invocation settings found among the checked services."
        )
    else:
        print("No services could be checked.")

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
    print("Cloud Run exposure · all visible projects")
    count = (
        "project inventory unavailable"
        if total is None
        else (f"{coverage['checked']}/{total} listed projects fully checked")
    )
    print(f"Coverage {coverage['status']} ({count})")
    _print_diagnostics(report)
    for project_report in report["projects"]:
        print()
        _print_report(project_report)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.project and not re.fullmatch(r"[a-z0-9][a-z0-9.:\-]*", args.project):
        parser.error("Expected a Google Cloud project ID (for example, my-app-prod).")
    if args.service and not args.project:
        parser.error("--service requires --project.")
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

    def show_progress(message):
        print(f"\r\033[2K{message}", end="", file=sys.stderr, flush=True)

    interactive = (
        not args.json and sys.stderr.isatty() and os.environ.get("TERM") != "dumb"
    )
    try:
        progress = show_progress if interactive else None
        if args.all_projects:
            report = cloud_run.scan_all(
                progress=progress,
                intent_lines=intent_lines,
                intent_reasons=intent_reasons,
            )
        else:
            report = cloud_run.scan(
                args.project,
                services=args.service,
                progress=progress,
                intent_lines=intent_lines,
                intent_reasons=intent_reasons,
            )
    finally:
        if interactive:
            print("\r\033[2K", end="", file=sys.stderr, flush=True)
    if args.json:
        print(json.dumps(report))
    elif args.all_projects:
        _print_all(report)
    else:
        _print_report(report)
    return 0 if report["coverage"]["status"] == "complete" else 1

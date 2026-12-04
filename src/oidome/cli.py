import argparse
import json
import re
import textwrap
from pathlib import Path

from oidome import __version__, cloud_run


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oidome",
        description="Read-only cloud security scanner.",
    )
    parser.add_argument("--version", action="version", version=f"oidome {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="Check Google Cloud Run exposure settings.")
    scan.add_argument(
        "--project",
        required=True,
        help="Google Cloud project ID (for example, my-app-prod).",
    )
    scan.add_argument(
        "--intent-file",
        type=Path,
        help="Local file with one intentionally public finding ID per line.",
    )
    scan.add_argument(
        "--json", action="store_true", help="Print the scan report as JSON."
    )

    return parser


def _print_report(report):
    coverage = report["coverage"]
    print(f"Cloud Run unrestricted ingress and Invoker check for {report['project']}")
    listed = coverage["listed"]
    count = (
        "service inventory unavailable"
        if listed is None
        else (f"{coverage['checked']}/{listed} listed services checked")
    )
    print(f"Coverage {coverage['status']} ({count})")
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
    if listed is None:
        print("Findings unavailable because service discovery failed.")
        return
    print(f"Findings: {len(report['findings']) + report['findings_omitted']}")
    for finding in report["findings"]:
        evidence = finding["evidence"]
        review = "intentional" if finding["intentional"] else "needs review"
        print(f"  [{finding['severity']}, {review}] {finding['id']}")
        print(f"    Ingress: {evidence['ingress']}. {evidence['invocation']}.")
        if not finding["intentional"]:
            print(f"    {finding['next_step']}")
    if report["findings_omitted"]:
        print(f"Additional findings: {report['findings_omitted']}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[a-z0-9][a-z0-9.:\-]*", args.project):
        parser.error("Expected a Google Cloud project ID (for example, my-app-prod).")
    intentional_ids = frozenset()
    if args.intent_file is not None:
        try:
            lines = args.intent_file.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError):
            parser.error("Could not read --intent-file as a UTF-8 text file.")
        intentional_ids = frozenset(line.strip() for line in lines if line.strip())
    report = cloud_run.scan(args.project, intentional_ids)
    if args.json:
        print(json.dumps(report))
    else:
        _print_report(report)
    return 0 if report["coverage"]["status"] == "complete" else 1

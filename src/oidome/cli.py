"""Parse OIDome commands, run the selected review and return its exit status."""

import argparse
import json
import os
import re
import sys
from pathlib import Path

from oidome import (
    __version__,
    access,
    client,
    cloud_run,
    deployment,
    diff,
    fix_review,
    request_logs,
    review,
    scanner,
    watch,
)
from oidome.terminal.diff import print_diff
from oidome.terminal.logs import print_logs
from oidome.terminal.review import print_review, print_scan

DEFAULT_INTENT_FILE = Path(".oidome/intent.txt")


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
    compare.set_defaults(handler=_run_diff)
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
        print_diff(result)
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
    if args.json:
        print(json.dumps(result))
    else:
        print_review(result)
    return 1 if result["status"] == "incomplete" else 0


def _run_logs(parser, args):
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
    if args.json:
        print(json.dumps(result))
    else:
        print_logs(result, args.project, args.service)
    return 0 if result["coverage"]["complete"] else 1


def _validate_scan_scope(parser, args):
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


def _read_intent(parser, requested_path):
    intent_path = requested_path or DEFAULT_INTENT_FILE
    try:
        lines = intent_path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        if requested_path:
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
    return intent_lines, intent_reasons


def _run_scan(args, intent_lines, intent_reasons):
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
    else:
        print_scan(report)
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


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if hasattr(args, "handler"):
        return args.handler(args)
    if args.project is not None and not re.fullmatch(
        r"[a-z0-9][a-z0-9.:\-]*", args.project
    ):
        parser.error("Expected a Google Cloud project ID (for example, my-app-prod).")
    if args.command == "logs":
        return _run_logs(parser, args)
    _validate_scan_scope(parser, args)
    intent_lines, intent_reasons = _read_intent(parser, args.intent_file)
    if args.command == "review":
        return _run_review(args, intent_lines, intent_reasons)
    return _run_scan(args, intent_lines, intent_reasons)

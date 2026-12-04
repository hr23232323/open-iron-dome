import argparse
import sys

from oidome import __version__

# Exit codes. 0 is reserved for a scan that ran and completed.
EXIT_NOT_IMPLEMENTED = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oidome",
        description="Read-only security scanner for Google Cloud.",
    )
    parser.add_argument("--version", action="version", version=f"oidome {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="Scan one Google Cloud project.")
    scan.add_argument("--project", required=True, help="Google Cloud project ID.")
    scan.add_argument("--json", action="store_true", help="Print findings as JSON.")

    return parser


def main(argv: list[str] | None = None) -> int:
    build_parser().parse_args(argv)
    # Never report "no findings" for a scan that did not run.
    print("oidome scan is not implemented yet.", file=sys.stderr)
    return EXIT_NOT_IMPLEMENTED

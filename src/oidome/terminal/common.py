"""Tables, finding labels and coverage details shared by terminal views."""

import os
import re
import shutil
import sys
import textwrap
from itertools import zip_longest

REVIEW_HINT = (
    "“Needs review” means you have not confirmed that row is intended.\n"
    "To confirm one, add its ID from --json or --json-file to your intent file."
)


def styled_terminal():
    return sys.stdout.isatty() and os.environ.get("TERM") != "dumb"


def use_color():
    return styled_terminal() and not os.environ.get("NO_COLOR")


def tint(text, code, enabled):
    return f"\033[{code}m{text}\033[0m" if enabled else text


def finding_totals(findings):
    open_count = sum(not finding["intentional"] for finding in findings)
    noun = "finding" if len(findings) == 1 else "findings"
    return (
        f"{len(findings)} {noun}: {open_count} need review, "
        f"{len(findings) - open_count} intentional"
    )


def review_label(finding):
    return "intentional" if finding["intentional"] else "needs review"


def account_label(account):
    if not isinstance(account, str):
        return ""
    if re.fullmatch(r"[0-9]+-compute@developer\.gserviceaccount\.com", account):
        return "the default compute account"
    name = account.partition("@")[0]
    return name if re.fullmatch(r"[a-z0-9-]+", name) else ""


def member_label(member):
    kind, _, name = member.partition(":")
    if kind == "serviceAccount":
        if name.endswith("-compute@developer.gserviceaccount.com"):
            return "default compute account"
        if name.endswith("@appspot.gserviceaccount.com"):
            return "App Engine default account"
        # What is left names the account and the project that holds it.
        return name.removesuffix(".iam.gserviceaccount.com")
    return name if kind == "user" else member


def print_table(headers, rows, details, color):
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
                cells[-1] = tint(line[-1], "33", color)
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
            print("\n".join(tint(line, "2", color) for line in lines))


def print_diagnostics(report):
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

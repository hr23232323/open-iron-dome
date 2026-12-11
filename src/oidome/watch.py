"""Reconcile expected UTC slots against a scheduler's local receipts."""

import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from oidome.local_artifact import parse_json, read_bytes

LIMIT = 2 * 1024 * 1024
SCOPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")
STAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", flags=re.ASCII)
REVIEW_STATUSES = ("baseline", "unchanged", "changed")


def add_parser(commands):
    parser = commands.add_parser(
        "watch", help="Check scheduled review or log coverage."
    )
    parser.add_argument("--receipts", type=Path, required=True)
    parser.add_argument("--scope", required=True, help="Scheduler scope label.")
    parser.add_argument("--kind", choices=("review", "logs"), required=True)
    parser.add_argument("--start", required=True, help="First slot start, UTC.")
    parser.add_argument("--end", required=True, help="Final slot end, UTC.")
    parser.add_argument("--every-minutes", type=int, required=True)
    parser.add_argument("--json", action="store_true")
    parser.set_defaults(handler=run)


def _time(value):
    if not isinstance(value, str) or not STAMP.fullmatch(value):
        raise ValueError
    return datetime.fromisoformat(value)


def _stamp(time):
    return time.isoformat(timespec="seconds").replace("+00:00", "Z")


def _attempt(row, kind):
    code = row.get("exit_code")
    if type(code) is not int or not 0 <= code <= 255:
        raise ValueError
    if code:
        return None
    if kind == "review":
        if row.get("review_status") not in REVIEW_STATUSES:
            raise ValueError
        return True
    provider_code = row.get("provider_exit_code")
    if (
        type(provider_code) is not int
        or not 0 <= provider_code <= 255
        or type(row.get("export_complete")) is not bool
        or type(row.get("analysis_complete")) is not bool
    ):
        raise ValueError
    if provider_code or not row["export_complete"] or not row["analysis_complete"]:
        return None
    start = _time(row.get("window_start"))
    end = _time(row.get("window_end"))
    if end <= start:
        raise ValueError
    return start, end


def _gaps(start, end, windows):
    cursor = start
    gaps = []
    for left, right in sorted(windows):
        left = max(left, start)
        right = min(right, end)
        if left >= right or right <= cursor:
            continue
        if left > cursor:
            gaps.append([_stamp(cursor), _stamp(left)])
        cursor = right
    if cursor < end:
        gaps.append([_stamp(cursor), _stamp(end)])
    return gaps


def analyze(path, scope, kind, start, end, every_minutes):
    start, end = _time(start), _time(end)
    if not SCOPE.fullmatch(scope) or not 1 <= every_minutes <= 525600:
        raise ValueError
    step = timedelta(minutes=every_minutes)
    slots, extra = divmod(end - start, step)
    if extra or not 1 <= slots <= 4096:
        raise ValueError

    try:
        lines = read_bytes(path, LIMIT).splitlines()
    except ValueError:
        lines = []
        unreadable = True
    else:
        unreadable = False
    invalid = 0
    attempts = Counter()
    verified = defaultdict(list)
    for line in lines:
        if not line.strip():
            continue
        try:
            row = parse_json(line)
            if (
                not isinstance(row, dict)
                or not isinstance(row.get("scope"), str)
                or not SCOPE.fullmatch(row["scope"])
                or row.get("kind") not in ("review", "logs")
            ):
                raise ValueError
            if row["scope"] != scope or row["kind"] != kind:
                continue
            slot = _time(row.get("scheduled_for"))
            if not start <= slot < end:
                continue
            if (slot - start) % step:
                raise ValueError
            attempts[slot] += 1
            complete = _attempt(row, kind)
            if complete:
                verified[slot].append(complete)
        except ValueError:
            invalid += 1

    results = []
    counts = Counter()
    last_complete = None
    for i in range(slots):
        slot = start + i * step
        gaps = []
        if not attempts[slot]:
            status = "missing_receipt"
        elif not verified[slot]:
            status = "incomplete"
        elif kind == "logs" and (gaps := _gaps(slot, slot + step, verified[slot])):
            status = "incomplete"
        else:
            status = "complete"
            last_complete = _stamp(slot)
        counts[status] += 1
        if status != "complete":
            if kind == "logs" and not gaps:
                gaps = [[_stamp(slot), _stamp(slot + step)]]
            results.append(
                {
                    "scheduled_for": _stamp(slot),
                    "status": status,
                    "attempts": attempts[slot],
                    "unverified_intervals": gaps[:20],
                    "intervals_omitted": max(0, len(gaps) - 20),
                }
            )
    return {
        "schema_version": 1,
        "kind": kind,
        "scope": scope,
        "expected_slots": slots,
        "completed_slots": counts["complete"],
        "last_complete_slot": last_complete,
        "missing_slots": counts["missing_receipt"],
        "incomplete_slots": counts["incomplete"],
        "gaps": results[:100],
        "gaps_omitted": max(0, len(results) - 100),
        "coverage": {
            "complete": counts["complete"] == slots and not unreadable and invalid == 0,
            "unreadable_receipts": unreadable,
            "invalid_receipts": invalid,
        },
    }


def run(args):
    try:
        report = analyze(
            args.receipts,
            args.scope,
            args.kind,
            args.start,
            args.end,
            args.every_minutes,
        )
    except ValueError:
        print("Expected a scope label and 1 to 4096 whole UTC slots.", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report))
    else:
        print(
            f"{report['scope']} {report['kind']} — {report['completed_slots']} / "
            f"{report['expected_slots']} slots verified. Last complete slot: "
            f"{report['last_complete_slot'] or 'none'}."
        )
        for gap in report["gaps"]:
            print(f"{gap['scheduled_for']} {gap['status']}")
            for left, right in gap["unverified_intervals"]:
                print(f"  Unverified window {left} to {right}")
            if gap["intervals_omitted"]:
                print(f"  Additional windows: {gap['intervals_omitted']}")
        if report["gaps_omitted"]:
            print(f"Additional slots with gaps: {report['gaps_omitted']}")
        if report["coverage"]["unreadable_receipts"]:
            print("Could not read receipts.")
        if report["coverage"]["invalid_receipts"]:
            print(f"Invalid receipts: {report['coverage']['invalid_receipts']}")
    return 0 if report["coverage"]["complete"] else 1

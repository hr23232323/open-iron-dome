"""Print a scoped Logging filter for a human or an agent. Runs entirely offline."""

import argparse
import re
from datetime import datetime


def utc_second(value):
    if not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value
    ):
        raise argparse.ArgumentTypeError(
            "expected UTC time such as 2025-01-01T12:00:00Z"
        )
    try:
        datetime.fromisoformat(value[:-1])
    except ValueError:
        raise argparse.ArgumentTypeError("invalid UTC date or time") from None
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project")
    parser.add_argument("service", metavar="REGION/NAME")
    parser.add_argument("start", type=utc_second)
    parser.add_argument("end", type=utc_second)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9.:\-]*", args.project):
        parser.error("expected a project ID")
    parts = args.service.split("/")
    if len(parts) != 2 or not all(re.fullmatch(r"[a-z][a-z0-9-]*", p) for p in parts):
        parser.error("expected REGION/NAME")
    if args.start >= args.end:
        parser.error("end must be after start")
    region, name = parts
    print(
        f'logName="projects/{args.project}/logs/run.googleapis.com%2Frequests"\n'
        'resource.type="cloud_run_revision"\n'
        f'resource.labels.project_id="{args.project}"\n'
        f'resource.labels.location="{region}"\n'
        f'resource.labels.service_name="{name}"\n'
        "httpRequest.status=404\n"
        f'timestamp >= "{args.start}"\n'
        f'timestamp < "{args.end}"'
    )


if __name__ == "__main__":
    main()

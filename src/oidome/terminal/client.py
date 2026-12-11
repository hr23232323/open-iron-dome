"""Display a review of local browser and API evidence."""


def print_client(report):
    state = "complete" if report["complete"] else "incomplete"
    print(f"Client artifact review — {state}")
    if scope := report.get("request_log_scope"):
        print(
            f"Service log scope — {scope['project']} / "
            f"{scope['region']}/{scope['service']}"
        )
    for source, coverage in report["coverage"].items():
        details = [
            f"{value} {key.replace('_', ' ')}"
            for key, value in coverage.items()
            if key != "gaps"
        ]
        details += [gap.replace("_", " ") for gap in coverage["gaps"]]
        print(f"  {source} — {', '.join(details) or 'processed'}")
    for origin in report["origins"]:
        print(f"Origin {origin['origin']} — {', '.join(origin['sources'])}")
    for key, label in (
        ("origins_first_seen_in_current_har", "First seen in current session"),
        ("origins_first_seen_in_current_bundles", "First referenced in current build"),
    ):
        for origin in report.get(key, []):
            print(f"{label} — {origin}")
    for row in report["bundle_config_candidates"]:
        print(
            f"Check literal assignment of {row['name']} in "
            f"{row['source']} at character {row['character_offset']}."
        )
    for row in report.get("matched", []):
        print(
            f"Matched {row['requests']} request(s) to published "
            f"{row['method']} path item {row['path_item']}."
        )
    for row in report.get("unmatched", []):
        print(
            f"Check HAR entry {row['har_entry']} — "
            f"no matching published {row['method']} operation."
        )
    if unchecked := report.get("unverified_requests"):
        print(f"{unchecked} request(s) could not be matched conclusively.")
    for row in report.get("log_matched", []):
        print(
            f"Service logged HTTP {row['status']} for {row['requests']} request(s) "
            f"matching published {row['method']} path item {row['path_item']}."
        )
    for row in report.get("log_unmatched", []):
        print(
            f"Check service log entry {row['log_entry']} — HTTP {row['status']} "
            f"with no matching published {row['method']} operation."
        )
    if unchecked := report.get("log_unverified_requests"):
        print(f"{unchecked} service log request(s) could not be matched conclusively.")
    for row in report.get("server_operations_missing_from_published", []):
        print(
            f"Check server {row['method']} path item {row['server_path_item']} "
            "missing from the published specification."
        )
    for row in report.get("declared_auth_changes", []):
        before = row["previous"].replace("_", " ")
        now = row["current"].replace("_", " ")
        print(
            f"Declared authentication changed for {row['method']} path item "
            f"{row['path_item']} — {before} to {now} "
            f"(previous path item {row['previous_path_item']})."
        )
    for field, count in report["omitted"].items():
        print(f"{field} — {count} additional rows omitted.")

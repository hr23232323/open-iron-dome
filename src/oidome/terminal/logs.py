"""Display aggregate results from local request-log exports."""


def print_logs(result, project, service):
    coverage = result["coverage"]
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
        f"{project} {service} — "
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

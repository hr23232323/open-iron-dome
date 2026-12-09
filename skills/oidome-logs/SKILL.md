---
name: oidome-logs
description: Review local Cloud Run request-log exports for requests to secret or admin files, their response statuses, and bursts of distinct missing paths.
---

# Review request logs

Choose the owner's project, region and service. With an existing JSON array from Cloud Logging, run locally and read only the aggregate result.

```sh
oidome logs requests.json --project demo-shop --service us-central1/web --json
```

To review adjacent or overlapping intervals together, pass two finished local JSON arrays in either order. Use a single `-` when piping stdin.

```sh
oidome logs earlier.json later.json --project demo-shop --service us-central1/web --json
```

## Collect one window

For an authorized live read, use the owner's existing access and chosen time interval. Run this example from the skill directory in Bash or Zsh, substituting the scope and UTC times. The helper builds a filter offline. Removing its 404 condition includes successes and redirects. The pipeline strips query strings and sends records directly to OIDome. Only its summary belongs in agent context.

```sh
project=demo-shop
service=us-central1/web
start=2025-01-01T12:00:00Z
end=2025-01-01T12:05:00Z
set -o pipefail
filter=$(python3 scripts/window_query.py "$project" "$service" "$start" "$end" |
  sed '/^httpRequest\.status=404$/d') &&
  gcloud logging read "$filter" --project="$project" --order=asc --limit=2001 \
    --format="json(timestamp,insertId,logName,resource.type,resource.labels.project_id,resource.labels.location,resource.labels.service_name,httpRequest.status,httpRequest.remoteIp,httpRequest.requestUrl.split('?').slice(0).join(''))" |
    oidome logs - --project "$project" --service "$service" --json
```

The extra row detects overflow at 2,000 entries. A failed provider command leaves the interval unverified even if it emitted valid JSON. On a row or 2 MiB byte limit, shorten the interval and include at least 60 seconds of overlap when checking the boundary. The 2,000-row and 2 MiB limits apply across both files. On overflow, review proceeds only as far as the shared limits allow, in argument order. A byte limit rejects the export that exceeded the remaining budget before decoding it. [Logging read options](https://docs.cloud.google.com/sdk/gcloud/reference/logging/read)

## Interpret the result

- Lead with any 2xx in `sensitive_paths.groups`. Explain it as “possible exposure: verify what was served”. Ask the owner to compare the logged response size with their app's index page, or inspect the response themselves. A catch-all route may return the index page with status 200. A 3xx usually redirects to login or HTTPS. Treat 4xx probes as background noise unless they come in volume. A 5xx probe received a server error.
- Report the pattern name, status class, request count, distinct source count and first event time. The fixed names are `dotenv`, `git-metadata`, `cloud-credentials`, `wordpress-admin`, `php-info`, `server-status`, `spring-actuator` and `backup-archive`. Mention any omitted groups. A missing 2xx is unverified when coverage is incomplete or the supplied export includes only errors.
- Report the scope, requested time window, `coverage.scoped_request_rows`, `coverage.outside_scope_rows`, `coverage.unclassified_rows`, `coverage.usable_404s`, `matching_sources` and `first_match_at`. The three scope counts partition the checked rows. Scoped requests include other HTTP statuses and requests with unusable evidence. Inspect `coverage.errors` even when a burst was observed. Exit 0 means the supplied exports were processed, 1 means incomplete evidence and 2 means invalid arguments.
- A matching address reached eight distinct URL path strings with HTTP 404 responses in a rolling 60 seconds. Query changes and repeat requests for one path count once. One address counts once per invocation. The first crossing uses event time across both files, and duplicate observations across files cannot increase the distinct-path count. The usable 404 count describes rows, including duplicates.
- Describe a burst as possible probing. A link checker, missing assets after a deploy, or clients sharing one egress address can produce the same pattern. Ask whether the first crossing coincides with a deploy or a known crawl. With zero scoped rows, service traffic is unknown even if processing succeeded. Coverage applies only to supplied rows that were checked. Arrival gaps, dropped rows and ingestion lag require outside evidence.
- Keep raw request URLs, addresses, user agents and application messages local. Application sign-in failures need structured evidence from the app. The request-log rule observes HTTP responses. [Cloud Run log types](https://docs.cloud.google.com/run/docs/logging)

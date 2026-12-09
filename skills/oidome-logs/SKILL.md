---
name: oidome-logs
description: Review a local Cloud Run request-log export for bursts of distinct missing paths. Use when an owner asks about probing or unusual 404 traffic on a service.
---

# Review request logs

Choose the owner's project, region and service. With an existing JSON array from Cloud Logging, run locally and read only the aggregate result.

```sh
oidome logs requests.json --project demo-shop --service us-central1/web --json
```

## Collect one window

For an authorized live read, use the owner's existing access and chosen time interval. Run this example from the skill directory in Bash or Zsh, substituting the scope and UTC times. The helper builds a filter offline. The pipeline selects nine fields, strips query strings and sends the records directly to OIDome. Only its summary belongs in agent context.

```sh
project=demo-shop
service=us-central1/web
start=2025-01-01T12:00:00Z
end=2025-01-01T12:05:00Z
set -o pipefail
filter=$(python3 scripts/window_query.py "$project" "$service" "$start" "$end") &&
  gcloud logging read "$filter" --project="$project" --order=asc --limit=2001 \
    --format="json(timestamp,logName,resource.type,resource.labels.project_id,resource.labels.location,resource.labels.service_name,httpRequest.status,httpRequest.remoteIp,httpRequest.requestUrl.split('?').slice(0).join(''))" |
    oidome logs - --project "$project" --service "$service" --json
```

The extra row detects overflow at 2,000 entries. A failed provider command leaves the interval unverified even if it emitted valid JSON. On a row or 2 MiB byte limit, shorten the interval and include at least 60 seconds of overlap when checking the boundary. A row limit preserves observations from the first 2,000 rows. A byte limit rejects the export before decoding it. [Logging read options](https://docs.cloud.google.com/sdk/gcloud/reference/logging/read)

## Interpret the result

- Report the scope, requested time window, `coverage.usable_404s`, `matching_sources` and `first_match_at`. Inspect `coverage.errors` even when a burst was observed. Exit 0 means the supplied export was processed, 1 means incomplete evidence and 2 means invalid arguments.
- A matching address reached eight distinct URL path strings with HTTP 404 responses in a rolling 60 seconds. Query changes and repeat requests for one path count once. One address counts once per export. Counts across overlapping windows can include the same address.
- Describe a match as possible probing. A link checker, missing assets after a deploy, or clients sharing one egress address can produce the same pattern. Ask whether the first crossing coincides with a deploy or a known crawl. An empty export establishes only that the input contained no matching rows. Exclusions, delayed delivery and upstream sampling can hide requests.
- Keep raw request URLs, addresses, user agents and application messages local. Application sign-in failures need structured evidence from the app. The request-log rule observes HTTP responses. [Cloud Run log types](https://docs.cloud.google.com/run/docs/logging)

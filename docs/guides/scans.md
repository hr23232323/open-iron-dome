# Review your cloud and repository

> **For app owners** running a scan or reading a change report. [Agent runbook for these tasks](../agents/scans.md) · [All guides](../README.md)

## Cloud exposure and access

Start with the service you operate. Use the project **ID** from the Google Cloud project picker and an authenticated Google Cloud CLI.

```sh
oidome scan --project YOUR_PROJECT_ID --service us-central1/web
```

Read the public audience and the runtime account together. A storefront can be intentionally public while its account still has excessive permissions. Omit `--service` to include project-wide keys and grants. [Agent inputs and permissions](../agents/scans.md#cloud-exposure-and-access)

## Dependencies and tracked secrets

From a checkout, fetch public advisories for the ecosystem you use. This example uses npm. Then scan the repository you want to review.

```sh
sh skills/oidome-deps/refresh-advisories.sh npm
oidome scan --repo . --advisories ~/.cache/oidome/advisories
```

Start with locked versions marked `[KEV]`. The advisory matches a vulnerability with documented exploitation. The report also identifies tracked secret-file paths. Keep the report private. [Agent matching and freshness rules](../agents/scans.md#dependencies-and-tracked-secrets)

If OIDome reports an unreadable advisory, review the findings it did confirm and refresh the advisory data before closing the scan.

## Changes over time

Save a snapshot with `oidome scan --project YOUR_PROJECT_ID --json-file before.json`. Use a regular file in a folder you can write to. Reusing the filename replaces the old report once the new one is ready.

```sh
oidome review --project YOUR_PROJECT_ID --state-dir ~/.local/state/oidome
```

The first run saves a baseline. Repeat the same command after a change. An unchanged human-readable review is silent. Already have saved scans? Run `oidome diff before.json after.json` to see what changed and what remains unverified. [Agent baseline and intent rules](../agents/scans.md#changes-over-time)

## Request logs

```sh
oidome logs requests.json --project YOUR_PROJECT_ID --service us-central1/web
```

Use a local Cloud Run request-log export. A successful response to an unexpected admin or secret path deserves a look at the handler: a login page or catch-all route can also return HTTP 200. To check whether your exports cover the intended time window, use the [scheduler guide](app-evidence.md#scheduled-reviews). [Agent log workflow](../agents/scans.md#request-logs)

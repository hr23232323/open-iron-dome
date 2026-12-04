# Design (draft)

This is a draft. The output format is fixed only after the first real scan.

## How it fits together

- **The CLI collects facts.** `oidome scan` makes read-only calls, applies the rules and emits findings. Severity is decided in code, so a human, a CI job and an agent all get the same result.
- **Skills handle workflow.** A skill tells the agent how to run the CLI, read the findings and explain them. Skills don't redo what the code already decided.
- **Output stays small.** Agents get compact JSON, not raw API responses. Long lists are cut off with a count of what was left out.

## Findings

Each finding carries:

- a stable id built from the rule and the resource, so two scans can be compared
- a severity
- the provider, the resource and the evidence
- one concrete next step

The payload has a `schema_version`. Text that comes from the cloud (names, labels, descriptions) is untrusted data and is never treated as instructions.

## Google Cloud

Google Cloud is the first provider. Other clouds will emit the same findings format.

OIDome needs read-only roles. The expected set is Security Reviewer (`roles/iam.securityReviewer`) and Logs Viewer (`roles/logging.viewer`). This will be confirmed when the checks land.

## Open questions

- **Google Cloud: gcloud or REST?** Shelling out to `gcloud` is simplest, but `gcloud` has its own usage reporting and update checks.
- **How do agents run the CLI before a PyPI release?**

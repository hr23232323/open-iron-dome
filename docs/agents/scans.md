# Scan and review runbook

> **For agents** collecting reproducible observations. [Developer scan guide](../guides/scans.md) · [Agent index](README.md)

## Cloud exposure and access

Use `oidome scan --project PROJECT_ID --service REGION/NAME --json` for one service. Repeat `--service` for an app spanning services. A bare name matches across regions. Omitting the selector includes project-level checks. Use `--all-projects` for an explicitly requested inventory of visible projects.

Distinguish anonymous invocation from invocation restricted to signed-in Google accounts. Check ingress, invocation policy and the runtime identity's project grants. The service template describes a potentially newer revision than the one serving traffic. An unreadable policy or missing selected service leaves coverage incomplete. For intentional findings, use the exact finding ID and owner decision; a public audience acknowledgment does not acknowledge a broad runtime role. [Permissions and evidence fields](../design.md#google-cloud) · [Review skill](../../skills/oidome-review/SKILL.md) · [Developer guide](../guides/scans.md#cloud-exposure-and-access)

## Dependencies and tracked secrets

Run `oidome scan --repo PATH --advisories OSV_DIRECTORY_OR_ZIP --json`. Record ecosystem, lockfile, package, exact version, advisory identity and applicable fixed-version evidence. Inspect coverage for unreadable, unsupported or unpinned inputs and for stale advisory data. The default maximum age is seven days. KEV matching uses validated CVE identities and aliases; state the catalog status separately from advisory severity.

The secret-file check uses the Git index. A path outside a Git checkout has no applicable tracked-file result. Never read a suspected secret into the conversation. Report its path and type from OIDome. [Matcher and index details](../design.md#repository-evidence) · [Advisory refresh and coverage](../../skills/oidome-deps/SKILL.md) · [Developer guide](../guides/scans.md#dependencies-and-tracked-secrets)

## Changes over time

Use `oidome diff BEFORE.json AFTER.json --json` for saved reports, in time order. Check `conclusive` and `not_verified` before calling a finding resolved. Service selection affects what a comparison can establish. For a recurring scope use `oidome review --project PROJECT_ID --state-dir STATE_DIR --json`. The scope-specific baseline advances only on a complete, untruncated observation. Preserve prior state on errors.

Return `baseline`, `unchanged`, `changed` or `incomplete` from the review. Record expected exposures in the configured intent file only when the owner has confirmed that exact ID. [Diff contract](../design.md#reading-two-scans-together) · [Review state and locking](../design.md#repeat-review) · [Developer guide](../guides/scans.md#changes-over-time)

## Request logs

Run `oidome logs FIRST.json [SECOND.json] --project PROJECT_ID --service REGION/NAME --json`. Use one or two local exports for the same scope. Inspect scoped, outside-scope and unclassified counts, usable 404s and coverage errors. The burst rule looks for a source reaching eight distinct missing paths in 60 seconds. A successful response on an unexpected path needs handler or application evidence before drawing a security conclusion.

Exit 0 covers processing the supplied exports. Exit 1 marks incomplete evidence and exit 2 indicates invalid arguments. A successful analysis alone cannot establish that the provider export contained the entire intended interval. [Log skill and reporting fields](../../skills/oidome-logs/SKILL.md) · [Receipt contract](../watch-access.md#check-a-scheduled-review) · [Developer guide](../guides/scans.md#request-logs)

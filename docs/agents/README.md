# Agent reference

> **For coding agents and CI maintainers.** Start with the evidence you have, then use the corresponding contract to select flags, interpret exit codes and state what remains unknown. [Switch to the developer field guide](../README.md) · [Repository rules for agents](../../AGENTS.md)

For a permission fix, use `verify-fix` with both builds. For a single build, use `access`. For a production claim, inspect the serving revision and digest. [Command selection and result handling](start.md)

## Get started

| Task and agent contract | Developer guide |
|---|---|
| [Install and try a local fix review](start.md) | [Developer guide](../guides/first-run.md) |

## Scan and compare

| Task and agent contract | Developer guide |
|---|---|
| [Cloud exposure, identities and keys](scans.md#cloud-exposure-and-access) | [Developer guide](../guides/scans.md#cloud-exposure-and-access) |
| [Dependencies and tracked secret files](scans.md#dependencies-and-tracked-secrets) | [Developer guide](../guides/scans.md#dependencies-and-tracked-secrets) |
| [Diff, review and intentional exposure](scans.md#changes-over-time) | [Developer guide](../guides/scans.md#changes-over-time) |
| [Request logs](scans.md#request-logs) | [Developer guide](../guides/scans.md#request-logs) |

## Review app evidence

| Task and agent contract | Developer guide |
|---|---|
| [Browser sessions, bundles and API contracts](../client.md) | [Developer guide](../guides/app-evidence.md#browser-and-api) |
| [Check a build’s permissions](../watch-access.md#check-a-permission-matrix) | [Developer guide](../guides/app-evidence.md#permission-tests) |
| [Verify a permission fix across builds](../watch-access.md#verify-a-proposed-permission-fix) | [Developer guide](../guides/app-evidence.md#verify-a-fix) |
| [Review serving revisions and network evidence](../deployment.md) | [Developer guide](../guides/app-evidence.md#serving-revisions) |
| [Compare an image with a checkout](../artifact-repo.md) | [Developer guide](../guides/app-evidence.md#image-packages-and-the-checkout) |
| [Check a scheduled review or log window](../watch-access.md#check-a-scheduled-review) | [Developer guide](../guides/app-evidence.md#scheduled-reviews) |

## Understand the project

| Task and agent contract | Developer guide |
|---|---|
| [Vision and scope](../vision.md) | [Developer guide](../guides/project.md#vision) |
| [Architecture and findings](../design.md) | [Developer guide](../guides/project.md#design) |
| [Coverage and roadmap](../coverage.md) | [Developer guide](../guides/project.md#coverage-and-roadmap) |
| [Development priorities](../next-wave.md) | [Developer guide](../guides/project.md#development-priorities) |
| [Local cloud testing proposal](../backlog/local-cloud-testing.md) | [Developer guide](../guides/project.md#local-cloud-testing) |
| [Using agent workflows and fixing findings](project.md#agent-workflows) | [Developer guide](../guides/project.md#working-with-a-coding-agent) |
| [Contributing and synthetic fixtures](../../AGENTS.md) | [Developer guide](../../CONTRIBUTING.md) |
| [Privacy and vulnerability reporting](project.md#security-handling) | [Developer guide](../../SECURITY.md) |

## Evaluate the evidence

| Task and agent contract | Developer guide |
|---|---|
| [Paired agent reviews](../../benchmarks/agent_review/README.md) | [Developer guide](../guides/benchmarks.md#agent-reviews) |
| [First baseline and scratch follow-up](benchmarks.md#historical-results) | [Developer guide](../guides/benchmarks.md#first-baseline) |
| [Repair hill climb](benchmarks.md#repair-hill-climb) | [Developer guide](../guides/benchmarks.md#repair-hill-climb) |
| [Request-log memory benchmark](../../benchmarks/request-log-memory/brief.md) | [Developer guide](../guides/benchmarks.md#request-log-memory) |

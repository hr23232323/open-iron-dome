# Developer field guide

> **For people who build and run apps.** Pick the question you have today. Each guide gives you a command, an example or a decision you can make. [Switch to the agent reference](agents/README.md) · [Back to OIDome](../README.md)

**First visit?** Try a permission fix on your laptop. You’ll see one check get better and another break without connecting a cloud account. [Run your first review](guides/first-run.md)

## Get started

| Topic and developer guide | Agent reference |
|---|---|
| [Install and try a local fix review](guides/first-run.md) | [Agent reference](agents/start.md) |

## Scan and compare

| Topic and developer guide | Agent reference |
|---|---|
| [Cloud exposure, identities and keys](guides/scans.md#cloud-exposure-and-access) | [Agent reference](agents/scans.md#cloud-exposure-and-access) |
| [Dependencies and tracked secret files](guides/scans.md#dependencies-and-tracked-secrets) | [Agent reference](agents/scans.md#dependencies-and-tracked-secrets) |
| [Diff, review and intentional exposure](guides/scans.md#changes-over-time) | [Agent reference](agents/scans.md#changes-over-time) |
| [Request logs](guides/scans.md#request-logs) | [Agent reference](agents/scans.md#request-logs) |

## Review app evidence

| Topic and developer guide | Agent reference |
|---|---|
| [Browser sessions, bundles and API contracts](guides/app-evidence.md#browser-and-api) | [Agent reference](client.md) |
| [Check a build’s permissions](guides/app-evidence.md#permission-tests) | [Agent reference](watch-access.md#check-a-permission-matrix) |
| [Verify a permission fix across builds](guides/app-evidence.md#verify-a-fix) | [Agent reference](watch-access.md#verify-a-proposed-permission-fix) |
| [Review serving revisions and network evidence](guides/app-evidence.md#serving-revisions) | [Agent reference](deployment.md) |
| [Compare an image with a checkout](guides/app-evidence.md#image-packages-and-the-checkout) | [Agent reference](artifact-repo.md) |
| [Check a scheduled review or log window](guides/app-evidence.md#scheduled-reviews) | [Agent reference](watch-access.md#check-a-scheduled-review) |

## Understand the project

| Topic and developer guide | Agent reference |
|---|---|
| [Vision and scope](guides/project.md#vision) | [Agent reference](vision.md) |
| [Architecture and findings](guides/project.md#design) | [Agent reference](design.md) |
| [Coverage and roadmap](guides/project.md#coverage-and-roadmap) | [Agent reference](coverage.md) |
| [Development priorities](guides/project.md#development-priorities) | [Agent reference](next-wave.md) |
| [Local cloud testing proposal](guides/project.md#local-cloud-testing) | [Agent reference](backlog/local-cloud-testing.md) |
| [Using agent workflows and fixing findings](guides/project.md#working-with-a-coding-agent) | [Agent reference](agents/project.md#agent-workflows) |
| [Contributing and synthetic fixtures](../CONTRIBUTING.md) | [Agent reference](../AGENTS.md) |
| [Privacy and vulnerability reporting](../SECURITY.md) | [Agent reference](agents/project.md#security-handling) |

## Evaluate the evidence

| Topic and developer guide | Agent reference |
|---|---|
| [Paired agent reviews](guides/benchmarks.md#agent-reviews) | [Agent reference](../benchmarks/agent_review/README.md) |
| [First baseline and scratch follow-up](guides/benchmarks.md#first-baseline) | [Agent reference](agents/benchmarks.md#historical-results) |
| [Repair hill climb](guides/benchmarks.md#repair-hill-climb) | [Agent reference](agents/benchmarks.md#repair-hill-climb) |
| [Request-log memory benchmark](guides/benchmarks.md#request-log-memory) | [Agent reference](../benchmarks/request-log-memory/brief.md) |

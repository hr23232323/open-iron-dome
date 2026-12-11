# OIDome

![OIDome wordmark beside an engraved dome enclosing a browser, terminal and database](docs/assets/oidome.webp)

[![CI](https://github.com/hr23232323/open-iron-dome/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hr23232323/open-iron-dome/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-073346)](pyproject.toml)
[![Apache 2.0 license](https://img.shields.io/badge/license-Apache%202.0-073346)](LICENSE)
[![Pre-alpha](https://img.shields.io/badge/stage-pre--alpha-b64b16)](#roadmap)

**Read-only security reviews for developers who run their own apps.** Find exposed services, review risky dependencies, and check whether a permission fix broke something your users rely on. OIDome runs locally. Google Cloud is the first cloud provider.

> **Running the tool yourself?** Start with the [developer field guide](docs/README.md).
>
> **Driving it from a coding agent or CI?** Start with the [agent reference](docs/agents/README.md) for input contracts, exit codes and coverage limits.

## Try it on a broken fix

One build closes a permission gap and accidentally removes a working permission. Try it from the root of this checkout with uv and Python 3.11+. The example generates synthetic CI evidence and needs no cloud account.

```sh
uv sync --locked

demo="$(mktemp -d)/case"
uv run python benchmarks/agent_review/example.py fix-regression --seed 431 --out "$demo"
uv run oidome verify-fix \
  --before-matrix "$demo/old/matrix.json" --before-junit "$demo/old/checks.xml" \
  --after-matrix "$demo/new/matrix.json" --after-junit "$demo/new/checks.xml"
```

```text
needs_changes  ci-2454 -> ci-5742
guard-1027 support read-0 regression
guard-5790 clerk read-0 corrected
Previously working checks preserved: 10
```

Exit `1` is the expected result here. The clerk check was corrected, but support lost access. Keep the change open until both behaviors pass. [Try the clean fix and the missing-test case](docs/guides/first-run.md)

## Use it on your app

Install the CLI once with `uv tool install git+https://github.com/hr23232323/open-iron-dome`. From a checkout, `uv run oidome` uses the local source.

| What do you want to know? | Where to start |
|---|---|
| Who can reach my service, and what can its runtime account do? | [Scan a cloud project or service](docs/guides/scans.md#cloud-exposure-and-access) |
| Which locked dependency has a published advisory? | [Review a repository](docs/guides/scans.md#dependencies-and-tracked-secrets) |
| What changed since the last complete scan? | [Compare reports or keep a baseline](docs/guides/scans.md#changes-over-time) |
| Which requests reached my app or fell outside its API contract? | [Request logs](docs/guides/scans.md#request-logs) · [Browser and API evidence](docs/guides/app-evidence.md#browser-and-api) |
| Which image still serves traffic after a source fix? | [Follow a deployment](docs/guides/app-evidence.md#serving-revisions) |
| Did my fix preserve access, and did every scheduled check run? | [Verify a fix](docs/guides/app-evidence.md#verify-a-fix) · [Check the schedule](docs/guides/app-evidence.md#scheduled-reviews) |

Cloud scans use your authenticated `gcloud` for list and get calls. The CLI has no telemetry or runtime package dependencies. Reports can contain account and resource identifiers. A hosted agent that reads a report may send its contents to its model provider. [Security and privacy](SECURITY.md)

## Roadmap

<details>
<summary>See shipped checks and planned work by area</summary>

OIDome is pre-alpha. This table shows what works today and what doesn't yet.

✅ you can use it today &nbsp;·&nbsp; ○ not built yet

| | Backlog | Next | Alpha | Stable |
|---|:-:|:-:|:-:|:-:|
| **Basics** | | | | |
| `oidome` CLI runs from a checkout | | | ✅ | |
| **Google Cloud** | | | | |
| Exposure: Cloud Run unrestricted ingress and public Invoker settings | | | ✅ | |
| On-demand Cloud Run checks for selected services, a project or all visible projects | | | ✅ | |
| Remember intentional exposures by finding ID | | | ✅ | |
| Runtime identity: what a public Cloud Run service's account can do | | | ✅ | |
| Broad runtime roles on private Cloud Run services | | | ✅ | |
| Cloud Run secrets set as plain environment values | | | ✅ | |
| Access: user-managed service account keys | | | ✅ | |
| Access: accounts and people with broad project roles | | | ✅ | |
| Request logs: review bursts of distinct HTTP 404 paths across local exports | | | ✅ | |
| Request logs: requests for secret and admin files, and what the app answered | | | ✅ | |
| Request logs: private history across runs | ○ | | | |
| Exposure: public Storage buckets | ○ | | | |
| Changes: who added a key, grant or public setting | ○ | | | |
| **Your code** | | | | |
| Dependencies: locked versions with a published vulnerability or known malware (npm, Python) | | | ✅ | |
| Dependencies: agent skill downloads and refreshes public advisory data | | | ✅ | |
| Dependencies: ask an advisory API instead of downloading (opt-in) | ○ | | | |
| Dependencies: pnpm, Yarn and other lockfiles | ○ | | | |
| Dependencies: known exploitation from CISA KEV | | | ✅ | |
| Repository: secret files tracked in the current Git index | | | ✅ | |
| **Over time** | | | | |
| Changes: what is new or gone between two scans | | | ✅ | |
| One-shot review with private baselines for a repository, selected services, a project or all visible projects | | | ✅ | |
| Browser, API and deployment evidence from local artifacts | | | ✅ | |
| Permission-test observations and scheduled coverage receipts | | | ✅ | |
| Verify a proposed access fix and detect regressions in tested app behavior | | | ✅ | |
| **Agents** | | | | |
| Agent skill for reviewing exposure and recording owner decisions | | | ✅ | |
| Agent skill for reviewing dependencies | | | ✅ | |
| Offline evidence review skill and paired agent evaluation from a checkout | | | ✅ | |
| One-command install | ○ | | | |
| **Later** | | | | |
| Trace changes back to GitHub deployments | ○ | | | |
| AWS | ○ | | | |
| Other clouds | ○ | | | |
| Structured application authentication events and recurring runtime alerts | ○ | | | |
| Red teaming: made-up attack inputs that test every rule | ○ | | | |

- **Backlog:** planned, not started.
- **Next:** planned for the next release.
- **Alpha:** works, but may change or break.
- **Stable:** tested on real projects and safe to rely on.

</details>

[Coverage and known gaps](docs/guides/project.md#coverage-and-roadmap) · [How agents performed in paired reviews](docs/guides/benchmarks.md)

---

**OIDome** · [Back to top](#oidome) · [Developer guides](docs/README.md) · [Agent reference](docs/agents/README.md) · [Contribute](CONTRIBUTING.md) · [Report a vulnerability](SECURITY.md) · [Apache 2.0](LICENSE)

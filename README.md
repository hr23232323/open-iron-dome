# OIDome

An open-source "Iron Dome" for indie developers who run their own apps. We're building a read-only scanner that answers three questions:

- **What's exposed?** Services and storage that anyone on the internet can reach.
- **Who has access?** Accounts, keys and roles with more power than they need.
- **What changed?** New keys, new grants and newly public resources, and who made the change.

Google Cloud comes first. AWS and other providers come after.

## Run a scan

Run OIDome from any directory with an authenticated Google Cloud CLI. Install it once with `uv tool install git+https://github.com/hr23232323/open-iron-dome`, then choose a scope:

```sh
oidome scan --project YOUR_PROJECT_ID --service web --service us-central1/api
oidome scan --project YOUR_PROJECT_ID
oidome scan --all-projects
```

Add `--json` for the full report, or `--json-file PATH` to save it beside the text.

These commands work on local files:

```sh
oidome scan --repo . --advisories PATH_TO_ADVISORY_DATA
oidome logs requests.json --project YOUR_PROJECT_ID --service us-central1/web
oidome diff LAST_WEEK.json TODAY.json
oidome review --repo . --advisories PATH_TO_ADVISORY_DATA --state-dir ~/.local/state/oidome
```

- **`--repo`** reads a repository's lockfiles and reports each locked version that has a published vulnerability or is known malware, using a local folder or zip of public records in the [OSV format](https://osv.dev). The dependency skill refreshes those records and CISA’s Known Exploited Vulnerabilities (KEV) catalog, and matches in KEV appear first. It also checks the Git index for tracked dotenv files, service account keys and SSH private keys.
- **`logs`** reviews up to two local request-log exports for one service. It flags successful responses to secret and admin paths for verification, counts probes, and reports sources reaching eight distinct missing paths within 60 seconds.
- **`diff`** compares two saved reports and says what is new, what is gone, and what it could not verify. It also shows confirmed changes in who can invoke a service that was already public.

These commands review evidence you already have locally:

| Command | Owner question |
|---|---|
| [`oidome client`](docs/client.md) | Which hosts appeared in the shipped build or browser session? Which API operations or authentication declarations changed? |
| [`oidome access`](docs/watch-access.md#check-a-permission-matrix) | Did this build enforce the intended permissions for each tested actor and tenant? |
| [`oidome verify-fix`](docs/watch-access.md#verify-a-proposed-permission-fix) | Did the new build correct the permission failure and preserve previously working behavior? |
| [`oidome deployment`](docs/deployment.md) | Which identity and image serve each traffic allocation, and which supplied network, grant, or vulnerability records match? |
| [`oidome watch`](docs/watch-access.md#check-a-scheduled-review) | Which scheduled reviews or parts of a log window lack a complete receipt? |

Use **`review`** with the same scope options as `scan` to keep a private local baseline and see changes on later runs. It keeps the last complete, untruncated observation. The dependency and cloud skills show how to run it on an owner-chosen schedule. [Dependency recipe](skills/oidome-deps/SKILL.md#7-on-a-schedule) · [Cloud recipe](skills/oidome-review/SKILL.md#7-say-what-changed-since-last-time)

For an app, list its Cloud Run services. A bare name matches across regions, and keys and project access are left out because they belong to the project. For a whole project, omit `--service`. For all active projects visible to your signed-in account, use `--all-projects`. Projects are checked a few at a time, and the report shows a full section only for projects with something to read. It identifies each project whose scan was incomplete. From an OIDome checkout, `uv run oidome` also works.

Use the **ID** column in the Google Cloud Console project picker. When gcloud returns an error, the report includes a diagnostic and a command you can run locally to see the full provider message.

The scan runs six checks.

- **Public services.** Cloud Run services with unrestricted ingress that anyone, or any Google account, can invoke.
- **What a public service could do.** Public services whose runtime account has a broad role on the project, such as Owner or Editor.
- **Private service identity.** Private services whose runtime account holds a broad project role.
- **Secrets in environment variables.** Secret-looking names set directly in the latest service template. The report lists variable names only.
- **Keys.** User-managed service account keys, which are downloadable files that never have to be rotated.
- **Broad access.** Every person, group and account that holds a broad role on the project: Owner, Editor, or a role that can change who has access.

It reads configuration. Application login, inherited roles, custom roles and load balancer routes are outside its scope. The [coverage plan](docs/coverage.md) lists the known gaps.

The report has one table per check, and each row is confirmed on its own. Exit code 0 means the scan completed, including when it found something. Exit code 1 means coverage is incomplete.

Terminal colors highlight coverage and findings that need review. Set `NO_COLOR=1` for monochrome.

To remember an intentional exposure, add its full finding ID to `.oidome/intent.txt` in the directory where you run the scan. Use one ID per line, optionally followed by ` # reason`. Set `--intent-file PATH` to use another file. Unmatched entries are reported by line number. Remove an ID to put it back up for review.

## Roadmap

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

## Built for agents

Give your coding agent the [OIDome review skill](skills/oidome-review/SKILL.md) and ask, “Check what's exposed and who has access across all my projects. Ask me before marking anything expected.” It can review cloud configuration directly and use deployment code as optional context. For dependencies, give it the [OIDome deps skill](skills/oidome-deps/SKILL.md) and ask, “Are any of this repo's dependencies vulnerable?” For unusual 404 traffic, use the [request-log skill](skills/oidome-logs/SKILL.md). To fix what a scan found, the [fix skill](skills/oidome-fix/SKILL.md) changes code on small branches, groups them into pull requests and hands every cloud change back to you as ordered commands. For browser, CI, deployment and scheduler evidence, use the [offline evidence skill](skills/oidome-evidence/SKILL.md). Copy the relevant folder from `skills/` into your agent's skills directory.

## Principles

- **Read-only.** OIDome never changes your cloud. Fixes are printed as commands for you to run.
- **Local.** The CLI runs on your machine with your own cloud credentials. If a hosted coding agent reads the output, its provider may receive the findings.
- **No telemetry.** The CLI makes network requests only to your cloud provider. The dependency skill's script downloads public advisory data, and that request says nothing about you or your packages.

## Docs

- The agent benchmark compares the same model with and without OIDome on synthetic reviews and executable policy repairs. [Run it](benchmarks/agent_review/README.md) · [Initial baseline](benchmarks/agent_review/results/2026-12-10/README.md) · [Permission repair hill climb](benchmarks/agent_review/results/fix-hillclimb/README.md)
- [Vision](docs/vision.md): where OIDome is going and what stays fixed
- [Coverage plan](docs/coverage.md): what is checked, in what order, and the known gaps
- [Design](docs/design.md): how the CLI and skills fit together
- [AGENTS.md](AGENTS.md): rules for agents working in this repo
- [Contributing](CONTRIBUTING.md): rules for humans
- [Security](SECURITY.md): reporting a vulnerability

`open-iron-dome` is the working repo name and `oidome` is the CLI. The public name may change.

## License

[Apache-2.0](LICENSE)

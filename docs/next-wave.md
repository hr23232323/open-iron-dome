# Next wave: depth before breadth

> **Agent reference** for development sequencing. [Developer guide](guides/project.md#development-priorities) · [Agent index](agents/README.md)

Planning record from December 2026. The fake cloud, scan comparisons, local dependency matching and repeat reviews described below are now available. Use the [coverage register](coverage.md) for current implementation stage.

Adding more cloud resource types can wait. The next wave makes what exists trustworthy, lets it run on a schedule, and adds the one new source that matters most to a small team: the code's dependencies.

## Can a scheduled scan detect everything?

No, and OIDome should never suggest it can. A scheduled scan can tell you three things:

- The state of what it checks: which services are public, who holds broad roles, which keys exist, which dependencies have a published problem.
- What changed since the last scan, if both scans were complete.
- What it could not read.

It cannot see a bug in your own code, a stolen key being used, an attack that starts and ends between two scans, or a vulnerability nobody has published yet. Every report keeps saying what was checked so that silence is never read as safety.

## Order

1. **A fake cloud for tests.** Run the real CLI against a made-up cloud, change the cloud, run again, and assert exactly what the scan catches. Also proves that only read commands are ever sent.
2. **Changes between scans.** `oidome diff OLD NEW` compares two saved reports. A finding counts as resolved only when the newer scan had the coverage to see it.
3. **Dependencies.** `oidome scan --repo PATH` reads lockfiles and reports versions with a published vulnerability or a known-malicious release.
4. **Scheduled review.** The skill gains a recipe: scan, save, diff, and tell the owner only what changed.

Later, in no fixed order: more signals for ranking (exploited-in-the-wild lists, chatter on social media), repositories read from GitHub without a checkout, GitHub Actions pinning, Storage buckets, who made a change.

## How it is arranged

One CLI, one report shape, one decision file.

- **Sources.** A cloud project and a repository are both things to scan. `scan` takes one scope: `--project`, `--all-projects` or `--repo`. Findings from a repo have `provider: "repo"` and go through the same intent file and the same `diff`.
- **Modules.** Flat for now: `deps.py` reads lockfiles, `advisories.py` loads advisory records and matches versions. Split into packages when a second cloud arrives, not before.
- **Why dependencies and not code scanning.** A lockfile is an exact list. Matching it against published advisories is deterministic, cheap and testable. Finding bugs in application code is none of those.

## Advisory data

Lockfiles are matched against records in the [OSV format](https://ossf.github.io/osv-schema/), the open format that the GitHub Advisory Database, PyPI and the OpenSSF malicious-packages list all publish in. [OSV.dev](https://osv.dev) republishes all of them in one place.

Matching is local: `--advisories PATH` names a folder or zip of records, and the scan reads nothing else. The question was how the records get onto the machine, because OIDome promises to contact nothing but your cloud provider.

| Option | What leaves the machine | Cost |
|---|---|---|
| **A. The agent downloads it.** A script in the dependency skill fetches the public dump. | The ecosystem name, such as `npm`. Nothing about your packages. | 224 MB for npm and 39 MB for PyPI, measured 2026-12-09. |
| **B. OIDome downloads the public dump itself.** | The same. | The same, and a change to a hard rule. |
| **C. OIDome asks the OSV API.** | Every package name and version, private ones included. | Small and fast. No key, and its documentation says there is currently no rate limit. |

Decided 2026-12-08: **A**. The skill's `refresh-advisories.sh` downloads the dumps and skips files newer than a day, and the owner can change the folder and the interval. The `oidome` command still makes no request of its own, so the hard rule stands as written. The scan marks coverage incomplete when an ecosystem's newest record is more than 7 days old, so a refresh that quietly fails cannot pass as a clean result.

C stays open as a later, opt-in choice if downloading proves too heavy for scheduled runs. It would need the maintainer's decision, because it sends package names to a third party.

The dump is large because 226,000 of npm's 234,000 records are malicious-package reports. That is also why it is worth having: those are the supply chain attacks.

## Testing

Detection claims need tests that change something and check the scan notices:

- **Cloud:** the fake cloud, with one test per change (a service goes public, a key appears, a role is granted).
- **Repos:** small made-up repositories under `tests/repos/`, with tests that add, upgrade and remove a dependency.
- **Advisories:** made-up OSV records under `tests/advisories/`. No test touches the network.

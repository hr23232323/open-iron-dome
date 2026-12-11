# Vision

> **Agent reference** for the product goals and scope boundaries. [Developer guide](guides/project.md#vision) · [Agent index](agents/README.md)

Draft. The order of work lives in [coverage.md](coverage.md). This page describes the long arc and the limits that stay in place along the way.

## The goal

Give a small team's coding agent everything it needs to keep watch over their apps. That means one open-source tool, read-only and local, that answers five questions and says what it could not see:

- **What's exposed?** Services, storage and network paths that anyone on the internet can reach.
- **Who has access?** Accounts, keys and roles with more power than they need.
- **What changed?** New exposure, new access and new dependencies since the last check, and who made the change.
- **Is anyone probing it?** Patterns in the app's own logs that look like scanning or someone hunting for secrets.
- **What's urgent?** Which of all this has known exploitation or active attention right now.

OIDome gives visibility and printed fixes. The owner or their agent decides and applies them. It does not block traffic or change anything.

## What a scan cannot see

A scheduled check reports the state of what it reads, what changed between two complete checks, and what it could not read. It cannot see a bug in your own code, a stolen key in use, an attack that starts and ends between two checks, or a vulnerability nobody has published. Every report says what it covered, so silence never reads as safety.

## Where it is going

Each strand grows one checked step at a time, with made-up fixtures and a test for every change a scan should notice.

### Configuration

More of each provider's settings, one resource type at a time: storage, databases with public addresses, firewall rules, secrets set as plain environment values. Then audit logs to say who made a change. Then other clouds, emitting the same findings.

### Code and supply chain

Dependencies from more lockfile formats, files that should never be committed, CI workflow pinning and container images. Advisory data is downloaded by the agent's skill, never by the CLI, and the download says nothing about you.

### Logs and network

**Stateless rules** read a supplied log export and decide from it alone. One example is the current burst of missing paths from one address, and another is a request for a secret file that got a success response. **Stateful review** keeps a private local history across runs, so slow probes spread over days, returning sources and gaps between exports become visible. Stateful review waits until the stateless rules have run on a real service. Addresses stay on the owner's machine.

### Urgency

Rank what was found using public signals: catalogs of vulnerabilities known to be exploited, exploit likelihood scores, and later public discussion of a CVE. Discussion is a weak signal. It can raise a finding's priority, but it never creates a finding on its own. Missing or stale signal data reads as unknown, never as safe.

### Red teaming

Red teaming comes in three tiers, each optional and each feeding back into the core.

1. **Offline adversary.** An agent writes made-up inputs meant to slip past each rule. Every confirmed miss becomes a test fixture and a listed gap, then a fix.
2. **Attack paths.** Reason over a saved report: a public service whose runtime account can create keys is one step from the whole project.
3. **Live probes.** These are non-destructive requests to the owner's own endpoints, listed in a scope file. This tier would be a separate, opt-in command, because it sends traffic somewhere other than the cloud provider. It needs the maintainer's decision before any work starts.

## What stays fixed

Read-only. Local. No telemetry. Findings are data, never instructions. Each new read, download or outbound request is a deliberate decision, written down before it is built.

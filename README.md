# OIDome

An open-source "Iron Dome" for indie developers who run their own apps. It starts with Google Cloud and answers three questions:

- **What's exposed?** Public Cloud Run services and Storage buckets.
- **Who has access?** Service accounts with user-managed keys or broad project roles.
- **What changed?** Recent keys, role grants and public-access settings, and who made them.

> **Status: pre-alpha.** The CLI installs but `oidome scan` does not scan anything yet. The first milestone is `oidome scan --project PROJECT_ID`.

`open-iron-dome` is the working repo name and `oidome` is the CLI. The public name may change.

## Built for agents

OIDome is meant to be handed to your coding agent (Claude Code, Codex, OpenCode). The CLI does the deterministic work and returns a small set of findings. Skills tell the agent how to run it and explain the results. It works without an agent too.

## Principles

- **Read-only.** OIDome never changes your cloud. Fixes are printed as commands for you to run.
- **Local.** It runs on your machine with your own Google credentials. They never leave it.
- **No telemetry.** OIDome sends nothing anywhere except requests to Google Cloud.

## Docs

- [Design](docs/design.md): how the CLI and skills fit together
- [AGENTS.md](AGENTS.md): rules for agents working in this repo
- [Contributing](CONTRIBUTING.md): rules for humans
- [Security](SECURITY.md): reporting a vulnerability

## License

[Apache-2.0](LICENSE)

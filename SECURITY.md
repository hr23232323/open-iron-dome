# Security

> **For developers and reporters.** [Agent security handling](docs/agents/project.md#security-handling) · [Developer guides](docs/README.md)

## Reporting a vulnerability

Report it privately through [GitHub's vulnerability reporting](https://github.com/hr23232323/open-iron-dome/security/advisories/new). Please don't open a public issue.

This is a one-maintainer project, so replies are best effort.

## What the OIDome CLI promises

- **Read-only.** It never creates, changes or deletes a cloud resource.
- **Credentials stay put.** It never prints, logs, stores or sends your credentials or tokens.
- **No telemetry.** It sends nothing anywhere except requests to your cloud provider.

Anything that breaks one of these is a vulnerability. Please report it.

## Scan output is sensitive

Reports contain account emails, resource names and key IDs. Treat them as private, and never paste them into a public issue.

When a hosted coding agent runs the CLI or reads a saved report, the scan output may enter that agent's model context. Run the CLI directly in your terminal if you want to review the findings locally.

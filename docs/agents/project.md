# Project workflow and security handling

> **For coding agents** choosing a workflow or preparing a handoff. [Developer project guide](../guides/project.md) · [Agent index](README.md)

## Agent workflows

| Owner request | Procedure | Handoff |
|---|---|---|
| Review cloud exposure and grants | [Cloud review skill](../../skills/oidome-review/SKILL.md) | State scope, observed audience, identity and unreadable resources. |
| Review dependency or tracked-file findings | [Dependency skill](../../skills/oidome-deps/SKILL.md) | Include locked version or path and coverage. |
| Review request activity | [Log skill](../../skills/oidome-logs/SKILL.md) | Distinguish observed response from confirmed application behavior. |
| Review CI, deployment or browser exports | [Evidence skill](../../skills/oidome-evidence/SKILL.md) | Name the build, digest or session that supports the conclusion. |
| Fix a confirmed finding | [Fix skill](../../skills/oidome-fix/SKILL.md) | Separate repo changes and their regression tests from commands the owner must run. |

For changes to OIDome itself, follow the [repository instructions](../../AGENTS.md). New fixtures must use made-up resources, packages and observations. The README roadmap records implementation stage; the coverage register records evidence gaps. [Developer guide to working with agents](../guides/project.md#working-with-a-coding-agent)

## Security handling

Keep raw scan output and exports under owner control. Use stable finding IDs and the minimum evidence needed for a decision. Never publish account emails, keys, request bodies or real report fixtures. Use invented reproductions in repository tests and issues. A hosted agent may transmit any report it reads to its own provider.

If a change would expose credentials, mutate cloud state or violate the CLI's network boundary, direct the maintainer to the private reporting channel. The issue tracker is appropriate for synthetic non-sensitive bugs. [Human security policy and reporting channel](../../SECURITY.md) · [Contribution guide](../../CONTRIBUTING.md)

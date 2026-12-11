# Understand the project

> **For developers and contributors** deciding where OIDome fits. Each section links to its technical counterpart. [Agent index](../agents/README.md) · [All guides](../README.md)

## Vision

OIDome helps a small team answer what is exposed, who has access, what changed, and which findings deserve attention first. The owner decides what to change. Today the CLI combines read-only cloud observations with evidence you supply locally. [Agent reference for scope and goals](../vision.md)

## Design

```text
cloud reads or local files → deterministic checks → findings and coverage
                                                         ↓
                                       developer or agent reviews the evidence
```

A finding names one condition you can review independently. Coverage tells you how much the scanner could see. A skill helps an agent interpret the result or prepare a fix. [Agent reference for findings, schemas and boundaries](../design.md)

## Coverage and roadmap

Cloud Run exposure, runtime identities, project grants, service-account keys, changes and locked dependencies are available today. A public storage bucket scan and additional cloud providers are on the backlog. For any individual scan, start with its own coverage section. [Shipped and planned features](../../README.md#roadmap) · [Agent coverage and gap register](../coverage.md)

## Development priorities

The project added comparisons, dependency matching and repeat reviews before expanding to another cloud resource type. Keeping advisory matching local means your private package list stays on your machine. [Agent decision record and alternatives](../next-wave.md)

## Local cloud testing

Most cloud behavior can be exercised with the made-up provider CLI in the test suite. A proposed next layer would run the real provider CLI against local API responses, including a denied policy read. It is still a backlog item. [Agent scenario and expected outcomes](../backlog/local-cloud-testing.md)

## Working with a coding agent

Choose a skill for the job: cloud review, dependency review, logs, offline evidence or fixing findings. For a repo fix, ask the agent to show the evidence, the proposed code change, and a test that preserves a working user flow. For a cloud change, the owner runs the proposed command. [Agent skill selection and handoff](../agents/project.md#agent-workflows)

## Contributing and reporting issues

Small fixes can go straight to a pull request. For a larger change, discuss scope first. Use invented fixtures whenever you share evidence. Report a security issue through the private channel in the security policy. [Contributing](../../CONTRIBUTING.md) · [Security policy](../../SECURITY.md) · [Agent contributor rules](../../AGENTS.md) · [Agent security handling](../agents/project.md#security-handling)

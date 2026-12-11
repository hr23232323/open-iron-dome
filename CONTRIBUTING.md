# Contributing

> **For human contributors.** [Agent contributor instructions](AGENTS.md) · [Developer guides](docs/README.md)

OIDome is early, so expect things to move and break.

To follow a scan through the code, start at [the CLI](src/oidome/cli.py), follow the selected scope into [the scanner](src/oidome/scanner.py), then open the matching [terminal view](src/oidome/terminal/). To change a finding, start with its check. To change how a finding reads on screen, start with its view.

- **Open an issue before a large change.** Small fixes can go straight to a PR.
- **Keep PRs small.** One change each.
- **Run the checks first.** The commands are in [AGENTS.md](AGENTS.md#commands).
- **AI-assisted work is welcome.** You are accountable for it, so read every line before you open the PR.
- **Follow the hard rules in [AGENTS.md](AGENTS.md).** They apply to humans too. The big one: OIDome is read-only.
- **Never post real scan output.** It contains account emails, resource names and key IDs. Redact it or use made-up data.
- **Report security issues privately.** See [SECURITY.md](SECURITY.md).

For a new documentation topic, add a concise developer guide and an agent reference with the input contract, expected output and limits. Put an audience note and a link to the counterpart on both. List the pair in the [developer index](docs/README.md) and [agent index](docs/agents/README.md). A section in an existing guide is enough for a small topic.

Contributions are licensed under [Apache-2.0](LICENSE). There is no CLA.

Explore [ideas for future improvements](docs/backlog/).

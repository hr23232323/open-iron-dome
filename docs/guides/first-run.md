# Run your first review

> **For developers** trying OIDome on a laptop. [Agent setup and exit codes](../agents/start.md) · [All guides](../README.md)

From the root of an OIDome checkout, run `uv sync --locked`. The demo creates two builds with the same owner-defined permission checks. Each build has a JSON matrix of expected outcomes and a JUnit report of observed outcomes.

```sh
demo="$(mktemp -d)/case"
uv run python benchmarks/agent_review/example.py fix-regression --seed 431 --out "$demo"
uv run oidome verify-fix \
  --before-matrix "$demo/old/matrix.json" --before-junit "$demo/old/checks.xml" \
  --after-matrix "$demo/new/matrix.json" --after-junit "$demo/new/checks.xml"
```

| Try this fixture in a fresh directory | Verdict | What to do |
|---|---|---|
| `fix-regression` | `needs_changes` | Restore the working permission and rerun the checks. |
| `fix-clean` | `verified_for_matrix` | The tested correction and controls passed. Check which build is deployed. |
| `fix-gap` | `insufficient_evidence` | Rerun the skipped check before closing the issue. |

Change the fixture name in the first command to try a different case. For your own app, supply its two matrices and JUnit files. [How to record a permission check](app-evidence.md#permission-tests)

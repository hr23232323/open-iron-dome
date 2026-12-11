# Permission tests and scheduled evidence

> **Agent reference** for build and scheduler evidence. Developer guides cover [permission tests](guides/app-evidence.md#permission-tests), [fix verification](guides/app-evidence.md#verify-a-fix) and [scheduled reviews](guides/app-evidence.md#scheduled-reviews). [Agent index](agents/README.md)

## Coverage limits

An application test can attest to one fixture, action, identity and build. A skipped test, a setup failure or a report for another build leaves that decision unknown. Project the result to `allow` or `deny` inside the test after checking the actual returned data, identity and tenant. A status code alone can be a login page, an empty response, or a different tenant's data.

A review baseline records the last good scan. To detect missed checks, the owner also needs evidence from the scheduler for every interval it expected to cover. Missing receipts leave execution unverified. A complete local log analysis covers the supplied rows. Verifying the collection interval additionally requires a successful, untruncated provider export for the selected scope. Ingestion delays and events omitted upstream remain outside this check.

## Check a permission matrix

[Developer walkthrough](guides/app-evidence.md#permission-tests)

`oidome access --matrix matrix.json --junit junit.xml --json` reads local files. Give each build or CI attempt a unique run ID. The matrix comes from the owner's intended policy. Use role and action labels that are safe to print.

```json
{
  "run": "build-42",
  "cases": [
    {"id": "invoice-own", "actor": "member", "action": "read-own-invoice", "expected": "allow"},
    {"id": "invoice-other", "actor": "other-member", "action": "read-other-invoice", "expected": "deny"}
  ]
}
```

Have the existing backend permission tests exercise synthetic records. For each case, record three testcase properties in JUnit XML. For example, a pytest test can use the built-in `record_property` fixture after it has checked which records the application returned:

```python
record_property("oidome.run", build_id)
record_property("oidome.case", "invoice-other")
record_property("oidome.observed", "allow" if foreign_invoice_visible else "deny")
```

Raise a test error for any response the fixture cannot classify. The observed decision must come from the tested application's response. A missing observation, skipped or failed test, duplicate case in the same run, and unreadable XML all leave the affected cases unverified. A passing test with an explicit contrary observation gives `unexpected_allow` or `unexpected_deny`. Putting the assertion that compares expected versus observed in OIDome preserves both decisions. For pytest, run the app's selected permission tests with `--junitxml=junit.xml -o junit_family=xunit1`.

The matrix accepts up to 500 cases. Inputs are regular UTF-8 files up to 2 MiB each. Unknown test names, assertion messages and test output are excluded from the report. Exit 0 means every expected case has an observation, including mismatches. Exit 1 means coverage is incomplete. Exit 2 means the owner matrix or arguments need correction.

## Check a scheduled review

[Developer walkthrough](guides/app-evidence.md#scheduled-reviews)

```sh
oidome watch --receipts runs.jsonl --scope shop-prod --kind review \
  --start 2026-02-02T00:00:00Z --end 2026-02-02T03:00:00Z --every-minutes 60
```

The start is inclusive and the end exclusive. Supply finished UTC intervals. Use the same scope label for a single fixed project or repository, command options and filter. A scheduler that changes scope or log filters should give the job a new label. Keep the receipts private on the owner's machine.

Write one JSON object per attempt on its own line. Preserve the original slot start as `scheduled_for` on retries. Record the real process exit code. For a successful `oidome review --json` invocation, copy its top-level `status` to `review_status`.

```json
{"scope":"shop-prod","kind":"review","scheduled_for":"2026-02-02T00:00:00Z","exit_code":0,"review_status":"unchanged"}
{"scope":"shop-prod","kind":"review","scheduled_for":"2026-02-02T01:00:00Z","exit_code":1,"review_status":"incomplete"}
```

Given those two lines, watch verifies the first hour, reports an incomplete review for the second and a missing receipt for the third. A later complete retry can verify a slot. Each slot counts once.

For `--kind logs`, the collection job records its exact requested query bounds, provider exit code, and whether it finished pagination without hitting a limit. Copy `oidome logs --json`'s `coverage.complete` to `analysis_complete` and its exit code to `exit_code`. A collector that cannot verify pagination should set `export_complete` to false. Each receipt describes one collection and analysis for the named scope.

```json
{"scope":"shop-prod","kind":"logs","scheduled_for":"2026-02-02T00:00:00Z","exit_code":0,"provider_exit_code":0,"export_complete":true,"analysis_complete":true,"window_start":"2026-02-02T00:00:00Z","window_end":"2026-02-02T00:30:00Z"}
```

A verified zero-row export can cover a query interval. A malformed or partial export cannot. Overlapping successful exports for the same slot cover their union. In this example the second half of the hour remains unverified. The scheduler's assertion about its export, selected scope and filter is part of the evidence. The command reads at most 2 MiB of receipts and checks up to 4,096 slots. Exit 0 means all slots have supporting evidence, exit 1 flags gaps or unusable receipts, and exit 2 indicates an invalid schedule.

## Verify a proposed permission fix

[Developer walkthrough](guides/app-evidence.md#verify-a-fix)

```sh
oidome verify-fix --before-matrix old/matrix.json --before-junit old/checks.xml \
  --after-matrix new/matrix.json --after-junit new/checks.xml --json
```

The two run IDs must differ. OIDome joins observations by case ID and checks the actor, action and expected outcome against the earlier contract. It counts previously working checks that still work, lists corrections, and flags new or persistent failures. A removed check, changed contract, ambiguous observation or skipped test leaves that comparison open.

Exit 0 requires at least one observed correction and complete matching behavior across the supplied matrices. Exit 1 holds the change for review. Exit 2 means invalid arguments or an unreadable matrix. The verdict covers tested behavior in the two named builds. A deployed fix additionally needs evidence that the tested artifact serves the intended traffic.

To try the command from a checkout, generate a synthetic before/after pair with `uv run python benchmarks/agent_review/example.py fix-regression --seed 431 --out /tmp/oidome-fix-demo`. Run the example command above from that new directory. The expected result contains one corrected check and one regression.

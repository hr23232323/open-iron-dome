---
name: oidome-evidence
description: Review local browser, API, permission-test, deployment and scheduler evidence with OIDome. Challenge a disputed finding offline and turn a confirmed error into a synthetic replay.
---

# Review offline evidence

Choose the question and scope before interpreting an export. Run the relevant command with `--help` to see supported artifacts. Keep raw browser traces, request data, customer identifiers and credentials out of prompts and fixtures.

| Owner question | Evidence |
|---|---|
| What changed in the browser or API contract? | Use `oidome client` with shipped bundles, HARs and published or server-generated OpenAPI JSON. Match HAR operations under the supplied API base. Treat a referenced origin, an observed request and a documented auth requirement as distinct observations. |
| Did this build enforce the expected tenant boundary? | Use `oidome access` with the owner's permission matrix and matching JUnit observations. Check which actor and action the test exercised. Report skips and other-build evidence as gaps. |
| Does the affected image still serve traffic? | Use `oidome deployment` with the service and revision exports. Join image evidence by digest. Report ordinary traffic percentages and tagged destinations separately. |
| Did every scheduled slot finish? | Use `oidome watch` with the expected UTC cadence and scheduler receipts. For a log window, distinguish a successful analysis from a complete export. |

For a permission review, read the policy and observations together in one invocation. Substitute the owner's paths and inspect the output before proposing a change.

```sh
oidome access --matrix matrix.json --junit results.xml --json
```

For an API observed in service logs, use `oidome client --request-log requests.json --project PROJECT --service REGION/NAME --api-base https://api.example.test --openapi api.json --json`. Record the method, matching contract and response class. An observed success can still be a login page.

For an image finding, run `oidome deployment --service service.json --revisions revisions.json --image-scan grype.json --repo ./checkout --json`. Identify the revision, its traffic share or tag and the digest before comparing the deployed version with candidate pins. A changed lockfile alone leaves the deployed finding open. For a routing question, supply a saved connectivity test with `--connectivity` and its matching regional network endpoint group with `--neg`.

For a disputed conclusion, give an evidence reviewer the claim and its supporting observations. Ask a second reviewer for the smallest ordinary explanation consistent with the same evidence. When specialist agents are available and the owner has requested them, give each the smallest synthetic case sufficient for that question. Reconcile their answers against individual artifact fields.

For a confirmed miss or false alert, reproduce it with invented data. Write the owner decision and expected coverage before running the CLI. Include a nearby case where a single changed field should reverse the decision or leave it unknown. Save the regression among the public tests. Keep separate unseen cases for measuring agents. Summarize the decision, evidence, owner action and remaining uncertainty.

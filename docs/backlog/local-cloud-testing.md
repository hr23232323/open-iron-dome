# Test OIDome against local cloud APIs

> **Agent reference** for the local provider testing proposal. [Developer guide](../guides/project.md#local-cloud-testing) · [Agent index](../agents/README.md)

Backlog idea, unscheduled.

A contributor should be able to reproduce a scan failure with one command, without a cloud account. The command would run OIDome and the real provider CLI against a local API, then show which expected finding, coverage result or API request differed. The current unit tests stub the CLI subprocess. A one-off Cloud Run experiment also exercised the installed `gcloud` against a local endpoint. Turning that experiment into a repeatable test would be the first step.

## A first scenario

Give a made-up project three Cloud Run services with unrestricted ingress. Write down the expected report before implementing the fake endpoints.

| Service | Local API response to the policy read | Expected result |
|---|---|---|
| `storefront` | Grants `roles/run.invoker` to `allUsers` | One finding with the grant as evidence |
| `worker` | Grants the role only to a named account | Checked, with no public Invoker finding |
| `billing` | Returns permission denied | Exposure unknown for this service |

The test passes when the scan keeps the storefront finding, reports two of three services checked and exits with code 1 for incomplete coverage. It should also catch an unexpected API operation. Run the CLI with isolated configuration, synthetic data and network access confined to the local endpoint.

## How far could this go?

Longer term, build a catalog of Google Cloud and AWS resource types and their read operations from published provider API descriptions. Track which operations have a local implementation and which have been exercised by a real `gcloud` or `aws` invocation. That gives “test it all” a measurable denominator and makes the gaps visible.

API descriptions can supply request paths and response shapes. They won't tell us what OIDome ought to conclude when a region is unreachable, a policy is inherited or the second page of a list fails. Add hand-written scenarios for those behaviors as each scanner check lands. Keep the fast unit tests for individual rules.

A local pass shows agreement with the fake. An explicitly authorized read-only check against a real test project or account could verify the assumptions behind it, including permissions and provider defaults. Record any discrepancy as a synthetic regression case.
